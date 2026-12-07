"""AST taint tracking (v4).

The v1-v3 rules in ``rules.py`` are name-based and flow-insensitive:
once a name is tainted anywhere in a file it stays tainted, sources
only count when they are assigned to a variable first, and a helper
function that returns a tainted string is invisible. This module adds
a flow-sensitive taint analysis on top of the same AST:

* **Sources** -- function parameters, ``input()``, ``sys.argv``,
  ``os.environ`` / ``os.getenv()``, and ``request.*`` attributes
  (``request.args``, ``request.form[...]``, ``request.get_json()``...).
* **Propagation** -- assignments (including tuple unpacking, walrus,
  augmented assignment, ``for``/``with`` targets), string
  concatenation, f-strings, ``%`` formatting, ``.format()``, other
  string methods, subscripts/attributes, containers, comprehensions,
  and simple intra-file function returns (a summary per function:
  which parameters / sources flow to its return value). Reassigning
  a variable to a clean value clears its taint.
* **Sinks** -- SQL ``execute``/``executemany``, ``os.system`` /
  ``subprocess`` shell commands, ``open()`` / ``Path()`` paths,
  ``requests`` / ``urllib`` URLs, ``eval`` / ``exec``, ``pickle`` /
  ``yaml.load`` deserialization, and HTML responses (returning or
  wrapping tainted markup).
* **Sanitisers** -- parameterised queries (a second argument to
  ``execute``), ``shlex.quote`` (command), ``html.escape`` (XSS),
  ``int()`` / ``float()`` casts (everything), ``os.path.basename``
  (path), ``urllib.parse.quote`` (SSRF/path/XSS). A sink whose taint
  was removed by a sanitiser is reported as *cleared* so the merger
  in ``scanner.py`` can also drop the corresponding flow-insensitive
  rule finding.
* **Guards** -- allow-list membership/equality checks, ``".." in x``
  traversal checks, trusted-prefix ``startswith`` checks, and
  ``Path.resolve()`` / ``is_relative_to`` containment checks clear
  taint on the branch where the check proves the value safe,
  including the early-exit form (``if bad: raise``). Guard-cleared
  sinks are *not* reported as cleared: dropping those rule findings
  remains the local triage's job (see ``llm.py``), so ``--no-llm``
  still shows raw rule findings for guarded code.

Every finding carries a ``taint_path`` such as
``param username -> query -> cursor.execute``.

Files that do not parse fall back to a small line-based regex scan
for obvious sink + interpolation/source combinations, instead of
being silently skipped as in v3.

Stdlib only, no network, no API key. Cross-file tracking (v7,
``analyze_project``) follows imports between files in the scanned
directory via function summaries -- parameters flowing to sinks
and to return values -- so a flow can be reported with a path like
``request.args -> app.py: db.find_user() -> query -> db.py:
cursor.execute``. Limitations: no dynamic dispatch (``getattr``,
registries), no classes instantiated across files, no third-party
library summaries, nothing outside the scanned tree;
may-analysis at branches/loops, and unknown function calls
propagate taint from their arguments.
"""

from __future__ import annotations

import ast
import re
from pathlib import Path

from .rules import Finding

ALL_KINDS = frozenset({"sql", "xss", "command", "path", "ssrf", "deser", "code"})

# vuln_type, severity, title, explanation, fix per sink kind.
_SINK_INFO = {
    "sql": (
        "SQL Injection", "High", "SQL Injection (CWE-89)",
        "A SQL query is built from user-controlled input instead of "
        "using a parameterised query. An attacker can change the "
        "query logic, read or modify data.",
        "Use a parameterised query, e.g. cursor.execute("
        "\"SELECT * FROM users WHERE name = %s\", (username,)) "
        "and never interpolate user input into SQL.",
    ),
    "xss": (
        "Cross-Site Scripting (XSS)", "Medium",
        "Reflected / Unsafe Output (CWE-79)",
        "User-controlled input is output as HTML without escaping. "
        "An attacker can inject HTML / JavaScript that runs in a "
        "victim's browser.",
        "Escape output with html.escape(), or use a template engine "
        "with auto-escaping, and never interpolate raw user input into HTML.",
    ),
    "command": (
        "Command Injection", "High", "Command Injection (CWE-78)",
        "User-controlled input is passed to a shell command "
        "(os.system / os.popen / subprocess with a string). "
        "An attacker can inject extra shell commands.",
        "Avoid the shell: use subprocess.run([...], shell=False) "
        "with a list of arguments, and validate / allow-list "
        "user input first.",
    ),
    "path": (
        "Path Traversal", "High", "Path Traversal (CWE-22)",
        "User-controlled input is used as a file path without "
        "validation. An attacker can use '../' to read or "
        "write files outside the intended directory.",
        "Validate the path: use os.path.basename(), resolve "
        "it against a base directory and check the result "
        "starts with that base, or allow-list permitted names.",
    ),
    "ssrf": (
        "Server-Side Request Forgery (SSRF)", "High",
        "Server-Side Request Forgery (CWE-918)",
        "User-controlled input is used as a URL for an "
        "outgoing HTTP request. An attacker can make the "
        "server request internal / cloud-metadata URLs.",
        "Allow-list the destination host / URL prefix, "
        "validate with urllib.parse.urlparse and reject "
        "private IP ranges, and never pass raw user input "
        "as the whole URL.",
    ),
    "deser": (
        "Insecure Deserialization", "High",
        "Insecure Deserialization (CWE-502)",
        "Untrusted data is deserialized with pickle / yaml.load / "
        "marshal / dill, which can execute arbitrary code "
        "during loading.",
        "Use a safe format instead: json.loads() for JSON, "
        "or yaml.safe_load() / yaml.load(..., Loader=SafeLoader) "
        "for YAML. Never unpickle untrusted data.",
    ),
    "code": (
        "Code Injection", "High", "Code Injection (CWE-94)",
        "User-controlled input is passed to eval() / exec(), which "
        "executes it as Python code with the application's privileges.",
        "Never eval/exec user input. Parse data with json.loads() or "
        "ast.literal_eval(), and dispatch on allow-listed names instead "
        "of evaluating expressions.",
    ),
}

_SQL_FUNCS = {"execute", "executemany", "query", "execute_query"}
_SUBPROCESS_FUNCS = {"run", "call", "Popen", "check_output", "check_call"}
_HTTP_METHODS = {"get", "post", "put", "delete", "head", "patch", "request"}
_DESER_MODULES = {"pickle", "marshal", "dill"}


def _shorten_path(path):
    if len(path) <= 10:
        return path
    return path[:3] + ("...",) + path[-4:]


class Taint:
    """Taint of one value.

    ``paths`` maps a flow path (tuple of labels, source first) to
    ``(remaining_kinds, sanitised_kinds)``: the sink kinds the value
    is still dangerous for, and the kinds a sanitiser removed (used
    to suppress the matching rule finding). ``html`` records that
    the value was built as markup (combined with a ``"<...>"``
    constant), which is what makes returning it an XSS sink.
    """

    __slots__ = ("paths", "html")

    def __init__(self, paths=None, html=False):
        self.paths = dict(paths or {})
        self.html = html

    @classmethod
    def source(cls, label):
        return cls({(label,): (ALL_KINDS, frozenset())})

    def is_clean(self):
        return not self.paths

    def active_paths(self, kind):
        return [p for p, (rem, _san) in self.paths.items() if kind in rem]

    def sanitised_paths(self, kind):
        return [p for p, (_rem, san) in self.paths.items() if kind in san]

    def merge(self, other):
        paths = dict(self.paths)
        for path, (rem, san) in other.paths.items():
            if path in paths:
                old_rem, old_san = paths[path]
                paths[path] = (old_rem | rem, old_san | san)
            else:
                paths[path] = (rem, san)
        return Taint(paths, self.html or other.html)

    def extend(self, step):
        """Append a flow step (variable / helper call) to every path."""
        paths = {}
        for path, kinds in self.paths.items():
            new = path if path and path[-1] == step else path + (step,)
            paths[_shorten_path(new)] = kinds
        return Taint(paths, self.html)

    def sanitise(self, kinds):
        """Remove sink kinds via a sanitiser (records the removal)."""
        kinds = frozenset(kinds)
        paths = {}
        for path, (rem, san) in self.paths.items():
            paths[path] = (rem - kinds, san | (rem & kinds))
        return Taint(paths, self.html)

    def guard_clear(self, kinds):
        """Remove sink kinds via a guard check (not recorded)."""
        if kinds is None:  # allow-list: value proven safe entirely
            return Taint({}, self.html)
        kinds = frozenset(kinds)
        paths = {
            path: (rem - kinds, san)
            for path, (rem, san) in self.paths.items()
        }
        return Taint(paths, self.html)


_CLEAN = Taint()


def _merge_all(taints):
    result = _CLEAN
    for t in taints:
        result = result.merge(t)
    return result


class _Env:
    """Variable -> Taint map for one scope, plus reassignment clears."""

    def __init__(self, vars=None, cleared_vars=None):
        self.vars = dict(vars or {})
        self.cleared_vars = set(cleared_vars or ())

    def copy(self):
        return _Env(self.vars, self.cleared_vars)

    def get(self, name):
        return self.vars.get(name, _CLEAN)

    def assign(self, name, taint):
        was_active = any(rem for rem, _ in self.get(name).paths.values())
        now_active = any(rem for rem, _ in taint.paths.values())
        self.vars[name] = taint
        if was_active and not now_active and taint.is_clean():
            # Reassigned to a clean constant: data-flow proof the
            # flow-insensitive rules cannot see.
            self.cleared_vars.add(name)
        elif now_active:
            self.cleared_vars.discard(name)


def _merge_envs(a, b):
    vars = {}
    for name in set(a.vars) | set(b.vars):
        vars[name] = a.get(name).merge(b.get(name))
    cleared = (a.cleared_vars | b.cleared_vars) - {
        name for name, t in vars.items()
        if any(rem for rem, _ in t.paths.values())
    }
    return _Env(vars, cleared)


def _dotted(node):
    """Dotted chain for Name/Attribute nodes, e.g. 'os.path.join'."""
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
        return ".".join(reversed(parts))
    return ""


def _const_text(node):
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.JoinedStr):
        return "".join(
            str(v.value) for v in node.values if isinstance(v, ast.Constant)
        )
    if isinstance(node, ast.BinOp):
        return _const_text(node.left) + _const_text(node.right)
    return ""


def _is_html_text(text):
    return "<" in text and ">" in text


class _Analyzer:
    def __init__(self, tree, source, filename="",
                 external_functions=None, external_modules=None):
        self.tree = tree
        self.source = source
        self.filepath = filename
        self.filename = Path(filename).name if filename else ""
        # Cross-file (v7): imported name -> external summary dict,
        # and module alias -> {function name -> external summary}.
        self.external_functions = external_functions or {}
        self.external_modules = external_modules or {}
        self.findings = {}   # (vuln_type, line) -> Finding, this pass
        self.cleared = set()  # (vuln_type, line) sanitiser-cleared sinks
        self.summaries = {}  # function name -> summary tuple
        self.sink_summaries = {}  # function name -> {(param, kind, line, ...)}
        self.cross_findings = []  # (callee path, Finding) for other files
        self._func_stack = []
        self._returns = []   # stack of return-taint lists, per scope

    # -- entry point ---------------------------------------------------

    def run(self):
        # Iterate so helper summaries are known before callers are
        # analysed, whichever order they are defined in. Only the
        # final pass's findings/cleared set are kept, so a finding
        # produced before a sanitising helper summary was known does
        # not linger.
        for _ in range(4):
            self.findings = {}
            self.cleared = set()
            self.sink_summaries = {}
            self.cross_findings = []
            before = dict(self.summaries)
            self._exec_block(self.tree.body, _Env())
            if self.summaries == before:
                break
        findings = sorted(
            self.findings.values(), key=lambda f: (f.line, f.vuln_type)
        )
        return findings, self.cleared

    def _segment(self, node):
        try:
            return ast.get_source_segment(self.source, node) or ""
        except Exception:
            return ""

    # -- findings -------------------------------------------------------

    def _record_sink(self, kind, node, arg_taint, sink_label, env, arg_node=None):
        vuln_type, severity, title, explanation, fix = _SINK_INFO[kind]
        line = getattr(node, "lineno", 0)
        active = arg_taint.active_paths(kind)
        if active:
            # Cross-file summary: record which parameter of the
            # enclosing function flows to this sink, so callers in
            # other files can be checked against it.
            if self._func_stack:
                entries = self.sink_summaries.setdefault(
                    self._func_stack[-1], set())
                for path in active:
                    if path and path[0].startswith("param "):
                        entries.add((
                            path[0][6:], kind, line,
                            getattr(node, "col_offset", 0),
                            path[1:], sink_label, self._segment(node),
                            self.filepath,
                        ))
            path = max(active, key=len) + (sink_label,)
            taint_path = " -> ".join(_shorten_path(path))
            finding = Finding(
                vuln_type=vuln_type,
                severity=severity,
                line=line,
                col=getattr(node, "col_offset", 0),
                title=title,
                explanation=f"{explanation} (taint: {taint_path})",
                fix=fix,
                code=self._segment(node),
                taint_path=taint_path,
            )
            key = (vuln_type, line)
            old = self.findings.get(key)
            if old is None or len(taint_path) > len(old.taint_path):
                self.findings[key] = finding
            return
        # No active taint: if a sanitiser removed it, or the variable
        # was reassigned clean, tell the merger to drop the matching
        # flow-insensitive rule finding for this sink.
        if arg_taint.sanitised_paths(kind):
            self.cleared.add((vuln_type, line))
        elif isinstance(arg_node, ast.Name) and arg_node.id in env.cleared_vars:
            self.cleared.add((vuln_type, line))

    # -- statements -----------------------------------------------------

    def _exec_block(self, stmts, env):
        for stmt in stmts:
            self._exec_stmt(stmt, env)
        return env

    def _exec_stmt(self, node, env):
        handler = getattr(self, f"_stmt_{type(node).__name__}", None)
        if handler is not None:
            handler(node, env)
            return
        # Fallback: evaluate child expressions, exec child statements.
        for child in ast.iter_child_nodes(node):
            if isinstance(child, ast.expr):
                self._eval(child, env)
            elif isinstance(child, ast.stmt):
                self._exec_stmt(child, env)

    def _assign_target(self, target, taint, env):
        if isinstance(target, ast.Name):
            env.assign(target.id, taint.extend(target.id))
        elif isinstance(target, (ast.Tuple, ast.List)):
            for elt in target.elts:
                self._assign_target(elt, taint, env)
        elif isinstance(target, ast.Starred):
            self._assign_target(target.value, taint, env)
        elif isinstance(target, ast.Attribute):
            dotted = _dotted(target)
            if dotted:
                env.assign(dotted, taint.extend(dotted))
            else:
                self._eval(target.value, env)
        elif isinstance(target, ast.Subscript):
            # d["k"] = tainted taints the container.
            base = target.value
            if isinstance(base, ast.Name):
                env.assign(base.id, env.get(base.id).merge(taint))
            else:
                self._eval(base, env)
            self._eval(target.slice, env)

    def _stmt_Assign(self, node, env):
        taint = self._eval(node.value, env)
        for target in node.targets:
            self._assign_target(target, taint, env)

    def _stmt_AnnAssign(self, node, env):
        if node.value is not None:
            taint = self._eval(node.value, env)
            self._assign_target(node.target, taint, env)

    def _stmt_AugAssign(self, node, env):
        taint = self._eval(node.value, env)
        if isinstance(node.target, ast.Name):
            old = env.get(node.target.id)
            env.assign(node.target.id, old.merge(taint).extend(node.target.id))
        else:
            self._assign_target(node.target, taint, env)

    def _stmt_Delete(self, node, env):
        for target in node.targets:
            if isinstance(target, ast.Name):
                env.assign(target.id, _CLEAN)

    def _stmt_Expr(self, node, env):
        self._eval(node.value, env)

    def _stmt_Return(self, node, env):
        if node.value is None:
            return
        taint = self._eval(node.value, env)
        if taint.html:
            self._record_sink("xss", node, taint, "return (HTML response)",
                              env, arg_node=node.value)
        if self._returns:
            self._returns[-1].append(taint)

    def _stmt_If(self, node, env):
        self._eval(node.test, env)
        true_clears, false_clears = _guard_info(node.test)
        body_env = env.copy()
        _apply_clears(body_env, true_clears)
        self._exec_block(node.body, body_env)
        else_env = env.copy()
        _apply_clears(else_env, false_clears)
        self._exec_block(node.orelse, else_env)

        body_exits = _block_exits(node.body)
        else_exits = _block_exits(node.orelse)
        if body_exits and not else_exits:
            merged = else_env
        elif else_exits and not body_exits:
            merged = body_env
        else:
            merged = _merge_envs(body_env, else_env)
        env.vars, env.cleared_vars = merged.vars, merged.cleared_vars

    def _stmt_Assert(self, node, env):
        self._eval(node.test, env)
        true_clears, _false = _guard_info(node.test)
        _apply_clears(env, true_clears)

    def _loop(self, node, env, target=None, iter_taint=None):
        before = env.copy()
        for _ in range(2):  # second pass catches loop-carried taint
            if target is not None:
                self._assign_target(target, iter_taint, env)
            self._exec_block(node.body, env)
        merged = _merge_envs(before, env)
        env.vars, env.cleared_vars = merged.vars, merged.cleared_vars
        if node.orelse:
            self._exec_block(node.orelse, env)

    def _stmt_For(self, node, env):
        iter_taint = self._eval(node.iter, env)
        self._loop(node, env, node.target, iter_taint)

    _stmt_AsyncFor = _stmt_For

    def _stmt_While(self, node, env):
        self._eval(node.test, env)
        self._loop(node, env)

    def _stmt_With(self, node, env):
        for item in node.items:
            taint = self._eval(item.context_expr, env)
            if item.optional_vars is not None:
                self._assign_target(item.optional_vars, taint, env)
        self._exec_block(node.body, env)

    _stmt_AsyncWith = _stmt_With

    def _stmt_Try(self, node, env):
        branches = []
        body_env = env.copy()
        self._exec_block(node.body, body_env)
        branches.append(body_env)
        for handler in node.handlers:
            handler_env = env.copy()
            if handler.name:
                handler_env.assign(handler.name, _CLEAN)
            self._exec_block(handler.body, handler_env)
            branches.append(handler_env)
        if node.orelse:
            else_env = env.copy()
            self._exec_block(node.orelse, else_env)
            branches.append(else_env)
        merged = branches[0]
        for branch in branches[1:]:
            merged = _merge_envs(merged, branch)
        env.vars, env.cleared_vars = merged.vars, merged.cleared_vars
        if node.finalbody:
            self._exec_block(node.finalbody, env)

    _stmt_TryStar = _stmt_Try

    def _function_scope(self, node, env):
        for decorator in node.decorator_list:
            self._eval(decorator, env)
        for default in list(node.args.defaults) + [
            d for d in node.args.kw_defaults if d is not None
        ]:
            self._eval(default, env)

        scope = env.copy()  # closures capture outer taint
        params = (
            list(node.args.posonlyargs) + list(node.args.args)
            + list(node.args.kwonlyargs)
        )
        if node.args.vararg:
            params.append(node.args.vararg)
        if node.args.kwarg:
            params.append(node.args.kwarg)
        param_names = []
        for i, arg in enumerate(params):
            param_names.append(arg.arg)
            if i == 0 and arg.arg in {"self", "cls"}:
                scope.assign(arg.arg, _CLEAN)
            else:
                scope.assign(arg.arg, Taint.source(f"param {arg.arg}"))

        self._returns.append([])
        self._func_stack.append(node.name)
        self._exec_block(node.body, scope)
        self._func_stack.pop()
        returns = self._returns.pop()
        return_taint = _merge_all(returns)
        self.summaries[node.name] = _summarise(param_names, return_taint)
        env.assign(node.name, _CLEAN)

    def _stmt_FunctionDef(self, node, env):
        self._function_scope(node, env)

    _stmt_AsyncFunctionDef = _stmt_FunctionDef

    def _stmt_ClassDef(self, node, env):
        for decorator in node.decorator_list:
            self._eval(decorator, env)
        for base in node.bases:
            self._eval(base, env)
        class_env = env.copy()
        self._exec_block(node.body, class_env)
        env.assign(node.name, _CLEAN)

    def _stmt_Import(self, node, env):
        for alias in node.names:
            env.assign((alias.asname or alias.name).split(".")[0], _CLEAN)

    def _stmt_ImportFrom(self, node, env):
        for alias in node.names:
            env.assign(alias.asname or alias.name, _CLEAN)

    def _stmt_Match(self, node, env):
        subject = self._eval(node.subject, env)
        branches = [env.copy()]
        for case in node.cases:
            case_env = env.copy()
            for name in _pattern_names(case.pattern):
                case_env.assign(name, subject.extend(name))
            if case.guard is not None:
                self._eval(case.guard, case_env)
            self._exec_block(case.body, case_env)
            branches.append(case_env)
        merged = branches[0]
        for branch in branches[1:]:
            merged = _merge_envs(merged, branch)
        env.vars, env.cleared_vars = merged.vars, merged.cleared_vars

    # -- expressions ------------------------------------------------------

    def _eval(self, node, env):
        handler = getattr(self, f"_expr_{type(node).__name__}", None)
        if handler is not None:
            return handler(node, env)
        # Fallback: merge taint of child expressions.
        return _merge_all(
            self._eval(child, env)
            for child in ast.iter_child_nodes(node)
            if isinstance(child, ast.expr)
        )

    def _expr_Constant(self, node, env):
        return _CLEAN

    def _expr_Name(self, node, env):
        return env.get(node.id)

    def _expr_Attribute(self, node, env):
        dotted = _dotted(node)
        parts = dotted.split(".") if dotted else []
        if parts and (parts[0] == "request" or "request" in parts[1:]):
            return Taint.source(dotted)
        if dotted in {"sys.argv", "os.environ", "environ"}:
            return Taint.source(dotted)
        if dotted and dotted in env.vars:
            return env.get(dotted)
        return self._eval(node.value, env)

    def _expr_Subscript(self, node, env):
        base = self._eval(node.value, env)
        self._eval(node.slice, env)
        return base

    def _expr_JoinedStr(self, node, env):
        taint = _merge_all(
            self._eval(v.value, env)
            for v in node.values
            if isinstance(v, ast.FormattedValue)
        )
        if _is_html_text(_const_text(node)):
            taint = Taint(taint.paths, html=True)
        return taint

    def _expr_BinOp(self, node, env):
        taint = self._eval(node.left, env).merge(self._eval(node.right, env))
        if _is_html_text(_const_text(node)):
            taint = Taint(taint.paths, html=True)
        return taint

    def _expr_BoolOp(self, node, env):
        return _merge_all(self._eval(v, env) for v in node.values)

    def _expr_IfExp(self, node, env):
        self._eval(node.test, env)
        return self._eval(node.body, env).merge(self._eval(node.orelse, env))

    def _expr_UnaryOp(self, node, env):
        taint = self._eval(node.operand, env)
        if isinstance(node.op, ast.Not):
            return _CLEAN
        return taint

    def _expr_Compare(self, node, env):
        self._eval(node.left, env)
        for comparator in node.comparators:
            self._eval(comparator, env)
        return _CLEAN

    def _container(self, node, env):
        return _merge_all(self._eval(elt, env) for elt in node.elts)

    _expr_List = _container
    _expr_Tuple = _container
    _expr_Set = _container

    def _expr_Dict(self, node, env):
        taints = [self._eval(k, env) for k in node.keys if k is not None]
        taints += [self._eval(v, env) for v in node.values]
        return _merge_all(taints)

    def _expr_Starred(self, node, env):
        return self._eval(node.value, env)

    def _expr_Await(self, node, env):
        return self._eval(node.value, env)

    def _expr_NamedExpr(self, node, env):
        taint = self._eval(node.value, env)
        self._assign_target(node.target, taint, env)
        return taint

    def _expr_Lambda(self, node, env):
        scope = env.copy()
        params = list(node.args.posonlyargs) + list(node.args.args) + list(node.args.kwonlyargs)
        for arg in params:
            scope.assign(arg.arg, Taint.source(f"param {arg.arg}"))
        self._eval(node.body, scope)  # sink check inside the body
        return _CLEAN

    def _comprehension(self, node, env, elt_nodes):
        scope = env.copy()
        for gen in node.generators:
            iter_taint = self._eval(gen.iter, scope)
            self._assign_target(gen.target, iter_taint, scope)
            for cond in gen.ifs:
                self._eval(cond, scope)
        return _merge_all(self._eval(elt, scope) for elt in elt_nodes)

    def _expr_ListComp(self, node, env):
        return self._comprehension(node, env, [node.elt])

    _expr_SetComp = _expr_ListComp
    _expr_GeneratorExp = _expr_ListComp

    def _expr_DictComp(self, node, env):
        return self._comprehension(node, env, [node.key, node.value])

    # -- calls: sources, sanitisers, summaries, sinks ---------------------

    def _expr_Call(self, node, env):
        dotted = _dotted(node.func)
        parts = dotted.split(".") if dotted else []
        name = parts[-1] if parts else ""
        root = parts[0] if parts else ""

        func_taint = _CLEAN
        if isinstance(node.func, ast.Attribute):
            func_taint = self._eval(node.func.value, env)
        arg_taints = [self._eval(arg, env) for arg in node.args]
        kw_taints = {kw.arg: self._eval(kw.value, env) for kw in node.keywords}
        all_args = _merge_all(arg_taints + list(kw_taints.values()))

        # Sources.
        if name == "input" and not parts[1:]:
            return Taint.source("input()")
        if dotted in {"os.getenv", "getenv", "os.environ.get", "environ.get"}:
            return Taint.source(dotted + "()")
        if parts and (root == "request" or "request" in parts[1:]):
            return Taint.source(dotted + "()")

        # Sanitisers (checked before sinks: e.g. Path(basename(x))).
        sanitised = _sanitise_call(dotted, name, all_args.merge(func_taint))
        if sanitised is not None:
            return sanitised

        # Sinks.
        self._check_sink(node, dotted, parts, name, root,
                         arg_taints, kw_taints, env)

        # Cross-file callee (v7): imported function summary.
        external = self._resolve_external(parts, name)
        if external is not None:
            return self._apply_external(
                external, arg_taints, kw_taints)

        # Intra-file helper: apply its return summary.
        if name in self.summaries and (len(parts) == 1 or root in {"self", "cls"}):
            summary = self.summaries[name]
            call_args = arg_taints
            if root in {"self", "cls"} and summary[0] \
                    and summary[0][0] in {"self", "cls"}:
                call_args = [_CLEAN] + arg_taints  # implicit self/cls
            return _apply_summary(summary, call_args, kw_taints, name)

        # Generic call: taint propagates from object + arguments
        # (str(), .strip(), .format(), .join(), json.loads(), ...).
        result = func_taint.merge(all_args)
        # Markup-ness only survives string operations, not arbitrary
        # calls: Finding(code=f"<{name}>") is not an HTML response.
        if name not in {"format", "format_map", "join", "strip", "lstrip",
                        "rstrip", "lower", "upper", "title", "capitalize",
                        "replace", "encode", "decode", "str"}:
            result = Taint(result.paths, html=False)
        if name in {"format", "format_map"} and isinstance(node.func, ast.Attribute):
            if _is_html_text(_const_text(node.func.value)):
                result = Taint(result.paths, html=True)
        if name == "join" and node.args and isinstance(node.func, ast.Attribute):
            if _is_html_text(_const_text(node.func.value)):
                result = Taint(result.paths, html=True)
        return result

    def _check_sink(self, node, dotted, parts, name, root,
                    arg_taints, kw_taints, env):
        if not arg_taints:
            return
        arg, arg_node = arg_taints[0], node.args[0]
        label = dotted or name

        if name in _SQL_FUNCS and len(parts) >= 1 and root != "os":
            # Parameterised query: execute("... %s ...", (params,))
            if len(node.args) < 2 and "params" not in kw_taints \
                    and "parameters" not in kw_taints:
                self._record_sink("sql", node, arg, label, env, arg_node)
            return
        if dotted in {"os.system", "os.popen"}:
            self._record_sink("command", node, arg, label, env, arg_node)
            return
        if root == "subprocess" and name in _SUBPROCESS_FUNCS:
            shell = any(
                kw.arg == "shell" and isinstance(kw.value, ast.Constant)
                and kw.value.value is True
                for kw in node.keywords
            )
            if isinstance(arg_node, (ast.List, ast.Tuple)):
                if shell:  # list + shell=True still goes through a shell
                    self._record_sink("command", node, arg, label, env, arg_node)
            else:
                self._record_sink("command", node, arg, label, env, arg_node)
            return
        if dotted in {"open", "io.open", "os.open", "Path", "pathlib.Path"}:
            self._record_sink("path", node, arg, label, env, arg_node)
            return
        if (root in {"requests", "httpx"} and name in _HTTP_METHODS) \
                or name in {"urlopen", "Request"}:
            self._record_sink("ssrf", node, arg, label, env, arg_node)
            return
        if root in _DESER_MODULES and name in {"loads", "load"}:
            self._record_sink("deser", node, arg, label, env, arg_node)
            return
        if root == "yaml" and name in {"load", "unsafe_load"}:
            loader = ""
            for kw in node.keywords:
                if kw.arg == "Loader":
                    loader = self._segment(kw.value)
            if "SafeLoader" not in loader:
                self._record_sink("deser", node, arg, label, env, arg_node)
            return
        if dotted in {"eval", "exec"}:
            self._record_sink("code", node, arg, label, env, arg_node)
            return
        if name in {"Response", "Markup", "render_template_string"}:
            if arg.html or name == "render_template_string":
                self._record_sink("xss", node, arg, label, env, arg_node)
            return
        if name in {"write", "print"} and arg.html:
            self._record_sink("xss", node, arg, label, env, arg_node)

    # -- cross-file callees (v7) ----------------------------------------

    def _resolve_external(self, parts, name):
        """External summary for an imported call, or None."""
        if len(parts) == 1:
            return self.external_functions.get(name)
        # module.func() / pkg.module.func(): longest module prefix.
        for cut in range(len(parts) - 1, 0, -1):
            module = self.external_modules.get(".".join(parts[:cut]))
            if module is not None:
                return module.get(".".join(parts[cut:]))
        return None

    def _apply_external(self, external, arg_taints, kw_taints):
        """Check a cross-file call against the callee's summaries.

        Parameters flowing to a sink inside the callee produce a
        finding located in the callee's file with a taint path that
        crosses both files; the return value follows the callee's
        return summary (so a sanitising helper clears taint and a
        source-reading helper introduces it).
        """
        params = external["params"]
        label = f"{external['module']}.{external['func']}" \
            if external["module"] else external["func"]
        callee_file = Path(external["path"]).name  # default; per-sink below
        for param, kind, line, col, rest, sink_label, code, target in \
                sorted(external["sinks"]):
            if param in kw_taints:
                actual = kw_taints[param]
            elif param in params:
                index = params.index(param)
                actual = arg_taints[index] if index < len(arg_taints) \
                    else _CLEAN
            else:
                continue
            active = actual.active_paths(kind)
            if not active:
                continue
            # Two-hop chains: if the tainted argument is a parameter
            # of the enclosing function, that function inherits a
            # param->sink summary pointing at the same sink.
            call_step = f"{self.filename}: {label}()" \
                if self.filename else f"{label}()"
            if self._func_stack:
                entries = self.sink_summaries.setdefault(
                    self._func_stack[-1], set())
                for path in active:
                    if path and path[0].startswith("param "):
                        entries.add((
                            path[0][6:], kind, line, col,
                            path[1:] + (call_step,) + rest,
                            sink_label, code, target,
                        ))
            vuln_type, severity, title, explanation, fix = \
                _SINK_INFO[kind]
            path = max(active, key=len) + (call_step,) + rest \
                + (f"{Path(target).name}: {sink_label}",)
            taint_path = " -> ".join(_shorten_path(path))
            finding = Finding(
                vuln_type=vuln_type,
                severity=severity,
                line=line,
                col=col,
                title=title,
                explanation=f"{explanation} (taint: {taint_path})",
                fix=fix,
                code=code,
                taint_path=taint_path,
            )
            entry = (target, finding)
            if entry not in self.cross_findings:
                self.cross_findings.append(entry)
        return _apply_summary(
            (params, external["entries"]), arg_taints, kw_taints, label)


def _sanitise_call(dotted, name, taint):
    """Return sanitised taint if this call is a known sanitiser."""
    if dotted in {"int", "float", "bool", "len"}:
        return taint.sanitise(ALL_KINDS)
    if name in {"escape", "html_escape"} or dotted in {
        "html.escape", "markupsafe.escape", "bleach.clean",
    }:
        return taint.sanitise({"xss"})
    if dotted == "shlex.quote":
        return taint.sanitise({"command"})
    if name == "basename":
        return taint.sanitise({"path"})
    if dotted in {"urllib.parse.quote", "urllib.parse.quote_plus",
                  "parse.quote", "parse.quote_plus"}:
        return taint.sanitise({"ssrf", "path", "xss"})
    if name in {"quote", "quote_plus"}:
        # Bare quote(): shlex or urllib, unknown which; both make
        # the value safe for shell/URL/path/HTML contexts.
        return taint.sanitise({"command", "ssrf", "path", "xss"})
    if name in {"hexdigest", "digest"}:
        return taint.sanitise(ALL_KINDS)
    return None


def _summarise(param_names, return_taint):
    """Function summary: how return taint depends on params/sources.

    Returns a hashable tuple of ``(origin, rest_path, remaining,
    sanitised, html)`` where ``origin`` is a parameter name, or
    ``None`` when the path starts at a source inside the function.
    """
    entries = []
    for path, (rem, san) in sorted(return_taint.paths.items()):
        if path and path[0].startswith("param ") \
                and path[0][6:] in param_names:
            entries.append((path[0][6:], path[1:], rem, san, return_taint.html))
        else:
            entries.append((None, path, rem, san, return_taint.html))
    # Parameter order matters for positional application.
    return (tuple(param_names), tuple(entries))


def _apply_summary(summary, arg_taints, kw_taints, func_name):
    param_names, entries = summary
    result = _CLEAN
    for origin, rest, rem, san, html in entries:
        if origin is None:
            path = rest + (f"{func_name}()",)
            result = result.merge(Taint({path: (rem, san)}, html))
            continue
        if origin in kw_taints:
            actual = kw_taints[origin]
        elif origin in param_names:
            index = param_names.index(origin)
            actual = arg_taints[index] if index < len(arg_taints) else _CLEAN
        else:
            actual = _CLEAN
        for path, (a_rem, a_san) in actual.paths.items():
            new_path = path + rest + (f"{func_name}()",)
            # Kinds must survive both the caller's flow and the
            # helper's internal flow to stay dangerous.
            result = result.merge(Taint(
                {_shorten_path(new_path): (rem & a_rem, san | a_san)}, html
            ))
    return result


def _block_exits(stmts):
    return any(isinstance(s, (ast.Raise, ast.Return)) for s in stmts)


def _pattern_names(pattern):
    names = []
    for child in ast.walk(pattern):
        name = getattr(child, "name", None) or getattr(child, "rest", None)
        if isinstance(name, str):
            names.append(name)
    return names


def _apply_clears(env, clears):
    for var, kinds in clears:
        if var in env.vars:
            env.vars[var] = env.vars[var].guard_clear(kinds)


def _allowlist_like(node):
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        return all(isinstance(e, ast.Constant) for e in node.elts)
    if isinstance(node, ast.Dict):
        return all(isinstance(k, ast.Constant) for k in node.keys if k)
    if isinstance(node, ast.Name):
        upper = node.id.upper()
        return node.id.isupper() or any(
            word in upper for word in ("ALLOW", "TRUSTED", "VALID", "PERMIT")
        )
    return False


def _var_name(node):
    if isinstance(node, ast.Name):
        return node.id
    return _dotted(node) or None


def _guard_info(test):
    """(true_clears, false_clears) for a guard test.

    Each is a list of ``(variable, kinds)``; ``kinds=None`` clears
    every sink kind (allow-list proof).
    """
    if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
        true_clears, false_clears = _guard_info(test.operand)
        return false_clears, true_clears
    if isinstance(test, ast.BoolOp):
        infos = [_guard_info(v) for v in test.values]
        if isinstance(test.op, ast.And):
            true_clears = [c for t, _f in infos for c in t]
            false_clears = _intersect_clears([f for _t, f in infos])
        else:  # Or
            true_clears = _intersect_clears([t for t, _f in infos])
            false_clears = [c for _t, f in infos for c in f]
        return true_clears, false_clears
    if isinstance(test, ast.Compare) and len(test.ops) == 1:
        op = test.ops[0]
        left, right = test.left, test.comparators[0]
        # x in ALLOWLIST / x not in ALLOWLIST
        var = _var_name(left)
        if var and _allowlist_like(right):
            if isinstance(op, ast.In):
                return [(var, None)], []
            if isinstance(op, ast.NotIn):
                return [], [(var, None)]
        # ".." in x / ".." not in x
        var = _var_name(right)
        if var and isinstance(left, ast.Constant) and left.value == "..":
            if isinstance(op, ast.In):
                return [], [(var, {"path"})]
            if isinstance(op, ast.NotIn):
                return [(var, {"path"})], []
        # x == "constant" / x != "constant"
        var = _var_name(left)
        if var and isinstance(right, ast.Constant):
            if isinstance(op, ast.Eq):
                return [(var, None)], []
            if isinstance(op, ast.NotEq):
                return [], [(var, None)]
        return [], []
    if isinstance(test, ast.Call):
        dotted = _dotted(test.func)
        name = dotted.rsplit(".", 1)[-1] if dotted else ""
        if name == "startswith" and test.args \
                and isinstance(test.args[0], ast.Constant) \
                and isinstance(test.args[0].value, str):
            var = _var_name(test.func.value) if isinstance(
                test.func, ast.Attribute) else None
            prefix = test.args[0].value
            if var and prefix.startswith(("http://", "https://")):
                return [(var, {"ssrf"})], []
            if var and prefix in {"/", "..", "../"}:
                return [], [(var, {"path"})]
        if name in {"is_relative_to", "commonpath"}:
            # Path(x).resolve().is_relative_to(BASE): clear names in
            # the receiver expression for path sinks.
            receiver = test.func.value if isinstance(test.func, ast.Attribute) else test
            names = [
                n.id for n in ast.walk(receiver) if isinstance(n, ast.Name)
            ]
            return [(n, {"path"}) for n in names], []
    return [], []


def _intersect_clears(clear_lists):
    if not clear_lists:
        return []
    common = set(clear_lists[0])
    for clears in clear_lists[1:]:
        common &= set(clears)
    return list(common)


def analyze_taint(tree, source):
    """Run taint analysis on a parsed module.

    Returns ``(findings, cleared)`` where ``cleared`` is a set of
    ``(vuln_type, line)`` sinks whose taint a sanitiser removed.
    """
    return _Analyzer(tree, source).run()


# -- cross-file project analysis (v7) ------------------------------------


def _module_name(path, root):
    """Dotted module name for a file under the scanned root."""
    try:
        rel = Path(path).relative_to(root)
    except ValueError:
        rel = Path(Path(path).name)
    parts = list(rel.with_suffix("").parts)
    if parts and parts[-1] == "__init__":
        parts.pop()
    return ".".join(parts)


def analyze_project(sources, root):
    """Cross-file taint analysis over a scanned directory.

    ``sources`` maps file path -> source text; ``root`` is the
    scanned directory used to derive module names. Returns a dict
    path -> ``(findings, cleared)`` like :func:`analyze_taint`, or
    ``None`` for a file that does not parse (the caller applies the
    regex fallback). Findings include flows that cross files: a
    tainted argument passed to an imported function whose parameter
    reaches a sink is reported at the sink, in the callee's file,
    with a taint path naming both files; imported helpers' return
    summaries apply at call sites.

    Resolution is deliberately pragmatic: ``import db``,
    ``from db import find_user``, ``from pkg import db``,
    ``from pkg.db import find_user`` and relative imports resolve
    against files in the tree (unique basename / suffix matches
    included). Dynamic dispatch, cross-file class instantiation
    and third-party libraries are not followed.
    """
    root = Path(root)
    trees = {}
    modules = {}       # dotted name -> path
    basenames = {}     # last component -> path, only when unique
    for path, source in sources.items():
        try:
            trees[path] = ast.parse(source, filename=path)
        except SyntaxError:
            trees[path] = None
        dotted = _module_name(path, root)
        if dotted:
            modules[dotted] = path
            last = dotted.rsplit(".", 1)[-1]
            basenames[last] = path if last not in basenames else None

    def resolve_module(dotted):
        if not dotted:
            return None
        if dotted in modules:
            return modules[dotted]
        suffix = [p for name, p in modules.items()
                  if name.endswith("." + dotted)]
        if len(suffix) == 1:
            return suffix[0]
        return basenames.get(dotted.rsplit(".", 1)[-1])

    # summaries_by_path[path][func] = external summary dict
    summaries_by_path = {path: {} for path in sources}
    results = {}
    for _round in range(4):
        cross = {path: [] for path in sources}
        new_summaries = {}
        for path, source in sources.items():
            tree = trees[path]
            if tree is None:
                results[path] = None
                new_summaries[path] = {}
                continue
            ext_funcs, ext_modules = _external_maps(
                tree, path, root, resolve_module, summaries_by_path)
            analyzer = _Analyzer(
                tree, source, filename=path,
                external_functions=ext_funcs,
                external_modules=ext_modules)
            findings, cleared = analyzer.run()
            results[path] = (findings, cleared)
            for target, finding in analyzer.cross_findings:
                cross[target].append(finding)
            module = _module_name(path, root)
            funcs = {}
            for func, (params, entries) in analyzer.summaries.items():
                funcs[func] = {
                    "params": params,
                    "entries": entries,
                    "sinks": frozenset(
                        analyzer.sink_summaries.get(func, ())),
                    "module": module,
                    "func": func,
                    "path": path,
                }
            new_summaries[path] = funcs
        # Merge cross-file findings into the callee file's results,
        # preferring the longest (most complete) taint path per sink.
        for path, extra in cross.items():
            if not extra or results.get(path) is None:
                continue
            findings, cleared = results[path]
            by_key = {(f.vuln_type, f.line): f for f in findings}
            for finding in extra:
                key = (finding.vuln_type, finding.line)
                old = by_key.get(key)
                if old is None or len(finding.taint_path) > \
                        len(old.taint_path):
                    by_key[key] = finding
            results[path] = (
                sorted(by_key.values(),
                       key=lambda f: (f.line, f.vuln_type)),
                cleared,
            )
        if new_summaries == summaries_by_path:
            break
        summaries_by_path = new_summaries
    return results


def _external_maps(tree, path, root, resolve_module, summaries_by_path):
    """Imported-name -> summary maps for one file."""
    ext_funcs = {}
    ext_modules = {}
    module = _module_name(path, root)
    if Path(path).name == "__init__.py":
        package = module.split(".") if module else []
    else:
        package = module.split(".")[:-1] if module else []

    def module_funcs(dotted):
        target = resolve_module(dotted)
        if target is None or target == path:
            return None
        return summaries_by_path.get(target, {})

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                funcs = module_funcs(alias.name)
                if funcs is None:
                    continue
                if alias.asname:
                    ext_modules[alias.asname] = funcs
                else:
                    ext_modules[alias.name] = funcs
                    head = alias.name.split(".")[0]
                    head_funcs = module_funcs(head)
                    if head_funcs is not None:
                        ext_modules.setdefault(head, head_funcs)
        elif isinstance(node, ast.ImportFrom):
            base = []
            if node.level:
                keep = len(package) - (node.level - 1)
                base = package[:keep] if keep > 0 else []
            dotted = ".".join(base + ([node.module] if node.module
                                       else []))
            funcs = module_funcs(dotted)
            for alias in node.names:
                if alias.name == "*":
                    if funcs:
                        ext_funcs.update(funcs)
                    continue
                if funcs and alias.name in funcs:
                    ext_funcs[alias.asname or alias.name] = \
                        funcs[alias.name]
                    continue
                sub = module_funcs(
                    f"{dotted}.{alias.name}" if dotted else alias.name)
                if sub is not None:
                    ext_modules[alias.asname or alias.name] = sub
    return ext_funcs, ext_modules


# -- regex fallback for unparseable files --------------------------------

_FALLBACK_SINKS = [
    ("sql", re.compile(r"\.(execute|executemany)\s*\("), "cursor.execute"),
    ("command", re.compile(r"\bos\.(system|popen)\s*\(|subprocess\.\w+\(.*shell\s*=\s*True"), "os.system"),
    ("path", re.compile(r"\bopen\s*\("), "open"),
    ("ssrf", re.compile(r"\brequests\.\w+\s*\(|urlopen\s*\("), "requests.get"),
    ("code", re.compile(r"\b(eval|exec)\s*\("), "eval"),
    ("deser", re.compile(r"\bpickle\.loads?\s*\(|yaml\.load\s*\("), "pickle.loads"),
]
_FALLBACK_TAINT = re.compile(
    r"f['\"]|\+\s*\w|%\s*\(|\.format\s*\(|input\s*\(|request\.|"
    r"sys\.argv|os\.environ|getenv\s*\("
)
_FALLBACK_SANITISER = re.compile(
    r"html\.escape|shlex\.quote|basename|int\s*\(|float\s*\("
)


def regex_fallback_findings(source):
    """Line-based scan for files ast cannot parse.

    Conservative: a line must contain both a sink call and an
    interpolation/source marker, and no obvious sanitiser.
    """
    findings = []
    for lineno, line in enumerate(source.splitlines(), start=1):
        if _FALLBACK_SANITISER.search(line):
            continue
        if not _FALLBACK_TAINT.search(line):
            continue
        for kind, pattern, label in _FALLBACK_SINKS:
            if not pattern.search(line):
                continue
            if kind == "sql" and re.search(r"['\"]\s*,\s*\(", line):
                continue  # parameterised query
            vuln_type, severity, title, explanation, fix = _SINK_INFO[kind]
            findings.append(Finding(
                vuln_type=vuln_type,
                severity=severity,
                line=lineno,
                col=0,
                title=title,
                explanation=(
                    f"{explanation} (taint: regex fallback — file could "
                    f"not be parsed, sink {label} on a line with "
                    "interpolation / user input)"
                ),
                fix=fix,
                code=line.strip(),
                taint_path=f"regex fallback -> {label}",
            ))
            break
    return findings
