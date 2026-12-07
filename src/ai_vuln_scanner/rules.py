"""Heuristic detectors (v1-v3 rules).

Fast, explainable static rules (AST + simple name-based taint
tracking; see taint.py for the v4 flow-sensitive analysis).
No network, no API key, no model is required.

Design note: function parameters are treated as user-controlled input
here. That is intentionally conservative for a learning / demo scanner
and is documented in the README. A future LLM triage step
(see llm.py) can reduce false positives by checking whether a
parameter is really user-controlled in context.
"""

from __future__ import annotations

import ast
import re

SQL_KEYWORDS = ("SELECT", "INSERT", "UPDATE", "DELETE", "DROP", "WHERE")
SQL_EXEC_FUNCS = {"execute", "executemany", "query", "execute_query"}
OUTPUT_FUNCS = {"print", "write", "render_template_string", "Response"}
COMMAND_FUNCS = {"system", "popen"}

# Functions that neutralise the relevant risk when they wrap input.
ESCAPE_FUNCS = {"escape", "html_escape"}


class Finding:
    """One scanner finding."""

    def __init__(self, vuln_type, severity, line, col, title, explanation, fix, code="", triage_note="", taint_path=""):
        self.vuln_type = vuln_type
        self.severity = severity
        self.line = line
        self.col = col
        self.title = title
        self.explanation = explanation
        self.fix = fix
        self.code = code
        # Set by LLM/local triage when a finding was kept but changed
        # (e.g. downgraded) or confirmed. Empty when triage did nothing.
        self.triage_note = triage_note
        # Set by the v4 AST taint analysis (taint.py) when it can
        # trace user input to this sink, e.g.
        # "param username -> query -> cursor.execute".
        self.taint_path = taint_path

    def to_dict(self):
        d = {
            "type": self.vuln_type,
            "severity": self.severity,
            "line": self.line,
            "column": self.col,
            "title": self.title,
            "explanation": self.explanation,
            "fix": self.fix,
            "code": self.code,
        }
        if self.triage_note:
            d["triage_note"] = self.triage_note
        if self.taint_path:
            d["taint_path"] = self.taint_path
        return d


def _source_segment(tree, node):
    try:
        return ast.get_source_segment(tree._source, node) or ""
    except Exception:
        return ""


def _contains_sql_keyword(text):
    upper = text.upper()
    return any(k in upper for k in SQL_KEYWORDS)


def _node_text(node):
    """Best-effort literal text of a node, for SQL-keyword checks."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.JoinedStr):
        parts = []
        for v in node.values:
            if isinstance(v, ast.Constant):
                parts.append(str(v.value))
            elif isinstance(v, ast.FormattedValue):
                parts.append("{...}")
        return "".join(parts)
    if isinstance(node, ast.BinOp):
        return _node_text(node.left) + _node_text(node.right)
    return ""


def _mentions_name(node, names):
    """True if the node references any name in ``names``."""
    for child in ast.walk(node):
        if isinstance(child, ast.Name) and child.id in names:
            return True
    return False


def _is_tainted_expr(node, tainted):
    """True if an expression is built from tainted data."""
    if isinstance(node, ast.Name):
        return node.id in tainted
    if isinstance(node, ast.JoinedStr):
        return any(
            isinstance(v, ast.FormattedValue) and _is_tainted_expr(v.value, tainted)
            for v in node.values
        )
    if isinstance(node, ast.BinOp):
        return _is_tainted_expr(node.left, tainted) or _is_tainted_expr(node.right, tainted)
    if isinstance(node, ast.Call):
        # "x".format(tainted) / "%s" % tainted
        if _mentions_name(node, tainted):
            return True
        return any(_is_tainted_expr(a, tainted) for a in node.args)
    if isinstance(node, ast.Subscript):
        return _is_tainted_expr(node.value, tainted)
    return False


def _is_escaped(node):
    """True if input is wrapped in an escaping call, e.g. html.escape(x)."""
    if isinstance(node, ast.Call):
        func = node.func
        name = ""
        if isinstance(func, ast.Attribute):
            name = func.attr
        elif isinstance(func, ast.Name):
            name = func.id
        if name in ESCAPE_FUNCS:
            return True
    return False


def _call_name(node):
    func = node.func
    if isinstance(func, ast.Name):
        return func.id
    if isinstance(func, ast.Attribute):
        return func.attr
    return ""


def collect_tainted(tree):
    """Collect names that are (conservatively) user-controlled.

    - Function parameters
    - Assignments from input(), request.*, sys.argv, os.environ
    - Assignments built from an already-tainted name
    """
    tainted = set()

    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for arg in node.args.args + node.args.kwonlyargs:
                tainted.add(arg.arg)
            if node.args.vararg:
                tainted.add(node.args.vararg.arg)

    # Repeat until fixpoint: taint propagates through assignments.
    changed = True
    while changed:
        changed = False
        for node in ast.walk(tree):
            if isinstance(node, ast.Assign):
                targets = [t.id for t in node.targets if isinstance(t, ast.Name)]
                if not targets:
                    continue
                value = node.value
                is_source = False
                if isinstance(value, ast.Call):
                    src = _call_name(value)
                    if src in {"input", "get", "getattr"}:
                        is_source = True
                    # request.args.get(...), request.form[...], sys.argv
                    seg = _source_segment(tree, value)
                    if "request." in seg or "sys.argv" in seg or "os.environ" in seg:
                        is_source = True
                if is_source or _is_tainted_expr(value, tainted):
                    for t in targets:
                        if t not in tainted:
                            tainted.add(t)
                            changed = True
    return tainted


def collect_sql_vars(tree, tainted):
    """Variables holding a SQL string built from tainted data."""
    sql_vars = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if not isinstance(target, ast.Name):
                    continue
                value = node.value
                text = _node_text(value)
                built_from_taint = _is_tainted_expr(value, tainted)
                if _contains_sql_keyword(text) and (
                    built_from_taint
                    or isinstance(value, (ast.JoinedStr, ast.BinOp))
                    or (isinstance(value, ast.Call) and _mentions_name(value, tainted))
                ):
                    sql_vars[target.id] = node.lineno
    return sql_vars


def detect_sql_injection(tree, tainted, sql_vars):
    findings = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        if _call_name(node) not in SQL_EXEC_FUNCS:
            continue
        if not node.args:
            continue
        arg = node.args[0]
        # Parameterised query: execute("... %s ...", (params,)) -> safe.
        if len(node.args) >= 2:
            continue
        is_sql = False
        reason = ""
        if isinstance(arg, ast.Name) and arg.id in sql_vars:
            is_sql = True
            reason = f"variable '{arg.id}' holds a SQL string built from user input"
        elif isinstance(arg, ast.Name) and arg.id in tainted:
            is_sql = True
            reason = f"variable '{arg.id}' is user-controlled"
        elif _is_tainted_expr(arg, tainted) and _contains_sql_keyword(_node_text(arg)):
            is_sql = True
            reason = "SQL string is built directly from user input"
        elif isinstance(arg, (ast.JoinedStr, ast.BinOp)) and _contains_sql_keyword(_node_text(arg)):
            is_sql = True
            reason = "SQL string is built with string interpolation / concatenation"
        if is_sql:
            findings.append(
                Finding(
                    vuln_type="SQL Injection",
                    severity="High",
                    line=getattr(node, "lineno", 0),
                    col=getattr(node, "col_offset", 0),
                    title="SQL Injection (CWE-89)",
                    explanation=(
                        "A SQL query is built from user-controlled input instead of "
                        f"using a parameterised query. {reason}. An attacker can "
                        "change the query logic, read or modify data."
                    ),
                    fix="Use a parameterised query, e.g. cursor.execute("
                    "\"SELECT * FROM users WHERE name = %s\", (username,)) "
                    "and never interpolate user input into SQL.",
                    code=_source_segment(tree, node),
                )
            )
    return findings


def _has_unescaped_taint(node, tainted):
    """True if tainted data reaches output without an escaping call."""
    if _is_escaped(node):
        return False
    if isinstance(node, ast.JoinedStr):
        return any(
            isinstance(v, ast.FormattedValue)
            and _is_tainted_expr(v.value, tainted)
            and not _is_escaped(v.value)
            for v in node.values
        )
    if isinstance(node, ast.BinOp):
        return _has_unescaped_taint(node.left, tainted) or _has_unescaped_taint(
            node.right, tainted
        )
    return _is_tainted_expr(node, tainted)


def detect_xss(tree, tainted):
    findings = []
    for node in ast.walk(tree):
        # return f"<h1>{name}</h1>" / return "<p>" + name + "</p>"
        if isinstance(node, ast.Return) and node.value is not None:
            value = node.value
            if _has_unescaped_taint(value, tainted) and isinstance(
                value, (ast.JoinedStr, ast.BinOp)
            ):
                findings.append(_xss_finding(tree, node, value))
            continue

        if not isinstance(node, ast.Call):
            continue
        name = _call_name(node)
        if name not in OUTPUT_FUNCS:
            continue
        if not node.args:
            continue
        arg = node.args[0]
        if _has_unescaped_taint(arg, tainted) and isinstance(arg, (ast.JoinedStr, ast.BinOp)):
            findings.append(_xss_finding(tree, node, arg))
    return findings


def _xss_finding(tree, node, value):
    return Finding(
        vuln_type="Cross-Site Scripting (XSS)",
        severity="Medium",
        line=getattr(node, "lineno", 0),
        col=getattr(node, "col_offset", 0),
        title="Reflected / Unsafe Output (CWE-79)",
        explanation=(
            "User-controlled input is output as HTML without escaping. "
            "An attacker can inject HTML / JavaScript that runs in a "
            "victim's browser."
        ),
        fix="Escape output with html.escape(), or use a template engine "
        "with auto-escaping, and never interpolate raw user input into HTML.",
        code=_source_segment(tree, node),
    )


def detect_command_injection(tree, tainted):
    findings = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        name = _call_name(node)
        is_subprocess = False
        if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name):
            if func.value.id == "subprocess" and name in {"run", "call", "Popen", "check_output"}:
                is_subprocess = True
        is_os_cmd = (
            isinstance(func, ast.Attribute)
            and isinstance(func.value, ast.Name)
            and func.value.id == "os"
            and name in COMMAND_FUNCS
        )
        if not (is_subprocess or is_os_cmd):
            continue
        if not node.args:
            continue
        arg = node.args[0]
        # subprocess.run(["ls", "-l"], shell=False) with a list -> safe.
        if isinstance(arg, (ast.List, ast.Tuple)):
            continue
        shell_true = any(
            isinstance(kw, ast.keyword)
            and kw.arg == "shell"
            and isinstance(kw.value, ast.Constant)
            and kw.value.value is True
            for kw in node.keywords
        )
        if _is_tainted_expr(arg, tainted) or shell_true:
            # shell=True with a constant string is still risky, but v1
            # only flags it when combined with user input, to avoid
            # flagging harmless fixed commands.
            if not _is_tainted_expr(arg, tainted):
                continue
            findings.append(
                Finding(
                    vuln_type="Command Injection",
                    severity="High",
                    line=getattr(node, "lineno", 0),
                    col=getattr(node, "col_offset", 0),
                    title="Command Injection (CWE-78)",
                    explanation=(
                        "User-controlled input is passed to a shell command "
                        "(os.system / os.popen / subprocess with a string). "
                        "An attacker can inject extra shell commands."
                    ),
                    fix="Avoid the shell: use subprocess.run([...], shell=False) "
                    "with a list of arguments, and validate / allow-list "
                    "user input first.",
                    code=_source_segment(tree, node),
                )
            )
    return findings


# --- v2 helpers: sanitisation -------------------------------------------
# A name is "sanitised" when it was produced by a call that strips the
# dangerous part of the input, e.g. os.path.basename(x) for paths.
# Rule-level checks use this; the local triage in llm.py additionally
# recognises allow-list / guard checks (e.g. `if ".." in p: raise`)
# that the rules alone cannot understand.
PATH_SANITIZERS = {"basename", "quote"}
URL_SANITIZERS = {"quote"}


def _call_func_name(node):
    """Name of the function being called, or ''."""
    if not isinstance(node, ast.Call):
        return ""
    return _call_name(node)


def collect_sanitized(tree):
    """Names assigned from a sanitiser call, e.g. safe = basename(p)."""
    sanitized = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and isinstance(node.value, ast.Call):
            name = _call_func_name(node.value)
            if name in PATH_SANITIZERS or name in URL_SANITIZERS:
                for t in node.targets:
                    if isinstance(t, ast.Name):
                        sanitized.add(t.id)
    return sanitized


def _is_sanitized_expr(node, sanitized):
    """True if the expression is a sanitiser call or a sanitised name."""
    if isinstance(node, ast.Name):
        return node.id in sanitized
    if isinstance(node, ast.Call):
        return _call_func_name(node) in PATH_SANITIZERS or _call_func_name(node) in URL_SANITIZERS
    if isinstance(node, ast.BinOp):
        return _is_sanitized_expr(node.left, sanitized) and _is_sanitized_expr(node.right, sanitized)
    if isinstance(node, ast.JoinedStr):
        return all(
            not isinstance(v, ast.FormattedValue)
            or _is_sanitized_expr(v.value, sanitized)
            for v in node.values
        )
    return False


def _tainted_args(node, tainted):
    return [a for a in node.args if _is_tainted_expr(a, tainted)]


# --- v2 rule: Path Traversal (CWE-22) ------------------------------------

def detect_path_traversal(tree, tainted, sanitized):
    findings = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        name = _call_name(node)
        seg = _source_segment(tree, node)
        is_open = name in {"open", "Path"} or seg.startswith("io.open(")
        is_join = name == "join" and "os.path" in seg
        if not (is_open or is_join):
            continue
        if not node.args:
            continue
        # open() with a constant path, or Path("data/file.txt") -> safe.
        # join() is only a sink when the result is actually used to open
        # a file; flagging join() itself would double-count, so only
        # flag join() when it is the direct argument of open()/Path()
        # -- handled by flagging the outer call, not the join itself.
        if is_join:
            continue
        tainted_args = _tainted_args(node, tainted)
        if not tainted_args:
            continue
        # Sanitised: open(basename(p)), open(join(BASE, safe_name)).
        # A join() is safe only when every component is a constant
        # or a sanitised value.
        def _path_arg_is_safe(arg):
            if isinstance(arg, ast.Constant):
                return True
            if _is_sanitized_expr(arg, sanitized):
                return True
            if isinstance(arg, ast.Call) and _call_name(arg) == "join":
                return all(
                    isinstance(a, ast.Constant) or _is_sanitized_expr(a, sanitized)
                    for a in arg.args
                )
            return False

        if all(_path_arg_is_safe(a) for a in tainted_args):
            continue
        findings.append(
            Finding(
                vuln_type="Path Traversal",
                severity="High",
                line=getattr(node, "lineno", 0),
                col=getattr(node, "col_offset", 0),
                title="Path Traversal (CWE-22)",
                explanation=(
                    "User-controlled input is used as a file path without "
                    "validation. An attacker can use '../' to read or "
                    "write files outside the intended directory."
                ),
                fix="Validate the path: use os.path.basename(), resolve "
                "it against a base directory and check the result "
                "starts with that base, or allow-list permitted names.",
                code=_source_segment(tree, node),
            )
        )
    return findings


# --- v2 rule: SSRF (CWE-918) ----------------------------------------------

SSRF_FUNCS = {"get", "post", "put", "delete", "head", "patch", "request", "urlopen", "Request"}


def _is_ssrf_call(node, tree):
    name = _call_name(node)
    if name not in SSRF_FUNCS:
        return False
    seg = _source_segment(tree, node)
    func = node.func
    # requests.get/post/..., urllib.request.urlopen, http.client.*,
    # or a bare urlopen / Request imported from urllib.request.
    if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name):
        if func.value.id in {"requests", "urllib", "http"}:
            return True
    if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Attribute):
        return True  # urllib.request.urlopen, http.client.HTTPConnection
    if "requests." in seg or "urlopen" in seg or "urllib" in seg:
        return True
    if isinstance(func, ast.Name) and name in {"urlopen", "Request"}:
        return True
    return False


def detect_ssrf(tree, tainted, sanitized):
    findings = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        if not _is_ssrf_call(node, tree):
            continue
        if not node.args:
            continue
        arg = node.args[0]
        if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
            continue  # constant URL -> not attacker-controlled
        if not _is_tainted_expr(arg, tainted):
            continue
        if _is_sanitized_expr(arg, sanitized):
            continue
        findings.append(
            Finding(
                vuln_type="Server-Side Request Forgery (SSRF)",
                severity="High",
                line=getattr(node, "lineno", 0),
                col=getattr(node, "col_offset", 0),
                title="Server-Side Request Forgery (CWE-918)",
                explanation=(
                    "User-controlled input is used as a URL for an "
                    "outgoing HTTP request. An attacker can make the "
                    "server request internal / cloud-metadata URLs."
                ),
                fix="Allow-list the destination host / URL prefix, "
                "validate with urllib.parse.urlparse and reject "
                "private IP ranges, and never pass raw user input "
                "as the whole URL.",
                code=_source_segment(tree, node),
            )
        )
    return findings


# --- v2 rule: Hardcoded Secret (CWE-798) -----------------------------------

SECRET_NAMES = ("password", "passwd", "pwd", "api_key", "apikey", "secret", "token", "auth_key", "private_key")
PLACEHOLDERS = ("xxx", "todo", "example", "placeholder", "changeme", "change_me", "your-", "your_", "dummy", "sample")


def _looks_like_secret_name(name):
    low = name.lower()
    return any(s in low for s in SECRET_NAMES)


def _is_placeholder(value):
    low = value.lower()
    return any(p in low for p in PLACEHOLDERS) or low in {"", "test", "password", "123456", "12345678"}


def _secret_finding(tree, node, name, value):
    severity = "High" if len(value) >= 16 or value.startswith(("sk-", "AKIA", "ghp_")) else "Medium"
    return Finding(
        vuln_type="Hardcoded Secret",
        severity=severity,
        line=getattr(node, "lineno", 0),
        col=getattr(node, "col_offset", 0),
        title="Hardcoded Secret (CWE-798)",
        explanation=(
            f"A secret is hardcoded in source as '{name}'. Anyone who "
            "can read the code (now that the repo is public) can use it."
        ),
        fix="Move the secret to an environment variable, e.g. "
        "os.environ.get('API_KEY'), or a secret manager, and rotate "
        "the exposed value immediately.",
        # Never echo the secret literal into a report.
        code=f"{name} = \"<redacted>\"",
    )


def detect_hardcoded_secret(tree):
    findings = []
    for node in ast.walk(tree):
        # x = "long literal"
        if isinstance(node, ast.Assign) and isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
            value = node.value.value
            if len(value) < 8 or _is_placeholder(value):
                continue
            for target in node.targets:
                if isinstance(target, ast.Name) and _looks_like_secret_name(target.id):
                    findings.append(_secret_finding(tree, node, target.id, value))
        # {"api_key": "long literal"}
        if isinstance(node, ast.Dict):
            for key, val in zip(node.keys, node.values):
                if not isinstance(key, ast.Constant) or not isinstance(key.value, str):
                    continue
                if not isinstance(val, ast.Constant) or not isinstance(val.value, str):
                    continue
                if len(val.value) < 8 or _is_placeholder(val.value):
                    continue
                if _looks_like_secret_name(key.value):
                    findings.append(_secret_finding(tree, node, key.value, val.value))
    return findings


# --- v2 rule: Insecure Deserialization (CWE-502) --------------------------

def detect_insecure_deserialization(tree, tainted):
    findings = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        name = _call_name(node)
        seg = _source_segment(tree, node)
        func = node.func
        module = ""
        if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name):
            module = func.value.id
        # pickle.loads/load, marshal.loads/load, dill.loads/load
        is_pickle = module in {"pickle", "marshal", "dill"} and name in {"loads", "load"}
        # yaml.load without SafeLoader (yaml.safe_load is safe)
        is_yaml = module == "yaml" and name == "load"
        if not (is_pickle or is_yaml):
            continue
        if is_yaml:
            loader = None
            for kw in node.keywords:
                if kw.arg == "Loader":
                    loader = _source_segment(tree, kw.value)
            if loader and "SafeLoader" in loader:
                continue
        if not node.args:
            continue
        arg = node.args[0]
        # Only flag untrusted input: a tainted value, or data coming
        # from a request / file / input call in the same expression.
        if not _is_tainted_expr(arg, tainted) and "request" not in seg and "read(" not in seg:
            continue
        findings.append(
            Finding(
                vuln_type="Insecure Deserialization",
                severity="High",
                line=getattr(node, "lineno", 0),
                col=getattr(node, "col_offset", 0),
                title="Insecure Deserialization (CWE-502)",
                explanation=(
                    "Untrusted data is deserialized with pickle / yaml.load / "
                    "marshal / dill, which can execute arbitrary code "
                    "during loading."
                ),
                fix="Use a safe format instead: json.loads() for JSON, "
                "or yaml.safe_load() / yaml.load(..., Loader=SafeLoader) "
                "for YAML. Never unpickle untrusted data.",
                code=_source_segment(tree, node),
            )
        )
    return findings


# --- v6 rule: Insecure TLS Verification (CWE-295) -------------------------
# Disabling certificate verification (requests/httpx verify=False,
# ssl._create_unverified_context(), CERT_NONE) silently removes the
# authentication half of TLS: any machine-in-the-middle can present a
# self-signed certificate and read or modify the traffic. Unlike the
# taint rules this needs no user input -- the dangerous pattern is the
# constant itself -- so it is a plain AST pattern check.

_TLS_HTTP_RECEIVERS = {"requests", "httpx", "session", "client"}
_TLS_HTTP_METHODS = {"get", "post", "put", "delete", "head", "patch", "request", "stream"}


def _tls_finding(tree, node, what):
    return Finding(
        vuln_type="Insecure TLS Verification",
        severity="Medium",
        line=getattr(node, "lineno", 0),
        col=getattr(node, "col_offset", 0),
        title="Insecure TLS Verification (CWE-295)",
        explanation=(
            f"TLS certificate verification is disabled ({what}). The "
            "connection is encrypted but not authenticated, so a "
            "machine-in-the-middle can present any certificate and "
            "read or modify the traffic."
        ),
        fix="Remove verify=False and let the library verify against "
        "the system CA bundle; for a private CA pass the CA bundle "
        "path instead, e.g. requests.get(url, verify=\"/path/to/ca.pem\"). "
        "For ssl contexts use ssl.create_default_context() and keep "
        "verify_mode = ssl.CERT_REQUIRED.",
        code=_source_segment(tree, node),
    )


def detect_insecure_tls(tree):
    findings = []
    for node in ast.walk(tree):
        # ctx.verify_mode = ssl.CERT_NONE
        if isinstance(node, ast.Assign):
            seg = _source_segment(tree, node.value)
            if seg.strip().endswith("CERT_NONE") and any(
                isinstance(t, ast.Attribute) and t.attr == "verify_mode"
                for t in node.targets
            ):
                findings.append(_tls_finding(tree, node, "verify_mode = CERT_NONE"))
            continue
        if not isinstance(node, ast.Call):
            continue
        name = _call_name(node)
        func = node.func
        # ssl._create_unverified_context()
        if name == "_create_unverified_context":
            findings.append(
                _tls_finding(tree, node, "ssl._create_unverified_context()")
            )
            continue
        # requests.get(url, verify=False) and friends. Require an
        # HTTP-looking call so unrelated verify=False kwargs (e.g. a
        # checksum helper) are not flagged.
        verify_false = any(
            isinstance(kw, ast.keyword)
            and kw.arg == "verify"
            and isinstance(kw.value, ast.Constant)
            and kw.value.value is False
            for kw in node.keywords
        )
        if not verify_false or name not in _TLS_HTTP_METHODS:
            continue
        receiver = ""
        if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name):
            receiver = func.value.id
        seg = _source_segment(tree, node)
        if receiver in _TLS_HTTP_RECEIVERS or "requests." in seg or "httpx." in seg:
            findings.append(_tls_finding(tree, node, "verify=False"))
    return findings


def run_all_rules(tree):
    """Run all v2 detectors and return deduplicated findings."""
    # Attach source for _source_segment helpers.
    tainted = collect_tainted(tree)
    sql_vars = collect_sql_vars(tree, tainted)
    sanitized = collect_sanitized(tree)
    findings = []
    findings.extend(detect_sql_injection(tree, tainted, sql_vars))
    findings.extend(detect_xss(tree, tainted))
    findings.extend(detect_command_injection(tree, tainted))
    findings.extend(detect_path_traversal(tree, tainted, sanitized))
    findings.extend(detect_ssrf(tree, tainted, sanitized))
    findings.extend(detect_hardcoded_secret(tree))
    findings.extend(detect_insecure_deserialization(tree, tainted))
    findings.extend(detect_insecure_tls(tree))

    seen = set()
    unique = []
    for f in findings:
        key = (f.vuln_type, f.line)
        if key in seen:
            continue
        seen.add(key)
        unique.append(f)
    unique.sort(key=lambda f: (f.line, f.vuln_type))
    return unique
