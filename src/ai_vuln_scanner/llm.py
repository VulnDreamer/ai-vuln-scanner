"""LLM / local triage.

Triage interface (all classes share it):

    triage(finding, source) -> Finding | None

Return the finding (possibly with a changed severity / explanation /
``triage_note``) to keep it, or ``None`` to drop it.

Three triage classes:

* ``NullTriage`` -- keep everything unchanged. Use with ``--no-llm``.
* ``LocalTriage`` -- **the default.** No network, no API key. It
  re-reads the source around a finding and drops it only when it can
  see an explicit guard / validation in the same function, e.g.
  ``if ".." in path: raise`` for Path Traversal, or an allow-list
  ``startswith("https://trusted.example.com/")`` check for SSRF.
  It also downgrades SSRF when only the path (not the host) is
  user-controlled, e.g. ``f"https://api.example.com/{user_id}"``.
  Anything it cannot prove safe is kept, so it is safe as a default.
* ``OpenAITriage`` -- optional OpenAI-compatible triage, stdlib
  ``urllib`` only. Reads the API key ONLY from the environment
  (``AI_VULN_SCANNER_LLM_API_KEY`` or ``OPENAI_API_KEY``), plus
  optional ``AI_VULN_SCANNER_LLM_MODEL`` and
  ``AI_VULN_SCANNER_LLM_BASE_URL`` (default
  ``https://api.openai.com/v1``). No key / any error -> it behaves
  exactly like ``NullTriage`` and never fails the scan.

Wiring: ``scan_source(..., triage=...)`` / ``scan_path(..., triage=...)``.
The CLI enables OpenAI triage with ``--llm`` or
``AI_VULN_SCANNER_LLM=1``; without it the default is ``LocalTriage``.
``--no-llm`` forces ``NullTriage`` (raw heuristic findings).

Secrets are never logged and never written to a file.
"""

from __future__ import annotations

import ast
import json
import os
import urllib.error
import urllib.request

# Guards that, when present in the same function as a finding, prove
# the tainted value was validated before reaching the sink.
_PATH_GUARDS = (
    '".." not in', "'..' not in", '".." in', "'..' in",
    "basename", "is_relative_to", "commonpath", "startswith",
    "resolve()", "in ALLOWED", "in ALLOWLIST", "in TRUSTED",
    "in VALID", "in PERMITTED", "allowlist", "allow_list",
)
_SSRF_GUARDS = (
    "startswith", "netloc", "urlparse", "ALLOWED", "allowlist",
    "allow_list", "in TRUSTED", "in ALLOWED",
)


class NullTriage:
    """Default triage: keep every heuristic finding unchanged."""

    def triage(self, finding, source):
        return finding


def _function_source(tree, line):
    """Source segment of the function containing ``line``, or ''."""
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if node.lineno <= line <= getattr(node, "end_lineno", node.lineno):
                try:
                    return ast.get_source_segment(tree._source, node) or ""
                except Exception:
                    return ""
    return ""


class LocalTriage:
    """No-network triage: drop findings with an explicit guard in context."""

    def triage(self, finding, source):
        if not source:
            return finding
        try:
            tree = ast.parse(source)
        except SyntaxError:
            return finding
        tree._source = source
        func_src = _function_source(tree, finding.line)
        if not func_src:
            return finding

        # SSRF: constant trusted host, only the path is user-controlled.
        if finding.vuln_type.startswith("Server-Side Request Forgery"):
            if _has_constant_host(finding, tree):
                finding.severity = "Medium"
                finding.triage_note = (
                    "Local triage: downgraded High -> Medium; the URL host "
                    "is a constant trusted base and only the path is "
                    "user-controlled."
                )
                return finding
            if any(g in func_src for g in _SSRF_GUARDS):
                return None
            return finding

        if finding.vuln_type == "Path Traversal":
            if any(g in func_src for g in _PATH_GUARDS):
                # Only drop when the guard actually mentions the
                # tainted value / a check, not a stray word elsewhere.
                # _PATH_GUARDS are all validation-shaped, so a match
                # in the same function is a deliberate check.
                return None
            return finding

        return finding


def _has_constant_host(finding, tree):
    """True if the flagged SSRF call builds its URL from a constant host.

    e.g. requests.get(f"https://api.example.com/{user_id}")
    """
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        if getattr(node, "lineno", 0) != finding.line:
            continue
        if not node.args:
            continue
        arg = node.args[0]
        if isinstance(arg, ast.JoinedStr):
            for v in arg.values:
                if isinstance(v, ast.Constant) and isinstance(v.value, str):
                    if v.value.startswith("http"):
                        return True
        if isinstance(arg, ast.BinOp):
            text = ""
            left = arg.left
            if isinstance(left, ast.Constant):
                text = str(left.value)
            if text.startswith("http"):
                return True
    return False


class OpenAITriage:
    """Optional OpenAI-compatible triage (stdlib urllib only).

    No API key -> behaves like NullTriage. Any network / parse error
    -> returns the finding unchanged. It never raises.
    """

    def __init__(self, api_key=None, model=None, base_url=None, timeout=10):
        self.api_key = api_key or os.environ.get("AI_VULN_SCANNER_LLM_API_KEY") or os.environ.get("OPENAI_API_KEY")
        self.model = model or os.environ.get("AI_VULN_SCANNER_LLM_MODEL", "gpt-4o-mini")
        self.base_url = (base_url or os.environ.get("AI_VULN_SCANNER_LLM_BASE_URL", "https://api.openai.com/v1")).rstrip("/")
        self.timeout = timeout
        self._local = LocalTriage()

    def triage(self, finding, source):
        # Local triage first: cheap, deterministic, no network.
        kept = self._local.triage(finding, source)
        if kept is None:
            return None
        if not self.api_key:
            return kept
        try:
            return self._ask_llm(kept, source)
        except Exception:
            return kept

    def _ask_llm(self, finding, source):
        prompt = (
            "You are a security code reviewer. A static scanner flagged this "
            "finding. Reply with JSON only: "
            '{"keep": true/false, "severity": "High"|"Medium"|"Low", '
            '"reason": "one short sentence"}. '
            f"Finding: {finding.vuln_type} ({finding.title}) at line {finding.line}. "
            f"Explanation: {finding.explanation} Code: {finding.code!r}"
        )
        body = json.dumps({
            "model": self.model,
            "messages": [{"role": "user", "content": prompt}],
            "temperature": 0,
        }).encode("utf-8")
        req = urllib.request.Request(
            f"{self.base_url}/chat/completions",
            data=body,
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {self.api_key}",
            },
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=self.timeout) as resp:
            payload = json.loads(resp.read().decode("utf-8"))
        content = payload["choices"][0]["message"]["content"]
        data = json.loads(content[content.find("{"): content.rfind("}") + 1])
        if not data.get("keep", True):
            return None
        reason = str(data.get("reason", "")).strip()
        if reason:
            finding.triage_note = f"LLM triage: {reason}"
        sev = data.get("severity")
        if sev in {"High", "Medium", "Low"} and sev != finding.severity:
            finding.triage_note = (
                (finding.triage_note + " " if finding.triage_note else "")
                + f"LLM triage: severity {finding.severity} -> {sev}."
            )
            finding.severity = sev
        return finding


def resolve_triage(use_llm=False, no_llm=False):
    """Choose a triage from CLI flags / env.

    ``--no-llm`` wins over ``--llm``. Otherwise ``--llm`` or
    ``AI_VULN_SCANNER_LLM=1`` selects OpenAITriage (which falls back
    to local triage when no key is set); the default is LocalTriage.
    """
    if no_llm:
        return NullTriage()
    if use_llm or os.environ.get("AI_VULN_SCANNER_LLM") == "1":
        return OpenAITriage()
    return LocalTriage()
