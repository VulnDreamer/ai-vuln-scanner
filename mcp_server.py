#!/usr/bin/env python3
"""AI Vuln Scanner — MCP server (stdio, JSON-RPC 2.0, stdlib only).

Lets MCP clients (Claude Code, Cursor, and other Model Context
Protocol hosts) call the scanner as tools:

    scan_code   scan a Python source string
    scan_path   scan a local file or directory (local use: the
                path is read on the machine running this server)
    list_rules  the 9 vulnerability types, with CWE and severity

No third-party ``mcp`` SDK: this speaks newline-delimited JSON-RPC
2.0 over stdin/stdout directly, standard library only, no network.
Diagnostics, if any, go to stderr — stdout carries protocol only.

Client config example:

    {
      "mcpServers": {
        "ai-vuln-scanner": {
          "command": "python",
          "args": ["/path/to/ai-vuln-scanner/mcp_server.py"]
        }
      }
    }

Protocol notes: ``initialize`` echoes the client's
``protocolVersion`` when it sends one (this server implements the
tools surface of MCP 2024-11-05, which is also the fallback),
``notifications/*`` get no reply, ``ping`` returns ``{}``, unknown
methods get JSON-RPC error -32601, malformed params -32602, and
tool-level failures (missing file, bad argument) come back as a
tool result with ``isError: true`` instead of crashing the server.
Findings are heuristic; hardcoded secrets are redacted exactly as
in the CLI reports. Only scan code you own or are authorised to
test.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

# Allow running from the repo root without installing the package.
sys.path.insert(0, str(Path(__file__).resolve().parent / "src"))

from ai_vuln_scanner import __version__
from ai_vuln_scanner.filtering import filter_by_severity, normalise_severity
from ai_vuln_scanner.report import SARIF_RULES, build_report
from ai_vuln_scanner.scanner import scan_path_with_counts, scan_source

SERVER_NAME = "ai-vuln-scanner"
DEFAULT_PROTOCOL_VERSION = "2024-11-05"

# JSON-RPC 2.0 error codes used here.
PARSE_ERROR = -32700
INVALID_REQUEST = -32600
METHOD_NOT_FOUND = -32601
INVALID_PARAMS = -32602
INTERNAL_ERROR = -32603

TOOLS = [
    {
        "name": "scan_code",
        "description": (
            "Scan a Python source string for likely vulnerabilities "
            "(SQL injection, XSS, command injection, path traversal, "
            "SSRF, hardcoded secrets, insecure deserialization, code "
            "injection) using heuristic rules + AST taint tracking. "
            "Returns findings with line, severity, explanation, fix "
            "and taint path. Heuristic: verify before acting."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "code": {
                    "type": "string",
                    "description": "Python source code to scan.",
                },
                "filename": {
                    "type": "string",
                    "description": "Name to report findings against "
                                   "(default '<string>').",
                },
                "min_severity": {
                    "type": "string",
                    "enum": ["High", "Medium", "Low"],
                    "description": "Only report findings at or above "
                                   "this severity.",
                },
            },
            "required": ["code"],
        },
    },
    {
        "name": "scan_path",
        "description": (
            "Scan a local Python file or directory (recursively, "
            "*.py) on the machine running this MCP server, for "
            "local use. Returns the same report shape as the CLI "
            "--json output. Only scan code you own or are "
            "authorised to test."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {
                    "type": "string",
                    "description": "File or directory path to scan.",
                },
                "min_severity": {
                    "type": "string",
                    "enum": ["High", "Medium", "Low"],
                    "description": "Only report findings at or above "
                                   "this severity.",
                },
            },
            "required": ["path"],
        },
    },
    {
        "name": "list_rules",
        "description": (
            "List the 9 vulnerability types the scanner detects, "
            "with rule id, CWE and typical severity."
        ),
        "inputSchema": {"type": "object", "properties": {}},
    },
]


class ToolError(Exception):
    """A tool-level failure: reported as isError content, not a crash."""


def _min_severity(arguments):
    value = arguments.get("min_severity")
    if value is None:
        return None
    try:
        return normalise_severity(value)
    except ValueError as exc:
        raise ToolError(str(exc)) from exc


def _tool_scan_code(arguments):
    code = arguments.get("code")
    if not isinstance(code, str):
        raise ToolError("scan_code requires a 'code' string argument")
    filename = arguments.get("filename", "<string>")
    if not isinstance(filename, str) or not filename:
        raise ToolError("'filename' must be a non-empty string")
    findings = scan_source(code, filename=filename)
    findings = filter_by_severity(findings, _min_severity(arguments))
    return build_report([(filename, findings)], version=__version__)


def _tool_scan_path(arguments):
    path = arguments.get("path")
    if not isinstance(path, str) or not path:
        raise ToolError("scan_path requires a 'path' string argument")
    try:
        results, ignored = scan_path_with_counts(
            path, min_severity=_min_severity(arguments)
        )
    except FileNotFoundError as exc:
        raise ToolError(str(exc)) from exc
    return build_report(results, version=__version__, ignored_count=ignored)


def _tool_list_rules(arguments):
    return {
        "tool": SERVER_NAME,
        "version": __version__,
        "rules": [
            {
                "id": rule_id,
                "type": vuln_type,
                "name": name,
                "cwe": cwe,
                "severity": severity,
            }
            for vuln_type, rule_id, name, cwe, severity in SARIF_RULES
        ],
    }


_TOOL_FUNCS = {
    "scan_code": _tool_scan_code,
    "scan_path": _tool_scan_path,
    "list_rules": _tool_list_rules,
}


def _result(request_id, result):
    return {"jsonrpc": "2.0", "id": request_id, "result": result}


def _error(request_id, code, message):
    return {
        "jsonrpc": "2.0",
        "id": request_id,
        "error": {"code": code, "message": message},
    }


def _tool_result(payload, is_error=False):
    """MCP tool result: JSON text content plus structuredContent."""
    result = {
        "content": [
            {"type": "text", "text": json.dumps(payload, ensure_ascii=False)}
        ],
        "isError": is_error,
    }
    if isinstance(payload, dict):
        result["structuredContent"] = payload
    return result


def _call_tool(request_id, params):
    if not isinstance(params, dict):
        return _error(request_id, INVALID_PARAMS, "tools/call params must be an object")
    name = params.get("name")
    if not isinstance(name, str) or not name:
        return _error(request_id, INVALID_PARAMS, "tools/call requires a tool 'name'")
    arguments = params.get("arguments", {})
    if arguments is None:
        arguments = {}
    if not isinstance(arguments, dict):
        return _error(request_id, INVALID_PARAMS, "tool 'arguments' must be an object")
    func = _TOOL_FUNCS.get(name)
    if func is None:
        return _result(request_id, _tool_result(
            {"error": f"unknown tool: {name}",
             "tools": sorted(_TOOL_FUNCS)},
            is_error=True,
        ))
    try:
        payload = func(arguments)
    except ToolError as exc:
        return _result(request_id, _tool_result({"error": str(exc)}, is_error=True))
    except Exception as exc:  # never crash the server on a tool call
        return _result(request_id, _tool_result(
            {"error": f"{type(exc).__name__}: {exc}"}, is_error=True))
    return _result(request_id, _tool_result(payload))


def handle_request(request):
    """Handle one JSON-RPC message. Returns a response dict or None.

    None means "no reply" (notifications). Never raises: malformed
    input becomes a JSON-RPC error response.
    """
    if isinstance(request, list):  # tolerate a JSON-RPC batch
        responses = [r for r in (handle_request(item) for item in request)
                     if r is not None]
        return responses or None
    if not isinstance(request, dict):
        return _error(None, INVALID_REQUEST, "request must be a JSON object")

    method = request.get("method")
    request_id = request.get("id")
    is_notification = "id" not in request

    if not isinstance(method, str) or not method:
        # Not a valid request or notification (both need a method).
        return _error(request_id, INVALID_REQUEST, "missing 'method'")

    if is_notification:
        # notifications/initialized, notifications/cancelled, ... :
        # notifications never get a reply, known or not.
        return None

    params = request.get("params")
    try:
        if method == "initialize":
            protocol = DEFAULT_PROTOCOL_VERSION
            if isinstance(params, dict):
                client_protocol = params.get("protocolVersion")
                if isinstance(client_protocol, str) and client_protocol:
                    protocol = client_protocol
            return _result(request_id, {
                "protocolVersion": protocol,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": SERVER_NAME, "version": __version__},
            })
        if method == "ping":
            return _result(request_id, {})
        if method == "tools/list":
            return _result(request_id, {"tools": TOOLS})
        if method == "tools/call":
            return _call_tool(request_id, params)
        return _error(request_id, METHOD_NOT_FOUND, f"method not found: {method}")
    except Exception as exc:  # last-resort guard: stay alive
        return _error(request_id, INTERNAL_ERROR,
                      f"internal error: {type(exc).__name__}: {exc}")


def serve(stdin=None, stdout=None):
    """Read newline-delimited JSON-RPC from stdin, reply on stdout."""
    stdin = stdin if stdin is not None else sys.stdin
    stdout = stdout if stdout is not None else sys.stdout
    for line in stdin:
        line = line.strip()
        if not line:
            continue
        try:
            request = json.loads(line)
        except ValueError:
            response = _error(None, PARSE_ERROR, "parse error: invalid JSON")
        else:
            response = handle_request(request)
        if response is None:
            continue
        stdout.write(json.dumps(response, ensure_ascii=False) + "\n")
        stdout.flush()
    return 0


def main():
    return serve()


if __name__ == "__main__":
    raise SystemExit(main())
