"""Tests for the MCP server (mcp_server.py, stdlib JSON-RPC 2.0)."""

import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import mcp_server  # noqa: E402

VULNERABLE_SQL = (
    "def f(cur, name):\n"
    "    cur.execute(f\"SELECT * FROM users WHERE name = '{name}'\")\n"
)
CLEAN = (
    "def f(cur, name):\n"
    "    cur.execute('SELECT * FROM users WHERE name = %s', (name,))\n"
)


def call_tool(name, arguments=None, request_id=1):
    response = mcp_server.handle_request({
        "jsonrpc": "2.0",
        "id": request_id,
        "method": "tools/call",
        "params": {"name": name, "arguments": arguments or {}},
    })
    return response["result"]


def tool_payload(result):
    """The JSON payload from a tool result's text content."""
    assert result["content"][0]["type"] == "text"
    payload = json.loads(result["content"][0]["text"])
    assert result["structuredContent"] == payload
    return payload


class TestMcpProtocol(unittest.TestCase):
    def test_initialize_echoes_client_protocol(self):
        response = mcp_server.handle_request({
            "jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": {"name": "test", "version": "0"},
            },
        })
        result = response["result"]
        self.assertEqual(result["protocolVersion"], "2025-03-26")
        self.assertIn("tools", result["capabilities"])
        self.assertEqual(result["serverInfo"]["name"], "ai-vuln-scanner")
        self.assertEqual(result["serverInfo"]["version"], "0.6.0")

    def test_initialize_defaults_protocol_version(self):
        response = mcp_server.handle_request(
            {"jsonrpc": "2.0", "id": "a", "method": "initialize"})
        self.assertEqual(response["id"], "a")
        self.assertEqual(response["result"]["protocolVersion"], "2024-11-05")

    def test_notification_gets_no_reply(self):
        self.assertIsNone(mcp_server.handle_request(
            {"jsonrpc": "2.0", "method": "notifications/initialized"}))
        self.assertIsNone(mcp_server.handle_request(
            {"jsonrpc": "2.0", "method": "notifications/unknown"}))

    def test_ping(self):
        response = mcp_server.handle_request(
            {"jsonrpc": "2.0", "id": 2, "method": "ping"})
        self.assertEqual(response["result"], {})

    def test_unknown_method_is_minus_32601(self):
        response = mcp_server.handle_request(
            {"jsonrpc": "2.0", "id": 3, "method": "resources/list"})
        self.assertEqual(response["error"]["code"], -32601)

    def test_bad_params_are_minus_32602(self):
        for params in (None, "nope", {}, {"name": 42},
                       {"name": "scan_code", "arguments": "nope"}):
            with self.subTest(params=params):
                response = mcp_server.handle_request({
                    "jsonrpc": "2.0", "id": 4, "method": "tools/call",
                    "params": params,
                })
                self.assertEqual(response["error"]["code"], -32602)

    def test_malformed_requests_never_crash(self):
        for request in (None, 42, "text", {}, {"id": 1},
                        {"id": 1, "method": 42}):
            with self.subTest(request=request):
                response = mcp_server.handle_request(request)
                self.assertIn("error", response)


class TestMcpTools(unittest.TestCase):
    def test_tools_list(self):
        response = mcp_server.handle_request(
            {"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
        tools = {t["name"]: t for t in response["result"]["tools"]}
        self.assertEqual(set(tools), {"scan_code", "scan_path", "list_rules"})
        self.assertEqual(tools["scan_code"]["inputSchema"]["required"], ["code"])
        self.assertEqual(tools["scan_path"]["inputSchema"]["required"], ["path"])
        for tool in tools.values():
            self.assertTrue(tool["description"])
            self.assertEqual(tool["inputSchema"]["type"], "object")

    def test_scan_code_finds_sql_injection(self):
        result = call_tool("scan_code", {"code": VULNERABLE_SQL})
        self.assertFalse(result["isError"])
        payload = tool_payload(result)
        self.assertEqual(payload["summary"]["total_findings"], 1)
        finding = payload["findings"][0]
        self.assertEqual(finding["type"], "SQL Injection")
        self.assertEqual(finding["severity"], "High")
        self.assertEqual(finding["file"], "<string>")

    def test_scan_code_clean_and_filename(self):
        result = call_tool("scan_code",
                           {"code": CLEAN, "filename": "app.py"})
        payload = tool_payload(result)
        self.assertEqual(payload["summary"]["total_findings"], 0)
        self.assertEqual(payload["findings"], [])

    def test_scan_code_secret_is_redacted(self):
        result = call_tool("scan_code",
                           {"code": 'API_KEY = "sk-live-1234567890abcdef"\n'})
        self.assertNotIn("sk-live-1234567890abcdef",
                         result["content"][0]["text"])
        payload = tool_payload(result)
        self.assertEqual(payload["findings"][0]["type"], "Hardcoded Secret")

    def test_scan_code_bad_arguments_are_tool_errors(self):
        for arguments in ({}, {"code": 42}, {"code": "x = 1",
                                               "min_severity": "Critical"}):
            with self.subTest(arguments=arguments):
                result = call_tool("scan_code", arguments)
                self.assertTrue(result["isError"])
                self.assertIn("error", tool_payload(result))

    def test_scan_path_examples(self):
        result = call_tool("scan_path",
                           {"path": str(ROOT / "examples" / "vulnerable_example.py")})
        payload = tool_payload(result)
        self.assertEqual(payload["summary"]["total_findings"], 10)
        result = call_tool("scan_path",
                           {"path": str(ROOT / "examples" / "clean_example.py")})
        self.assertEqual(tool_payload(result)["summary"]["total_findings"], 0)

    def test_scan_path_missing_is_tool_error(self):
        result = call_tool("scan_path", {"path": str(ROOT / "no-such-file.py")})
        self.assertTrue(result["isError"])

    def test_list_rules_nine_types_with_cwe(self):
        payload = tool_payload(call_tool("list_rules"))
        rules = payload["rules"]
        self.assertEqual(len(rules), 9)
        self.assertEqual([r["id"] for r in rules],
                         [f"AI-VULN-00{i}" for i in range(1, 10)])
        by_type = {r["type"]: r for r in rules}
        self.assertEqual(by_type["SQL Injection"]["cwe"], "CWE-89")
        self.assertEqual(by_type["Code Injection"]["cwe"], "CWE-94")
        self.assertEqual(by_type["Insecure TLS Verification"]["cwe"], "CWE-295")
        for rule in rules:
            self.assertTrue(rule["cwe"].startswith("CWE-"))
            self.assertIn(rule["severity"], {"High", "Medium", "Low"})

    def test_unknown_tool_is_tool_error(self):
        result = call_tool("scan_everything")
        self.assertTrue(result["isError"])
        self.assertIn("unknown tool", tool_payload(result)["error"])


class TestMcpStdio(unittest.TestCase):
    def test_stdio_round_trip(self):
        requests = [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize",
             "params": {"protocolVersion": "2024-11-05",
                        "capabilities": {},
                        "clientInfo": {"name": "test", "version": "0"}}},
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/call",
             "params": {"name": "scan_code",
                        "arguments": {"code": VULNERABLE_SQL}}},
            {"jsonrpc": "2.0", "id": 3, "method": "ping"},
        ]
        stdin = "\n".join(json.dumps(r) for r in requests) + "\nnot json\n"
        proc = subprocess.run(
            [sys.executable, "mcp_server.py"], cwd=ROOT, input=stdin,
            capture_output=True, text=True, timeout=60,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        # Every stdout line is a JSON-RPC message; the notification
        # gets no reply, the garbage line gets a parse error.
        responses = [json.loads(line) for line in proc.stdout.splitlines()]
        self.assertEqual([r["id"] for r in responses], [1, 2, 3, None])
        self.assertEqual(responses[-1]["error"]["code"], -32700)
        payload = tool_payload(responses[1]["result"])
        self.assertEqual(payload["findings"][0]["type"], "SQL Injection")


if __name__ == "__main__":
    unittest.main()
