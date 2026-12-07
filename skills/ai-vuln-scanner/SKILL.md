---
name: ai-vuln-scanner
description: Scan Python code the user owns or is authorised to test for likely vulnerabilities (SQL injection, XSS, command injection, path traversal, SSRF, hardcoded secrets, insecure deserialization, code injection, insecure TLS verification) with line numbers, severity, explanation, taint path, and a suggested fix. AST taint tracking follows user input from sources (parameters, input(), sys.argv, os.environ, request.*) through assignments and helper functions to sinks, recognising sanitisers and guards. Use when the user asks to scan, audit, or review code for security issues, check a file or repo before shipping, or produce SARIF for GitHub code scanning. Runs locally, no API key.
---

# AI Vuln Scanner

Heuristic / static-rule Python code vulnerability scanner with AST
taint tracking (on by default), local triage by default and
optional LLM triage. v7 (0.7.0) adds cross-file taint tracking
(scanning a directory follows imports between files); v6 added an
Insecure TLS Verification rule (CWE-295); v5 also ships a GitHub Action, a
pre-commit hook, and an MCP server (see "Other ways to run it").
Repository: https://github.com/VulnDreamer/ai-vuln-scanner

Findings are *likely* vulnerabilities, not proof. Verify each one in
context before reporting it as a real issue or filing anything.

## When to use

- The user asks to scan, audit, or security-review Python code, a
  file, or a directory they own or are authorised to test.
- The user wants a pre-ship check, a CI gate, or SARIF output for
  GitHub code scanning.
- The user pastes code and asks whether it is vulnerable to SQL
  injection, XSS, command injection, path traversal, SSRF,
  hardcoded secrets, insecure deserialization, code injection
  (`eval` / `exec` of user input), or disabled TLS verification
  (`verify=False`).

Do not scan code the user does not own or has no permission to test,
and do not use findings against third-party systems.

## How to run

Python 3.10+, standard library only, no API key, no network by default.

```bash
git clone https://github.com/VulnDreamer/ai-vuln-scanner.git
cd ai-vuln-scanner

# Scan a file or directory (text report); several paths at once
# are scanned into one report
python scanner.py path/to/code.py
python scanner.py path/to/project/
python scanner.py file1.py file2.py src/

# JSON output (best for agents parsing the result)
python scanner.py path/to/project/ --json

# SARIF 2.1.0 for GitHub code scanning
python scanner.py path/to/project/ --format sarif --output results.sarif

# Only High severity and above
python scanner.py path/to/project/ --min-severity High

# Write the report to a file
python scanner.py path/to/project/ --json --output report.json

# AST taint tracking is on by default; --no-ast = v3 rules only
python scanner.py path/to/project/ --no-ast
```

Exit code: `0` when no findings are reported, `1` when findings are
reported — so scripts and CI can branch on the result.

Ignore files: `--ignore-file FILE`, or auto-loaded
`.ai-vuln-scanner-ignore` in the working or scanned directory
(format `file:line:type`, `*` wildcards; see
`.ai-vuln-scanner-ignore.example`). `--no-ignore-file` disables it.
Ignored findings are counted as `summary.ignored_count` in JSON.

Optional LLM triage: pass `--llm` with
`AI_VULN_SCANNER_LLM_API_KEY` (or `OPENAI_API_KEY`) set in the
environment. Without a key it falls back silently to local triage.
`--no-llm` shows raw heuristic findings. Never put a key in a
command, file, or report — environment variables only.

## What it detects

| Type | CWE | Severity |
| --- | --- | --- |
| SQL Injection | CWE-89 | High |
| Cross-Site Scripting (XSS) | CWE-79 | Medium |
| Command Injection | CWE-78 | High |
| Path Traversal | CWE-22 | High |
| Server-Side Request Forgery (SSRF) | CWE-918 | High |
| Hardcoded Secret | CWE-798 | Medium/High |
| Insecure Deserialization | CWE-502 | High |
| Code Injection | CWE-94 | High |
| Insecure TLS Verification | CWE-295 | Medium |

Function parameters are treated as user-controlled input —
intentionally conservative. AST taint tracking (default on,
`--no-ast` disables) also follows `input()`, `sys.argv`,
`os.environ` / `os.getenv()` and `request.*` through assignments,
string building and helper returns to sinks, and
reports a `taint_path` (e.g. `param username -> query ->
cursor.execute`) in text/JSON/SARIF output. Scanning a directory
also follows imports across files (v7): input entering in
`app.py` and reaching a sink in `db.py` is reported at the sink
with a path naming both files, multi-hop chains included, and
sanitising helpers clear taint for callers in other files.
Dynamic dispatch, cross-file class instantiation and third-party
libraries are not followed. Sanitisers
(parameterised queries, `shlex.quote()`, `html.escape()`,
`int()` / `float()` casts, `os.path.basename()`,
`urllib.parse.quote()`) clear taint and suppress the matching
rule finding; allow-list / traversal / trusted-prefix /
containment guards clear taint on the safe branch, with local
triage dropping the rule finding. Local triage also records a
`triage_note` when it changes a finding. Safe patterns
(parameterised queries, `html.escape()`,
`subprocess.run([...], shell=False)`, `os.path.basename()`,
secrets from `os.environ`, `json.loads()`, `yaml.safe_load()`)
are not flagged. Unparseable files get a conservative regex
fallback scan instead of being skipped.

SARIF output uses rules `AI-VULN-001`–`AI-VULN-009` for the nine
types above, mapping High → error, Medium → warning, Low → note.

## Interpreting findings

For each finding, report: file and line, type and CWE, severity, why
it is flagged, and the suggested fix. Then verify in context:

- Is the flagged input actually user-controlled in this code?
- Is there a guard, allow-list, or parameterisation the scanner
  could not see?
- For hardcoded secrets, the secret literal is redacted in reports —
  keep it redacted. Advise rotating the secret and moving it to an
  environment variable; never quote the real value back.

Group findings by severity, lead with High, and say plainly when a
scan finds nothing — that means no *known patterns* were found, not
that the code is proven secure.

## Safety boundaries

- Only scan code the user owns or is explicitly authorised to test.
- Findings are heuristic. Do not file CVEs, issues, or disclosure
  reports from raw scanner output without manually verifying the
  vulnerability, version, and impact first.
- Do not exploit a finding against a live system, and do not help
  turn a finding into an attack on someone else's system. Fixing
  and verifying in the user's own code is the job.
- Redact secrets everywhere: reports, chat, commits, and issues.
- Default mode makes no network calls. The optional LLM triage is
  the only network call, and only with `--llm` plus a key set.

## Examples (verified)

```bash
python scanner.py examples/vulnerable_example.py
# 10 findings (High 9, Medium 1), exit 1

python scanner.py examples/clean_example.py
# 0 findings, exit 0

python scanner.py examples/vulnerable_example.py --min-severity High
# 9 findings

python scanner.py examples/vulnerable_example.py --format sarif
# SARIF 2.1.0, 10 results, 8 rules

python scanner.py examples/taint_example.py
# 4 findings (helper-return SQL, sys.argv command, os.getenv path,
# request eval), each with a Taint: path, exit 1

python scanner.py examples/taint_example.py --no-ast
# 2 findings, both false positives on sanitised code; the four
# real taint flows above are missed without taint tracking

python scanner.py examples/cross_file/
# 3 findings with taint paths crossing app.py and db.py
```

## Other ways to run it (v5)

- **MCP server** — `mcp_server.py` in the repo root speaks MCP
  over stdio (JSON-RPC 2.0, stdlib only). If your client supports
  MCP, prefer its tools over shelling out: `scan_code` (source
  string, optional `filename` / `min_severity`), `scan_path`
  (local file/directory), `list_rules` (9 types with CWE). Client
  config: `{"mcpServers": {"ai-vuln-scanner": {"command": "python",
  "args": ["/path/to/ai-vuln-scanner/mcp_server.py"]}}}`. Results
  match the CLI `--json` report shape, secrets redacted.
- **GitHub Action** — suggest this when the user wants the scan in
  another repo's CI: `uses: VulnDreamer/ai-vuln-scanner@main`
  (inputs `path`, `min-severity`, `format` sarif/json/text,
  `sarif-file`, `fail-on-findings` default `"true"`,
  `python-version`; outputs `sarif-file`, `findings-count`), then
  `github/codeql-action/upload-sarif@v4` with `if: always()` and
  the `security-events: write` permission. Full snippet in the
  README.
- **pre-commit** — hook id `ai-vuln-scanner` from
  `https://github.com/VulnDreamer/ai-vuln-scanner` (pin `rev`);
  it scans staged Python files and blocks the commit on findings.

## Tests

```bash
python -m unittest discover -s tests -v   # 68 tests
```
