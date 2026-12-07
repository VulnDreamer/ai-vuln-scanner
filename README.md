# AI Vuln Scanner

[![CI](https://github.com/VulnDreamer/ai-vuln-scanner/actions/workflows/ci.yml/badge.svg)](https://github.com/VulnDreamer/ai-vuln-scanner/actions/workflows/ci.yml)

## Try it in 10 seconds

```bash
git clone https://github.com/VulnDreamer/ai-vuln-scanner.git
cd ai-vuln-scanner
python scanner.py examples/vulnerable_example.py   # 10 findings, 9 High
python scanner.py examples/clean_example.py        # 0 findings
python scanner.py examples/taint_example.py        # 4 findings (taint-only flows)
python scanner.py examples/cross_file/             # 3 findings (cross-file flows)
```

A small Python CLI code vulnerability scanner. Give it a Python file or
directory and it reports likely vulnerabilities with a line number,
severity, explanation, and a suggested fix.

It combines heuristic / static rules with AST taint tracking
(source-to-sink data-flow analysis, see "AST taint tracking"
below): fast, explainable, and it needs **no API key** by default.
A local, no-network triage step cuts false positives, an optional
OpenAI-compatible LLM triage can be enabled (see "LLM triage"
below), and SARIF output, a severity filter, and ignore files are
included. v7 (0.7.0) adds **cross-file taint tracking**: scanning a
directory follows imports between files, so input entering in
`app.py` and reaching a sink in `db.py` is reported whole.
v6 added an Insecure TLS Verification rule (CWE-295);
v5 added three ways for other tools to run it: a
**GitHub Action**, a **pre-commit hook**, and an **MCP server**
for AI assistants — see below.

## What it detects

| Type | Severity | Example |
| --- | --- | --- |
| SQL Injection (CWE-89) | High | `cursor.execute(f"SELECT ... '{username}'")` |
| Cross-Site Scripting, XSS (CWE-79) | Medium | `return f"<h1>{name}</h1>"` without escaping |
| Command Injection (CWE-78) | High | `os.system(f"ping {host}")` |
| Path Traversal (CWE-22) | High | `open(user_path)` / `open(os.path.join("data", name))` |
| Server-Side Request Forgery, SSRF (CWE-918) | High | `requests.get(url)` with a user-controlled URL |
| Hardcoded Secret (CWE-798) | Medium/High | `API_KEY = "sk-live-..."` |
| Insecure Deserialization (CWE-502) | High | `pickle.loads(data)` / `yaml.load(data)` |
| Code Injection (CWE-94) | High | `eval(request.args.get("expr"))` (new in v4) |
| Insecure TLS Verification (CWE-295) | Medium | `requests.get(url, verify=False)` (new in v6) |

Notes:

- Function parameters are treated as user-controlled input.
  That is intentionally conservative for a learning scanner; the
  triage step below reduces false positives.
- Safe patterns are not flagged: parameterised queries
  (`execute("... %s ...", (value,))`), `html.escape()` output,
  `subprocess.run([...], shell=False)`, `shlex.quote()`,
  `int()` / `float()` casts, `os.path.basename()`,
  `urllib.parse.quote()`, constant URLs, secrets from
  `os.environ`, `json.loads()`, `yaml.safe_load()`, and TLS
  verification left on (the default, or `verify="/path/to/ca.pem"`).

## AST taint tracking

On by default for every `.py` file (`--ast` / `--taint`;
`--no-ast` / `--no-taint` restores v3 rules-only behaviour).
The taint analysis (`src/ai_vuln_scanner/taint.py`) tracks user
input from **sources** — function parameters, `input()`,
`sys.argv`, `os.environ` / `os.getenv()`, and `request.*`
attributes — through assignments, concatenation, f-strings,
`%` formatting, `.format()`, containers, and simple intra-file
helper-function returns, to **sinks**: SQL `execute` /
`executemany`, `os.system` / `subprocess` shell commands,
`open()` / `Path()` paths, `requests` / `urllib` URLs,
`eval` / `exec`, `pickle` / `yaml.load`, and HTML responses.

- Findings traced this way carry a `taint_path`, e.g.
  `param username -> query -> cursor.execute`, in the text, JSON
  and SARIF reports. A taint finding and a rule finding for the
  same type and line are merged into one, upgraded with the path.
- **Sanitisers** clear taint for the relevant sink:
  parameterised-query placeholders, `shlex.quote()` (command),
  `html.escape()` (XSS), `int()` / `float()` casts (all sinks),
  `os.path.basename()` (path), `urllib.parse.quote()` (SSRF).
  A sink the analysis proves sanitised — or whose variable was
  reassigned to a constant — also suppresses the matching
  flow-insensitive rule finding, so sanitised code stays clean
  even with `--no-llm`.
- **Guards** — allow-list membership/equality, `".." in x`
  checks, trusted-prefix `startswith(...)`, and
  `Path.resolve()` / `is_relative_to(...)` containment — clear
  taint on the branch where the check proves the value safe,
  including the early-exit form (`if bad: raise`). Dropping the
  corresponding rule finding remains local triage's job, so
  `--no-llm` still shows guarded code, as in v3.
- Files that do not parse fall back to a conservative line-based
  regex scan for obvious sink + interpolation combinations
  instead of being skipped (v3 skipped them; `--no-ast` keeps
  that behaviour).

`examples/taint_example.py` demonstrates the difference: 4
findings by default (helper-return SQL, `sys.argv` command,
`os.getenv` path, `request` eval), versus 2 with `--no-ast` —
both false positives on sanitised `int()` / `shlex.quote()` code,
while the four real flows are missed.

**Cross-file tracking (v7).** When you scan a directory, imports
between files in the tree are followed via function summaries:
which parameters flow to which sinks, and how return values
depend on parameters and sources. A tainted argument passed to
an imported function is reported at the sink, in the callee's
file, with a path crossing both files, e.g.
`request.args.get() -> name -> app.py: db.find_user() -> query ->
db.py: cursor.execute`; chains through intermediate modules work
too. Return summaries apply across files in both directions: a
helper that reads `input()` internally taints its callers, and a
sanitising helper (`return int(value)`) clears taint for them.
`examples/cross_file/` demonstrates all three (3 findings).
Scanning a single file keeps the intra-file behaviour.

Limitations: dynamic dispatch (`getattr`, registries), classes
instantiated across files, third-party library summaries and
files outside the scanned tree are not followed; may-analysis at
branches and loops; unknown function calls propagate taint from
their arguments. A callee sink is still reported from its own
parameter source even if every caller sanitises — cross-file
analysis upgrades the path, it does not suppress the finding.

## LLM triage

Default (no flag, no key needed): **local triage**. It re-reads the
source around a finding and drops it only when it can see an explicit
guard in the same function — e.g. `if ".." in filename: raise` for
Path Traversal, or an allow-list `startswith("https://...")` check for
SSRF. It also downgrades SSRF to Medium when only the URL path (not
the host) is user-controlled. Anything it cannot prove safe is kept,
and a changed finding carries a `triage_note` in the JSON report.

Optional LLM triage, stdlib only, no new dependencies:

```bash
export AI_VULN_SCANNER_LLM_API_KEY="..."   # or OPENAI_API_KEY
export AI_VULN_SCANNER_LLM_MODEL="gpt-4o-mini"          # optional
export AI_VULN_SCANNER_LLM_BASE_URL="https://api.openai.com/v1"  # optional
python scanner.py examples/ --llm
# or: AI_VULN_SCANNER_LLM=1 python scanner.py examples/
```

With `--llm` and no key set, the scanner falls back silently to
local triage and never fails the scan. `--no-llm` disables all
triage and shows raw heuristic findings (19 findings on `examples/`,
vs 17 with the default local triage, because the two guarded safe
cases in `clean_example.py` are then flagged).

Keys are read only from environment variables. Never commit a key;
there is no `.env` support and no key is written to any report.

## Install

Python 3.10+ only, no third-party dependencies.

```bash
git clone https://github.com/VulnDreamer/ai-vuln-scanner.git
cd ai-vuln-scanner
# no pip install needed
```

## Run

```bash
# Scan one file (text report)
python scanner.py examples/vulnerable_example.py

# Scan several files/directories into one report (v5; this is
# how the pre-commit hook passes staged filenames)
python scanner.py file1.py file2.py src/

# Scan a directory, JSON output
python scanner.py examples/ --json

# Write the report to a file
python scanner.py examples/ --json --output report.json

# Enable LLM triage (optional, needs an API key in env)
python scanner.py examples/ --llm

# SARIF output for GitHub code scanning (see "SARIF output" below)
python scanner.py examples/ --format sarif --output results.sarif
# or: python scanner.py examples/ --sarif --output results.sarif

# Only High findings (also: --severity High)
python scanner.py examples/ --min-severity High

# Silence known findings with an ignore file
python scanner.py examples/ --ignore-file .ai-vuln-scanner-ignore

# v3 rules only, no AST taint tracking
python scanner.py examples/ --no-ast
```

Exit code is `1` when findings remain after filtering, `0` when
clean — so CI can fail the build on new findings.

## Example output

```
AI Vuln Scanner — report
Files scanned: 1  |  Findings: 10  (High: 9, Medium: 1, Low: 0)

[1] High — SQL Injection — examples/vulnerable_example.py:27
    SQL Injection (CWE-89)
    Why: A SQL query is built from user-controlled input instead of
    using a parameterised query. ... (taint: param username -> query
    -> cursor.execute)
    Fix: Use a parameterised query, e.g. cursor.execute(
    "SELECT * FROM users WHERE name = %s", (username,)) ...
    Taint: param username -> query -> cursor.execute
```

JSON output has the same fields under `findings[]`:
`file`, `line`, `column`, `type`, `severity`, `title`,
`explanation`, `fix`, `code`, plus a `summary`, a `triage_note`
when triage changed a finding, and a `taint_path` when the taint
analysis traced the flow. The summary also carries
`ignored_count` — how many findings an ignore file dropped.

## SARIF output

```bash
python scanner.py examples/ --format sarif --output results.sarif
```

This writes a SARIF 2.1.0 document (`$schema`
https://json.schemastore.org/sarif-2.1.0.json): one rule per
vulnerability type (`AI-VULN-001` … `AI-VULN-009`, with the CWE in
`properties.cwe`), and one result per finding with `ruleId`,
`level` (`High` → `error`, `Medium` → `warning`, `Low` → `note`),
a message (explanation + fix), and a location
(`artifactLocation.uri` relative to the working directory,
`region.startLine` / `startColumn`). It is the format GitHub code
scanning and other SARIF consumers expect, so it can be uploaded
directly — see "CI" below.

## Severity filter

```bash
python scanner.py examples/ --min-severity High    # only High findings
python scanner.py examples/ --min-severity Medium  # High + Medium
```

`--severity` is an alias for `--min-severity`. The summary counts
and the exit code follow the filtered results: exit `1` only when
findings at or above the threshold remain.

## Ignore file

To silence a known finding (a false positive you have reviewed, or
a deliberate exception), add a rule to an ignore file. One rule
per line, format `file:line:type`, any field may be `*`:

```
# .ai-vuln-scanner-ignore
examples/vulnerable_example.py:66:Hardcoded Secret
*:*:Hardcoded Secret
legacy.py:*:*
*:*:*Injection
```

`#` starts a comment, blank lines are ignored, and malformed
lines are skipped. The file field matches the scanned path, its
basename, or a path suffix. The type field supports `fnmatch`
wildcards (e.g. `*Injection`).

The scanner auto-loads `.ai-vuln-scanner-ignore` from the working
directory or the scanned directory when one exists (see
`.ai-vuln-scanner-ignore.example` for a template). Pass an explicit
file with `--ignore-file PATH`, or disable auto-loading with
`--no-ignore-file`. Ignored findings are dropped before the report
is built and counted in the summary as `ignored_count`.

## CI

`.github/workflows/ci.yml` runs on every push and pull request to
`main`, on Python 3.10 and 3.12. It runs the tests, scans the clean
example (which must pass), scans `examples/` into `results.sarif`,
uploads the SARIF as a build artifact, and uploads it to GitHub
code scanning with `github/codeql-action/upload-sarif@v4`.

The upload step needs the `security-events: write` permission,
which the workflow already requests. If the upload fails with a
permissions error, enable code scanning uploads in the repository
Settings: **Settings > Code security > Code scanning**.

## Use as a GitHub Action

Run the scanner in any other repository's workflow and upload the
SARIF to GitHub code scanning:

```yaml
name: Security scan
on: [push, pull_request]

permissions:
  contents: read
  security-events: write   # needed by upload-sarif

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v6

      - name: Scan with ai-vuln-scanner
        id: scan
        uses: VulnDreamer/ai-vuln-scanner@main
        with:
          path: .                 # file/dir to scan, relative to your repo
          # min-severity: High    # optional: only High and above
          # format: sarif         # sarif (default) | json | text
          # sarif-file: results.sarif
          # fail-on-findings: "true"   # default; "false" = report-only
          # python-version: "3.12"

      - name: Upload SARIF to GitHub code scanning
        if: always()   # upload even when the scan step failed the gate
        uses: github/codeql-action/upload-sarif@v4
        with:
          sarif_file: ${{ steps.scan.outputs.sarif-file }}
```

It is a composite action (`action.yml` in this repo): it sets up
Python and runs the scanner from the action's own checkout against
your workspace, so SARIF paths are relative to your repo root and
a `.ai-vuln-scanner-ignore` in your repo is picked up. By default
(`fail-on-findings: "true"`) the step fails when findings remain,
acting as a security gate — the SARIF file and the outputs
(`sarif-file`, `findings-count`) are still produced first, hence
`if: always()` on the upload step. Set `fail-on-findings: "false"`
for report-only runs. With `format: json` or `text` the report is
printed to the job log instead of written to `sarif-file`. Pin
`@main` to a commit SHA if you want reproducible runs.

## Use with pre-commit

Add the hook to your repo's `.pre-commit-config.yaml`
([pre-commit](https://pre-commit.com) framework):

```yaml
repos:
  - repo: https://github.com/VulnDreamer/ai-vuln-scanner
    rev: main   # pin a commit SHA or tag for reproducibility
    hooks:
      - id: ai-vuln-scanner
        # args: [--min-severity, High]   # optional extra CLI options
```

pre-commit installs this repo into an isolated Python environment
and runs the `ai-vuln-scanner` console script on the staged
Python files. The hook fails (blocking the commit) when findings
remain; a `.ai-vuln-scanner-ignore` in your repo is honoured.

## Use as an MCP server

`mcp_server.py` is a [Model Context Protocol](https://modelcontextprotocol.io)
server over stdio (JSON-RPC 2.0, standard library only — no `mcp`
SDK to install), so MCP clients such as Claude Code or Cursor can
call the scanner as tools: `scan_code` (scan a source string),
`scan_path` (scan a local file/directory on the machine running
the server), and `list_rules` (the 9 types with CWE/severity).
Clone this repo, then point your client at it, e.g.:

```json
{
  "mcpServers": {
    "ai-vuln-scanner": {
      "command": "python",
      "args": ["/path/to/ai-vuln-scanner/mcp_server.py"]
    }
  }
}
```

Tool results carry the same report shape as the CLI `--json`
output (findings with line, severity, explanation, fix, and
`taint_path`; hardcoded secrets redacted). No network, no API key.

## Tests

```bash
python -m unittest discover -s tests -v
```

## Project layout

```
scanner.py                    # CLI entry point (runs from a checkout)
action.yml                    # composite GitHub Action (v5)
.pre-commit-hooks.yaml        # pre-commit hook definition (v5)
mcp_server.py                 # MCP server, stdio JSON-RPC, stdlib only (v5)
pyproject.toml                # packaging: ai-vuln-scanner console script
skills/ai-vuln-scanner/
  SKILL.md                    # Agent Skill for AI assistants
.github/workflows/ci.yml      # tests + scan + SARIF upload on push/PR
.ai-vuln-scanner-ignore.example  # ignore-file template (copy to .ai-vuln-scanner-ignore)
src/ai_vuln_scanner/
  cli.py                      # CLI implementation (multi-path, v5)
  scanner.py                  # parse + scan files / directories, merge + triage
  rules.py                    # heuristic detectors (9 types)
  taint.py                    # AST taint tracking, cross-file in v7
  report.py                   # text + JSON + SARIF report rendering
  filtering.py                # --min-severity and ignore-file support
  llm.py                      # LocalTriage (default), NullTriage, OpenAITriage
examples/
  vulnerable_example.py       # deliberately vulnerable (10 findings)
  clean_example.py            # safe patterns, should report nothing
  taint_example.py            # flows only taint tracking catches (4 findings)
  cross_file/                 # app.py -> db.py flows (3 findings, v7)
tests/
  test_scanner.py             # unittest, stdlib only
  test_mcp.py                 # MCP protocol + tools (v5)
  test_integrations.py        # Action / pre-commit / multi-file CLI (v5)
```

## Version

- **v7 (0.7.0)** — cross-file taint tracking: scanning a
  directory follows imports between files via function summaries
  (parameters to sinks, parameters/sources to return values,
  multi-hop chains), reporting flows whole with taint paths that
  name both files; sanitising helpers clear taint across files.
  New `examples/cross_file/` (3 findings); `examples/` totals 17
  (19 with `--no-llm`); tests 75/75.
- **v6 (0.6.0)** — new Insecure TLS Verification rule
  (CWE-295, `AI-VULN-009`): flags `verify=False` on
  requests/httpx/session calls, `ssl._create_unverified_context()`,
  and `verify_mode = ssl.CERT_NONE`. No user input needed — the
  disabled check is the bug. Example counts unchanged
  (vulnerable 10, clean 0, `examples/` 14); tests 70/70.
- **v5 (0.5.0)** — integrations: a composite GitHub Action
  (`action.yml`, SARIF by default, `fail-on-findings` gate,
  `sarif-file` / `findings-count` outputs), a pre-commit hook
  (`.pre-commit-hooks.yaml` + `pyproject.toml` console script),
  and an MCP server (`mcp_server.py`, stdio JSON-RPC 2.0, stdlib
  only; `scan_code` / `scan_path` / `list_rules` tools). The CLI
  now accepts several paths in one run (and `--version`); single
  path behaviour and all example counts are unchanged.
- **v4 (0.4.0)** — AST taint tracking (`taint.py`, on by default,
  `--no-ast` for v3 behaviour): flow-sensitive source-to-sink
  analysis with sanitisers, guards, helper-function summaries,
  `taint_path` reporting, deduplication/suppression merging with
  the rules, a regex fallback for unparseable files, and a new
  Code Injection (CWE-94) type for `eval` / `exec` of user input.
  Example counts unchanged: vulnerable 10 (9 High), clean 0;
  `examples/` totals 14 with the new `taint_example.py`.
- **v3 (0.3.0)** — SARIF 2.1.0 output (`--format sarif` /
  `--sarif`), `--min-severity` / `--severity` filtering, ignore
  files (`.ai-vuln-scanner-ignore`, `--ignore-file`), and a CI
  workflow (Python 3.10 + 3.12, tests, SARIF artifact + code
  scanning upload).
- **v2 (0.2.0)** — LLM triage (local default, optional OpenAI-compatible),
  plus Path Traversal, SSRF, Hardcoded Secret and Insecure
  Deserialization rules. 10 findings on the vulnerable example
  (was 4 in v1), 0 on the clean example.
- **v1 (0.1.0)** — SQL Injection, XSS, Command Injection only.

## Use as an AI skill

AI assistants (Muse, Codex, and other Agent Skills–compatible
tools) can use this scanner directly via
[`skills/ai-vuln-scanner/SKILL.md`](skills/ai-vuln-scanner/SKILL.md).
Copy or symlink that folder into your agent's skills directory, or
point the agent at this repository. The skill covers when to scan,
the exact commands, exit codes and SARIF output, how to interpret
findings, and the safety boundaries (only scan code you own or are
authorised to test; findings are heuristic; redact secrets).

## Roadmap

- More languages and more rules (e.g. more SSRF / secret patterns)
- ~~Cross-module taint tracking (summaries across files)~~ —
  done in v7
- ~~GitHub Action and pre-commit hook so other repos can run it in
  CI~~ — done in v5, together with the MCP server
- Publish releases (tagged versions for the Action / pre-commit
  `rev`, PyPI package)

## Contributors

- KeyStone (VulnDreamer) — project owner, direction and security review
- Muse — AI assistant, built v1 scanner, rules, reports, tests and skill

## License

MIT — see `LICENSE`. Only scan code you own or are authorised to test.
