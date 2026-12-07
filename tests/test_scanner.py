"""Tests for the scanner (stdlib unittest only)."""

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from ai_vuln_scanner.filtering import (
    apply_ignore,
    filter_by_severity,
    load_ignore_rules,
    normalise_severity,
    parse_ignore_text,
)
from ai_vuln_scanner.llm import LocalTriage, NullTriage, OpenAITriage
from ai_vuln_scanner.report import build_report, render_sarif
from ai_vuln_scanner.scanner import (
    scan_file,
    scan_path,
    scan_path_with_counts,
    scan_source,
)

ROOT = Path(__file__).resolve().parents[1]


class TestScanner(unittest.TestCase):
    def test_vulnerable_example_flags_all_seven_types(self):
        _, findings = scan_file(ROOT / "examples" / "vulnerable_example.py")
        types = {f.vuln_type for f in findings}
        self.assertIn("SQL Injection", types)
        self.assertIn("Cross-Site Scripting (XSS)", types)
        self.assertIn("Command Injection", types)
        self.assertIn("Path Traversal", types)
        self.assertIn("Server-Side Request Forgery (SSRF)", types)
        self.assertIn("Hardcoded Secret", types)
        self.assertIn("Insecure Deserialization", types)
        # v1 had 4; v2 adds 2x Path Traversal, 1x SSRF, 1x Secret, 2x Deser.
        self.assertEqual(len(findings), 10)

    def test_clean_example_has_no_findings(self):
        _, findings = scan_file(ROOT / "examples" / "clean_example.py")
        self.assertEqual(findings, [])

    def test_scan_directory(self):
        results = scan_path(ROOT / "examples")
        total = sum(len(f) for _, f in results)
        # 10 vulnerable + 0 clean + 4 taint + 3 cross-file.
        self.assertEqual(total, 17)

    def test_new_rules_individually(self):
        cases = {
            "Path Traversal": "import os\ndef f(p):\n    return open(p).read()\n",
            "Server-Side Request Forgery (SSRF)": "import requests\ndef f(u):\n    return requests.get(u).text\n",
            "Hardcoded Secret": 'API_KEY = "sk-live-1234567890abcdef"\n',
            "Insecure Deserialization": "import pickle\ndef f(d):\n    return pickle.loads(d)\n",
        }
        for vuln_type, src in cases.items():
            with self.subTest(vuln_type=vuln_type):
                findings = scan_source(src, triage=NullTriage())
                self.assertIn(vuln_type, {f.vuln_type for f in findings})

    def test_hardcoded_secret_ignores_placeholders_and_env(self):
        src = (
            'API_KEY = "xxx"\n'
            'PASSWORD = "TODO-change-me"\n'
            'TOKEN = os.environ.get("TOKEN")\n'
            'SECRET = "short"\n'
        )
        self.assertEqual(scan_source(src, triage=NullTriage()), [])

    def test_yaml_safe_load_is_not_flagged(self):
        src = "import yaml\ndef f(d):\n    return yaml.safe_load(d)\n"
        self.assertEqual(scan_source(src, triage=NullTriage()), [])

    def test_insecure_tls_verify_false_flagged(self):
        cases = [
            'import requests\ndef f():\n    return requests.get("https://example.com", verify=False)\n',
            'import httpx\ndef f():\n    return httpx.post("https://example.com", verify=False)\n',
            'def f(session):\n    return session.get("https://example.com", verify=False)\n',
            "import ssl\nctx = ssl._create_unverified_context()\n",
            "import ssl\nctx = ssl.create_default_context()\nctx.verify_mode = ssl.CERT_NONE\n",
        ]
        for src in cases:
            with self.subTest(src=src):
                findings = scan_source(src, triage=NullTriage())
                tls = [f for f in findings if f.vuln_type == "Insecure TLS Verification"]
                self.assertEqual(len(tls), 1)
                self.assertEqual(tls[0].severity, "Medium")
                self.assertIn("CWE-295", tls[0].title)

    def test_secure_tls_not_flagged(self):
        cases = [
            'import requests\ndef f():\n    return requests.get("https://example.com")\n',
            'import requests\ndef f():\n    return requests.get("https://example.com", verify=True)\n',
            'import requests\ndef f():\n    return requests.get("https://example.com", verify="/etc/ssl/ca.pem")\n',
            "import ssl\nctx = ssl.create_default_context()\n",
            # verify=False on a non-HTTP helper is not a TLS issue.
            "def f(checker):\n    return checker.get(\"item\", verify=False)\n",
        ]
        for src in cases:
            with self.subTest(src=src):
                findings = scan_source(src, triage=NullTriage())
                self.assertNotIn(
                    "Insecure TLS Verification", {f.vuln_type for f in findings}
                )


class TestTriage(unittest.TestCase):
    GUARDED_PATH = (
        "import os\n"
        "def read_file(filename):\n"
        '    if ".." in filename:\n'
        '        raise ValueError("bad")\n'
        "    with open(filename) as f:\n"
        "        return f.read()\n"
    )
    CONSTANT_HOST_SSRF = (
        "import requests\n"
        "def fetch(user_id):\n"
        '    return requests.get(f"https://api.example.com/{user_id}").text\n'
    )

    def test_null_triage_keeps_guarded_path(self):
        findings = scan_source(self.GUARDED_PATH, triage=NullTriage())
        self.assertEqual([f.vuln_type for f in findings], ["Path Traversal"])

    def test_local_triage_drops_guarded_path(self):
        findings = scan_source(self.GUARDED_PATH, triage=LocalTriage())
        self.assertEqual(findings, [])

    def test_local_triage_downgrades_constant_host_ssrf(self):
        findings = scan_source(self.CONSTANT_HOST_SSRF, triage=LocalTriage())
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, "Medium")
        self.assertIn("downgraded", findings[0].triage_note)

    def test_default_triage_is_local(self):
        # Default scan_source() drops the guarded case, like LocalTriage.
        self.assertEqual(scan_source(self.GUARDED_PATH), [])

    def test_openai_triage_without_key_falls_back(self):
        env = {k: v for k, v in os.environ.items()
               if k not in {"AI_VULN_SCANNER_LLM_API_KEY", "OPENAI_API_KEY"}}
        with mock.patch.dict(os.environ, env, clear=True):
            triage = OpenAITriage()
            self.assertIsNone(triage.api_key)
            findings = scan_source(self.GUARDED_PATH, triage=triage)
            # Local triage inside OpenAITriage still drops the guarded case.
            self.assertEqual(findings, [])
            kept = scan_source(
                "import requests\ndef f(u):\n    return requests.get(u).text\n",
                triage=triage,
            )
            self.assertEqual(len(kept), 1)
            self.assertEqual(kept[0].vuln_type, "Server-Side Request Forgery (SSRF)")

    def test_finding_to_dict_includes_triage_note_when_set(self):
        findings = scan_source(self.CONSTANT_HOST_SSRF, triage=LocalTriage())
        d = findings[0].to_dict()
        self.assertIn("triage_note", d)
        self.assertNotIn("triage_note", scan_source(
            "import requests\ndef f(u):\n    return requests.get(u).text\n",
            triage=NullTriage(),
        )[0].to_dict())


class TestSarif(unittest.TestCase):
    def _sarif_for(self, path):
        _, findings = scan_file(path)
        report = build_report([(str(path), findings)])
        return report, render_sarif(report)

    def test_sarif_structure(self):
        report, sarif = self._sarif_for(ROOT / "examples" / "vulnerable_example.py")
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(sarif["$schema"], "https://json.schemastore.org/sarif-2.1.0.json")
        run = sarif["runs"][0]
        driver = run["tool"]["driver"]
        self.assertEqual(driver["name"], "ai-vuln-scanner")
        self.assertEqual(driver["version"], "0.7.0")
        self.assertEqual(driver["informationUri"], "https://github.com/VulnDreamer/ai-vuln-scanner")
        # One rule per known vulnerability type, stable IDs.
        self.assertEqual(len(driver["rules"]), 9)
        self.assertEqual(
            [r["id"] for r in driver["rules"]],
            [f"AI-VULN-00{i}" for i in range(1, 10)],
        )
        self.assertEqual(len(run["results"]), 10)
        self.assertEqual(report["summary"]["total_findings"], 10)

    def test_sarif_level_mapping_and_locations(self):
        _, sarif = self._sarif_for(ROOT / "examples" / "vulnerable_example.py")
        results = sarif["runs"][0]["results"]
        by_type = {}
        for r in results:
            by_type.setdefault(r["properties"]["vuln_type"], []).append(r)
        # High -> error, Medium (XSS) -> warning.
        self.assertEqual(by_type["SQL Injection"][0]["level"], "error")
        self.assertEqual(by_type["Cross-Site Scripting (XSS)"][0]["level"], "warning")
        self.assertEqual(by_type["SQL Injection"][0]["ruleId"], "AI-VULN-001")
        self.assertEqual(by_type["Hardcoded Secret"][0]["ruleId"], "AI-VULN-006")
        for r in results:
            loc = r["locations"][0]["physicalLocation"]
            self.assertTrue(loc["artifactLocation"]["uri"].endswith("vulnerable_example.py"))
            self.assertGreaterEqual(loc["region"]["startLine"], 1)
            self.assertGreaterEqual(loc["region"]["startColumn"], 1)
            self.assertIn("Fix:", r["message"]["text"])

    def test_sarif_with_no_findings(self):
        _, sarif = self._sarif_for(ROOT / "examples" / "clean_example.py")
        self.assertEqual(sarif["runs"][0]["results"], [])
        # Rules are still declared, so the document stays valid.
        self.assertEqual(len(sarif["runs"][0]["tool"]["driver"]["rules"]), 9)

    def test_sarif_is_json_serialisable(self):
        _, sarif = self._sarif_for(ROOT / "examples" / "vulnerable_example.py")
        self.assertEqual(json.loads(json.dumps(sarif))["version"], "2.1.0")


class TestFiltering(unittest.TestCase):
    def _vulnerable(self):
        return scan_file(ROOT / "examples" / "vulnerable_example.py")[1]

    def test_filter_by_severity(self):
        findings = self._vulnerable()
        self.assertEqual(len(filter_by_severity(findings, "High")), 9)
        self.assertEqual(len(filter_by_severity(findings, "Medium")), 10)
        self.assertEqual(len(filter_by_severity(findings, "Low")), 10)
        self.assertEqual(len(filter_by_severity(findings, None)), 10)

    def test_normalise_severity_rejects_unknown(self):
        with self.assertRaises(ValueError):
            normalise_severity("Critical")
        self.assertEqual(normalise_severity("high"), "High")

    def test_parse_ignore_text(self):
        rules = parse_ignore_text(
            "# a comment\n"
            "\n"
            "examples/vulnerable_example.py:66:Hardcoded Secret\n"
            "not-a-valid-line\n"
            "*:*:Hardcoded Secret\n"
        )
        self.assertEqual(len(rules), 2)
        self.assertEqual(rules[0].line, 66)
        self.assertIsNone(rules[1].line)

    def test_ignore_specific_finding(self):
        _, findings = scan_file(ROOT / "examples" / "vulnerable_example.py")
        results = [(str(ROOT / "examples" / "vulnerable_example.py"), findings)]
        rules = parse_ignore_text("examples/vulnerable_example.py:66:Hardcoded Secret\n")
        filtered, ignored = apply_ignore(results, rules)
        self.assertEqual(ignored, 1)
        self.assertEqual(sum(len(f) for _, f in filtered), 9)
        self.assertNotIn("Hardcoded Secret", {f.vuln_type for _, fs in filtered for f in fs})

    def test_ignore_wildcards(self):
        _, findings = scan_file(ROOT / "examples" / "vulnerable_example.py")
        path = str(ROOT / "examples" / "vulnerable_example.py")
        # Type wildcard drops only the secret.
        filtered, ignored = apply_ignore(
            [(path, findings)], parse_ignore_text("*:*:Hardcoded Secret\n"))
        self.assertEqual((ignored, sum(len(f) for _, f in filtered)), (1, 9))
        # File wildcard drops everything in that file.
        filtered, ignored = apply_ignore(
            [(path, findings)], parse_ignore_text("vulnerable_example.py:*:*\n"))
        self.assertEqual((ignored, sum(len(f) for _, f in filtered)), (10, 0))
        # Type glob: all *Injection findings (SQL + command, 3 total).
        filtered, ignored = apply_ignore(
            [(path, findings)], parse_ignore_text("*:*:*Injection\n"))
        self.assertEqual(ignored, 3)

    def test_scan_path_min_severity_and_counts(self):
        results = scan_path(ROOT / "examples" / "vulnerable_example.py", min_severity="High")
        self.assertEqual(sum(len(f) for _, f in results), 9)
        results, ignored = scan_path_with_counts(
            ROOT / "examples" / "vulnerable_example.py",
            ignore_rules=parse_ignore_text("*:*:Hardcoded Secret\n"),
        )
        self.assertEqual(ignored, 1)
        self.assertEqual(sum(len(f) for _, f in results), 9)

    def test_load_ignore_rules_missing_file(self):
        self.assertEqual(load_ignore_rules(ROOT / "does-not-exist.ignore"), [])


class TestCliSarifAndFilters(unittest.TestCase):
    def _run_cli(self, *argv, cwd=None):
        return subprocess.run(
            [sys.executable, "scanner.py", *argv],
            cwd=cwd or ROOT, capture_output=True, text=True, timeout=60,
        )

    def test_cli_format_sarif(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "results.sarif"
            proc = self._run_cli(
                "examples/", "--format", "sarif", "--output", str(out))
            # Exit 1: the vulnerable example has findings by design.
            self.assertEqual(proc.returncode, 1)
            sarif = json.loads(out.read_text(encoding="utf-8"))
            self.assertEqual(sarif["version"], "2.1.0")
            self.assertEqual(len(sarif["runs"][0]["results"]), 17)

    def test_cli_sarif_flag_and_min_severity(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "results.sarif"
            proc = self._run_cli("examples/", "--sarif", "--output", str(out))
            self.assertEqual(proc.returncode, 1)
            self.assertEqual(
                len(json.loads(out.read_text(encoding="utf-8"))["runs"][0]["results"]), 17)
        proc = self._run_cli(
            "examples/vulnerable_example.py", "--min-severity", "High")
        self.assertEqual(proc.returncode, 1)
        self.assertIn("Findings: 9", proc.stdout)
        proc = self._run_cli("examples/clean_example.py", "--min-severity", "High")
        self.assertEqual(proc.returncode, 0)
        self.assertIn("No issues found.", proc.stdout)

    def test_cli_ignore_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            ignore = Path(tmp) / "ignore.txt"
            ignore.write_text("*:*:Hardcoded Secret\n", encoding="utf-8")
            proc = self._run_cli(
                "examples/vulnerable_example.py", "--ignore-file", str(ignore))
            self.assertEqual(proc.returncode, 1)
            self.assertIn("Findings: 9", proc.stdout)
            self.assertIn("Ignored findings: 1", proc.stdout)

    def test_cli_bad_severity(self):
        proc = self._run_cli("examples/", "--min-severity", "Critical")
        self.assertEqual(proc.returncode, 2)
        self.assertIn("unknown severity", proc.stderr)


class TestTaint(unittest.TestCase):
    """v4 AST taint tracking (taint.py), merged with the v3 rules."""

    def _types(self, src, **kwargs):
        return [f.vuln_type for f in scan_source(src, **kwargs)]

    def test_tainted_flow_through_intermediate_variables(self):
        src = (
            "def f(cur):\n"
            "    raw = input()\n"
            "    name = raw.strip()\n"
            "    query = 'SELECT * FROM users WHERE name = ' + name\n"
            "    cur.execute(query)\n"
        )
        findings = scan_source(src, triage=NullTriage())
        self.assertEqual([f.vuln_type for f in findings], ["SQL Injection"])
        self.assertEqual(
            findings[0].taint_path,
            "input() -> raw -> name -> query -> cur.execute",
        )
        self.assertIn("taint: input()", findings[0].explanation)
        self.assertEqual(findings[0].to_dict()["taint_path"],
                         findings[0].taint_path)

    def test_fstring_percent_and_format_sql(self):
        cases = [
            "def f(cur, name):\n    cur.execute(f\"SELECT * FROM t WHERE n='{name}'\")\n",
            "def f(cur, name):\n    cur.execute('SELECT * FROM t WHERE n=%s' % name)\n",
            "def f(cur, name):\n    cur.execute('SELECT * FROM t WHERE n={}'.format(name))\n",
        ]
        for src in cases:
            with self.subTest(src=src):
                self.assertEqual(self._types(src, triage=NullTriage()),
                                 ["SQL Injection"])

    def test_helper_function_return_taint(self):
        # Parameter flows through a helper's return value.
        src = (
            "def build(name):\n"
            "    query = f\"SELECT * FROM t WHERE n='{name}'\"\n"
            "    return query\n"
            "def f(cur, username):\n"
            "    cur.execute(build(username))\n"
        )
        findings = scan_source(src, triage=NullTriage())
        self.assertEqual([f.vuln_type for f in findings], ["SQL Injection"])
        self.assertIn("build()", findings[0].taint_path)
        # Source inside the helper, no tainted argument at the call.
        src = (
            "def build():\n"
            "    name = input()\n"
            "    query = f\"SELECT * FROM t WHERE n='{name}'\"\n"
            "    return query\n"
            "def f(cur):\n"
            "    cur.execute(build())\n"
        )
        self.assertEqual(self._types(src, triage=NullTriage()),
                         ["SQL Injection"])
        self.assertEqual(
            self._types(src, triage=NullTriage(), use_ast=False), [])

    def test_sources_argv_environ_request_input(self):
        cases = {
            "Path Traversal":
                "import sys\ndef f():\n    p = sys.argv[1]\n    return open(p).read()\n",
            "Server-Side Request Forgery (SSRF)":
                "import os, requests\ndef f():\n    u = os.getenv('URL')\n    return requests.get(u)\n",
            "Code Injection":
                "def f(request):\n    expr = request.args.get('expr')\n    return eval(expr)\n",
            "Command Injection":
                "import os\ndef f():\n    os.system('ping ' + input())\n",
        }
        for vuln_type, src in cases.items():
            with self.subTest(vuln_type=vuln_type):
                self.assertEqual(self._types(src, triage=NullTriage()),
                                 [vuln_type])
                # The v3 rules alone miss all of these.
                self.assertEqual(
                    self._types(src, triage=NullTriage(), use_ast=False), [])

    def test_sanitised_flows_not_flagged(self):
        cases = [
            # int() cast (rules alone false-positive on this)
            "def f(cur, uid):\n    cur.execute(f'SELECT * FROM t WHERE id={int(uid)}')\n",
            # shlex.quote (rules alone false-positive on this)
            "import os, shlex\ndef f(host):\n    os.system('ping ' + shlex.quote(host))\n",
            # html.escape through an intermediate variable
            "import html\ndef f(name):\n    page = f'<h1>{html.escape(name)}</h1>'\n    return page\n",
            # parameterised query placeholder
            "def f(cur, name):\n    cur.execute('SELECT * FROM t WHERE n=%s', (name,))\n",
            # basename path sanitiser
            "import os\ndef f(name):\n    return open(os.path.join('data', os.path.basename(name))).read()\n",
            # urllib quote for SSRF
            "import requests\nfrom urllib.parse import quote\n"
            "def f(q):\n    return requests.get('https://api.example.com/' + quote(q))\n",
        ]
        for src in cases:
            with self.subTest(src=src):
                self.assertEqual(scan_source(src, triage=NullTriage()), [])

    def test_constant_sink_not_flagged(self):
        src = (
            "import os, requests\n"
            "def f(cur):\n"
            "    cur.execute('SELECT * FROM t')\n"
            "    os.system('ls -l')\n"
            "    requests.get('https://api.example.com/data')\n"
            "    eval('1 + 1')\n"
        )
        self.assertEqual(scan_source(src, triage=NullTriage()), [])

    def test_reassignment_to_constant_clears_taint(self):
        src = (
            "def f(cur, name):\n"
            "    query = f\"SELECT * FROM t WHERE n='{name}'\"\n"
            "    query = 'SELECT * FROM t'\n"
            "    cur.execute(query)\n"
        )
        self.assertEqual(scan_source(src, triage=NullTriage()), [])
        self.assertEqual(len(scan_source(
            src, triage=NullTriage(), use_ast=False)), 1)

    def test_xss_through_intermediate_variable(self):
        src = (
            "def f(name):\n"
            "    page = f'<h1>Hello {name}</h1>'\n"
            "    return page\n"
        )
        findings = scan_source(src, triage=NullTriage())
        self.assertEqual([f.vuln_type for f in findings],
                         ["Cross-Site Scripting (XSS)"])
        self.assertIn("page", findings[0].taint_path)

    def test_allowlist_guard_not_flagged_by_default(self):
        src = (
            "ALLOWED = {'a.txt', 'b.txt'}\n"
            "def f(name):\n"
            "    if name not in ALLOWED:\n"
            "        raise ValueError('bad')\n"
            "    return open(name).read()\n"
        )
        self.assertEqual(scan_source(src), [])  # local triage drops it
        # Raw mode still shows the rule finding, as in v3.
        self.assertEqual(self._types(src, triage=NullTriage()),
                         ["Path Traversal"])

    def test_dedupe_with_rules_and_examples_unchanged(self):
        _, findings = scan_file(ROOT / "examples" / "vulnerable_example.py")
        self.assertEqual(len(findings), 10)
        sql = [f for f in findings if f.vuln_type == "SQL Injection"]
        self.assertEqual(len(sql), 1)
        self.assertEqual(sql[0].taint_path,
                         "param username -> query -> cursor.execute")
        _, clean = scan_file(ROOT / "examples" / "clean_example.py")
        self.assertEqual(clean, [])
        _, taint = scan_file(ROOT / "examples" / "taint_example.py")
        self.assertEqual(len(taint), 4)
        self.assertTrue(all(f.taint_path for f in taint))
        _, taint_no_ast = scan_file(
            ROOT / "examples" / "taint_example.py", use_ast=False)
        # Rules alone miss the helper/eval flows and false-positive
        # on the int()/shlex.quote sanitised flows.
        self.assertEqual(len(taint_no_ast), 2)

    def test_syntax_error_regex_fallback(self):
        src = "import os\ndef broken(:\n    os.system('ping ' + input())\n"
        findings = scan_source(src, triage=NullTriage())
        self.assertEqual([f.vuln_type for f in findings],
                         ["Command Injection"])
        self.assertIn("regex fallback", findings[0].taint_path)
        # --no-ast keeps v3 behaviour: unparseable files are skipped.
        self.assertEqual(scan_source(src, use_ast=False), [])
        self.assertEqual(scan_source("def broken(:\n    return 1\n"), [])

    def test_cli_no_ast_flag(self):
        proc = subprocess.run(
            [sys.executable, "scanner.py", "examples/taint_example.py",
             "--no-ast"],
            cwd=ROOT, capture_output=True, text=True, timeout=60,
        )
        self.assertEqual(proc.returncode, 1)
        self.assertIn("Findings: 2", proc.stdout)
        proc = subprocess.run(
            [sys.executable, "scanner.py", "examples/taint_example.py"],
            cwd=ROOT, capture_output=True, text=True, timeout=60,
        )
        self.assertIn("Findings: 4", proc.stdout)
        self.assertIn("Taint: input()", proc.stdout)


class TestCrossFileTaint(unittest.TestCase):
    """v7: imports between files in a scanned directory are followed."""

    def _project(self, files):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        for rel, src in files.items():
            path = root / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(src, encoding="utf-8")
        return root, scan_path(root)

    def test_cross_file_example(self):
        results = scan_path(ROOT / "examples" / "cross_file")
        findings = [f for _p, fs in results for f in fs]
        self.assertEqual(len(findings), 3)
        paths = [f.taint_path for f in findings]
        # Caller input -> callee sink, path names both files.
        self.assertTrue(any(
            "app.py: db.find_user()" in p and "db.py: cursor.execute" in p
            for p in paths))
        self.assertTrue(any(
            "app.py: db.read_note()" in p and "db.py: open" in p
            for p in paths))
        # Source inside the callee, sink in the caller (return summary).
        self.assertTrue(any(
            p.startswith("input() -> db.read_search_term()")
            for p in paths))
        # db.safe_id() sanitises across files: get_by_id stays clean.
        app = [fs for p, fs in results if p.endswith("app.py")][0]
        self.assertEqual([f.line for f in app], [27])

    def test_from_import_and_relative_import(self):
        _root, results = self._project({
            "pkg/__init__.py": "",
            "pkg/db.py": (
                "def find(cursor, name):\n"
                "    cursor.execute(f\"SELECT '{name}'\")\n"
            ),
            "pkg/app.py": (
                "from .db import find\n"
                "def search(request, cursor):\n"
                "    find(cursor, request.args.get('name'))\n"
            ),
        })
        findings = [f for _p, fs in results for f in fs]
        self.assertEqual(len(findings), 1)
        self.assertIn("app.py:", findings[0].taint_path)
        self.assertIn("db.py: cursor.execute", findings[0].taint_path)

    def test_two_hop_chain(self):
        _root, results = self._project({
            "a.py": (
                "from b import middle\n"
                "def handler(request):\n"
                "    middle(request.args.get('host'))\n"
            ),
            "b.py": (
                "from c import run_it\n"
                "def middle(host):\n"
                "    run_it(host)\n"
            ),
            "c.py": (
                "import os\n"
                "def run_it(host):\n"
                "    os.system('ping ' + host)\n"
            ),
        })
        findings = [f for _p, fs in results for f in fs]
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].vuln_type, "Command Injection")
        self.assertIn("a.py:", findings[0].taint_path)
        self.assertIn("c.py: os.system", findings[0].taint_path)

    def test_clean_cross_file_no_false_positives(self):
        _root, results = self._project({
            "db.py": (
                "import os\n"
                "def find(cursor, name):\n"
                "    cursor.execute('SELECT %s', (name,))\n"
                "def safe_name(name):\n"
                "    return os.path.basename(name)\n"
            ),
            "app.py": (
                "import db\n"
                "def search(request, cursor):\n"
                "    db.find(cursor, request.args.get('name'))\n"
                "def note(request):\n"
                "    return open(db.safe_name(request.args.get('f')))\n"
            ),
        })
        findings = [f for _p, fs in results for f in fs]
        self.assertEqual(findings, [])

    def test_single_file_scan_has_no_cross_file_paths(self):
        _path, findings = scan_file(
            ROOT / "examples" / "cross_file" / "app.py")
        self.assertFalse(any("db.py:" in f.taint_path for f in findings))


if __name__ == "__main__":
    unittest.main()
