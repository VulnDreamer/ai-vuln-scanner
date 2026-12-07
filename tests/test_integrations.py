"""Structural tests for the GitHub Action / pre-commit / packaging
files, plus the multi-file CLI (v5). No YAML parser: key strings
only, stdlib unittest.
"""

import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def read(name):
    return (ROOT / name).read_text(encoding="utf-8")


class TestGithubAction(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.action = read("action.yml")

    def test_composite_action_with_setup_python(self):
        self.assertIn('using: "composite"', self.action)
        self.assertIn("actions/setup-python@v5", self.action)
        self.assertIn("shell: bash", self.action)

    def test_inputs_and_defaults(self):
        for name in ("path:", "min-severity:", "format:", "sarif-file:",
                     "fail-on-findings:", "python-version:"):
            self.assertIn(name, self.action)
        self.assertIn('default: "."', self.action)            # path
        self.assertIn('default: "sarif"', self.action)        # format
        self.assertIn('default: "results.sarif"', self.action)
        self.assertIn('default: "true"', self.action)         # fail-on-findings
        self.assertIn('default: "3.12"', self.action)         # python-version

    def test_scanner_from_action_path_target_in_workspace(self):
        # Scanner code comes from the action checkout, scanned code
        # from the caller's workspace: the two must not be confused.
        self.assertIn('"$GITHUB_ACTION_PATH/scanner.py"', self.action)
        self.assertIn('"$GITHUB_WORKSPACE/$INPUT_PATH"', self.action)
        self.assertIn('cd "$GITHUB_WORKSPACE"', self.action)

    def test_outputs(self):
        self.assertIn("sarif-file:", self.action)
        self.assertIn("findings-count:", self.action)
        self.assertIn("steps.scan.outputs.sarif-file", self.action)
        self.assertIn("steps.scan.outputs.findings-count", self.action)
        self.assertIn('>> "$GITHUB_OUTPUT"', self.action)


class TestPreCommitHook(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.hooks = read(".pre-commit-hooks.yaml")

    def test_hook_definition(self):
        self.assertIn("- id: ai-vuln-scanner", self.hooks)
        self.assertIn("entry: ai-vuln-scanner", self.hooks)
        self.assertIn("language: python", self.hooks)
        self.assertIn("types: [python]", self.hooks)
        self.assertIn("pass_filenames: true", self.hooks)

    def test_pyproject_provides_console_script(self):
        # language: python makes pre-commit pip-install this repo,
        # so pyproject.toml must define the entry-point script.
        pyproject = read("pyproject.toml")
        self.assertIn('name = "ai-vuln-scanner"', pyproject)
        self.assertIn('version = "0.7.0"', pyproject)
        self.assertIn('ai-vuln-scanner = "ai_vuln_scanner.cli:main"', pyproject)
        self.assertIn("dependencies = []", pyproject)


class TestMultiFileCli(unittest.TestCase):
    def _run_cli(self, *argv):
        return subprocess.run(
            [sys.executable, "scanner.py", *argv],
            cwd=ROOT, capture_output=True, text=True, timeout=60,
        )

    def test_two_files_one_report(self):
        proc = self._run_cli("examples/vulnerable_example.py",
                             "examples/clean_example.py")
        self.assertEqual(proc.returncode, 1)
        self.assertIn("Files scanned: 2", proc.stdout)
        self.assertIn("Findings: 10", proc.stdout)

    def test_clean_plus_taint(self):
        proc = self._run_cli("examples/clean_example.py",
                             "examples/taint_example.py")
        self.assertEqual(proc.returncode, 1)
        self.assertIn("Findings: 4", proc.stdout)

    def test_all_clean_exits_zero(self):
        proc = self._run_cli("examples/clean_example.py",
                             "examples/clean_example.py")
        self.assertEqual(proc.returncode, 0)
        # The same file twice is scanned once.
        self.assertIn("Files scanned: 1", proc.stdout)
        self.assertIn("No issues found.", proc.stdout)

    def test_directory_plus_file_inside_it_dedupes(self):
        proc = self._run_cli("examples/", "examples/clean_example.py")
        self.assertEqual(proc.returncode, 1)
        self.assertIn("Files scanned: 5", proc.stdout)
        self.assertIn("Findings: 17", proc.stdout)

    def test_missing_path_among_many_is_error(self):
        proc = self._run_cli("examples/clean_example.py", "no-such-file.py")
        self.assertEqual(proc.returncode, 2)
        self.assertIn("not found", proc.stderr)

    def test_single_path_unchanged(self):
        proc = self._run_cli("examples/vulnerable_example.py",
                             "--min-severity", "High")
        self.assertEqual(proc.returncode, 1)
        self.assertIn("Findings: 9", proc.stdout)


if __name__ == "__main__":
    unittest.main()
