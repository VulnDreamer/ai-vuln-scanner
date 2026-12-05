#!/usr/bin/env python3
"""AI Vuln Scanner — v5 CLI entry point (runs from a repo checkout).

Usage:
    python scanner.py <path> [<path> ...] [--json] [--output FILE]
    python scanner.py examples/vulnerable_example.py
    python scanner.py examples/ --json
    python scanner.py file1.py file2.py        # multiple paths (v5)
    python scanner.py examples/ --format sarif --output results.sarif
    python scanner.py examples/ --min-severity High
    python scanner.py examples/ --no-ast   # v3 rules only, no taint tracking

Each <path> can be a single .py file or a directory (scanned
recursively). The CLI itself lives in src/ai_vuln_scanner/cli.py
(so the installed ``ai-vuln-scanner`` console script and
``python -m ai_vuln_scanner`` share it); this wrapper only puts
``src/`` on the path so a plain checkout runs with no install.
See cli.py for the full option list. Exit code: 0 clean,
1 findings remain, 2 usage error.
"""

import sys
from pathlib import Path

# Allow running from the repo root without installing the package.
sys.path.insert(0, str(Path(__file__).resolve().parent / "src"))

from ai_vuln_scanner.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
