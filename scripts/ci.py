#!/usr/bin/env python3
"""The security gate the pipeline runs before an artefact is built.

Stages, in order, each one able to fail the build:

  1. unit tests        python -m pytest tests -q
  2. secret scan       high-entropy and known key shapes in the tree
  3. static checks     string-built SQL, eval/exec on input, shell=True, md5/sha1
  4. dependency audit  pip-audit, when it is installed

    python scripts/ci.py            # full gate
    python scripts/ci.py --fast     # skip the dependency audit

Exit status 0 means the artefact may be built.
"""
import ast
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SKIP_DIRS = {"__pycache__", "instance", "storage", ".git", "memory_safety", "vulnerable", "tests"}

SECRET_PATTERNS = [
    re.compile(r"sk_live_[A-Za-z0-9]{8,}"),
    re.compile(r"AKIA[0-9A-Z]{12,}"),
    re.compile(r"password\s*=\s*['\"][^'\"]{6,}['\"]"),
]
DANGEROUS_CALLS = {"eval", "exec"}


def python_files():
    for path in ROOT.rglob("*.py"):
        if any(part in SKIP_DIRS for part in path.parts):
            continue
        yield path


def stage_tests() -> list[str]:
    result = subprocess.run([sys.executable, "-m", "pytest", "tests", "-q"],
                            cwd=ROOT, capture_output=True, text=True)
    tail = (result.stdout or "").strip().splitlines()[-1:] or ["no output"]
    print(f"  pytest: {'PASS' if result.returncode == 0 else 'FAIL'} - {tail[0]}")
    return [] if result.returncode == 0 else ["unit tests failed: " + tail[0]]


def stage_secrets() -> list[str]:
    findings = []
    for path in python_files():
        text = path.read_text(encoding="utf-8", errors="replace")
        for pattern in SECRET_PATTERNS:
            for match in pattern.finditer(text):
                findings.append(f"secret in {path.relative_to(ROOT)}: {match.group(0)[:14]}...")
    print(f"  secret scan: {len(findings)} finding(s)")
    return findings


def stage_static() -> list[str]:
    findings = []
    for path in python_files():
        text = path.read_text(encoding="utf-8", errors="replace")
        try:
            tree = ast.parse(text)
        except SyntaxError as err:
            findings.append(f"syntax error in {path.relative_to(ROOT)}: {err}")
            continue
        for node in ast.walk(tree):
            if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
                segment = ast.get_source_segment(text, node) or ""
                if re.search(r"SELECT|INSERT|UPDATE|DELETE", segment, re.I):
                    findings.append(f"string-built SQL in {path.relative_to(ROOT)}:{node.lineno}")
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in DANGEROUS_CALLS:
                findings.append(f"{node.func.id}() in {path.relative_to(ROOT)}:{node.lineno}")
            if isinstance(node, ast.Call):
                for keyword in node.keywords:
                    if keyword.arg == "shell" and getattr(keyword.value, "value", False):
                        findings.append(f"shell=True in {path.relative_to(ROOT)}:{node.lineno}")
        if re.search(r"hashlib\.(md5|sha1)\(", text):
            findings.append(f"weak hash in {path.relative_to(ROOT)}")
    print(f"  static checks: {len(findings)} finding(s)")
    return findings


def stage_dependencies() -> list[str]:
    audit = Path.home() / ".local/bin/pip-audit"
    if not audit.exists():
        print("  dependency audit: skipped (pip-audit not installed)")
        return []
    result = subprocess.run([str(audit), "-r", str(ROOT / "requirements.txt")],
                            capture_output=True, text=True)
    ok = result.returncode == 0
    print(f"  dependency audit: {'PASS' if ok else 'FAIL'}")
    return [] if ok else ["pip-audit reported a vulnerable dependency"]


def main() -> int:
    print("Security gate")
    findings = []
    findings += stage_tests()
    findings += stage_secrets()
    findings += stage_static()
    if "--fast" not in sys.argv:
        findings += stage_dependencies()
    if findings:
        print("\nBLOCKED - the artefact is not built:")
        for finding in findings:
            print("  - " + finding)
        return 1
    print("\nPASS - every gate is green")
    return 0


if __name__ == "__main__":
    sys.exit(main())
