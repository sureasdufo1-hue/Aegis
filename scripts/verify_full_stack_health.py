#!/usr/bin/env python3
"""Static repository preflight. This script does not inspect live SOC health."""
from __future__ import annotations

import argparse
import ast
import json
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent


def check_file(path_str: str, desc: str) -> tuple[bool, str]:
    path = REPO_ROOT / path_str
    ok = path.exists() and (any(path.iterdir()) if path.is_dir() else path.stat().st_size > 0)
    return ok, f"{desc}: {path_str} ({'present/nonempty' if ok else 'missing/empty'}; static check only)"


def check_health_response(response: Any) -> bool:
    """For explicit API smoke tests: a 404 is never a healthy endpoint."""
    if response.status_code != 200:
        return False
    try:
        body = response.json()
    except ValueError:
        return False
    return isinstance(body, dict) and body.get("status") in {"healthy", "ok"}


def run_static_preflight(repo_root: Path = REPO_ROOT) -> dict[str, Any]:
    checks: list[dict[str, str]] = []
    required = (
        "AGENTS.md", "suricata/config/suricata.yaml", "snort/config/snort.lua",
        "suricata/rules", "snort/rules", "wazuh/rules/local_rules.xml",
        "docs/01-requirements", "docs/02-architecture", "docs/03-design", "docs/04-deployment",
    )
    for name in required:
        path = repo_root / name
        ok = path.exists() and (any(path.iterdir()) if path.is_dir() else path.stat().st_size > 0)
        checks.append({"name": name, "status": "PASS" if ok else "FAIL", "scope": "static_presence"})
    for area in ("analyzer", "dashboard"):
        for path in sorted((repo_root / area).rglob("*.py")):
            try:
                ast.parse(path.read_text(encoding="utf-8-sig"), filename=str(path))
                status, reason = "PASS", "Python AST parsed; imports and execution not tested"
            except (SyntaxError, OSError, UnicodeError) as exc:
                status, reason = "FAIL", str(exc)
            checks.append({"name": str(path.relative_to(repo_root)), "status": status, "scope": "static_syntax", "reason": reason})
    return {
        "status": "PASS" if all(c["status"] == "PASS" for c in checks) else "FAIL",
        "scope": "static", "runtime_status": "BLOCKED",
        "runtime_reason": "VMs, services, engine versions, API connectivity and packet visibility NOT VERIFIED",
        "checks": checks,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()
    report = run_static_preflight()
    if args.json:
        print(json.dumps(report, ensure_ascii=False))
    else:
        for check in report["checks"]:
            print(f"[{check['status']}] {check['name']} ({check['scope']})")
        print(f"Static preflight: {report['status']}")
        print(f"Runtime: {report['runtime_status']} — {report['runtime_reason']}")
    raise SystemExit(0 if report["status"] == "PASS" else 1)


if __name__ == "__main__":
    main()
