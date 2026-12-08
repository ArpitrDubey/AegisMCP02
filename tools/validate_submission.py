"""One-command submission validation runner for AegisMCP02."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


def main() -> int:
    report: dict[str, dict] = {}
    all_ok = True

    steps = [
        ("pytest", [sys.executable, "-m", "pytest", "tests/", "-v"]),
        ("evaluate", [sys.executable, "backend/detection/evaluate.py"]),
        ("attack_simulator", [sys.executable, "tools/attack_simulator.py", "--in-process", "--limit", "18"]),
        ("benign_workload", [sys.executable, "tools/benign_workload.py", "--in-process", "--limit", "25"]),
        ("protection_demo", [sys.executable, "tools/protection_demo.py", "--in-process"]),
        ("tamper_demo", [sys.executable, "tools/tamper_demo.py"]),
    ]

    for name, cmd in steps:
        print(f"\n=== Running {name}: {' '.join(cmd)} ===")
        proc = subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True)
        passed = proc.returncode == 0
        if not passed:
            all_ok = False
        report[name] = {
            "passed": passed,
            "returncode": proc.returncode,
            "stdout_tail": "\n".join(proc.stdout.splitlines()[-15:]),
            "stderr_tail": "\n".join(proc.stderr.splitlines()[-10:]),
        }
        print(f"Result [{name}]: {'PASS' if passed else 'FAIL'}")
        if not passed:
            print(proc.stdout)
            print(proc.stderr)

    print("\n" + "=" * 60)
    print("AEGISMCP02 SUBMISSION VALIDATION SUMMARY")
    print("=" * 60)
    for name, info in report.items():
        print(f" - {name:20s}: {'PASS' if info['passed'] else 'FAIL'}")
    print("=" * 60)

    out_path = ROOT / "data" / "validation_summary.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    return 0 if all_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
