"""Manual image smoke: C and C++17 counterexamples, their fixed twins, and incomplete bounds."""

from __future__ import annotations

import json
import re
import subprocess
from pathlib import Path

RESULT_ROW = re.compile(r"^\s+(PASSED|FAILED|NOT CHECKED|UNKNOWN)\s+\[(\S+)\]\s+(.*)$", re.MULTILINE)
BOUND_FAILURES = ("array bounds violated", "Access to object out of bounds")
VERDICTS = {"safe": (0, "VERIFICATION SUCCESSFUL"), "unsafe": (1, "VERIFICATION FAILED"),
            "incomplete": (1, "VERIFICATION FAILED")}


def check_result(completed: subprocess.CompletedProcess[str], *, expected: str,
                 report: dict | None = None) -> None:
    """Accept only the exit status, verdict and property rows that belong to `expected`."""
    code, verdict = VERDICTS[expected]
    output = completed.stdout + completed.stderr
    if completed.returncode != code:
        raise RuntimeError(f"ESBMC exited {completed.returncode}, expected {code}: {output[-2000:]}")
    if re.findall(r"^VERIFICATION [A-Z]+$", output, re.MULTILINE) != [verdict]:
        raise RuntimeError(f"unexpected ESBMC verdict, expected {verdict}")
    rows = RESULT_ROW.findall(output)
    if not rows:
        raise RuntimeError("ESBMC produced no property results")
    failed = [description for status, _name, description in rows if status == "FAILED"]
    unwinding = [item for item in failed if "unwinding assertion" in item]
    if expected == "safe":
        if any(status != "PASSED" for status, _name, _description in rows):
            raise RuntimeError("ESBMC did not discharge every fixture property")
        return
    if expected == "incomplete":
        if not unwinding or len(unwinding) != len(failed):
            raise RuntimeError("a bound below the loop count was not reported as an unwinding failure")
        return
    if unwinding or not any(text in item for item in failed for text in BOUND_FAILURES):
        raise RuntimeError("ESBMC did not report the fixture's array bound")
    violations = (report or {}).get("violations", [])
    if not any(item.get("steps") for item in violations):
        raise RuntimeError("ESBMC wrote no counterexample steps")


def read_report(path: Path) -> dict | None:
    if not path.is_file():
        return None
    value = json.loads(path.read_text(encoding="utf-8"))
    return value if isinstance(value, dict) else {"violations": value}


def main() -> None:
    source = Path(__file__).resolve().parent
    unsafe = ["-D", "ESBMC_FIXTURE_UNSAFE"]
    cases = (
        ("bounded.c", "check_lookup", [], 8, "safe"),
        ("bounded.c", "check_lookup", unsafe, 8, "unsafe"),
        ("bounded.cpp", "check_lookup", [], 8, "safe"),
        ("bounded.cpp", "check_lookup", unsafe, 8, "unsafe"),
        ("bounded.cpp", "check_loop", unsafe, 8, "unsafe"),
        ("bounded.cpp", "check_loop", unsafe, 2, "incomplete"),
    )
    report = Path("report.json")
    for filename, function, extra, unwind, expected in cases:
        report.unlink(missing_ok=True)
        dialect = ["--std", "c++17"] if filename.endswith(".cpp") else []
        completed = subprocess.run(
            ["esbmc", str(source / filename), *dialect, *extra, "--function", function, "--bitwuzla",
             "--unwind", str(unwind), "--multi-property", "--generate-json-report", "--color", "never"],
            capture_output=True, text=True, check=False, timeout=60,
        )
        label = f"{Path(filename).name}-{function}-{expected}"
        Path(label + ".txt").write_text(completed.stdout + completed.stderr, encoding="utf-8")
        check_result(completed, expected=expected, report=read_report(report))
    print("ESBMC functional smoke passed")


if __name__ == "__main__":
    main()
