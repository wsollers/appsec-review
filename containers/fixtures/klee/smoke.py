"""Manual image smoke: C, UBSan and C++17 path errors, their fixed twins, and a search cut short."""

from __future__ import annotations

import re
import subprocess
from pathlib import Path

INCLUDE = "/opt/klee/include"
LIBCXX = "/opt/klee/libcxx/include"
SUMMARY = re.compile(r"^KLEE: done: (completed|partially completed) paths = (\d+)$", re.MULTILINE)


def check_result(completed: subprocess.CompletedProcess[str], files: list[str], *, expected: str,
                 paths: int, error: str = "") -> None:
    """Accept only the path counts and result files that belong to `expected`.

    KLEE exits 0 whether or not it finds an error, so the exit status alone says nothing.
    """
    output = completed.stdout + completed.stderr
    if completed.returncode != 0:
        raise RuntimeError(f"KLEE exited {completed.returncode}: {output[-2000:]}")
    counts = {name: int(value) for name, value in SUMMARY.findall(output)}
    if set(counts) != {"completed", "partially completed"}:
        raise RuntimeError(f"KLEE wrote no path counts: {output[-2000:]}")
    if counts["completed"] < paths:
        raise RuntimeError(f"KLEE completed {counts['completed']} paths, expected at least {paths}")
    errors = {name.split(".", 1)[1].removesuffix(".err"): name for name in files if name.endswith(".err")}
    early = [name for name in files if name.endswith(".early")]
    stopped = counts["partially completed"]
    if expected == "safe" and (errors or early or stopped):
        raise RuntimeError(f"KLEE did not finish every fixture path cleanly: {sorted(errors)} {early} {stopped}")
    if expected == "incomplete" and (errors or not early or not stopped):
        raise RuntimeError("a search that was cut short was not reported as incomplete")
    if expected == "unsafe":
        if set(errors) != {error} or early:
            raise RuntimeError(f"KLEE reported {sorted(errors)} {early}, expected only {error}")
        if errors[error].split(".", 1)[0] + ".ktest" not in files:
            raise RuntimeError("KLEE wrote no test input for the fixture error")


def compile_fixture(source: Path, target: Path, *, unsafe: bool) -> None:
    command = ["clang++-18" if source.suffix == ".cpp" else "clang-18"]
    if source.suffix == ".cpp":
        command += ["-std=c++17", "-nostdinc++", "-isystem", f"{LIBCXX}/c++/v1"]
    if source.name == "overflow.c":
        command += ["-fsanitize=signed-integer-overflow"]
    if unsafe:
        command += ["-DKLEE_FIXTURE_UNSAFE"]
    subprocess.run([*command, "-I", INCLUDE, "-emit-llvm", "-c", "-g", "-O0", "-Xclang",
                    "-disable-O0-optnone", str(source), "-o", str(target)], check=True, timeout=120)


def main() -> None:
    source = Path(__file__).resolve().parent
    libc = ["--libc=uclibc"]
    ubsan = ["--ubsan-runtime"]
    libcxx = ["--libc=uclibc", "--libcxx"]
    cases = (
        ("bounded.c", False, libc, "safe", 4, ""),
        ("bounded.c", True, libc, "unsafe", 3, "ptr"),
        ("bounded.c", False, [*libc, "--max-depth=2"], "incomplete", 1, ""),
        ("overflow.c", False, ubsan, "safe", 2, ""),
        ("overflow.c", True, ubsan, "unsafe", 1, "overflow"),
        ("bounded.cpp", False, libcxx, "safe", 3, ""),
        ("bounded.cpp", True, libcxx, "unsafe", 3, "ptr"),
    )
    for filename, unsafe, options, expected, paths, error in cases:
        label = f"{filename}-{expected}"
        bitcode = Path(label + ".bc")
        compile_fixture(source / filename, bitcode, unsafe=unsafe)
        completed = subprocess.run(
            ["klee", f"--output-dir={label}", "--max-time=60s", "--max-memory=800", *options, str(bitcode)],
            capture_output=True, text=True, errors="replace", check=False, timeout=90,
        )
        Path(label + ".txt").write_text(completed.stdout + completed.stderr, encoding="utf-8")
        files = sorted(path.name for path in Path(label).iterdir()) if Path(label).is_dir() else []
        check_result(completed, files, expected=expected, paths=paths, error=error)
    print("KLEE functional smoke passed")


if __name__ == "__main__":
    main()
