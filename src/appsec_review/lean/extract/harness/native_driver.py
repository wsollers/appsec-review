"""Runs inside the native tool image: capture LLVM IR, or build and run the comparison binary.

Standard library only. Reads ``request.json`` from its working directory and writes ``result.json``.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import sys
from bisect import bisect_left
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

SYMBOLIZER = "/usr/bin/llvm-symbolizer-18"
FRAME = re.compile(r"^\s*#(\d+) 0x[0-9a-f]+ .*?\(([^()]+)\+0x([0-9a-f]+)\)")
UBSAN = re.compile(r"^(.+?):(\d+):(\d+): runtime error: (.*)$", re.M)
REPORT = re.compile(r"^\s*([0-9a-f]+):\s+(?:call|jmp)\w*\s+[0-9a-f]+ <__ubsan_handle_")
BROKEN = re.compile(r"Sanitizer: CHECK failed")
ASAN = re.compile(r"^==\d+==ERROR: AddressSanitizer: (.*)$", re.M)


def run(argv: list[str], cwd: str, timeout: int = 300) -> tuple[int, str]:
    try:
        p = subprocess.run(argv, cwd=cwd, capture_output=True, timeout=timeout, check=False)
    except subprocess.TimeoutExpired:
        return 124, "timed out"
    except OSError as e:
        return 127, str(e)
    return p.returncode, (p.stderr or p.stdout).decode("utf-8", "replace")[-4000:]


def capture(request: dict) -> dict:
    def one(item: dict) -> dict:
        out = Path(item["output"])
        code, text = run([*item["argv"], "-o", str(out.resolve())], item["cwd"])
        ok = code == 0 and out.is_file()
        digest = hashlib.sha256(out.read_bytes()).hexdigest() if ok else None
        return {"name": item["name"], "ok": ok, "sha256": digest, "error": "" if ok else text}

    with ThreadPoolExecutor(2) as pool:
        units = list(pool.map(one, request["units"]))
    versions = {}
    for compiler in sorted({u["argv"][0] for u in request["units"]}):
        versions[compiler] = run([compiler, "--version"], ".")[1].splitlines()[0]
    return {"compilers": versions, "units": units}


def symbolize(binary: str, addresses: list[str]) -> dict[str, tuple[str, str, int]]:
    if not addresses:
        return {}
    p = subprocess.run(
        [SYMBOLIZER, f"--obj={binary}", "--output-style=JSON", "--functions=linkage", "--no-demangle", "--no-inlines"],
        input="\n".join("0x" + a for a in addresses), capture_output=True, text=True, check=True,
    )
    table = {}
    for a, line in zip(addresses, p.stdout.splitlines(), strict=True):
        s = (json.loads(line).get("Symbol") or [{}])[0]
        table[a] = (s.get("FunctionName", ""), s.get("FileName", ""), int(s.get("Line", 0)))
    return table


def layout(binary: str) -> tuple[dict[int, set[str]], list[int]]:
    """Names of the functions at each address, and where undefined-behaviour reports are called."""
    table = subprocess.run(["nm", binary], capture_output=True, text=True, check=True).stdout
    functions: dict[int, set[str]] = {}
    for line in table.splitlines():
        words = line.split()
        if len(words) == 3 and words[1] in "tTwW":
            functions.setdefault(int(words[0], 16), set()).add(words[2])
    code = subprocess.Popen(["objdump", "-d", "--no-show-raw-insn", binary], stdout=subprocess.PIPE, text=True)
    assert code.stdout is not None
    calls = [int(m[1], 16) for m in map(REPORT.match, code.stdout) if m]
    code.wait()
    return functions, sorted(calls)


def build(request: dict) -> dict | None:
    """Compile the target units and link them with the runtime. Returns an error record on failure."""
    objects = []
    for item in request["units"]:
        out = str(Path(item["output"]).resolve())
        code, text = run([*item["argv"], "-c", "-o", out], item["cwd"])
        if code:
            return {"error": f"native build of {item['name']} failed", "detail": text}
        edits = ["--redefine-sym", "main=lx_target_main"]
        edits += [f"--globalize-symbol={s}" for s in item["globalize"]]
        code, text = run(["objcopy", *edits, out], ".")
        if code:
            return {"error": "objcopy failed", "detail": text}
        objects.append(out)
    for argv in (
        ["clang++-18", "-std=gnu++17", "-O1", "-g", "-fno-omit-frame-pointer", "-fsanitize=address,undefined",
         "-I.", "-c", request["runtime"], "-o", "runtime.o"],
        ["clang++-18", "-no-pie", "-fsanitize=address,undefined", "-fsanitize-coverage=trace-pc-guard,pc-table",
         "-Wl,--unresolved-symbols=ignore-all", "-o", "runner", *objects, "runtime.o", *request["libraries"]],
    ):
        code, text = run(argv, ".")
        if code:
            return {"error": "native harness build failed", "detail": text}
    return None


def report(text: str, code: int, binary: str) -> dict:
    u = UBSAN.search(text)
    a = ASAN.search(text)
    if BROKEN.search(text):
        return {"tool": "broken", "message": text[:300], "frames": []}
    if u:
        return {"tool": "ubsan", "message": u.group(4)[:300], "frames": [], "file": u.group(1), "line": int(u.group(2))}
    frames = []
    for line in text[a.start():].splitlines() if a else ():
        m = FRAME.match(line)
        if m:
            if int(m.group(1)) != len(frames):
                break
            frames.append((m.group(2), m.group(3)))
    if a:
        inside = [x for f, x in frames if os.path.basename(f) == os.path.basename(binary)]
        return {"tool": "asan", "message": a.group(1)[:300], "frames": inside[:16]}
    return {"tool": "signal" if code >= 1000 else "exit", "message": text[-300:], "code": code, "frames": []}


def compare(request: dict) -> dict:
    failed = build(request)
    if failed:
        return failed
    env = dict(os.environ)
    limit = request["allocation_limit_mb"]
    env["ASAN_OPTIONS"] = (
        "symbolize=0:detect_leaks=0:redzone=512:max_redzone=2048:exitcode=77:strict_string_checks=1:"
        f"allocator_may_return_null=1:max_allocation_size_mb={limit}:detect_stack_use_after_return=1:"
        "max_malloc_fill_size=2097152:malloc_fill_byte=190:malloc_context_size=2:print_scariness=0:print_legend=0:print_full_thread_history=0"
    )
    env["UBSAN_OPTIONS"] = "print_stacktrace=0:symbolize=0:halt_on_error=1:exitcode=78"
    p = subprocess.run(["./runner", request["cases"], "native.raw", "coverage.raw", "stderr.tmp"],
                       env=env, capture_output=True, timeout=request["timeout"], check=False)
    if p.returncode:
        return {"error": f"native runner exited {p.returncode}", "detail": p.stderr.decode("utf-8", "replace")[-2000:]}

    lines, wanted = [], set()
    for line in Path("native.raw").read_text().splitlines():
        cid, status, rest = line.split(" ", 2)
        if status == "died":
            code, _, blob = rest.partition(" ")
            rep = report(bytes.fromhex(blob).decode("utf-8", "replace"), int(code), "runner")
            wanted.update(rep["frames"])
            lines.append((cid, rep))
        else:
            lines.append((cid, f"{status} {rest}"))

    guards, paths, taken = [], [], {}
    for word, *rest in (ln.split() for ln in Path("coverage.raw").read_text().splitlines()):
        if word == "pc":
            guards.append(rest)
        elif word == "path":
            paths.append({int(x) for x in rest})
        else:
            taken[rest[0]] = int(rest[1])
    functions, reports = layout("runner")
    interesting = {a for a, names in functions.items() if names & set(request["coverage_functions"])}
    named = {a: min(functions[a] & set(request["coverage_functions"])) for a in interesting}
    kept, current = {}, 0
    starts = [int(pc, 16) for pc, _ in guards]
    for i, (pc, flags) in enumerate(guards):
        if int(flags, 16) & 1:
            current = starts[i]
        if current not in interesting:
            continue
        # A block that ends in a sanitizer report is not part of the function under test.
        end = min((x for x in starts[i + 1 : i + 2]), default=starts[i] + 4096)
        if not any(starts[i] <= r < end for r in reports[bisect_left(reports, starts[i]) :][:1]):
            kept[i] = (named[current], pc)
    table = symbolize("runner", sorted(wanted | {pc for _, pc in kept.values()}))
    with open("native.out", "w") as f:
        for cid, rep in lines:
            if isinstance(rep, dict):
                rep["frames"] = [table[x] for x in rep["frames"]]
                f.write(f"{cid} report {json.dumps(rep, sort_keys=True)}\n")
            else:
                f.write(f"{cid} {rep}\n")
    order = {i: k for k, i in enumerate(kept)}
    return {
        "cases": len(lines),
        # One row per basic block of the requested functions, then which of them each case ran.
        "blocks": [[fn, table[pc][1], table[pc][2]] for fn, pc in kept.values()],
        "paths": [sorted(order[i] for i in p & kept.keys()) for p in paths],
        "taken": taken,
    }


def main() -> int:
    request = json.loads(Path("request.json").read_text())
    result = {"capture": capture, "compare": compare}[request["operation"]](request)
    Path("result.json").write_text(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
