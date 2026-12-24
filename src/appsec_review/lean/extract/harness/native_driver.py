"""Runs inside the native tool image: capture LLVM IR, or build and run the comparison binary.

Standard library only. Reads ``request.json`` from its working directory and writes ``result.json``.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
from bisect import bisect_left
from collections import Counter
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import blocks
import libraries
import skipped
from batches import in_time

SYMBOLIZER = "/usr/bin/llvm-symbolizer-18"
FRAME = re.compile(r"^\s*#(\d+) 0x[0-9a-f]+ .*?\(([^()]+)\+0x([0-9a-f]+)\)")
UBSAN = re.compile(r"^(.+?):(\d+):(\d+): runtime error: (.*)$", re.M)
REPORT = re.compile(r"^\s*([0-9a-f]+):\s+(?:call|jmp)\w*\s+[0-9a-f]+ <__ubsan_handle_")
INSTRUCTION = re.compile(r"^\s*([0-9a-f]+):\s")
FUNCTION = re.compile(r"^([0-9a-f]+) <.*>:$")
#: The call that checks a load of so many bytes, in the memory build.
LOAD = re.compile(r"^\s*([0-9a-f]+):\s+call\w*\s+[0-9a-f]+ <__sanitizer_cov_load(\d+)>")
#: What makes the compiler write down which functions it puts into a caller, and how it names one of them.
INLINED = ("-fsave-optimization-record=yaml", "-foptimization-record-passes=inline")
CALLEE = re.compile(r"^  - Callee: +['\"]?([^\s'\"]+)", re.M)
BROKEN = re.compile(r"Sanitizer: CHECK failed")
MEMORY = re.compile(r"^==\d+==(?:ERROR|WARNING): MemorySanitizer: (load of an indeterminate.*|use-of-uninit.*)$", re.M)
ACCESS = re.compile(r"^(READ|WRITE) of size |The signal is caused by a (READ|WRITE) memory access", re.M)
#: MemorySanitizer needs fixed address ranges. When the random layout occupies one, it restarts itself
#: without randomization, which the container forbids. No case has run then, so another start is safe.
NO_ROOM = re.compile(rb"CHECK failed: msan_linux\.cpp:\d+ .*personality")
STARTS = 20
ASAN = re.compile(r"^==\d+==ERROR: (?:Address|Memory)Sanitizer: (.*)$", re.M)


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

    units = in_time(ThreadPoolExecutor(2), one, request["units"], request["seconds"])
    versions = {}
    for compiler in sorted({u["argv"][0] for u in request["units"]}):
        versions[compiler] = run([compiler, "--version"], ".")[1].splitlines()[0]
    return {"compilers": versions, "units": units}


def look_up(binary: str, addresses: list[str]) -> dict[str, dict]:
    """What the debug information says about each address."""
    if not addresses:
        return {}
    p = subprocess.run(
        [SYMBOLIZER, f"--obj={binary}", "--output-style=JSON", "--functions=linkage", "--no-demangle", "--no-inlines"],
        input="\n".join("0x" + a for a in addresses), capture_output=True, text=True, check=True,
    )
    lines = zip(addresses, p.stdout.splitlines(), strict=True)
    return {a: (json.loads(line).get("Symbol") or [{}])[0] for a, line in lines}


def symbolize(binary: str, addresses: list[str]) -> dict[str, tuple[str, str, int]]:
    return {
        a: (s.get("FunctionName", ""), s.get("FileName", ""), int(s.get("Line", 0)))
        for a, s in look_up(binary, addresses).items()
    }


def functions_of(binary: str) -> dict[int, set[str]]:
    """Names of the functions at each address."""
    table = subprocess.run(["nm", binary], capture_output=True, text=True, check=True).stdout
    functions: dict[int, set[str]] = {}
    for line in table.splitlines():
        words = line.split()
        if len(words) == 3 and words[1] in "tTwW":
            functions.setdefault(int(words[0], 16), set()).add(words[2])
    return functions


def disassembly(binary: str) -> Iterator[str]:
    code = subprocess.Popen(["objdump", "-d", "--no-show-raw-insn", binary], stdout=subprocess.PIPE, text=True)
    assert code.stdout is not None
    yield from code.stdout
    if code.wait():
        raise RuntimeError(f"objdump failed on {binary}")


def layout(binary: str) -> tuple[dict[int, set[str]], list[int]]:
    """Names of the functions at each address, and where undefined-behaviour reports are called."""
    return functions_of(binary), sorted(int(m[1], 16) for m in map(REPORT.match, disassembly(binary)) if m)


def copies(binary: str, places: list[list]) -> list[str]:
    """Where the checks of the given loads return to, and the bytes that each of them has to check.

    A place is a function, file, line, column and size, followed by a number with a bit for each such byte.
    The binary has one check in front of each load."""
    wanted: dict[str, dict[tuple, int]] = {}
    for function, *place, needed in places:
        known = wanted.setdefault(function, {})
        known[tuple(place)] = known.get(tuple(place), 0) | needed
    if not wanted:
        return []
    starts = functions_of(binary)
    here: dict[tuple, int] = {}
    call: tuple[str, int, dict[tuple, int]] | None = None
    found: dict[str, tuple[str, int, dict[tuple, int]]] = {}
    for line in disassembly(binary):
        if m := FUNCTION.match(line.rstrip()):
            here = {p: n for name in starts.get(int(m[1], 16), ()) for p, n in wanted.get(name, {}).items()}
        elif m := INSTRUCTION.match(line):
            if call:
                found[call[0]] = (m[1], *call[1:])
            m = LOAD.match(line) if here else None
            call = (m[1], int(m[2]), here) if m else None
    table = look_up(binary, sorted(found))
    lines = []
    for at, (back, size, known) in found.items():
        place = (*(table[at].get(k, other) for k, other in (("FileName", ""), ("Line", 0), ("Column", 0))), size)
        if place in known:
            lines.append(f"{back} {known[place]:x}")
    return sorted(lines)


def installed(library: str) -> bool:
    """Whether the image can link ``-l<name>``. Clang prints a path only for a file it finds."""
    names = [f"lib{library.removeprefix('-l')}.{kind}" for kind in ("so", "a")]
    return any(run(["clang++-18", f"-print-file-name={name}"], ".")[1].strip() != name for name in names)


def bodies(object_file: str, symbols: dict[str, int]) -> list[tuple[str, str, str]]:
    """Section, offset and name of each given function that an object file defines."""
    table = subprocess.run(["objdump", "-t", object_file], capture_output=True, text=True, check=True).stdout
    found = []
    for line in table.splitlines():
        head, tab, tail = line.partition("\t")
        words, name = head.split(), tail.split()[-1:]
        if tab and name and name[0] in symbols and words[-1] != "*UND*":
            found.append((words[-1], words[0], name[0]))
    return found


#: The target's objects may need fixed addresses below 2 GB. The usual ones start at 4 MB, where a number in an input
#: is easily the address of a variable. The runtime would then take it for a pointer and print the variable.
PLACED = ("-no-pie", "-Wl,-Ttext-segment=0x5d000000")


def build(request: dict, name: str, sanitize: list[str]) -> dict | None:
    """Compile the target units and link them with the runtime. Returns an error record on failure.

    ``outside`` gives the number of the wrapper that the target calls in place of a function. A body of
    that function in the target keeps its code under its own name, where the wrapper finds it.

    A library the image lacks is left out. Code that needs it then calls address zero, and those cases
    count as failed.

    ``places`` are functions whose lines per basic block the address build writes to ``<unit>.blocks``.

    The target's static initializers do not run. A case sets every variable that its model reads, and all
    cases start from one process, so an initializer that fails would end every one of them."""
    objects = []
    outside = request.get("outside", {}).get(name, {})
    places = request.get("places", []) if name == "address" else []
    renamed = [x for symbol, k in outside.items() for x in ("--redefine-sym", f"{symbol}=lx_out_{k}")]
    for n, item in enumerate(request["units"]):
        out = str(Path(f"{name}-{item['output']}").resolve())
        dump = [*blocks.DUMP, f"-ir-dump-directory={out}.ir"] if places else []
        code, text = run([*item["argv"], *sanitize, *dump, *INLINED, f"-foptimization-record-file={out}.inlined",
                          "-c", "-o", out], item["cwd"])
        if code:
            return {"error": f"native build of {item['name']} failed", "detail": text}
        if places:
            Path(f"{out}.blocks").write_text(json.dumps(tables_in(Path(f"{out}.ir"), places)))
        # Units of different programs can be linked together, and each has its own main.
        edits = ["--redefine-sym", f"main=lx_target_main_{n}"]
        edits += [f"--globalize-symbol={s}" for s in item["globalize"]]
        # The sanitizers' own initializers have a priority below 100, which programs may not use.
        edits += [f"--remove-section={s}" for s in (".init_array*", "!.init_array.[0-9]", "!.init_array.[0-9][0-9]")]
        own = bodies(out, outside) if outside else []
        edits += renamed + [f"--weaken-symbol=lx_out_{outside[symbol]}" for _, _, symbol in own]
        added = [f"--add-symbol={symbol}={section}:0x{offset},function,{'global' if section == '.text' else 'weak'}"
                 for section, offset, symbol in own]
        for change in (edits, added):
            code, text = run(["objcopy", *change, out], ".") if change else (0, "")
            if code:
                return {"error": "objcopy failed", "detail": text}
        objects.append(out)
    wrapped = [f"-Wl,--wrap={function}" for function in request.get("wrapped", {}).get(name, ())]
    # The target's objects come first, so its own copy of a function wins over any other.
    harness = {source: f"{name}-{Path(source).stem}.o" for source in request["runtime"]}
    for argv in (
        *(["clang++-18", "-std=gnu++17", "-O1", "-g", "-fno-omit-frame-pointer", sanitize[0],
           "-I.", "-c", source, "-o", out] for source, out in harness.items()),
        ["clang++-18", *PLACED, *sanitize[:2], *wrapped, "-Wl,--unresolved-symbols=ignore-all", "-o", name, *objects,
         *harness.values(), *filter(installed, request["libraries"])],
    ):
        code, text = run(argv, ".")
        if code:
            return {"error": "native harness build failed", "detail": text}
    return None


def tables_in(dump: Path, symbols: list[str]) -> dict[str, list[dict]]:
    """The blocks of the given functions in what the compiler wrote to ``dump``. The folder is large and is removed.

    A text that cannot be read gives no table. The lines of its functions are then unknown."""
    try:
        text, = dump.glob("*.ll")
        return blocks.tables(text, symbols)
    except (LookupError, ValueError):
        return {}
    finally:
        shutil.rmtree(dump, ignore_errors=True)


def one_table(request: dict, name: str) -> dict[str, list[dict]]:
    """The tables of all units. A function that several of them compile has one only if all agree."""
    found: dict[str, list[list[dict]]] = {}
    for item in request["units"] if request.get("places") else ():
        for symbol, table in json.loads(Path(f"{name}-{item['output']}.blocks").read_text()).items():
            found.setdefault(symbol, []).append(table)
    return {symbol: every[0] for symbol, every in found.items() if all(t == every[0] for t in every)}


def inlined(request: dict, name: str) -> list[str]:
    """The functions that the compiler put into a caller, although each can have code of its own as well."""
    texts = [Path(f"{name}-{item['output']}.inlined").read_text() for item in request["units"]]
    return sorted({symbol for text in texts for symbol in CALLEE.findall(text)})


def code_of(binary: str, scope: list[str]) -> str:
    """Address, size and name of the functions whose calls count, one a line."""
    table = subprocess.run(["nm", "-S", "--defined-only", binary], capture_output=True, text=True, check=True).stdout
    rows = []
    for line in table.splitlines():
        words = line.split()
        if len(words) == 4 and words[2] in "tTwW":
            symbol = "main" if words[3].startswith("lx_target_main_") else words[3]
            if symbol in scope:
                rows.append(f"{words[0]} {words[1]} {symbol}\n")
    return "".join(rows)


def report(text: str, code: int, binary: str) -> dict:
    u = UBSAN.search(text)
    memory = MEMORY.search(text)
    a = memory or ASAN.search(text)
    if BROKEN.search(text):
        return {"tool": "broken", "message": text[:300], "frames": []}
    frames = []
    start = u or a
    for line in text[start.start():].splitlines() if start else ():
        m = FRAME.match(line)
        if m:
            if int(m.group(1)) != len(frames):
                break
            frames.append((m.group(2), m.group(3)))
    inside = [x for f, x in frames if os.path.basename(f) == os.path.basename(binary)][:16]
    if u:
        return {"tool": "ubsan", "message": u.group(4)[:300], "frames": inside, "file": u.group(1), "line": int(u.group(2))}
    if a:
        found = {"tool": "memory" if memory else "asan", "message": a.group(1)[:300], "frames": inside}
        access = ACCESS.search(text, a.end())
        if access:
            found["access"] = (access.group(1) or access.group(2)).lower()
        return found
    return {"tool": "signal" if code >= 1000 else "exit", "message": text[-300:], "code": code, "frames": []}


def execute(request: dict, name: str) -> dict | None:
    """Run every case. Results go to ``<name>.out`` with report frames resolved to source lines."""
    env = dict(os.environ)
    common = (
        "symbolize=0:exitcode=77:strict_string_checks=1:handle_abort=1:handle_sigill=1:allocator_may_return_null=1:malloc_context_size=2:"
        f"max_allocation_size_mb={request['allocation_limit_mb']}"
    )
    env["ASAN_OPTIONS"] = (
        f"{common}:detect_leaks=0:redzone=512:max_redzone=2048:detect_stack_use_after_return=1:"
        "max_malloc_fill_size=2097152:malloc_fill_byte=190:print_scariness=0:print_legend=0:print_full_thread_history=0"
    )
    env["MSAN_OPTIONS"] = common
    env["UBSAN_OPTIONS"] = "print_stacktrace=1:symbolize=0:halt_on_error=1:exitcode=78"
    passed = copies(name, request["copies"]) if name == "memory" else []
    Path(f"{name}.copies").write_text("\n".join([str(len(passed)), *passed]) + "\n")
    Path(f"{name}.code").write_text(code_of(name, request.get("code", {}).get(name, [])))
    files = ("raw", "coverage", "stderr", "copies", "code")
    argv = [f"./{name}", request["cases"], *(f"{name}.{kind}" for kind in files)]
    for _ in range(STARTS):
        p = subprocess.run(argv, env=env, capture_output=True, timeout=request["timeout"], check=False)
        if not (p.returncode and NO_ROOM.search(p.stderr)):
            break
    if p.returncode:
        text = p.stderr.decode("utf-8", "replace")[-2000:]
        return {"error": f"native runner {name} exited {p.returncode}", "detail": text}
    lines, wanted = [], set()
    for line in Path(f"{name}.raw").read_text().splitlines():
        cid, status, *rest = line.split(" ", 2)
        if status == "died":
            code, blob, *state = rest[0].split(" ", 2)
            rep = report(bytes.fromhex(blob.strip("-")).decode("utf-8", "replace"), int(code), name)
            if state:
                rep["state"] = state[0].strip()
            wanted.update(rep["frames"])
            lines.append((cid, rep))
        else:
            lines.append((cid, " ".join([status, *rest])))
    table = symbolize(name, sorted(wanted))
    with open(f"{name}.out", "w") as f:
        for cid, rep in lines:
            if isinstance(rep, dict):
                rep["frames"] = [table[x] for x in rep["frames"]]
                f.write(f"{cid} report {json.dumps(rep, sort_keys=True)}\n")
            else:
                f.write(f"{cid} {rep}\n")
    return None


def compare(request: dict) -> dict:
    def one(name: str) -> dict | None:
        return build(request, name, request["sanitize"][name]) or execute(request, name)

    with ThreadPoolExecutor(2) as pool:
        failed, memory = pool.map(one, ("address", "memory"))
    if failed:
        return failed
    guards, paths, taken = [], [], {}
    for word, *rest in (ln.split() for ln in Path("address.coverage").read_text().splitlines()):
        if word == "pc":
            guards.append(rest)
        elif word == "path":
            paths.append({int(x.rstrip("+")): x.endswith("+") for x in rest})
        else:
            taken[rest[0]] = int(rest[1])
    functions, reports = layout("address")
    # The program's own main was renamed. The one that is left belongs to the harness.
    functions = {a: {"main" if n == "lx_target_main_0" else n for n in names - {"main"}} for a, names in functions.items()}
    rank = {name: i for i, name in enumerate(request["coverage_functions"])}
    named = {a: min(names & rank.keys(), key=rank.__getitem__)
             for a, names in functions.items() if names & rank.keys()}
    kept, tables = {}, {}
    starts = [int(pc, 16) for pc, _ in guards]
    entries = [i for i, (_, flags) in enumerate(guards) if int(flags, 16) & 1]
    known = one_table(request, "address")
    once = Counter(named.values())
    for first, after in zip(entries, [*entries[1:], len(guards)], strict=True):
        if (name := named.get(starts[first])) is None:
            continue
        if once[name] == 1 and len(known.get(name, ())) == after - first:
            tables[name] = known[name]
        for i in range(first, after):
            # A block that ends in a sanitizer report is not part of the function under test.
            if name in tables:
                reporting = tables[name][i - first]["kind"] == "report"
            else:
                end = starts[i + 1] if i + 1 < len(starts) else starts[i] + 4096
                reporting = any(starts[i] <= r < end for r in reports[bisect_left(reports, starts[i]) :][:1])
            if not reporting:
                kept[i] = (name, guards[i][0], i - first)
    table = symbolize("address", sorted({pc for _, pc, _ in kept.values()}))
    order = {i: k for k, i in enumerate(kept)}
    return {
        "memory_error": memory,
        # One row per basic block of the requested functions, with its number in the function. Then the rows that
        # each case ran, in the order of the first time, and those of them that it ran again.
        "blocks": [[fn, table[pc][1], table[pc][2], k] for fn, pc, k in kept.values()],
        "paths": [[order[i] for i in p if i in kept] for p in paths],
        "again": [[order[i] for i, more in p.items() if more and i in kept] for p in paths],
        "tables": tables,
        "taken": taken,
        "inlined": inlined(request, "address"),
    }


def main() -> int:
    request = json.loads(Path("request.json").read_text())
    operations = {"capture": capture, "compare": compare, "regions": skipped.regions, "libraries": libraries.libraries,
                  "imports": libraries.imports}
    result = operations[request["operation"]](request)
    Path("result.json").write_text(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
