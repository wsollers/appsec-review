"""List the functions, callers and hard-to-model features of DDNet's UDP code from LLVM IR.

``emit`` runs inside the build container: it repeats each translation unit's own compile command
with ``-emit-llvm`` and LLVM's passes disabled, so preprocessing, types and inline choices are the
ones that are built. ``map`` reads the IR and needs only the Python standard library.
"""
from __future__ import annotations

import argparse
from collections import defaultdict
from collections.abc import Iterable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
import json
from pathlib import Path
import re
import shlex
import subprocess
import sys
from typing import Any

# The "UDP code" of docs/processes/formalization-value-evaluation.md.
UDP_NAME = re.compile(
    r"src/engine/shared/(network|packer|compression|huffman|snapshot|protocol|uuid_manager|ringbuffer)[^/]*$")
# DDNet's assertion and logging entry points. Following them pulls about 40 logging functions into
# every function that asserts, so they are reported instead of followed.
TRAPS = frozenset({"dbg_assert_imp", "dbg_break"})
BOUNDARIES = TRAPS | {"_Z7dbg_msgPKcS0_z", "_Z7log_log5LEVELPKcS1_z", "_Z13log_log_color5LEVEL9LOG_COLORPKcS2_z"}
HEAP = re.compile(r"^(malloc|calloc|realloc|free|posix_memalign|aligned_alloc|_Zn[wa]|_Zd[la])")

_DEFINE = re.compile(r"^define .*?@(\"[^\"]+\"|[\w.$]+)\(.*?(?: !dbg !(\d+))? \{$")
_CALL = re.compile(r"\b(?:call|invoke)\b.*?(?:@(\"[^\"]+\"|[\w.$]+)|(%[\w.\"$-]+)|\b(asm)\b[^(]*)\(")
_GLOBAL = re.compile(r"^@(\"[^\"]+\"|[\w.$]+) = (.*?)\b(global|constant)\b")
_SYMBOL = re.compile(r"@(\"[^\"]+\"|[\w.$]+)")
_NODE = re.compile(r"^!(\d+) = (?:distinct )?!(DISubprogram|DIFile|DILocation|DICompositeType|DINamespace|DILexicalBlock|DILexicalBlockFile)\((.*)\)$")
_DBG = re.compile(r"!dbg !(\d+)")


@dataclass
class Function:
    linkage: str
    name: str
    path: str
    start: int
    end: int
    instructions: int = 0
    loops: int = 0
    callees: set[str] = field(default_factory=set)
    indirect: int = 0
    virtual: int = 0
    heap: set[str] = field(default_factory=set)
    globals: set[str] = field(default_factory=set)
    traits: set[str] = field(default_factory=set)


def _text(body: str, key: str) -> str | None:
    match = re.search(rf'\b{key}: "((?:[^"\\]|\\.)*)"', body)
    return match[1] if match else None


def _number(body: str, key: str) -> int | None:
    match = re.search(rf"\b{key}: !?(\d+)", body)
    return int(match[1]) if match else None


def read_unit(path: Path, strip: str) -> list[Function]:
    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    nodes: dict[int, tuple[str, str]] = {}
    mutable: set[str] = set()
    for line in lines:
        if line.startswith("!"):
            if match := _NODE.match(line):
                nodes[int(match[1])] = (match[2], match[3])
        elif line.startswith("@") and (match := _GLOBAL.match(line)) and match[3] == "global":
            mutable.add(match[1].strip('"'))

    def source(node: int | None) -> str:
        body = nodes.get(node, ("", ""))[1] if node is not None else ""
        name, folder = _text(body, "filename") or "", _text(body, "directory") or ""
        full = name if name.startswith("/") else f"{folder}/{name}"
        return re.sub(strip, "", full).lstrip("/")

    def qualified(body: str) -> str:
        parts = [_text(body, "name") or ""]
        scope = _number(body, "scope")
        while scope is not None and (entry := nodes.get(scope)) and entry[0] in {"DICompositeType", "DINamespace"}:
            parts.append(_text(entry[1], "name") or "(anonymous)")
            scope = _number(entry[1], "scope")
        return "::".join(reversed(parts))

    found: list[Function] = []
    internal: set[str] = set()
    current: Function | None = None
    for line in lines:
        if current is None:
            match = _DEFINE.match(line)
            if not match or match[2] is None:
                continue
            body = nodes[int(match[2])][1]
            start, file = _number(body, "line") or 0, _number(body, "file")
            if line.startswith(("define internal ", "define private ")):
                internal.add(match[1].strip('"'))
            current = Function(match[1].strip('"'), qualified(body), source(file), start, start)
            continue
        if line == "}":
            found.append(current)
            current = None
            continue
        if not line.startswith("  ") or line.startswith("  #dbg"):
            continue
        if "@llvm.dbg." in line or "@llvm.lifetime." in line:
            continue
        current.instructions += 1
        if (where := _DBG.search(line)) and (node := nodes.get(int(where[1]))) and node[0] == "DILocation":
            scope = nodes.get(_number(node[1], "scope") or -1, ("", ""))[1]
            # Code from a file included inside the body has its own scope and other line numbers.
            if "inlinedAt:" not in node[1] and _number(scope, "file") == file:
                current.end = max(current.end, _number(node[1], "line") or 0)
        current.loops += "!llvm.loop" in line
        if match := _CALL.search(line):
            if match[1]:
                callee = match[1].strip('"')
                if HEAP.match(callee):
                    current.heap.add(callee)
                if not callee.startswith("llvm."):
                    current.callees.add(callee)
            elif match[2]:
                current.indirect += 1
                current.virtual += "vfn" in line or "vtable" in line
            else:
                current.traits.add("inline_assembly")
        current.globals.update(name for item in _SYMBOL.findall(line) if (name := item.strip('"')) in mutable)
        if re.search(r"\b(float|double|x86_fp80)\b", line):
            current.traits.add("floating_point")
        if re.search(r"\b(atomicrmw|cmpxchg|fence|load atomic|store atomic)\b", line):
            current.traits.add("atomics")
        if re.search(r"\b(landingpad|invoke)\b", line):
            current.traits.add("exceptions")
        if "@llvm.va_start" in line:
            current.traits.add("varargs")
    for row in found:  # file-local functions of different units may share a name
        row.callees = {f"{item}@{path.stem}" if item in internal else item for item in row.callees}
        if row.linkage in internal:
            row.linkage = f"{row.linkage}@{path.stem}"
    return found


def merge(units: Iterable[list[Function]]) -> dict[str, Function]:
    """One row per linkage name; inline functions repeated across units keep their first copy."""
    rows: dict[str, Function] = {}
    for unit in units:
        for row in unit:
            rows.setdefault(row.linkage, row)
    return rows


def closure(rows: dict[str, Function], name: str) -> set[str]:
    seen: set[str] = set()
    stack = [name]
    while stack:
        for callee in rows[stack.pop()].callees:
            if callee in rows and callee not in seen and callee != name and callee not in BOUNDARIES:
                seen.add(callee)
                stack.append(callee)
    return seen


def component_map(folders: Iterable[Path], strip: str, pattern: re.Pattern[str]) -> list[dict[str, Any]]:
    units = [unit for folder in folders for unit in sorted(folder.glob("**/*.ll"))]
    if not units:
        raise SystemExit("no IR found")
    rows = merge(read_unit(unit, strip) for unit in units)
    callers: dict[str, set[str]] = defaultdict(set)
    for row in rows.values():
        for callee in row.callees:
            callers[callee].add(row.linkage)
    result = []
    for row in rows.values():
        if not pattern.search(row.path):
            continue
        reach = closure(rows, row.linkage)
        result.append({
            "function": row.name, "linkage_name": row.linkage.split("@")[0], "path": row.path,
            "start_line": row.start, "end_line": row.end, "instructions": row.instructions, "loops": row.loops,
            "callers": sorted({f"{rows[item].name} ({rows[item].path})" for item in callers[row.linkage]}),
            "callees": sorted({rows[item].name if item in rows else item for item in row.callees}),
            "external_callees": sorted({item for name in {row.linkage, *reach} for item in rows[name].callees
                                        if item not in rows and item not in BOUNDARIES}),
            "asserts": bool(row.callees & TRAPS), "logs": bool(row.callees & (BOUNDARIES - TRAPS)),
            "closure_asserts": any(rows[item].callees & TRAPS for item in {row.linkage, *reach}),
            "indirect_calls": row.indirect, "virtual_calls": row.virtual, "heap": sorted(row.heap),
            "mutable_globals": sorted(row.globals), "traits": sorted(row.traits),
            "closure_functions": len(reach),
            "closure_instructions": row.instructions + sum(rows[item].instructions for item in reach),
            "closure_indirect_calls": row.indirect + sum(rows[item].indirect for item in reach),
            "closure_heap": bool(row.heap) or any(rows[item].heap for item in reach),
            "closure_mutable_globals": sorted(set(row.globals).union(*(rows[item].globals for item in reach))),
        })
    return sorted(result, key=lambda item: (item["path"], item["start_line"], item["linkage_name"]))


def emit(database: Path, out: Path, pattern: str, jobs: int) -> int:
    entries = [item for item in json.loads(database.read_text()) if re.search(pattern, item["file"])
               and not item["file"].endswith(".c")]
    out.mkdir(parents=True, exist_ok=True)

    def one(entry: dict[str, Any]) -> tuple[str, int, str]:
        argv = entry.get("arguments") or shlex.split(entry["command"])
        target = out / (re.sub(r"[^\w.-]", "_", entry["file"].lstrip("/")) + ".ll")
        argv = argv[:argv.index("-o")] + argv[argv.index("-o") + 2:]
        argv = [item for item in argv if item not in {"-c", "-MD"}]
        done = subprocess.run([*argv, "-w", "-S", "-emit-llvm", "-Xclang", "-disable-llvm-passes",
                               "-fno-discard-value-names", "-o", str(target)],
                              cwd=entry["directory"], capture_output=True, text=True, check=False)
        return entry["file"], done.returncode, done.stderr[-2000:]

    failed = 0
    with ThreadPoolExecutor(jobs) as pool:
        for name, code, error in pool.map(one, entries):
            if code:
                failed += 1
                print(f"{name}: exit {code}\n{error}", file=sys.stderr)
    print(f"emitted {len(entries) - failed} of {len(entries)} units")
    return int(failed > 0)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    emitting = commands.add_parser("emit")
    emitting.add_argument("--database", type=Path, required=True)
    emitting.add_argument("--out", type=Path, required=True)
    emitting.add_argument("--match", default=".")
    emitting.add_argument("--jobs", type=int, default=4)
    mapping = commands.add_parser("map")
    mapping.add_argument("--ir", type=Path, action="append", required=True)
    mapping.add_argument("--strip", default=r"^/?(src|DDNet)/(?=src/|datasrc/)", help="source root pattern in the debug information")
    mapping.add_argument("--files", type=re.compile, default=UDP_NAME, help="source path pattern to list")
    mapping.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    if args.command == "emit":
        return emit(args.database, args.out, args.match, args.jobs)
    rows = component_map(args.ir, args.strip, args.files)
    args.out.write_text(json.dumps(rows, indent=1) + "\n", encoding="utf-8")
    print(f"{len(rows)} functions")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
