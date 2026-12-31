"""The basic blocks of compiled functions, and the source lines that each of them runs.

Standard library only. ``tables`` reads the text of a module that clang writes right after it added the
coverage guards (``DUMP``). Every block then starts with a guard, and the number of the guard within its
function is also its number in the finished program.
"""

from __future__ import annotations

import posixpath
import re
from array import array
from collections.abc import Callable, Iterable
from pathlib import Path

#: Makes clang write the module after the coverage pass to the folder that follows. The object file stays the same.
DUMP = ("-mllvm", "-print-after=sancov-module", "-mllvm", "-print-module-scope", "-mllvm")
NAME = r'(?:"([^"]+)"|([-\w$.]+))'
DEFINED = re.compile(rf"^define .*?@{NAME}\(")
ALIAS = re.compile(rf"^@{NAME} = .*\balias\b.*, ptr @{NAME}(?:,|$)")
LABEL = re.compile(rf"^{NAME}:")
GUARD = re.compile(r"@__sanitizer_cov_trace_pc_guard\(ptr (?:@|inttoptr \(i64 add \(i64 ptrtoint \(ptr @[^ ]+ to i64\), i64 (\d+)\))")
CALLED = re.compile(rf"(?:^|= )(?:(?:tail|musttail|notail) )?(?:call|invoke) (?:[^@\"(]|\([^)]*\))*?(?:@{NAME}|%)")
TARGET = re.compile(rf"(unwind )?label %{NAME}")
PLACE = re.compile(r"!dbg !(\d+)")
NODE = re.compile(rb"^!\d+ = ")
FIELD = re.compile(r"\b(line|scope|file): !?(\d+)")
FILE = re.compile(r'\b(filename|directory): "([^"]*)"')
#: Calls that are no code of the function, and never the way out of it.
OWN = ("llvm.", "__sanitizer_", "__ubsan_")
#: Markers for the debugger or the optimizer, which no machine code comes from.
MARKERS = ("llvm.dbg.", "llvm.lifetime.")


def _name(found: re.Match[str], at: int = 1) -> str:
    return found[at] or found[at + 1]


def _instructions(lines: Iterable[str]) -> list[str]:
    """One text for each instruction. ``invoke`` and ``switch`` go over several lines."""
    out: list[str] = []
    for line in lines:
        if out and (line[2:3] in (" ", "]") or not line.startswith("  ")):
            out[-1] += " " + line.strip()
        else:
            out.append(line.strip())
    return out


def _reachable(start: Iterable[str], after: dict[str, list[str]]) -> set[str]:
    seen, left = set(), list(start)
    while left:
        one = left.pop()
        if one not in seen:
            seen.add(one)
            left += after.get(one, ())
    return seen


def _function(lines: list[str], place: Callable[[str], tuple[str, int] | None]) -> list[dict] | None:
    """One row per guard, or None if the guards are not numbered as expected."""
    blocks: list[tuple[str, list[str]]] = [("", [])]
    for line in lines:
        label = LABEL.match(line)
        if label and not line.startswith(" "):
            blocks.append((_name(label), []))
        elif line.strip():
            blocks[-1][1].append(line)
    if not blocks[0][1]:
        del blocks[0]
    after: dict[str, list[str]] = {}
    catches: list[str] = []
    rows: dict[int, tuple[str, dict]] = {}
    for n, (name, text) in enumerate(blocks):
        guard = None
        run: list[tuple[str, int]] = []
        call = None
        report = pad = False
        body = 0
        targets = after.setdefault(name, [])
        for one in _instructions(text):
            if found := GUARD.search(one):
                guard = int(found[1] or 0) // 4
                # The guard of the first block stands at the line where the function begins.
                if n == 0 and (at := PLACE.search(one)) and (where := place(at[1])):
                    run.append(where)
                continue
            targets += [_name(t, 2) for t in TARGET.finditer(one) if not t[1]]
            called = CALLED.search(one)
            callee = (called[1] or called[2] or "") if called else None
            if callee is not None and callee.startswith(MARKERS):
                continue
            body += 1
            pad |= " landingpad " in f" {one} "
            report |= callee is not None and callee.startswith("__ubsan_handle_")
            if callee == "__cxa_begin_catch":
                catches.append(name)
            where = place(at[1]) if (at := PLACE.search(one)) else None
            if where and where not in run:
                run.append(where)
            if call is None and callee is not None and not callee.startswith(OWN):
                call = len(run)
        if guard is None:
            continue
        if guard in rows:
            return None
        kind = "report" if report else "edge" if name.endswith("_crit_edge") and body == 1 else "code"
        rows[guard] = name, {"kind": kind, "lines": run, "call": call, "pad": pad}
    if not rows or sorted(rows) != list(range(len(rows))):
        return None
    usual = _reachable([blocks[0][0], *catches], after)
    for name, row in rows.values():
        if row["kind"] == "code" and name not in usual:
            row["kind"] = "unwind"
    return [rows[k][1] for k in range(len(rows))]


def tables(path: Path, symbols: Iterable[str]) -> dict[str, list[dict]]:
    """For each of the functions that the module defines, its blocks in the order of their guards.

    ``lines`` are the source places that a block runs, each once and in order: ``[file, line]``. The first
    ``call`` of them are reached when its first call starts; None if it makes none. ``kind`` is

    - ``code``
    - ``report`` for a block that only reports undefined behaviour
    - ``edge`` for a block without instructions that the compiler put between two others
    - ``unwind`` for a block that runs only while an exception leaves the function

    ``pad`` tells whether an exception enters the function there."""
    wanted = set(symbols)
    aliases: dict[str, str] = {}
    texts: dict[str, list[str]] = {}
    nodes = array("q")  # Where each metadata node begins in the file. Clang numbers them in order.
    with open(path, "rb") as file:
        offset, current = 0, None
        for raw in file:
            first = raw[:1]
            if current is not None:
                if first == b"}":
                    current = None
                else:
                    current.append(raw.decode("utf-8", "replace").rstrip("\n"))
            elif first == b"d":
                if (found := DEFINED.match(raw.decode("utf-8", "replace"))) and (name := _name(found)) in wanted:
                    current = texts[name] = []
            elif first == b"!":
                if NODE.match(raw):
                    nodes.append(offset)
            elif first == b"@" and b" alias " in raw:
                if found := ALIAS.match(raw.decode("utf-8", "replace").rstrip()):
                    aliases[_name(found)] = _name(found, 3)
                    if _name(found) in wanted:
                        wanted.add(_name(found, 3))
            offset += len(raw)

        def node(number: str) -> str:
            file.seek(nodes[int(number)])
            text = file.readline().decode("utf-8", "replace")
            if not text.startswith(f"!{number} = "):
                raise ValueError(f"{path.name} does not have its metadata in order")
            return text

        files: dict[str, str] = {}

        def file_of(scope: str) -> str:
            if scope not in files:
                fields = dict(FIELD.findall(node(scope)))
                if "file" in fields:
                    parts = dict(FILE.findall(node(fields["file"])))
                    name = posixpath.join(parts.get("directory", ""), parts["filename"])
                    # A character that is special in the text is written as its number.
                    name = re.sub(r"\\([0-9A-Fa-f]{2})", lambda m: chr(int(m[1], 16)), name)
                    files[scope] = posixpath.normpath(name)
                else:
                    files[scope] = file_of(fields["scope"]) if "scope" in fields else ""
            return files[scope]

        places: dict[str, tuple[str, int] | None] = {}

        def place(number: str) -> tuple[str, int] | None:
            if number not in places:
                fields = dict(FIELD.findall(node(number)))
                line = int(fields.get("line", 0))
                places[number] = (file_of(fields["scope"]), line) if line and "scope" in fields else None
            return places[number]

        found_tables = {name: _function(text, place) for name, text in texts.items()}
    out = {}
    for name in symbols:
        if table := found_tables.get(aliases.get(name, name)):
            out[name] = table
    return out
