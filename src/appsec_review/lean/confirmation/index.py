"""An index of the functions of one compiled program: who calls whom, and who writes which member or variable."""

from __future__ import annotations

import hashlib
import re
from collections import defaultdict
from collections.abc import Callable, Mapping
from concurrent.futures import ProcessPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path

NAME = r'(?:"(?:[^"\\]|\\.)*"|[-\w$.]+)'
CALLED = re.compile(rf"\b(?:call|invoke)\b[^@\n]*?@({NAME})\(")
MENTIONED = re.compile(rf"@({NAME})")
FIELD = re.compile(rf"getelementptr inbounds \(?(%{NAME}), ptr [^,]+, i32 0, i32 (\d+)")
SLOT = re.compile(r"getelementptr inbounds ptr, ptr %[-\w$.]+, i64 (\d+)")
STORED_GLOBAL = re.compile(rf"\bstore\b.*, ptr @({NAME})[,\s]")
DEBUG_REF = re.compile(r",? ?!\w+(?:\.\w+)* !\d+|!\d+|#\d+")
TYPE_COPY = re.compile(r"\.\d+$")
TYPE_NAME = re.compile(rf"%{NAME}")
#: A pair of floats in a register, for example a 2D position. The translator has no rule for vectors.
PAIR = "<2 x float>"
MOVES = re.compile(r"^(define|declare)\b|^@.* alias |^\s+(%\S+ = )?(tail |notail |musttail )?"
                   r"(load|store|call|invoke|ret|extractvalue|getelementptr)\b")
Key = tuple[str, str]


def pairs_as_numbers(text: str) -> str:
    """The same code with a double in place of each pair of floats, if the file only moves such pairs. Both are 8 bytes."""
    rows = [x for x in text.split("\n") if PAIR in x]
    moved = all(MOVES.match(x) and not re.search(PAIR + r" (<|zero|undef|poison)", x) for x in rows)
    return text.replace(PAIR, "double") if moved else text


def field_type(types: dict[str, str], name: str) -> str:
    """A name for a class that is the same in every file.

    LLVM leaves out template arguments and numbers the second class of a name, so the members are part of it.
    """
    plain = lambda x: TYPE_COPY.sub("", x.lstrip("%").strip('"'))  # noqa: E731
    name = name.lstrip("%").strip('"')
    body = TYPE_NAME.sub(lambda m: plain(m.group(0)), types.get(name, ""))
    return f"{plain(name)}#{hashlib.sha256(body.encode()).hexdigest()[:6]}"


def bare(name: str) -> str:
    return name.strip('"')


@dataclass
class Fn:
    """What the index knows about one function body."""

    unit: str
    symbol: str
    name: str
    file: str
    line: int
    end: int
    instructions: int
    digest: str
    internal: bool
    calls: tuple[str, ...]

    @property
    def key(self) -> Key:
        return self.unit, self.symbol


@dataclass
class Index:
    #: The bodies of a symbol. Copies of one inline function in many files are one entry if they are equal.
    bodies: dict[str, list[Fn]] = field(default_factory=dict)
    #: Which entry stands for a copy, where that is not the first one.
    copies: dict[Key, Key] = field(default_factory=dict)
    callers: dict[str, set[Key]] = field(default_factory=dict)
    fields: dict[tuple[str, int], set[Key]] = field(default_factory=dict)
    global_stores: dict[str, set[Key]] = field(default_factory=dict)
    slots: dict[str, set[int]] = field(default_factory=dict)
    slot_calls: dict[int, set[Key]] = field(default_factory=dict)
    taken: dict[str, set[Key]] = field(default_factory=dict)
    aliases: dict[str, str] = field(default_factory=dict)
    failed: dict[str, str] = field(default_factory=dict)


def _scan(args: tuple[str, str]) -> tuple:
    """Read one file of IR. Runs in its own process."""
    from appsec_review.lean.extract.llir import Module

    unit, path = args
    m = Module(Path(path).read_text(encoding="utf-8"))
    fns, extra = [], []
    for symbol, lines in m.defines.items():
        head = lines[0]
        text = "\n".join(lines[1:])
        ref = re.search(r"!dbg !(\d+)", head)
        sub = (m.di(int(ref.group(1))) if ref else None) or {}
        where = m.location(int(ref.group(1))) if ref else None
        last = 0
        for r in {int(x) for x in re.findall(r"!dbg !(\d+)", text)}:
            loc = m.location(r)
            if loc and where and loc[0] == where[0]:
                last = max(last, loc[1])
        called = {bare(x) for x in CALLED.findall(text)}
        elsewhere = CALLED.sub("", text)
        taken = {x for x in map(bare, MENTIONED.findall(elsewhere)) if x in m.defines or x in m.declares}
        code = [x for x in lines[1:] if x.startswith("  ") and "@llvm.dbg." not in x and "@llvm.lifetime." not in x]
        # Constants and local types are numbered per file, so the digest leaves the numbers out.
        plain = DEBUG_REF.sub("", "\n".join([head.split("{")[0], *code]))
        plain = re.sub(r"@(?:\.str|__const|\.L)[\w.$]*", "@c", plain)
        plain = re.sub(r'(%"?[\w:$<>, *&]+?)\.\d+(?="?[ ,*)])', r"\1", plain)
        fns.append(Fn(unit, symbol, str(sub.get("name") or symbol), where[0] if where else "", where[1] if where else 0,
                      last, len(code), hashlib.sha256(plain.encode()).hexdigest()[:16],
                      bool({"internal", "private"} & {*head.split("@", 1)[0].split()}),
                      tuple(sorted(x for x in called if not x.startswith("llvm.")))))
        extra.append((
            {(field_type(m.types_text, t), int(n)) for t, n in FIELD.findall(text)},
            {bare(x) for x in STORED_GLOBAL.findall(text)},
            {int(n) for n in SLOT.findall(text)},
            {x for x in taken if not x.startswith("llvm.")},
        ))
    slots = defaultdict(set)
    for name, text in m.globals_text.items():
        if name.startswith("_ZTV"):
            for table in re.findall(r"\[\d+ x ptr\] \[([^\]]*)\]", text):
                for i, item in enumerate(table.split(", ")):
                    hit = MENTIONED.search(item)
                    if i >= 2 and hit and not bare(hit.group(1)).startswith("_ZTI"):
                        slots[re.sub(r"^_ZThn\d+_", "_Z", bare(hit.group(1)))].add(i - 2)
    return fns, extra, dict(slots), dict(m.aliases)


def build_index(units: Mapping[str, Path], failed: Mapping[str, str], relative: Callable[[str], str], workers: int) -> Index:
    out = Index(failed=dict(failed))
    kept: dict[tuple[str, str], Key] = {}
    callers, fields, stores, slots, slot_calls, taken = (defaultdict(set) for _ in range(6))
    with ProcessPoolExecutor(workers) as pool:
        for fns, extra, table, aliases in pool.map(_scan, [(u, str(p)) for u, p in sorted(units.items())]):
            out.aliases.update(aliases)
            for s, n in table.items():
                slots[s] |= n
            for f, (fs, gs, sl, tk) in zip(fns, extra, strict=True):
                f.file = relative(f.file)
                first = kept.setdefault((f.symbol, f.digest), f.key) if not f.internal else f.key
                if first != f.key:  # Another copy of an inline function.
                    if first != out.bodies[f.symbol][0].key:
                        out.copies[f.key] = first
                    continue
                out.bodies.setdefault(f.symbol, []).append(f)
                for c in f.calls:
                    callers[c].add(f.key)
                for where, items in ((fields, fs), (stores, gs), (slot_calls, sl), (taken, tk)):
                    for x in items:
                        where[x].add(f.key)
    for name, target in out.aliases.items():
        for table in (callers, taken, slots):
            if name in table:
                table[target] |= table.pop(name)
    out.callers, out.fields, out.global_stores = dict(callers), dict(fields), dict(stores)
    out.slots, out.slot_calls, out.taken = dict(slots), dict(slot_calls), dict(taken)
    return out


class Program:
    """The compiled files of one program, given as IR.

    ``relative`` turns a path in the debug information into one below ``source_root``. ``failed`` has the files of the
    program that could not be compiled, with the reason.
    """

    def __init__(self, source_root: Path, paths: Mapping[str, Path], failed: Mapping[str, str],
                 relative: Callable[[str], str], workers: int) -> None:
        self.source_root, self.paths, self.relative = source_root, dict(paths), relative
        self.index = build_index(self.paths, failed, relative, workers)
        self._text: dict[str, list[str]] = {}

    def resolve(self, symbol: str) -> str:
        return self.index.aliases.get(symbol, symbol)

    def fn(self, unit: str, symbol: str) -> Fn | None:
        """The body that a call in ``unit`` reaches."""
        symbol = self.resolve(symbol)
        found = self.index.bodies.get(symbol, [])
        own = self.index.copies.get((unit, symbol), (unit, symbol))
        for f in found:
            if f.key == own:
                return f
        return next((f for f in found if not f.internal), None)

    def source_line(self, file: str, line: int) -> str:
        if file not in self._text:
            p = self.source_root / file
            self._text[file] = p.read_text(encoding="utf-8", errors="replace").split("\n") if p.is_file() else []
        lines = self._text[file]
        return lines[line - 1] if 0 < line <= len(lines) else ""
