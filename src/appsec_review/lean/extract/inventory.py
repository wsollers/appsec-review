"""Describe every compiled function of a snapshot by digests that ignore where its text is.

The digests answer one question: can this function behave differently from before? They are taken
from the same front-end IR the translator reads, so a macro, a type or a flag that changes the
result changes a digest, and moving or reformatting the source does not. What a digest cannot
separate counts as a change: a function that uses ``__LINE__`` changes when it moves.
"""

from __future__ import annotations

import hashlib
import posixpath
import re
from collections import Counter
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from functools import cached_property
from itertools import groupby
from pathlib import Path
from typing import Any

from appsec_review.lean.determination.identity import (
    OutsideSource, SnapshotRef, Tool, lines_sha256, source_of_unit, symbol_key,
)
from appsec_review.lean.determination.inventory import CodeLines, FunctionFingerprint, IncompleteUnit, SnapshotInventory
from appsec_review.lean.determination.vocabulary import RepresentationKind

from .capture import CAPTURE_FLAGS, Capture
from .interface import Layouts, Part, UnitInterface
from .llir import IRSyntaxError, Module, unquote
from .translate import Project

#: Names the rules below. Change it with them: digests made by different rules are never equal.
NORMALIZATION = "clang-front-end-ir/1"

TOKEN = re.compile(
    r"""[%@$]"(?:[^"\\]|\\.)*"|[%@$][-\w$.]+|"(?:[^"\\]|\\.)*"|\#\d+|!\d+""",
)
ATTACHMENTS = re.compile(r"(?:, ![A-Za-z][\w.]* !\d+)+$")
ATTACHMENT = re.compile(r", !([A-Za-z][\w.]*) !(\d+)")
#: Attached data that no part of the model reads. Any other kind is kept with its content.
IGNORED_METADATA = {"dbg", "nosanitize", "llvm.loop", "heapallocsite", "prof", "srcloc"}
DEBUG_CALL = re.compile(r"\s*(?:tail )?call void @llvm\.dbg\.")
LABEL = re.compile(r'("(?:[^"\\]|\\.)*"|[-\w$.]+):')
LINKAGE = (
    "private|internal|available_externally|linkonce_odr|linkonce|weak_odr|weak|common|appending|external|extern_weak"
)
PLACEMENT = re.compile(
    rf"\b(?:{LINKAGE}|dso_local|dso_preemptable|hidden|protected|default|unnamed_addr|local_unnamed_addr)\b ?"
)
#: The start of a variable that this unit does not define.
DECLARED = re.compile(r"(?:\w+ )*(?:external|extern_weak) ")
#: The start of a variable whose definition here gives way to one of another unit.
REPLACEABLE = re.compile(r"(?:\w+ )*(?:weak|common|linkonce) ")
#: A list of functions that the program loader starts before ``main``, besides ``llvm.global_ctors``.
LOADED = re.compile(r', section "\.(?:preinit_array|init_array|ctors)')
#: An entry of ``llvm.global_ctors``: its priority and its function.
STARTED = re.compile(r'\{ i32 (\d+), ptr (@(?:"[^"]*"|[-\w$.]+))')
COMDAT = re.compile(r',? ?\bcomdat(?:\(\$(?:"(?:[^"\\]|\\.)*"|[-\w$.]+)\))?')
LAMBDA_PLACE = re.compile(r"\(((?:lambda|unnamed [a-z]+|anonymous [a-z]+)) at [^()]*?:\d+:\d+\)")
SYMBOL_LIMIT = 4096

Key = tuple[str, str]


def digest(*parts: str) -> str:
    h = hashlib.sha256()
    for p in parts:
        data = p.encode("utf-8", "surrogateescape")
        h.update(f"{len(data)}:".encode())
        h.update(data)
    return h.hexdigest()


def printable(text: str, limit: int = 2000) -> str:
    """One line of printable text no longer than ``limit``, never empty."""
    out = "".join(c if c.isprintable() else " " for c in text).strip() or "not described"
    return out if len(out) <= limit else out[: limit - 3] + "..."


# -- one unit ----------------------------------------------------------------


@dataclass(frozen=True)
class Definition:
    """One compiled body as one unit sees it. Symbols are not yet resolved to other units."""

    representation: str
    types: str
    calls: frozenset[str]
    addresses: frozenset[str]
    indirect: bool
    #: Whether it uses a file-local variable, which is a different variable in every unit.
    own_state: bool = False
    #: Its parameters, result and variables as this unit describes them, None if it does not, with the names
    #: of the types and variables that ``Layouts`` has to look up.
    interface: str | None = None
    interface_uses: frozenset[str] = frozenset()
    #: Variables that its body or the variables in it name and that another unit can give their value.
    declared: frozenset[str] = frozenset()


class _Names:
    """Stable numbers for names that carry no meaning."""

    def __init__(self) -> None:
        self.table: dict[str, int] = {}

    def __call__(self, name: str) -> int:
        return self.table.setdefault(name, len(self.table))


class UnitDigests:
    """Digests of the functions and constants of one module."""

    def __init__(self, module: Module, elsewhere: Callable[[str], str | None] = lambda name: None) -> None:
        self.m = module
        self.elsewhere = elsewhere
        self._globals: dict[str, tuple[str, frozenset[str], bool, frozenset[str]]] = {}
        self.interface = UnitInterface(module, Places(module).scope)

    # types: numbered in order of first use, so that neither names nor unrelated types matter

    def _type_text(self, types: _Names) -> str:
        rows: list[str] = []
        while len(rows) < len(types.table):
            name = list(types.table)[len(rows)]
            text = self.m.types_text.get(name, "opaque")
            rows.append(TOKEN.sub(lambda t: f"%T{types(unquote(t[0]))}" if t[0][0] == "%" else t[0], text))
        return "\n".join(rows)

    def _meta_text(self, ref: int, depth: int = 4) -> str:
        text = self.m.meta.get(ref, "")
        return re.sub(r"!(\d+)", lambda r: self._meta_text(int(r[1]), depth - 1), text) if depth else text

    def _is_function(self, name: str) -> bool:
        return name in self.m.defines or name in self.m.declares or name in self.m.aliases

    def constant(self, name: str) -> tuple[str, frozenset[str], bool, frozenset[str]]:
        """Digest of a global with everything it refers to, the functions among those, whether a
        file-local variable is among them, and those that another unit can give their value."""
        if name in self._globals:
            return self._globals[name]
        order, types, functions = _Names(), _Names(), set()
        order(name)
        rows: list[str] = []
        own_state = False
        declared: set[str] = set()

        def token(t: re.Match[str]) -> str:
            text = t[0]
            if text[0] == "%":
                return f"%T{types(unquote(text))}"
            if text[0] == "@":
                other = unquote(text)
                if other not in self.m.globals_text:
                    functions.add(other if self.m.replaceable(other) else self.m.resolve(other))
                    return text
                shown = "" if self._private(other) else other
                return f"@{order(other)}:{shown}"
            return "" if text[0] in "!#$" else text

        while len(rows) < len(order.table):
            current = list(order.table)[len(rows)]
            text = re.sub(r", !dbg !\d+", "", self.m.globals_text[current])
            outside = ""
            if DECLARED.match(text):
                outside = self.elsewhere(current) or ""
            if DECLARED.match(text) or REPLACEABLE.match(text):
                declared.add(current)
            head, sep, rest = re.split(r"\b(global|constant)\b", text, maxsplit=1)
            thread = "thread_local " if "thread_local" in head else ""
            own_state |= sep == "global" and head.startswith(("internal ", "private "))
            rows.append(thread + sep + TOKEN.sub(token, COMDAT.sub("", rest)) + outside)
        self._globals[name] = digest(*rows, self._type_text(types)), frozenset(functions), own_state, frozenset(declared)
        return self._globals[name]

    def _private(self, name: str) -> bool:
        return self.m.globals_text[name].startswith("private ")

    def constant_definition(self, name: str) -> str | None:
        """Content of a constant this unit defines, for units that only declare it."""
        text = self.m.globals_text.get(name)
        if text is None or not re.match(r"(?!.*\b(?:external|extern_weak)\b)[^{\"]*?\bconstant\b", text):
            return None
        return self.constant(name)[0]

    def started(self) -> list[tuple[int, str]]:
        """The functions that the program loader starts before ``main``, with their priority, in the order of the lists."""
        out: list[tuple[int, str]] = []
        for name, text in self.m.globals_text.items():
            if name == "llvm.global_ctors" or LOADED.search(text):
                listed = {self.m.resolve(unquote(row[2])): (at, int(row[1])) for at, row in enumerate(STARTED.finditer(text))}
                rows = sorted((*listed.get(function, (len(listed), 65535)), function) for function in self.constant(name)[1])
                out += [(priority, function) for _, priority, function in rows]
        return out

    def given(self, name: str) -> tuple[str, bool, frozenset[str]] | None:
        """What this unit gives a variable for all units: its content, whether that can change later, and the variables
        in it that another unit can give their value. None if this unit does not define it."""
        found = self.m.resolve(name)
        text = self.m.globals_text.get(found)
        local = name in self.m.internal_aliases or name == found and (text or "").startswith(("internal ", "private "))
        if text is None or local or DECLARED.match(text):
            return None
        content, _, _, declared = self.constant(found)
        kind = re.search(r"\b(global|constant)\b", text)
        return content, kind is not None and kind[1] == "global", declared

    # functions

    def function(self, name: str) -> Definition:
        m = self.m
        types, local = _Names(), _Names()
        calls: set[str] = set()
        addresses: set[str] = set()
        variables: set[str] = set()
        declared: set[str] = set()
        indirect = own_state = False

        def symbol(text: str, called: bool) -> str:
            nonlocal own_state
            other = unquote(text)
            if other == name:
                (calls if called else addresses).add(name)
                return "@self"
            if other in m.globals_text:
                variables.add(other)
                content, functions, own, further = self.constant(other)
                addresses.update(functions)
                declared.update(further)
                own_state |= own
                return f"@{'' if self._private(other) else other}<{content}>"
            if not other.startswith("llvm."):
                (calls if called else addresses).add(other if m.replaceable(other) else m.resolve(other))
            return text

        def token(t: re.Match[str]) -> str:
            nonlocal indirect
            text = t[0]
            called = t.string[t.end() : t.end() + 1] == "("
            if text[0] == "%":
                other = unquote(text)
                if other in m.types_text:
                    return f"%T{types(other)}"
                indirect |= called
                return f"%{local(other)}"
            if text[0] == "@":
                return symbol(text, called)
            if text[0] == "#":
                return "{" + m.attributes.get(int(text[1:]), "") + "}"
            if text[0] == "!":
                return self._meta_text(int(text[1:]))
            return text

        lines = m.defines[name]
        head = re.sub(r" !dbg !\d+", "", lines[0]).rstrip("{ ")
        head = PLACEMENT.sub("", COMDAT.sub("", head))
        head, _, handler = head.partition(" personality ")
        rows = [TOKEN.sub(lambda t: "@self" if t[0][0] == "@" else token(t), head) + " " + handler]
        for line in lines[1:]:
            if not line.strip() or DEBUG_CALL.match(line):
                continue
            label = LABEL.match(line)
            if label:
                rows.append(f"{local(unquote('%' + label[1]))}:")
                continue
            kept = ""
            tail = ATTACHMENTS.search(line)
            if tail:
                line = line[: tail.start()]
                for kind, ref in ATTACHMENT.findall(tail[0]):
                    if kind not in IGNORED_METADATA:
                        kept += f" !{kind} {self._meta_text(int(ref))}"
            rows.append(TOKEN.sub(token, line.strip()) + kept)
        interface, uses = self.interface.function(name, variables) or (None, frozenset())
        return Definition(
            digest(*rows), digest(self._type_text(types)), frozenset(calls), frozenset(addresses), indirect, own_state,
            interface, uses, frozenset(declared),
        )  # fmt: skip

    @cached_property
    def known(self) -> dict[str, Part]:
        """What this unit says about types and variables that other units use too, once its functions are read."""
        self.interface.describe_variables()
        return self.interface.known

    @cached_property
    def global_addresses(self) -> frozenset[str]:
        """Functions whose address is stored in a global. Start-up lists do not count as such a use."""
        out: set[str] = set()
        for name in self.m.globals_text:
            if not name.startswith("llvm."):
                out |= self.constant(name)[1]
        return frozenset(out)


# -- where a function was written ----------------------------------------------


@dataclass(frozen=True)
class Place:
    qualified_name: str
    file: str | None
    start: int | None
    end: int | None
    generated: bool
    #: File and line of code that is written elsewhere and compiled into the function, such as a member's initial value.
    elsewhere: tuple[tuple[str, int], ...] = ()
    #: Whether it gets an object as ``this``. None if it is no member or the debug information does not say.
    receives_object: bool | None = None


class Places:
    """Names and line ranges from one module's debug information."""

    def __init__(self, module: Module) -> None:
        self.m = module
        self._scopes: dict[int, str] = {}
        self._files: dict[int, str] = {}
        self._members: dict[int, tuple[tuple[str, int], ...]] = {}

    def scope(self, ref: object, depth: int = 0) -> str:
        """Qualified prefix such as ``ns::Class::``."""
        if not isinstance(ref, int) or depth > 40:
            return ""
        if ref not in self._scopes:
            node = self.m.di(ref) or {}
            above = self.scope(node.get("scope"), depth + 1)
            name, kind = LAMBDA_PLACE.sub(r"(\1)", str(node.get("name", ""))), node.get("tag_")
            if kind == "DINamespace":
                above += f"{name or '(anonymous namespace)'}::"
            elif kind == "DICompositeType":
                above += f"{name or '(unnamed)'}::"
            elif kind == "DISubprogram":
                above += f"{name}::"
            self._scopes[ref] = above
        return self._scopes[ref]

    def _file(self, scope: int) -> str:
        if scope not in self._files:
            where = self.m.location(scope)
            self._files[scope] = posixpath.normpath(where[0]) if where and where[0] else ""
        return self._files[scope]

    def start(self, name: str, internal: bool) -> tuple[str, int] | None:
        """File and line of the definition, or None when other units can give the same one another line.

        That is so for implicit members, which clang places where a unit first uses them.
        """
        ref = re.search(r" !dbg !(\d+)", self.m.defines[name][0])
        node = self.m.di(int(ref[1])) if ref else None
        where = self.m.location(int(ref[1])) if ref else None
        if node is None or not where or not where[0] or where[1] < 1:
            return None
        if not internal and "DIFlagArtificial" in str(node.get("flags", "")):
            return None
        return posixpath.normpath(where[0]), where[1]

    def of(self, name: str) -> Place:
        lines = self.m.defines[name]
        ref = re.search(r" !dbg !(\d+)", lines[0])
        node = self.m.di(int(ref[1])) if ref else None
        if ref is None or node is None:
            return Place(name, None, None, None, True)
        where = self.m.location(int(ref[1]))
        file, start = self._file(int(ref[1])), where[1] if where else 0
        generated = "DIFlagArtificial" in str(node.get("flags", "")) or name.startswith(
            ("__cxx_global_var_init", "__cxx_global_array_dtor", "_GLOBAL__")
        )
        title = self.scope(node.get("scope")) + LAMBDA_PLACE.sub(r"(\1)", str(node.get("name", name)))
        # A template's parameters can have the line of its prototype, which is in another file.
        refs = {m[1] for line in lines[1:] if "@llvm.dbg." not in line for m in re.finditer(r", !dbg !(\d+)", line)}
        code = {(self._file(int(place[2])), int(place[1])) for ref in refs if (
            place := re.match(r"!DILocation\(line: (\d+),.*?\bscope: !(\d+)", self.m.meta.get(int(ref), "")))}
        code = {(name, line) for name, line in code if name and line}
        receives = self._receives_object(node)
        if not file or start < 1:
            return Place(title, None, None, None, True, tuple(sorted(code)), receives)
        after = min((line for name, line in self.members(node.get("scope")) if name == file and line > start), default=None)
        end = max((line for name, line in code if name == file and line > start and (after is None or line < after)),
                  default=start)
        others = {(name, line) for name, line in code if name != file or not start <= line <= end}
        return Place(title, file, start, end, generated, tuple(sorted(others)), receives)

    def _receives_object(self, node: Mapping[str, Any]) -> bool | None:
        """False needs a declaration that is static. A missing ``this`` alone could be missing information."""
        types = self.m.di_list((self.m.di(node.get("type")) or {}).get("types"))
        first = self.m.di(types[1]) if len(types) > 1 else None
        if "DIFlagObjectPointer" in str((first or {}).get("flags", "")):
            return True
        declared = self.m.di(node.get("declaration")) or {}
        return False if "DIFlagStaticMember" in str(declared.get("flags", "")) else None

    def members(self, scope: object) -> tuple[tuple[str, int], ...]:
        """File and line of everything a class declares. None of it can be inside one of its functions.

        Except in a lambda's class: what that captures has the place of its first use.
        """
        if not isinstance(scope, int):
            return ()
        if scope not in self._members:
            node = self.m.di(scope) or {}
            known = node.get("tag_") == "DICompositeType" and str(node.get("name", "("))[:1] not in ("", "(")
            rows = [self.m.location(ref) for ref in self.m.di_list(node.get("elements"))] if known else []
            self._members[scope] = tuple((posixpath.normpath(row[0]), row[1]) for row in rows if row and row[0] and row[1])
        return self._members[scope]


# -- the whole build -----------------------------------------------------------

#: Options whose whole effect shows in the front-end IR, or that only change messages and output files.
VISIBLE = re.compile(
    r"-(?:[DUIgwM]|isystem|iquote|idirafter|include|imacros|W(?!a,)|pedantic|f\w+-prefix-map=|fdiagnostics"
    r"|f(?:no-)?(?:pic|PIC|pie|PIE)$)"
)
VISIBLE_WITH_VALUE = {"-D", "-U", "-I", "-isystem", "-iquote", "-idirafter", "-include", "-imacros", "-L", "-l"}
WITH_VALUE = {"-Xclang", "-mllvm", "-target", "-x", "-arch", "--param", "-Xassembler"}


def code_arguments(argv: Sequence[str], source: str) -> tuple[str, ...]:
    """The arguments that can change generated code in a way front-end IR does not show."""
    out: list[str] = []
    rest = iter(argv[1:])
    for a in rest:
        if a in WITH_VALUE:
            value = next(rest, "")
            if (a, value) == ("-Xclang", "-include"):
                next(rest, None), next(rest, None)  # -Xclang and the header
            else:
                out += [a, value]
        elif a in VISIBLE_WITH_VALUE:
            next(rest, None)
        elif not (VISIBLE.match(a) or a.startswith(("-L", "-l", "-Wl,")) or a.endswith("/" + source) or a == source):
            out.append(a)
    return tuple(out)


#: Keys that an assumption and a model can use as the name of a function.
NAMEABLE = re.compile(r"[A-Za-z0-9_$.@?/+-]+")

#: Where a capture has the source tree.
TARGET = "/target"

#: What models of functions that nobody wrote, such as implicit members, are named after.
GENERATED = "generated"


@dataclass
class _Body:
    key: Key
    symbol: str
    internal: bool
    definition: Definition
    build: str
    start: tuple[str, int] | None
    own: int = 0
    targets: list[Key] = field(default_factory=list)
    external: tuple[str, ...] = ()


class Program:
    """All compiled bodies of a capture, with inline functions compiled many times counted once.

    ``keys`` maps every body to its inventory key and ``stands_for`` to the body that represents
    it. Copies are merged only when they have one definition in the source, they and everything they
    call are the same, and none of them uses a variable that each unit has its own copy of.

    A function from a header is named after the header if all its copies are the same. If it were named
    after the first unit that has it, a new or removed unit would rename it and change all its callers.
    """

    def __init__(self, capture: Capture, project: Project | None = None) -> None:
        self.capture = capture
        self.project = project or Project()
        self.incomplete: dict[str, str] = {}
        self.digests: dict[str, UnitDigests] = {}
        self.places: dict[str, Places] = {}
        for path, unit in sorted(capture.units.items()):
            if unit.ir_path is None:
                self.incomplete[path] = unit.error or "the unit did not compile"
                continue
            try:
                module = (self.project.units.get(path) or self.project.add_unit(path, unit.text())).module
                self.digests[path] = UnitDigests(module, self._constant_elsewhere)
                self.places[path] = Places(module)
            except (IRSyntaxError, IndexError) as e:
                self.incomplete[path] = f"the compiled form could not be read: {e}"
        self._constants: dict[str, str | None] = {}
        self._given: dict[str, tuple[frozenset[str], frozenset[str]]] = {}
        self.bodies: dict[Key, _Body] = {}
        self._read()
        programs = getattr(capture, "programs", {})
        self.project.know(self.is_ambiguous, {}, {}, programs)
        self._merge(self._link())
        self.project.know(self.is_ambiguous, {
            key: name for key, name in self.keys.items() if self.bodies[key].internal and NAMEABLE.fullmatch(name)
        }, self.written_in, programs)

    def _constant_elsewhere(self, name: str) -> str | None:
        if name not in self._constants:
            self._constants[name] = None
            for unit in self.digests.values():
                found = unit.constant_definition(name)
                if found:
                    self._constants[name] = found
                    break
        return self._constants[name]

    def _read(self) -> None:
        for path, unit in self.digests.items():
            m = unit.m
            captured = self.capture.units[path]
            compiler = self.capture.compilers.get(captured.argv[0], captured.argv[0])
            build = digest(
                compiler, m.header.get("triple", ""), m.header.get("datalayout", ""),
                *CAPTURE_FLAGS, "", *code_arguments(captured.argv, source_of_unit(path)),
            )  # fmt: skip
            for name, lines in m.defines.items():
                internal = re.match(r"define (?:dso_local )?(?:internal|private) ", lines[0]) is not None
                start = self.places[path].start(name, internal)
                self.bodies[(path, name)] = _Body((path, name), name, internal, unit.function(name), build, start)

    def resolve(self, unit: str, symbol: str) -> list[Key]:
        """The bodies ``symbol`` can refer to in ``unit``, with one for all copies that are the same.

        That is the unit's own copy if it has one.
        """
        found = self.project.linking.definitions(unit, symbol)
        own = [body for body in found if body[0] == unit]
        same = {self.stands_for[body] for body in own}
        return own + [body for body in self._apart(found) if body not in same]

    def _apart(self, found: tuple[Key, ...]) -> tuple[Key, ...]:
        """What stands for each group of copies in ``found``."""
        if found not in self._groups:
            self._groups[found] = tuple(sorted({self.stands_for[body] for body in found}))
        return self._groups[found]

    def _link(self) -> dict[Key, list[tuple[Key, ...]]]:
        """For each body, the bodies that each name in it can mean."""
        same: dict[tuple[Key, ...], tuple[Key, ...]] = {}
        named: dict[Key, list[tuple[Key, ...]]] = {}
        for body in self.bodies.values():
            unit, d = body.key[0], body.definition
            found = {symbol: self.project.linking.definitions(unit, symbol) for symbol in d.calls | d.addresses}
            body.external = tuple(sorted(symbol for symbol in d.calls if not found[symbol]))
            named[body.key] = [same.setdefault(rows, rows) for rows in {*found.values()} if rows]
        return named

    def _merge(self, named: Mapping[Key, list[tuple[Key, ...]]]) -> None:
        """Split same-named bodies until all copies in a group call the same groups.

        A ``main`` has no copies: each starts a program of its own. Its key names its unit if its text is in a header.
        """
        numbers: dict[object, int] = {}
        group: dict[Key, int] = {}
        for key, b in self.bodies.items():
            d = b.definition
            unit = key[0] if d.own_state else source_of_unit(key[0]) if b.symbol == "main" else ""
            own = (b.symbol, d.representation, d.types, b.build, b.external, d.indirect, b.internal, b.start, unit)
            b.own = group[key] = numbers.setdefault(own, len(numbers))
        count = len(set(group.values()))
        lists = {id(rows): rows for found in named.values() for rows in found}
        while True:
            numbers = {}
            groups = {number: {group[t] for t in rows} for number, rows in lists.items()}
            group = {
                key: numbers.setdefault((b.own, tuple(sorted({n for rows in named[key] for n in groups[id(rows)]}))),
                                        len(numbers))
                for key, b in self.bodies.items()
            }
            if len(numbers) == count:
                break
            count = len(numbers)
        members: dict[int, list[Key]] = {}
        for key in sorted(self.bodies):
            members.setdefault(group[key], []).append(key)
        variants = Counter(rows[0][1] for rows in members.values())
        written = Counter((rows[0][1], self._written(rows[0])) for rows in members.values())
        self.stands_for: dict[Key, Key] = {}
        self._groups: dict[tuple[Key, ...], tuple[Key, ...]] = {}
        self.keys: dict[Key, str] = {}
        self.written_in: dict[Key, str] = {}
        for rows in members.values():
            first = rows[0]
            body, file = self.bodies[first], self._written(first)
            if body.internal:
                shared = (file is not None and file not in self.capture.units and written[first[1], file] == 1
                          and not body.definition.own_state)
                name = symbol_key(first[1], file if shared else first[0])
            else:
                shared = variants[first[1]] == 1 and not (first[1] == "main" and file and file != source_of_unit(first[0]))
                name = symbol_key(first[1], None if shared else first[0])
            if shared:
                self.written_in[first] = file or GENERATED
            for key in rows:
                self.stands_for[key], self.keys[key] = first, name
        self.by_key: dict[str, Key] = {self.keys[k]: k for k in self.bodies if self.stands_for[k] == k}
        for b in self.bodies.values():
            b.targets = sorted({t for symbol in b.definition.calls | b.definition.addresses
                                for t in self.resolve(b.key[0], symbol)})
        self.address_taken = {
            self.keys[t]
            for unit, u in self.digests.items()
            for symbol in u.global_addresses
            for t in self.resolve(unit, symbol)
        } | {
            self.keys[t] for b in self.bodies.values() for s in b.definition.addresses for t in self.resolve(b.key[0], s)
        }

    def _written(self, key: Key) -> str | None:
        """The file a body is written in, as inventories show it. None if that can depend on the unit."""
        start = self.bodies[key].start
        return start[0].removeprefix(f"{TARGET}/").lstrip("/") if start else None

    def canonical(self, key: Key) -> Key:
        return self.stands_for.get(key, key)

    def mains(self, main_path: str) -> tuple[Key, ...]:
        """The ``main`` of each version of this file. Its text can be in a header.

        Versions with the same ``main`` are all listed, because the rest of the file can differ between them.
        """
        return tuple(key for key in self.bodies if key[1] == "main" and source_of_unit(key[0]) == main_path)

    def callees(self, key: Key) -> tuple[str, ...]:
        return tuple(sorted({self.keys[t] for t in self.bodies[key].targets}))

    @cached_property
    def layouts(self) -> Layouts:
        return Layouts(unit.known for unit in self.digests.values())

    def interface(self, key: Key) -> str | None:
        """Digest of the data that a function is written for, None if nothing describes the function."""
        d = self.bodies[key].definition
        return None if d.interface is None else self.layouts.complete((d.interface, d.interface_uses))

    def given(self, name: str) -> tuple[frozenset[str], frozenset[str]]:
        """The initial values that the units of the build give a changeable variable, normally one, and the variables
        that its definition or that of a constant leaves to other units. The only value of a constant is left out,
        because the representation has it. If units give it several, as with a weak one, they are all here."""
        if name not in self._given:
            rows = [row for unit in self.digests.values() if (row := unit.given(name)) is not None]
            values = frozenset(value for value, _, _ in rows)
            self._given[name] = (values if len(values) > 1 or any(changeable for _, changeable, _ in rows) else frozenset(),
                                 frozenset(other for _, _, further in rows for other in further))
        return self._given[name]

    def values_elsewhere(self, key: Key) -> str | None:
        """Digest of the initial values of changeable variables that a function names and another unit can define,
        of constants that units define differently, and of those that they lead to. No model relies on such a value,
        so the representation does not show all of them. None if there are none. One that no unit defines is not
        mentioned."""
        seen: set[str] = set()
        pending = set(self.bodies[key].definition.declared)
        rows: set[tuple[str, str]] = set()
        while pending:
            name = pending.pop()
            seen.add(name)
            values, further = self.given(name)
            rows.update((name, value) for value in values)
            pending |= further - seen
        return digest(*(text for row in sorted(rows) for text in row)) if rows else None

    def before_main(self) -> tuple[str, ...]:
        """What the program loader starts before ``main``, by priority and then by unit."""
        rows = [(priority, self.keys[body]) for unit, digests in self.digests.items()
                for priority, symbol in digests.started() for body in self.resolve(unit, symbol)]
        return tuple(dict.fromkeys(key for _, key in sorted(rows, key=lambda row: row[0])))

    def is_ambiguous(self, unit: str, symbol: str) -> bool:
        """Whether a call could reach bodies that are not copies of each other, or one that is not known."""
        found = self.resolve(unit, symbol)
        return len({self.keys[k] for k in found}) > 1 or bool(found) and self.project.linking.missing(unit, symbol)


@dataclass(frozen=True)
class Origins:
    """Which files belong to the target, and what the others came from.

    ``outside`` maps a container folder to its source. The longest matching folder wins; ``/`` is
    the tool image.
    """

    source_root: Path
    outside: Mapping[str, OutsideSource]
    target: str = TARGET

    def locate(self, file: str) -> tuple[str, OutsideSource | None]:
        if file.startswith(self.target + "/"):
            return file[len(self.target) + 1 :], None
        for root in sorted(self.outside, key=len, reverse=True):
            base = root.rstrip("/") + "/"
            if file.startswith(base):
                return file[len(base) :], self.outside[root]
        raise ValueError(f"no known source for {file}")


def tool(name: str, version: str, files: Iterable[Path]) -> Tool:
    """A tool made of source files, identified by their content."""
    rows = sorted((p.name, hashlib.sha256(p.read_bytes()).hexdigest()) for p in files)
    return Tool(name, version, digest(*(x for row in rows for x in row)))


def extractor_tool() -> Tool:
    here = Path(__file__).resolve().parent
    names = ("inventory.py", "interface.py", "linking.py", "llir.py", "capture.py", "versions.py")
    return tool("lean-extract-inventory", "3", [here / name for name in names])


def target_lines(rows: Iterable[tuple[str, int]], origins: Origins) -> Iterator[CodeLines]:
    """The rows that are in the target, with lines that follow each other as one."""
    found = sorted({(path, line) for file, line in rows for path, outside in (origins.locate(file),) if outside is None})
    # Lines that follow each other have the same distance to their position in the list.
    for (path, _), group in groupby(enumerate(found), lambda row: (row[1][0], row[1][1] - row[0])):
        lines = [line for _, (_, line) in group]
        yield CodeLines(path, lines[0], lines[-1])


def closing_lines(places: Mapping[str, Place], content: Mapping[str, bytes]) -> dict[str, list[tuple[str, int]]]:
    """The lines on which a function ends with a closing brace and the next one begins.

    No instruction has to stand at the brace, so the debug information does not tell where it is. Without
    this, such a line would seem to belong to the next function alone.
    """
    begins: dict[str, dict[int, list[str]]] = {}
    for name, place in places.items():
        if place.file in content and place.start is not None:
            begins.setdefault(place.file, {}).setdefault(place.start, []).append(name)
    found: dict[str, list[tuple[str, int]]] = {}
    for file, rows in begins.items():
        lines, starts = content[file].split(b"\n"), sorted(rows)
        for number, line in enumerate(starts):
            if line > len(lines) or not lines[line - 1].lstrip().startswith(b"}"):
                continue
            for before in reversed(starts[:number]):
                for name in rows[before]:
                    if line > (places[name].end or line):
                        found.setdefault(name, []).append((file, line))
                # A function that is written inside another one says nothing about the end of the outer one.
                if not all(name.startswith("_ZZ") for name in rows[before]):
                    break
    return found


def fingerprints(program: Program, origins: Origins) -> Iterator[FunctionFingerprint]:
    places = {name: program.places[key[0]].of(key[1]) for name, key in sorted(program.by_key.items())}
    content: dict[str, bytes] = {}
    for file in sorted({place.file for place in places.values() if place.file}):
        path, outside = origins.locate(file)
        if path is not None and outside is None:
            source = origins.source_root / path
            content[file] = source.read_bytes() if source.is_file() else b""
    closing = closing_lines(places, content)
    for name, place in places.items():
        key = program.by_key[name]
        body = program.bodies[key]
        path, outside = origins.locate(place.file) if place.file else (None, None)
        text = None
        if place.file in content and place.start is not None and place.end is not None:
            text = lines_sha256(content[place.file], place.start, place.end)
        yield FunctionFingerprint(
            linkage_name=key[1],
            unit=name[len(key[1]) + 1 :] or None,
            qualified_name=printable(place.qualified_name, 5000),
            source_path=path,
            start_line=place.start,
            end_line=place.end,
            compiler_generated=place.generated,
            outside=outside,
            representation_sha256=body.definition.representation,
            types_sha256=body.definition.types,
            build_sha256=body.build,
            source_text_sha256=text,
            callees=program.callees(key),
            external_callees=body.external,
            address_taken=name in program.address_taken,
            has_indirect_calls=body.definition.indirect,
            interface_sha256=program.interface(key),
            code_elsewhere=tuple(target_lines((*place.elsewhere, *closing.get(name, ())), origins)),
            receives_object=place.receives_object,
            values_elsewhere_sha256=program.values_elsewhere(key),
        )


def build_inventory(
    program: Program, snapshot: SnapshotRef, build_profile: str, origins: Origins, inventory_id: str
) -> SnapshotInventory:
    return SnapshotInventory(
        inventory_id=inventory_id,
        snapshot=snapshot,
        build_profile=build_profile,
        representation=RepresentationKind.LLVM_IR,
        normalization=NORMALIZATION,
        extractor=extractor_tool(),
        functions=tuple(fingerprints(program, origins)),
        incomplete_units=tuple(IncompleteUnit(p, printable(r)) for p, r in sorted(program.incomplete.items())),
        unit_count=len(program.capture.units),
        before_main=program.before_main(),
    )
