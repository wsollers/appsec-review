"""Read textual, unoptimised Clang IR into compiler-neutral facts."""

from __future__ import annotations

import hashlib
import posixpath
import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from pathlib import Path

from .facts import (
    GENERATED, LIBRARY, PROJECT, UNKNOWN, VENDORED, Branch, Call, FunctionFacts, NodeTable, RecordType, Store,
    UnitFacts, Variable, describe,
)

__all__ = ["Definition", "Module", "PathMap", "Types", "describe", "read_functions"]

_SYMBOL = r'(?:"(?:[^"\\]|\\.)*"|[\w.$-]+)'
_DEFINE = re.compile(rf"^define (?P<head>.*?)@(?P<name>{_SYMBOL})\(")
_DECLARE = re.compile(rf"^declare (?P<head>.*?)@(?P<name>{_SYMBOL})\(")
_ALIAS = re.compile(rf"^@(?P<name>{_SYMBOL}) = .*?\balias .*, ptr @(?P<target>{_SYMBOL})(?:, partition .*)?$")
_GLOBAL = re.compile(rf"^@(?P<name>{_SYMBOL}) = (?P<head>[^\[{{%<\"(]*?)\b(?:global|constant) (?P<rest>.*)$")
_TYPE_DEF = re.compile(rf"^(?P<name>%{_SYMBOL}) = type (?P<body>.*)$")
_LABEL = re.compile(rf"^(?P<name>{_SYMBOL}):")
_ASSIGN = re.compile(rf"^(?P<name>%{_SYMBOL}) = (?P<rest>.*)$")
_DBG = re.compile(r", !dbg !(\d+)")
_NOISE = re.compile(r", ![\w.]+ !\d+| #\d+| dso_local|!dbg !\d+|(?<=metadata )!\d+|(?<=@\.str)\.\d+")
_TYPE_SUFFIX = re.compile(r'(?<=[\w:>])\.\d+(?=["\s,)*\]]|$)')
_DI_FIELD = re.compile(r'(\w+): ("(?:[^"\\]|\\.)*"|!\d+|[^,()]+)')
_METHOD = re.compile(r'name: "(?P<name>[^"]+)", linkageName: "_ZN[KVRO]*(?P<symbol>[^"]+)", scope: !(?P<scope>\d+)')
_DECLARED_VARIABLE = re.compile(
    rf"(?:@llvm\.dbg\.declare\(metadata ptr|#dbg_declare\(ptr) (%{_SYMBOL}), (?:metadata )?!(\d+)")
_LABEL_REF = re.compile(rf"label (%{_SYMBOL})")
_NAME = re.compile(rf"[%@]{_SYMBOL}")
_CALLED = re.compile(rf"(@{_SYMBOL}|%{_SYMBOL})\(")
_INTEGER = re.compile(r"-?\d+")
_ORDERING = re.compile(r'(?: syncscope\("\w+"\))? (?:unordered|monotonic|acquire|release|acq_rel|seq_cst)$')
_BINARY = {"add": "add", "sub": "sub", "mul": "mul", "udiv": "div", "sdiv": "div", "urem": "rem", "srem": "rem",
           "and": "and", "or": "or", "xor": "xor", "shl": "shl", "lshr": "shr", "ashr": "shr"}
_CASTS = {"zext", "sext", "trunc", "ptrtoint", "inttoptr", "bitcast", "freeze", "addrspacecast"}
_NOT_MODELLED = {  # values that never carry an address or a size this job reasons about
    "fadd", "fsub", "fmul", "fdiv", "frem", "fneg", "fcmp", "sitofp", "uitofp", "fptosi", "fptoui", "fpext",
    "fptrunc", "extractelement", "insertelement", "shufflevector", "insertvalue", "landingpad"}
_NO_VALUE = {"switch", "unreachable", "resume", "fence", "#dbg_declare", "#dbg_value", "#dbg_label", "#dbg_assign"}
_BRANCHING = ("br ", "switch ", "invoke ", "indirectbr ", "callbr ", "catchswitch ", "cleanupret ", "catchret ")
_LITERALS = {"null", "true", "false", "undef", "poison", "zeroinitializer", "getelementptr", "ptrtoint", "inttoptr",
             "bitcast", "sub", "add", "none", "trunc", "mul", "xor", "addrspacecast", "blockaddress", "asm"}
_INVERSE = {"eq": "ne", "ne": "eq", "lt": "ge", "ge": "lt", "gt": "le", "le": "gt"}
_PREDICATES = {"eq": "eq", "ne": "ne", "ult": "lt", "slt": "lt", "ule": "le", "sle": "le", "ugt": "gt", "sgt": "gt",
               "uge": "ge", "sge": "ge"}
_SCALAR_SIZES = {"half": 2, "bfloat": 2, "float": 4, "double": 8, "x86_fp80": 16, "fp128": 16, "ptr": 8}
_IGNORED_CALLS = ("llvm.dbg.", "llvm.lifetime.", "llvm.assume", "llvm.stacksave", "llvm.stackrestore",
                  "llvm.experimental.noalias", "llvm.invariant.")
_LOWERED = {"llvm.memcpy": "memcpy", "llvm.memmove": "memmove", "llvm.memset": "memset"}
_CHILDREN = {"load": (1,), "field": (1,), "index": (1, 3), "bin": (2, 3), "cmp": (2, 3), "part": (1,)}
_POINTERS = {"DW_TAG_pointer_type": "*", "DW_TAG_reference_type": "&", "DW_TAG_rvalue_reference_type": "&&"}
_QUALIFIERS = {"DW_TAG_const_type", "DW_TAG_volatile_type", "DW_TAG_typedef", "DW_TAG_restrict_type",
               "DW_TAG_atomic_type"}


@dataclass(frozen=True, slots=True)
class PathMap:
    """Translate debug-information paths to target paths and say who owns each file."""

    roots: tuple[tuple[str, str], ...] = (
        ("/scratch/source/", ""), ("/target/source/", ""),
        ("/scratch/build/", "@generated/"), ("/target/build/", "@generated/"))
    vendored: tuple[str, ...] = ()  # folder names
    vendored_files: frozenset[str] = frozenset()

    def resolve(self, raw: str) -> tuple[str, str]:
        if not raw:
            return "", UNKNOWN
        path = posixpath.normpath(raw)
        for prefix, replacement in self.roots:
            if path.startswith(prefix):
                path = replacement + path[len(prefix):]
                if replacement.startswith("@generated/"):
                    return path, GENERATED
                folders = path.lower().split("/")[:-1]
                vendored = path in self.vendored_files or any(folder in self.vendored for folder in folders)
                return path, VENDORED if vendored else PROJECT
        return path, LIBRARY if path.startswith("/") else UNKNOWN


def _unquote(name: str) -> str:
    return name[1:-1] if name.startswith('"') else name


def _split(text: str) -> list[str]:
    """Split at top-level commas."""
    parts, depth, start, quoted = [], 0, 0, False
    for index, char in enumerate(text):
        if char == '"':
            quoted = not quoted
        elif quoted:
            continue
        elif char in "([{<":
            depth += 1
        elif char in ")]}>":
            depth -= 1
        elif char == "," and not depth:
            parts.append(text[start:index].strip())
            start = index + 1
    tail = text[start:].strip()
    if tail:
        parts.append(tail)
    return parts


def _closing(text: str, start: int) -> int:
    """Index of the bracket that closes the one at ``start``."""
    depth, quoted = 0, False
    for index in range(start, len(text)):
        char = text[index]
        if char == '"':
            quoted = not quoted
        elif quoted:
            continue
        elif char in "([{<":
            depth += 1
        elif char in ")]}>":
            depth -= 1
            if not depth:
                return index
    return len(text) - 1


class Types:
    """Sizes and field offsets for the 64-bit layouts Clang prints."""

    def __init__(self) -> None:
        self.bodies: dict[str, str] = {}
        self._layout: dict[str, tuple[int, int]] = {}
        self._fields: dict[str, tuple[list[str], list[int]]] = {}

    def take(self, text: str, start: int = 0) -> tuple[str, int]:
        """Return the type at ``start`` and the position after it."""
        while text[start:start + 1] == " ":
            start += 1
        char = text[start:start + 1]
        if char == "%":
            match = _NAME.match(text, start)
            end = match.end() if match else start + 1
        elif char and char in "[{<":
            end = _closing(text, start) + 1
        else:
            end = start
            while end < len(text) and text[end] not in " ,)]}>(":
                end += 1
        return text[start:end], end

    def fields(self, name: str) -> tuple[list[str], list[int]]:
        found = self._fields.get(name)
        if found is None:
            body = self.bodies.get(name, "") if name.startswith("%") else name
            packed = body.startswith("<{")
            members = _split(body[2:-2] if packed else body[1:-1]) if body[:1] in {"{", "<"} else []
            offsets, offset, widest = [], 0, 1
            for member in members:
                size, alignment = self.layout(member)
                alignment = 1 if packed else max(alignment, 1)
                offset = -(-offset // alignment) * alignment
                offsets.append(offset)
                offset += size
                widest = max(widest, alignment)
            self._layout[name] = (-(-offset // widest) * widest, widest)
            found = self._fields[name] = (members, offsets)
        return found

    def layout(self, text: str) -> tuple[int, int]:
        """Size and alignment in bytes."""
        found = self._layout.get(text)
        if found is not None:
            return found
        if text in _SCALAR_SIZES:
            found = (_SCALAR_SIZES[text],) * 2
        elif text.startswith("i") and text[1:].isdigit():
            size = 1
            while size * 8 < int(text[1:]):
                size *= 2
            found = (size, min(size, 16))
        elif text.startswith("ptr"):
            found = (8, 8)
        elif text.startswith("[") or (text.startswith("<") and not text.startswith("<{")):
            count, element = text[1:-1].split(" x ", 1)
            size, alignment = self.layout(element)
            total = int(count) * size
            found = (total, alignment if text[0] == "[" else max(alignment, total))
        elif text.startswith(("%", "{", "<{")):
            self.fields(text)
            return self._layout[text]
        else:
            found = (0, 1)
        self._layout[text] = found
        return found


def record_name(llvm_type: str) -> str:
    """``%"struct.CHeap::CChunk"`` -> ``CHeap::CChunk``; "" for unnamed records."""
    if not llvm_type.startswith("%"):
        return ""
    name = _unquote(llvm_type[1:])
    prefix, _, rest = name.partition(".")
    name = re.sub(r"(?:\.base)?(?:\.\d+)?$", "", rest if prefix in {"class", "struct", "union"} else name)
    return "" if name == "anon" or name.startswith("anon.") or name.endswith("::anon") else name


class DebugInfo:
    """Names, types and places from debug metadata, parsed only where asked."""

    def __init__(self, rows: dict[int, str], paths: PathMap):
        self.rows, self.paths = rows, paths
        self._parsed: dict[int, dict[str, str]] = {}
        self._files: dict[int, tuple[str, str]] = {}
        self._places: dict[int, tuple[str, str, int, int]] = {}
        self._types: dict[int, tuple[str, str, int | None]] = {}
        self._names: dict[int, str] = {}

    def get(self, number: int | None) -> dict[str, str]:
        if number is None:
            return {}
        found = self._parsed.get(number)
        if found is None:
            row = self.rows.get(number, "")
            found = {name: value.strip() for name, value in _DI_FIELD.findall(row)}
            match = re.match(r"(?:distinct )?!(\w+)\(", row)
            found["node"] = match.group(1) if match else ""
            self._parsed[number] = found
        return found

    @staticmethod
    def ref(value: str | None) -> int | None:
        return int(value[1:]) if value and value.startswith("!") else None

    def follow(self, fields: dict[str, str], name: str) -> int | None:
        return self.ref(fields.get(name))

    def items(self, number: int | None) -> list[int | None]:
        row = self.rows.get(number, "") if number is not None else ""
        row = row.removeprefix("distinct ")
        return [self.ref(part) for part in _split(row[2:-1])] if row.startswith("!{") else []

    def file(self, number: int | None) -> tuple[str, str]:
        if number is None:
            return "", UNKNOWN
        found = self._files.get(number)
        if found is None:
            fields = self.get(number)
            name, folder = fields.get("filename", '""')[1:-1], fields.get("directory", '""')[1:-1]
            found = self._files[number] = self.paths.resolve(
                name if name.startswith("/") else posixpath.join(folder, name))
        return found

    def place(self, number: int | None) -> tuple[str, str, int, int]:
        """Path, origin, line and column of a location in the function that contains it."""
        if number is None:
            return "", UNKNOWN, 0, 0
        found = self._places.get(number)
        if found is None:
            fields = self.get(number)
            for _ in range(64):
                if "inlinedAt" not in fields:
                    break
                fields = self.get(self.follow(fields, "inlinedAt"))
            scope = self.get(self.follow(fields, "scope"))
            path, origin = self.file(self.follow(scope, "file"))
            found = self._places[number] = (
                path, origin, int(fields.get("line", 0) or 0), int(fields.get("column", 0) or 0))
        return found

    def name(self, number: int | None) -> str:
        """Qualified name of a type, namespace, variable or subprogram."""
        if number is None:
            return ""
        found = self._names.get(number)
        if found is None:
            fields = self.get(number)
            own = fields.get("name", '""')[1:-1]
            if fields["node"] in {"DIFile", "DICompileUnit", "DILexicalBlock", "DILexicalBlockFile"}:
                own = ""
            elif not own and fields["node"] in {"DICompositeType", "DINamespace"}:
                own = "(anonymous)"
            self._names[number] = own
            outer = self.name(self.follow(fields, "scope"))
            found = self._names[number] = f"{outer}::{own}" if outer and own else own or outer
        return found

    def type(self, number: int | None) -> tuple[str, str, int | None]:
        """Printable type, the record it is or points to, and its size in bytes."""
        if number is None:
            return "void", "", None
        found = self._types.get(number)
        if found is not None:
            return found
        self._types[number] = ("...", "", None)
        fields = self.get(number)
        node, tag = fields["node"], fields.get("tag", "")
        size = int(fields["size"]) // 8 if fields.get("size", "").isdigit() else None
        if node == "DICompositeType":
            if tag == "DW_TAG_array_type":
                text, record, _ = self.type(self.follow(fields, "baseType"))
                counts = [self.get(item).get("count", "") for item in self.items(self.follow(fields, "elements"))]
                found = text + "".join(f"[{count}]" for count in counts), record, size
            else:
                name = self.name(number)
                found = name, "" if tag == "DW_TAG_enumeration_type" else name, size
        elif node == "DISubroutineType":
            found = "function", "", None
        elif node == "DIDerivedType":
            text, record, inner = self.type(self.follow(fields, "baseType"))
            if tag in _POINTERS:
                found = text + _POINTERS[tag], record, size or 8
            elif tag == "DW_TAG_const_type":
                found = f"const {text}", record, inner
            elif tag == "DW_TAG_typedef":
                found = text if record or text == "function" else self.name(number), record, inner
            elif tag in _QUALIFIERS:
                found = text, record, inner
            elif tag == "DW_TAG_ptr_to_member_type":
                found = f"{text} member pointer", "", size
            else:
                found = text, record, size or inner
        else:
            found = fields.get("name", '"?"')[1:-1], "", size
        self._types[number] = found
        return found


@dataclass(frozen=True, slots=True)
class Definition:
    key: str
    symbol: str
    body: str  # digest that ignores numbering that differs between units


def _role(name: str, symbol: str) -> str:
    base = name.rsplit("::", 1)[-1]
    if base.startswith("operator new"):
        return "operator_new_array" if "[]" in base else "operator_new"
    if base.startswith("operator delete"):
        return "operator_delete_array" if "[]" in base else "operator_delete"
    if base.startswith("~"):
        return "deleting_destructor" if symbol.endswith("D0Ev") else "destructor"
    return "constructor" if re.search(r"C[1-3]E", symbol) and symbol.startswith("_Z") else ""


class Module:
    """One ``.ll`` file. Function bodies are read only when asked for."""

    def __init__(self, text: str, unit: str, source: str, paths: PathMap):
        self.unit, self.source, self.paths = unit, source, paths
        self.types = Types()
        self.facts = UnitFacts(unit, source)
        self.bodies: dict[str, tuple[str, list[str]]] = {}
        self._globals: dict[str, tuple[str, str]] = {}
        self._keys: dict[str, str] = {}
        metadata: dict[int, str] = {}
        lines, index = text.split("\n"), 0
        while index < len(lines):
            line = lines[index]
            start = line[:1]
            if start == "!":
                number, separator, rest = line[1:].partition(" = ")
                if separator and number.isdigit():
                    metadata[int(number)] = rest
            elif start == "d" and line.startswith("define "):
                first = index
                while index < len(lines) and lines[index] != "}":
                    index += 1
                match = _DEFINE.match(line)
                if match:
                    self.bodies[_unquote(match["name"])] = (line, lines[first + 1:index])
            elif start == "d" and line.startswith("declare "):
                match = _DECLARE.match(line)
                if match and not match["name"].startswith("llvm."):
                    name = _unquote(match["name"])
                    self.facts.declared[name] = bool(re.search(r"\bptr\s*$", match["head"]))
                    if name.endswith("D0Ev"):
                        self.facts.deleting.add(name)
            elif start == "%":
                match = _TYPE_DEF.match(line)
                if match:
                    self.types.bodies[match["name"]] = match["body"]
            elif start == "@":
                alias = _ALIAS.match(line)
                match = None if alias else _GLOBAL.match(line)
                if alias:
                    self.facts.aliases[_unquote(alias["name"])] = _unquote(alias["target"])
                elif match:
                    self._globals[_unquote(match["name"])] = (match["head"], match["rest"])
            index += 1
        self.debug = DebugInfo(metadata, paths)
        self._records: dict[str, int] | None = None
        self._tables: dict[int, str] = {}  # record -> symbol of its virtual table
        self._global_keys: dict[str, str] = {}

    @classmethod
    def read(cls, path: Path, unit: str, source: str, paths: PathMap) -> Module:
        return cls(path.read_text(encoding="utf-8", errors="replace"), unit, source, paths)

    def definitions(self) -> list[Definition]:
        """Equal text at two places is two functions: programs of one build can each have their own class of a name."""
        rows = []
        for name, (head, body) in self.bodies.items():
            fields = self.debug.get(int(match[1])) if (match := re.search(r"!dbg !(\d+)", head)) else {}
            digest = hashlib.sha256(f"{self.debug.file(self.debug.follow(fields, 'file'))[0]}:{fields.get('line')}".encode())
            for line in (head, *body):
                digest.update(_TYPE_SUFFIX.sub("", _NOISE.sub("", line)).encode())
            rows.append(Definition(self.symbol_key(name), name, digest.hexdigest()[:20]))
        return rows

    # Records

    def _index_records(self) -> dict[str, int]:
        if self._records is None:
            self._records = {}
            for number, row in self.debug.rows.items():
                if "!DICompositeType(tag: DW_TAG_" not in row or "DW_TAG_array" in row or "DW_TAG_enum" in row:
                    continue
                fields = self.debug.get(number)
                if "DIFlagFwdDecl" in fields.get("flags", "") or "elements" not in fields:
                    continue
                name = self.debug.name(number)
                self._records.setdefault(name, number)
                self._records.setdefault(name.split("<")[0], number)
                if "identifier" in fields:
                    self._tables[number] = "_ZTV" + fields["identifier"][1:-1].removeprefix("_ZTS")
            self._index_own_tables()
        return self._records

    def _index_own_tables(self) -> None:
        """Clang leaves the identifier off a class whose virtual table lives in this file; its functions name the class."""
        known = set(self._tables.values())
        waiting = {name[5:-1] if name.startswith("_ZTVN") else name[4:]: name for name, (_, rest) in self._globals.items()
                   if name.startswith("_ZTV") and name not in known and "[ptr " in rest}
        for row in self.debug.rows.values() if waiting else ():
            if "!DISubprogram(" not in row or "DISPFlagDefinition" not in row or (match := _METHOD.search(row)) is None:
                continue
            owner = next((owner for owner in waiting if match["symbol"].startswith(owner)
                          and re.match(rf"[CD]\d|{len(match['name'])}{re.escape(match['name'])}[BEI]",
                                       match["symbol"][len(owner):])), None)
            if owner:
                self._tables[int(match["scope"])] = waiting.pop(owner)

    def use_record(self, name: str) -> None:
        if not name or name in self.facts.records:
            return
        record = self.facts.records[name] = RecordType(name)
        number = self._index_records().get(name)
        if number is None:
            return
        fields = self.debug.get(number)
        record.size = int(fields.get("size", 0) or 0) // 8
        bases = []
        for item in self.debug.items(self.debug.follow(fields, "elements")):
            member = self.debug.get(item)
            kind = self.debug.follow(member, "baseType")
            if member.get("tag") == "DW_TAG_inheritance":
                bases.append(self.debug.type(kind)[1])
            elif member.get("tag") == "DW_TAG_member" and "DIFlagStaticMember" not in member.get("flags", ""):
                offset = int(member.get("offset", 0) or 0) // 8
                record.members.setdefault(offset, (member.get("name", '""')[1:-1], self.debug.type(kind)[0]))
        record.bases = tuple(base for base in bases if base)
        table = self._globals.get(self._tables.get(number, ""))
        if table and "[ptr " in table[1]:
            entries = table[1].split("[ptr ", 1)[1].split("]", 1)[0].split(", ")
            record.virtual_table = tuple(
                self.symbol_key(_unquote(match.group(0)[1:])) if (match := _NAME.search(entry))
                and match.group(0) not in {"@__cxa_pure_virtual", "@__cxa_deleted_virtual"} else ""
                for entry in entries[2:])
        for base in record.bases:
            self.use_record(base)

    def use_virtual_records(self) -> None:
        self._index_records()
        for number, name in self._tables.items():
            if "[ptr " in self._globals.get(name, ("", ""))[1]:
                self.use_record(self.debug.name(number))

    # Symbols and globals

    def symbol_key(self, name: str) -> str:
        """Key that is equal across units exactly when the symbol is the same function."""
        found = self._keys.get(name)
        if found is None:
            target = self.facts.aliases.get(name, name)
            found, body = target, self.bodies.get(target)
            if body and re.match(r"define (?:dso_local )?(?:internal|private) ", body[0]):
                match = _DBG.search(body[0].replace(" !dbg", ", !dbg"))
                fields = self.debug.get(int(match[1])) if match else {}
                path = self.debug.file(self.debug.follow(fields, "file"))[0]
                found = f"{target}@{path or self.source}"
            self._keys[name] = found
        return found

    def is_global(self, name: str) -> bool:
        return name in self._globals

    def global_key(self, name: str) -> str:
        found = self._global_keys.get(name)
        if found is not None:
            return found
        head, rest = self._globals[name]
        variable = Variable(name)
        llvm_type, _ = self.types.take(rest)
        variable.type, variable.record = llvm_type, record_name(llvm_type)
        variable.size = self.types.layout(llvm_type)[0]
        if llvm_type.startswith("["):
            variable.count = int(llvm_type[1:].split(" x ", 1)[0])
        path = ""
        match = re.search(r"!dbg !(\d+)", rest)
        if match:
            fields = self.debug.get(self.debug.follow(self.debug.get(int(match[1])), "var"))
            outer = self.debug.name(self.debug.follow(fields, "scope"))
            variable.name = f"{outer}::{fields.get('name', '')[1:-1]}".removeprefix("::")
            variable.type, record, _ = self.debug.type(self.debug.follow(fields, "type"))
            variable.record = record or variable.record
            path = self.debug.file(self.debug.follow(fields, "file"))[0]
        elif name.startswith(".str"):
            variable.name, variable.type = "", "string literal"
        internal = "internal" in head or "private" in head
        key = f"{name}@{path or self.unit}" if internal else name
        self._global_keys[name] = key
        self.facts.globals[key] = variable
        if llvm_type.startswith("%") and " @" in rest:
            self._initializer(key, rest)
        return key

    def _initializer(self, key: str, rest: str) -> None:
        """Function addresses stored by a record's static initialiser."""
        llvm_type, end = self.types.take(rest)
        body = rest[end:].strip()
        if not body.startswith("{"):
            return
        _, offsets = self.types.fields(llvm_type)
        for offset, value in zip(offsets, _split(body[1:_closing(body, 0)])):
            match = re.fullmatch(rf"ptr @({_SYMBOL})", value)
            if match and not self.is_global(_unquote(match[1])):
                self.facts.initializers.setdefault(key, []).append(
                    (record_name(llvm_type), offset, self.symbol_key(_unquote(match[1]))))

    def function(self, name: str, body: str) -> FunctionFacts:
        return _FunctionReader(self, name, body).read()


class _FunctionReader:
    """One function body: promotes stack slots to values and records calls, stores, branches and returns."""

    def __init__(self, module: Module, name: str, body: str):
        self.module, self.types, self.debug = module, module.types, module.debug
        head, self.lines = module.bodies[name]
        match = _DEFINE.match(head)
        end = _closing(head, match.end() - 1)
        debug = re.search(r"!dbg !(\d+)", head[end:])
        number = int(debug[1]) if debug else None
        fields = self.debug.get(number)
        path, origin = self.debug.file(self.debug.follow(fields, "file"))
        qualified = self.debug.name(number) or name
        facts = self.facts = FunctionFacts(
            key=module.symbol_key(name), symbol=name, name=qualified, path=path,
            line=int(fields.get("line", 0) or 0), origin=origin, unit=module.unit, body=body,
            role=_role(qualified, name))
        scope = self.debug.follow(fields, "scope")
        if self.debug.get(scope).get("node") == "DICompositeType":
            facts.owner = self.debug.name(scope)
            module.use_record(facts.owner)
        signature = self.debug.items(self.debug.follow(self.debug.get(self.debug.follow(fields, "type")), "types"))
        if signature:
            facts.return_type, facts.return_record, _ = self.debug.type(signature[0])
        facts.returns_pointer = bool(re.search(r"\bptr\s*$", match["head"])) and not facts.return_type.endswith("&")
        self.table = NodeTable(facts.nodes)
        self.values: dict[str, int] = {}
        self.slots: dict[str, dict[int, int]] = {}  # promoted slot -> value at the end of each block
        self.fixed: dict[str, int] = {}  # promoted slot written once, in the entry block
        self.views: dict[str, str] = {}  # promoted slot -> class its source variable points to
        self.entries: dict[tuple[str, int], int] = {}
        self.pending: list[tuple[int, str, int]] = []
        self.merges: list[tuple[int, list[tuple[str, str]]]] = []
        self.block = 0
        for index, parameter in enumerate(_split(head[match.end():end])):
            if parameter == "...":
                continue
            llvm_type, position = self.types.take(parameter)
            names = _NAME.findall(parameter[position:])
            facts.params.append(Variable(record=record_name(llvm_type), returned="sret(" in parameter))
            name = names[-1] if names and parameter.endswith(names[-1]) else f"%{index}"
            self.values[name] = self.table.add("param", index)

    def read(self) -> FunctionFacts:
        self._read_blocks()
        self._promote()
        for index in self.order:
            self.block = index
            for name, text, location in self.blocks[index]:
                self._instruction(name, text, location)
        self._complete()
        self._simplify()
        return self.facts

    # Control flow

    def _read_blocks(self) -> None:
        blocks: dict[str, list[str]] = {"%entry": []}
        current = blocks["%entry"]
        for line in self.lines:
            if not line or line.startswith(";"):
                continue
            if line[0] != " ":
                match = _LABEL.match(line)
                if match:
                    if len(blocks) == 1 and not current:
                        blocks.clear()
                    current = blocks.setdefault("%" + match["name"], [])
            elif current and (line.startswith("   ") or line.startswith("  ]")):
                current[-1] += " " + line.strip()
            else:
                current.append(line[2:])
        self.labels = {name: index for index, name in enumerate(blocks)}
        self.blocks: list[list[tuple[str, str, int | None]]] = []
        successors = self.facts.successors
        for rows in blocks.values():
            parsed = []
            for row in rows:
                debug = _DBG.search(row)
                location = int(debug[1]) if debug else None
                if "metadata" not in row:
                    cut = row.find(", !")
                    row = row[:cut] if cut >= 0 else row
                match = _ASSIGN.match(row)
                parsed.append((match["name"], match["rest"], location) if match else ("", row, location))
            self.blocks.append(parsed)
            last = parsed[-1][1] if parsed else ""
            targets = _LABEL_REF.findall(last) if last.startswith(_BRANCHING) else []
            successors.append(tuple(dict.fromkeys(self.labels[item] for item in targets if item in self.labels)))
        order, seen, stack = [], {0}, [(0, iter(successors[0]))] if successors else []
        while stack:
            node, following = stack[-1]
            for target in following:
                if target not in seen:
                    seen.add(target)
                    stack.append((target, iter(successors[target])))
                    break
            else:
                order.append(node)
                stack.pop()
        self.order = order[::-1]
        self.predecessors: list[list[int]] = [[] for _ in successors]
        for index in self.order:
            for target in successors[index]:
                self.predecessors[target].append(index)

    # Stack slots

    def _promote(self) -> None:
        slots: dict[str, str] = {}
        for name, text, _ in self.blocks[0] if self.blocks else ():
            if name and text.startswith("alloca "):
                llvm_type, end = self.types.take(text, 7)
                if not re.match(r", (?!align|addrspace)\w", text[end:]):
                    slots[name] = llvm_type
        writes: dict[str, list[int]] = {name: [] for name in slots}
        taken: set[str] = set()
        variables: dict[str, int] = {}
        for index, rows in enumerate(self.blocks):
            for _, text, _ in rows:
                if text.startswith("load "):
                    parts = _split(text[5:].removeprefix("volatile "))
                    if len(parts) > 1 and parts[1][4:] in slots and parts[0] != slots[parts[1][4:]]:
                        taken.add(parts[1][4:])
                elif text.startswith("store "):
                    parts = _split(text[6:].removeprefix("volatile "))
                    if len(parts) > 1 and parts[1][4:] in slots:
                        writes[parts[1][4:]].append(index)
                        if self.types.take(parts[0])[0] != slots[parts[1][4:]]:
                            taken.add(parts[1][4:])
                    taken.update(item for item in _NAME.findall(parts[0]) if item in slots)
                else:
                    declared = _DECLARED_VARIABLE.search(text)
                    if declared:
                        variables.setdefault(declared[1], int(declared[2]))
                    elif "@llvm.lifetime." not in text:
                        taken.update(item for item in _NAME.findall(text) if item in slots)
        for name, llvm_type in slots.items():
            if name in taken or llvm_type[:1] in {"%", "[", "{", "<"}:
                self._local(name, llvm_type, variables.get(name))
            else:
                self.slots[name] = {}
                if llvm_type == "ptr" and name in variables:
                    self.views[name] = self.debug.type(self.debug.follow(self.debug.get(variables[name]), "type"))[1]
                if writes[name] == [0]:
                    self.fixed[name] = -1
        self._describe_parameters(variables)

    def _local(self, name: str, llvm_type: str, declared: int | None) -> None:
        variable = Variable(size=self.types.layout(llvm_type)[0], record=record_name(llvm_type), type=record_name(llvm_type))
        if llvm_type.startswith("["):
            variable.count = int(llvm_type[1:].split(" x ", 1)[0])
        if declared is not None:
            fields = self.debug.get(declared)
            variable.name = fields.get("name", '""')[1:-1]
            variable.type, variable.record, _ = self.debug.type(self.debug.follow(fields, "type"))
        self.values[name] = self.table.add("local", len(self.facts.locals))
        self.facts.locals.append(variable)

    def _describe_parameters(self, variables: dict[str, int]) -> None:
        parameters = {name: self.table.nodes[node][1] for name, node in self.values.items()
                      if self.table.nodes[node][0] == "param"}
        stored: dict[str, str] = {}
        for _, text, _ in self.blocks[0] if self.blocks else ():
            if text.startswith("store "):
                names = _NAME.findall(text)
                if len(names) == 2 and names[0] in parameters:
                    stored.setdefault(names[0], names[1])
        for name, index in parameters.items():
            declared = variables.get(name, variables.get(stored.get(name, "")))
            if declared is None:
                continue
            fields = self.debug.get(declared)
            variable = self.facts.params[index]
            variable.name = fields.get("name", '""')[1:-1]
            variable.type, variable.record, variable.size = self.debug.type(self.debug.follow(fields, "type"))
            if fields.get("arg", "").isdigit():
                variable.position = int(fields["arg"]) - 1
        if any(variable.name == "this" for variable in self.facts.params):
            for variable in self.facts.params:
                if variable.position is not None:
                    variable.position = None if variable.name == "this" else variable.position - 1

    def _read_slot(self, name: str, block: int) -> int:
        """Value of a promoted slot at the start of ``block``."""
        path = []
        while True:
            found = self.entries.get((name, block))
            if found is not None:
                break
            path.append(block)
            before = self.predecessors[block]
            if len(before) == 1 and before[0] not in path:
                found = self.slots[name].get(before[0])
                if found is not None:
                    break
                block = before[0]
                continue
            if not before:
                found = self.table.add("opaque", "uninitialized")
                break
            found = self._choice()
            self.pending.append((found, name, block))
            break
        for item in path:
            self.entries[(name, item)] = found
        return found

    def _choice(self) -> int:
        self.facts.choices.append([])
        return self.table.add("choice", len(self.facts.choices) - 1)

    def _opaque(self, tag: str) -> int:
        return self.table.add("opaque", f"{tag}:{len(self.table.nodes)}")

    # Operands

    def _value(self, text: str) -> int:
        """Node for an operand without its type; -1 when it is not known yet."""
        text = text.strip()
        char = text[:1]
        if char == "%":
            match = _NAME.match(text)
            return self.values.get(match.group(0), -1) if match else self._opaque("operand")
        if char == "@":
            name = _unquote(text[1:])
            if self.module.is_global(name):
                return self.table.add("global", self.module.global_key(name))
            return self.table.add("function", self.module.symbol_key(name))
        if _INTEGER.fullmatch(text):
            return self.table.add("const", int(text))
        if text in {"true", "false"}:
            return self.table.add("const", int(text == "true"))
        if text == "null":
            return self.table.add("null")
        if text == "zeroinitializer":
            return self.table.add("const", 0)
        start = text.find("(")
        if start > 0:
            opcode = text.split(" ", 1)[0].split("(", 1)[0]
            inner = text[start + 1:_closing(text, start)]
            if opcode == "getelementptr":
                return self._element(inner)
            if opcode in _CASTS:
                return self._typed(inner.rsplit(" to ", 1)[0])
            if opcode in _BINARY:
                left, right = _split(inner)[:2]
                return self.table.add("bin", _BINARY[opcode], self._typed(left), self._typed(right))
        return self._opaque("constant")

    def _typed(self, text: str) -> int:
        """Node for ``type [attributes] value``."""
        _, end = self.types.take(text)
        rest = text[end:].strip()
        while rest and rest[0] not in "%@-{[<" and not rest[0].isdigit():
            word = re.match(r"[\w.]+", rest)
            if word is None or word.group(0) in _LITERALS:
                break
            end = word.end()
            if word.group(0) == "align":
                end = re.match(r"align \d+", rest).end()
            elif rest[end:end + 1] == "(":
                end = _closing(rest, end) + 1
            rest = rest[end:].strip()
        return self._value(rest)

    def _constant(self, node: int) -> int | None:
        row = self.table.nodes[node] if node >= 0 else ("opaque",)
        return row[1] if row[0] == "const" else None

    def _element(self, text: str) -> int:
        """Address computation over typed memory."""
        parts = _split(text)
        llvm_type, node = parts[0], self._typed(parts[1])
        for position, part in enumerate(parts[2:]):
            index = self._typed(part.removeprefix("inrange "))
            constant = self._constant(index)
            if position == 0:
                stride = self.types.layout(llvm_type)[0]
                if constant is not None:
                    node = self.table.add("bin", "add", node, self.table.add("const", constant * stride))
                elif stride == 1:
                    node = self.table.add("bin", "add", node, index)
                else:
                    node = self.table.add("index", node, stride, index, None)
            elif llvm_type.startswith("[") or (llvm_type.startswith("<") and not llvm_type.startswith("<{")):
                count, llvm_type = llvm_type[1:-1].split(" x ", 1)
                node = self.table.add("index", node, self.types.layout(llvm_type)[0], index, int(count))
            else:
                members, offsets = self.types.fields(llvm_type)
                if constant is None or constant >= len(members):
                    return self._opaque("element")
                name, offset = record_name(llvm_type), offsets[constant]
                base = self.table.nodes[node] if node >= 0 else ("opaque",)
                if not name and base[0] == "field":
                    node = self.table.add("field", base[1], base[2], base[3] + offset)
                else:
                    if name:
                        self.module.use_record(name)
                    node = self.table.add("field", node, name, offset)
                llvm_type = members[constant]
        return node

    def _compare(self, predicate: str, left: int, right: int) -> int:
        row = self.table.nodes[left] if left >= 0 else ("opaque",)
        if predicate in {"eq", "ne"} and row[0] == "cmp" and self._constant(right) == 0:
            return left if predicate == "ne" else self.table.add("cmp", _INVERSE[row[1]], row[2], row[3])
        return self.table.add("cmp", predicate, left, right)

    # Instructions

    def _instruction(self, name: str, text: str, location: int | None) -> None:
        opcode, _, rest = text.partition(" ")
        if opcode in {"tail", "musttail", "notail"}:
            opcode, _, rest = rest.partition(" ")
        handler = getattr(self, f"_do_{opcode}", None)
        if handler is not None:
            result = handler(name, rest, location)
        elif opcode in _BINARY:
            result = self._binary(opcode, rest)
        elif opcode in _CASTS:
            result = self._typed(rest.rsplit(" to ", 1)[0] if " to " in rest else rest)
        elif opcode in _NO_VALUE:
            return
        else:
            result = None
            if opcode not in _NOT_MODELLED:
                self._unsupported(opcode)
        if name and name not in self.slots and name not in self.values:
            self.values[name] = result if result is not None and result >= 0 else self._opaque(opcode)

    def _unsupported(self, name: str) -> None:
        self.module.facts.unsupported[name] = self.module.facts.unsupported.get(name, 0) + 1

    def _binary(self, opcode: str, rest: str) -> int:
        operands = re.sub(r"^(?:(?:nuw|nsw|exact|disjoint) )+", "", rest)
        left, right = _split(operands)
        left_node, right_node = self._typed(left), self._value(right)
        if opcode == "xor" and operands.startswith("i1 ") and self._constant(right_node) == 1:
            return self._compare("eq", left_node, self.table.add("const", 0))
        return self.table.add("bin", _BINARY[opcode], left_node, right_node)

    def _do_load(self, name: str, rest: str, location: int | None) -> int:
        address = _split(rest.removeprefix("atomic ").removeprefix("volatile "))[1]
        slot = address[4:]
        if slot not in self.slots:
            return self.table.add("load", self._typed(_ORDERING.sub("", address)))
        if self.fixed.get(slot, -1) >= 0:
            return self.fixed[slot]
        found = self.slots[slot].get(self.block)
        return found if found is not None else self._read_slot(slot, self.block)

    def _do_store(self, name: str, rest: str, location: int | None) -> None:
        value, address = _split(rest.removeprefix("atomic ").removeprefix("volatile "))[:2]
        node, slot = self._typed(value), address[4:]
        if slot not in self.slots:
            self._store(self._typed(_ORDERING.sub("", address)), node, location)
            return
        self.slots[slot][self.block] = node
        if self.views.get(slot):
            self.facts.declared.setdefault(node, self.views[slot])
        if slot in self.fixed:
            self.fixed[slot] = node

    def _store(self, address: int, value: int, location: int | None) -> None:
        self.facts.stores.append(Store(address, value, self.block, self.debug.place(location)[2]))

    def _do_getelementptr(self, name: str, rest: str, location: int | None) -> int:
        return self._element(re.sub(r"^(?:(?:inbounds|nuw|nusw) )+", "", rest))

    def _do_br(self, name: str, rest: str, location: int | None) -> None:
        if rest.startswith("i1 "):
            targets = [self.labels[item] for item in _LABEL_REF.findall(rest)]
            self.facts.branches.append(Branch(self._typed(rest.split(",", 1)[0]), self.block, *targets[:2]))

    def _do_icmp(self, name: str, rest: str, location: int | None) -> int:
        predicate, _, operands = rest.removeprefix("samesign ").partition(" ")
        left, right = _split(operands)
        return self._compare(_PREDICATES[predicate], self._typed(left), self._value(right))

    def _do_ret(self, name: str, rest: str, location: int | None) -> None:
        if rest != "void":
            self.facts.returns.append((self._typed(rest), self.block))

    def _do_phi(self, name: str, rest: str, location: int | None) -> int:
        node = self._choice()
        incoming = [item[1:-1].rsplit(",", 1) for item in _split(rest[self.types.take(rest)[1]:])]
        self.merges.append((node, [(value.strip(), block.strip()) for value, block in incoming]))
        return node

    def _do_select(self, name: str, rest: str, location: int | None) -> int:
        parts = _split(rest)
        node = self._choice()
        self.facts.choices[-1] = [(self._typed(part), self.block) for part in parts[1:3]]
        return node

    def _do_extractvalue(self, name: str, rest: str, location: int | None) -> int:
        parts = _split(rest)
        return self.table.add("part", self._typed(parts[0]), int(parts[1]))

    def _do_alloca(self, name: str, rest: str, location: int | None) -> int | None:
        if name in self.slots or name in self.values:
            return None
        llvm_type, _ = self.types.take(rest)
        parts = _split(rest)
        size = self.table.add("const", self.types.layout(llvm_type)[0])
        if len(parts) > 1 and not parts[1].startswith(("align", "addrspace")):
            size = self.table.add("bin", "mul", self._typed(parts[1]), size)
        return self._record_call("alloca", None, (size,), location, lowered=True, pointer=True)

    def _do_atomicrmw(self, name: str, rest: str, location: int | None) -> int:
        parts = _split(rest.removeprefix("volatile "))
        operation, _, address = parts[0].partition(" ")
        node, value = self._typed(address), self._typed(_ORDERING.sub("", parts[1]))
        before = self.table.add("load", node)
        if operation in _BINARY:
            value = self.table.add("bin", _BINARY[operation], before, value)
        self._store(node, value, location)
        return before

    def _do_cmpxchg(self, name: str, rest: str, location: int | None) -> int:
        parts = _split(re.sub(r"^(?:(?:weak|volatile) )+", "", rest))
        node = self._typed(parts[0])
        self._store(node, self._typed(_ORDERING.sub("", _ORDERING.sub("", parts[2]))), location)
        return self.table.add("load", node)

    def _do_call(self, name: str, rest: str, location: int | None) -> int:
        match = _CALLED.search(rest)
        while match and rest[:match.start()].endswith(("byval(", "sret(", "inalloca(", "preallocated(")):
            match = _CALLED.search(rest, match.end())
        if match is None or " asm " in f" {rest[:match.start()]} ":
            self._unsupported("inline_asm" if " asm " in f" {rest} " else "call")
            return self._opaque("asm")
        symbol = _unquote(match[1][1:])
        direct = match[1][0] == "@"
        if direct and symbol.startswith(_IGNORED_CALLS):
            return -1
        args = tuple(self._typed(item) for item in _split(rest[match.end():_closing(rest, match.end() - 1)])
                     if not item.startswith("metadata"))
        if direct:
            for prefix, plain in _LOWERED.items():
                if symbol.startswith(prefix):
                    return self._record_call(plain, None, args[:3], location, lowered=True)
        pointer = bool(re.search(r"(?:^|\s)ptr\s*$", re.sub(r"\([^()]*\)", "", rest[:match.start()])))
        if not direct:
            return self._record_call("", self.values.get(match[1], -1), args, location, pointer=pointer)
        if symbol.startswith("llvm."):
            return self._record_call("llvm." + symbol.split(".")[1], None, args, location, lowered=True, pointer=pointer)
        return self._record_call(self.module.symbol_key(symbol), None, args, location, pointer=pointer)

    _do_invoke = _do_call

    def _record_call(self, callee: str, target: int | None, args: tuple[int, ...], location: int | None, *,
                     lowered: bool = False, pointer: bool = False) -> int:
        path, _, line, column = self.debug.place(location)
        self.facts.calls.append(Call(callee, target, args, path, line, column, self.block, lowered, pointer))
        return self.table.add("call", len(self.facts.calls) - 1)

    # Completion

    def _complete(self) -> None:
        """Fill in choices whose alternatives were not known when they were created."""
        choices, nodes = self.facts.choices, self.table.nodes
        for node, incoming in self.merges:
            choices[nodes[node][1]] = [(self._value(value), self.labels.get(block, 0)) for value, block in incoming]
        while self.pending:
            node, slot, block = self.pending.pop()
            rows = []
            for before in self.predecessors[block]:
                value = self.slots[slot].get(before)
                rows.append((value if value is not None else self._read_slot(slot, before), before))
            choices[nodes[node][1]] = rows

    def _simplify(self) -> None:
        """Remove choices whose alternatives are all the same value, then rebuild the node table."""
        facts = self.facts
        nodes, choices = facts.nodes, facts.choices
        same: dict[int, int] = {}

        def resolve(node: int) -> int:
            while node in same:
                node = same[node]
            return node

        merged = [index for index, node in enumerate(nodes) if node[0] == "choice"]
        changed = True
        while changed:
            changed = False
            for index in merged:
                if index not in same:
                    values = {resolve(value) for value, _ in choices[nodes[index][1]] if value >= 0} - {index}
                    if len(values) == 1:
                        same[index] = values.pop()
                        changed = True
        table, kept, numbers = NodeTable(), [], {}

        def renew(start: int) -> int:
            if start < 0:
                return table.add("opaque", "operand")
            stack = [start]
            while stack:
                index = resolve(stack[-1])
                if index not in numbers:
                    node = nodes[index]
                    places = _CHILDREN.get(node[0], ())
                    missing = [node[place] for place in places if node[place] >= 0 and node[place] not in numbers]
                    if missing:
                        stack.extend(missing)
                        continue
                    if node[0] == "choice":
                        numbers[index] = table.add("choice", len(kept))
                        kept.append(choices[node[1]])
                    else:
                        row = list(node)
                        for place in places:
                            row[place] = numbers[node[place]] if node[place] >= 0 else table.add("opaque", "operand")
                        numbers[index] = table.add(*row)
                numbers[stack.pop()] = numbers[index]
            return numbers[start]

        for call in facts.calls:
            call.args = tuple(renew(item) for item in call.args)
            call.target = renew(call.target) if call.target is not None else None
        for store in facts.stores:
            store.address, store.value = renew(store.address), renew(store.value)
        for branch in facts.branches:
            branch.condition = renew(branch.condition)
        facts.returns = [(renew(node), block) for node, block in facts.returns]
        done = 0
        while done < len(kept):  # renewing an alternative can add further choices
            kept[done] = [(renew(value), block) for value, block in kept[done]]
            done += 1
        facts.declared = {numbers[node]: record for node, record in facts.declared.items() if node in numbers}
        facts.nodes, facts.choices = table.nodes, kept


def read_functions(module: Module, wanted: Iterable[tuple[str, str]],
                   failed: Callable[[str, Exception], None]) -> UnitFacts:
    """Read the listed ``(symbol, body digest)`` pairs; a body that cannot be read is reported, not dropped."""
    for symbol, body in wanted:
        try:
            module.facts.functions.append(module.function(symbol, body))
        except (ValueError, KeyError, IndexError, AttributeError, TypeError, RecursionError) as exc:
            failed(symbol, exc)
    module.use_virtual_records()
    return module.facts
