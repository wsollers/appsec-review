"""Reader for the subset of textual LLVM IR (18.x) that clang's front end emits.

The reader never guesses: an instruction it does not understand keeps its opcode and text with
``args is None`` so the translator can refuse the enclosing function and name the construct.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from functools import cached_property, lru_cache
from typing import Any

TOKEN = re.compile(
    r"""\s*(?:
      (?P<name>[%@$]"(?:[^"\\]|\\.)*"|[%@$][-A-Za-z0-9$._]+)
    | (?P<cstr>c"(?:[^"\\]|\\.)*")
    | (?P<str>"(?:[^"\\]|\\.)*")
    | (?P<meta>![A-Za-z][\w.]*|!\d+|!)
    | (?P<attr>\#\d+)
    | (?P<num>-?\d+\.\d+(?:e[+-]\d+)?|0x[KLMHR]?[0-9A-Fa-f]+|-?\d+)
    | (?P<word>[A-Za-z_][\w.]*)
    | (?P<dots>\.\.\.)
    | (?P<punct>[()\[\]{}<>,=*:|])
    )""",
    re.X,
)

FLOATS = {"half", "bfloat", "float", "double", "fp128", "x86_fp80", "ppc_fp128"}
INT = re.compile(r"i(\d+)$")
ORDERINGS = {"unordered", "monotonic", "acquire", "release", "acq_rel", "seq_cst"}

Type = tuple[Any, ...]
PTR: Type = ("ptr",)
VOID: Type = ("void",)


class IRSyntaxError(ValueError):
    """The text is not in the supported IR syntax."""


def unquote(name: str) -> str:
    """Strip the sigil and quotes from ``%x``/``@"x y"``."""
    body = name[1:]
    return unescape(body[1:-1]).decode("utf-8", "surrogateescape") if body[:1] == '"' else body


def unescape(text: str) -> bytes:
    if "\\" not in text:
        return text.encode("utf-8")
    out = bytearray()
    i = 0
    while i < len(text):
        if text[i] == "\\":
            if text[i + 1] == "\\":
                out.append(0x5C)
                i += 2
            else:
                out.append(int(text[i + 1 : i + 3], 16))
                i += 3
        else:
            out += text[i].encode("utf-8")
            i += 1
    return bytes(out)


@dataclass(frozen=True)
class Value:
    """An operand. ``kind`` is one of local, int, null, global, undef, poison, zero, bytes, agg,
    gep, ptrtoint, expr, float, metadata, asm."""

    kind: str
    ty: Type
    data: Any = None


@dataclass
class Instr:
    op: str
    text: str
    name: str | None = None
    ty: Type | None = None
    args: list[Any] | None = None
    flags: frozenset[str] = frozenset()
    info: dict[str, Any] = field(default_factory=dict)
    dbg: int | None = None


@dataclass
class Param:
    ty: Type
    name: str | None
    attrs: dict[str, Any]


@dataclass
class BasicBlock:
    name: str
    instrs: list[Instr]


@dataclass
class Function:
    name: str
    ret: Type
    params: list[Param]
    vararg: bool
    linkage: str
    dbg: int | None
    blocks: list[BasicBlock]
    lines: list[str]
    #: Attributes of the result, such as ``nonnull`` for a reference.
    ret_attrs: dict[str, Any] = field(default_factory=dict)


LINKAGE = {"private", "internal", "external", "extern_weak", "common", "available_externally"}
LINKAGE |= {"weak", "weak_odr", "linkonce", "linkonce_odr"}


@dataclass
class GlobalVar:
    name: str
    ty: Type
    constant: bool
    init: Value | None
    align: int
    linkage: str
    thread_local: bool
    dbg: int | None = None
    #: The address means nothing, so equal constants may be one object. True of string literals.
    unnamed: bool = False


class Tokens:
    def __init__(self, text: str) -> None:
        self.text = text
        self.items: list[tuple[str, str]] = []
        pos, end = 0, len(text.rstrip())
        while pos < end:
            m = TOKEN.match(text, pos)
            if not m or m.end() == pos:
                raise IRSyntaxError(f"cannot tokenize {text[pos : pos + 40]!r}")
            self.items.append((m.lastgroup or "", m.group(m.lastgroup or 0)))
            pos = m.end()
        self.i = 0

    def peek(self, k: int = 0) -> str:
        j = self.i + k
        return self.items[j][1] if j < len(self.items) else ""

    def kind(self, k: int = 0) -> str:
        j = self.i + k
        return self.items[j][0] if j < len(self.items) else ""

    def next(self) -> str:
        if self.i >= len(self.items):
            raise IRSyntaxError(f"unexpected end of {self.text[:80]!r}")
        self.i += 1
        return self.items[self.i - 1][1]

    def accept(self, tok: str) -> bool:
        if self.peek() == tok and self.kind() not in ("str", "cstr"):
            self.i += 1
            return True
        return False

    def expect(self, tok: str) -> None:
        got = self.next()
        if got != tok:
            raise IRSyntaxError(f"expected {tok!r}, found {got!r} in {self.text[:120]!r}")

    def skip_group(self) -> str:
        """Skip a balanced bracket group starting at the cursor and return its text."""
        pairs = {"(": ")", "[": "]", "{": "}", "<": ">"}
        close = [pairs[self.next()]]
        out: list[str] = []
        while close:
            t = self.next()
            if self.kind(-1) == "punct" and t in pairs:
                close.append(pairs[t])
            elif self.kind(-1) == "punct" and t == close[-1]:
                close.pop()
            if close:
                out.append(t)
        return " ".join(out)

    # -- types -----------------------------------------------------------------

    def at_type(self) -> bool:
        t, k = self.peek(), self.kind()
        if k == "word":
            return bool(INT.match(t)) or t in FLOATS or t in ("ptr", "void", "label", "metadata", "token", "opaque")
        if k == "name":
            return t[0] == "%"
        return k == "punct" and t in "{[<"

    def type(self) -> Type:
        t = self.next()
        base: Type
        m = INT.match(t)
        if m:
            base = ("int", int(m.group(1)))
        elif t == "ptr":
            base = PTR
            if self.accept("addrspace"):
                raise IRSyntaxError("non-default address space")
        elif t in ("void", "label", "metadata", "token", "opaque"):
            base = (t,)
        elif t in FLOATS:
            base = ("float", t)
        elif t[0] == "%":
            base = ("named", unquote(t))
        elif t == "[":
            n = int(self.next())
            self.expect("x")
            base = ("array", n, self.type())
            self.expect("]")
        elif t == "{":
            base = ("struct", False, self._fields("}"))
        elif t == "<":
            if self.accept("{"):
                base = ("struct", True, self._fields("}"))
                self.expect(">")
            else:
                n = self.next()
                self.expect("x")
                base = ("vector", int(n) if n.isdigit() else 0, self.type())
                self.expect(">")
        else:
            raise IRSyntaxError(f"expected a type at {t!r} in {self.text[:120]!r}")
        while self.peek() == "(":
            self.next()
            args: list[Type] = []
            vararg = False
            while not self.accept(")"):
                if self.accept("..."):
                    vararg = True
                else:
                    args.append(self.type())
                self.accept(",")
            base = ("func", base, tuple(args), vararg)
        return base

    def _fields(self, close: str) -> tuple[Type, ...]:
        out: list[Type] = []
        while not self.accept(close):
            out.append(self.type())
            self.accept(",")
        return tuple(out)

    # -- values ----------------------------------------------------------------

    def value(self, ty: Type) -> Value:
        k, t = self.kind(), self.peek()
        if k == "name":
            self.next()
            return Value("local" if t[0] == "%" else "global", ty, unquote(t))
        if k == "num":
            self.next()
            if ty[0] == "int":
                return Value("int", ty, int(t))
            return Value("float", ty, t)
        if k == "cstr":
            self.next()
            return Value("bytes", ty, unescape(t[2:-1]))
        if k == "meta" or (ty == ("metadata",)):
            depth = 0
            out = []
            while self.i < len(self.items):
                c = self.peek()
                if depth == 0 and c in (",", ")"):
                    break
                depth += c in ("(", "{")
                depth -= c in (")", "}")
                out.append(self.next())
            return Value("metadata", ty, " ".join(out))
        if k == "word":
            self.next()
            if t in ("true", "false"):
                return Value("int", ("int", 1), int(t == "true"))
            if t in ("null", "undef", "poison", "none"):
                return Value(t, ty)
            if t == "zeroinitializer":
                return Value("zero", ty)
            if t == "getelementptr":
                inbounds = self.accept("inbounds")
                self.expect("(")
                src = self.type()
                self.expect(",")
                args = self._typed_list(")")
                return Value("gep", ty, (src, inbounds, args))
            if t == "ptrtoint":
                self.expect("(")
                address = self.typed()
                self.expect("to")
                self.type()
                self.expect(")")
                return Value("ptrtoint", ty, address)
            if t == "asm":
                return Value("asm", ty, self.text)
            if self.peek() == "(" or self.kind() == "word":
                while self.peek() != "(":
                    self.next()
                return Value("expr", ty, f"{t}({self.skip_group()})")
        if k == "punct" and t in "[{<":
            self.next()
            packed = t == "<" and self.accept("{")
            items = self._typed_list("}" if t == "{" or packed else "]" if t == "[" else ">")
            if packed:
                self.expect(">")
            return Value("agg", ty, tuple(items))
        raise IRSyntaxError(f"unsupported operand {t!r} in {self.text[:160]!r}")

    def _typed_list(self, close: str) -> list[Value]:
        out: list[Value] = []
        while not self.accept(close):
            self.accept("inrange")
            out.append(self.typed())
            self.accept(",")
        return out

    def typed(self) -> Value:
        ty = self.type()
        return self.value(ty)

    def attributes(self) -> dict[str, Any]:
        """Parameter or return attributes in front of a type, value or parenthesis."""
        out: dict[str, Any] = {}
        while self.kind() in ("word", "str") and not self.at_type():
            t = self.peek()
            if t in ("true", "false", "null", "undef", "poison", "zeroinitializer", "getelementptr", "none", "asm", "c"):
                break
            if self.kind(1) == "punct" and self.peek(1) == "(" and t not in ("align", "byval", "sret", "dereferenceable"):
                if t in ("ptrtoint", "bitcast", "inttoptr", "sub", "add", "trunc", "select", "icmp", "xor", "mul"):
                    break
            self.next()
            if t == "align":
                if self.accept("("):
                    out[t] = int(self.next())
                    self.expect(")")
                else:
                    out[t] = int(self.next())
            elif t in ("byval", "sret", "elementtype"):
                self.expect("(")
                out[t] = self.type()
                self.expect(")")
            elif t.startswith("dereferenceable"):
                self.expect("(")
                out[t] = int(self.next())
                self.expect(")")
            elif self.peek() == "(":
                out[t] = self.skip_group()
            else:
                out[t] = True
        return out


ARITH = {"add", "sub", "mul", "udiv", "sdiv", "urem", "srem", "shl", "lshr", "ashr", "and", "or", "xor"}
CASTS = {"zext", "sext", "trunc", "ptrtoint", "inttoptr", "bitcast"}
CASTS |= {"fpext", "fptrunc", "fptosi", "fptoui", "sitofp", "uitofp"}
FLOAT_ARITH = {"fadd", "fsub", "fmul", "fdiv", "frem"}
FASTMATH = {"nnan", "ninf", "nsz", "arcp", "contract", "afn", "reassoc", "fast"}


def parse_instruction(text: str) -> Instr:
    """Parse one instruction; unsupported ones come back with ``args is None``."""
    stripped = text.strip()
    dbg = None
    m = re.search(r", !dbg !(\d+)", stripped)
    if m:
        dbg = int(m.group(1))
    core = re.split(r", ![a-z][\w.]* !", stripped, maxsplit=1)[0]
    name = None
    nm = re.match(r'(%"(?:[^"\\]|\\.)*"|%[-A-Za-z0-9$._]+) = ', core)
    if nm:
        name = unquote(nm.group(1))
        core = core[nm.end() :]
    op = core.split(None, 1)[0] if core else ""
    ins = Instr(op=op, text=core, name=name, dbg=dbg)
    try:
        _fill(ins, Tokens(core))
    except (IRSyntaxError, ValueError, KeyError) as exc:
        ins.args = None
        ins.info["syntax"] = str(exc)
    return ins


def _fill(ins: Instr, t: Tokens) -> None:
    op = t.next()
    if op in ("tail", "musttail", "notail"):
        op = t.next()
        ins.op = op
    if op in ARITH:
        flags = set()
        while t.peek() in ("nuw", "nsw", "exact", "disjoint"):
            flags.add(t.next())
        ins.flags = frozenset(flags)
        ins.ty = t.type()
        a = t.value(ins.ty)
        t.expect(",")
        ins.args = [a, t.value(ins.ty)]
    elif op in CASTS:
        if t.accept("nneg"):
            ins.flags = frozenset({"nneg"})
        a = t.typed()
        t.expect("to")
        ins.ty = t.type()
        ins.args = [a]
    elif op == "fneg":
        ins.flags = _fastmath(t)
        a = t.typed()
        ins.ty = a.ty
        ins.args = [a]
    elif op in FLOAT_ARITH:
        ins.flags = _fastmath(t)
        ins.ty = t.type()
        a = t.value(ins.ty)
        t.expect(",")
        ins.args = [a, t.value(ins.ty)]
    elif op in ("icmp", "fcmp"):
        if op == "fcmp":
            ins.flags = _fastmath(t)
        ins.info["pred"] = t.next()
        ty = t.type()
        a = t.value(ty)
        t.expect(",")
        ins.args = [a, t.value(ty)]
        ins.ty = ("int", 1)
    elif op == "alloca":
        if t.accept("inalloca"):
            raise IRSyntaxError("inalloca")
        ins.info["alloc"] = t.type()
        ins.ty = PTR
        ins.args = []
        while t.accept(","):
            if t.accept("align"):
                ins.info["align"] = int(t.next())
            else:
                ins.args.append(t.typed())
    elif op == "load":
        ins.flags = frozenset(w for w in ("atomic", "volatile") if t.accept(w))
        ins.ty = t.type()
        t.expect(",")
        ins.args = [t.typed()]
        _align(ins, t)
    elif op == "store":
        ins.flags = frozenset(w for w in ("atomic", "volatile") if t.accept(w))
        v = t.typed()
        t.expect(",")
        ins.args = [v, t.typed()]
        _align(ins, t)
    elif op == "atomicrmw":
        ins.flags = frozenset(w for w in ("volatile",) if t.accept(w))
        ins.info["operation"] = t.next()
        p = t.typed()
        t.expect(",")
        v = t.typed()
        ins.ty, ins.args = v.ty, [p, v]
        _align(ins, t)
    elif op == "cmpxchg":
        ins.flags = frozenset(w for w in ("weak", "volatile") if t.accept(w))
        ins.args = [t.typed()]
        for _ in range(2):
            t.expect(",")
            ins.args.append(t.typed())
        ins.ty = ("struct", False, (ins.args[1].ty, ("int", 1)))
        _align(ins, t)
    elif op == "fence":
        ins.args = []
        _align(ins, t)
    elif op == "getelementptr":
        if t.accept("inbounds"):
            ins.flags = frozenset({"inbounds"})
        ins.info["source"] = t.type()
        ins.ty = PTR
        ins.args = []
        while t.accept(","):
            ins.args.append(t.typed())
    elif op in ("call", "invoke"):
        ins.flags = _fastmath(t)
        while t.peek() in ("fastcc", "coldcc", "ccc"):
            if t.next() in ("fastcc", "coldcc"):
                raise IRSyntaxError("non-default calling convention")
        ins.info["ret_attrs"] = t.attributes()
        ty = t.type()
        if ty[0] == "func":
            ins.info["vararg"] = ty[3]
            ins.info["fixed"] = len(ty[2])
            ty = ty[1]
        ins.ty = ty
        ins.info["callee"] = t.value(PTR)
        if ins.info["callee"].kind == "asm":
            raise IRSyntaxError("inline assembly")
        t.expect("(")
        ins.args = []
        attrs = []
        while not t.accept(")"):
            aty = t.type()
            attrs.append(t.attributes())
            ins.args.append(t.value(aty))
            t.accept(",")
        ins.info["attrs"] = attrs
        ins.info["words"] = words = []
        while t.kind() == "attr" or (t.kind() == "word" and t.peek() not in ("to", "unwind")):
            words.append(t.next())
        if t.peek() == "[":
            raise IRSyntaxError("operand bundle")
        if op == "invoke":
            t.expect("to")
            t.expect("label")
            ins.info["normal"] = unquote(t.next())
            t.expect("unwind")
            t.expect("label")
            ins.info["unwind"] = unquote(t.next())
    elif op == "br":
        if t.accept("label"):
            ins.args = []
            ins.info["targets"] = [unquote(t.next())]
        else:
            c = t.typed()
            ins.args = [c]
            targets = []
            for _ in range(2):
                t.expect(",")
                t.expect("label")
                targets.append(unquote(t.next()))
            ins.info["targets"] = targets
    elif op == "switch":
        v = t.typed()
        t.expect(",")
        t.expect("label")
        ins.info["default"] = unquote(t.next())
        t.expect("[")
        cases = []
        while not t.accept("]"):
            c = t.typed()
            t.expect(",")
            t.expect("label")
            cases.append((c.data, unquote(t.next())))
        ins.info["cases"] = cases
        ins.args = [v]
    elif op == "ret":
        ty = t.type()
        ins.ty = ty
        ins.args = [] if ty == VOID else [t.value(ty)]
    elif op == "phi":
        ins.ty = t.type()
        inc = []
        while True:
            t.expect("[")
            v = t.value(ins.ty)
            t.expect(",")
            inc.append((v, unquote(t.next())))
            t.expect("]")
            if not t.accept(","):
                break
        ins.info["incoming"] = inc
        ins.args = [v for v, _ in inc]
    elif op == "select":
        c = t.typed()
        t.expect(",")
        a = t.typed()
        t.expect(",")
        b = t.typed()
        ins.ty = a.ty
        ins.args = [c, a, b]
    elif op == "extractvalue":
        a = t.typed()
        t.expect(",")
        ins.info["index"] = [int(t.next())]
        while t.accept(","):
            ins.info["index"].append(int(t.next()))
        ins.args = [a]
    elif op == "insertvalue":
        a = t.typed()
        t.expect(",")
        v = t.typed()
        t.expect(",")
        ins.info["index"] = [int(t.next())]
        while t.accept(","):
            ins.info["index"].append(int(t.next()))
        ins.ty = a.ty
        ins.args = [a, v]
    elif op == "landingpad":
        ins.ty = t.type()
        clauses = []
        while t.i < len(t.items):
            w = t.next()
            if w == "cleanup":
                clauses.append(("cleanup", None))
            elif w in ("catch", "filter"):
                clauses.append((w, t.typed()))
            else:
                raise IRSyntaxError(f"landingpad clause {w}")
        ins.info["clauses"] = clauses
        ins.args = []
    elif op == "resume":
        ins.args = [t.typed()]
    elif op == "unreachable":
        ins.args = []
    else:
        ins.args = None


def _fastmath(t: Tokens) -> frozenset[str]:
    flags = set()
    while t.peek() in FASTMATH:
        flags.add(t.next())
    return frozenset(flags)


def _align(ins: Instr, t: Tokens) -> None:
    """The end of a memory access: what other threads may see of it, then its alignment."""
    if t.accept("syncscope"):
        t.skip_group()
    while t.peek() in ORDERINGS:
        t.next()
    while t.accept(","):
        if t.accept("align"):
            ins.info["align"] = int(t.next())
        else:
            t.next()


META_FIELD = re.compile(r'(\w+): ("(?:[^"\\]|\\.)*"|!\d+|![A-Za-z]+\([^)]*\)|[^,()]+)')


# Debug nodes are read again and again: one test input of a function on a map looks at thousands of them. The caches are
# shared by all modules, so that their size does not grow with the number of units.
@lru_cache(maxsize=1 << 15)
def _node_fields(text: str) -> dict[str, Any] | None:
    m = re.match(r"!(DI\w+)\((.*)\)$", text)
    if not m:
        return None
    out: dict[str, Any] = {"tag_": m.group(1)}
    for k, v in META_FIELD.findall(m.group(2)):
        v = v.strip()
        if v[:1] == '"':
            out[k] = unescape(v[1:-1]).decode("utf-8", "replace")
        elif re.fullmatch(r"!\d+", v):
            out[k] = int(v[1:])
        elif re.fullmatch(r"-?\d+", v):
            out[k] = int(v)
        else:
            out[k] = v
    return out


@lru_cache(maxsize=1 << 13)
def _node_items(text: str) -> tuple[int | None, ...]:
    return tuple(int(x[1:]) if x.startswith("!") and x[1:].isdigit() else None for x in re.split(r",\s*", text[2:-1]) if x)


class Module:
    """Line index over one ``.ll`` file with lazily parsed functions and metadata."""

    def __init__(self, text: str) -> None:
        self.types_text: dict[str, str] = {}
        self.globals_text: dict[str, str] = {}
        self.aliases: dict[str, str] = {}
        self.internal_aliases: set[str] = set()
        self.alias_words: dict[str, str] = {}
        self.attributes: dict[int, str] = {}
        self.declares: dict[str, str] = {}
        self.defines: dict[str, list[str]] = {}
        self.meta: dict[int, str] = {}
        self.header: dict[str, str] = {}
        self.module_asm = False
        lines = text.split("\n")
        i = 0
        while i < len(lines):
            line = lines[i]
            head = line[:1]
            if head == "!":
                m = re.match(r"!(\d+) = (?:distinct )?(.*)", line)
                if m:
                    self.meta[int(m.group(1))] = m.group(2)
            elif head == "%":
                m = re.match(r'(%"(?:[^"\\]|\\.)*"|%[-\w$.]+) = type (.*)', line)
                if m:
                    self.types_text[unquote(m.group(1))] = m.group(2)
            elif head == "@":
                m = re.match(r'(@"(?:[^"\\]|\\.)*"|@[-\w$.]+) = (.*)', line)
                if m:
                    name, rest = unquote(m.group(1)), m.group(2)
                    a = re.search(r"\balias\b .*, ptr (@\S+)$", rest)
                    if a and '"' not in rest.split("alias")[0]:
                        self.aliases[name] = unquote(a.group(1))
                        self.alias_words[name] = rest.split("alias")[0]
                        if rest.startswith(("internal ", "private ", "dso_local internal ")):
                            self.internal_aliases.add(name)
                    else:
                        self.globals_text[name] = rest
            elif line.startswith("define"):
                j = i
                while lines[j] != "}":
                    j += 1
                m = re.search(r'(@"(?:[^"\\]|\\.)*"|@[-\w$.]+)\(', line)
                if not m:
                    raise IRSyntaxError(f"function header {line[:120]!r}")
                self.defines[unquote(m.group(1))] = lines[i:j]
                i = j
            elif line.startswith("declare"):
                m = re.search(r'(@"(?:[^"\\]|\\.)*"|@[-\w$.]+)\(', line)
                if m:
                    self.declares[unquote(m.group(1))] = line
            elif line.startswith("attributes #"):
                m = re.match(r"attributes #(\d+) = \{ ?(.*?) ?\}$", line)
                if m:
                    self.attributes[int(m.group(1))] = m.group(2)
            elif line.startswith("target "):
                m = re.match(r'target (\w+) = "(.*)"', line)
                if m:
                    self.header[m.group(1)] = m.group(2)
            elif line.startswith("module asm"):
                self.module_asm = True
            i += 1
        self._types: dict[str, Type] = {}
        self._functions: dict[str, Function] = {}
        self._globals: dict[str, GlobalVar] = {}

    def resolve(self, name: str) -> str:
        """Follow aliases such as complete-object constructors to the defined symbol."""
        seen = set()
        while name in self.aliases and name not in seen:
            seen.add(name)
            name = self.aliases[name]
        return name

    def attribute_words(self, words: Iterable[str]) -> set[str]:
        """Function attributes, with each ``#N`` group replaced by its members."""
        out: set[str] = set()
        for w in words:
            out |= set(self.attributes.get(int(w[1:]), "").split()) if re.fullmatch(r"#\d+", w) else {w}
        return out

    def function_attributes(self, name: str) -> set[str]:
        """What the declaration or definition of a function promises about it."""
        name = self.resolve(name)
        header = self.defines[name][0] if name in self.defines else self.declares.get(name, "")
        return self.attribute_words(re.findall(r"(?<=[) ])#\d+(?=\s|$)", header))

    def named_type(self, name: str) -> Type:
        if name not in self._types:
            text = self.types_text.get(name)
            self._types[name] = ("opaque",) if text is None or text == "opaque" else Tokens(text).type()
        return self._types[name]

    def expand(self, ty: Type) -> Type:
        return self.named_type(ty[1]) if ty[0] == "named" else ty

    def linkage(self, name: str) -> str:
        """How the linker treats the function that this unit defines as ``name``.

        ``internal`` and ``strong`` ones are never replaced. For a ``weak`` one, and for a ``copy`` of an
        inline function, the program can run the body of another unit. Empty if the unit defines none.
        """
        if name in self.internal_aliases:
            return "internal"
        head = self.defines[name][0].split("@", 1)[0] if name in self.defines else self.alias_words.get(name)
        if head is None:
            return ""
        words = {*head.split()}
        if words & {"internal", "private"}:
            return "internal"
        if words & {"weak", "linkonce"}:
            return "weak"
        return "copy" if words & {"weak_odr", "linkonce_odr", "available_externally"} else "strong"

    def replaceable(self, name: str) -> bool:
        """Whether the linker can take another unit's function for the one that this unit defines as ``name``."""
        return self.linkage(name) in ("weak", "copy")

    def defines_global(self, name: str) -> bool:
        """Whether this unit has the content of a global variable or constant."""
        text = self.globals_text.get(name)
        if text is None:
            return False
        words = re.split(r"\b(?:global|constant)\b", text, maxsplit=1)[0].split()
        return not {"external", "extern_weak"}.intersection(words)

    def global_var(self, name: str) -> GlobalVar | None:
        if name in self._globals:
            return self._globals[name]
        text = self.globals_text.get(name)
        if text is None:
            return None
        dbg = re.search(r", !dbg !(\d+)", text)
        text = text[: dbg.start()] if dbg else text
        t = Tokens(text)
        thread = unnamed = False
        linkage = "external"
        while t.peek() not in ("global", "constant"):
            w = t.next()
            linkage = w if w in LINKAGE else linkage
            thread |= w == "thread_local"
            unnamed |= w == "unnamed_addr"
            if t.peek() == "(":
                t.skip_group()
        constant = t.next() == "constant"
        ty = t.type()
        init = t.value(ty) if self.defines_global(name) else None
        align = 1
        while t.accept(","):
            if t.accept("align"):
                align = int(t.next())
            else:
                t.next()
                if t.peek() == "(":
                    t.skip_group()
        g = GlobalVar(name, ty, constant, init, align, linkage, thread, int(dbg[1]) if dbg else None, unnamed)
        self._globals[name] = g
        return g

    def function(self, name: str, *, keep: bool = True) -> Function | None:
        """The parsed code of a function. ``keep=False`` saves memory when many functions are read only once."""
        name = self.resolve(name)
        if name in self._functions:
            return self._functions[name]
        lines = self.defines.get(name)
        if lines is None:
            return None
        function = self._parse_function(name, lines)
        if keep:
            self._functions[name] = function
        return function

    def _parse_function(self, name: str, lines: list[str]) -> Function:
        t = Tokens(lines[0].rstrip("{ "))
        t.expect("define")
        linkage = "external"
        while t.peek() in (
            "dso_local", "internal", "private", "linkonce_odr", "weak_odr", "linkonce", "weak",
            "available_externally", "hidden", "protected", "dllexport",
        ):  # fmt: skip
            w = t.next()
            if w not in ("dso_local", "hidden", "protected", "dllexport"):
                linkage = w
        ret_attrs = t.attributes()
        ret = t.type()
        t.next()
        t.expect("(")
        params: list[Param] = []
        vararg = False
        while not t.accept(")"):
            if t.accept("..."):
                vararg = True
                continue
            ty = t.type()
            attrs = t.attributes()
            pname = unquote(t.next()) if t.kind() == "name" else None
            params.append(Param(ty, pname, attrs))
            t.accept(",")
        dbg = None
        m = re.search(r"!dbg !(\d+)", lines[0])
        if m:
            dbg = int(m.group(1))
        blocks: list[BasicBlock] = []
        cur: BasicBlock | None = None
        i = 1
        while i < len(lines):
            line = lines[i]
            i += 1
            if not line.strip():
                continue
            lm = re.match(r'("(?:[^"\\]|\\.)*"|[-\w$.]+):', line)
            if lm and line[0] != " ":
                label = lm.group(1)
                cur = BasicBlock(unquote("%" + label), [])
                blocks.append(cur)
                continue
            if cur is None:
                # An unlabelled first block takes the next number after the unnamed parameters.
                cur = BasicBlock(str(sum(p.name is None or p.name.isdigit() for p in params)), [])
                blocks.append(cur)
            if re.match(r"\s*switch ", line):
                while "]" not in line:
                    line += " " + lines[i].strip()
                    i += 1
            while i < len(lines) and re.match(r"\s+(to label|cleanup|catch |filter )", lines[i]):
                line += " " + lines[i].strip()
                i += 1
            cur.instrs.append(parse_instruction(line))
        return Function(name, ret, params, vararg, linkage, dbg, blocks, lines, ret_attrs)

    # -- debug metadata --------------------------------------------------------

    def di(self, ref: int | None) -> dict[str, Any] | None:
        """Fields of a ``!DIxxx(...)`` node, with ``!N`` references as ints. Callers share it and must not change it."""
        text = self.meta.get(ref) if ref is not None else None
        return _node_fields(text) if text else None

    def di_list(self, ref: int | None) -> list[int | None]:
        text = self.meta.get(ref, "") if ref is not None else ""
        return list(_node_items(text)) if text.startswith("!{") else []

    @cached_property
    def _files(self) -> dict[int, str]:
        return {}

    def _file(self, ref: int | None) -> str:
        if ref is None:
            return ""
        if ref not in self._files:
            d = self.di(ref) or {}
            name, base = str(d.get("filename", "")), str(d.get("directory", ""))
            self._files[ref] = name if name.startswith("/") or not base else f"{base}/{name}"
        return self._files[ref]

    def location(self, ref: int | None) -> tuple[str, int, int] | None:
        """``(file, line, column)`` of a DILocation or DISubprogram."""
        d = self.di(ref)
        if d is None:
            return None
        node: dict[str, Any] | None = d
        for _ in range(64):
            if node is None or "file" in node:
                break
            node = self.di(node.get("scope"))
        file = self._file(node.get("file")) if node else ""
        return file, int(d.get("line", 0)), int(d.get("column", 0))


class Layout:
    """x86-64 System V data layout."""

    def __init__(self, module: Module) -> None:
        self.m = module
        self._cache: dict[Type, tuple[int, int]] = {}

    def size_align(self, ty: Type) -> tuple[int, int]:
        hit = self._cache.get(ty)
        if hit:
            return hit
        k = ty[0]
        if k == "int":
            n = (ty[1] + 7) // 8
            if n > 16 or ty[1] not in (1, 8, 16, 32, 64, 128):
                raise IRSyntaxError(f"integer width i{ty[1]}")
            res = (n, n)
        elif k == "ptr":
            res = (8, 8)
        elif k == "float":
            res = {"half": (2, 2), "bfloat": (2, 2), "float": (4, 4), "double": (8, 8)}.get(ty[1], (16, 16))
        elif k == "array":
            s, a = self.size_align(ty[2])
            res = (s * ty[1], a)
        elif k == "named":
            res = self.size_align(self.m.named_type(ty[1]))
        elif k == "struct":
            res = self._struct(ty)[1:]
        else:
            raise IRSyntaxError(f"size of type {type_text(ty)}")
        self._cache[ty] = res
        return res

    def _struct(self, ty: Type) -> tuple[list[int], int, int]:
        off, align = 0, 1
        offs = []
        for f in ty[2]:
            s, a = self.size_align(f)
            if ty[1]:
                a = 1
            off = (off + a - 1) // a * a
            offs.append(off)
            off += s
            align = max(align, a)
        return offs, (off + align - 1) // align * align, align

    def size(self, ty: Type) -> int:
        return self.size_align(ty)[0]

    def fields(self, ty: Type) -> list[int]:
        return self._struct(self.m.expand(ty))[0]

    def leaves(self, ty: Type, base: int = 0) -> list[tuple[int, Type]]:
        """Offsets and types of the scalar members of ``ty``."""
        ty = self.m.expand(ty)
        if ty[0] == "struct":
            out = []
            for off, f in zip(self.fields(ty), ty[2], strict=True):
                out += self.leaves(f, base + off)
            return out
        if ty[0] == "array":
            s = self.size(ty[2])
            return [x for i in range(ty[1]) for x in self.leaves(ty[2], base + i * s)]
        return [(base, ty)]


def type_text(ty: Type) -> str:
    k = ty[0]
    if k == "int":
        return f"i{ty[1]}"
    if k == "float":
        return str(ty[1])
    if k == "named":
        return f"%{ty[1]}"
    if k == "array":
        return f"[{ty[1]} x {type_text(ty[2])}]"
    if k == "vector":
        return f"<{ty[1]} x {type_text(ty[2])}>"
    if k == "struct":
        body = "{" + ", ".join(type_text(f) for f in ty[2]) + "}"
        return f"<{body}>" if ty[1] else body
    if k == "func":
        return f"{type_text(ty[1])} ({', '.join(type_text(a) for a in ty[2])}{', ...' if ty[3] else ''})"
    return str(k)
