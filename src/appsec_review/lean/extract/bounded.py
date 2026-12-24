"""A check of the translation with CBMC, for every input within stated bounds.

The intermediate form that ``leanprint`` prints as Lean is printed as C here, next to the C function it was
made from. CBMC reads the function's own source, runs both on the same arbitrary input and searches for an
input within the bounds for which the model reports no error and one of these holds:

* the function breaks a rule of C that CBMC checks,
* it returns something else than the model, or
* it leaves another value in a byte that the model knows.

What a passed check does not show:

* anything about the Lean text or the Lean library. This is a second reading of the intermediate form;
* that an error the model reports is a real one. Such inputs are left out;
* anything outside the bounds, or about pointers that are neither null nor lead into an object that still
  exists. CBMC does not check alignment.

A function with a statement that has no C version here is refused with the reason.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any

from appsec_review.container_runtime.executor import ContainerExecutor, ExecutionRequest, Mount
from appsec_review.lean.determination.identity import NamedValue, Tool
from appsec_review.lean.determination.model import BoundedEvidence

from .capture import CapturedUnit
from .mir import E, S, T, walk
from .translate import Translated

MODEL = Path(__file__).resolve().parent / "bounded_model.h"
TOOL = "tool-cbmc"
#: Value types that have a C type here.
TYPES = {"b": "_Bool", "p": "P", "Z": "Z", **{f"i{w}": f"uint{w}_t" for w in (8, 16, 32, 64)}}

#: ``{w}`` is the width of the result and ``{v}`` that of the first operand. Arithmetic is done with 64 bits, because
#: C computes with narrow types as ``int``.
PURE: dict[str, str] = {
    "add": "((uint{w}_t)((uint64_t){0} + (uint64_t){1}))",
    "sub": "((uint{w}_t)((uint64_t){0} - (uint64_t){1}))",
    "mul": "((uint{w}_t)((uint64_t){0} * (uint64_t){1}))",
    "and": "((uint{w}_t)({0} & {1}))",
    "or": "((uint{w}_t)({0} | {1}))",
    "xor": "((uint{w}_t)({0} ^ {1}))",
    "shl": "((uint{w}_t)((uint64_t){0} << {1}))",
    "lshr": "((uint{w}_t)({0} >> {1}))",
    "ashr": "((uint{w}_t)((int{w}_t){0} >> {1}))",
    "eq": "({0} == {1})",
    "ne": "({0} != {1})",
    "ult": "({0} < {1})",
    "ule": "({0} <= {1})",
    "slt": "((int{v}_t){0} < (int{v}_t){1})",
    "sle": "((int{v}_t){0} <= (int{v}_t){1})",
    "not": "(!{0})",
    "band": "({0} && {1})",
    "bor": "({0} || {1})",
    "isnull": "({0}.object < 0)",
    "ite": "({0} ? {1} : {2})",
    "toInt": "((Z)(int{v}_t){0})",
    "zmul": "({0} * {1})",
    "zadd": "({0} + {1})",
    "zext": "((uint{w}_t){0})",
    "sext": "((uint{w}_t)(int{w}_t)(int{v}_t){0})",
    "trunc": "((uint{w}_t){0})",
    "b2i": "((uint{w}_t){0})",
}
OPS: dict[str, str] = {
    "alloca": "m_alloca({object}, {0}, {1})",
    "loadInt": "m_load({0}, {1}, {2})",
    "storeInt": "m_store({0}, {1}, {2}, {3})",
    "ptrIndex": "m_index({0}, {1})",
    "ptrField": "m_field({0}, {1})",
    "Libc.memcpy": "m_copy({0}, {1}, {2}, {3}, {4})",
}


@dataclass(frozen=True)
class Control:
    """A model in which every use of ``rule`` is replaced with ``wrong``."""

    name: str
    rule: str
    wrong: str


#: The first of them accept what the model has to report, and those would hide a defect.
CONTROLS = (
    Control("a load that is not allowed gives zero", "loadInt", "(m_refused({1}, {0}, {2}) ? 0 : m_load({0}, {1}, {2}))"),
    Control("a byte without a value reads as some value", "loadInt", "m_load_unset({0}, {1}, {2})"),
    Control("a store that is not allowed does nothing", "storeInt",
            "if (!m_refused({1}, {0}, {3})) m_store({0}, {1}, {2}, {3})"),
    Control("a copy that is not allowed does nothing", "Libc.memcpy",
            "if (!m_copy_refused({0}, {1}, {2}, {3}, {4})) m_copy({0}, {1}, {2}, {3}, {4})"),
    Control("a copy may leave its array member", "Libc.memcpy", "m_copy({0}, {1}, {2}, -1, -1)"),
    Control("a loaded value is off by one", "loadInt", "(m_load({0}, {1}, {2}) + 1)"),
    Control("a stored value is off by one", "storeInt", "m_store({0}, {1}, (uint64_t)({2}) + 1, {3})"),
    Control("a store is dropped", "storeInt", "(void)0"),
    Control("a copy is one byte short", "Libc.memcpy", "m_copy({0}, {1}, {2} ? {2} - 1 : 0, {3}, {4})"),
    Control("an element address is one byte off", "ptrIndex", "m_index({0}, {1} + 1)"),
    Control("a member address is one byte off", "ptrField", "m_field({0}, {1} + 1)"),
    Control("a comparison allows equality", "ult", PURE["ule"]),
    Control("a comparison excludes equality", "ule", PURE["ult"]),
    Control("a signed comparison allows equality", "slt", PURE["sle"]),
    Control("a signed comparison excludes equality", "sle", PURE["slt"]),
    Control("equality is negated", "eq", PURE["ne"]),
    Control("inequality is negated", "ne", PURE["eq"]),
    Control("a null check is negated", "isnull", "({0}.object >= 0)"),
    Control("addition subtracts", "add", PURE["sub"]),
    Control("subtraction adds", "sub", PURE["add"]),
    Control("multiplication adds", "mul", PURE["add"]),
    Control("a shift of a signed value fills with zeros", "ashr", PURE["lshr"]),
    Control("a shift of an unsigned value copies the sign", "lshr", PURE["ashr"]),
    Control("a shift to the left goes to the right", "shl", PURE["lshr"]),
    Control("sign extension fills with zeros", "sext", PURE["zext"]),
    Control("zero extension copies the sign", "zext", PURE["sext"]),
    Control("a choice takes the other value", "ite", "({0} ? {2} : {1})"),
)


class NotCovered(Exception):
    """This check cannot be made for a function. The text says why."""


class CheckFailed(Exception):
    """CBMC did not run, or its output is not a result."""


class Stopped(Exception):
    """CBMC used up its time or memory. ``output`` is what it printed until then."""

    def __init__(self, reason: str, output: bytes, image_digest: str) -> None:
        super().__init__(reason)
        self.output, self.image_digest = output, image_digest


@dataclass(frozen=True)
class BoundedCheck:
    """``unreached`` are the ends of a path for which CBMC found no input within the bounds that gets there without an
    error, so nothing was checked there. ``controls`` says for each wrong model whether CBMC found the difference.
    ``stopped`` names each run that used up its time or memory. If one of them compares the function with the right
    model, the evidence leaves open whether they agree, and the ends and the wrong models are not looked at."""

    symbol: str
    evidence: BoundedEvidence
    differences: tuple[str, ...]
    ways: int
    unreached: tuple[str, ...]
    controls: tuple[tuple[str, bool], ...]
    stopped: tuple[str, ...] = ()


# -- the model in C


class _Printer:
    def __init__(self, translated: Translated, wrong: Control | None = None) -> None:
        self.f = translated.program
        self.wrong = wrong
        self.names: dict[str, tuple[str, str]] = {}
        self.used: set[str] = set()
        self.ways: list[str] = []
        self.pointers = [name for name, ty in self.f.params if ty == "p"]
        self.locals = 0
        self.sizes: list[int] = []

    def variable(self, name: str, ty: Any) -> str:
        c_type = self.type(ty)
        found = self.names.setdefault(name, (f"v{len(self.names)}_{re.sub(r'[^0-9A-Za-z_]', '_', name)}", c_type))
        if found[1] != c_type:
            raise NotCovered(f"{name} has two types")
        return found[0]

    @staticmethod
    def type(ty: Any) -> str:
        if not isinstance(ty, str) or ty not in TYPES:
            raise NotCovered(f"a value of type {ty}")
        return TYPES[ty]

    def rule(self, table: Mapping[str, str], op: str) -> str:
        if op not in table:
            raise NotCovered(f"the statement or operation {op}")
        self.used.add(op)
        return self.wrong.wrong if self.wrong and self.wrong.rule == op else table[op]

    def expr(self, e: E) -> str:
        if e.op == "var":
            if e.data not in self.names:
                raise NotCovered(f"{e.data} has no value here")
            return self.names[e.data][0]
        if e.op == "const" and e.ty == "Z":
            if abs(e.data) >= 1 << 63:
                raise NotCovered(f"the number {e.data}")
            return f"((Z){e.data}ll)"
        if e.op == "const":
            return f"(({self.type(e.ty)}){e.data}ull)"
        if e.op == "null":
            return "((P){-1, 0})"
        if e.op == "nat":
            return f"{e.data}ull"
        if e.op == "limit":
            return "((Z)-1)"
        if e.op == "onat":
            return "((Z)-1)" if e.data is None else f"((Z){e.data}ll)"
        op = f"b{e.op}" if e.op in ("and", "or") and e.ty == "b" else e.op
        first = e.args[0].ty if e.args else None
        if (op in ("zext", "sext", "trunc", "toInt", "slt", "sle") and first == "b") or (op == "xor" and e.ty == "b"):
            raise NotCovered(f"{op} of a truth value")
        text = self.rule(PURE, op)
        for ty in (e.ty, first):
            self.type(ty)
        return text.format(*(self.expr(a) for a in e.args), w=e.ty[1:], v=first[1:])

    def statement(self, s: S) -> str:
        if s.op == "ub":
            return "m_bad = 1;"
        if s.op == "let":
            value = self.expr(s.args[0])
        else:
            text = self.rule(OPS, s.op)
            obj = len(self.pointers) + self.locals
            if s.op == "alloca":
                self.locals += 1
                self.sizes.append(s.args[0].data)
            value = text.format(*(self.expr(a) for a in s.args), object=obj)
        if not s.dst:
            return value + ";"
        target = self.variable(s.dst, s.ty)
        return f"{target} = {value};" if s.op != "loadInt" else f"{target} = (uint{s.ty[1:]}_t){value};"

    def end(self, what: str) -> str:
        self.ways.append(what)
        return f"m_way[{len(self.ways) - 1}] = 1;"

    def tree(self, t: T, pad: str, out: list[str], here: str, when: str = "") -> None:
        """``when`` is the last condition on the way to ``t``."""
        for s in t.stmts:
            if s.op == "alloca" and here:
                raise NotCovered("a local variable that is made after the start of the function")
            out.append(pad + self.statement(s))
            if s.op != "let":
                out.append(f"{pad}if (m_bad) goto out;")
        kind = t.term[0]
        if kind == "ret":
            value = f" result = {self.expr(t.term[1])};" if t.term[1] is not None else ""
            out.append(f"{pad}{self.end(f'{here}return{when}')}{value} goto out;")
        elif kind in ("jump", "back"):
            label, values = t.term[1], t.term[2]
            joint = self.f.joints[label]
            params = [self.variable(n, ty) for n, ty in joint.params]
            taken = [f"{TYPES[ty]} t{k} = {self.expr(v)};" for k, ((_, ty), v) in enumerate(zip(joint.params, values, strict=True))]
            given = [f"{p} = t{k};" for k, p in enumerate(params)]
            mark = self.end(f"{here}{'again to' if kind == 'back' else 'on to'} {label}{when}")
            out.append(f"{pad}{{ {' '.join([mark, *taken, *given])} goto {self.label(label)}; }}")
        elif kind == "tail" and t.term[1].op == "ub":
            out.append(f"{pad}m_bad = 1; goto out;")
        elif kind == "if":
            condition = self.expr(t.term[1])
            shown = re.sub(r"\(u?int\d+_t\)|\bv\d+_|(?<=\d)u?ll\b", "", condition)
            shown = re.sub(r"\((\w+)\)", r"\1", shown)
            out.append(f"{pad}if ({condition}) {{")
            self.tree(t.term[2], pad + "  ", out, here, f" if {shown}")
            out.append(f"{pad}}} else {{")
            self.tree(t.term[3], pad + "  ", out, here, f" if not {shown}")
            out.append(f"{pad}}}")
        else:
            raise NotCovered(f"a block that ends with {kind}" + (f" {t.term[1].op}" if kind == "tail" else ""))

    def label(self, name: str) -> str:
        return f"at_{list(self.f.joints).index(name)}"

    def print(self) -> str:
        params = [(self.variable(n, ty), TYPES[ty]) for n, ty in self.f.params]
        result = self.f.ret
        if result != "u" and self.type(result) in ("P", "Z"):
            raise NotCovered("a function that returns a pointer")
        for t in (self.f.entry, *(j.body for j in self.f.joints.values())):
            for x in walk(t):
                for s in x.stmts:
                    if s.dst:
                        self.variable(s.dst, s.ty)
        for joint in self.f.joints.values():
            for n, ty in joint.params:
                self.variable(n, ty)
        body: list[str] = []
        self.tree(self.f.entry, "  ", body, "")
        for name, joint in self.f.joints.items():
            body.append(f"{self.label(name)}: ; /* {re.sub(r'[*/]', '_', name)} */")
            self.tree(joint.body, "  ", body, f"{name}: ")
        own = {n for n, _ in params}
        made = [f"  {ty} {n};" for n, ty in self.names.values() if n not in own]
        c_type = "void" if result == "u" else TYPES[result]
        head = f"static {c_type} model({', '.join(f'{ty} {n}' for n, ty in params) or 'void'}) {{"
        keep = [] if result == "u" else [f"  {c_type} result = 0;"]
        return "\n".join([head, *keep, *made, *body, "out:", "  return" + ("" if result == "u" else " result") + ";", "}"])


def arrangements(pointers: int) -> list[tuple[int, ...]]:
    """The object that each pointer parameter leads into, or -1 for null, in every way that differs.

    Objects are numbered in the order of the parameters. Another numbering is the same case with other names."""
    found: list[tuple[int, ...]] = [()]
    for _ in range(pointers):
        found = [(*a, o) for a in found for o in range(max(a, default=-1) + 1, -2, -1)]
    return found


def program(translated: Translated, source: str, size: int, wrong: Control | None = None) -> tuple[str, _Printer]:
    """A C file with the function's own source, its model and the comparison. ``source`` is the path to include.

    ``OBJECT_0`` and so on say which object each pointer parameter leads into. CBMC decides one such case at a time
    far sooner than all of them together."""
    printer = _Printer(translated, wrong)
    model = printer.print()
    pointers = len(printer.pointers)
    if any(n > size for n in printer.sizes):
        raise NotCovered(f"a local variable of {max(printer.sizes)} bytes, with a bound of {size}")
    f = translated.program
    given, passed = [], []
    where = 0
    for name, ty in f.params:
        v = f"a_{printer.names[name][0]}"
        if ty == "p":
            given += [f"  const int {v}_o = OBJECT_{where}; size_t {v}_at;",
                      f"  __CPROVER_assume({v}_o < 0 || {v}_at <= m_size[{v}_o]);",
                      f"  P {v} = {{{v}_o, {v}_o < 0 ? 0 : (Z){v}_at}};"]
            passed.append(f"({v}_o < 0 ? (void *)0 : (void *)(real[{v}_o] + {v}_at))")
            where += 1
        else:
            given.append(f"  {TYPES[ty]} {v};")
            passed.append(v)
    values = ", ".join(f"a_{printer.names[name][0]}" for name, _ in f.params)
    call = f"{f.symbol}({', '.join(passed)})"
    result = "" if f.ret == "u" else TYPES[f.ret]
    objects = [
        f"  unsigned char *real[{max(pointers, 1)}];",
        f"  for (int o = 0; o < {pointers}; o++) {{",
        "    size_t size; unsigned align;",
        f"    __CPROVER_assume(size <= {size} && align <= 4);",
        "    m_size[o] = size; m_align[o] = 1ull << align; m_live[o] = 1;",
        "    /* The object is at the start or at the end of this memory, so an access on either side of it is found. */",
        "    unsigned char *memory = malloc(MAX); _Bool last;",
        "    __CPROVER_assume(memory != (void *)0);",
        "    real[o] = last ? memory + (MAX - size) : memory;",
        "    for (size_t k = 0; k < MAX; k++) {",
        "      _Bool set; unsigned char other; /* What the function reads from a byte without a value is not known. */",
        "      if (k < size) { m_data[o][k] = set ? real[o][k] : other; m_set[o][k] = set; }",
        "    }",
        "  }",
    ]
    text = [
        f'#include "{source}"',
        f"#define OBJECTS {max(pointers + printer.locals, 1)}",
        f"#define MAX {size}",
        f"#define WAYS {max(len(printer.ways), 1)}",
        MODEL.read_text(),
        model,
        "void check(void) {",
        *objects,
        *given,
        f"  {result + ' expected = ' if result else ''}model({values});",
        "  __CPROVER_assume(!m_bad);",
        "#ifdef WAYS_ONLY",
        *(f'  __CPROVER_assert(!m_way[{k}], "way {k}");' for k in range(len(printer.ways))),
        "#else",
        "  __CPROVER_assume(!m_onto_itself);",
        f"  {result + f' actual = ({result})' if result else ''}{call};",
        *(['  __CPROVER_assert(actual == expected, "the result is that of the model");'] if result else []),
        *(["  int o; size_t k; /* any byte of any object */",
           f"  __CPROVER_assume(o >= 0 && o < {pointers} && k < m_size[o] && m_set[o][k]);",
           '  __CPROVER_assert(real[o][k] == m_data[o][k], "the memory is that of the model");'] if pointers else []),
        "#endif",
        "}",
        "",
    ]
    return "\n".join(text), printer


# -- running it

KEPT_WITH_VALUE = ("-isystem", "-iquote", "-idirafter", "-include", "-I", "-D", "-U")
NO_EFFECT = re.compile(r"-g[\w-]*|-W(?![pal],)[\w=+-]*|-w|-pedantic|-O0|-fPIC|-fpic|-fPIE|-fpie|-pipe")


def compile_options(unit: CapturedUnit) -> tuple[list[str], str]:
    """The options of the build that CBMC's C compiler needs too, and the path of the source file."""
    if "++" in PurePosixPath(unit.argv[0]).name:
        raise NotCovered("C++, which CBMC does not read well enough")
    out: list[str] = []
    sources: list[str] = []
    args = iter(unit.argv[1:])
    for a in args:
        option = next((o for o in KEPT_WITH_VALUE if a.startswith(o)), None)
        if option:
            value = a[len(option):] or next(args, "")
            if option not in ("-D", "-U") and not value.startswith("/"):
                value = str(PurePosixPath(unit.cwd) / value)
            out += [option, value]
        elif a.startswith("-std="):
            out.append(a)
        elif not a.startswith("-"):
            sources.append(a if a.startswith("/") else str(PurePosixPath(unit.cwd) / a))
        elif not NO_EFFECT.fullmatch(a):
            raise NotCovered(f"the option {a} of the build")
    if len(sources) != 1 or not sources[0].endswith(".c"):
        raise NotCovered("a command that does not compile one C file")
    return out, sources[0]


@dataclass(frozen=True)
class _Run:
    """``failed`` holds the name, the text and the function of each property that does not hold."""

    complete: bool
    failed: tuple[tuple[str, str, str], ...]
    undecided: bool
    log_sha256: str
    tool: Tool
    stopped: str = ""


@dataclass
class BoundedChecker:
    """Checks functions of one captured build."""

    executor: ContainerExecutor
    source_root: Path
    work: Path
    mounts: Mapping[str, str] | None = None
    memory: str | None = None

    def _execute(self, folder: Path, argv: tuple[str, ...]) -> tuple[bytes, str]:
        done = self.executor.execute(ExecutionRequest(
            tool_id=TOOL, argv=argv, target_root=self.source_root, scratch_root=folder,
            extra_mounts=tuple(Mount(Path(h), t, True) for h, t in (self.mounts or {}).items()),
            working_directory="/scratch", accepted_exit_codes=frozenset({0, 10}),
            **({"memory": self.memory, "memory_swap": self.memory} if self.memory else {})))
        output = (self.executor.run_root / done.stdout_path).read_bytes()
        if done.terminal_status in ("TIMEOUT", "OOM"):
            raise Stopped(done.terminal_status, output, done.image_digest)
        if done.exit_code not in (0, 10) or done.timed_out or done.stdout_truncated:
            raise CheckFailed(f"{argv[0]}: {done.terminal_status} (exit {done.exit_code})\n{output[-2000:].decode(errors='replace')}")
        return output, done.image_digest

    def _run(self, name: str, text: str, options: list[str], size: int, places: tuple[int, ...]) -> _Run:
        folder = self.work / name / "_".join("null" if o < 0 else str(o) for o in places)
        folder.mkdir(parents=True, exist_ok=True)
        (folder / "check.c").write_text(text)
        objects = [f"-DOBJECT_{k}={o}" for k, o in enumerate(places)]
        self._execute(folder, ("/usr/bin/goto-cc", *options, *objects, "-o", "/scratch/check.goto", "/scratch/check.c"))
        argv = ("/usr/bin/cbmc", "/scratch/check.goto", "--function", "check", "--unwind", str(rounds(size) + 1),
                "--pointer-overflow-check", "--sat-solver", "cadical", "--json-ui")
        try:
            return read_output(*self._execute(folder, argv))
        except Stopped as stop:
            reason = {"TIMEOUT": "time", "OOM": "memory"}[str(stop)]
            return stopped_run(stop.output, stop.image_digest, f"{folder.relative_to(self.work)}: not enough {reason}")

    def check(
        self, unit: CapturedUnit, translated: Translated, size: int, controls: tuple[Control, ...] = CONTROLS,
    ) -> BoundedCheck:
        """``size`` is that of the largest object, in bytes. Raises ``NotCovered`` for a function that cannot be
        checked this way."""
        options, source = compile_options(unit)
        text, printer = program(translated, source, size)
        symbol = translated.program.symbol
        cases = arrangements(len(printer.pointers))
        runs = [self._run(f"{symbol}/check", text, options, size, places) for places in cases]
        failed = tuple(dict.fromkeys(f for run in runs for f in run.failed))
        decided = not any(run.stopped for run in runs)
        others = [self._run(f"{symbol}/ways", text, [*options, "-DWAYS_ONLY"], size, places) for places in cases if decided]
        reached = {found for run in others for _, found, _ in run.failed}
        caught = []
        for k, control in enumerate(c for c in controls if decided and c.rule in printer.used):
            wrong = program(translated, source, size, control)[0]
            found = False
            for places in cases:
                others.append(self._run(f"{symbol}/wrong{k}", wrong, options, size, places))
                found = any(is_difference(p, f) for p, _, f in others[-1].failed)
                if found:
                    break
            caught.append((control.name, found))
        bounds = [
            NamedValue("size of an object", f"at most {size} bytes"),
            NamedValue("rounds of a loop", f"at most {rounds(size)}"),
            NamedValue("inputs", "those for which the model reports no error"),
        ]
        if {"loadInt", "storeInt"} & printer.used:
            bounds.append(NamedValue("alignment", "not compared. The model reports a misaligned access, CBMC does not"))
        if printer.pointers:
            bounds.append(NamedValue("pointers", f"null, or into one of {len(printer.pointers)} objects that exist "
                                     "during the call, or just past it"))
        if "Libc.memcpy" in printer.used:
            bounds.append(NamedValue("copies onto themselves", "left out. The model allows a copy to where the bytes "
                                     "already are, as LLVM does, and the C standard does not"))
        different = any(".unwind." not in p for p, _, _ in failed)
        log = hashlib.sha256("".join(f"{run.log_sha256}\n" for run in runs).encode()).hexdigest()
        return BoundedCheck(
            symbol,
            BoundedEvidence(
                runs[0].tool, tuple(bounds), all(run.complete for run in runs),
                False if different else None if any(run.undecided for run in runs) else True, log),
            tuple(f"{p}: {text}" for p, text, _ in failed),
            len(printer.ways),
            tuple(w for k, w in enumerate(printer.ways) if f"way {k}" not in reached),
            tuple(caught),
            tuple(run.stopped for run in (*runs, *others) if run.stopped),
        )


def rounds(size: int) -> int:
    """How often a loop may run. A loop over the bytes of an object may read one more, and one round tests the end.
    The model's own loops over the bytes of a number run 8 times."""
    return max(size, 8) + 1


def is_difference(property_id: str, function: str) -> bool:
    """Whether a failed property is about the function or the comparison, and not about the C text of the model."""
    return ".unwind." not in property_id and function != "model" and not function.startswith("m_")


def stopped_run(output: bytes, image_digest: str, reason: str) -> _Run:
    version = re.search(rb'"program": "CBMC (\S+)', output)
    if version is None:
        raise CheckFailed(f"{reason}, before CBMC started")
    return _Run(False, (), True, hashlib.sha256(output).hexdigest(),
                Tool("cbmc", version[1].decode(), image_digest.removeprefix("sha256:")), reason)


def read_output(output: bytes, image_digest: str) -> _Run:
    try:
        rows = json.loads(output)
        properties = [p for row in rows if "result" in row for p in row["result"]]
        version = next(row["program"] for row in rows if "program" in row).removeprefix("CBMC ").split(" ")[0]
        ends = [row["cProverStatus"] for row in rows if "cProverStatus" in row]
        states = {p["property"]: p["status"] for p in properties}
    except (ValueError, KeyError, TypeError, StopIteration) as error:
        raise CheckFailed("the output of CBMC is not a result") from error
    if len(ends) != 1 or ends[0] not in ("success", "failure") or not properties or len(states) != len(properties):
        raise CheckFailed(f"CBMC gave no result: {ends}")
    failed = [p for p in properties if p["status"] == "FAILURE"]
    if set(states.values()) - {"SUCCESS", "FAILURE", "UNKNOWN", "NOT_CHECKED"} or (ends[0] == "success") != all(
            s == "SUCCESS" for s in states.values()):
        raise CheckFailed("the results of CBMC contradict each other")
    loops = any(".unwind." in p["property"] for p in failed)
    other = [p for p in failed if ".unwind." not in p["property"]]
    return _Run(
        complete=not loops and set(states.values()) <= {"SUCCESS", "FAILURE"},
        failed=tuple((p["property"], p.get("description", ""), (p.get("sourceLocation") or {}).get("function", "")) for p in failed),
        undecided=not other and ends[0] != "success",
        log_sha256=hashlib.sha256(output).hexdigest(),
        tool=Tool("cbmc", version, image_digest.removeprefix("sha256:")),
    )
