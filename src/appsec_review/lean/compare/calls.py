"""Generate the C++ and Lean code that calls a function under test with case arguments."""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from types import MappingProxyType

from appsec_review.lean.extract.held import Registers
from appsec_review.lean.extract.leanprint import LeanModule
from appsec_review.lean.extract.llir import Function, Layout, Type
from appsec_review.lean.extract.translate import Translated

from . import floats
from .inputs import NoGenerator

REGISTER_ARGUMENTS = 6
#: Types that fill a returned register. Two values share none if one of them does, also in a plain structure.
WHOLE = (("ptr",), ("int", 64), ("float", "double"))

#: Loop iterations that a wrong model gets on a case which the right model finishes within as many.
#: A wrong model often never ends. With the ordinary limit it would fill Lean's stack or use up the time,
#: which ends the run of every function in the file.
SHORT_FUEL = 500


@dataclass(frozen=True)
class Entry:
    """One callable row of the dispatch tables, in case-file order."""

    translated: Translated
    module: LeanModule
    fuel: int
    #: The right model, when ``module`` is a deliberately wrong one.
    right: LeanModule | None = None
    registers: Registers = Registers()


def c_type(ty: Type, signed: bool) -> str:
    if ty == ("ptr",):
        return "void *"
    if ty in floats.TYPES:
        return floats.TYPES[ty][0]
    if ty[0] == "int" and ty[1] in (1, 8, 16, 32, 64):
        return "bool" if ty[1] == 1 else f"{'' if signed else 'u'}int{ty[1]}_t"
    raise NoGenerator(f"argument or result of type {ty[0]}")


def member(ty: Type) -> str:
    """The member of ``LxValue`` that holds a value of this type, and its letter in the result."""
    return "p" if ty == ("ptr",) else floats.TYPES[ty][2] if ty in floats.TYPES else "i"


def results(ret: Type, module_expand: Callable[[Type], Type]) -> list[Type]:
    """The register pieces of a return type."""
    ty = module_expand(ret)
    if ty == ("void",):
        return []
    if ty[0] == "struct":
        pieces = [module_expand(t) for t in ty[2]]
        if not 1 <= len(pieces) <= 2 or all(p not in WHOLE for p in pieces):
            raise NoGenerator("result is returned in registers that a plain structure would not use")
        return pieces
    return [ty]


def linked(symbol: str) -> str:
    """The name that the native programs have for a symbol of the compared unit. Their own ``main`` is the harness."""
    return "lx_target_main_0" if symbol == "main" else symbol


def native_shim(n: int, fn: Function, layout: Layout, registers: Registers = Registers()) -> tuple[str, str]:
    """C++ text of shim ``n`` and its table row.

    A register that holds a structure is passed as a structure. Clang promises that a plain integer has
    a value, so the memory build would no longer know which bytes were never set."""
    expand = layout.m.expand
    params, args, before = [], [], []
    integer_registers = 0
    for i, p in enumerate(fn.params):
        ty = expand(p.ty)
        if "byval" in p.attrs:
            size, align = layout.size(p.attrs["byval"]), p.attrs.get("align", 8)
            if size <= 16:
                raise NoGenerator("small structure passed in memory")
            params.append(f"struct Lx{n}_{i}")
            args.append(f"*static_cast<Lx{n}_{i} *>(a[{i}].p)")
            continue
        integer_registers += ty not in floats.TYPES
        if p.name and ".coerce" in p.name and integer_registers > REGISTER_ARGUMENTS:
            raise NoGenerator("structure passed partly on the stack")
        if spec := registers.params[i] if registers.params else None:
            params.append(f"LxHeld{spec.size}")
            args.append(f"h{i}")
            before.append(f"  LxHeld{spec.size} h{i};\n  __builtin_memcpy(&h{i}, &a[{i}], {spec.size});")
            continue
        c = c_type(ty, "signext" in p.attrs)
        params.append(c)
        args.append(f"a[{i}].{member(ty)}" if member(ty) != "i" else f"(a[{i}].i & 1) != 0" if c == "bool" else f"{c}(a[{i}].i)")
    out = results(fn.ret, expand)
    lines = [
        f"struct alignas({p.attrs.get('align', 8)}) Lx{n}_{i} {{ char bytes[{layout.size(p.attrs['byval'])}]; }};"
        for i, p in enumerate(fn.params)
        if "byval" in p.attrs
    ]
    if len(out) == 2:
        fields = " ".join(f"{c_type(t, False)} v{k};" for k, t in enumerate(out))
        lines.append(f"struct LxR{n} {{ {fields} }};")
        ret = f"LxR{n}"
    elif registers.result:
        ret = f"LxHeld{registers.result.size}"
    else:
        ret = c_type(out[0], False) if out else "void"
    symbol = fn.name.replace("\\", "\\\\").replace('"', '\\"')
    lines.append(f'extern "C" __attribute__((weak)) {ret} lx_t{n}({", ".join(params) or "void"}) __asm__("{linked(symbol)}");')
    lines.append(f"static void lx_c{n}(const LxValue *a, LxValue *r) {{")
    lines.append(f'  if (!&lx_t{n}) lx_bad("the native build has no code for this function");')
    lines += before
    call = f"lx_t{n}({', '.join(args)})"
    if not out:
        lines.append(f"  {call};")
    elif registers.result:
        lines.append(f"  {ret} v = {call};\n  __builtin_memcpy(&r[0], &v, sizeof v);")
    elif len(out) == 1:
        lines.append(f"  r[0].{member(out[0])} = {call};")
    else:
        lines.append(f"  LxR{n} v = {call};")
        lines += [f"  r[{k}].{member(t)} = v.v{k};" for k, t in enumerate(out)]
    lines.append("}")
    shape = str(registers.result.size) if registers.result else "".join(map(member, out))
    return "\n".join(lines), f'{{"{symbol}", lx_c{n}, "{shape}"}}'


def native_shims(entries: Sequence[tuple[Function, Layout] | tuple[Function, Layout, Registers]]) -> str:
    """A C++ file with one call per function. It is compiled apart from the harness and sees no definition
    of any of them, so each call reaches the target's own code."""
    texts, rows = ['#include "native_case.h"'], []
    for n, entry in enumerate(entries):
        text, row = native_shim(n, *entry)
        texts.append(text)
        rows.append(row)
    table = ["const LxFunction lx_functions[] = {", ",\n".join(rows), "};"]
    return "\n".join([*texts, *table, f"const int lx_function_count = {len(rows)};", ""])


def native_symbols(names: Mapping[str, str], wrapped: Mapping[str, int] = MappingProxyType({})) -> str:
    """C++ text of the table with the address of each symbol, by the name a model prints for it.

    A symbol that the native build lacks has address 0. The target only sees the wrapper of a function that
    has one."""
    lines, rows = [], []
    for n, (name, symbol) in enumerate(sorted(names.items())):
        if symbol in wrapped:
            rows.append(f'{{"{name}", reinterpret_cast<const void *>(&lx_out_{wrapped[symbol]})}}')
            continue
        lines.append(f'extern "C" __attribute__((weak)) const char lx_s{n}[] __asm__("{linked(symbol)}");')
        rows.append(f'{{"{name}", lx_s{n}}}')
    return "\n".join([*lines, "const LxSymbol lx_symbols[] = {", ",\n".join([*rows, "{nullptr, nullptr}"]), "};", ""])


def lean_driver(
    entries: Sequence[Entry], imports: Sequence[str], limit: int, described: Sequence[str] = (),
    choosing: Sequence[Sequence[int]] | None = None,
) -> str:
    """A Lean program that runs every entry on the cases of a file. ``described`` names the modules with
    descriptions of functions outside the models. It checks their calls against them. With ``choosing``, the
    numbers that each entry compares with, it makes up the answers of these functions and writes only those."""
    used = [*sorted(set(imports)), *described]
    out = [f"import CxxModel.{'Answers' if choosing is None else 'Choose'}", *(f"import {m}" for m in used), "", "open CxxModel", ""]
    def open_calls(m: LeanModule | None) -> bool:
        return m is not None and m.needs_ext

    # Lean refuses a name that nothing uses.
    ext = "ext" if any(open_calls(e.module) or open_calls(e.right) for e in entries) else "_"
    out.append(f"def table ({ext} : Ext) : Nat → List Val → M (List Val)")
    for n, e in enumerate(entries):
        names, args = [], []
        for i, (_, ty) in enumerate(e.translated.program.params):
            if ty == "p":
                names.append(f".ptr x{i}")
                args.append(f"x{i}")
            elif ty[0] == "f":
                names.append(f".fp {ty[1:]} x{i}")
                args.append(f"x{i}")
            elif spec := e.registers.params[i] if ty[0] == "h" else None:
                names.append(f".held x{i}")
                args.append(f"(Held.ofBytes {spec.size} [{', '.join(map(str, spec.ranges))}] x{i})")
            else:
                names.append(f".int _ x{i}")
                args.append(f"(BitVec.getLsbD x{i} 0)" if ty == "b" else f"(BitVec.setWidth {ty[1:]} x{i})")
        right = e.right if e.right and e.right.needs_fuel and e.module.needs_fuel else None
        head = f"{e.module.name}.run" + " ext" * e.module.needs_ext
        head += f" {'limit' if right else e.fuel}" * e.module.needs_fuel
        ret = e.translated.program.ret
        parts = ret if isinstance(ret, tuple) else () if ret == "u" else (ret,)
        shown = []
        for k, ty in enumerate(parts):
            v = "r" if len(parts) == 1 else f"r.{k + 1}"
            if ty[0] == "h":
                shown.append(f".held {v}.bytes.toList")
                continue
            shown.append(f".ptr {v}" if ty == "p" else f".fp {ty[1:]} {v}" if ty[0] == "f" else f".int 1 (b2i 1 {v})" if ty == "b" else f".int {ty[1:]} {v}")
        body = [f"    let {'r' if parts else '_'} ← {' '.join([head, *args])}", f"    pure [{', '.join(shown)}]"]
        if right:
            known = " ".join([f"{right.name}.run" + " ext" * right.needs_ext, str(SHORT_FUEL), *args])
            out.append(f"  | {n}, [{', '.join(names)}] => fun m =>")
            out.append(f"    let limit := (match {known} m with | .outOfFuel => {e.fuel} | _ => {SHORT_FUEL});")
            out += ["    (do", *(f"  {x}" for x in body)]
            out[-1] += " : M (List Val)) m"
        else:
            out += [f"  | {n}, [{', '.join(names)}] => do", *body]
    out.append('  | _, _ => M.stuck "case does not fit the function" default')
    out += ["", "def constants : List (String × Block) :="]
    out.append("  " + (" ++ ".join(f"{m}.globals" for m in sorted(set(imports))) or "[]"))
    kind, name, start, more = "Answers.Description", "description", "Answers.main", ""
    if choosing is not None:
        kind, name, start, more = "Choose.Rule", "rule", "Choose.main", " compared"
        out += ["", "def compared : Nat → List Int"]
        out += [f"  | {n} => [{', '.join(map(str, numbers))}]" for n, numbers in enumerate(choosing) if numbers]
        out.append("  | _ => []")
    out += ["", f"def described : List {kind} :="]
    out.append(f"  [{', '.join(f'{m}.{name}' for m in described)}]")
    out += ["", "def main (args : List String) : IO UInt32 :="]
    out += [f"  {start} table described constants {limit}{more} args", ""]
    return "\n".join(out)
