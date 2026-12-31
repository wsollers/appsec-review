"""Source types of compiled parameters, read from debug information."""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from .llir import Function, Layout, Module, Param, type_text

DECLARE = re.compile(r"@llvm\.dbg\.declare\(metadata ptr %(\"[^\"]*\"|[-\w.$]+), metadata !(\d+), metadata (!DIExpression\([^)]*\))")
WRAPPERS = {"DW_TAG_typedef", "DW_TAG_const_type", "DW_TAG_volatile_type", "DW_TAG_restrict_type", "DW_TAG_atomic_type"}


class NoTypeInfo(Exception):
    """A type has no debug information, or none that a caller can use."""


@dataclass(frozen=True)
class Parameter:
    """An LLVM parameter with the source type it carries.

    ``role`` is ``value``, ``object`` (address of an object of ``type``), ``result`` (space for a
    returned object) or ``part`` (register-sized piece of an object, at byte ``offset``).
    """

    llvm: Param
    role: str
    name: str
    type: int | None
    size: int = 0
    offset: int = 0
    private: bool = False


def parameters(module: Module, layout: Layout, fn: Function) -> list[Parameter]:
    declared: dict[str, tuple[dict[str, Any], str]] = {}
    for line in fn.lines:
        m = DECLARE.search(line)
        if m:
            var = module.di(int(m.group(2))) or {}
            if var.get("arg"):
                declared.setdefault(m.group(1).strip('"'), (var, m.group(3)))
    sub = module.di(fn.dbg) or {}
    types = module.di_list((module.di(sub.get("type")) or {}).get("types"))[1:]
    is_constructor = bool(sub.get("name")) and sub.get("name") == class_name(module, sub)
    out: list[Parameter] = []
    for i, p in enumerate(fn.params):
        name = p.name or ""
        if "sret" in p.attrs:
            out.append(Parameter(p, "result", "result", None, layout.size(p.attrs["sret"])))
            continue
        base, _, part = name.partition(".coerce")
        if part or name.endswith(".coerce"):
            if base not in declared:
                raise NoTypeInfo(f"parameter {name} has no debug type")
            index = int(part or 0)
            offset = 0
            if index:
                prev = out[-1]
                offset = max(8, prev.offset + layout.size(prev.llvm.ty))
            out.append(Parameter(p, "part", base, declared[base][0].get("type"), offset=offset))
            continue
        for key, role in ((name + ".addr", "value"), (name, "object"), (name + ".indirect_addr", "object")):
            if key in declared:
                var = declared[key][0]
                ty = var.get("type")
                if role == "value" and name == "this" and is_constructor:
                    size = sizeof(module, pointee(module, ty))
                    out.append(Parameter(p, "result", "this", None, size))
                else:
                    out.append(Parameter(p, role, name, ty, private="byval" in p.attrs))
                break
        else:
            shift = len(fn.params) - len(types)
            if not 0 <= i - shift < len(types) or any(x.role == "part" for x in out):
                raise NoTypeInfo(f"parameter {i} has no debug type")
            out.append(Parameter(p, "value", name, types[i - shift]))
    return out


def class_name(module: Module, sub: dict[str, Any]) -> str | None:
    spec = module.di(sub.get("specification")) or sub
    scope = module.di(spec.get("scope")) or {}
    name = scope.get("name")
    return str(name).split("<")[0] if scope.get("tag_") == "DICompositeType" and name else None


def strip(module: Module, ref: int | None) -> tuple[int | None, dict[str, Any] | None]:
    for _ in range(64):
        d = module.di(ref)
        if d is None or d["tag_"] != "DIDerivedType" or d.get("tag") not in WRAPPERS:
            return ref, d
        ref = d.get("baseType")
    raise NoTypeInfo("type nesting is too deep")


def pointee(module: Module, ref: int | None) -> int | None:
    _, d = strip(module, ref)
    return (d or {}).get("baseType")


def sizeof(module: Module, ref: int | None) -> int:
    _, d = strip(module, ref)
    if d is None:
        return 0
    if d.get("tag") == "DW_TAG_array_type":
        n = 1
        for x in module.di_list(d.get("elements")):
            n *= max(0, int((module.di(x) or {}).get("count", 0)))
        return n * sizeof(module, d.get("baseType"))
    if "size" not in d:
        raise NoTypeInfo(f"type {d.get('name', '?')} is incomplete")
    return (int(d["size"]) + 7) // 8


def source_type(module: Module, ref: int | None, scope: Callable[[object], str], depth: int = 0) -> str:
    """The C++ spelling of a debug type. A typedef of a basic type also names that type.

    ``scope`` gives the qualified prefix of a type, such as ``ns::Class::``.
    """
    d = module.di(ref)
    if d is None or depth > 40:
        return "void" if d is None else "..."
    kind, tag, name = d["tag_"], d.get("tag"), str(d.get("name", ""))

    def base() -> str:
        return source_type(module, d.get("baseType"), scope, depth + 1)

    if kind == "DIBasicType":
        return name
    if kind == "DISubroutineType":
        result, *args = module.di_list(d.get("types")) or [None]
        shown = ", ".join(source_type(module, a, scope, depth + 1) for a in args)
        return f"{source_type(module, result, scope, depth + 1)} ({shown})"
    if kind == "DICompositeType":
        if tag == "DW_TAG_array_type":
            counts = [(module.di(x) or {}).get("count", "") for x in module.di_list(d.get("elements"))]
            return base() + "".join(f"[{'' if str(n) == '-1' else n}]" for n in counts)
        return scope(ref).removesuffix("::") or "(unnamed)"
    if tag in ("DW_TAG_const_type", "DW_TAG_volatile_type"):
        word, inner = str(tag)[7:-5], base()
        return f"{inner} {word}" if inner.endswith(("*", "&")) else f"{word} {inner}"
    if tag == "DW_TAG_typedef":
        shown = scope(d.get("scope")) + name
        target, under = strip(module, ref)
        return f"{shown} ({source_type(module, target, scope)})" if (under or {}).get("tag_") == "DIBasicType" else shown
    mark = {"DW_TAG_pointer_type": "*", "DW_TAG_reference_type": "&", "DW_TAG_rvalue_reference_type": "&&"}.get(str(tag))
    if mark is None:
        return base() if tag in WRAPPERS else f"{base()} {name or tag}"
    _, target = strip(module, d.get("baseType"))
    inner = base()
    if (target or {}).get("tag_") == "DISubroutineType" and " (" in inner:
        result, _, args = inner.partition(" (")
        return f"{result} ({mark})({args}"
    return f"{inner}{'' if inner.endswith(('*', '&')) else ' '}{mark}"


def variable_text(module: Module, symbol: str, scope: Callable[[object], str]) -> tuple[str, str]:
    """The C++ name and type of a variable, or its linkage name without debug information."""
    g = module.global_var(symbol)
    d = (module.di(((module.di(g.dbg) or {}) if g else {}).get("var")) or {}) if g else {}
    if "name" not in d:
        return symbol, "type not recorded"
    member = module.di(d.get("declaration"))  # a static member is defined outside its class
    return scope((member or d).get("scope")) + str(d["name"]), source_type(module, d.get("type"), scope)


def declared_const(module: Module, symbol: str) -> bool | None:
    """Whether C++ calls the variable, or the elements of the array, ``const``. None without debug information."""
    g = module.global_var(symbol)
    ref = (((module.di(g.dbg) or {}) if g else {}).get("var")) if g else None
    ref = (module.di(ref) or {}).get("type")
    for _ in range(64):
        d = module.di(ref)
        if d is None:
            return None
        if d.get("tag") == "DW_TAG_const_type":
            return True
        if d.get("tag") not in WRAPPERS and d.get("tag") != "DW_TAG_array_type":
            return False
        ref = d.get("baseType")
    return None


def parameter_types(module: Module, layout: Layout, fn: Function, scope: Callable[[object], str]) -> list[str]:
    """One description per compiled parameter, saying how the source value is passed."""
    try:
        found = parameters(module, layout, fn)
    except NoTypeInfo:
        return [f"no debug type; compiled as {type_text(p.ty)}" for p in fn.params]
    sub = module.di(fn.dbg) or {}
    types = module.di_list((module.di(sub.get("type")) or {}).get("types"))
    out = []
    for i, p in enumerate(found):
        if p.role == "result":
            hidden = "sret" in p.llvm.attrs
            text = source_type(module, types[0] if types else None, scope) if hidden else class_of(module, sub, scope)
            out.append(f"address of the {'returned' if hidden else 'constructed'} {text}")
            continue
        text = source_type(module, p.type, scope)
        if p.role == "object":
            text = f"address of a {text}{' (the callee has its own copy)' if p.private else ''}"
        elif p.role == "part":
            split = any(o.role == "part" and o.name == p.name for j, o in enumerate(found) if j != i)
            text += f" (bytes {p.offset} to {p.offset + layout.size(p.llvm.ty) - 1})" if split else " (passed in a register)"
        out.append(text)
    return out


def class_of(module: Module, sub: dict[str, Any], scope: Callable[[object], str]) -> str:
    spec = module.di(sub.get("specification")) or sub
    return scope(spec.get("scope")).removesuffix("::")
