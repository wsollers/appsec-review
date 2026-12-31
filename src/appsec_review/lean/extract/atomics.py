"""Atomic operations as ordinary ones.

This is right only while one thread uses the memory. Every model says so already, in the assumption
``model:one-thread``. The orderings and scopes only matter to other threads and are not kept.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from .llir import Instr
from .mir import E, const, mk
from .ssa import Refuse

if TYPE_CHECKING:
    from .translate import _Translator

#: Operations of ``atomicrmw`` on integers that wrap around, and the ones that keep one of the two values.
PLAIN = {"add", "sub", "and", "or", "xor"}
KEEP = {"max": "sgt", "min": "slt", "umax": "ugt", "umin": "ult"}


def instruction(tr: _Translator, ins: Instr) -> bool:
    """Translate ``ins`` if it is atomic by its kind; atomic loads and stores are ordinary ones already."""
    if ins.op == "fence":
        return True
    if ins.op not in ("atomicrmw", "cmpxchg"):
        return False
    assert ins.args
    where, operands = tr.val(ins.args[0]), [tr.val(v) for v in ins.args[1:]]
    ty = ins.args[1].ty
    # Older compilers leave the alignment out, which means the size of the value.
    align = ins.info.get("align", tr.lay.size(ty))
    old = tr.load_scalar(ins.name or "old", where, ty, align, ins.dbg)
    if ins.op == "atomicrmw":
        tr.store_scalar(where, _updated(tr, ins.info["operation"], old, *operands), align, ins.dbg)
        tr.env[ins.name or ""] = old
        return True
    if "weak" in ins.flags:
        raise Refuse("atomic access", detail="weak compare-exchange, which may fail for no reason")
    expected, new = operands
    if old.ty == "p":
        same = tr.bind("same", "ptrEq", "b", old, expected, dbg=ins.dbg)
    else:
        same = mk("eq", "b", old, expected)
    # The compiled instruction writes in either case; after a mismatch it writes what was there.
    tr.store_scalar(where, mk("ite", old.ty, same, new, old), align, ins.dbg)
    tr.env[ins.name or ""] = E("tuple", (old.ty, "b"), (old, same))
    return True


def _updated(tr: _Translator, operation: str, old: E, x: E) -> E:
    t = old.ty
    if operation == "xchg":
        return x
    if operation in ("fadd", "fsub"):
        tr.out.rounds = True
        return mk(operation, t, old, x)
    if operation in PLAIN:
        return mk(operation, t, old, x)
    if operation == "nand":
        return mk("xor", t, mk("and", t, old, x), const(-1, t))
    if operation in KEEP:
        return mk("ite", t, mk(KEEP[operation], "b", old, x), old, x)
    raise Refuse("atomic access", detail=f"atomicrmw {operation}")
