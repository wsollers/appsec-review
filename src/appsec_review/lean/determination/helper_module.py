"""The Lean definitions that statements share, as a module that each of them imports.

None of them depends on a function or a contract, so a lemma about one helps in every proof. The module's name has a
digest of its text. A changed definition therefore changes the text of every statement that is rendered, and nothing
that was checked or proved about an earlier text fits it.
"""
from __future__ import annotations

from collections.abc import Mapping
from functools import lru_cache
import hashlib
from itertools import product
import re
from types import MappingProxyType
from typing import TYPE_CHECKING

from .expressions import BLOCK, HELPERS, MEM

if TYPE_CHECKING:
    from .proposition import LeanStatement

# Lean looks for a module in the first folder that has its root, so statements must not start with this one.
ROOT = "Helpers"
# A statement's own namespace is inside this one and finds the definitions without opening anything.
NAMESPACE = "Determination"
_OUTCOME = "CxxModel.Outcome"
_ENDINGS = MappingProxyType({
    (False, False): "returned'", (True, False): "returnedOrThrew'", (False, True): "returnedOrStopped'",
    (True, True): "ended'"})
_NAME = re.compile(r"[A-Za-z_]\w*'*")
_DEFINED = re.compile(r"^def (\S+)", re.MULTILINE)


def ending(throws: bool, stops: bool) -> str:
    """The definition that says how a call may end: also with an exception, also with the end of the program."""
    return _ENDINGS[throws, stops]


def _ending(throws: bool, stops: bool) -> str:
    name, prop = _ENDINGS[throws, stops], f"{MEM} → Prop"
    ways = [("", ".ok r a", "q", "r a", f"(q : α → {prop})", "[∀ r a, Decidable (q r a)]"),
            *([(", or an exception\nleft the function and `t` holds of the memory it left", ".threw _ a", "t", "a",
                f"(t : {prop})", "[∀ a, Decidable (t a)]")] if throws else []),
            *([(", or the\nprogram ended and `s` holds of the place and the memory it left", ".aborted w a", "s", "w a",
                f"(s : String → {prop})", "[∀ w a, Decidable (s w a)]")] if stops else [])]
    others = [*([] if throws else [".threw .."]), ".ub ..", *([] if stops else [".aborted .."]), ".stuck ..", ".outOfFuel"]
    binders = " ".join((f"{{α : Type}} (o : {_OUTCOME} α)", *(row[4] for row in ways)))
    return "\n".join((
        "/-- The model returned normally and `q` holds of the result and the memory it left"
        + "".join(row[0] for row in ways) + ". -/",
        f"def {name} {binders} : Prop :=\n  match o with",
        *(f"  | {end} => {what} {values}" for _, end, what, values, _, _ in ways), "  | _ => False",
        f"instance {binders}\n    {' '.join(row[5] for row in ways)} : Decidable ({name} o {' '.join(row[2] for row in ways)}) :=",
        "  match o with",
        *(f"  | {end} => inferInstanceAs (Decidable ({what} {values}))" for _, end, what, values, _, _ in ways),
        *(f"  | {row} => isFalse fun h => h" for row in others)))


@lru_cache(maxsize=1)
def helper_module() -> tuple[str, str]:
    """The module's name and its text."""
    blocks = (*(text for text, _ in HELPERS.values()), *(_ending(*row) for row in product((False, True), repeat=2)))
    source = "\n\n".join((
        "import CxxModel\n/-! What the statements about models share. Written by code. Do not edit. -/",
        "set_option autoImplicit false\nset_option linter.unusedVariables false", f"namespace {NAMESPACE}",
        f"deriving instance DecidableEq for {BLOCK}", *blocks, f"end {NAMESPACE}\n"))
    return f"{ROOT}.of_{hashlib.sha256(source.encode()).hexdigest()[:16]}", source


def _is_shared(module: str) -> bool:
    return module.startswith(f"{ROOT}.")


@lru_cache(maxsize=4)
def _definitions(module: str) -> Mapping[str, str]:
    """Each definition of a shared module with its comment and its instances."""
    return MappingProxyType({found[1]: block for block in module.split("\n\n") if (found := _DEFINED.search(block))})


def used_definitions(statement: LeanStatement) -> tuple[str, ...]:
    """The shared definitions that a statement or its other modules use, directly or through another one."""
    shared = {name: text for row in statement.modules if _is_shared(row.name)
              for name, text in _definitions(row.source).items()}
    used: set[str] = set()
    pending = [statement.source, *(row.source for row in statement.modules if not _is_shared(row.name))]
    while pending:
        found = shared.keys() & set(_NAME.findall(pending.pop())) - used
        used |= found
        pending.extend(shared[name] for name in found)
    return tuple(text for name, text in shared.items() if name in used)


def with_definitions(statement: LeanStatement) -> str:
    """The statement's text and then what it uses: the shared definitions it needs and all its other modules.

    Only the models and their support library are missing. This is what a reader gets, not what Lean compiles.
    """
    parts = [statement.source.rstrip("\n")]
    if used := used_definitions(statement):
        name = next(row.name for row in statement.modules if _is_shared(row.name))
        parts += [f"/-! The definitions it uses from `{name}`. -/", f"namespace {NAMESPACE}", *used, f"end {NAMESPACE}"]
    for row in statement.modules:
        if not _is_shared(row.name):
            parts += [f"/-! The module `{row.name}` that it imports. -/", row.source.strip("\n")]
    return "\n\n".join(parts) + "\n"
