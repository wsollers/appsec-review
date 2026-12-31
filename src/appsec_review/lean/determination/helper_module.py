"""The Lean definitions that statements share, as modules that they import.

None of them depends on a function or a contract, so a lemma about one helps in every proof. A module's name has a
digest of its text. A changed definition therefore changes the text of every statement that imports it, and nothing
that was checked or proved about an earlier text fits it. Every statement imports the first module.
"""
from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from functools import lru_cache
import hashlib
from itertools import product
import re
from types import MappingProxyType
from typing import TYPE_CHECKING

from .expressions import BLOCK, HELPERS, MEM
from .said_once import BY_PARTS

if TYPE_CHECKING:
    from .proposition import LeanStatement

# Lean looks for a module in the first folder that has its root, so statements must not start with this one.
ROOT = "Helpers"
# A statement's own namespace is inside this one and finds the definitions without opening anything.
NAMESPACE = "Determination"
# The modules about objects of a library that are the same for every statement.
OBJECTS, MAPS = "CxxObjects", "CxxMaps"
# Definitions that were added after the first module was in use. Each group is a module of its own, and only the
# statements that need it import it. So an added definition leaves every other statement as it is.
_LATER = (("differentObjects'",), ("dangling'",), ("usedGone'",), ("walk'", "chained'", "chainThere'"), ("varied'",),
          ("function'",), ("errno'", "hasErrno'", "errnoFrom'"),
          ("stores'", "places'", "disjoint'", "scan'", "takenFirst'", "assigned'"), ("notInVariable'",), ("inVariable'",),
          ("variedBut'",), ("calledBack'",), ("follow'", "linked'", "linkThere'"), ("releasedList'",),
          ("takenEach'",))
_OUTCOME = "CxxModel.Outcome"
_ENDINGS = MappingProxyType({
    (False, False): "returned'", (True, False): "returnedOrThrew'", (False, True): "returnedOrStopped'",
    (True, True): "ended'"})
# Definitions that no expression can name.
_OWN = MappingProxyType({
    "usedGone'": f"""\
/-- The model stopped at a use of an object that was released or whose scope has ended. -/
def usedGone' {{α : Type}} (o : {_OUTCOME} α) : Bool :=
  match o with
  | .ub .useAfterFree _ | .ub .useAfterScope _ => true
  | _ => false"""})
_NAME = re.compile(r"[A-Za-z_]\w*'*")
_DEFINED = re.compile(r"^def (\S+)", re.MULTILINE)
_DECLARED = re.compile(r"^(?:def|abbrev|structure|inductive|theorem) (\S+)", re.MULTILINE)
_FIELD = re.compile(r"^  (?:\| )?([A-Za-z_]\w*'*) :", re.MULTILINE)
_DECIDES = re.compile(r"^instance[^\n]*(?:\n[ \t]+[^\n]*)*? : Decidable [^\n]*(?:\n[ \t]+[^\n]*)*", re.MULTILINE)
_TACTIC = f'local macro "{BY_PARTS}"'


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


def _module(imports: Iterable[str], blocks: Iterable[str]) -> tuple[str, str]:
    source = "\n\n".join((
        "".join(f"import {row}\n" for row in imports)
        + "/-! What the statements about models share. Written by code. Do not edit. -/",
        "set_option autoImplicit false\nset_option linter.unusedVariables false", f"namespace {NAMESPACE}",
        *blocks, f"end {NAMESPACE}\n"))
    return f"{ROOT}.of_{hashlib.sha256(source.encode()).hexdigest()[:16]}", source


@lru_cache(maxsize=1)
def every_module() -> tuple[tuple[str, str], ...]:
    """The name and the text of each module, after those that it imports."""
    later = {name for group in _LATER for name in group}
    rows = [_module(("CxxModel",), (
        f"deriving instance DecidableEq for {BLOCK}", *(text for name, text in HELPERS.items() if name not in later),
        *(_ending(*row) for row in product((False, True), repeat=2))))]
    for group in _LATER:
        blocks = [_OWN.get(name) or HELPERS[name] for name in group]
        rows.append(_module((name for name, _ in _needed(rows, blocks)), blocks))
    return tuple(rows)


def _needed(rows: Sequence[tuple[str, str]], texts: Iterable[str]) -> tuple[tuple[str, str], ...]:
    """The first module, and those of the others that the texts use, directly or through another one."""
    used, found = {name for text in texts for name in _NAME.findall(text)}, []
    for name, source in reversed(rows[1:]):
        if used & _definitions(source).keys():
            found.append((name, source))
            used.update(_NAME.findall(source))
    return (rows[0], *reversed(found))


def shared_modules(*texts: str) -> tuple[tuple[str, str], ...]:
    """The name and the text of each module that a statement with these texts imports."""
    return _needed(every_module(), texts)


def _is_shared(module: str) -> bool:
    return module.startswith(f"{ROOT}.")


@lru_cache(maxsize=32)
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
    """The statement's text and then what it uses: the shared definitions it needs and its other modules.

    This is what a reader gets, not what Lean compiles. The models and their support library are missing, and so is
    what changes no meaning: how Lean decides a condition, and what nothing here uses of ``OBJECTS`` and ``MAPS``. The
    first lines say so.
    """
    parts = [_meaning(statement.source)]
    if used := used_definitions(statement):
        names = ", ".join(f"`{row.name}`" for row in statement.modules if _is_shared(row.name))
        parts += [f"/-! The definitions it uses from {names}. -/", f"namespace {NAMESPACE}", *map(_meaning, used),
                  f"end {NAMESPACE}"]
    left_out = ["the instances with which Lean decides these conditions"]
    modules: list[str] = []
    for row in reversed([row for row in statement.modules if not _is_shared(row.name)]):  # each after those that use it
        text = _meaning(row.source)
        if row.name in (OBJECTS, MAPS):
            text, unused = _used_part(text, (*parts, *modules))
            if unused:
                left_out.append(f"what nothing here uses of `{row.name}` ({', '.join(unused)})")
        modules[:0] = [f"/-! The module `{row.name}` that it imports. -/", text]
    return "\n\n".join((f"/- Left out, because it does not change what the statement means: {'; '.join(left_out)}. -/",
                        *parts, *modules)) + "\n"


def _meaning(text: str) -> str:
    """The same text without the instances that say how a condition is decided, and without the tactic that is for them."""
    blocks = [_DECIDES.sub("", block).rstrip("\n") for block in text.strip("\n").split("\n\n") if _TACTIC not in block]
    return "\n\n".join(filter(None, blocks))


def _used_part(module: str, texts: Iterable[str]) -> tuple[str, tuple[str, ...]]:
    """What the texts use of a module that every statement gets alike, directly or through another part of it.

    Also the names of the rest. A part is used if its name occurs without the namespace, or that of one of its fields.
    What does not define anything stays, and so does every block that has more than one definition.
    """
    blocks = module.split("\n\n")
    named = {n: found[0] for n, block in enumerate(blocks) if len(found := _DECLARED.findall(block)) == 1}
    kept = {n for n in range(len(blocks)) if n not in named}
    words = {word for text in (*texts, *(blocks[n] for n in kept)) for word in _NAME.findall(text)}
    while found := {n for n, name in named.items() if n not in kept and not words.isdisjoint(
            (name.rpartition(".")[2], *_FIELD.findall(blocks[n])))}:
        kept |= found
        words.update(word for n in found for word in _NAME.findall(blocks[n]))
    return ("\n\n".join(blocks[n] for n in sorted(kept)), tuple(name for n, name in named.items() if n not in kept))
