"""Leaves out of a statement's text what it already says somewhere else.

This works on the finished blocks of Lean text, each of them one definition or one instance, and it changes no meaning.
A definition is left out only if an earlier version has the same one, and every use then names that one.
"""
from __future__ import annotations

from collections.abc import Mapping, Sequence
import re

BY_PARTS = "by_parts'"
_DEFINED = re.compile(r"^def ([\w']+)", re.MULTILINE)
# ``Allowed7``, ``Covered0`` and so on. The definitions without a number stay where a reader looks for them.
_NUMBERED = re.compile(r"[A-Z][a-z]+\d+")
_DECIDED = re.compile(r"^instance.*? : Decidable \(([\w']+)", re.DOTALL)
_COMMENT = re.compile(r"/--.*?-/\n", re.DOTALL)
# A comment or a string as a whole, or else one name.
_WORD = re.compile(r"""/-.*?-/|"(?:[^"\\]|\\.)*"|(?<![\w.'])[A-Za-z_]\w*'*(?![\w'])""", re.DOTALL)
_BOUND = re.compile(r"(?:[({\[]|∀ |∃ |fun )([A-Za-z]\w*)(?= :|,| =>)")
_VERSION = re.compile(r"(?<![\w'])Version\d+(?![\w'])")
_PROOF = re.compile(r"^  delta (\S+); (repeat' first\n(?:    \|[^\n]*(?:\n|\Z))+)\Z", re.MULTILINE)


def spaces(count: int) -> tuple[str, ...]:
    """The namespace of each compiled version."""
    return tuple(f"Version{number}" for number in range(count))


def once_for_all_versions(versions: Sequence[Sequence[str]]) -> tuple[tuple[str, ...], ...]:
    """The blocks of each version without the numbered definitions that an earlier version has with the same text.

    Two texts count as the same only if each name in them stands for the same definition. So one that depends on a
    version's own model is never left out.
    """
    own = [{name for block in blocks for name in _DEFINED.findall(block)} for blocks in versions]
    if any("_root_." in block or _VERSION.search(block) or own[n].intersection(_BOUND.findall(block))
           for n, blocks in enumerate(versions) for block in blocks):
        return tuple(map(tuple, versions))  # a parameter has the name of a definition
    first: dict[tuple[str, str], str] = {}
    written = []
    for space, names, blocks in zip(spaces(len(versions)), own, versions):
        place = {name: f"{space}.{name}" for name in names}
        moved: dict[str, str] = {}
        kept = []
        for block in blocks:
            decided = _DECIDED.match(block)
            if decided is not None and decided[1] in moved:
                continue
            defined = _DEFINED.findall(block)
            if len(defined) == 1 and _NUMBERED.fullmatch(name := defined[0]):
                comment = _COMMENT.match(block)
                said = "" if comment is None or name.startswith("Allowed") else comment[0]
                text = _renamed(block.partition(f"def {name}")[2], place)
                there = first.setdefault((said, text), place[name])
                if there != place[name] and not there.startswith(f"{space}."):
                    place[name] = moved[name] = there
                    continue
            kept.append(_renamed(block, moved))
        written.append(tuple(kept))
    return tuple(written)


def _renamed(text: str, names: Mapping[str, str]) -> str:
    return _WORD.sub(lambda m: names.get(m[0], m[0]), text) if names else text


def one_proof(blocks: Sequence[str]) -> tuple[str, ...]:
    """The blocks with a tactic of their own for what the instances of a long statement repeat."""
    ways = {found[2].rstrip("\n") for block in blocks if (found := _PROOF.search(block))}
    if not ways:
        return tuple(blocks)
    # Versions can differ in what their conditions need. The longer list only has more ways to go on.
    way = max(sorted(ways), key=len)
    return (f"/-- How Lean decides a long condition: part by part. It does not change what a condition means. -/\n"
            f"local macro \"{BY_PARTS}\" what:ident : tactic => `(tactic| (delta $what; {way}))",
            *(_PROOF.sub(lambda m: f"  {BY_PARTS} {m[1]}", block) for block in blocks))
