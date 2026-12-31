"""Lean lemmas about ``CxxModel`` that a proof may import.

The lemmas say what an operation of the model needs and what it leaves, for any function. They name no
analyzed program. ``CxxModel`` says what the C++ means; this library only follows from it, so a mistake
here makes a proof fail and can't make a false statement provable.
"""
from __future__ import annotations

import hashlib
import re
from collections.abc import Iterator, Mapping
from pathlib import Path

from ..determination.helper_module import every_module

PROOF_LIBRARY_ROOT = "CxxProof"
PROOF_LIBRARY_HELPERS = f"{PROOF_LIBRARY_ROOT}.Helpers"
PROOF_LIBRARY_STATEMENTS_LIMIT = 21_000
"""Every question to a proof writer comes with ``proof_library_statements``, so its length is limited.

The writer gets it as ``statements.md``, a part of its fixed text. A test compares that file with the lemmas.
"""

_HERE = Path(__file__).resolve().parent


def proof_library_modules() -> dict[str, str]:
    """The text of every module of the library, by module name.

    With them come the definitions that statements share, and ``CxxProof.Helpers``, which imports those. Their
    names change with their text, so the library's own files name only that module.
    """
    helpers = dict(every_module())
    files = {".".join(path.relative_to(_HERE).with_suffix("").parts): path.read_text(encoding="utf-8")
             for path in sorted(_HERE.rglob("*.lean"))}
    return {**helpers, **files, PROOF_LIBRARY_HELPERS: "".join(f"import {name}\n" for name in helpers)}


def proof_library_digest(modules: Mapping[str, str] | None = None) -> str:
    """Identifies the text of the library. It doesn't cover ``CxxModel``, which the model's manifest records."""
    rows = proof_library_modules() if modules is None else modules
    return hashlib.sha256("".join(
        f"{name}\0{hashlib.sha256(text.encode()).hexdigest()}\n" for name, text in sorted(rows.items())
    ).encode()).hexdigest()


_DECLARATION = re.compile(
    r"^(?:/--(?P<doc>(?:(?!-/).)*)-/\s*)?(?:@\[(?P<marks>[^\]\n]*)\] ?\n?)?"
    r"(?P<kind>theorem|def|structure|scoped syntax) (?P<rest>.*?)(?=\n\s*\n|\n(?:@\[|/--|theorem |def |structure |scoped |macro_rules)|\Z)",
    re.MULTILINE | re.DOTALL)
_OPENING, _CLOSING = "([{⟨", ")]}⟩"
_STEP = re.compile(r": wp (?:\((?P<step>.*)\)|(?P<name>\S+)) Q E m$")
_BLOCK = "(hb : Blk m b K A n)"
_HOW_TO_READ = """\
All names are in the namespace `CxxProof`. In a rule `wp_…`, the text after the last colon is the step
`x` for which the rule proves `wp x Q E m`; `Q` is what the rest of the function needs. Implicit
arguments are left out, and `(hb)` is `(hb : Blk m b K A n)`. `[e ha]` are side conditions that are
proved by themselves; if one is not, Lean shows it, and `(ha := proof)` gives it. After `--` follows
what a declaration is for, and after `Also` the names of similar ones for other operations or facts.
`m` is a `Mem`, `b` and `c` are a `BlockId`, `o` and `p` offsets (`Int`), `A` is an alignment."""


def _parts(text: str) -> Iterator[str]:
    """The binders of a declaration, each with its brackets, and the text between them."""
    depth, start = 0, 0
    for at, sign in enumerate(text):
        if sign in _OPENING:
            if depth == 0 and text[start:at].strip():
                yield text[start:at].strip()
            start = at if depth == 0 else start
            depth += 1
        elif sign in _CLOSING:
            depth -= 1
            if depth == 0:
                yield text[start:at + 1]
                start = at + 1
        elif depth == 0 and text.startswith((" :", "\n:"), at) and text[at + 2] in " =\n":
            if text[start:at].strip():
                yield text[start:at].strip()
            yield text[at + 1:].strip()
            return
    if text[start:].strip():
        yield text[start:].strip()


def _claimed(text: str) -> str:
    """The text of a type up to the proof that follows it: the first ``:=`` outside brackets."""
    depth = 0
    for at, sign in enumerate(text):
        depth += (sign in _OPENING) - (sign in _CLOSING)
        if depth == 0 and text.startswith(":=", at):
            return text[:at].strip()
    return text


def _definition(text: str) -> str:
    """The parameters without their types, and what follows only if it is short: the comment says what it means."""
    shown = "; ".join(" ".join(line.split()) for line in text.splitlines() if line.strip())
    head = re.split(r" where\b| :=", shown, maxsplit=1)[0]
    body = shown[len(head):].replace("where; ", "where ").replace(":=; ", ":= ")
    parameters = re.sub(r"\(([^():]+) : [^()]*\)", r"\1", head).removesuffix(" : Prop")
    return parameters + body if len(body) <= 122 and "match" not in body else parameters


def _theorem(text: str) -> str:
    name, *binders, claim = _parts(" ".join(text.split()))
    shown, automatic = [], []
    for row in binders:
        if row[0] == "(" and ":= by " in row:
            automatic.append(row[1:].split(" ", 1)[0])
        elif row[0] == "(":
            shown.append("(hb)" if row == _BLOCK else row)
    claim = _claimed(claim)
    if step := _STEP.fullmatch(claim):
        claim = f": {step['step'] or step['name']}"
    return " ".join([name, *shown, *([f"[{' '.join(automatic)}]"] if automatic else []), claim])


def _listed(text: str) -> Iterator[tuple[str, str]]:
    """The name and the line of each declaration that has a comment of its own."""
    for row in _DECLARATION.finditer(text):
        kind, rest = row["kind"], row["rest"]
        if not row["doc"]:
            continue
        doc = " ".join(row["doc"].split())
        if kind == "scoped syntax":
            name = re.match(r'"(\w+)', rest)[1]
            yield name, f"tactic {name} -- {doc}"
        else:
            shown = _theorem(rest) if kind == "theorem" else f"{kind} {_definition(rest)}"
            yield re.match(r"[^\s:({\[]+", rest)[0], f"{shown} -- {doc}"


def _similar(text: str) -> Iterator[tuple[str, str]]:
    """The declarations that share the comment of another one, each with the name of that one."""
    for row in _DECLARATION.finditer(text):
        if (row["marks"] or "").startswith("inherit_doc "):
            yield re.match(r"[^\s:({\[]+", row["rest"])[0], row["marks"].removeprefix("inherit_doc ")


def proof_library_statements(modules: Mapping[str, str] | None = None) -> str:
    """What the library offers, for the writer of a proof: each statement with a line on when to use it.

    A declaration is offered if it has a doc comment or shares one (``@[inherit_doc name]``). The others
    only help to prove these.
    """
    return offered_statements(proof_library_modules() if modules is None else modules, PROOF_LIBRARY_ROOT, _HOW_TO_READ)


def offered_statements(modules: Mapping[str, str], root: str, introduction: str) -> str:
    """The declarations with a comment in each module that ``root`` imports."""
    order = re.findall(r"^import (\S+)", modules[root], re.MULTILINE)
    also: dict[str, list[str]] = {}
    for module in order:
        for name, first in _similar(modules[module]):
            also.setdefault(first, []).append(name)
    lines = [introduction]
    for module in order:
        lines.append(f"# {module}")
        for name, line in _listed(modules[module]):
            lines.append(f"{line} Also {', '.join(also.pop(name))}." if name in also else line)
    if also:
        raise ValueError(f"these have no comment that another declaration could share: {', '.join(sorted(also))}")
    return "\n".join(lines) + "\n"


__all__ = ["PROOF_LIBRARY_HELPERS", "PROOF_LIBRARY_ROOT", "PROOF_LIBRARY_STATEMENTS_LIMIT", "offered_statements",
           "proof_library_digest", "proof_library_modules", "proof_library_statements"]
