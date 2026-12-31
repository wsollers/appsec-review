"""The pieces of a proof: lemmas about one function, each lot in a Lean module of its own.

A piece that compiles is kept. If it does not mention the statement, every later proof about the same
model can use it: for another claim, for a fact, and for a function that calls this one. The definitions in
``CONTENTS`` come with a statement, but they are the same for each one that has them, so a piece that
only uses those is shared as well. That a piece compiles is no evidence for a claim. Only the checker's
verdict on a whole proof is.
"""
from __future__ import annotations

from collections import Counter
from collections.abc import Collection, Mapping, Sequence
from dataclasses import dataclass, replace
import re
import threading
from typing import Any

from appsec_review.lean.determination.checker import PROOF_MODULE, ProofModule
from appsec_review.lean.determination.library_module import MAPS, OBJECTS
from appsec_review.lean.determination.proposition import LeanStatement
from appsec_review.lean.map_lemmas import MAP_LEMMAS
from appsec_review.lean.proof_library import PROOF_LIBRARY_ROOT

#: The name of the theorem that proves the statement. Its type is written by this job.
THEOREM = "statement_holds"
NAMESPACE = "Lemmas"
#: What it means that an object of a library is valid. Each is a module and a namespace.
CONTENTS = (OBJECTS, MAPS)
_DEFINITIONS = "the definitions"
_ERROR = re.compile(r"^(?P<file>\S+\.lean):(?P<line>\d+):\d+: (?P<text>error\b.*)$", re.M)


@dataclass(frozen=True, slots=True)
class Lemma:
    """``statement`` is what stands between the name and ``:=``. It is null for the proof of the statement.

    An ``offered`` lemma may be used by later proofs. The others only help within their piece.
    """

    name: str
    statement: str | None
    proof: str
    offered: bool

    @property
    def headline(self) -> str:
        return f"theorem {self.name} {self.statement}"

    def text(self, constant: str) -> str:
        """The proof starts on a line of its own, so that its columns are those of the answer."""
        kind = f": {constant}" if self.statement is None else self.statement
        return f"theorem {self.name} {kind} :=\n{self.proof}"


@dataclass(frozen=True, slots=True)
class Draft:
    """What an answer proposes for one module. ``more`` says that another one has to follow."""

    definitions: str | None
    lemmas: tuple[Lemma, ...]
    more: bool = False

    @property
    def proves_statement(self) -> bool:
        return any(row.statement is None for row in self.lemmas)


@dataclass(frozen=True, slots=True)
class Piece:
    """A draft as a complete module. ``functions`` are the model's modules it may talk about.

    ``starts`` has the first line of each part. A piece ``about_statement`` serves that statement only.
    ``contents`` has those of ``CONTENTS`` that it needs, also through other pieces.
    """

    module: ProofModule
    functions: tuple[str, ...]
    draft: Draft
    about_statement: bool
    starts: tuple[tuple[int, str], ...]
    contents: tuple[str, ...] = ()

    @property
    def name(self) -> str:
        return self.module.name.rsplit(".", 1)[1]

    @property
    def function(self) -> str:
        """The one it is about."""
        return self.functions[0]

    @property
    def namespace(self) -> str:
        return f"{NAMESPACE}.{self.name}"

    @property
    def offers(self) -> bool:
        return any(row.offered for row in self.draft.lemmas)

    def shown(self, everything: bool) -> dict[str, Any]:
        """What a proof writer is told about it. Its helper lemmas matter only to whoever wrote it."""
        return {"namespace": self.namespace, "about": self.function,
                **({"definitions": self.draft.definitions} if self.draft.definitions else {}),
                "lemmas": [row.headline for row in self.draft.lemmas if everything or row.offered]}

    def _part(self, line: int) -> str | None:
        return next((name for start, name in reversed(self.starts) if start <= line), None)

    def located(self, message: str) -> str:
        """The checker's message with the lemma and the text of the line instead of a line number."""
        lines = self.module.text.split("\n")

        def place(row: re.Match[str]) -> str:
            number = int(row["line"])
            if not row["file"].endswith(f"/{self.name}.lean") or not 0 < number <= len(lines):
                return row[0]
            return f"In {self._part(number) or 'the head'}, at `{lines[number - 1].strip()}`: {row['text']}"

        return _ERROR.sub(place, message)

    def without_errors(self, message: str) -> Draft | None:
        """The lemmas that the message does not complain about and that use none it does complain about.

        A lemma that says ``sorry`` counts as complained about. The others still have to be compiled, because
        a long message is cut off and may not name every error.
        """
        broken = {self._part(int(row["line"])) for row in _ERROR.finditer(message)
                  if row["file"].endswith(f"/{self.name}.lean")}
        broken |= {row.name for row in self.draft.lemmas if mentions(row.proof, ("sorry",))}
        if not broken or not broken <= {row.name for row in self.draft.lemmas}:
            return None
        sound = []
        for row in self.draft.lemmas:
            if row.statement is None or row.name in broken or mentions(f"{row.statement}\n{row.proof}", broken):
                broken.add(row.name)
            else:
                sound.append(row)
        return replace(self.draft, lemmas=tuple(sound), more=True) if sound else None


class Shelf:
    """The kept pieces about one component's model. Several searches use it at the same time.

    ``turn`` gives each function a lock, so that two searches never prove the same lemmas side by side.
    Whoever holds one only waits for functions that this one calls, and models have no cycles.
    ``closed`` says why no further lemmas about a function are tried in this run. ``refused`` says why the
    lemmas that code wrote about a function were not kept. The proof writer may still prove some.
    """

    def __init__(self) -> None:
        self.closed: dict[str, str] = {}
        self.refused: dict[str, str] = {}
        self._pieces: tuple[Piece, ...] = ()
        self._numbers: Counter[str] = Counter()
        self._turns: dict[str, threading.Lock] = {}
        self._lock = threading.Lock()

    @property
    def pieces(self) -> tuple[Piece, ...]:
        """In the order they were kept, so each one comes after those it imports."""
        return self._pieces

    def new_name(self, function: str) -> str:
        """A name for the next module about this function. No two modules of a component share one."""
        short = re.sub(r"[^A-Za-z0-9_]", "_", function.rsplit(".", 1)[-1])[:80]
        short = short if short[:1].isalpha() else f"f{short}"
        with self._lock:
            self._numbers[short] += 1
            return f"{short}_{self._numbers[short]}"

    def keep(self, piece: Piece) -> None:
        with self._lock:
            self._pieces = (*self._pieces, piece)

    def take_over(self, piece: Piece) -> None:
        """Keep a piece that was made elsewhere. Its name is not given to another one."""
        short, number = piece.name.rsplit("_", 1)
        with self._lock:
            self._numbers[short] = max(self._numbers[short], int(number))
        self.keep(piece)

    def turn(self, function: str) -> threading.Lock:
        with self._lock:
            return self._turns.setdefault(function, threading.Lock())


def mentions(text: str, names: Collection[str]) -> bool:
    return any(re.search(rf"(?<![\w']){re.escape(name)}(?![\w'])", text) for name in names)


def assemble(draft: Draft, name: str, functions: Sequence[str], kept: Sequence[Piece],
             statement: LeanStatement | None) -> Piece:
    """Make a module of a draft. It imports the pieces it names, and the statement only if it uses it.

    ``functions`` are the model's modules it may talk about, the one it is about first. ``kept`` are the
    pieces it may use.
    """
    constant = statement.constant if statement is not None else ""
    parts = [(_DEFINITIONS, draft.definitions)] if draft.definitions else []
    parts += [(row.name, row.text(constant)) for row in draft.lemmas]
    written = "\n".join(text for _, text in parts)
    used = [row for row in kept if mentions(written, (row.name,))]
    about_statement = draft.proves_statement or statement is not None and (
        mentions(written, _names(statement)) or any(row.about_statement for row in used))
    named = [name for name in CONTENTS if mentions(written, (name,))]
    imports = [statement.module] if statement is not None and about_statement else [*functions, *named]
    imports += [row.module.name for row in used]
    imports += [PROOF_LIBRARY_ROOT] if mentions(written, (PROOF_LIBRARY_ROOT,)) else []
    imports += [MAP_LEMMAS] if MAPS in named else []
    lines = [*(f"import {row}" for row in imports), "", "set_option linter.all false",
             "set_option relaxedAutoImplicit false", "open CxxModel", f"namespace {NAMESPACE}.{name}"]
    starts = []
    for part, text in parts:
        lines.append("")
        starts.append((len(lines) + 1, part))
        lines += text.split("\n")
    lines += ["", f"end {NAMESPACE}.{name}", ""]
    return Piece(ProofModule(f"{PROOF_MODULE}.{name}", "\n".join(lines)), tuple(functions), draft, about_statement,
                 tuple(starts), tuple(name for name in CONTENTS if name in named or any(name in row.contents for row in used)))


def _names(statement: LeanStatement) -> set[str]:
    """What a proof writes when it uses something that only the statement brings along."""
    own = [row for row in statement.modules if row.name not in CONTENTS]
    spaces = [name for row in own for name in re.findall(r"^namespace (\S+)", row.source, re.M)]
    return {statement.constant.rsplit(".", 1)[0].rsplit(".", 1)[-1], *(row.name for row in own), *spaces}


def read_draft(raw: Mapping[str, Any], *, last: bool) -> Draft:
    """The draft in a valid answer. ``last`` means that a caller waits for it, so it must offer something."""
    lemmas = [Lemma(row["name"], _tidy_statement(row["statement"]), _tidy_proof(row["proof"]), row["offered"])
              for row in raw["lemmas"]]
    if last and not raw["more"] and not any(row.offered for row in lemmas):
        lemmas = [replace(row, offered=True) for row in lemmas]
    return Draft((raw["definitions"] or "").strip() or None, tuple(lemmas), raw["more"])


def _tidy_statement(text: str | None) -> str | None:
    if text is None:
        return None
    text = text.strip().removesuffix(":=").rstrip()
    return text if text[:1] in tuple("({[:\u2983") else f": {text}"


def _tidy_proof(text: str) -> str:
    return text.rstrip().removeprefix(":=").strip("\n")
