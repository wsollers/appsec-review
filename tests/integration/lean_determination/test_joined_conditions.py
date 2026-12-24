"""A condition whose parts each say that what they read is there means what it means with all of that in front.

Checked by Lean on the conditions of the longest statements, and on one made-up condition for each pattern. Every simple
condition is replaced by a free one, so nothing about memory helps. Skips, naming the gap, when Docker or the Lean image is
missing.
"""
from __future__ import annotations

from collections.abc import Iterable, Iterator
from pathlib import Path
import re

import pytest

from appsec_review.lean.determination import expressions
from appsec_review.lean.determination.expressions import Sort, Term, condition, joined_condition, lean_condition
from appsec_review.lean.determination.library_calls import read_outside
from appsec_review.lean.determination.library_words import LibraryWords
from appsec_review.lean.determination.outside import PREFIX, Signature
from tests.integration.lean_determination.test_statements_compile import MODELS, STATEMENTS, compiled
from tests.unit.lean_determination.test_smoke_contracts import CONTRACTS, FACTS, LIBRARIES, expand, scope

# The functions whose statements are the longest, and how many functions of the contract have these names.
LONGEST = {"smoke-udp-tools": (2, r"SessionTools::handle$"), "smoke-udp-dispatch": (3, r"StudioUdpServer")}
HEAD = ("set_option autoImplicit false\nset_option linter.unusedVariables false\nset_option maxHeartbeats 2000000\n"
        "set_option maxRecDepth 10000\n")
LOGIC = ("∧", "→", "∨", "¬", "every", "each")
INDEX, BOUND, LIMIT = re.compile(r"\b(\w+)''"), re.compile(r"(?:∀|∃|fun) \(?(\w+)''"), re.compile(r"\b(\w+)'' < (N\d+|\(N\d+[^()]*\)) →")
A, B, C, AGAIN = "u8(p) = 1", "u8(p + 1) = 2", "u8(p + 2) = 3", "u8(p + 1) < 9"
PATTERNS = {
    "and": f"{A} ∧ {B}", "again": f"{B} ∧ {AGAIN}", "nested": f"({A} ∧ {B}) ∧ ({C} ∧ {AGAIN})",
    "implies": f"{A} → {B}", "and-implies": f"({A} ∧ {B}) → {C} ∧ {AGAIN}", "or": f"{A} ∨ {B}", "or-again": f"{B} ∨ {A} ∨ {AGAIN}",
    "every": f"every(i, 3, {A} → u8(p + i) = 1 ∧ (u8(p + i) < 9 → u8(p + i + 9) = 2))",
    "each": "each(i, u64(p), u8(p + 8 + i) = 1 ∧ (u8(p + 8 + i) < 9 ∨ u8(p + i) = 2)) ∧ u64(p) < 9",
    "every-every": f"every(i, 3, every(j, 4, {A} ∧ u8(p + 4 * i + j) = 1) ∧ {AGAIN})",
    # These look like the ones above. Their parts stay together, and what they read counts for no later part.
    "not-and": f"¬({A} ∧ {B}) ∧ {AGAIN}", "not-or": f"¬({A} ∨ {B}) ∧ {AGAIN}", "implied": f"({A} → {B}) ∧ {AGAIN}",
    "either": f"({A} ∨ {B}) ∧ {AGAIN}", "not-every": "¬every(i, 3, u8(p + i) = 1) ∧ u8(p + 1) < 9"}


class Free:
    """A free condition for each simple one, and a free number for each count. They depend on the indexes used in it."""

    def __init__(self) -> None:
        self.names: dict[tuple[str, str], tuple[str, tuple[str, ...]]] = {}

    def __call__(self, kind: str, text: str) -> str:
        used = tuple(sorted(set(INDEX.findall(text)) - set(BOUND.findall(text))))
        name, used = self.names.setdefault((kind, text), (f"{kind}{len(self.names)}", used))
        return f"({' '.join((name, *(f'{row}{chr(39) * 2}' for row in used)))})" if used else name

    def limits(self, text: str) -> str:
        """``i < N`` as a free condition too."""
        return LIMIT.sub(lambda row: f"{self('Q', f'{row[1]}{chr(39) * 2} < {row[2]}')} →", text)

    def binders(self) -> str:
        return " ".join(f"({name} : {' → '.join((*['Nat'] * len(used), 'Nat' if kind == 'N' else 'Prop'))})"
                        for (kind, _), (name, used) in self.names.items())


def implied(term: Term) -> Iterator[tuple[Term, str]]:
    """What a condition of a library's own words implies, as far as the renderer counts on it."""
    if term.op == "fact" and term.sort == Sort.CONDITION and term.meaning is not None:
        yield from ((term, text) for text in term.meaning.implies)
    if term.op not in ("linked", "chained", "range"):
        for row in term.args:
            if isinstance(row, Term):
                yield from implied(row)


def theorem(name: str, term: Term) -> str | None:
    """That the two forms say the same, or None if they are the same text."""
    free, real = Free(), {row: getattr(expressions, row) for row in ("lean", "_own", "_times", "defined")}

    def as_it_is(term: Term) -> str | None:
        with pytest.MonkeyPatch.context() as patched:
            for row, function in real.items():
                patched.setattr(expressions, row, function)
            return real["defined"](term)  # type: ignore[no-any-return]

    def defined(term: Term, *known: object) -> str | None:
        if term.op not in ("linked", "chained"):
            return real["defined"](term, *known)  # type: ignore[no-any-return]
        needed = as_it_is(term)
        return None if needed is None else free("P", needed)

    with pytest.MonkeyPatch.context() as patched:
        patched.setattr(expressions, "lean", lambda term: real["lean"](term) if term.op in LOGIC or term.sort != Sort.CONDITION
                        else free("P", real["lean"](term)))
        patched.setattr(expressions, "_own", lambda term, text: free("P", real["_own"](term, text)))
        patched.setattr(expressions, "_times", lambda term: free("N", real["_times"](term)))
        patched.setattr(expressions, "defined", defined)
        plain, short = lean_condition(term), joined_condition(term)
        facts = sorted({(expressions.lean(row), expressions._own(row, text)) for row, text in implied(term)})
    if plain == short:
        return None
    plain, short = free.limits(plain), free.limits(short)
    known = [f"(h{number} : {every_index(one + other)}{one} → {other})" for number, (one, other) in enumerate(facts) if one != other]
    return f"theorem {name} {' '.join((free.binders(), *known))} :\n    {plain} ↔\n    {short}"


def every_index(text: str) -> str:
    names = sorted(set(INDEX.findall(text)))
    return f"∀ {' '.join(f'{name}{chr(39) * 2}' for name in names)} : Nat, " if names else ""


def conditions(contract_id: str) -> Iterator[Term]:
    """The conditions of the longest functions of a contract, and those about each function outside it."""
    contract, (count, name) = CONTRACTS[contract_id], LONGEST[contract_id]
    chosen = [row for row in contract.functions if re.search(name, row.qualified_name)]
    assert len(chosen) == count
    for function in chosen:
        here = scope(contract, function)
        yield from (condition(need.lean_expr, here) for need in function.preconditions
                    if need.lean_expr not in (None, "allocations_succeed"))
    described = {row.assumption_id: row for row in expand(contract, LIBRARIES).assumptions}
    for symbol, compiled_as in FACTS[contract_id]["outside"].items():
        row = described[f"{PREFIX}{symbol}"]
        yield from read_outside(row.assumption_id, Signature.read(f"{symbol}, compiled as {compiled_as}, is not modeled."), (),
                                str(row.lean_expr)).terms


PROOF = " := by\n  first | grind | grind (instances := 8000) | (simp only [imp_and, forall_and]; grind)"


def modules(theorems: Iterable[str]) -> dict[str, str]:
    rows = [f"{row}{PROOF}" for row in theorems]
    return {f"Same{n // 6}": HEAD + "\n\n".join(rows[n:n + 6]) + "\n" for n in range(0, len(rows), 6)}


@pytest.mark.parametrize("contract_id", sorted(LONGEST))
def test_the_conditions_of_the_longest_statements_say_the_same(tmp_path: Path, contract_id: str) -> None:
    rows = {theorem("same", term) for term in conditions(contract_id)} - {None}
    assert len(rows) > 9
    assert compiled(tmp_path, {}, {}, "", **modules(str(row).replace("same", f"same{number}", 1)
                                                    for number, row in enumerate(sorted(map(str, rows))))) == {}


HERE = LibraryWords.shared().scope((("p", "Ptr"),))
WRONG = """
open CxxModel Determination
def p : Ptr := .loc (.dyn 0) 0
/-- One byte. The next one isn't there, so ``u8(p + 1) < 9`` says nothing. -/
def one (n : BitVec 8) : Mem := { dyn := #[{ kind := .malloc, data := #[.val n] }] }
"""


def test_each_pattern_says_the_same_and_what_only_looks_like_one_is_not_joined(tmp_path: Path) -> None:
    terms = {name: condition(text, HERE) for name, text in PATTERNS.items()}
    rows = {name: theorem(f"«{name}»", term) for name, term in terms.items()}
    assert {name for name, row in rows.items() if row is None} == set()
    wrong = []
    # With this first byte the first part holds without the byte after it.
    for name, byte in (("not-and", 2), ("implied", 2), ("either", 1)):
        first, second = terms[name].args
        assert isinstance(first, Term) and isinstance(second, Term)
        wrong += (f"example : ¬ {joined_condition(terms[name])} := by decide\n".replace("mem'", f"(one {byte}#8)"),
                  f"example : ({joined_condition(first)} ∧ {expressions.lean(second)}) := by decide\n".replace("mem'", f"(one {byte}#8)"))
    assert compiled(tmp_path, MODELS, {"SAFE": STATEMENTS["SAFE"]}, "", Wrong=WRONG + "\n".join(wrong),
                    **modules(map(str, rows.values()))) == {}
