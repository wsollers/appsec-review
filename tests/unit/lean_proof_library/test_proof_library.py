"""The lemma library as text: what it offers to a proof writer, and what it must not contain."""
from __future__ import annotations

from pathlib import Path
import re

import pytest

from appsec_review.lean import proof_library
from appsec_review.lean.contracts import FORBIDDEN_SAFETY_PROOF_TACTICS
from appsec_review.lean.determination.helper_module import every_module
from appsec_review.lean.map_lemmas import MAP_LEMMAS, map_lemma_statements, map_lemmas
from appsec_review.lean.proof_library import (
    PROOF_LIBRARY_HELPERS, PROOF_LIBRARY_ROOT, PROOF_LIBRARY_STATEMENTS_LIMIT, proof_library_digest,
    proof_library_modules, proof_library_statements,
)

OWN = sorted(name for name in proof_library_modules() if name.split(".")[0] == PROOF_LIBRARY_ROOT and name != PROOF_LIBRARY_HELPERS)
MAP_TEXTS = {row.name: row.text for row in map_lemmas()}
PROOF_LIBRARY_FOLDER = Path(proof_library.__file__).parent
ROOT_TEXT = "import CxxProof.Made\n"
MADE = '''import CxxProof.Exec

/-! Not a doc comment of a declaration. -/

namespace CxxProof

/-- Whether `b` is set. -/
def Set (m : Mem) (b : BlockId) : Prop :=
  ∃ x, m.at b = some x

/-- What is known. -/
structure Known (m : Mem) (k : Nat) : Prop where
  first : 0 < k
  second : k < 9

/-- Finds it. -/
def find (m : Mem) : Nat := match m.one with
  | some x => x
  | none => 0

/-- Goes on. -/
scoped syntax "cxx_go" ident : tactic
macro_rules
  | `(tactic| cxx_go $_) => `(tactic| skip)

theorem helper : True := trivial

/- A rule for insiders. -/
theorem hidden : True := trivial

/-- Reads a byte, or
stops. -/
theorem wp_read {Q} (hb : Blk m b K A n) (h : Set m b) (q : ∀ v : BitVec (8 * k), v = 0 → Q v m)
    (hr : o < n := by first | omega | cxx_side) :
    wp (read (.loc b o) s) Q E m := by
  exact q _ rfl

@[inherit_doc wp_read]
theorem wp_write (hb : Blk m b K A n) : wp stop Q E m := rfl

/-- Fits. -/
theorem Known.fits (h : Known m k) : k < 9 := h.second
'''


def test_the_list_shows_what_a_statement_needs_and_leaves_out_what_only_helps() -> None:
    lines = proof_library_statements({"CxxProof": ROOT_TEXT, "CxxProof.Made": MADE}).splitlines()

    assert lines[lines.index("# CxxProof.Made"):] == [
        "# CxxProof.Made",
        "def Set m b := ∃ x, m.at b = some x -- Whether `b` is set.",
        "structure Known m k where first : 0 < k; second : k < 9 -- What is known.",
        "def find m : Nat -- Finds it.",
        "tactic cxx_go -- Goes on.",
        "wp_read (hb) (h : Set m b) (q : ∀ v : BitVec (8 * k), v = 0 → Q v m) [hr] : read (.loc b o) s"
        " -- Reads a byte, or stops. Also wp_write.",
        "Known.fits (h : Known m k) : k < 9 -- Fits.",
    ]


def test_a_shared_comment_that_nobody_has_is_an_error() -> None:
    with pytest.raises(ValueError, match="wp_read"):
        proof_library_statements({"CxxProof": ROOT_TEXT, "CxxProof.Made": MADE.replace("/-- Reads", "/- Reads")})


def test_every_module_is_listed_within_the_limit_and_every_name_once() -> None:
    text = proof_library_statements()

    assert len(text) <= PROOF_LIBRARY_STATEMENTS_LIMIT
    assert set(re.findall(r"^# (\S+)", text, re.MULTILINE)) == set(OWN) - {PROOF_LIBRARY_ROOT}
    names = re.findall(r"^(?:def |structure |tactic )?([\w.]+).* -- ", text, re.MULTILINE)
    names += [name for row in re.findall(r" Also ((?:[\w.]+, )*[\w.]+)\.$", text, re.MULTILINE) for name in row.split(", ")]
    assert len(names) == len(set(names))


def test_the_file_for_the_fixed_text_of_the_writer_is_up_to_date() -> None:
    path = PROOF_LIBRARY_FOLDER / "statements.md"
    assert path.read_text(encoding="utf-8") == proof_library_statements(), (
        "Write it again: python -c 'import pathlib, appsec_review.lean.proof_library as p; "
        "pathlib.Path(p.__file__).with_name(\"statements.md\").write_text(p.proof_library_statements(), encoding=\"utf-8\")'")


def test_the_definitions_that_statements_share_come_with_the_library_under_one_fixed_name() -> None:
    modules = proof_library_modules()

    assert re.findall(r"^import (\S+)", modules[PROOF_LIBRARY_HELPERS], re.MULTILINE) == [name for name, _ in every_module()]
    assert {name: text for name, text in modules.items() if name not in (*OWN, PROOF_LIBRARY_HELPERS)} == dict(every_module())
    assert [name for name in OWN if re.search(r"\bof_[0-9a-f]{16}\b", modules[name])] == []


def test_the_lemmas_about_maps_are_listed_and_come_in_the_order_of_their_imports() -> None:
    text = map_lemma_statements()

    assert len(text) <= PROOF_LIBRARY_STATEMENTS_LIMIT
    for offered in ("wp_first (h : nodes m size (.loc c i) = some ns)", "wp_insert (h", "wp_erase (h"):
        assert f"\n{offered}" in text
    names = list(MAP_TEXTS)
    assert names[-1] == MAP_LEMMAS
    for place, name in enumerate(names):
        assert {row for row in re.findall(r"^import (\S+)", MAP_TEXTS[name], re.MULTILINE) if row in names} <= set(names[:place])


@pytest.mark.parametrize("name", [*OWN, *sorted(MAP_TEXTS)])
def test_a_module_adds_nothing_to_a_proof_but_its_lemmas(name: str) -> None:
    text = (proof_library_modules() | MAP_TEXTS)[name]
    code = re.sub(r"/-.*?-/|--[^\n]*", "", text, flags=re.DOTALL)

    imports = re.findall(r"^import (\S+)", code, re.MULTILINE)
    own = "|CxxMaps|AppsecReviewProof.Maps.*" if name in MAP_TEXTS else ""
    assert [row for row in imports if not re.fullmatch(rf"Cxx(Model|Proof)(\.\w+)*{own}", row)] == []
    assert [word for word in FORBIDDEN_SAFETY_PROOF_TACTICS if re.search(rf"\b{word.strip()}\b", code)] == []
    # Each of these would act on every proof that imports the library. A scoped one waits for its namespace to be opened.
    assert re.findall(r"^\s*(?:@\[(?!inherit_doc |reducible\]|scoped )|(?:attribute|instance|(?:builtin_)?initialize|set_option(?! \S+ \S+ in$)|"
                      r"notation|infix\w*|prefix|postfix|syntax|macro|elab\w*|declare_\w+)\b).*", code, re.MULTILINE) == []
    # Names of analyzed programs: mangled names, and modules and suffixes that the generator writes.
    assert re.findall(r"_Z\w+|\bModel\.\w+|\b\w+_[0-9a-f]{8,}\b", text) == []


def test_the_digest_depends_on_names_and_texts_only() -> None:
    modules = {"CxxProof": "a", "CxxProof.Made": "b"}
    digest = proof_library_digest(modules)

    assert proof_library_digest(dict(reversed(modules.items()))) == digest
    assert proof_library_digest(modules | {"CxxProof": "a "}) != digest
    assert proof_library_digest({"CxxProof": "a", "CxxProof.Other": "b"}) != digest
