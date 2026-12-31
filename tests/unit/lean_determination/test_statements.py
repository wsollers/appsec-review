"""What the expression language accepts, what a statement requires, and what its reading admits."""
from __future__ import annotations

from dataclasses import replace
import re
from typing import Any

import pytest

from appsec_review.lean.determination import vocabulary as V
from appsec_review.lean.determination.expressions import Scope, condition, show, situations, truth
from appsec_review.lean.determination.helper_module import used_definitions, with_definitions
from appsec_review.lean.determination.model import ModelVariable
from appsec_review.lean.determination.proposition import LeanStatement, Property
from appsec_review.lean.determination.render import NotRendered
from tests.unit.lean_determination.examples import ROOT, Target, claim, lead
from tests.unit.lean_determination.scenes import COPY, NO_UB, SCALE, Scene, T, ensures, left_open

SUPPORT = ROOT / "src/appsec_review/lean/extract/support/CxxModel/Core.lean"
NEEDS = ("plain(p, n.toNat)", "writable(out, cap.toNat)", "separate(p, n.toNat, out, cap.toNat)")
COPIED = "result.toInt >= 0 -> same(out, p + 2, result.toNat) /\\ result.toNat <= cap.toNat"


def definition(source: str, name: str) -> str:
    """The text of one definition in a rendered file, up to the next blank line."""
    found = re.search(rf"^def {name}[ :].*?(?=\n\n)", source, re.MULTILINE | re.DOTALL)
    assert found is not None
    return found.group()


def whole(statement: LeanStatement) -> str:
    """The statement and the shared definitions it uses, with the instances that Lean needs."""
    return "\n\n".join((statement.source, *used_definitions(statement), ""))


def test_spelling_does_not_change_the_statement() -> None:
    scene = Scene.of(*NEEDS)
    typed = scene.question(ensures(COPIED))
    symbols = ensures("(result.toInt ≥ 0) → (same(out, (p + 2), result.toNat)) ∧ (result.toNat ≤ cap.toNat)")
    assert scene.question(symbols).property == typed.property
    assert scene.question(typed.property) == typed
    assert scene.statement(symbols) == scene.statement(ensures(COPIED)) == scene.statement(typed.property)


@pytest.mark.parametrize(("text", "why"), [
    ("result.toNat = serve.toNat", "serve"),
    ("result.toNat = 0 theorem x : False := sorry", "cannot read"),
    ("result.toNat = 0; axiom x : False", "cannot read"),
    ("∀ i, result.toNat = i", "cannot read"),
    ("True", "True"),
    ("result = n", "toNat"),
    ("result.toNat = result.toNat", "always true"),
    ("result.toNat ≥ 0", "always true"),
    ("result.toNat < 4294967296", "always true"),
    ("result.toNat > 4294967295", "never true"),
    ("result.toNat = n.toNat ∨ ¬(result.toNat = n.toNat)", "always true"),
    ("result.toNat = n.toNat * 0", "always 0"),
    ("result.toNat = n.toNat - n.toNat", "always 0"),
    ("n.toNat = cap.toNat", "neither the result"),
    ("n.toNat > cap.toNat ∧ n.toNat < cap.toNat → result.toNat = 1", ""),
    ("result.toNat < n.toNat < cap.toNat", "chained"),
    ("p < out ∧ result.toNat = 1", "pointers"),
    ("distance(ptr(p), ptr(p) + 4) = 4", "fixed"),
    ("different_objects(p, p + 4)", "never point into different ones"),
    ("distance(old(ptr(p)), out) = 0", "write old(distance(ptr(p), out))"),
    ("lacks(out, 0)", "from 1 to 255"),
    ("lacks(out, 256)", "from 1 to 255"),
    ("lacks(out, result.toNat)", "from 1 to 255"),
    ("every(i, 0, u8(out + i) = 0)", "at least 1"),
    ("every(i, n.toNat, u8(out + i) = 0)", "written as a number"),
    ("every(i, 65, every(j, 64, u8(out + 64 * i + j) = 0))", "4160 times"),
    ("every(i, 4, result.toNat = 1)", "does not use i"),
    ("every(n, 4, u8(out + n) = 0)", "n already has a meaning"),
    ("every(i, 4, u8(out + i) = 0) ∧ i = 0", "i is not a parameter"),
    ("every(i, 4, i < 4 ∨ u8(out + i) = 0)", "always true"),
    ("every(i, 4, i < 3 ∧ u8(out + i) = 0)", "never true"),
    ("¬every(i, 17, u8(out + i) = 0)", "17 ways"),
    ("total(i, n.toNat, u8(out + i)) = 0", "total(i, 16, E if i < n.toNat)"),
    ("every(i, 65, total(j, 64, u8(out + 64 * i + j)) = 0)", "4160 times"),
    ("total(i, 4, result.toNat) = 1", "write 4 * result.toNat"),
    ("total(i, 4, i) = result.toNat", "always 6"),
    ("total(i, 4, u8(out + i) = 0) = 1", "a number is needed"),
    ("total(i, 4, u8(out + i) if i < 4) = 1", "always true, so it is no condition"),
    ("total(i, 4, u8(out + i) if i * i = 3) = 1", "never true, so it is no condition"),
    ("total(i, 4, u8(out + i) if readable(out + i, 1)) = 1", "is about memory"),
    ("total(i, 4, 1 if out + i = p) = 1", "is about memory"),
    ("total(i, 4, 1 if out + i = ptr(p)) = 1", "is about memory"),
    ("total(i, 4, u8(out + i)) ≤ 1020", "always true"),
    ("total(i, 4, i32(out + 4 * i) if result.toNat > i) > 8589934588", "never true"),
    ("total(i, 4, u8(out + i) if result.toNat > i) ≥ 0", "always true"),
    ("chained(i, 0, 4, u32(out + i))", "never more than 0"),
    ("chained(i, 0 - n.toNat, 4, u32(out + i))", "never more than 0"),
    ("chained(i, result.toNat, n.toNat, u32(out + i))", "has to be written as a number"),
    ("chained(i, result.toNat, 0, u32(out + i))", "at least 1"),
    ("chained(n, result.toNat, 4, u32(out + n))", "n already has a meaning"),
    ("chained(i, i, 4, u32(out + i))", "i is not a parameter"),
    ("chained(i, result.toNat, 4, u32(out + i)) ∧ i = 0", "i is not a parameter"),
    ("chained(i, result.toNat, 4, u32(out))", "does not use i"),
    ("chained(i, result.toNat, 4, i + 4)", "reads no memory"),
    ("chained(i, result.toNat, 256, u8(out + i))", "never as much as 256"),
    ("chained(i, result.toNat, 1, u8(out + i), u8(out + i) < 256)", "always true"),
    ("chained(i, result.toNat, 1, u8(out + i), i < 0)", "never true"),
    ("chained(i, result.toNat, 1, u8(out + i), 1)", "a condition is needed"),
    ("linked(x, out, ptr(x + 8))", "needs a condition for each entry"),
    ("linked(x, out, out, from_heap(x))", "does not read where the entry after x is"),
    ("linked(x, null, ptr(x + 8), from_heap(x))", "is null, so linked(x, ...) has no entries"),
    ("linked(x, out, ptr(x + 8), readable(x, 16))", "has to say that each entry is the start of an object"),
    ("linked(x, out, ptr(x + 8), from_heap(x + 8))", "has to say that each entry is the start of an object"),
    ("linked(x, out, ptr(x + 8), u8(x) = 1 → from_heap(x))", "has to say that each entry is the start of an object"),
    ("linked(p, out, ptr(p + 8), from_heap(p))", "already has a meaning"),
    ("linked(x, out, ptr(x + 8), from_heap(x)) ∧ x ≠ null", "x is not a parameter"),
    ("linked(x, out, ptr(x + 8), from_heap(x) ∧ 1 = 2)", "is never true, so there can be no entry"),
], ids=["unknown-name", "extra-command", "separator", "quantifier", "literal", "no-signedness", "same-sides",
        "type-minimum", "type-maximum", "over-maximum", "excluded-middle", "times-zero", "minus-itself",
        "input-only", "impossible-case", "chain", "pointer-order", "distance-from-one-pointer",
        "different-objects-from-one-pointer",
        "distance-fixed-before-the-call", "lacks-the-end", "lacks-no-byte", "lacks-an-unknown-byte",
        "every-of-none", "every-of-an-unknown-number", "every-too-often", "every-without-its-index",
        "every-named-like-a-parameter", "index-outside-its-every", "every-always-true", "every-false-for-one-index",
        "too-many-ways", "sum-of-an-unknown-number", "sum-too-often", "sum-without-its-index", "sum-of-constants",
        "sum-of-conditions", "sum-if-always", "sum-if-never", "sum-if-memory-is-there", "sum-if-addresses-are-equal",
        "sum-if-a-pointer-has-an-address", "sum-below-its-maximum", "sum-over-its-maximum", "sum-of-nothing-is-zero",
        "entries-in-nothing", "entries-in-less-than-nothing", "entry-of-an-unknown-smallest-size", "entry-of-no-size",
        "entry-named-like-a-parameter", "end-that-depends-on-the-entry", "entry-outside-its-condition", "same-entry-each-time",
        "entries-without-memory", "entry-never-large-enough", "entry-condition-always-true", "entry-condition-never-true",
        "entry-condition-is-a-number", "list-without-a-condition", "list-that-goes-nowhere", "list-at-null",
        "list-of-any-memory", "list-inside-objects", "list-of-objects-in-one-case", "list-named-like-a-parameter",
        "list-entry-outside-its-condition", "list-condition-never-true"])
def test_expression_that_is_not_a_checkable_claim_is_refused(text: str, why: str) -> None:
    with pytest.raises(NotRendered) as refused:
        Scene.of(*NEEDS).statement(ensures(text))
    assert refused.value.reason is V.UndecidedReason.PROPERTY_NOT_EXPRESSIBLE
    assert why in refused.value.explanation


@pytest.mark.parametrize("needs", [
    ("n.toNat > 5", "n.toNat <= 5"),
    ("n.toNat < 0",),
    ("result.toNat = 1",),
    ("length = buffer.size",),
    ("every(i, 4, i < 3 ∧ u8(p + i) = 0)",),
], ids=["contradiction", "impossible", "about-the-result", "outside-the-language", "impossible-for-one-index"])
def test_preconditions_that_allow_nothing_or_mean_nothing_are_refused(needs: tuple[str, ...]) -> None:
    with pytest.raises(NotRendered, match="precondition"):
        Scene.of(*needs).statement(NO_UB)


@pytest.mark.parametrize("changes", [{"result_type": "Option Nat"}, {"model_symbol": "Model.other.run"}],
                         ids=["unknown-type", "unknown-module"])
def test_model_that_cannot_be_called_is_refused(changes: dict[str, Any]) -> None:
    with pytest.raises(NotRendered) as refused:
        Scene.of(**changes).statement(NO_UB)
    assert refused.value.reason is V.UndecidedReason.TOOL_FAILURE


def test_variables_are_there_with_unknown_contents() -> None:
    """Without them the model would be stuck, so a false statement would say nothing about the code."""
    rows = (ModelVariable("g_seq@a.cpp", "ns::g_seq", "unsigned int", 4, False),)
    scene = Scene.of(*NEEDS, variables=rows)
    source = scene.statement(NO_UB).source
    assert "m.hasState Model." in definition(source, "variables'")
    assert "variables' mem' = true" in definition(source, "Allowed")
    row = claim(Target())
    (line,) = [text for text in scene.reading(row, scene.frozen(row)).lines if "ns::g_seq (unsigned int)" in text]
    assert "may hold anything" in line
    assert "variables'" not in Scene.of(*NEEDS).statement(NO_UB).source


def test_reading_names_what_the_model_leaves_out_only_where_the_code_has_it() -> None:
    def lines(*rows: ModelVariable, registers: bool = False) -> list[str]:
        scene = Scene.of(*NEEDS, variables=rows)
        if registers:
            made = replace(left_open("__cxa_atexit", "i32 (ptr, ptr, ptr)"), assumption_id="library:__cxa_atexit")
            scene = replace(scene, manifest=replace(
                scene.manifest, generated_assumptions=(*scene.manifest.generated_assumptions, made),
                functions=tuple(replace(row, assumption_ids=(*row.assumption_ids, made.assumption_id))
                                for row in scene.manifest.functions)))
        row = claim(Target())
        found = scene.reading(row, scene.frozen(row)).lines
        return [text for text in found if "declare" in text or "registers to run" in text]

    late = ModelVariable("table", "ns::table", "const Table", 40, False, True)
    fixed = ModelVariable("limit", "limit", "const int", 4, True, True)
    assert lines() == lines(ModelVariable("hits", "hits", "int", 4, False), fixed) == []
    (line,) = lines(late, fixed)
    assert "Whether something writes to ns::table after it was set up" in line and "does not answer a finding" in line
    (line,) = lines(ModelVariable("stdout", "stdout", "type not recorded", 8, False, None))
    assert "Whether stdout is declared const." in line
    (line,) = lines(registers=True)
    assert "destructors of static objects" in line and "does not answer a finding" in line


@pytest.mark.parametrize("asked", [
    NO_UB, ensures(COPIED), Property(T.GUARDED_EFFECT, effect="result.toInt = 0", guard="n.toNat ≥ 2"),
    Property(T.BOUNDED_OUTPUT, measure="allocated()", bound="100"),
], ids=lambda asked: str(asked.template))
def test_only_a_normal_return_can_meet_a_statement(asked: Property) -> None:
    """A copy that breaks both the bounds and the overlap rule is reported as a bounds fault only.

    So no statement may ask for the absence of one kind of fault. Every outcome that the support
    library has, apart from a normal return, makes ``Holds`` false.
    """
    source = whole(Scene.of(*NEEDS).statement(asked))
    assert "| .ok r a => q r a\n  | _ => False" in definition(source, "returned'")
    assert definition(source, "Holds").endswith("returned' (outcome fuel' mem' p n out cap) (Claimed mem' p n out cap)")
    assert definition(source, "statement").endswith(
        "∀ (mem' : CxxModel.Mem) (p : CxxModel.Ptr) (n : BitVec 64) (out : CxxModel.Ptr) (cap : BitVec 64), "
        "Allowed mem' p n out cap →\n    ∃ fuel' : Nat, Holds fuel' mem' p n out cap")
    outcomes = re.search(r"inductive Outcome .*?(?=\n\n)", SUPPORT.read_text(encoding="utf-8"), re.DOTALL)
    assert outcomes is not None
    assert (set(re.findall(r"^\s*\| (\w+)", outcomes.group(), re.MULTILINE))
            == {"ok", *re.findall(r"^  \| \.(\w+).* => isFalse fun h => h$", source, re.MULTILINE)})


def test_numbers_are_compared_without_wrapping() -> None:
    """Each number is widened before it is multiplied. The product of two ``BitVec`` would wrap."""
    source = Scene.of(parameters=SCALE).statement(ensures("result.toNat = count.toNat * each.toNat")).source
    assert definition(source, "Claimed").endswith(
        "((BitVec.toNat result' : Int) = ((BitVec.toNat count : Int) * (BitVec.toNat each : Int)))")


def test_reading_memory_that_is_not_there_does_not_meet_a_claim() -> None:
    claimed = definition(Scene.of().statement(ensures("result.toNat = u8(p) ∨ result.toInt < 0")).source, "Claimed")
    assert "isSome = true" in claimed
    allowed = definition(Scene.of("p = null ∨ u8(p) > 3").statement(NO_UB).source, "Allowed")
    assert "isSome = true" in allowed


def test_each_condition_of_a_long_statement_has_its_own_definition() -> None:
    needs = [" ∧ ".join(f"i32(p + {4 * number}) ≤ {start}" for number in range(start, start + 20)) for start in (0, 20)]
    short, long = (Scene.of(*rows).statement(NO_UB).source for rows in (needs[:1], needs))
    assert "Allowed0" not in short and "instDecidableAnd" not in short
    both = "Allowed0 mem' p n out cap ∧\n  Allowed1 mem' p n out cap\n"
    assert both in long.split("def Allowed (")[1].split("instance")[0]
    condition = short.split("def Allowed (")[1].split("constants' mem' = true ∧\n  ")[1].split("\n\n")[0]
    assert condition == long.split("def Allowed0 (")[1].split(" : Prop :=\n  ")[1].split("\n\n")[0]
    assert "≤ (20 : Int)" in long.split("def Allowed1 (")[1].split("instance")[0]


def test_a_repeated_condition_is_long_sooner() -> None:
    """Lean gives up on 150 parts for each index, but not on as many that are said once."""
    body = " ∧ ".join(f"i32(p + 64 * i + {4 * number}) ≤ {number}" for number in range(13))
    once, every = (Scene.of(row).statement(NO_UB).source for row in (
        body.replace("i32(p + 64 * i", "i32(p + 64 * 3"), f"every(i, 8, {body})"))
    assert "instDecidableAnd" not in once
    assert "Nat.decidableBallLT" in every and "def Allowed0 (" in every


def test_a_string_that_does_not_end_neither_has_nor_lacks_a_byte() -> None:
    allowed = definition(Scene.of("¬lacks(p, 0x25)").statement(NO_UB).source, "Allowed")
    assert "¬(lacks' mem' p (37 : Int) = true)" in allowed and "((length' mem' p).isSome = true)" in allowed


def test_reading_says_a_repeated_condition_in_words() -> None:
    row, scene = claim(Target()), Scene.of("every(i, 16, i < n.toNat → readable(p + 24 * i, 24))")
    text = "\n".join(scene.reading(row, scene.frozen(row)).lines)
    assert ("for each of the 16 values of i from 0 to 15, [if [i is less than n (unsigned)] then "
            "[(p + (24 × i) bytes) points to at least 24 bytes of live memory]]") in text


def test_sum_is_exact_and_needs_only_the_numbers_that_count() -> None:
    row = claim(Target())
    scene = Scene.of("total(i, 3, u32(p + 8 * i + 4) if u32(p + 8 * i) ≥ n.toNat) ≤ 4294967296")
    allowed = definition(scene.statement(NO_UB).source, "Allowed")
    there, kept = ("((number' mem' (moved' p ((8 : Int) * (i'' : Int))) 4).isSome = true)",
                   "((((number' mem' (moved' p ((8 : Int) * (i'' : Int))) 4).getD 0 : Nat) : Int) ≥ (BitVec.toNat n : Int))")
    assert f"(∀ i'' : Nat, i'' < 3 → ({there} ∧ ({kept} → " in allowed
    assert f"((total' 3 fun i'' => if {kept} then " in allowed and "else 0) ≤ (4294967296 : Int))" in allowed
    text = "\n".join(scene.reading(row, scene.frozen(row)).lines)
    assert ("(the sum of the unsigned 32-bit number stored at ((p + (8 × i) bytes) + 4 bytes) over all of the 3 values of i "
            "from 0 to 2 for which [the unsigned 32-bit number stored at (p + (8 × i) bytes) is at least n (unsigned)]) is at most "
            "4294967296") in text
    assert "total(i, n, E if C): The sum of the number E" in text and "every(i, n, C):" not in text


def test_sum_can_count_the_pointers_that_equal_another_one() -> None:
    allowed = definition(Scene.of("u64(p) = total(i, 256, 1 if i < u64(p + 40) ∧ ptr(entry(p, 40, i) + 32) = ptr(p + 88))"
                                  ).statement(NO_UB).source, "Allowed")
    entry = "(moved' (CxxMaps.entry mem' 40 p (i'' : Int)) (32 : Int))"
    assert f"→ (((CxxMaps.hasEntry mem' 40 p (i'' : Int) = true) ∧ ((pointer' mem' {entry}).isSome = true)" in allowed
    assert f"(((pointer' mem' {entry}).getD .null) = ((pointer' mem' (moved' p (88 : Int))).getD .null))) then (1 : Int)" in allowed


def test_entries_that_follow_each_other_need_what_is_read_for_each_of_them() -> None:
    row = claim(Target())
    scene = Scene.of("chained(i, n.toNat, 8, i32(p + i + 4), u8(p + i) = 1 → readable(ptr(p + i + 8), 4))")
    allowed = definition(scene.statement(NO_UB).source, "Allowed")
    size, kind, place = (f"number' mem' (moved' {at}) {many}" for at, many in (
        ("(moved' p (i'' : Int)) (4 : Int)", 4), ("p (i'' : Int)", 1), ("(moved' p (i'' : Int)) (8 : Int)", 8)))
    ends = f"(BitVec.toNat n : Int) 8 (fun i'' => (BitVec.toInt (BitVec.ofNat 32 (({size}).getD 0))))"
    is_one = f"((({kind}).getD 0 : Nat) : Int) = (1 : Int)"
    there = f"(({size}).isSome = true) ∧ ((({kind}).isSome = true) ∧ (({is_one}) → "
    assert f"(chainThere' {ends} (fun i'' => decide ({there}" in allowed
    assert f"(chained' {ends} (fun i'' => decide (({is_one}) → (readable' mem' " in allowed
    assert place not in allowed and "(pointer' mem' (moved' (moved' p (i'' : Int)) (8 : Int))).isSome = true" in allowed
    text = "\n".join(scene.reading(row, scene.frozen(row)).lines)
    assert ("entries follow each other without a gap from 0 to exactly [n (unsigned)], or there are none and it is 0, where the "
            "entry that starts at i is [the signed 32-bit number stored at ((p + i bytes) + 4 bytes)] long and that is at "
            "least 8, and for each of them, [if [the unsigned 8-bit number stored at (p + i bytes) equals 1] then ") in text
    assert "chained(i, n, k, E, C): Entries follow each other without a gap." in text and "every(i, n, C):" not in text


def test_entries_and_the_condition_on_each_of_them_have_to_occur() -> None:
    text = "chained(i, n.toNat, 2, u8(p + i + 1), u8(p + i) = 7 → u8(p + i + 1) = 4)"
    row, scene = claim(Target(), cwe="CWE-20", hint=None), Scene.of(*NEEDS)
    occurs = [show(case) for case in situations(condition(text, Scope((("p", "Ptr"), ("n", "BitVec 64")))))]
    assert occurs == ["0 < n.toNat", "chained(i, n.toNat, 2, u8(p + i + 1)) ∧ "
                                     "¬chained(i, n.toNat, 2, u8(p + i + 1), ¬(u8(p + i) = 7))"]
    asked = ensures("result.toInt ≥ 0 → chained(i, result.toNat, 2, u8(out + i + 1), u8(out + i) = 7 → u8(out + i + 1) = 4)")
    assert "def situations : Nat := 3\n" in scene.statement(asked).source
    warnings = scene.reading(row, scene.frozen(row, asked)).warnings
    assert any(line.startswith("Nothing is claimed when this is false: u8(out + i) = 7. Here i is ") for line in warnings)
    assert any(line.startswith("Nothing is claimed about any entry when result.toNat is 0, in chained(") for line in warnings)
    broken = ensures("¬chained(i, result.toNat, 2, u8(out + i))")
    assert any(line.startswith("There is more than one way to meet ¬(chained(") or
               line.startswith("There is more than one way to meet ¬chained(")
               for line in scene.reading(row, scene.frozen(row, broken)).warnings)


def test_a_list_is_followed_in_the_memory_that_the_condition_is_about() -> None:
    row, need = claim(Target()), "linked(x, p, ptr(x + 8), from_heap(x) ∧ u8(x) ≤ 9)"
    says = "linked(x, ptr(out), ptr(x + 8), created(x) ∧ from_heap(x) ∧ u8(x) = old(u8(p)))"
    scene = Scene.of(need, *NEEDS)
    source = scene.statement(ensures(f"result.toInt = 0 → {says}")).source
    link = "(fun x'' => ((pointer' {0} (moved' x'' (8 : Int))).getD .null))"
    assert f"(linkThere' mem' p {link.format('mem' + chr(39))} (fun x'' => decide (" in definition(source, "Allowed")
    assert f"(linked' mem' p {link.format('mem' + chr(39))} (fun x'' => decide (" in definition(source, "Allowed")
    claimed = definition(source, "Claimed")
    assert f"(linked' after' ((pointer' after' out).getD .null) {link.format('after' + chr(39))} (fun x'' => " in claimed
    assert "created' mem' after' x''" in claimed and "number' mem' p 1" in claimed
    text = "\n".join(scene.reading(row, scene.frozen(row)).lines)
    assert ("[p] is null, or a list starts there: its entries are at x, which is first [p] and then each time [the pointer "
            "stored at (x + 8 bytes)] until that is null, no entry comes twice, and for each of them, [") in text
    assert "linked(x, P, E, C): " in text and "chained(i, n, k, E, C)" not in text


def test_a_list_and_the_condition_on_each_of_its_entries_have_to_occur() -> None:
    said = "linked(x, ptr(out), ptr(x + 8), from_heap(x) ∧ (u8(x) = 7 → u8(x + 1) = 4))"
    row, scene = claim(Target(), cwe="CWE-20", hint=None), Scene.of(*NEEDS)
    asked = ensures(f"result.toInt ≥ 0 → {said}")
    occurs = [show(case) for case in situations(condition(said, Scope((("p", "Ptr"), ("out", "Ptr")), result="BitVec 32")))]
    assert occurs[0] == "ptr(out) ≠ null" and "¬(u8(x) = 7)" in occurs[1] and occurs[1].count("¬") == 2 and len(occurs) == 2
    assert "def situations : Nat := 3\n" in scene.statement(asked).source
    warnings = scene.reading(row, scene.frozen(row, asked)).warnings
    assert any(line.startswith("Nothing is claimed when this is false: u8(x) = 7. Here x is ") for line in warnings)
    assert any(line.startswith("Nothing is claimed about any entry when ptr(out) is null, in linked(") for line in warnings)


@pytest.mark.parametrize(("text", "cases", "warned"), [
    ("every(i, 4, i < result.toInt → u8(out + i) = old(u8(p + i)))", 1,
     "Nothing is claimed when this is false: i < result.toInt. Here i is any number from 0 to 3."),
    ("every(i, 4, result.toInt < 0 ∨ u8(out + i) = old(u8(p + i)))", 2,
     "There is more than one way to meet result.toInt < 0 ∨ every(i, 4, u8(out + i) = old(u8(p + i)))."),
    ("¬every(i, 4, u8(out + i) = old(u8(p + i)))", 4,
     "There is more than one way to meet ¬every(i, 4, u8(out + i) = old(u8(p + i)))."),
], ids=["condition-inside", "way-out-for-all", "one-index-is-enough"])
def test_every_way_past_a_repeated_condition_is_checked_and_named(text: str, cases: int, warned: str) -> None:
    row, scene = claim(Target(), cwe="CWE-20", hint=None), Scene.of(*NEEDS)
    assert f"def situations : Nat := {cases}\n" in scene.statement(ensures(text)).source
    assert any(line.startswith(warned) for line in scene.reading(row, scene.frozen(row, ensures(text))).warnings)


def test_part_about_only_the_outer_index_stays_with_its_index() -> None:
    term = condition("every(i, 8, every(j, 8, i < j → ptr(p + 8 * i) = null ∨ ptr(p + 8 * i) ≠ ptr(p + 8 * j)))",
                     Scope((("p", "Ptr"),)))
    assert situations(term)
    for case in situations(term):
        assert truth(case)


def test_reading_says_which_inputs_a_distance_leaves_out() -> None:
    row, scene = claim(Target()), Scene.of("distance(ptr(p), ptr(p + 8)) ≥ 0")
    line = next(text for text in scene.reading(row, scene.frozen(row)).lines if "distance(ptr(p), ptr(p + 8)) ≥ 0" in text)
    assert "both in the same live object" in line
    assert "not there are left out too" in line
    assert "isSome = true" in definition(scene.statement(NO_UB).source, "Allowed")


@pytest.mark.parametrize("text", ["same(out, p, 4)", "¬same(out, p, 4)"], ids=["equal", "different"])
def test_bytes_whose_value_is_open_are_neither_equal_nor_different(text: str) -> None:
    source = with_definitions(Scene.of(*NEEDS).statement(ensures(text)))
    assert "exact' after' out" in source and "exact' after' p" in source
    assert "| .undef | .nan _ _ => false" in definition(source, "exact'")


def test_every_condition_in_the_claim_has_to_occur() -> None:
    scene = Scene.of(*NEEDS)
    assert scene.reading(claim(Target()), scene.frozen(claim(Target()))).must_occur == (
        "At least one input is allowed. In the Lean text: satisfiable.",)
    source = scene.statement(Property(T.GUARDED_EFFECT, effect="result.toInt = 0", guard="n.toNat ≥ 2")).source
    assert "def situations : Nat := 2" in source
    assert "Allowed mem' p n out cap" in definition(source, "exercised")


def test_reading_states_what_is_assumed_claimed_and_left_out() -> None:
    row = claim(Target(), cwe="CWE-20", statement="parse accepts a wrong length.", hint=None)
    scene = Scene.of("plain(p, n.toInt)", "n.toNat = 16", "allocations_succeed")
    reading = scene.reading(row, scene.frozen(row, ensures(COPIED), disputed_assumption_ids=("caller-length",)))
    text = "\n".join(reading.lines)
    for part in (
        "parse (src/packet.cpp:11-20) returns normally after finitely many steps, without any undefined behaviour",
        "In the exact notation: result.toInt ≥ 0 → same(out, p + 2, result.toNat) ∧ result.toNat ≤ cap.toNat",
        "Precondition 2, which its author describes as \"need 1\", is used as: n (unsigned) equals 16.",
        "every request for memory made during the call succeeds",
        "THE FINDING DISPUTES IT",
        "The returned value (signed) is at least 0. In the Lean text: Occurs 0.",
        "Code outside these functions: parse, read_u16.",
        "initialized(p, n): readable(p, n), and every one of the bytes has been written.",
    ):
        assert part in text
    for hidden in ("caller-length", "p1", "It is where the failure would show", "chooser", row.claim_id):
        assert hidden not in text
    warned = "\n".join(reading.warnings)
    for part in ("n is unsigned in the source (size_t) but is read as signed", "allows only one value: n.toNat = 16",
                 "need memory to run out are assumed away", "Nothing is claimed when this is false: result.toInt ≥ 0"):
        assert part in warned


def test_reading_warns_about_a_second_way_to_meet_the_claim() -> None:
    row = claim(Target(), cwe="CWE-20", hint=None)
    scene = Scene.of(*NEEDS)
    asked = ensures("result.toNat ≤ n.toNat ∨ result.toInt = -1")
    assert any("more than one way" in text for text in scene.reading(row, scene.frozen(row, asked)).warnings)


def test_reading_says_when_the_failure_was_chosen() -> None:
    row = lead(Target())
    scene = Scene.of(*NEEDS)
    frozen = scene.frozen(row, claimed_error_kinds=(V.ModelErrorKind.OUT_OF_BOUNDS_READ,),
                          derived_failure="parse reads past the end of p")
    assert "The finding names no failure. This one was chosen for it: parse reads past the end of p" in scene.reading(
        row, frozen).claimed


def test_reading_records_input_limits_the_contract_does_not_list() -> None:
    row = claim(Target())
    shape = (("this_", "Reader *", "Ptr"), ("text", "const Text &", "Ptr"), ("n", "size_t", "BitVec 64"))

    def gaps(*needs: str) -> tuple[str, ...]:
        scene = Scene.of(*needs, parameters=shape)
        frozen = scene.frozen(row)
        reading = scene.reading(row, frozen)
        assert not any(text in frozen.statement.source for text in reading.gaps)
        return reading.gaps

    assert [text.split(" is ")[0] for text in gaps()] == ["Input this_", "Input text"]
    assert [text.split(" is ")[0] for text in gaps("plain(this_, 8) ∧ n.toNat < 4")] == ["Input text"]
    # A condition that need not hold leaves the limit unrecorded.
    assert len(gaps("n.toNat = 0 ∨ plain(text, 8)", "n.toNat = 0 → plain(this_, 8)")) == 2
    assert gaps("plain(this_, 8)", "readable(text, 8)") == ()


def test_reading_records_callers_whose_limits_the_contract_does_not_list() -> None:
    called = Target(scope=("serve", "parse", "read_u16"))
    row = claim(called)

    def gaps(target: Target, *needs: str) -> tuple[str, ...]:
        scene = Scene.of(*needs, target=target)
        return scene.reading(row, scene.frozen(row)).gaps

    unlisted, = gaps(called)
    assert "is called by serve. No precondition records what they pass" in unlisted
    assert gaps(called, "n.toNat < 4") == ()
    # Code outside the component may call an entry point with anything.
    assert gaps(Target()) == ()


def test_reading_is_refused_for_a_changed_statement() -> None:
    row, scene = claim(Target()), Scene.of(*NEEDS)
    frozen = scene.frozen(row)
    (shared,) = frozen.statement.modules
    weaker = replace(shared, source=shared.source.replace("| _ => False", "| _ => True"))
    source = frozen.statement.source.replace("plain'", "strict'")
    assert weaker != shared and source != frozen.statement.source
    for changed in (replace(frozen.statement, modules=(weaker,)), replace(frozen.statement, source=source)):
        with pytest.raises(ValueError, match="not what"):
            scene.reading(row, replace(frozen, statement=changed))


THROWS = Property(T.NO_UNDEFINED_BEHAVIOR, may_throw=True)
GRANTED = Property(T.GUARDED_EFFECT, effect="result.toInt = 0 ∨ u8(out) = 1", guard="n.toNat ≥ 2", may_throw=True)
LARGEST = Property(T.BOUNDED_OUTPUT, measure="allocated()", bound="100", may_throw=True)


def body(source: str, name: str) -> str:
    return definition(source, name).split(":=\n", 1)[1].strip()


@pytest.mark.parametrize(("asked", "after_a_throw"), [
    (THROWS, "True"),
    (replace(ensures(COPIED), may_throw=True), "True"),
    (LARGEST, "≤ (100 : Int)"),
    (GRANTED, "= (1 : Int)) → ((BitVec.toNat n : Int) ≥ (2 : Int))"),
    (replace(GRANTED, effect="result.toInt = 0"), "True"),
], ids=["no-undefined-behaviour", "postcondition", "bounded-output", "guarded-effect", "effect-in-the-result"])
def test_exception_is_accepted_only_when_chosen(asked: Property, after_a_throw: str) -> None:
    scene = Scene.of(*NEEDS)
    chosen, plain = (whole(scene.statement(replace(asked, may_throw=on))) for on in (True, False))
    assert "| .threw .. => isFalse" in plain and "Thrown" not in plain
    assert after_a_throw in body(chosen, "Thrown") and "result'" not in body(chosen, "Thrown")
    assert body(chosen, "Claimed") == body(plain, "Claimed")
    for end in (".ub ..", ".aborted ..", ".stuck ..", ".outOfFuel"):
        assert f"| {end} => isFalse" in chosen


@pytest.mark.parametrize("asked", [
    replace(GRANTED, effect="result.toNat = u8(out)"),
    replace(GRANTED, effect="result.toInt = 0 ∧ u8(out) = 1"),
    replace(LARGEST, measure="result.toNat + allocated()", bound="100"),
], ids=["compared", "both", "sum"])
def test_effect_that_needs_the_result_cannot_be_checked_after_an_exception(asked: Property) -> None:
    scene = Scene.of(*NEEDS)
    scene.statement(replace(asked, may_throw=False))
    with pytest.raises(NotRendered, match="may_throw") as refused:
        scene.statement(asked)
    assert refused.value.reason is V.UndecidedReason.PROPERTY_NOT_EXPRESSIBLE


@pytest.mark.parametrize("asked", [THROWS, GRANTED, LARGEST], ids=lambda row: row.template.value)
def test_a_normal_return_has_to_occur_too(asked: Property) -> None:
    scene = Scene.of(*NEEDS)
    chosen, plain = (scene.statement(replace(asked, may_throw=on)).source for on in (True, False))
    before, after = (int(definition(text, "situations").split(":=")[1]) for text in (plain, chosen))
    assert after == before + 1
    assert f"(which' = {before} ∧ True)" in body(chosen, "Situation")
    assert f"which' = {before}" not in body(chosen, "ThrownSituation")


def test_reading_says_that_an_exception_is_accepted_and_what_that_leaves_out() -> None:
    scene, row = Scene.of(*NEEDS), claim(Target())

    def reading(asked: Property) -> str:
        if asked.template is not T.NO_UNDEFINED_BEHAVIOR:
            row_of = replace(row, cwe=None, hint=None)
            return "\n".join(scene.reading(row_of, scene.frozen(
                row_of, asked, claimed_error_kinds=(V.ModelErrorKind.OUT_OF_BOUNDS_READ,))).lines)
        return "\n".join(scene.reading(row, scene.frozen(row, asked)).lines)

    off, on = reading(NO_UB), reading(THROWS)
    assert "throwing an exception" not in off and "An exception, an abort" in off
    for part in ("by returning normally or by throwing an exception", "whatever its type",
                 "What callers do with an exception", "The function returns normally, without an exception.",
                 "If the finding is about the exception itself"):
        assert part in on and part not in off
    after = reading(replace(ensures(COPIED), may_throw=True))
    assert "If it throws, nothing is claimed about the result or about memory." in after
    assert "What the call had already changed in memory is not checked when it throws." in after
    granted = reading(GRANTED)
    assert "In the exact notation: u8(out) = 1 → n.toNat ≥ 2" in granted
    assert "Part of the effect is about the returned value and is not checked when it throws." in granted
    assert "If it throws, this is true of the memory it leaves" in reading(LARGEST)


STOPS = Property(T.NO_UNDEFINED_BEHAVIOR, may_abort=True)
REFUSES = Property(T.GUARDED_EFFECT, effect="result.toInt = 0", guard="n.toNat ≥ 2", may_abort=True)
STOPPING = Scene.of(*NEEDS).ending("assert_failed", "_ZSt9terminatev", "abort")


@pytest.mark.parametrize("asked", [
    STOPS, REFUSES, replace(ensures("result.toNat ≤ cap.toNat"), may_abort=True),
    Property(T.BOUNDED_OUTPUT, measure="result.toNat", bound="100", may_abort=True)],
    ids=lambda row: row.template.value)
def test_stop_is_accepted_only_when_chosen_and_only_in_functions_that_end_the_program(asked: Property) -> None:
    plain = whole(STOPPING.statement(replace(asked, may_abort=False)))
    assert plain == whole(Scene.of(*NEEDS).statement(replace(asked, may_abort=False)))
    assert "| .aborted .. => isFalse" in plain and "Stopped" not in plain
    chosen = whole(STOPPING.statement(asked))
    assert body(chosen, "Place") == " ∨ ".join(
        f'by\' = "{name}"' for name in ("abort", "assert_failed", "std::terminate"))
    assert "(Stopped mem' p n out cap)" in body(chosen, "Holds")
    assert body(chosen, "Stopped") == "Place by' ∧ True"
    assert body(chosen, "Claimed") == body(plain, "Claimed")
    for end in (".ub ..", ".threw ..", ".stuck ..", ".outOfFuel"):
        assert f"| {end} => isFalse" in chosen


def test_stop_and_exception_are_separate_choices() -> None:
    both, throws, stops = (whole(STOPPING.statement(row)) for row in (
        replace(THROWS, may_abort=True), THROWS, STOPS))
    assert body(both, "Holds").endswith("(Thrown mem' p n out cap) (Stopped mem' p n out cap)")
    assert "| .threw _ a => t a" in both and "| .aborted w a => s w a" in both
    assert "| .aborted .. => isFalse" in throws
    assert "| .threw .. => isFalse" in stops


@pytest.mark.parametrize("scene", [
    Scene.of(*NEEDS), Scene.of(*NEEDS).ending("longjmp", "pthread_exit", "my_longjmp"),
    Scene.of(*NEEDS).ending("assert_failed", function_id="serve"),
], ids=["compiled-out", "program-goes-on", "only-in-a-caller"])
def test_stop_is_not_accepted_when_nothing_in_reach_ends_the_program(scene: Scene) -> None:
    with pytest.raises(NotRendered, match="may_abort: nothing that .* can reach ends the program"):
        scene.statement(STOPS)


def test_stop_in_a_called_function_is_accepted_too() -> None:
    assert '"assert_failed"' in Scene.of(*NEEDS).ending("assert_failed", function_id="read_u16").statement(STOPS).source


@pytest.mark.parametrize("asked", [GRANTED, LARGEST, REFUSES, STOPS], ids=[
    "part-of-the-effect", "allocated", "result-only", "no-ub"])
def test_memory_is_checked_at_a_stop_as_it_is_after_an_exception(asked: Property) -> None:
    source = STOPPING.statement(replace(asked, may_throw=True, may_abort=True)).source
    assert body(source, "Stopped") == f"Place by' ∧ {body(source, 'Thrown')}"
    assert (body(source, "Thrown") == "True") is (asked in (REFUSES, STOPS))
    assert body(source, "Stopped") == body(
        STOPPING.statement(replace(asked, may_throw=False, may_abort=True)).source, "Stopped")


@pytest.mark.parametrize(("asked", "part", "reason"), [
    (replace(REFUSES, effect="result.toNat = u8(out)"), "a stop returns no result", V.UndecidedReason.PROPERTY_NOT_EXPRESSIBLE),
    (replace(ensures(COPIED), may_abort=True), "whether that has to be true already when the program stops",
     V.UndecidedReason.STOP_NOT_ACCEPTED),
    (replace(ensures("u8(out) = 1"), may_abort=True), "whether that has to be true already when the program stops",
     V.UndecidedReason.STOP_NOT_ACCEPTED),
], ids=["compared-with-memory", "copied", "written"])
def test_stop_is_refused_where_part_of_the_property_would_go_unchecked(
        asked: Property, part: str, reason: V.UndecidedReason) -> None:
    STOPPING.statement(replace(asked, may_abort=False))
    with pytest.raises(NotRendered, match=f"may_abort: .*{part}") as refused:
        STOPPING.statement(asked)
    assert refused.value.reason is reason


def test_normal_return_has_to_occur_too_when_a_stop_is_accepted() -> None:
    source = STOPPING.statement(STOPS).source
    assert definition(source, "situations").endswith("1")
    assert body(source, "Situation") == "(which' = 0 ∧ True)"
    assert body(source, "StoppedSituation") == "Place by' ∧ (False)"
    # A stop can show that a failing guard was noticed. The effect needs a return.
    refusing = body(STOPPING.statement(REFUSES).source, "StoppedSituation")
    assert "which' = 1" in refusing and "which' = 0" not in refusing and "which' = 2" not in refusing


def test_reading_says_that_the_program_may_stop() -> None:
    row = claim(Target())

    def reading(asked: Property) -> str:
        made = row if asked.template is T.NO_UNDEFINED_BEHAVIOR else replace(row, cwe=None, hint=None)
        return "\n".join(STOPPING.reading(made, STOPPING.frozen(
            made, asked, claimed_error_kinds=(V.ModelErrorKind.OUT_OF_BOUNDS_READ,))).lines)

    off, on = reading(NO_UB), reading(STOPS)
    for part in ("by returning normally or by stopping the program", "THE PROGRAM MAY STOP.",
                 "assert_failed (called by parse) and std::terminate (called by parse)",
                 "can be a denial of service", "It does not show that the code is safe.",
                 "enters the statement as a place where the program may stop",
                 "The function returns normally, without a stop of the program.",
                 "An exception, a stop of the program anywhere else and anything",
                 "Stopping the program counts as avoiding the failure."):
        assert part in on and part not in off
    after = reading(replace(ensures("result.toNat ≤ cap.toNat"), may_abort=True))
    assert "If the program stops, nothing is claimed about the result or about memory." in after
    granted = reading(replace(GRANTED, may_throw=False, may_abort=True))
    assert "If the program stops, this is true of the memory it leaves" in granted
    assert "Part of the effect is about the returned value and is not checked when the program stops." in granted
    refusing = reading(REFUSES)
    assert "If the program stops, nothing is returned, so the effect counts as not having happened." in refusing
    assert "- The effect is about the returned value and is not checked when the program stops." in refusing
    assert "On a normal return or a stop of the program: It is not true that" in refusing
    both = reading(replace(THROWS, may_abort=True))
    assert "by returning normally, by throwing an exception or by stopping the program" in both
    assert "without an exception or a stop of the program" in both


def test_model_may_have_its_definition_deeper_in_its_module() -> None:
    """A closed version of a model has the usual parameters and a name of its own."""
    usual, closed = (Scene.of(*NEEDS, **changes).statement(NO_UB).source for changes in (
        {}, {"model_symbol": "Model.t.parse.Closed.run"}))
    assert "Model.t.parse.run p n" in usual and "Closed" not in usual
    assert closed.count("Model.t.parse.Closed.run p n") == usual.count("Model.t.parse.run p n")
    assert "import Model.t.parse\n" in closed and "Model.t.parse.run" not in closed
    with pytest.raises(NotRendered, match="names Model.t.parser.run, which is in none of its modules"):
        Scene.of(*NEEDS, model_symbol="Model.t.parser.run").statement(NO_UB)


WEIGHED = (*COPY, ("weight", "double", "Fp 64"))


def test_a_number_that_the_function_receives_can_have_every_value() -> None:
    scene = Scene.of(*NEEDS, parameters=WEIGHED, result="Fp 64")
    source = scene.statement(ensures("finite(result)")).source
    assert "(weight : CxxModel.Fp 64)" in source and "(result' : CxxModel.Fp 64)" in source
    row = claim(Target())
    assert any(line.startswith("- Input weight: any value of type double (Fp 64 in the model), also an infinity or a NaN.")
               for line in scene.reading(row, scene.frozen(row)).lines)
    assert scene.question(NO_UB).ways_out == Scene.of(*NEEDS).question(NO_UB).ways_out


@pytest.mark.parametrize(("needs", "asked"), [(("finite(weight)",), NO_UB), ((), ensures("¬nan(weight)"))])
def test_no_condition_names_a_number_that_the_function_receives(needs: tuple[str, ...], asked: Property) -> None:
    with pytest.raises(NotRendered, match="weight is a floating-point number, and no condition can name one"):
        Scene.of(*NEEDS, *needs, parameters=WEIGHED).statement(asked)
