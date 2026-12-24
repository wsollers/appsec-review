"""Limits inside one array or block: which findings are about them, and when a proof may still dismiss one."""
from __future__ import annotations

from dataclasses import replace
from typing import Any

import pytest

from appsec_review.lean.determination import vocabulary as V
from appsec_review.lean.determination.acceptance import check_determination, refutation_obstacles
from appsec_review.lean.determination.claims import Claim
from appsec_review.lean.determination.identity import OutsideSource
from appsec_review.lean.determination.member_bounds import MEMBER_ASSUMPTION
from appsec_review.lean.determination.model import ModelParameter, OwnObject
from appsec_review.lean.determination.stated_limits import beyond_use
from tests.unit.lean_determination.examples import Target, claim, confirmed, freeze, refuted
from tests.unit.lean_determination.scenes import NO_UB, Scene, ensures
from tests.unit.lean_determination.test_acceptance import reopened
from tests.unit.lean_determination.test_member_bounds import LIMIT, WHOLE, about, scene

R = V.UndecidedReason
ARRAY = "A long name is written past the end of the array."
ALL_OF_IT = "A long name is written past the end of the whole array."
BLOCK = "A long name is written past the end of the heap block."
IN_USE = "The loop reads past the received bytes."
HEADERS = OutsideSource("compile image", "a" * 64)
BYTES = "std::vector<unsigned char, std::allocator<unsigned char> >"
READER = (("p", "const uint8_t *", "Ptr"), ("n", "size_t", "BitVec 64"))
RECEIVED = "readable(p, n.toNat)"


def calling(name: str, *needs: str, **changes: Any) -> Scene:
    """``parse`` calls a function of this name directly."""
    lists: dict[str, Any] = {"unchecked_elements": (), "unchecked_use": (), **changes}
    made = scene(*needs, **lists) if needs else scene(RECEIVED, **{"parameters": READER, **lists})
    return replace(made, manifest=replace(made.manifest, functions=tuple(
        replace(row, qualified_name=name) if row.function_id == "read_u16" else row for row in made.manifest.functions)))


def sources(made: Scene, row: Claim) -> set[str]:
    starts = {"Only a part": "list", "Nobody checked": "no list", "The contract promises": "contract",
              "The parameter": "contract", "The code uses": "container"}
    return {next(kind for start, kind in starts.items() if text.startswith(start))
            for text in beyond_use(made.question(NO_UB), row, made.manifest)}


@pytest.mark.parametrize(("rule", "statement"), [
    ("CWE-125", IN_USE),
    ("CWE-125", "A packet that is shorter than its header is read."),
    ("CWE-787", "The entry is stored past the number of entries in the table."),
    ("CWE-130", "The message is parsed without a check."),
    ("CWE-787", "The length of the name is not checked."),
    # Only the array is named, or nothing at all.
    ("CWE-787", ARRAY),
    ("CWE-787", "The length is not checked, so the name overflows the buffer."),
    ("CWE-787", "The index is out of range."),
    ("CWE-125", "The code reads beyond what was received."),
    ("CWE-125", "Trusts the length field and reads past the buffer."),
    ("CWE-125", "The parser reads bytes that the client never sent."),
    ("CWE-125", "The offset field is not validated, so the parser reads outside the buffer."),
    ("CWE-125", "A crafted datagram makes the parser read past the buffer."),
    ("CWE-125", "Out-of-bounds read when parsing a malformed packet."),
    ("CWE-125", "Out-of-bounds read in handle_packet."),
    ("CWE-129", "Unchecked array index from the network."),
    # Both limits are named.
    ("CWE-125", "It reads bytes that were never sent, and past the end of the heap block."),
    ("CWE-125", "It reads past the received bytes and past the end of the whole array."),
    # It can be a piece of a larger block that the program divides itself.
    ("CWE-787", ALL_OF_IT),
    ("CWE-787", BLOCK),
    ("CWE-787", "The write goes past the end of the allocated block."),
    ("CWE-787", "The copy writes beyond the heap allocation that the arena handed out."),
])
def test_a_claim_can_be_about_the_part_in_use_whatever_it_says(rule: str, statement: str) -> None:
    assert sources(of_every_source(), about(rule, statement)) == {"list", "contract", "container"}


def of_every_source() -> Scene:
    either = replace(LIMIT, access=V.LimitAccess.ADDRESS)
    return calling(f"{BYTES}::operator[]", "readable(p, 64)", unchecked_use=(either,))


def counted(rule: str | None, statement: str, *kinds: V.ModelErrorKind) -> set[V.LimitAccess]:
    """The accesses that count for a claim, of a read and a write that can both reach an unused part."""
    def counts(access: V.LimitAccess) -> bool:
        made = scene(RECEIVED, parameters=READER, unchecked_use=(replace(LIMIT, access=access),))
        return bool(beyond_use(made.question(NO_UB), about(rule, statement), made.manifest, None, kinds))

    return {access for access in (READ, WRITE) if counts(access)}


READ, WRITE = V.LimitAccess.READ, V.LimitAccess.WRITE


@pytest.mark.parametrize(("rule", "statement", "expected"), [
    ("CWE-125", IN_USE, READ),
    ("CWE-126", "The index is not checked against the number of entries.", READ),
    ("CWE-787", "The index is not checked, so the entry lands behind the last one.", WRITE),
    ("CWE-122", "The name overflows the buffer.", WRITE),
])
def test_a_rule_can_exclude_the_other_access(rule: str, statement: str, expected: V.LimitAccess) -> None:
    assert counted(rule, statement) == {expected}
    # Unless someone read the other one in the claim too.
    assert counted(rule, statement, V.ModelErrorKind.OUT_OF_BOUNDS_READ, V.ModelErrorKind.OUT_OF_BOUNDS_WRITE) == {READ, WRITE}


@pytest.mark.parametrize("rule", [None, "CWE-119", "CWE-120", "CWE-125", "CWE-787"])
@pytest.mark.parametrize("statement", [
    "The memcpy copies beyond the end of the source buffer.",
    "The response copies bytes past the end of the source array.",
    "The stored name is printed beyond the end of the array.",
    "The checksum loop runs past the buffer that stores the packet.",
    "The length read from the packet lets the loop set bytes beyond the array.",
    "The size is not checked after reading the header, so the assignment goes out of bounds.",
    "It reads past the received bytes and writes them back.",
], ids=["memcpy", "response", "printed", "checksum", "set", "assignment", "both"])
def test_words_about_both_accesses_exclude_none(rule: str | None, statement: str) -> None:
    assert counted(rule, statement) == {READ, WRITE}


@pytest.mark.parametrize("statement", [IN_USE, "The name is written past the end of the array."])
@pytest.mark.parametrize("rule", [None, "CWE-119", "CWE-120", "CWE-805"])
def test_words_or_a_fault_alone_never_exclude_an_access(rule: str | None, statement: str) -> None:
    assert counted(rule, statement) == {READ, WRITE}
    assert counted(rule, statement, V.ModelErrorKind.OUT_OF_BOUNDS_READ) == {READ, WRITE}
    assert counted(rule, statement, V.ModelErrorKind.OUT_OF_BOUNDS_WRITE) == {READ, WRITE}


@pytest.mark.parametrize("needs", [
    (RECEIVED,),
    ("readable(p, 4 * n.toNat)",),
    (RECEIVED, "u32(p) = 7"),
])
def test_a_contract_that_promises_exactly_what_a_parameter_counts(needs: tuple[str, ...]) -> None:
    assert sources(scene(*needs, parameters=READER, unchecked_use=()), about("CWE-125", IN_USE)) == set()


def test_a_contract_that_promises_what_lies_between_two_parameters() -> None:
    ends = (("begin", "const char *", "Ptr"), ("end", "const char *", "Ptr"))
    made = scene("readable(begin, distance(begin, end))", parameters=ends, unchecked_use=())
    assert sources(made, about("CWE-125", IN_USE)) == set()


@pytest.mark.parametrize("needs", [
    ("readable(p, 64)", WHOLE[1]),
    ("readable(p + 4, n.toNat)", WHOLE[1]),
    ("readable(p, n.toNat + 4)", WHOLE[1]),
    # The parameter counts the memory, and another number says how much of it is in use.
    (*WHOLE, "u32(p) ≤ n.toNat"),
    (*WHOLE, "cap.toNat ≤ n.toNat"),
    (*WHOLE, "¬(n.toNat < cap.toNat)"),
    # Nothing says what cap counts.
    ("readable(p, n.toNat)",),
])
def test_a_contract_that_may_promise_more_than_is_in_use(needs: tuple[str, ...]) -> None:
    assert sources(scene(*WHOLE, unchecked_use=()), about("CWE-787", ARRAY)) == set()
    assert sources(scene(*needs, unchecked_use=()), about("CWE-787", ARRAY)) == {"contract"}


@pytest.mark.parametrize(("needs", "expected"), [
    (("plain(p, size.toInt)",), set()),
    (("0 < size.toInt → plain(p, 4 * size.toInt)",), set()),
    (("plain(p, size.toInt + 4)",), {"contract"}),
    (("plain(p, size.toInt)", "i32(p) ≤ size.toInt"), {"contract"}),
    (("plain(p, 1400)", "size.toInt ≤ 1400"), {"contract"}),
])
def test_a_size_can_be_a_signed_number(needs: tuple[str, ...], expected: set[str]) -> None:
    made = scene(*needs, parameters=(("p", "const char *", "Ptr"), ("size", "int", "BitVec 32")), unchecked_use=())
    assert sources(made, about("CWE-125", IN_USE)) == expected


@pytest.mark.parametrize(("kind", "size", "expected"), [
    ("int *", 4, set()),
    ("TOKEN (unsigned int) *", 4, set()),
    ("const Address **", 8, set()),
    ("bool * const", 1, set()),
    ("int *", 16, {"contract"}),
    ("unsigned char *", 4, {"contract"}),
    ("void *", 8, {"contract"}),
    ("Address *", 8, {"contract"}),
    ("std::vector<char *> *", 8, {"contract"}),
])
def test_all_of_a_single_number_or_pointer_is_in_use(kind: str, size: int, expected: set[str]) -> None:
    made = scene(f"writable(r, {size})", parameters=(("r", kind, "Ptr"),), unchecked_use=())
    assert sources(made, about("CWE-787", IN_USE)) == expected
    moved = scene(f"writable(r + 8, {size})", parameters=(("r", kind, "Ptr"),), unchecked_use=())
    assert sources(moved, about("CWE-787", IN_USE)) == {"contract"}


@pytest.mark.parametrize("name", ["capacity", "cap", "maxLen", "buffer_size", "limit"])
def test_a_size_that_says_how_much_fits(name: str) -> None:
    def of(rule: str, *needs: str) -> set[str]:
        given = (("p", "char *", "Ptr"), (name, "int", "BitVec 32"))
        return sources(scene(*needs, parameters=given, unchecked_use=()), about(rule, "The index is not checked."))

    for promise in ("readable", "initialized", "plain"):
        assert of("CWE-125", f"{promise}(p, {name}.toNat)") == of("CWE-787", f"{promise}(p, {name}.toNat)") == {"contract"}


@pytest.mark.parametrize("name", ["cap", "size", "n"])
def test_what_is_written_has_to_fit_but_what_is_read_has_to_be_there(name: str) -> None:
    made = scene(f"writable(p, {name}.toNat)", parameters=(("p", "char *", "Ptr"), (name, "size_t", "BitVec 64")), unchecked_use=())
    assert sources(made, about("CWE-787", "The name is written without a check.")) == set()
    # A buffer that is filled from the network and then read.
    for rule, statement in (("CWE-125", IN_USE), ("CWE-120", ARRAY), (None, ARRAY), ("CWE-787", IN_USE)):
        assert sources(made, about(rule, statement)) == {"contract"}


@pytest.mark.parametrize(("promise", "expected"), [
    ("plain(p, n.toNat)", set()),
    ("0 < n.toNat → initialized(p, n.toNat)", set()),
    # These bytes are there, but nothing says that they hold something.
    ("readable(p, n.toNat)", {"contract"}),
    ("plain(p + 4, n.toNat)", {"contract"}),
    ("plain(p, 1)", {"contract"}),
    ("plain(q, n.toNat)", {"contract"}),
])
def test_a_buffer_that_is_full_when_the_function_starts(promise: str, expected: set[str]) -> None:
    given = (("p", "char *", "Ptr"), ("q", "char *", "Ptr"), ("n", "size_t", "BitVec 64"))
    made = scene("writable(p, n.toNat)", promise, parameters=given, unchecked_use=())
    assert sources(made, about("CWE-125", IN_USE)) == expected


def test_a_full_buffer_with_more_room_than_that() -> None:
    made = scene("writable(p, 4 * n.toNat)", "plain(p, n.toNat)", parameters=READER, unchecked_use=())
    assert sources(made, about("CWE-125", IN_USE)) == {"contract"}


def test_a_size_is_named_once() -> None:
    made = scene("readable(p, maxLen.toNat)", parameters=(("p", "char *", "Ptr"), ("maxLen", "size_t", "BitVec 64")), unchecked_use=())
    (text,) = beyond_use(made.question(NO_UB), about("CWE-125", IN_USE), made.manifest)
    assert text.startswith("The contract promises readable(p, maxLen.toNat), which can be more")


def test_the_memory_of_one_object_has_its_arrays_in_the_list() -> None:
    def of(kind: str, size: int, **changes: Any) -> set[str]:
        return sources(scene(f"writable(r, {size})", parameters=(("r", kind, "Ptr"),), unchecked_use=(), **changes),
                       about("CWE-125", IN_USE))

    known = (OwnObject("r", 24),)
    for kind in ("Reader *", "Reader &"):
        # The type alone can be an alias of an array.
        assert of(kind, 24) == {"contract"}
        assert of(kind, 24, own_objects=known) == of(kind, 24, object_sizes=known) == set()
        assert of(kind, 48, own_objects=known) == of(kind, 48, object_sizes=known) == {"contract"}


@pytest.mark.parametrize(("kind", "size", "expected"), [
    ("unsigned int *", 4, set()), ("const unsigned int &", 4, set()), ("size_t (unsigned long) &", 8, set()),
    ("char &", 1, set()), ("char * const &", 8, set()), ("const char *&", 8, set()), ("Bytes (char *) *", 8, set()),
    ("unsigned int *", 8, {"contract"}), ("char * const &", 16, {"contract"}), ("const char[8] &", 8, {"contract"}),
    ("char *[1] &", 8, {"contract"}),
])
def test_a_single_number_or_pointer_has_no_unused_part(kind: str, size: int, expected: set[str]) -> None:
    made = scene(f"writable(r, {size})", parameters=(("r", kind, "Ptr"),), unchecked_use=())
    assert sources(made, about("CWE-125", IN_USE)) == expected


@pytest.mark.parametrize(("name", "expected"), [
    (f"{BYTES}::operator[]", {"container"}),
    (f"{BYTES}::pop_back", {"container"}),
    ("std::basic_string_view<char, std::char_traits<char> >::operator[]", {"container"}),
    ("std::bitset<100>::operator[]", {"container"}),
    ("std::valarray<int>::operator[]", {"container"}),
    ("std::vector<std::vector<int> >::front", {"container"}),
    (f"std::data<{BYTES} >", {"container"}),
    (f"std::begin<{BYTES} >", {"container"}),
    (f"std::cbegin<{BYTES} >", {"container"}),
    (f"std::rbegin<{BYTES} >", {"container"}),
    (f"std::end<{BYTES} >", {"container"}),
    ("std::ranges::__cust_access::_RBegin::operator()<std::span<char>&>", {"container"}),
    (f"{BYTES}::at", set()),
    (f"{BYTES}::push_back", set()),
    # The model checks this index against the length.
    ("std::__cxx11::basic_string<char, std::char_traits<char>, std::allocator<char> >::operator[]", set()),
    ("net::vector::front", set()),
])
def test_functions_of_a_container_that_do_not_look_at_its_size(name: str, expected: set[str]) -> None:
    assert sources(calling(name), about("CWE-125", IN_USE)) == expected


@pytest.mark.parametrize(("symbol", "expected"), [
    ("_ZNKSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE5c_strEv", {"container"}),
    ("_ZNSt7__cxx1112basic_stringIDuSt11char_traitsIDuESaIDuEE4dataEv/0123456789", {"container"}),
    ("_ZNSs3endEv", {"container"}),
    ("_ZNKSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE4sizeEv", set()),
    ("_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEixEm", set()),
    ("_ZN3net6Packet4dataEv", set()),
])
def test_functions_of_a_string_that_only_the_installed_library_has(symbol: str, expected: set[str]) -> None:
    """A model has no row for them, only a description of what they do."""
    made = calling("net::read")
    asked = replace(made.manifest, functions=tuple(
        replace(row, assumption_ids=(f"library:{symbol}",)) if row.function_id == "read_u16" else row
        for row in made.manifest.functions))
    assert sources(replace(made, manifest=asked), about("CWE-125", IN_USE)) == expected


@pytest.mark.parametrize("name", ["std::hash<net::Player>::operator()", "std::less<net::Player>::operator()"])
def test_the_program_can_write_a_function_in_the_namespace_of_the_library(name: str) -> None:
    def called_by(outside: OutsideSource | None) -> set[str]:
        made = calling(f"{BYTES}::operator[]")
        return sources(replace(made, manifest=replace(made.manifest, functions=tuple(
            replace(row, qualified_name=name, outside=outside) if row.function_id == "parse" else row
            for row in made.manifest.functions))), about("CWE-125", IN_USE))

    assert called_by(None) == {"container"}
    assert called_by(HEADERS) == set()


def decided(target: Target, statement: str, **changes: Any) -> tuple[Any, ...]:
    row = claim(target, title="The parser is wrong", statement=statement)
    proposition = freeze(target, row, **changes)
    return row, proposition, target.checked(row, proposition)


@pytest.mark.parametrize(("lists", "statement", "reason", "subject"), [
    ({"elements": (LIMIT,)}, ARRAY, R.ELEMENT_BOUNDS_NOT_CHECKED, MEMBER_ASSUMPTION),
    ({"elements": None}, ARRAY, R.ELEMENT_BOUNDS_NOT_CHECKED, MEMBER_ASSUMPTION),
    ({"use": (replace(LIMIT, access=V.LimitAccess.READ),)}, IN_USE, R.USED_PART_NOT_CHECKED, None),
    ({"use": None}, IN_USE, R.USED_PART_NOT_CHECKED, None),
], ids=["element", "elements-unknown", "use", "use-unknown"])
def test_a_smaller_limit_keeps_the_finding_open(
    lists: dict[str, Any], statement: str, reason: V.UndecidedReason, subject: str | None
) -> None:
    target = Target(**lists)
    row, proposition, state = decided(target, statement)
    (found,) = refutation_obstacles(row, proposition, state)
    assert (found.reason, found.subject) == (reason, subject)
    result = refuted(target, row, proposition)
    assert check_determination(result, row, proposition, state)
    assert check_determination(reopened(result, reason, subject), row, proposition, state) == ()
    assert any("cannot dismiss it" in line for line in proposition.reading)
    # A failure that a run shows is still one.
    assert check_determination(confirmed(target, row, proposition), row, proposition, state) == ()


def test_neither_reason_can_be_given_when_nothing_is_missed() -> None:
    target = Target()
    row, proposition, state = decided(target, IN_USE)
    assert refutation_obstacles(row, proposition, state) == ()
    for reason, subject in ((R.ELEMENT_BOUNDS_NOT_CHECKED, MEMBER_ASSUMPTION), (R.USED_PART_NOT_CHECKED, None)):
        assert check_determination(reopened(refuted(target, row, proposition), reason, subject), row, proposition, state)


def test_a_property_that_states_the_limit_can_answer_a_claim_about_the_part_in_use() -> None:
    target = Target(use=None)
    row, proposition, state = decided(target, IN_USE, property=ensures("result.toNat ≤ n.toNat"))
    assert R.USED_PART_NOT_CHECKED not in {found.reason for found in refutation_obstacles(row, proposition, state)}


def test_every_compiled_version_counts() -> None:
    row = about(statement=ARRAY)
    lists: tuple[tuple[dict[str, Any], bool], ...] = (({}, False), ({"unchecked_elements": (LIMIT,)}, True))
    for changes, hidden in lists:
        both = scene(*WHOLE).compiled_twice(**changes)
        lines = "\n".join(both.reading(row, both.frozen(row)).left_out)
        assert ("ACCESSES THAT LEAVE ONE ELEMENT OF AN ARRAY" in lines) is hidden


def test_other_findings_are_not_touched() -> None:
    made = scene(*WHOLE, unchecked_elements=(LIMIT,), unchecked_use=None)
    row = about("CWE-476", "The packet pointer is null and is used.")
    lines = [line for line in made.reading(row, made.frozen(row)).left_out if "one element of an array" in line]
    assert len(lines) == 1 and "src/packet.cpp:12" in lines[0] and "dismiss" not in lines[0]