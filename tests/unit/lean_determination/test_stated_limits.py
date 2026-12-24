"""Limits inside one array or block: which findings are about them, and when a proof may still dismiss one."""
from __future__ import annotations

from dataclasses import replace
from typing import Any

import pytest

from appsec_review.lean.determination import vocabulary as V
from appsec_review.lean.determination.acceptance import check_determination, refutation_obstacles
from appsec_review.lean.determination.claims import Claim
from appsec_review.lean.determination.member_bounds import MEMBER_ASSUMPTION
from appsec_review.lean.determination.model import ModelParameter, OutsideSource, OwnObject, UncheckedLimit
from appsec_review.lean.determination.stated_limits import beyond_use, leaves_the_whole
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


@pytest.mark.parametrize("statement", [
    ALL_OF_IT,
    BLOCK,
    "The copy writes beyond the heap allocation.",
    "The index is larger than the size of the entire table.",
    "The length is not checked and the copy goes beyond the heap allocation.",
    "The index is not checked, so the write can go beyond the 64-byte heap block by four bytes",
])
def test_claims_that_only_say_that_the_whole_thing_is_left(statement: str) -> None:
    row = about(statement=statement)
    assert leaves_the_whole(row)
    assert leaves_the_whole(replace(row, title="Unchecked length in net::parse()", property_class="memory_safety"))
    assert leaves_the_whole(replace(row, title=statement, statement=None))
    # Anything else that the title says can be about a smaller limit.
    assert not leaves_the_whole(replace(row, title="A long name changes the data of the next client"))
    assert not leaves_the_whole(replace(row, title="Overflow in names[i]"))


@pytest.mark.parametrize("statement", [
    ARRAY,
    "It overflows the stack buffer.",
    "The copy runs into the next row.",
    "The copy leaves the row and later the whole array.",
    "It writes past the end of an entry in the heap allocation.",
    "The name overwrites the adjacent session record and the return address.",
    "The whole array is copied and the index is out of range.",
    "The last write goes past the last row.",
    "It writes past the end of the array of structs.",
    # The words go on and name something in the whole thing.
    "Writes beyond the allocated memory for the row.",
    "Overruns the heap block of the entry.",
    "Exceeds the allocated storage for each name.",
    "The write goes beyond the allocated region of the current player.",
    "Overflows the static variable's second row.",
    "Reads past the static object names[i].",
    "Overflows the stack object's name field.",
    "Overflows the local object's buffer.",
    "Writes past the end of the local variable's inner array.",
    "Writes past the last struct member.",
    "Writes past the global variable g_Config.m_aName.",
    "Writes past the global variable g_aNames[i].",
    "The write goes past the end of the whole array in the packet.",
    # The same in front of it.
    "The write goes beyond the current player's allocated region.",
    "A long name exceeds its allocated storage.",
    "The write goes beyond the player allocated region.",
    # Another sentence or clause names the smaller limit.
    "A name of more than 16 bytes overwrites the data of the neighbouring client, and for the last client it goes past the end of "
    "the whole array.",
    "A long name changes the name of the following client and in the end goes beyond the heap allocation.",
    "A long name changes the name of player 5 and, for the last player, goes past the end of the heap block.",
    "The long name overwrites the saved session pointer of the client behind it.",
    "The reply contains leftover bytes of the packet before it, and for large lengths the read goes past the end of the heap block.",
    "The loop reads more bytes than arrived and can run past the end of the heap block.",
    "The name does not fit and the copy overflows the heap block when it is long.",
    # It says what does not happen, or what a check prevents.
    "The write is not large enough to go past the heap block, but it changes the name of the neighbouring client.",
    "The write will not in any case go past the heap block. It changes the name of the neighbouring client.",
    "AddressSanitizer reports nothing, because the write would have to go past the heap block. It changes the name of the "
    "neighbouring client.",
    "The code rejects a length that is larger than the heap block, but not one that is larger than the name.",
    "The only check is against writes past the heap block, so a long name runs into the data of the neighbouring client.",
    "The length is only rejected if it is larger than the heap block, so the reply discloses old bytes of earlier requests.",
    "The check compares the length with the capacity and only stops reads beyond the heap block.",
    # The limit is a value.
    "The client id can be greater than the global variable g_NumClients.",
    "The index can be larger than the static variable s_Count, which holds how many clients are connected.",
    "The index exceeds the global variable g_NumClients.",
    # Nothing is left.
    "The write runs into the padding but does not leave the heap block.",
    "The name is cut off without ever going past the heap block.",
    "The loop leaves the whole array uninitialized.",
    "The copy overwrites the global variable.",
    # In a packet this is an address to answer to.
    "The server overwrites the return address.",
])
def test_unclear_claims_and_those_about_something_inside(statement: str) -> None:
    assert not leaves_the_whole(about(statement=statement))


def test_the_words_of_an_agent_only_count_for_the_smaller_limit() -> None:
    assert not leaves_the_whole(about(statement=ARRAY), "It writes past the end of the whole allocation.")
    assert not leaves_the_whole(about(statement=ALL_OF_IT), "It writes into the next row.")
    assert not leaves_the_whole(about(statement=ALL_OF_IT), BLOCK)
    assert leaves_the_whole(about(statement=ALL_OF_IT), ALL_OF_IT)


def calling(name: str, *needs: str, **changes: Any) -> Scene:
    """``parse`` calls a function of this name directly."""
    made = scene(*(needs or WHOLE), **{"unchecked_elements": (), "unchecked_use": (), **changes})
    return replace(made, manifest=replace(made.manifest, functions=tuple(
        replace(row, qualified_name=name) if row.function_id == "read_u16" else row for row in made.manifest.functions)))


def sources(made: Scene, row: Claim) -> set[str]:
    starts = {"Only a part": "list", "Nobody checked": "no list", "The contract promises": "contract",
              "The parameter": "contract", "The code uses": "container", "The code gets": "piece", "parse hands": "parse"}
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
])
def test_a_claim_can_be_about_the_part_in_use_whatever_it_says(rule: str, statement: str) -> None:
    assert sources(of_every_source(), about(rule, statement)) == {"list", "contract", "container"}


def of_every_source() -> Scene:
    either = replace(LIMIT, access=V.LimitAccess.ADDRESS)
    return calling(f"{BYTES}::operator[]", "readable(p, 64)", unchecked_use=(either,))


@pytest.mark.parametrize(("statement", "expected"), [
    (BLOCK, set()),
    # The array could be the vector, which ends at `size()`.
    (ALL_OF_IT, {"container"}),
])
def test_only_a_claim_that_clearly_leaves_all_of_it_can_not(statement: str, expected: set[str]) -> None:
    assert sources(of_every_source(), about("CWE-787", statement)) == expected


def counted(rule: str | None, statement: str, *kinds: V.ModelErrorKind) -> set[V.LimitAccess]:
    """The accesses that count for a claim, of a read and a write that can both reach an unused part."""
    def counts(access: V.LimitAccess) -> bool:
        made = scene(*WHOLE, unchecked_use=(replace(LIMIT, access=access),))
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
    WHOLE,
    ("readable(p, 4 * n.toNat)", WHOLE[1]),
    (*WHOLE, "u32(p) = 7"),
])
def test_a_contract_that_promises_exactly_what_a_parameter_counts(needs: tuple[str, ...]) -> None:
    assert sources(scene(*needs, unchecked_use=()), about("CWE-125", IN_USE)) == set()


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
    assert sources(scene(*needs, unchecked_use=()), about("CWE-125", IN_USE)) == {"contract"}


def test_the_memory_of_one_object_has_its_arrays_in_the_list() -> None:
    def of(kind: str, size: int, **changes: Any) -> set[str]:
        return sources(scene(f"writable(r, {size})", parameters=(("r", kind, "Ptr"),), unchecked_use=(), **changes),
                       about("CWE-125", IN_USE))

    assert of("Reader &", 24) == set()
    assert of("Reader *", 24) == {"contract"}
    assert of("Reader *", 24, own_objects=(OwnObject("r", 24),)) == set()
    assert of("Reader *", 48, own_objects=(OwnObject("r", 24),)) == {"contract"}


@pytest.mark.parametrize(("name", "expected"), [
    (f"{BYTES}::operator[]", {"container"}),
    (f"{BYTES}::pop_back", {"container"}),
    ("std::basic_string_view<char, std::char_traits<char> >::operator[]", {"container"}),
    ("std::bitset<100>::operator[]", {"container"}),
    ("std::valarray<int>::operator[]", {"container"}),
    ("std::vector<std::vector<int> >::front", {"container"}),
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


LEFT = "The write goes past the end of the allocated block."


def getting(name: str = "Pool::take", **changes: Any) -> Scene:
    """``parse`` calls a function of this name, which returns a pointer unless the changes say otherwise."""
    made = calling(name)
    return replace(made, manifest=replace(made.manifest, functions=tuple(
        replace(row, **{"result_type": "Ptr", **changes}) if row.function_id == "read_u16" else row
        for row in made.manifest.functions)))


@pytest.mark.parametrize("statement", [
    # Words that are not clear can mean the piece too.
    LEFT, BLOCK, ALL_OF_IT, ARRAY, IN_USE, "It writes past the end of the heap block that the arena handed out.",
])
def test_a_block_can_be_a_piece_of_a_larger_one(statement: str) -> None:
    assert sources(getting(), about("CWE-787", statement)) == {"piece"}
    assert sources(calling("Pool::take"), about("CWE-787", statement)) == set()


def stores(kind: str) -> dict[str, Any]:
    return {"result_type": "Unit", "parameters": (ModelParameter("into", kind, "Ptr"),)}


@pytest.mark.parametrize(("name", "changes", "expected"), [
    ("(anonymous namespace)::Pool::take", {}, True),
    ("Pool::take", {"result_type": "(Ptr × BitVec 64)"}, True),
    ("Pool::take", {"result_type": None}, False),
    ("take", stores("char **"), True),
    ("take", stores("const char *&"), True),
    ("take", stores("Slice *"), False),
    ("take", stores("char *&&"), False),
    ("operator new", {}, True),
    ("std::pmr::monotonic_buffer_resource::do_allocate", {"outside": HEADERS}, True),
    ("std::align", {"outside": HEADERS}, True),
    # These return a block of its own, or the address that they got.
    ("std::allocator<char>::allocate", {"outside": HEADERS}, False),
    ("operator new", {"linkage_name": "_ZnwmPv"}, False),
    ("Session::operator=", {}, False),
    ("Money::operator+=", {}, False),
    ("Table::operator[]", {}, True),
    ("Handle::operator->", {}, True),
])
def test_which_functions_can_hand_out_a_piece(name: str, changes: dict[str, Any], expected: bool) -> None:
    assert sources(getting(name, **changes), about("CWE-787", LEFT)) == ({"piece"} if expected else set())


def test_the_claimed_function_can_be_the_allocator() -> None:
    made = scene(*WHOLE, unchecked_elements=(), unchecked_use=(), result="Ptr", model="Model.t.find")
    assert sources(made, about("CWE-787", LEFT)) == {"parse"}
    # That is about what it divides.
    assert sources(made, about("CWE-787", ALL_OF_IT)) == set()


def test_the_functions_are_named_once() -> None:
    made = getting("Pool<int>::take")
    (text,) = beyond_use(made.question(NO_UB), about("CWE-787", LEFT), made.manifest)
    assert text.startswith("The code gets a pointer from Pool::take. ")


def test_a_finding_about_a_piece_stays_open() -> None:
    target = Target()
    row, proposition, state = decided(target, LEFT)
    assert refutation_obstacles(row, proposition, state) == ()
    manifest = replace(target.manifest, functions=tuple(
        replace(item, qualified_name="Pool::take", result_type="Ptr") if item.linkage_name == "read_u16" else item
        for item in target.manifest.functions))
    (found,) = refutation_obstacles(row, proposition, replace(state, manifest=manifest))
    assert found.reason is R.USED_PART_NOT_CHECKED and found.subject is None and "Pool::take" in found.text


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
    lists: dict[str, tuple[UncheckedLimit, ...] | None], statement: str, reason: V.UndecidedReason, subject: str | None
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
    # The same finding about all of the array.
    row, proposition, state = decided(target, ALL_OF_IT)
    assert refutation_obstacles(row, proposition, state) == ()
    assert check_determination(refuted(target, row, proposition), row, proposition, state) == ()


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
    for changes, hidden in (({}, False), ({"unchecked_elements": (LIMIT,)}, True)):
        both = scene(*WHOLE).compiled_twice(**changes)
        lines = "\n".join(both.reading(row, both.frozen(row)).left_out)
        assert ("ACCESSES THAT LEAVE ONE ELEMENT OF AN ARRAY" in lines) is hidden


def test_other_findings_are_not_touched() -> None:
    made = scene(*WHOLE, unchecked_elements=(LIMIT,), unchecked_use=None)
    row = about("CWE-476", "The packet pointer is null and is used.")
    lines = [line for line in made.reading(row, made.frozen(row)).left_out if "one element of an array" in line]
    assert len(lines) == 1 and "src/packet.cpp:12" in lines[0] and "dismiss" not in lines[0]