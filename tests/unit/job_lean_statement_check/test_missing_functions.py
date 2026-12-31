"""A function that was left out of a request is named when it could change the answer."""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import replace
from pathlib import Path

from appsec_review.jobs.job_lean_statement_check.sources import Code, for_assumption, for_entry, for_reported_input
from appsec_review.lean.determination.inventory import CodeLines
from appsec_review.lean.determination.proposition import FrozenProposition
from tests.unit.job_lean_statement_check.scene import (
    BUFFER_SOURCE, SOURCE, buffer_target, code_of, finding, functions_in, target,
)
from tests.unit.lean_determination.examples import PATH, Target, freeze, function

LONG = "    // " + "x" * 3000 + "\n"
DEEP = """\
void relay(net::Buffer &buffer) { hand_on(&buffer.count); }
void hand_on(int *count) { set(count); }
void set(int *count) {
""" + LONG + """\
    *count = 9;
}
int plain(int n) { return n + 1; }
void wipe(net::Buffer *buffer) {
""" + LONG + """\
    buffer->count = 5;
}
"""


def grown(scene: Target, source: str, more: str, calls: Mapping[str, tuple[str, ...]],
          root: Path, limit: int, **also: tuple[str, ...]) -> tuple[Target, Code]:
    """The target with the functions of ``more`` added to its file. ``also`` are further calls of its own ones."""
    known = tuple(replace(row, callees=tuple(sorted((*row.callees, *also.get(row.linkage_name, ())))))
                  for row in scene.functions)
    text = source + more
    scene = replace(scene, functions=(*known, *functions_in(text, calls)))
    return scene, code_of(scene, root, text, limit)


def headed(omitted: tuple[str, ...], heading: str) -> str:
    """What is listed under a heading, which has to come up exactly once."""
    (found,) = (row for row in omitted if row.startswith(heading))
    return found


def test_a_function_that_may_change_the_object_is_named_and_others_are_counted(tmp_path: Path) -> None:
    scene = buffer_target()
    generated = replace(functions_in("int made(int n) { return n; }", {"made": ()})[0], compiler_generated=True,
                        source_text_sha256=None)
    scene = replace(scene, functions=(*scene.functions, generated))
    scene, code = grown(scene, BUFFER_SOURCE, DEEP, {
        "relay": ("hand_on",), "hand_on": ("made", "plain", "set"), "set": (), "plain": (), "wipe": ()},
        tmp_path, 2500, fill=("relay",))
    fact = scene.contract.assumption("buffer-count")
    assert fact is not None
    excerpts, omitted, _ = for_assumption(code, fact)
    assert "void hand_on(int *count)" in "\n".join(row.text for row in excerpts)
    named = headed(omitted, "NOT SHOWN, BUT THEY MAY CHANGE IT")
    assert omitted[0] == named and named.index("wipe (src/packet.cpp:") < named.index("set (src/packet.cpp:")
    assert "plain" not in " ".join(omitted) and "made" not in " ".join(omitted)
    assert "1 of the functions that are called only further down did not fit." in omitted


def test_a_long_list_says_how_many_more_there_are(tmp_path: Path) -> None:
    names = [f"changes_the_buffer_in_way_number_{number}" for number in range(60)]
    more = "".join(f"void {name}(net::Buffer &buffer) {{ buffer.count = 0; }} // {'x' * 300}\n" for name in names)
    scene, code = grown(buffer_target(), BUFFER_SOURCE, more, dict.fromkeys(names, ()), tmp_path, 1500)
    fact = scene.contract.assumption("buffer-count")
    assert fact is not None
    excerpts, omitted, _ = for_assumption(code, fact)
    missing = [name for name in names if f"void {name}(" not in "\n".join(row.text for row in excerpts)]
    named = headed(omitted, "NOT SHOWN, BUT THEY MAY CHANGE IT")
    listed = sum(f"{name} (" in named for name in missing)
    assert len(named) <= 2000 and listed > 10 and named.endswith(f"; and {len(missing) - listed} more.")


CALLED = """\
int outer(const uint8_t *packet) {
""" + LONG + """\
    return serve(packet, length_of(packet));
}
int inner(const uint8_t *packet) { return serve(packet, length_of(packet)); }
size_t length_of(const uint8_t *packet) {
""" + LONG + """\
    return packet[0];
}
"""
CALLS = {"outer": ("length_of", "serve"), "inner": ("length_of", "serve"), "length_of": ()}


def reported(root: Path, limit: int) -> tuple[Code, FrozenProposition]:
    scene, code = grown(target(("parse",)), SOURCE, CALLED, CALLS, root, limit)
    return code, freeze(scene, finding(), disputed=("caller-length",))


def test_a_missing_caller_and_a_missing_function_that_makes_the_passed_value_are_named(tmp_path: Path) -> None:
    code, frozen = reported(tmp_path, 1500)
    duty = code.contract.assumption("caller-length")
    assert duty is not None
    for excerpts, omitted, _ in (for_reported_input(code, finding(), frozen, duty), for_entry(code, "parse")):
        shown = "\n".join(row.text for row in excerpts)
        assert "int serve(" in shown and "int inner(" in shown and "int outer(" not in shown
        assert "outer (" in headed(omitted, "NOT SHOWN, BUT THEY CAN CALL THE FUNCTION")
        called = headed(omitted, "NOT SHOWN, BUT SHOWN CODE CALLS THEM")
        assert "length_of (" in called and "outer" not in called


def test_nothing_is_named_when_everything_fits(tmp_path: Path) -> None:
    code, frozen = reported(tmp_path, 60_000)
    duty = code.contract.assumption("caller-length")
    assert duty is not None
    for _, omitted, _ in (for_reported_input(code, finding(), frozen, duty), for_entry(code, "parse")):
        assert "NOT SHOWN" not in " ".join(omitted)


def test_a_duty_of_callers_shows_what_the_callers_call_and_names_what_that_calls(tmp_path: Path) -> None:
    more = "size_t measure(size_t n) { return deep(n); }\nsize_t deep(size_t n) { return n + 1; }\n"
    scene, code = grown(target(), SOURCE, more, {"measure": ("deep",), "deep": ()}, tmp_path, 60_000, serve=("measure",))
    duty = scene.contract.assumption("caller-length")
    assert duty is not None
    excerpts, omitted, _ = for_assumption(code, duty)
    shown = "\n".join(row.text for row in excerpts)
    assert "size_t measure(" in shown and "size_t deep(" not in shown
    assert "deep (" in headed(omitted, "NOT SHOWN, BUT SHOWN CODE CALLS THEM")


STARTED = """\
int start(Router &router) {
    router.on_packet([](const uint8_t *packet) {
        return serve(packet, 4);
    });
    router.identify(sender);
""" + LONG + """\
    return router.run();
}
int sender(const uint8_t *packet) {
""" + LONG + """\
    return packet[0];
}
int bystander(const uint8_t *packet) { return packet[1]; }
"""


def started(root: Path, limit: int, others: int = 0) -> tuple[Code, FrozenProposition]:
    """``start`` installs a lambda that calls ``serve``, and hands over ``sender`` by name.

    Only calls through pointers run the lambda, and ``others`` are functions that make such calls.
    """
    names = [f"dispatches_{number}_{'x' * 40}" for number in range(others)]
    text = STARTED + "".join(f"int {name}(Call call) {{ return call(); }} // {'x' * 300}\n" for name in names)
    base = target(("parse",))
    lines = (SOURCE + text).splitlines()
    first = next(number for number, line in enumerate(lines, 1) if "[](const" in line)
    handler = function("handler", first, "handler", ("serve",), end_line=first + 2, address_taken=True,
                       qualified_name="start::(unnamed)::operator()", source_text_sha256=None)
    scene, _ = grown(replace(base, functions=(*base.functions, handler)), SOURCE, text,
                     {"start": (), "sender": (), "bystander": (), **dict.fromkeys(names, ())}, root, limit)
    changed = {"sender": {"address_taken": True}, "bystander": {"address_taken": True},
               **dict.fromkeys(names, {"has_indirect_calls": True})}
    scene = replace(scene, functions=tuple(replace(row, **changed.get(row.linkage_name, {})) for row in scene.functions))
    return code_of(scene, root, SOURCE + text, limit), freeze(scene, finding(), disputed=("caller-length",))


def test_the_function_around_a_lambda_and_what_it_hands_over_are_shown(tmp_path: Path) -> None:
    code, frozen = started(tmp_path, 60_000)
    duty = code.contract.assumption("caller-length")
    assert duty is not None
    excerpts, omitted, _ = for_reported_input(code, finding(), frozen, duty)
    shown = "\n".join(row.text for row in excerpts)
    assert "int start(" in shown and "int sender(" in shown and "bystander" not in shown + " ".join(omitted)


def test_they_are_all_named_before_functions_that_only_might_call_it(tmp_path: Path) -> None:
    code, frozen = started(tmp_path, 1500, others=60)
    duty = code.contract.assumption("caller-length")
    assert duty is not None
    _, omitted, _ = for_reported_input(code, finding(), frozen, duty)
    certain, possible = (row for row in omitted if row.startswith("NOT SHOWN, BUT THEY CAN CALL THE FUNCTION"))
    assert "start (" in certain and "dispatches_" not in certain
    assert "dispatches_" in possible and possible.endswith(" more.") and "start (" not in possible
    assert "sender (" in next(row for row in omitted if row.startswith("NOT SHOWN, BUT SHOWN CODE CALLS THEM"))


def test_every_function_that_calls_it_directly_is_named(tmp_path: Path) -> None:
    names = [f"calls_it_in_way_number_{number}_{'x' * 40}" for number in range(60)]
    more = "".join(f"int {name}(const uint8_t *p) {{ return parse(p, 1); }} // {'x' * 300}\n" for name in names)
    _, code = grown(target(("parse",)), SOURCE, more, dict.fromkeys(names, ("parse",)), tmp_path, 1500)
    excerpts, omitted, _ = for_entry(code, "parse")
    shown = "\n".join(row.text for row in excerpts)
    listed = " ".join(row for row in omitted if row.startswith("NOT SHOWN, BUT THEY CAN CALL THE FUNCTION"))
    assert all(len(row) <= 2000 for row in omitted) and " more." not in listed
    assert all((f"{name} (" in listed) != (f"int {name}(" in shown) for name in names)


def test_a_reference_can_name_functions_after_their_file(tmp_path: Path) -> None:
    scene, code = grown(target(), SOURCE, "int bounds() { return 4; }\nint other() { return 5; }\n",
                        {"bounds": (), "other": ()}, tmp_path, 60_000)
    duty = scene.contract.assumption("caller-length")
    assert duty is not None
    for text, expected in ((f"{PATH}: serve and bounds", True), (f"{PATH} bounds: at most 4", True),
                           (f"{PATH}.txt: bounds", False), ("bounds", False)):
        excerpts, _, _ = for_assumption(code, replace(duty, source_refs=(text,)))
        shown = "\n".join(row.text for row in excerpts)
        assert ("int bounds(" in shown) is expected and "int other(" not in shown


def test_code_of_a_function_outside_its_own_lines_is_shown_or_named(tmp_path: Path) -> None:
    more = "    int size = 0; // " + "x" * 1500 + "\n"
    first = SOURCE.count("\n") + 1
    scene = target()
    scene = replace(scene, functions=tuple(
        replace(row, code_elsewhere=(CodeLines(PATH, first, first),)) if row.linkage_name == "parse" else row
        for row in scene.functions))
    for limit, fits in ((60_000, True), (1000, False)):
        excerpts, omitted, _ = for_entry(code_of(scene, tmp_path, SOURCE + more, limit), "parse")
        assert any(row.start_line <= first <= row.end_line for row in excerpts) == fits
        assert any(row.startswith("Code that parse, ") and f"({PATH}:{first}-{first}) did not fit" in row for row in omitted) != fits
        part = f"parse ({PATH}:6), of which only the code at {PATH}:{first}-{first} is missing"
        assert [row for row in omitted if "parse (" in row] == ([] if fits else [f"NOT SHOWN, BUT SHOWN CODE CALLS THEM: {part}."])
