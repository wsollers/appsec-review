"""A function that was left out of a request is named when it could change the answer."""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import replace
from pathlib import Path

from appsec_review.jobs.job_lean_statement_check.sources import Code, for_assumption, for_entry, for_reported_input
from appsec_review.lean.determination.proposition import FrozenProposition
from tests.unit.job_lean_statement_check.scene import (
    BUFFER_SOURCE, SOURCE, buffer_target, code_of, finding, functions_in, target,
)
from tests.unit.lean_determination.examples import Target, freeze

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
    excerpts, omitted = for_assumption(code, fact)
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
    excerpts, omitted = for_assumption(code, fact)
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
    for excerpts, omitted in (for_reported_input(code, finding(), frozen, duty), for_entry(code, "parse")):
        shown = "\n".join(row.text for row in excerpts)
        assert "int serve(" in shown and "int inner(" in shown and "int outer(" not in shown
        assert "outer (" in headed(omitted, "NOT SHOWN, BUT THEY CAN CALL THE FUNCTION")
        called = headed(omitted, "NOT SHOWN, BUT SHOWN CODE CALLS THEM")
        assert "length_of (" in called and "outer" not in called


def test_nothing_is_named_when_everything_fits(tmp_path: Path) -> None:
    code, frozen = reported(tmp_path, 60_000)
    duty = code.contract.assumption("caller-length")
    assert duty is not None
    for _, omitted in (for_reported_input(code, finding(), frozen, duty), for_entry(code, "parse")):
        assert "NOT SHOWN" not in " ".join(omitted)


def test_a_duty_of_callers_shows_what_the_callers_call_and_names_what_that_calls(tmp_path: Path) -> None:
    more = "size_t measure(size_t n) { return deep(n); }\nsize_t deep(size_t n) { return n + 1; }\n"
    scene, code = grown(target(), SOURCE, more, {"measure": ("deep",), "deep": ()}, tmp_path, 60_000, serve=("measure",))
    duty = scene.contract.assumption("caller-length")
    assert duty is not None
    excerpts, omitted = for_assumption(code, duty)
    shown = "\n".join(row.text for row in excerpts)
    assert "size_t measure(" in shown and "size_t deep(" not in shown
    assert "deep (" in headed(omitted, "NOT SHOWN, BUT SHOWN CODE CALLS THEM")
