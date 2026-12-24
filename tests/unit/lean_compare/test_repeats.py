"""The short form for bytes that repeat, and the comparison of blocks that use it."""

from __future__ import annotations

import pytest
from appsec_review.lean.compare.inputs import Buffer, Case, read_case
from appsec_review.lean.compare.judge import parse, same_memory
from appsec_review.lean.compare.repeats import Packed, shortened, whole


@pytest.mark.parametrize(
    ("data", "text"),
    [
        ([], ""),
        ([0] * 31, "00" * 31),
        ([0] * 32, "+0032."),
        ([0x10, *[0] * 40, 0x01, *[None] * 500, None, 7], "10+0040.01+??501.07"),
        ([*[1] * 33, *[0x11] * 33], "+0133.+1133."),
    ],
)
def test_the_short_form_says_the_same(data: list[int | None], text: str) -> None:
    assert shortened(data) == text
    assert whole(text) == "".join("??" if x is None else f"{x:02x}" for x in data)
    assert list(Packed(data)) == data and len(Packed(data)) == len(data)


def test_an_input_with_a_long_buffer_can_be_read_again() -> None:
    data = [1, 2, *[0] * 5000, None, 3]
    case = Case([Buffer("m", 16, Packed(data), {8: (0, 4)})], [("p", 0, 0)])
    text = case.line("case", 0)
    assert len(text) < 60
    again = read_case(text)
    assert again.buffers[0].data == data and again.line("case", 0) == text


def block(content: str, size: int) -> str:
    return f"0 ok u R 0 b {size} 1 {content} ]"


@pytest.mark.parametrize(
    ("native", "model", "why"),
    [
        ("01+00300.02", "01+00300.02", None),
        ("+be302.", "+??302.", None),
        # One side can write a run in the short form that ends elsewhere on the other side.
        ("+00301.07", "+00300.0007", None),
        ("+00200.05+00101.", "+00302.", "block 0 byte 200 is 00 in the model, 05 in native"),
        ("+be301.05", "+??302.", "block 0 byte 301 is be in the model, 05 in native"),
        ("+00302.", "+??302.", "block 0 byte 0 is be in the model, 00 in native"),
    ],
)
def test_long_blocks_are_compared_byte_by_byte(native: str, model: str, why: str | None) -> None:
    assert same_memory(parse(block(native, 302))[1], parse(block(model, 302))[1], 1, frozenset()) == why
