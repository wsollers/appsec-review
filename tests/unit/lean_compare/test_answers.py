"""Answers of functions outside the model, as text in a case line."""

from __future__ import annotations

import pytest

from appsec_review.lean.compare.answers import (
    KEPT,
    OPAQUE,
    Answer,
    AnswerError,
    At,
    Float,
    Int,
    New,
    Null,
    Read,
    Through,
    Write,
    read_answers,
    words,
)

#: ``json::find`` returns two registers; the other answer uses every other part of the format.
FIND = Answer(
    "_ZNK4json4findEPKc",
    "pp",
    "pc",
    values=(At("o", 0, 8), Int(1)),
    new=(New("l", (OPAQUE,) * 8 + (0x41, 0)),),
)
ALL = Answer(
    "refill@src/net.c",
    "plb",
    "d",
    values=(Float(64, 0x7FF0000000000000),),
    reads=(Read(At("a", 0), 4), Read(At("p", 3, -2), 1, initialized=False)),
    writes=(
        Write(Through(Through(At("a", 0, 8), 16), -4), (0, None, KEPT, 0xFF)),
        Write(At("p", 1), (0,) * 16, ((0, Null()), (8, At("p", 2, 5)))),
    ),
    new=(New("n", ()), New("m", (None,) * 8, 32, ((0, Through(At("p", 1), 1)),))),
    released=(At("p", 2), At("o", 0)),
)
GIVES_UP = (
    Answer("abort", end="e"),
    Answer("parse", "p", "i", "t:std::bad_alloc"),
    Answer("parse", "p", "i", "t"),
)


def test_what_is_printed_reads_back_the_same() -> None:
    answers = (FIND, ALL, *GIVES_UP)
    assert read_answers(" ".join(words(answers))) == answers


def test_the_unset_end_of_a_new_object_is_not_printed() -> None:
    """A model of a large structure would otherwise make every case line megabytes long."""
    made = Answer("make", "", "p", values=(At("o", 0),), new=(New("m", (0x41, None, 7, *[None] * 200_000)),))
    text = " ".join(words((made,)))
    assert " m 16 200003 41??07 0 " in text and len(text) < 100
    assert read_answers(text) == (made,)


def test_a_case_without_answers_keeps_its_form() -> None:
    assert words(()) == []


def test_other_buffer_numbers_reach_every_place() -> None:
    moved = ALL.renumbered({1: 11, 2: 12, 3: 13})
    text = " ".join(moved.words())
    assert [n for n in (1, 2, 3) if f" p {n} " in text] == []
    assert moved.renumbered({11: 1, 12: 2, 13: 3}) == ALL
    assert moved.new[1].links == ((0, Through(At("p", 11), 1)),)
    assert moved.released == (At("p", 12), At("o", 0))


@pytest.mark.parametrize(
    "text",
    [
        "1 f > r 0 0 0 0",
        "1 f > r 0 0 0 0 0 0",
        "1 f > x 0 0 0 0 0",
        "1 f > r 1 q 0 0 0 0 0 0",
        "1 f p> r 0 0 1 a 0 0 0011 1 0 i 5 0 0",
        "1 f p> r 0 0 1 a 0 0 0011 1 0 n 0 0",
        "1 f p> r 0 0 1 a 0 0 001 0 0 0",
        "1 f > r 0 0 0 1 m 16 1 0011 0 0",
        "1 f > r 0 0 0 1 z 16 1 00 0 0",
        "1 f > r 0 0 0 1 m 16 4 0011==22 0 0",
        "1 f p r 0 0 0 0 0",
        "1 f px> r 0 0 0 0 0",
        "-1",
    ],
    ids=[
        "short",
        "long",
        "end",
        "value",
        "number-link",
        "link-outside",
        "half-byte",
        "size",
        "kind",
        "new-kept",
        "no-results",
        "type",
        "count",
    ],
)
def test_broken_text_is_refused(text: str) -> None:
    with pytest.raises(AnswerError):
        read_answers(text)


def test_a_name_with_a_space_is_refused() -> None:
    with pytest.raises(AnswerError):
        Answer("operator new").words()
