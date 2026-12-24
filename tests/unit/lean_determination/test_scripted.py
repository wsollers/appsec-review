"""The words for answers of stand-ins, which the independent check reads."""
from __future__ import annotations

import pytest

from appsec_review.lean.compare.inputs import Buffer, Case
from appsec_review.lean.compare.judge import parse
from appsec_review.lean.determination.result import ScriptedAnswer
from appsec_review.lean.determination.scripted import LONGEST, SHOWN, scripted_answers

MEMORY = " R 0 b 6 1 686900??0a07 ] R 1 b 16 1 pppppppppppppppp00000000????**** 0 0 3 ] R 2 b 4 0 - ] R 3 b 41 1 41+0040. ]"


def words(call: str, answer: str, *, buffers: tuple[str, ...] = ("m", "m", "m")) -> ScriptedAnswer:
    case = Case([Buffer(kind, 8, [0] * 8) for kind in buffers], [], f"1 {answer}")
    (row,) = scripted_answers([parse(f"0@0 call {call}")[1]], case)
    assert ScriptedAnswer.from_mapping({"symbol": row.symbol, "arguments": list(row.arguments), "result": row.result,
                                        "writes": list(row.writes)}, "answer") == row
    return row


@pytest.mark.parametrize(("types", "value", "said"), (
    ("i", "i ffffffff", "-1 (4294967295 without a sign)"),
    ("b", "i 1", "1"),
    ("l", "i ffffffff", "4294967295"),
    ("d", "f 64 3ff8000000000000", "1.5"),
    ("d", "f 64 nan", "not a number"),
    ("p", "n", "null"),
    ("p", "p f:done 0", "the address of function done"),
    ("p", "p 0 0", "the address of byte 0 of block 0, which has 6 bytes. From there on it holds the text 'hi' with a "
                   "zero byte after it and 3 more bytes"),
    ("p", "p 0 3", "the address of byte 3 of block 0, which has 6 bytes. From there on it holds the bytes ?? 0a 07 "
                   "(?? is a byte that nobody set)"),
    ("p", "p 1 0", "the address of byte 0 of block 1, which has 16 bytes. From there on it holds the bytes pp pp pp pp "
                   "pp pp pp pp 00 00 00 00 ?? ?? ** ** (?? is a byte that nobody set, ** is one that only the library "
                   "knows, pp is part of an address); from byte 0 on it holds the address of byte 3 of block 0"),
    ("p", "p 2 0", "the address of byte 0 of block 2, which has 4 bytes and is gone"),
    ("p", "p 0 6", "the address of byte 6 of block 0, which has 6 bytes"),
    ("p", "p 3 0", "the address of byte 0 of block 3, which has 41 bytes. From there on it holds the text 'A' with a "
                   "zero byte after it and 39 more bytes"),
    ("p", "u", "1 of the arguments have no value"),
))
def test_an_argument_says_what_it_leads_to(types: str, value: str, said: str) -> None:
    assert words(f"send {types}> {value}{MEMORY}", f"send {types}> r 0 0 0 0 0").arguments == (said,)


@pytest.mark.parametrize(("results", "answer", "result", "writes"), (
    ("s", "r 1 i ffff 0 0 0 0", "-1 (65535 without a sign)", ()),
    ("", "r 0 0 0 0 0", "it returns", ()),
    ("p", "r 1 a 0 2 0 0 0 0", "the address of byte 2 of what argument 1 leads to", ()),
    ("p", "r 1 o 0 0 0 0 1 m 16 2 6100 0 0", "the address of byte 0 of new object 1 of the run",
     ("a new object from malloc with 2 bytes: the text 'a' with a zero byte after it",)),
    ("", "r 0 0 2 a 0 4 ==01 0 d 8 p 1 0 0000000000000000 1 0 n 0 1 p 2 0", "it returns; it releases byte 0 of block 2",
     ("at byte 4 of what argument 1 leads to: the bytes == 01 (== is one that keeps its value)",
      "at byte 8 from where the address stored at byte 0 of variable errno leads: the bytes pp pp pp pp pp pp pp pp "
      "(pp is part of an address); from byte 0 on it holds null")),
    ("", "e 0 0 0 0 0", "it ends the program", ()),
    ("", "t:St9bad_alloc 0 0 0 0 0", "it throws St9bad_alloc", ()),
))
def test_an_answer_says_what_the_function_did(results: str, answer: str, result: str, writes: tuple[str, ...]) -> None:
    said = words(f"send p>{results} n", f"send p>{results} {answer}", buffers=("m", "g:errno", "m"))
    assert (said.result, said.writes) == (result, writes)


def test_a_long_answer_is_cut_and_the_same_one_is_listed_once() -> None:
    row = words("send p> n", f"send p> r 0 0 1 a 0 0 {'0a' * 5000} 0 0 0")
    assert f"and {5000 - SHOWN} more" in row.writes[0]
    assert len(words("send p> n", f"send p> t:{'x' * 3000} 0 0 0 0 0").result) == LONGEST + 4
    call = parse("0@0 call send p> n")[1]
    assert len(scripted_answers([call, call], Case([], [], "2 send p> r 0 0 0 0 0 send p> r 0 0 0 0 0"))) == 1
    assert scripted_answers([call], Case()) == ()
