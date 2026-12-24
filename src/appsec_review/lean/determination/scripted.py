"""What stand-ins for functions outside the model answered in a native run, in words.

Where no run may call the real function, Lean chooses an answer that the contract's assumption allows,
and a stand-in gives it. The independent check then decides whether the real function can answer that.
It sees only these texts, so they have to say what the arguments led to.
"""
from __future__ import annotations

import re
import struct
from collections.abc import Mapping, Sequence

from appsec_review.lean.compare import answers
from appsec_review.lean.compare.inputs import Case
from appsec_review.lean.compare.judge import Region, Run
from appsec_review.lean.compare.variables import PREFIX

from .result import ScriptedAnswer

#: How many bytes of an object a text shows.
SHOWN = 256
#: The longest text that a result can hold is a little longer.
LONGEST = 1900
_BITS = {"b": 1, "c": 8, "s": 16, "i": 32, "l": 64}
_PLAIN = re.compile("[2-6][0-9a-f]|7[0-9a-e]")
_MARKS = {"??": "a byte that nobody set", "**": "one that only the library knows", "pp": "part of an address",
          "==": "one that keeps its value"}
_SPECIAL = {None: "??", answers.OPAQUE: "**", answers.KEPT: "=="}
_KINDS = {"m": "malloc", "n": "new", "a": "new[]", "l": "the library, which keeps it"}


def _number(value: int, bits: int) -> str:
    signed = value - (1 << bits) if bits > 1 and value >> (bits - 1) else value
    return str(value) if signed == value else f"{signed} ({value} without a sign)"


def _float(value: int | None, width: int) -> str:
    if value is None:
        return "not a number"
    return repr(struct.unpack("<f" if width == 32 else "<d", value.to_bytes(width // 8, "little"))[0])


def _bytes(data: Sequence[str], links: Mapping[int, str]) -> str:
    """What two characters for each byte say, as ``answers.py`` and the model write them."""
    end = next((k for k, b in enumerate(data) if not _PLAIN.fullmatch(b)), len(data))
    rest = len(data) - end - 1
    if rest >= 0 and data[end] == "00" and end <= SHOWN:
        text = bytes.fromhex("".join(data[:end])).decode("ascii")
        said = f"the text {text!r} with a zero byte after it" + (f" and {rest} more bytes" if rest else "")
    elif not data:
        return "no bytes"
    else:
        shown = data[:SHOWN]
        said = f"the bytes {' '.join(shown)}" + (f" and {len(data) - SHOWN} more" if len(data) > SHOWN else "")
        notes = [f"{mark} is {what}" for mark, what in _MARKS.items() if mark in shown]
        said += f" ({', '.join(notes)})" if notes else ""
    return said + "".join(f"; from byte {at} on it holds {to}" for at, to in sorted(links.items()))


def _block(name: str) -> str:
    """A part of memory, by the name that the model prints or that ``_buffer`` makes."""
    return f"variable {name[2:]}" if name.startswith("g:") else f"function {name[2:]}" if name.startswith("f:") else (
        f"block {name}")


def _address(name: str, at: int) -> str:
    return f"the address of {f'byte {at} of ' if at or not name.startswith('f:') else ''}{_block(name)}"


def _argument(kind: str, value: int | str | tuple[str, int] | None, letter: str, regions: Mapping[str, Region]) -> str:
    if kind == "n":
        return "null"
    if kind[0] == "f":
        return _float(value if isinstance(value, int) else None, int(kind[1:]))
    if not isinstance(value, tuple):
        return _number(value, _BITS.get(letter, 64)) if isinstance(value, int) else str(value)
    name, at = value
    region = regions.get(name)
    said = _address(name, at)
    if region is None:
        return said
    said += f", which has {region.size} bytes"
    if not region.live:
        return f"{said} and is gone"
    if not 0 <= at < region.size:
        return said
    links = {k - at: _address(*to) for k, to in region.links.items() if k >= at}
    data = region.bytes()
    return f"{said}. From there on it holds {_bytes([data[2 * k:2 * k + 2] for k in range(at, region.size)], links)}"


class _Words:
    """An answer in words. ``variables`` are the names of the last buffers of the case, by number."""

    def __init__(self, answer: answers.Answer, variables: Mapping[int, str]) -> None:
        self.answer, self.variables = answer, variables

    def place(self, place: answers.Place) -> str:
        if isinstance(place, answers.Through):
            return f"byte {place.offset} from where the address stored at {self.place(place.base)} leads"
        where = {"a": f"what argument {place.number + 1} leads to", "o": f"new object {place.number + 1} of the run",
                 "p": _block(self.variables.get(place.number, str(place.number)))}[place.space]
        return f"byte {place.offset} of {where}"

    def value(self, value: answers.Value, letter: str = "p") -> str:
        if isinstance(value, answers.Int):
            return _number(value.value, _BITS.get(letter, 64))
        if isinstance(value, answers.Float):
            return _float(value.bits, value.width)
        return "null" if isinstance(value, answers.Null) else f"the address of {self.place(value)}"

    def data(self, data: answers.Data, links: Sequence[tuple[int, answers.Pointer]]) -> str:
        shown = [_SPECIAL[b] if b in _SPECIAL else f"{b:02x}" for b in data]
        for at, _ in links:
            shown[at:at + 8] = ["pp"] * 8
        return _bytes(shown, {at: self.value(to) for at, to in links})

    @property
    def result(self) -> str:
        answer = self.answer
        if answer.end == answers.ENDS:
            said = "it ends the program"
        elif answer.end != answers.RETURNS:
            said = f"it throws {answer.end.partition(':')[2] or 'an exception'}"
        else:
            said = " and ".join(map(self.value, answer.values, answer.results)) or "it returns"
        return said + "".join(f"; it releases {self.place(p)}" for p in answer.released)

    @property
    def writes(self) -> list[str]:
        return [f"at {self.place(w.place)}: {self.data(w.data, w.links)}" for w in self.answer.writes] + [
            f"a new object from {_KINDS[n.kind]} with {len(n.data)} bytes: {self.data(n.data, n.links)}"
            for n in self.answer.new]


def _short(text: str) -> str:
    text = "".join(c if c.isprintable() else "?" for c in text)
    return text if len(text) <= LONGEST else f"{text[:LONGEST]} ..."


def scripted_answers(calls: Sequence[Run], case: Case) -> tuple[ScriptedAnswer, ...]:
    """What the calls of a run got as answers, each different one once.

    ``calls`` are the calls as the model prints them, and ``case`` is the input with its answers.
    """
    variables = {n: b.kind for n, b in enumerate(case.buffers) if b.kind.startswith(PREFIX)}
    found: dict[str, ScriptedAnswer] = {}
    for call, answer in zip(calls, answers.read_answers(case.answers) if case.answers else (), strict=False):
        # The printed call leaves out an argument that has no value.
        missing = len(answer.arguments) - len(call.values)
        letters = " " * len(call.values) if missing else answer.arguments
        given = [_argument(*value, letter, call.regions) for value, letter in zip(call.values, letters, strict=True)]
        given += [f"{missing} of the arguments have no value"] if missing else []
        said = _Words(answer, variables)
        row = ScriptedAnswer(answer.symbol, tuple(map(_short, given)), _short(said.result), tuple(map(_short, said.writes)))
        found.setdefault(row.content_sha256, row)
    return tuple(found.values())
