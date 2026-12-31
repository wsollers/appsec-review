"""The content of memory as text: two characters for each byte, and a short form for a byte that repeats.

``+00500.`` stands for 500 bytes 00. The Lean harness and the native one read and write the same form. Without
it, an input with an object of some hundred kilobytes takes megabytes of text at every recorded call."""

from __future__ import annotations

import re
from collections.abc import Iterator, Sequence
from itertools import groupby

#: From how many equal bytes on the short form is used.
SHORTEST = 32
#: Longer content of an input is kept as text.
LONG = 4096
_REPEATED = re.compile(r"\+(..)(\d+)\.")


def shortened(data: Sequence[int | None]) -> str:
    """The text of an input's bytes. ``None`` is a byte that was never set."""
    if isinstance(data, Packed):
        return data.text
    out = []
    for x, same in groupby(data):
        pair, n = "??" if x is None else f"{x:02x}", len(list(same))
        out.append(f"+{pair}{n}." if n >= SHORTEST else pair * n)
    return "".join(out)


def whole(text: str) -> str:
    """The same text without the short form."""
    return _REPEATED.sub(lambda m: m[1] * int(m[2]), text) if "+" in text else text


class Packed(Sequence):
    """The bytes of a long buffer. As a list, those of a few hundred inputs would take gigabytes."""

    def __init__(self, data: Sequence[int | None]) -> None:
        self.text = shortened(data)
        self._size = len(data)

    def __len__(self) -> int:
        return self._size

    def __iter__(self) -> Iterator[int | None]:
        text = whole(self.text)
        return (None if text[i] == "?" else int(text[i : i + 2], 16) for i in range(0, len(text), 2))

    def __getitem__(self, at):
        return list(self)[at]
