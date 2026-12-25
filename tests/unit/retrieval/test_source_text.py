"""Decoding of target source text."""
from __future__ import annotations

import pytest

from appsec_review.retrieval.source_text import SourceEncodingError, decode_source_text


def test_windows_1252_text_is_lossless_for_every_byte():
    data = bytes(range(1, 256))
    source = decode_source_text(data)
    assert source.encoding == "windows-1252"
    assert len(source.text) == len(data) and source.encode(source.text) == data
    assert source.text[0x80 - 1] == "\u20ac" and source.text[0x81 - 1] == "\x81"


@pytest.mark.parametrize("data,encoding,text", [
    ("caf\u00e9".encode(), "utf-8", "caf\u00e9"),
    (b"caf\xe9", "windows-1252", "caf\u00e9"),
    (b"\xff\xfea\x00", "utf-16-le", "\ufeffa"),
    (b"\xfe\xff\x00a", "utf-16-be", "\ufeffa"),
], ids=["utf-8", "windows-1252", "utf-16-le", "utf-16-be"])
def test_encodings_are_tried_in_a_fixed_order(data, encoding, text):
    source = decode_source_text(data)
    assert (source.encoding, source.text) == (encoding, text)
    assert source.encode(source.text) == data


@pytest.mark.parametrize("data", [b"\xe9\x00", b"\xff\xfea", b"\xff\xfe\x00\xd8"],
                         ids=["binary", "odd-utf-16", "bad-utf-16"])
def test_binary_and_malformed_utf_16_are_rejected(data):
    with pytest.raises(SourceEncodingError):
        decode_source_text(data)
