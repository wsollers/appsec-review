"""Does a ``generic-api-key`` hit of the secret scanner show a literal value or an ordinary code name?

The rule reports a value beside a key-like name, so ``keyForward = K_ARROW_UP`` is a hit as well. The scanner's own
redacted result keeps the text around the value, and that is enough to tell the two apart. The target is not read.
"""
from __future__ import annotations

from collections.abc import Mapping, Sequence
from enum import StrEnum
from pathlib import Path, PurePosixPath
import re
from typing import Any

from appsec_review.interchange import observation_metadata_from_mapping
from appsec_review.provenance import verify_native_reference
from appsec_review.storage.validation import validation_scope

GENERIC_KEY_RULE = "generic-api-key"
ORDINARY_CODE_REASON = ("the scanner's own result shows a name without quotes in program source, not a literal value")
# Languages where a word without quotes is never a string. Every other file keeps its unquoted values.
_SOURCE_SUFFIXES = frozenset((
    ".c .cc .cpp .cxx .c++ .h .hh .hpp .hxx .h++ .inl .ipp .tpp .m .mm .cs .java .kt .scala .swift .go .rs .d .dart "
    ".js .jsx .mjs .cjs .ts .tsx .py .pyi .php .rb .lua .hlsl .glsl").split())
_REDACTED = re.compile("REDACTED")
_QUOTE_BEFORE = re.compile(r"""["'`]\s*$""")
# ``name = VALUE``, ``name == VALUE``, ``name, VALUE``. Without a space the text can be part of a string, such as
# ``"user=x;secret=VALUE;"``, and after a colon it can be prose, so neither counts as code.
_CODE_BEFORE = re.compile(r"(?:\s(?::=|=>|==?|,|\|\|)|(?::=|=>|==?|,|\|\|)\s)\s*$")


class KeyHit(StrEnum):
    LITERAL = "literal"              # a literal value, or text that cannot be told from one
    ORDINARY_CODE = "ordinary_code"  # every place of the hit is an unquoted name in program source
    UNCHECKED = "unchecked"          # the scanner's own result cannot be read


def native_results(run_root: Path, payload: Mapping[str, Any], cache: dict[Any, Any]) -> tuple[Any, ...] | None:
    """The scanner's own results behind a published observation; ``None`` when one of them cannot be read.

    ``cache`` keeps parsed reports between calls, because many observations point into the same one.
    """
    try:
        references = observation_metadata_from_mapping(payload["common"]).evidence_refs
        with validation_scope(run_root):
            return tuple(verify_native_reference(run_root, item, resolve=True, cache=cache)
                         for item in references) or None
    except (OSError, ValueError, KeyError):
        return None


def _is_code_name(match: str) -> bool:
    places = list(_REDACTED.finditer(match))
    return bool(places) and all(
        not _QUOTE_BEFORE.search(match[:place.start()]) and _CODE_BEFORE.search(match[:place.start()])
        and not match[place.end():].startswith(('"', "'", "`")) for place in places)


def key_hit(path: str | None, results: Sequence[Any] | None) -> KeyHit:
    """What a ``generic-api-key`` observation at ``path`` shows, from the scanner's own ``results``."""
    if PurePosixPath((path or "").replace("\\", "/")).suffix.lower() not in _SOURCE_SUFFIXES:
        return KeyHit.LITERAL
    matches = [item.get("Match") if isinstance(item, Mapping) and item.get("RuleID") == GENERIC_KEY_RULE else None
               for item in results or ()]
    if not matches or not all(isinstance(item, str) and "REDACTED" in item for item in matches):
        return KeyHit.UNCHECKED
    return KeyHit.ORDINARY_CODE if all(map(_is_code_name, matches)) else KeyHit.LITERAL


__all__ = ["GENERIC_KEY_RULE", "KeyHit", "ORDINARY_CODE_REASON", "key_hit", "native_results"]
