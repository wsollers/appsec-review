"""Source an unverified answer calls missing although it is on the request's own list and was never read.

"The callers are missing" is no reason for `cannot_verify` while they can be read. The names in such an answer are
looked for in the files the request may read: definitions of the functions and types it names, functions that call
the asked one if it speaks of callers, and files it names. Nothing is guessed: a name without a match in these files
gives no lookup.
"""
from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping, Sequence
from pathlib import PurePosixPath
import re
from typing import Any

from .c_subjects import blank
from .read_focus import ReadFocus, SourceText, simple_name, subtract
from .subject_selection import C_CPP

MAX_LOOKUPS = 6
MAX_FILES = 24
READ_FIRST = ("An answer named source as missing that this request may read, and it had not been read. It is given "
              "below. Answer every obligation in scope again, from all the source you have now.")

_IDENTIFIER = re.compile(r"[A-Za-z_]\w*")
_MARKED = re.compile(r"[`'\"]((?:\w+(?:::|\.))*[A-Za-z_]\w*)(?:\(\))?[`'\"]|\b([A-Za-z_]\w*)\s*\(")
_FILE = re.compile(r"\w\.[A-Za-z]\w*")
_CALLERS = re.compile(r"\b(?:callers?|call[ -]?sites?|called (?:by|from)|calling (?:code|functions?))\b", re.I)


def missing_source(proposal: Mapping[str, Any], packages: Sequence[Mapping[str, Any]],
                   sent: Iterable[Mapping[str, Any]], transcript: Sequence[Mapping[str, Any]],
                   identities: Iterable[str], *, open_source: Callable[[str], SourceText],
                   most: int, max_lines: int) -> list[dict[str, Any]]:
    """The lookups for what the `cannot_verify` answers of this proposal name, at most `most`."""
    subjects = {(package["row_id"], item["obligation_id"]): simple_name(str((item.get("subject") or {}).get("name") or ""))
                for package in packages for item in package["proof_obligations"] if item.get("supported")}
    texts, names, asked = [], set(), set()
    for row in proposal["results"]:
        for item in row["obligations"]:
            if item["outcome"] != "cannot_verify":
                continue
            text = "\n".join((item["rationale"], *map(str, (*item["evidence_requests"], *item["limitations"]))))
            texts.append(text)
            names |= _named(text)
            subject = subjects.get((row["row_id"], item["obligation_id"]))
            if subject and _CALLERS.search(text):
                asked.add(subject)
    said = "\n".join(texts)
    if most < 1 or not (names or asked or _FILE.search(said)):
        return []
    focus = ReadFocus.of(packages, [*transcript, {"evidence": list(sent)}])
    found: list[dict[str, Any]] = []
    for identity in list(identities)[:MAX_FILES]:
        try:
            source = open_source(identity)
        except (ValueError, OSError, UnicodeError):
            continue
        given = focus.given.get((source.path, source.sha256), [])
        spans = _spans(source, names, asked)
        if not spans and not given and re.search(rf"(?<![\w.-]){re.escape(PurePosixPath(source.path).name)}(?![\w-])", said):
            found.append({"source_identity": identity, "locator": None})
        for first, last in spans:
            if left := subtract((first, last), given):
                first = left[0][0]
                last = min(last, first + max_lines - 1)
                found.append({"source_identity": identity, "locator": {"lines": [first, last]}})
                given = [*given, (first, last)]
        if len(found) >= min(most, MAX_LOOKUPS):
            break
    return found[:min(most, MAX_LOOKUPS)]


def _named(text: str) -> set[str]:
    """Words that can only be meant as names of code: marked as such, or not spelled like a word."""
    names = {simple_name(quoted or called) for quoted, called in _MARKED.findall(text)}
    return names | {word for word in _IDENTIFIER.findall(text)
                    if "_" in word.strip("_") or any(char.isupper() for char in word[1:]) and not word.isupper()}


def _spans(source: SourceText, names: set[str], asked: set[str]) -> list[tuple[int, int]]:
    """Definitions of the named code in this file, then the functions that call an asked one."""
    defined = [item for item in source.subjects if item.kind != "module"]
    spans = [(item.first, item.last) for item in defined if simple_name(item.name) in names]
    if asked:
        text = "\n".join(source.lines)
        lines = (blank(text) if source.language == C_CPP else text).split("\n")
        call = re.compile(rf"\b(?:{'|'.join(map(re.escape, sorted(asked)))})\s*\(")
        calls = [number for number, line in enumerate(lines, 1) if call.search(line)]
        spans += [(item.first, item.last) for item in defined if item.kind == "function"
                  and simple_name(item.name) not in asked
                  and any(item.first < number <= item.last for number in calls)]
    return list(dict.fromkeys(spans))
