"""Reduce a SARIF file that is over its configured limits without losing the quiet rules.

A few very noisy rules can push one query set over the result or byte limit. Rejecting the whole
file would then discard every other rule's findings too. This module streams the native file, leaves
out the results located in non-first-party files, gives every rule the same bounded share of the
limits, and writes a valid SARIF file holding the exact original bytes of each kept result. The
caller keeps the native file and reports what was left out.
"""
from __future__ import annotations

from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
import hashlib
import json
import os
from pathlib import Path
from typing import Any, BinaryIO

REDUCTION_SCHEMA = "appsec-review/codeql-sarif-reduction/1"
UNIDENTIFIED_RULE = "(unidentified rule)"
_CHUNK_BYTES = 4 * 1024 * 1024
# One rule may take at most this fraction of each limit; the share halves until the file fits.
_RULE_SHARE = 20
_MAX_SOURCE_FACTOR = 64
_MAX_RESULT_FACTOR = 64
_GAP_RULES = 10


class SarifBoundsError(ValueError):
    """The SARIF file is over a configured limit, which says nothing about its validity."""


class SarifFormatError(ValueError):
    """CodeQL wrote a file that is not valid SARIF; a missing, linked or changed file is not this error."""


Excluder = Callable[[Mapping[str, Any], Any], "str | None"]


@dataclass(slots=True)
class _Result:
    rule: int
    start: int
    end: int
    location: int | None

    @property
    def size(self) -> int:
        return self.end - self.start


@dataclass(slots=True)
class _Run:
    uri_bases: Any = None
    # Byte offsets just inside the brackets of the results array.
    start: int | None = None
    end: int | None = None
    results: list[_Result] = field(default_factory=list)


class _Scanner:
    """Pull JSON values from a file one at a time.

    Bytes are decoded as Latin-1, so a character index is a byte offset and a chunk never splits a
    character. ``utf8`` restores the text of the few strings the reduction uses.
    """

    def __init__(self, stream: BinaryIO, value_limit: int) -> None:
        self._stream, self._limit = stream, value_limit
        self._decode = json.JSONDecoder().raw_decode
        self._digest = hashlib.sha256()
        self._buffer, self._position, self._base, self._eof = "", 0, 0, False

    @property
    def offset(self) -> int:
        return self._base + self._position

    def sha256(self) -> str:
        return self._digest.hexdigest()

    def _fill(self) -> bool:
        if self._eof:
            return False
        rest = self._buffer[self._position:]
        chunk = self._stream.read(max(_CHUNK_BYTES, len(rest)))
        self._digest.update(chunk)
        self._base += self._position
        self._buffer, self._position = rest + chunk.decode("latin-1"), 0
        self._eof = not chunk
        return bool(chunk)

    def peek(self) -> str:
        while True:
            while self._position < len(self._buffer):
                character = self._buffer[self._position]
                if character not in " \t\r\n":
                    return character
                self._position += 1
            if not self._fill():
                return ""

    def take(self, expected: str) -> None:
        if self.peek() != expected:
            raise SarifFormatError(f"CodeQL SARIF is not valid JSON at byte {self.offset}")
        self._position += 1

    def value(self) -> tuple[Any, int, int]:
        self.peek()
        while True:
            try:
                value, end = self._decode(self._buffer, self._position)
            except RecursionError as exc:
                raise SarifFormatError("CodeQL SARIF is nested too deeply") from exc
            except json.JSONDecodeError as exc:
                if len(self._buffer) - self._position > self._limit:
                    raise SarifFormatError("one CodeQL SARIF value is invalid or over the byte limit") from exc
                if not self._fill():
                    raise SarifFormatError(f"CodeQL SARIF is not valid JSON at byte {self.offset}") from exc
                continue
            # A number that touches the end of the buffer may continue in the next chunk.
            if end == len(self._buffer) and self._fill():
                continue
            start = self.offset
            self._position = end
            return value, start, self.offset

    def members(self) -> Iterator[str]:
        """Yield each key of an object; the caller consumes the value."""
        self.take("{")
        seen: set[str] = set()
        while self.peek() != "}":
            if seen:
                self.take(",")
            key, _start, _end = self.value()
            if not isinstance(key, str) or key in seen:
                raise SarifFormatError("CodeQL SARIF has an invalid or repeated object key")
            seen.add(key)
            self.take(":")
            yield key
        self.take("}")

    def elements(self) -> Iterator[int]:
        """Yield each index of an array; the caller consumes the element."""
        self.take("[")
        index = 0
        while self.peek() != "]":
            if index:
                self.take(",")
            yield index
            index += 1


def _utf8(value: Any) -> Any:
    if isinstance(value, str):
        if value.isascii():
            return value
        try:
            return value.encode("latin-1").decode("utf-8")
        except UnicodeError:
            # A \u escape already decoded to its real character.
            return value
    if isinstance(value, Mapping):
        return {_utf8(key): _utf8(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_utf8(item) for item in value]
    return value


def _rule_id(result: Mapping[str, Any]) -> str:
    rule = result.get("rule")
    value = result.get("ruleId") or (rule.get("id") if isinstance(rule, Mapping) else None)
    return value if isinstance(value, str) and value else UNIDENTIFIED_RULE


def _only_artifact(result: Mapping[str, Any]) -> Mapping[str, Any] | None:
    """The artifact of a result with exactly one location; other results are never excluded early."""
    locations = result.get("locations")
    if not isinstance(locations, list) or len(locations) != 1 or not isinstance(locations[0], Mapping):
        return None
    physical = locations[0].get("physicalLocation")
    artifact = physical.get("artifactLocation") if isinstance(physical, Mapping) else None
    return artifact if isinstance(artifact, Mapping) and isinstance(artifact.get("uri"), str) else None


@dataclass(slots=True)
class _Index:
    runs: list[_Run]
    rules: list[str]
    artifacts: list[Mapping[str, Any]]
    sha256: str


def _scan(stream: BinaryIO, *, bytes_limit: int, max_results: int) -> _Index:
    scanner = _Scanner(stream, bytes_limit)
    runs: list[_Run] = []
    rules: dict[str, int] = {}
    artifacts: dict[tuple[str, str], int] = {}
    unique: list[Mapping[str, Any]] = []
    total, has_runs = 0, False

    def result(run: _Run) -> None:
        value, start, end = scanner.value()
        if not isinstance(value, Mapping):
            raise SarifFormatError("CodeQL SARIF result is not an object")
        rule = rules.setdefault(_rule_id(value), len(rules))
        artifact = _only_artifact(value)
        location = None
        if artifact is not None:
            key = (artifact["uri"], str(artifact.get("uriBaseId")))
            location = artifacts.setdefault(key, len(unique))
            if location == len(unique):
                unique.append(_utf8({name: artifact[name] for name in ("uri", "uriBaseId") if name in artifact}))
        run.results.append(_Result(rule, start, end, location))

    for key in scanner.members():
        if key != "runs" or scanner.peek() != "[":
            scanner.value()
            continue
        has_runs = True
        for _index in scanner.elements():
            if scanner.peek() != "{":
                raise SarifFormatError("CodeQL SARIF run is invalid")
            run = _Run()
            runs.append(run)
            for name in scanner.members():
                if name == "results" and scanner.peek() == "[":
                    run.start = scanner.offset + 1
                    for _result in scanner.elements():
                        result(run)
                        total += 1
                        if total > max_results:
                            raise SarifBoundsError("CodeQL SARIF has too many results to reduce")
                    run.end = scanner.offset
                    scanner.take("]")
                elif name == "originalUriBaseIds":
                    run.uri_bases = _utf8(scanner.value()[0])
                else:
                    scanner.value()
        scanner.take("]")
    if scanner.peek():
        raise SarifFormatError("CodeQL SARIF has data after its document")
    if not has_runs:
        raise SarifFormatError("CodeQL SARIF contract is unsupported")
    return _Index(runs, [_utf8(rule) for rule in rules], unique, scanner.sha256())


def _spread(results: Sequence[_Result], *, count: int, size: int) -> list[_Result]:
    """Take evenly spaced results, so a capped rule still covers the whole code base."""
    wanted = min(len(results), max(1, count))
    while True:
        chosen = [results[index * len(results) // wanted] for index in range(wanted)]
        total = sum(item.size + 1 for item in chosen)
        if total <= size:
            return chosen
        if wanted == 1:
            smallest = min(results, key=lambda item: item.size)
            return [smallest] if smallest.size + 1 <= size else []
        wanted = max(1, min(wanted - 1, wanted * size // total))


def _select(results: Sequence[_Result], *, result_limit: int, bytes_available: int) -> list[_Result]:
    if len(results) <= result_limit and sum(item.size + 1 for item in results) <= bytes_available:
        return list(results)
    grouped: dict[int, list[_Result]] = {}
    for item in results:
        grouped.setdefault(item.rule, []).append(item)
    share = _RULE_SHARE
    while share <= result_limit * 2:
        chosen = [item for group in grouped.values()
                  for item in _spread(group, count=result_limit // share, size=bytes_available // share)]
        if len(chosen) <= result_limit and sum(item.size + 1 for item in chosen) <= bytes_available:
            return chosen
        share *= 2
    raise SarifBoundsError("CodeQL SARIF cannot be reduced to its configured limits")


def _copy(source: BinaryIO, target: BinaryIO, start: int, end: int) -> None:
    source.seek(start)
    remaining = end - start
    while remaining:
        chunk = source.read(min(_CHUNK_BYTES, remaining))
        if not chunk:
            raise ValueError("CodeQL SARIF changed while it was reduced")
        target.write(chunk)
        remaining -= len(chunk)


def reduce_sarif(source: Path, destination: Path, *, bytes_limit: int, result_limit: int,
                 exclude: Excluder | None = None) -> dict[str, Any]:
    """Write ``destination`` within both limits and return an exact record of what was left out.

    ``exclude`` gets a result's artifact location and its run's ``originalUriBaseIds`` and returns the
    disposition of a non-first-party file, or ``None`` to keep the result. Such results are counted
    apart from the results a rule loses to its share of the limits.
    """
    size = source.stat().st_size
    if size > bytes_limit * _MAX_SOURCE_FACTOR:
        raise SarifBoundsError("CodeQL SARIF is too large to reduce")
    with source.open("rb") as stream:
        index = _scan(stream, bytes_limit=bytes_limit, max_results=result_limit * _MAX_RESULT_FACTOR)
    native = [0] * len(index.rules)
    outside = [0] * len(index.rules)
    kept_counts = [0] * len(index.rules)
    excluded: dict[str, int] = {}
    candidates: list[_Result] = []
    overhead = size
    for run in index.runs:
        if run.start is not None and run.end is not None:
            overhead -= run.end - run.start
        kinds: dict[int, str | None] = {}
        for item in run.results:
            native[item.rule] += 1
            kind = None
            if exclude is not None and item.location is not None:
                if item.location not in kinds:
                    kinds[item.location] = exclude(index.artifacts[item.location], run.uri_bases)
                kind = kinds[item.location]
            if kind is None:
                candidates.append(item)
            else:
                outside[item.rule] += 1
                excluded[kind] = excluded.get(kind, 0) + 1
    if overhead > bytes_limit:
        raise SarifBoundsError("CodeQL SARIF is over its byte limit without any result")
    kept = _select(candidates, result_limit=result_limit, bytes_available=bytes_limit - overhead)
    selected = {item.start for item in kept}
    for item in kept:
        kept_counts[item.rule] += 1
    temporary = destination.with_name(destination.name + ".partial")
    try:
        with source.open("rb") as stream, temporary.open("wb") as target:
            position = 0
            for run in index.runs:
                if run.start is None or run.end is None:
                    continue
                _copy(stream, target, position, run.start)
                first = True
                for item in run.results:
                    if item.start in selected:
                        if not first:
                            target.write(b",")
                        first = False
                        _copy(stream, target, item.start, item.end)
                position = run.end
            _copy(stream, target, position, size)
        os.replace(temporary, destination)
    finally:
        temporary.unlink(missing_ok=True)
    rules = [{"rule_id": rule, "result_count": native[number], "excluded": outside[number],
              "kept": kept_counts[number],
              "dropped": native[number] - outside[number] - kept_counts[number]}
             for number, rule in enumerate(index.rules)]
    return {"schema": REDUCTION_SCHEMA,
            "native": {"sha256": index.sha256, "size_bytes": size, "result_count": sum(native)},
            "limits": {"sarif_bytes": bytes_limit, "results": result_limit},
            "kept_result_count": len(kept),
            "dropped_result_count": len(candidates) - len(kept),
            "excluded_results": dict(sorted(excluded.items())),
            "rules": sorted(rules, key=lambda item: item["rule_id"])}


def reduction_gap(reduction: Mapping[str, Any]) -> str | None:
    """Name the first-party results a rule lost to the limits, or ``None`` when none were lost."""
    dropped = int(reduction["dropped_result_count"])
    if not dropped:
        return None
    rules = sorted((item for item in reduction["rules"] if item["dropped"]),
                   key=lambda item: (-item["dropped"], item["rule_id"]))
    listed = ", ".join(f"{item['rule_id']} {item['dropped']} of {item['dropped'] + item['kept']}"
                       for item in rules[:_GAP_RULES])
    if len(rules) > _GAP_RULES:
        listed += f", other {sum(item['dropped'] for item in rules[_GAP_RULES:])}"
    native, limits = reduction["native"], reduction["limits"]
    return (f"sarif_reduced: CodeQL wrote {native['result_count']} results in {native['size_bytes']} bytes, "
            f"over the limits of {limits['results']} results or {limits['sarif_bytes']} bytes; "
            f"{dropped} results of the largest rules are not published ({listed})")
