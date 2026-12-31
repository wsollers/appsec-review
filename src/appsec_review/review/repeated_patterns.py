"""Repeated code patterns among the source-scanner leads of one rule (``repeated-pattern/1``).

One query can report the same shape of code at thousands of places, for example "a pointer that an accessor
returned from a temporary is dereferenced later". Each place is a lead, so one judgement about the shape would
take the lead packages of every distinct lead. A group keeps a few representatives as ordinary leads; its other
members stay in the collection, in ``excluded-leads.json`` and in the SAST accounting, each with its location and
its representative. A member is never called safe, false or reviewed.

The shape is derived from accepted source text, because the observation index does not keep the related locations
of a result. It is deliberately narrow: the message must name a variable that the reported line dereferences, and
the variable's nearest earlier definition must be the plain result of a call. A lead without that shape is not
grouped. ``collect_leads`` never offers a lead that carries a data flow, is suppressed, takes part in a duplicate
relation or has no exact location.
"""
from __future__ import annotations

from collections import Counter, defaultdict
from collections.abc import Callable, Collection, Iterable, Mapping, Sequence
from dataclasses import dataclass
import json
from pathlib import Path, PurePosixPath
import re
from typing import TYPE_CHECKING, Any

from appsec_review.machine_faults import raise_machine_fault
from appsec_review.review.identity import sha256_hex

if TYPE_CHECKING:
    from appsec_review.review.lead_families import Lead
    from appsec_review.review.scope import AcceptedScope

RULE = "repeated-pattern/1"
RESIDUAL = "repeated_pattern"
MIN_GROUP_SIZE = 25
MIN_REPRESENTATIVES = 3
MAX_REPRESENTATIVES = 10
MAX_LOOKBACK_LINES = 200

SourceLines = Callable[["Lead"], Sequence[str] | None]

_LINK = re.compile(r"\[([^\]]*)\]\([^)]*\)")
_QUOTED = re.compile(r"\"[^\"]*\"|`[^`]*`|(?<!\w)'[^'\s]+'")
_NUMBER = re.compile(r"\b\d+\b")
_IDENTIFIER = re.compile(r"[A-Za-z_]\w*")
_NOISE = re.compile(r"//[^\n]*|/\*.*?\*/|\"(?:\\.|[^\"\\\n])*\"|(?<!\w)'(?:\\.|[^'\\\n])+'", re.DOTALL)
_BLOCK_END = re.compile(r"^\}", re.MULTILINE)
_RELEASE = re.compile(
    r"\bdelete\b|\b(\w*(?:delete|free|release|remove|erase|clear|reset|destroy|unload)\w*)\s*\(", re.IGNORECASE)
_NAME = re.compile(r"(?:::)?[A-Za-z_]\w*(?:::~?[A-Za-z_]\w*)*")
_C_CAST = re.compile(r"\(\s*(?:const\s+)?[A-Za-z_][\w:<>\s]*[*&]+\s*\)\s*(?=[A-Za-z_:(])")
_MEMBER = re.compile(r"\s*(?:\?\.|\.|->)\s*(?:template\s+)?")
_CLOSERS = {"(": ")", "[": "]", "{": "}"}


@dataclass(frozen=True, slots=True)
class PatternShape:
    """How the reported variable was obtained and used. ``origin`` is the earlier call in the same expression."""

    text: str
    origin: str | None


@dataclass(frozen=True, slots=True)
class RepeatedPattern:
    """One group: every id is a lead of the collection, and ``members`` excludes the representatives."""

    group_id: str
    scanner: str
    rule_id: str
    reported_severity: str
    message: str
    shape: str
    representatives: tuple[str, ...]
    members: tuple[str, ...]
    origins: tuple[tuple[str, int], ...] = ()
    unrepresented_origins: tuple[str, ...] = ()

    @property
    def statement(self) -> str:
        return f"{len(self.members)} further sites of the same pattern, not individually reviewed"

    def record(self) -> dict[str, Any]:
        return {"group_id": self.group_id, "rule": RULE, "scanner": self.scanner, "rule_id": self.rule_id,
                "reported_severity": self.reported_severity, "message": self.message, "shape": self.shape,
                "sites": len(self.representatives) + len(self.members), "representatives": list(self.representatives),
                "further_sites": len(self.members), "statement": self.statement,
                "origins": [{"call": name, "sites": count} for name, count in self.origins],
                "unrepresented_origins": list(self.unrepresented_origins)}


def _balanced(text: str, start: int, opener: str, closer: str) -> int | None:
    """Index just past the bracket that closes ``text[start]``."""
    depth = 0
    for index in range(start, len(text)):
        if text[index] == opener:
            depth += 1
        elif text[index] == closer:
            depth -= 1
            if depth == 0:
                return index + 1
    return None


def _template_end(text: str, start: int) -> int | None:
    """Index past ``<...>`` at ``start`` when a call or a scope follows it, so a comparison is never one."""
    if not text.startswith("<", start):
        return None
    end = _balanced(text, start, "<", ">")
    return end if end is not None and text[end:].lstrip().startswith(("(", "::")) else None


def _calls(expression: str) -> list[str] | None:
    """The call names of one postfix expression that ends in a call, in order; ``None`` for anything else."""
    text = expression.strip()
    cast = _C_CAST.match(text)
    if cast:
        text = text[cast.end():]
    calls: list[str] = []
    match = _NAME.match(text)
    if match is None:
        return None
    name, position, called = match.group(), match.end(), False
    while True:
        template = _template_end(text, position)
        if template is not None:
            position = template
            scoped = _NAME.match(text, position)
            if scoped:
                name, position = scoped.group().lstrip(":"), scoped.end()
                continue
        while position < len(text) and text[position].isspace():
            position += 1
        if position == len(text):
            return calls if called else None
        if text[position] == "(":
            end = _balanced(text, position, "(", ")")
            if end is None:
                return None
            if name.endswith("_cast") and not calls:
                return _calls(text[position + 1:end - 1]) if not text[end:].strip() else None
            calls.append(name)
            position, called = end, True
            continue
        if text[position] == "[":
            end = _balanced(text, position, "[", "]")
            if end is None:
                return None
            position, called = end, False
            continue
        member = _MEMBER.match(text, position)
        following = _IDENTIFIER.match(text, member.end()) if member and member.end() > position else None
        if following is None:
            return None
        name, position, called = following.group(), following.end(), False


def _initializer(text: str, start: int) -> str:
    """The expression that starts at ``start``, up to the end of its statement or enclosing bracket."""
    depth = 0
    for index in range(start, len(text)):
        char = text[index]
        if char in _CLOSERS:
            depth += 1
        elif char in ")]}":
            if depth == 0:
                return text[start:index]
            depth -= 1
        elif depth == 0 and char in ";,":
            return text[start:index]
        elif depth == 0 and char == "\n" and text[start:index].rstrip().endswith(")"):
            if re.match(r"\s*(?:[A-Za-z_}#@]|$)", text[index:]):          # languages without a terminator
                return text[start:index]
    return text[start:]


def _dereference(code: str, name: str) -> re.Match[str] | None:
    variable = re.escape(name)
    return re.search(rf"(?<![\w.>:]){variable}\s*(?P<member>->|\.(?!\.))"
                     rf"|(?:^|[^\w)\]>\s]|\breturn\b)\s*\*\s*{variable}\b(?!\s*\()", code)


def _plain(message: str) -> str:
    return _LINK.sub(r"\1", message)


def _strip_noise(text: str) -> str:
    """Blank comments and literals, keeping every newline so line numbers hold."""
    return _NOISE.sub(lambda match: (" " if match.group().startswith("/") else '""')
                      + "\n" * match.group().count("\n"), text)


def pattern_shape(message: str, lines: Sequence[str], line: int) -> tuple[str, PatternShape] | None:
    """``(message template, shape)`` of a result at 1-based ``line``, or ``None`` when it has no such shape."""
    if not 1 <= line <= len(lines):
        return None
    first = max(0, line - 1 - MAX_LOOKBACK_LINES)
    code = _strip_noise("\n".join(lines[first:line]))
    reported = code.rpartition("\n")[2]
    offset = len(code) - len(reported)
    plain = _plain(message)
    for name in dict.fromkeys(_IDENTIFIER.findall(plain)):
        use = _dereference(reported, name) if name not in {"this", "self"} else None
        if use is None:
            continue
        before = code[:offset + use.start()]
        blocks = list(_BLOCK_END.finditer(before))
        if blocks:
            before = before[blocks[-1].end():]
        definitions = list(re.finditer(rf"(?<![\w.>:]){re.escape(name)}\s*(?::=|=(?!=))", before))
        if not definitions:
            return None
        expression = _initializer(before, definitions[-1].end())
        calls = _calls(expression)
        between = before[definitions[-1].end() + len(expression):]
        if not calls or re.search(rf"(?<!&)&\s*{re.escape(name)}\b", between):
            return None
        released = [found.group(1) or "delete" for found in _RELEASE.finditer(between)]
        access = "value" if use.group("member") == "." else "pointer"
        text = (f"{access} from {calls[-1]}(){' on a call result' if len(calls) > 1 else ''}, "
                "dereferenced later")
        if released:
            text += f" after {released[-1]}"
        template = _QUOTED.sub("<text>", re.sub(rf"\b{re.escape(name)}\b", "<variable>", plain))
        return _NUMBER.sub("<n>", template), PatternShape(text, calls[-2] if len(calls) > 1 else None)
    return None


def _directory(lead: Lead) -> str:
    return PurePosixPath(str(lead.path)).parent.as_posix()


def _site(lead: Lead) -> tuple[str, int, str]:
    return str(lead.path), int(lead.start_line or 0), lead.observation_id


def _spread(leads: Iterable[Lead], used: Sequence[Lead]) -> Lead:
    """The first site, in location order, of the least used directory and then the least used file."""
    directories, files = Counter(_directory(lead) for lead in used), Counter(lead.path for lead in used)
    return min(leads, key=lambda lead: (directories[_directory(lead)], files[lead.path], _site(lead)))


def _representatives(sites: Sequence[tuple[Lead, str | None]]) -> tuple[list[Lead], Counter[str]]:
    """At least three sites, and one per earlier call: commonest first, then the rarest, which differ most."""
    origins = Counter(origin for _, origin in sites if origin is not None)
    ordered = sorted(origins, key=lambda name: (-origins[name], name))
    wanted = [*ordered[:1], *sorted(ordered[1:], key=lambda name: (origins[name], name))][:MAX_REPRESENTATIVES]
    chosen: list[Lead] = []
    for name in wanted:
        chosen.append(_spread((lead for lead, origin in sites if origin == name), chosen))
    while len(chosen) < MIN_REPRESENTATIVES:
        taken = {lead.observation_id for lead in chosen}
        chosen.append(_spread((lead for lead, _ in sites if lead.observation_id not in taken), chosen))
    return chosen, origins


def group_repeated_patterns(leads: Iterable[Lead], source_lines: SourceLines) -> tuple[RepeatedPattern, ...]:
    """Groups of at least :data:`MIN_GROUP_SIZE` eligible ``leads``; independent of the order of ``leads``."""
    buckets: dict[tuple[str, ...], list[Lead]] = defaultdict(list)
    for lead in leads:
        if lead.message and lead.path and lead.start_line:
            buckets[(lead.family, lead.scanner, lead.rule_id, lead.reported_severity,
                     str(lead.assessed_value))].append(lead)
    large = sorted((lead for found in buckets.values() if len(found) >= MIN_GROUP_SIZE for lead in found), key=_site)
    groups: dict[tuple[str, ...], list[tuple[Lead, str | None]]] = defaultdict(list)
    for lead in large:
        lines = source_lines(lead)
        found = pattern_shape(str(lead.message), lines, int(lead.start_line or 0)) if lines is not None else None
        if found is not None:
            groups[(lead.family, lead.scanner, lead.rule_id, lead.reported_severity, str(lead.assessed_value),
                    found[0], found[1].text)].append((lead, found[1].origin))
    patterns = []
    for key in sorted(groups):
        sites = groups[key]
        if len(sites) < MIN_GROUP_SIZE:
            continue
        chosen, origins = _representatives(sites)
        kept = {lead.observation_id for lead in chosen}
        covered = {origin for lead, origin in sites if lead.observation_id in kept}
        patterns.append(RepeatedPattern(
            group_id=f"repeated-pattern-{sha256_hex([RULE, *key])[:16]}", scanner=key[1], rule_id=key[2],
            reported_severity=key[3], message=key[5], shape=key[6],
            representatives=tuple(lead.observation_id for lead in chosen),
            members=tuple(lead.observation_id for lead, _ in sites if lead.observation_id not in kept),
            origins=tuple(sorted(origins.items(), key=lambda item: (-item[1], item[0]))),
            unrepresented_origins=tuple(sorted(set(origins) - covered))))
    return tuple(patterns)


def grouped_members(patterns: Iterable[RepeatedPattern]) -> dict[str, RepeatedPattern]:
    """Member lead id -> its group; representatives are not in it."""
    return {member: pattern for pattern in patterns for member in pattern.members}


def reviewed_patterns(patterns: Iterable[RepeatedPattern], admitted_ids: Collection[str]
                      ) -> tuple[tuple[RepeatedPattern, tuple[str, ...]], ...]:
    """The groups with a representative in lane A, each with those representatives.

    A group that admission left out entirely keeps its ordinary admission residual instead.
    """
    found = ((pattern, tuple(lead_id for lead_id in pattern.representatives if lead_id in admitted_ids))
             for pattern in patterns)
    return tuple((pattern, admitted) for pattern, admitted in found if admitted)


def accepted_source_lines(scope: AcceptedScope, locations: Mapping[str, Mapping[str, Any]]) -> SourceLines:
    """Reader of the hash-verified source lines of a lead (id -> its accepted location row); one file is held.

    Unreadable source gives ``None``: the lead is then not grouped and is reviewed on its own.
    """
    from appsec_review.retrieval.source_resolution import read_source_bytes
    from appsec_review.retrieval.source_text import decode_source_text

    held: tuple[tuple[str, str], Sequence[str] | None] | None = None
    target_root: Path | None = None

    def lines(lead: Lead) -> Sequence[str] | None:
        nonlocal held, target_root
        location = locations[lead.observation_id]
        key = (str(location["path"]), str(location["file_sha256"]))
        if held is None or held[0] != key:
            try:
                if target_root is None:
                    target_root = Path(json.loads(scope.manifest_path.read_text(encoding="utf-8"))["target_root"])
                data = read_source_bytes(scope.run_root, target_root, target_snapshot=scope.target_snapshot,
                                         path=key[0], sha256=key[1], native=location.get("producer_location"))
                held = key, re.split(r"\r\n|\r|\n", decode_source_text(data).text)
            except (OSError, ValueError, KeyError) as exc:
                raise_machine_fault(exc)
                held = key, None
        return held[1]

    return lines
