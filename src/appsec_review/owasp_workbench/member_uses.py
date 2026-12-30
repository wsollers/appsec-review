"""Where the source uses the member that a function releases.

If a released pointer has another owner is not in the function that releases it: it is in the declaration of the member,
in what copies its object, and in every line that sets the member or gives its value away. Those are lines to look for,
which an answer can't do. Nothing here says that a pointer has one owner.
"""
from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping
import re
from typing import Any

from appsec_review.machine_faults import raise_machine_fault

from . import side_context
from .c_subjects import FAMILY_LABELS, MEMORY_RELEASE
from .named_code import MEMBER_USES
from .read_focus import simple_name
from .subject_selection import C_CPP
from .whole_source import Code, Place, WholeSource, blank

MAX_MEMBERS = 3  # per answer
MAX_FILES = 24  # read for one member
MAX_LINES = 40
_WIDTH = 200

side_context.register(MEMBER_USES, (
    " A `member_uses` entry is for a member that the asked function releases: how its class declares it, the constructors "
    "and assignments that the class writes out, and the lines of the whole source that set the member, return it or hand it "
    "on, each with its path. Lines that only use what it points to are counted in `plain_uses`. A class that writes out no "
    "copy constructor or assignment has those of the compiler, unless a base or member forbids it. With `all_uses` true no "
    "other line of the source names this member with its class; with false there can be more, so that the lines do not show "
    "that the pointer has no other owner."))

_RELEASED = re.compile(
    r"\bdelete\b\s*(?:\[\s*\]\s*)?\(?\s*(?:this\s*->\s*)?([A-Za-z_]\w*)(?!\w|\s*(?:->|\.|::|\())"
    r"|\bc?free\s*\(\s*(?:\(\s*\w+\s*\*\s*\)\s*)?(?:this\s*->\s*)?([A-Za-z_]\w*)(?!\w|\s*(?:->|\.|::|\())")
_ACCESS = re.compile(r"\b(public|private|protected)\s*:(?!:)")
_ONLY_TESTED = re.compile(r"\s*\)*\s*(?:[=!]=|\?|&&|\|\||\)\s*(?:\{|return\b|$))")
_TESTS = re.compile(r"(?:!|[=!]=|\b(?:if|while|assert\w*|\w*ASSERT\w*)\s*\()\s*(?:this\s*->\s*)?\Z")
_ASSERTS = re.compile(r"\s*\w*(?:assert|ASSERT)\w*\s*\(")
_SAYS_NO_OTHER_OWNER = re.compile(
    r"(?i)\b(?:no|not|never|nothing|none|nowhere|without|only|sole|single|unique|exclusive\w*)\b[^.;]{0,80}"
    r"\b(?:alias\w*|co-?own\w*|own(?:s|er|ers|ed|ership)|cop(?:y|ies|ied)|shar(?:e|ed|es|ing)|hand(?:ed|s)|return(?:s|ed)|expos\w+|"
    r"escap\w+|assign\w*|set|stor(?:e|ed|es)|allocat\w*|reference\w*|pointers?|callers?)\b"
    r"|\b(?:exclusive|sole|single|unique)\w*[- ]own")


def releases(item: Mapping[str, Any]) -> bool:
    """If the question is about a release of memory."""
    return str((item.get("subject") or {}).get("name") or "").startswith(f"{FAMILY_LABELS[MEMORY_RELEASE]} in ")


def entries(whole: WholeSource, asked: Place, *, hide: Callable[[str], str]) -> list[dict[str, Any]]:
    """One entry for each member of its class that the asked function releases."""
    try:
        code = whole.code(asked.identity)
    except (ValueError, OSError, UnicodeError) as exc:
        raise_machine_fault(exc)
        return []
    text = "\n".join(code.text.split("\n")[asked.lines[0] - 1:asked.lines[1]])
    owner = asked.name.rpartition("::")[0] or _class_around(code, asked.lines[0])
    if not owner:
        return []
    found = []
    for name in dict.fromkeys(one or other for one, other in _RELEASED.findall(text)):
        if len(found) < MAX_MEMBERS and len(places := whole.declared(owner, name)) == 1:
            found.append(_uses(whole, places[0], asked, hide))
    return found


def _class_around(code: Code, line: int) -> str:
    """The class whose body holds the function that begins here."""
    start = code.text.find("{", len("\n".join(code.text.split("\n")[:line - 1])))
    return next((code.scopes[brace][1] for brace in code.around(start)[1:] if brace in code.scopes), "") if start >= 0 else ""


def _uses(whole: WholeSource, member: Place, asked: Place, hide: Callable[[str], str]) -> dict[str, Any]:
    name, holder = simple_name(member.name), simple_name(member.name.rpartition("::")[0])
    word = re.compile(rf"(?<!\w){re.escape(name)}(?!\w)")
    lines: list[str] = []
    plain, complete, read = 0, True, 0
    beside = {path for path, *_ in whole.holding(name)} - {path for path, *_ in whole.holding(name, holder)}
    files = sorted(whole.holding(name, holder), key=lambda one: (one[0] != asked.path, one[0] != member.path, one[0]))
    for path, _, own, language, text in files:
        if text is None or language != C_CPP or not own:
            complete = complete and text is not None and not word.search(text)
            continue
        code = blank(text)
        if not word.search(code):
            continue
        read += 1
        if read > MAX_FILES:
            complete = False
            break
        shown, clean = code.split("\n"), hide(text).split("\n")
        same = len(clean) == len(shown)
        for number, line in enumerate(shown, 1):
            if (path == asked.path and asked.lines[0] <= number <= asked.lines[1]
                    or path == member.path and member.lines[0] <= number <= member.lines[1]):
                continue
            kinds = [_gives_away(line, use) for use in word.finditer(line)]
            if any(kinds):
                if len(lines) < MAX_LINES:
                    lines.append(f"{path}:{number}: {(clean if same else shown)[number - 1].strip()[:_WIDTH]}")
                else:
                    complete = False
            elif kinds:
                plain += 1
    declared, access, copies = _class(whole, member, holder, hide)
    text = "\n".join([*declared, *(["[constructors and assignments that the class writes out]", *copies] if copies else
                                   ["[the class writes out no constructor and no assignment]"]),
                      *(["[lines that set the member or give it away]", *lines] if lines else
                        ["[no other line that sets the member or gives it away was found]"])])
    return {"kind": MEMBER_USES, "name": member.name, "path": member.path, "lines": list(member.lines), "access": access,
            "all_uses": complete and not beside, "plain_uses": plain,
            **({"files_with_the_name_but_not_the_class": len(beside)} if beside else {}), "text": text}


def _gives_away(line: str, use: re.Match[str]) -> bool:
    """If this use of the member can set it or give its value away; one that only reads what it points to can't."""
    before, after = line[:use.start()], line[use.end():]
    if _ASSERTS.match(line):
        return bool(re.match(r"\s*=(?!=)", after))
    if re.match(r"\s*(?:\[[^\]]*\]\s*)?->", after):
        return bool(re.search(r"(?<!&)&\s*(?:this\s*->\s*)?\Z", before))
    if re.match(r"\s*\.", after):  # an object that holds the pointers: a call can put one in, a value can be one of them
        return bool(re.match(r"\s*\.\s*\w+\s*\(\s*[^\s)]", after) or re.search(r"\breturn\b|(?<![=!<>])=(?!=)|(?<!&)&\s*\Z", before))
    return not (_TESTS.search(before) and re.match(r"\s*(?:\)|&&|\|\||$)", after) or _ONLY_TESTED.match(after))


def _class(whole: WholeSource, member: Place, holder: str, hide: Callable[[str], str]) -> tuple[list[str], str, list[str]]:
    """The head of the class with the declaration, who may use the member, and how objects of the class are made."""
    code = whole.code(member.identity)
    written = hide("\n".join(code.source.lines)).split("\n")
    if len(written) != len(code.source.lines):
        written = code.text.split("\n")
    at = len("\n".join(code.text.split("\n")[:member.lines[0] - 1])) + (member.lines[0] > 1)
    at = next((found.start() for found in re.compile(rf"(?<!\w){re.escape(simple_name(member.name))}(?!\w)").finditer(code.text, at)), at)
    brace = next(one for one in code.around(at) if one in code.scopes)
    end = code.end(brace) or len(code.text)
    first, opened = code.first_line(brace - 1), code.line(brace)
    access = "private" if code.scopes[brace][0] == "class" else "public"
    for label in _ACCESS.finditer(code.text, brace, at):
        if code.around(label.start())[:1] == [brace]:
            access = label[1]
    head = [f"{member.path}:{number}: {written[number - 1].strip()[:_WIDTH]}"
            for number in (*range(first, min(opened, first + 5) + 1), *range(member.lines[0], min(member.lines[1], member.lines[0] + 5) + 1))]
    made = re.compile(rf"(?<![\w~:]){re.escape(holder)}\s*\(|\boperator\s*=\s*\(|\b[A-Z][A-Z0-9_]*COPY\w*\b|\b\w*(?:[Nn]on|[Nn]o)[Cc]opy\w*")
    numbers = dict.fromkeys(code.line(found.start()) for found in made.finditer(code.text, brace, end)
                            if code.around(found.start())[:1] == [brace])
    return list(dict.fromkeys(head)), access, [f"{member.path}:{number}: {written[number - 1].strip()[:_WIDTH]}" for number in [*numbers][:12]]


def rests_on(given: Iterable[Mapping[str, Any]], rationale: str) -> list[str]:
    """The members of which not all uses were found, if the rationale says that there is no other owner."""
    if not _SAYS_NO_OTHER_OWNER.search(rationale):
        return []
    return sorted({entry["name"] for entry in given if entry["kind"] == MEMBER_USES and not entry["all_uses"]
                   and entry.get("text") != side_context.NO_ROOM})
