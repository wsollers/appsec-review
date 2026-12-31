"""Where the source uses the member that a function releases.

If a released pointer has another owner is not in the function that releases it: it is in the declaration of the member,
in what copies its object, and in every line that sets the member or gives its value away. Those are lines to look for,
which an answer can't do. Nothing here says that a pointer has one owner: a copy of the whole object has the pointer too, and
neither the compiler's copy nor one of its bytes names the member.
"""
from __future__ import annotations

from collections.abc import Callable, Mapping
import re
from typing import Any

from appsec_review.machine_faults import raise_machine_fault

from . import side_context
from .c_subjects import FAMILY_LABELS, MEMORY_RELEASE
from .named_code import MEMBER_USES
from .read_focus import simple_name
from .subject_selection import C_CPP
from .whole_source import DEFINE, Code, Place, WholeSource, blank

MAX_MEMBERS = 3  # per answer
MAX_FILES = 24  # read for one member
MAX_LINES = 40
MAX_MADE = 12  # constructors and assignments
_WIDTH = 200

side_context.register(MEMBER_USES, (
    " A `member_uses` entry is for a member that the asked function releases: how its class declares it, the constructors "
    "and assignments that the class writes out, and where else the source uses the member, each use with its path and line. "
    "`plain_uses` counts the lines that surely keep no copy of its value: they compare or test it, or set or compare what it "
    "points to. A class that writes out no copy constructor or assignment has those of the compiler, unless a base or member "
    "forbids it. `all_uses` is always false: the lines in brackets at the end name what was not looked for, so that the pointer "
    "can have another owner. That no other use is listed is no proof of a single one."))
_NOT_LOOKED_FOR = ("[not looked for: copies of a whole object, which have the pointer too, by its bytes, by a structured binding or by "
                   "a constructor or assignment of the compiler]")

_RELEASED = re.compile(
    r"\bdelete\b\s*(?:\[\s*\]\s*)?\(?\s*(?:this\s*->\s*)?([A-Za-z_]\w*)(?!\w|\s*(?:->|\.|::|\())"
    r"|\bc?free\s*\(\s*(?:\(\s*\w+\s*\*\s*\)\s*)?(?:this\s*->\s*)?([A-Za-z_]\w*)(?!\w|\s*(?:->|\.|::|\())")
_ACCESS = re.compile(r"\b(public|private|protected)\s*:(?!:)")
_OBJECT = r"(?:[A-Za-z_]\w*\s*(?:->|\.)\s*)*"  # `this->`, `table.`
_PATH = r"\s*(?:(?:(?:->|\.)\s*[A-Za-z_]\w*(?!\w|\s*(?:\(|::)))\s*|\[(?:[^\[\]]|\[[^\[\]]*\])*\]\s*)+"
_COMPARED = r"\s*[=!]="
_RELEASES = (
    (re.compile(rf"\bdelete\s*(?:\[\s*\]\s*)?{_OBJECT}\Z"), re.compile(r"\s*;")),
    (re.compile(rf"(?<![\w.>:])(?:std::)?c?free\s*\(\s*{_OBJECT}\Z"), re.compile(r"\s*\)\s*;")))
# The uses that surely keep no copy of the member's value, by what is before and after it. Whatever is none of these is listed.
_KEEPS_NOTHING = (
    (re.compile(""), re.compile(rf"{_COMPARED}|\s*(?:&&|\|\|)|\s*\.\s*(?:size|empty|length|capacity)\s*\(\s*\)")),
    (re.compile(rf"[=!]=\s*{_OBJECT}\Z"), re.compile(r"\s*(?:[;),]|&&|\|\|)")),
    (re.compile(rf"(?:\b(?:if|while)\s*\(|!|&&|\|\|)\s*{_OBJECT}\Z"), re.compile(r"\s*(?:\)|&&|\|\|)")),
    (re.compile(""), re.compile(_PATH + _COMPARED)),
    (re.compile(rf"\A(?:(?:else\s+)?if\s*\((?:[^=]|[=!<>]=)*\)|else\b)?\s*{_OBJECT}\Z"),
     re.compile(_PATH + r"(?:(?:<<|>>|[-+*/%|&^])?=(?!=)|\+\+|--)")))
_READS = re.compile(_PATH)
_ADDRESS = re.compile(rf"(?<!&)&\s*{_OBJECT}\Z")
_HARMLESS, _RELEASED_TOO, _READ, _OTHER = range(4)


def releases(item: Mapping[str, Any]) -> bool:
    """If the question is about a release of memory."""
    return str((item.get("subject") or {}).get("name") or "").startswith(f"{FAMILY_LABELS[MEMORY_RELEASE]} in ")


def entries(whole: WholeSource, asked: Place, *, hide: Callable[[str], str]) -> list[dict[str, Any]]:
    """One entry for each member of its class that the asked function releases."""
    try:
        code = whole.code(asked.identity)
    except ValueError as exc:
        raise_machine_fault(exc)
        return []
    text = "\n".join(code.text.split("\n")[asked.lines[0] - 1:asked.lines[1]])
    owner = re.sub(r"<[^<>]*>", "", asked.name).rpartition("::")[0] or _class_around(code, asked.lines[0])
    if not owner:
        return []
    found, left = [], []
    for name in dict.fromkeys(one or other for one, other in _RELEASED.findall(text)):
        places = whole.declared(owner, name)
        if not places and (_is_local(text, name) or not whole.has_member_not_understood(owner, name) or whole.is_namespace(owner)):
            continue
        if len(found) >= MAX_MEMBERS:
            left.append(name)
        elif not places:
            found.append(_not_read(owner, name, asked))
        else:
            found.append(_uses(whole, places[0], asked, hide) if len(places) == 1 else _of_several(whole, places, hide))
    if left:
        found[-1]["also_released_but_not_looked_for"] = left
    return found


def _is_local(text: str, name: str) -> bool:
    """If this function declares the name itself, as a parameter or a variable."""
    return any(re.match(r"[A-Za-z_]", found[1]) and found[1] not in {"delete", "return", "else", "new", "throw"} for found in re.finditer(
        rf"([\w>\]]+)(?:\s*[*&]+\s*(?:const\s+)?|\s+){re.escape(name)}\s*(?:[;,)=\[{{(]|:(?!:))", text))


def _not_read(owner: str, name: str, asked: Place) -> dict[str, Any]:
    """The function releases something of this name, which can be a member of a class that isn't read."""
    return {"kind": MEMBER_USES, "name": f"{owner}::{name}", "path": asked.path, "lines": list(asked.lines), "all_uses": False,
            "text": f"[the declaration of `{name}` was not found in a form that is understood, for example because it is in a template "
                    "or an unnamed union, so that its uses were not looked for]"}


def _class_around(code: Code, line: int) -> str:
    """The class whose body holds the function that begins here."""
    start = code.text.find("{", len("\n".join(code.text.split("\n")[:line - 1])))
    return next((code.scopes[brace][1] for brace in code.around(start)[1:] if brace in code.scopes), "") if start >= 0 else ""


def _of_several(whole: WholeSource, places: list[Place], hide: Callable[[str], str]) -> dict[str, Any]:
    """The declarations of a member that builds declare differently; its uses are not looked for."""
    lines = [f"{place.path}:{place.lines[0]}: {side_context.excerpt(whole.source(place.identity).lines, *place.lines, hide=hide)}"
             for place in places]
    return {"kind": MEMBER_USES, "name": places[0].name, "path": places[0].path, "lines": list(places[0].lines), "all_uses": False,
            "text": "\n".join(["[declared more than once, so that its uses were not looked for]", *lines])}


def _uses(whole: WholeSource, member: Place, asked: Place, hide: Callable[[str], str]) -> dict[str, Any]:
    name, holder = simple_name(member.name), simple_name(member.name.rpartition("::")[0])
    word = re.compile(rf"(?<!\w){re.escape(name)}(?!\w)")
    lines: dict[int, list[str]] = {_RELEASED_TOO: [], _OTHER: []}
    reads: dict[str, list[int]] = {}
    plain, searched, read, more = 0, True, 0, 0
    beside = {path for path, *_ in whole.holding(name)} - {path for path, *_ in whole.holding(name, holder)}
    files = sorted(whole.holding(name, holder), key=lambda one: (one[0] != asked.path, one[0] != member.path, one[0]))
    for path, _, own, language, text in files:
        if text is None or language != C_CPP or not own:
            searched = searched and text is not None and not word.search(text)
            continue
        code = blank(text)
        used = {text.count("\n", 0, define.start()) + 1: _OTHER for define in DEFINE.finditer(text) if word.search(define[3])}
        for use in word.finditer(code):
            number = code.count("\n", 0, use.start()) + 1
            if not (path == asked.path and asked.lines[0] <= number <= asked.lines[1]
                    or path == member.path and use.start() == member.at):  # the declaration, which is given
                used[number] = max(used.get(number, 0), _what_it_does(code, use))
        if not used:
            continue
        read += 1
        if read > MAX_FILES:
            continue
        shown, clean = code.split("\n"), hide(text).split("\n")
        same = len(clean) == len(shown)
        for number, what in sorted(used.items()):
            if what == _READ:
                reads.setdefault(path, []).append(number)
            elif what == _HARMLESS:
                plain += 1
            elif sum(map(len, lines.values())) < MAX_LINES:
                lines[what].append(f"{path}:{number}: {(clean if same else shown)[number - 1].strip()[:_WIDTH]}")
            else:
                more += 1
    declared, access, copies, deleted = _class(whole, member, holder, hide)
    if len(copies) > MAX_MADE:
        copies = [*copies[:MAX_MADE], f"[{len(copies) - MAX_MADE} more of them are not shown]"]
    left = [*([f"[{more} more such lines are not shown]"] if more else []),
            *([f"[{read - MAX_FILES} more files with the member were not searched]"] if read > MAX_FILES else []),
            *([] if searched else ["[not searched: files with the name that can't be read, are other code or are in another language]"]),
            *(["[a macro can put this name together with `##`, and such a use is not found]"] if whole.is_pasted(name) else []),
            *([] if deleted else ["[the class itself does not delete both its copy constructor and its copy assignment]"]), _NOT_LOOKED_FOR]
    others = [*lines[_OTHER], *(f"{path}:{', '.join(map(str, numbers))}: reads a field or an element, which can again point into it"
                                for path, numbers in reads.items())]
    text = "\n".join([*declared, *(["[constructors and assignments that the class writes out]", *copies] if copies else
                                   ["[the class writes out no constructor and no assignment]"]),
                      *(["[other releases of the member]", *lines[_RELEASED_TOO]] if lines[_RELEASED_TOO] else []),
                      *(["[other uses, which can set the member or keep its value]", *others] if others else
                        ["[no other use that can set the member or keep its value was found outside the asked function]"]), *left])
    return {"kind": MEMBER_USES, "name": member.name, "path": member.path, "lines": list(member.lines), "access": access,
            "all_uses": False, "plain_uses": plain,
            **({"files_with_the_name_but_not_the_class": len(beside)} if beside else {}), "text": text}


def _what_it_does(code: str, use: re.Match[str]) -> int:
    """What a use of the member can do with its value, read from the whole statement around it."""
    start = max(code.rfind(char, 0, use.start()) for char in ";{}") + 1
    before, after = code[start:use.start()].strip(), code[use.end():]
    if any(first.search(before) and then.match(after) for first, then in _RELEASES):
        return _RELEASED_TOO
    if _ADDRESS.search(before):
        return _OTHER
    if any(first.search(before) and then.match(after) for first, then in _KEEPS_NOTHING):
        return _HARMLESS
    path = _READS.match(after)
    return _READ if path and not after.startswith(("(", ".", "->", "::", "<"), path.end()) else _OTHER


def _class(whole: WholeSource, member: Place, holder: str, hide: Callable[[str], str]) -> tuple[list[str], str, list[str], bool]:
    """The head of the class with the declaration, who may use the member, how objects of the class are made, and if it deletes
    both ways to copy one."""
    code = whole.code(member.identity)
    written = hide("\n".join(code.source.lines)).split("\n")
    if len(written) != len(code.source.lines):
        written = code.text.split("\n")
    at, brace = member.at, code.around(member.at)[0]  # `declared` gives only what is directly in a class.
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
    own = rf"\(\s*(?:const\s+)?{re.escape(holder)}\s*(?:const\s*)?&(?!&)[^()]*\)\s*=\s*delete\b"
    deleted = all(any(code.around(found.start())[:1] == [brace] for found in re.compile(what + own).finditer(code.text, brace, end))
                  for what in (rf"(?<![\w~:]){re.escape(holder)}\s*", r"\boperator\s*=\s*"))
    return (list(dict.fromkeys(head)), access,
            [f"{member.path}:{number}: {written[number - 1].strip()[:_WIDTH]}" for number in numbers], deleted)
