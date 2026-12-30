"""One comparable name for the many spellings of a function: decorated, qualified, with or without parameters."""
from __future__ import annotations

from functools import lru_cache
import re

_SUFFIX = re.compile(r"(?:\.(?:cold|part|isra|constprop|lto_priv|llvm|localalias)(?:\.\d+)*|@@?[A-Za-z][\w.]*)+$")
_DIGITS = "0123456789"
_NUMBER = re.compile(r"[0-9]{1,9}")
_MSVC_OPERATORS = dict(zip("23456789ACDEFGHIJKLMNOPQRSTUVWXYZ", (
    " new", " delete", "=", ">>", "<<", "!", "==", "!=", "[]", "->", "*", "++", "--", "-", "+", "&", "->*", "/", "%", "<", "<=", ">", ">=", ",",
    "()", "~", "^", "|", "&&", "||", "*=", "+=", "-="), strict=True))
_MSVC_OPERATORS.update({"_0": "/=", "_1": "%=", "_2": ">>=", "_3": "<<=", "_4": "&=", "_5": "|=", "_6": "^=", "_U": " new[]", "_V": " delete[]"})
_MSVC_MADE = {"_7": "`vftable'", "_8": "`vbtable'", "_9": "`vcall'", "_B": "`local static guard'", "_D": "`vbase destructor'",
              "_E": "`deleting destructor'", "_G": "`deleting destructor'", "_F": "`default constructor closure'"}
_ITANIUM_SKIP = {"St": "std", "Sa": "std::allocator", "Ss": "std::string", "Sb": "std::basic_string"}


@lru_cache(maxsize=262144)
def qualified(name: str) -> str:
    """``A::B`` without parameters, template arguments or decoration. C names stay as they are."""
    if name.startswith("?"):
        return _msvc(name)
    if name.startswith("_Z"):
        return _itanium(name)
    name = _SUFFIX.sub("", name)
    if "<" in name or "(" in name or " " in name:
        name = _plain(name)
    return name


def short(name: str) -> str:
    """The last component of the qualified name."""
    return qualified(name).rsplit("::", 1)[-1]


def same_function(full: str, written: str) -> bool:
    """Whether a name in a program can be the one written in a source file, which may leave out the outer scopes."""
    full = qualified(full)
    return full == written or "::" in written and full.endswith("::" + written)


def _plain(text: str) -> str:
    out: list[str] = []
    depth = 0
    at = 0
    while at < len(text):
        char = text[at]
        if text.startswith("operator", at) and not depth:
            tail = text[at + 8:].split("(", 1)[0] or "()"
            return "".join(out).split(" ")[-1] + "operator" + tail.rstrip()
        if char == "`" and not depth:
            level, stop = 0, at
            while stop < len(text):
                level += (text[stop] == "`") - (text[stop] == "'")
                stop += 1
                if not level:
                    break
            quoted = text[at:stop].replace(" ", "\0")
            out.append("`anonymous'" if quoted == "`anonymous\0namespace'" else quoted)
            at = stop
            continue
        if char == "<":
            if text.startswith("<lambda", at) and not depth:
                out.append("`lambda'")
            depth += 1
        elif char == ">":
            depth = max(0, depth - 1)
        elif char == "(" and not depth:
            if text.startswith("(anonymous", at):
                at = text.find(")", at) + 1 or len(text)
                out.append("`anonymous'")
                continue
            break
        elif not depth:
            out.append(char)
        at += 1
    return "".join(out).strip().split(" ")[-1].replace("\0", " ")


def _msvc(name: str) -> str:
    body = name[1:]
    prefix = ""
    if body.startswith("??"):
        return name
    if body.startswith("?"):
        special = body[1:2]
        body = body[2:]
        if special in "01":
            owner = _msvc_parts(body)
            return "::".join([*owner, ("" if special == "0" else "~") + (owner[-1] if owner else "")])
        if special == "$":
            return "::".join(_msvc_parts("?$" + body))
        if special == "_":
            special += body[:1]
            body = body[1:]
        if special == "__" and body[:1] in "EF":  # code around main() that sets up or destroys a global object
            return f"`dynamic {'initializer' if body[0] == 'E' else 'atexit destructor'} for '{'::'.join(_msvc_parts(body[1:]))}''"
        prefix = _MSVC_MADE.get(special) or "operator" + _MSVC_OPERATORS.get(special, "#" + special)
        return "::".join([*_msvc_parts(body), prefix])
    return "::".join(_msvc_parts(body))


def _msvc_parts(body: str) -> list[str]:
    parts: list[str] = []
    at = 0
    while at < len(body) and body[at] != "@" and len(parts) < 32:
        if body.startswith("?$", at):
            stop = body.find("@", at)
            parts.append(body[at + 2:stop])
            depth, at = 1, stop + 1
            while at < len(body) and depth:
                if body.startswith("?$", at):
                    depth += 1
                    at = body.find("@", at) + 1 or len(body)
                elif body.startswith("@@", at) and depth > 1:
                    depth -= 1
                    at += 2
                elif body[at] == "@":
                    depth -= 1
                    at += 1
                else:
                    at += 1
        elif body[at] == "?":
            stop = body.find("@", at)
            parts.append("`anonymous'")
            at = stop + 1 if stop >= 0 else len(body)
        elif body[at].isdigit():
            at += 1
        else:
            stop = body.find("@", at)
            if stop < 0:
                stop = len(body)
            parts.append(body[at:stop])
            at = stop + 1
    return parts[::-1]


def _itanium(name: str) -> str:
    text = name.split(".", 1)[0].split("@", 1)[0]
    at = 2
    nested = False
    parts: list[str] = []
    if text[at:at + 1] == "L":
        at += 1
    if text[at:at + 1] == "N":
        nested = True
        at += 1
        while text[at:at + 1] in "rVKRO" and at < len(text):
            at += 1
    while at < len(text):
        char = text[at]
        if char in _DIGITS:
            match = _NUMBER.match(text, at)
            size = int(match.group())
            part = text[match.end():match.end() + size]
            parts.append("`anonymous'" if part.startswith("_GLOBAL__N") else part)
            at = match.end() + size
        elif char == "I":
            at = _skip_arguments(text, at)
        elif char in "CD" and nested and parts and text[at + 1:at + 2].isdigit():
            parts.append(("~" if char == "D" else "") + parts[-1])
            at += 2
        elif char == "S":
            pair = text[at:at + 2]
            if pair in _ITANIUM_SKIP and not parts:
                parts.append(_ITANIUM_SKIP[pair])
                at += 2
            else:
                stop = text.find("_", at)
                at = stop + 1 if 0 <= stop <= at + 4 else at + 2
        elif char == "L" and nested:
            at += 1
        elif nested and char.islower() and text[at + 1:at + 2].isalpha():
            parts.append("operator#" + text[at:at + 2])
            at += 2
        else:
            break
        if not nested and parts and text[at:at + 1] != "I":
            break
    return "::".join(parts) if parts else name


def _skip_arguments(text: str, at: int) -> int:
    depth = 0
    while at < len(text):
        char = text[at]
        if char in _DIGITS:
            match = _NUMBER.match(text, at)
            at = match.end() + int(match.group())
            continue
        if char in "INJX":
            depth += 1
        elif char == "L":
            depth += 1
            at += 1
            while at < len(text) and text[at] != "E":
                if text[at] in _DIGITS and not text[at - 1].islower():
                    match = _NUMBER.match(text, at)
                    if match.end() + int(match.group()) < len(text) and int(match.group()) > 1 and text[match.end()] != "E":
                        at = match.end() + int(match.group())
                        continue
                at += 1
            continue
        elif char == "E":
            depth -= 1
            if not depth:
                return at + 1
        at += 1
    return at
