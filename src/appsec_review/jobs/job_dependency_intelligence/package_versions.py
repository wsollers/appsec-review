"""Version order of package ecosystems whose qualifiers do not follow SemVer.

SemVer sorts everything after ``-`` before the release. Maven, CRAN and Composer patch releases do not, so using
SemVer for them turns repackaged releases such as ``1.0-1`` into versions older than ``1.0``. Each function follows
the ecosystem's own documented order and returns ``None`` for text that is not a version there.
"""

from __future__ import annotations

from functools import cmp_to_key
from itertools import zip_longest
import re
from typing import Any, Callable, Mapping

_MAVEN_TEXT = re.compile(r"(?=.*[0-9])[0-9A-Za-z._+~@:-]{1,256}", re.ASCII)
_MAVEN_QUALIFIERS = ("alpha", "beta", "milestone", "rc", "snapshot", "", "sp")
_MAVEN_ALIASES = {"ga": "", "final": "", "release": "", "cr": "rc"}
_NUGET = re.compile(r"v?(\d+(?:\.\d+){0,3})(?:-([0-9a-z-]+(?:\.[0-9a-z-]+)*))?(?:\+[0-9a-z.-]+)?", re.ASCII)
_RUBYGEMS = re.compile(r"\d+(?:\.[0-9a-z]+)*(?:-[0-9a-z-]+(?:\.[0-9a-z-]+)*)?", re.ASCII | re.IGNORECASE)
_COMPOSER = re.compile(
    r"v?(\d+(?:\.\d+){0,3})(?:[._-]?(stable|beta|b|rc|alpha|a|patch|pl|p)((?:[.-]?\d+)*))?([.-]?dev)?"
    r"(?:\+[0-9a-z.-]+)?", re.ASCII)
_COMPOSER_RANK = {"alpha": -3, "a": -3, "beta": -2, "b": -2, "rc": -1, "stable": 0, "": 0, "patch": 1, "pl": 1, "p": 1}


def _maven_items(text: str) -> list[Any]:
    """Maven's ``ComparableVersion`` parse: numbers, qualifiers, and a nested list after ``-`` or a letter change."""
    def item(token: str, digits: bool, followed_by_digit: bool = False) -> int | str:
        if digits:
            return int(token)
        if followed_by_digit:
            token = {"a": "alpha", "b": "beta", "m": "milestone"}.get(token, token)
        return _MAVEN_ALIASES.get(token, token)

    current: list[Any] = []
    lists = [current]

    def nest() -> None:
        nonlocal current
        inner: list[Any] = []
        current.append(inner)
        lists.append(inner)
        current = inner

    text, start, digits = text.lower(), 0, False
    for index, char in enumerate(text):
        if char in ".-":
            current.append(item(text[start:index], digits) if index > start else 0)
            start = index + 1
            if char == "-":
                nest()
        elif char.isdigit() != digits:
            if index > start:
                if digits:
                    current.append(int(text[start:index]))
                else:
                    if current:
                        nest()
                    current.append(item(text[start:index], False, True))
                nest()
                start = index
            digits = not digits
    if len(text) > start:
        if not digits and current:
            nest()
        current.append(item(text[start:], digits))
    for values in reversed(lists):
        for index in range(len(values) - 1, -1, -1):
            if values[index] in (0, "", []):
                del values[index]
            elif not isinstance(values[index], list):
                break
    return lists[0]


def _maven_qualifier(value: str) -> str:
    return str(_MAVEN_QUALIFIERS.index(value)) if value in _MAVEN_QUALIFIERS else f"{len(_MAVEN_QUALIFIERS)}-{value}"


def _maven_compare(left: Any, right: Any) -> int:
    if left is None:
        return 0 if right is None else -_maven_compare(right, None)
    if isinstance(left, list) and (right is None or isinstance(right, list)):
        other = right or []
        for index in range(max(len(left), len(other))):
            result = _maven_compare(left[index] if index < len(left) else None,
                                    other[index] if index < len(other) else None)
            if result:
                return result
        return 0
    if right is None:
        right = 0 if isinstance(left, int) else ""
    if type(left) is not type(right):
        # A number is newer than a nested list, which is newer than a qualifier.
        rank = {int: 2, list: 1, str: 0}
        return 1 if rank[type(left)] > rank[type(right)] else -1
    if isinstance(left, str):
        left, right = _maven_qualifier(left), _maven_qualifier(right)
    return (left > right) - (left < right)


_maven_key = cmp_to_key(_maven_compare)


def _maven(text: str) -> Any:
    return _maven_key(_maven_items(text)) if _MAVEN_TEXT.fullmatch(text) else None


def _numbers(text: str) -> tuple[int, ...]:
    parts = [int(part) for part in text.split(".")]
    while len(parts) > 1 and parts[-1] == 0:
        parts.pop()
    return tuple(parts)


def _nuget(text: str) -> Any:
    match = _NUGET.fullmatch(text.lower())
    if match is None:
        return None
    label = tuple((0, int(part), "") if part.isdigit() else (1, 0, part) for part in (match[2] or "").split(".") if part)
    return _numbers(match[1]), not label, label


def _rubygems_compare(left: list[tuple[int, int, str]], right: list[tuple[int, int, str]]) -> int:
    for first, second in zip_longest(left, right, fillvalue=(1, 0, "")):
        if first != second:
            return 1 if first > second else -1
    return 0


_rubygems_key = cmp_to_key(_rubygems_compare)


def _rubygems(text: str) -> Any:
    """``Gem::Version``: ``-`` means ``.pre.``, letters sort before numbers, and a missing part is zero."""
    if _RUBYGEMS.fullmatch(text) is None:
        return None
    parts = [(1, int(part), "") if part.isdigit() else (0, 0, part)
             for part in re.findall(r"[0-9]+|[A-Za-z]+", text.replace("-", ".pre."))]
    letters = next((index for index, part in enumerate(parts) if part[0] == 0), len(parts))
    while letters and parts[letters - 1] == (1, 0, ""):
        letters -= 1
        del parts[letters]
    return _rubygems_key(parts)


def _composer(text: str) -> Any:
    match = _COMPOSER.fullmatch(text.lower())
    if match is None:
        return None
    count = tuple(int(part) for part in re.findall(r"\d+", match[3] or ""))
    return _numbers(match[1]), _COMPOSER_RANK[match[2] or ""] if match[2] or not match[4] else -4, count, not match[4]


def _cran(text: str) -> Any:
    return tuple(int(part) for part in re.split(r"[.-]", text)) if re.fullmatch(r"\d+(?:[.-]\d+)*", text, re.ASCII) else None


def _hackage(text: str) -> Any:
    return tuple(int(part) for part in text.split(".")) if re.fullmatch(r"\d+(?:\.\d+)*", text, re.ASCII) else None


PACKAGE_VERSION_KEYS: Mapping[str, Callable[[str], Any]] = {
    "Maven": _maven, "NuGet": _nuget, "RubyGems": _rubygems, "Packagist": _composer, "CRAN": _cran, "Hackage": _hackage,
}
PACKAGE_VERSION_RULE = "appsec-review/package-version-order/1"
