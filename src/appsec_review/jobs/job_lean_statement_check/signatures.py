"""Which functions can get an object of the program, as far as the source shows.

The compiled records do not say what types a function takes. This reads the source, and only well enough
to clear a function that handles plain values. Everything it does not understand stays unclear: a type the
program declares, a pointer that is not to constant data, a template, a lambda, a macro, an old C head. A
pointer to constant data counts as clear, although a cast could still write through it.
"""
from __future__ import annotations

from collections.abc import Iterable, Iterator, Mapping
from functools import cached_property
from itertools import accumulate
import re

from appsec_review.lean.determination.component import split_name
from appsec_review.lean.determination.inventory import CallGraph

_NOT_CODE = re.compile(r'//[^\n]*|/\*.*?\*/|R"([^(\s]*)\(.*?\)\1"|"(?:\\.|[^"\\\n])*"'
                       r"|(?<![0-9a-fA-F])'(?:\\.|[^'\\\n])*'", re.DOTALL)
_DIRECTIVE = re.compile(r"^[ \t]*#(?:[^\n\\]|\\.)*", re.DOTALL | re.MULTILINE)
_MACRO = re.compile(r"[ \t]*#\s*define\s+(\w+)(.*)", re.DOTALL)
_WORD = re.compile(r"[A-Za-z_]\w*")
_PLAIN = frozenset(
    "void bool char wchar_t char8_t char16_t char32_t short int long signed unsigned float double size_t ssize_t "
    "ptrdiff_t time_t off_t byte string string_view int8_t int16_t int32_t int64_t uint8_t uint16_t uint32_t "
    "uint64_t".split())
_SPECIFIER = re.compile(r"\[\[.*?\]\]|\bstd\s*::|\b(?:static|inline|extern|constexpr|friend|register|struct|enum)\b")
_TYPE = re.compile(r"([\w\s]+?)(\*|&&?)?(?:\s*const)?\s*")
_NAMESPACE = re.compile(r"(?:\bnamespace\b[\w\s:]*|\bextern\s*)$")
_NO_VARIABLE = re.compile(r"\s*(?:(?:using|typedef|template|namespace)\b|(?:struct|class|union|enum)\s[\w\s:]*$)")
_KEYWORDS = frozenset("if else for while do switch case default return break continue goto sizeof new delete this "
                      "true false nullptr auto static extern inline const constexpr struct class union enum".split())
_CLASS = re.compile(r"(\btypedef\s+)?(?<!enum )\b(?:struct|class|union)\b([^;{}()=]*)\{")
_ENUM = re.compile(r"\benum\s+(?:class\s+|struct\s+)?(\w+)\s*[:{]")
_ALIAS = re.compile(r"\busing\s+(\w+)\s*=([^;]+);|\btypedef\b([^;{}]+?)(\w+)\s*;")
_AFTER_HEAD = re.compile(r"\s*(?:(?:const|noexcept|override|final)\s*)*(?::(?!:).*)?", re.DOTALL)


def _words(text: str) -> frozenset[str]:
    return frozenset(_WORD.findall(text))


def _outside_braces(text: str) -> str:
    """The part of a file that lies in no braces but those of a namespace, or all of it if they do not match."""
    kept: list[str] = []
    spaces: list[bool] = []
    start = 0
    for brace in re.finditer(r"[{}]", text):
        before = text[start:brace.start()]
        if brace[0] == "{":
            space = all(spaces) and _NAMESPACE.search(before) is not None
            if all(spaces):
                kept.append(before + (";" if space else "{}"))
            spaces.append(space)
        elif not spaces:
            return text
        else:
            if all(spaces):
                kept.append(before + ";")
            spaces.pop()
        start = brace.end()
    return text if spaces else "".join(kept) + text[start:]


class Signatures:
    """What one program declares. ``texts`` has the lines of each of its files by path, ``included`` its headers."""

    def __init__(self, graph: CallGraph, texts: Mapping[str, Iterable[str]],
                 included: Mapping[str, Iterable[str]]) -> None:
        self._graph = graph
        self._included = included
        self._macros: dict[str, frozenset[str]] = {}
        self._texts: dict[str, str] = {}
        self._starts: dict[str, list[int]] = {}
        self._clear: dict[str, bool] = {}
        self._seen: dict[str, frozenset[str]] = {}
        for path, lines in texts.items():
            text = _NOT_CODE.sub(lambda found: "\n" * found[0].count("\n") or " ", "\n".join(lines))
            self._texts[path] = text = _DIRECTIVE.sub(self._directive, text)
            self._starts[path] = [0, *accumulate(len(line) + 1 for line in text.split("\n"))]

    def _directive(self, found: re.Match[str]) -> str:
        if macro := _MACRO.match(found[0]):
            self._macros[macro[1]] = self._macros.get(macro[1], frozenset()) | _words(macro[2])
        return "\n" * found[0].count("\n")

    @cached_property
    def _classes(self) -> dict[str, frozenset[str]]:
        """The names of the program's classes, structs and unions, each with every word of its definition."""
        found: dict[str, frozenset[str]] = {}
        for text in self._texts.values():
            for start in _CLASS.finditer(text):
                depth, end = 1, len(text)
                for brace in re.finditer(r"[{}]", text[start.end():]):
                    depth += 1 if brace[0] == "{" else -1
                    if not depth:
                        end = start.end() + brace.start()
                        break
                named, _, bases = start[2].partition(":")
                names = [name for name in _WORD.findall(named) if name != "final"][-1:]
                if start[1]:
                    names += _WORD.findall(text[end:].partition(";")[0])
                for name in names:
                    found[name] = found.get(name, frozenset()) | _words(bases + text[start.end():end])
        return found

    @cached_property
    def _plain_types(self) -> frozenset[str]:
        aliases = [(row[0] or row[3], _words(_SPECIFIER.sub(" ", row[1] or row[2])) if "*" not in row[1] + row[2] else {"*"})
                   for text in self._texts.values() for row in _ALIAS.findall(text)]
        plain = {*_PLAIN, "const", *(name for text in self._texts.values() for name in _ENUM.findall(text))}
        while more := {name for name, meant in aliases if meant and meant <= plain} - plain:
            plain |= more
        return frozenset(plain - {name for name, meant in aliases if not meant <= plain} - self._classes.keys())

    @cached_property
    def _variables(self) -> dict[str, dict[str, frozenset[str]]]:
        """The variables each file declares outside functions, each with every word of its declaration.

        A name that looks like a function but was not compiled as one is taken for a variable, because
        ``Table table(8);`` looks the same. Constants of a plain type are left out.
        """
        called = {split_name(row.qualified_name)[1] for row in self._graph.inventory.functions}
        called.update(name for row in self._graph.inventory.functions for name in row.external_callees)
        declared: dict[str, dict[str, frozenset[str]]] = {}
        for path in self._texts:
            found = declared.setdefault(path, {})
            for part in re.split(r";|\{\}", _outside_braces(self._outside_functions(path))):
                before = part.split("=")[0]
                if _NO_VARIABLE.match(part):
                    continue
                if "(" in before:
                    names = [name for name in re.findall(r"(\w+)\s*\(", before)[:1] if name not in called]
                elif re.search(r"\bconst(?:expr)?\b", before) and self._plain(re.sub(r"\[[^\]]*\]", "", before)):
                    continue
                else:
                    while (inner := re.sub(r"\([^()]*\)|\[[^\[\]]*\]", " ", part)) != part:
                        part = inner
                    names = [words[-1] for row in part.split(",") if (words := _WORD.findall(row.split("=")[0]))]
                for name in names:
                    if name not in self._plain_types | _KEYWORDS:
                        found[name] = found.get(name, frozenset()) | _words(before)
        return declared

    def _outside_functions(self, path: str) -> str:
        """A file without its compiled functions, whose branches of ``#if`` can leave a brace open.

        The last line known of a function is often its ``return``, before the closing brace.
        """
        lines = self._texts[path].split("\n")
        for row in self._graph.inventory.functions:
            if row.source_path == path and row.start_line is not None and not row.compiler_generated:
                first, last = row.start_line - 1, row.end_line or row.start_line
                body = "".join(lines[first:last])
                lines[first:last] = [";"] * len(lines[first:last])
                if body.count("{") > body.count("}") and last < len(lines) and lines[last].lstrip().startswith("}"):
                    lines[last] = lines[last].replace("}", ";", 1)
        return "\n".join(lines)

    @cached_property
    def _namespaces(self) -> frozenset[str]:
        found = {name for text in self._texts.values() for row in re.findall(r"\bnamespace\s+([\w:]+)", text)
                 for name in row.split("::")}
        return frozenset(found - self._classes.keys() | {"", "(anonymous namespace)"})

    @cached_property
    def _unclear_names(self) -> frozenset[str]:
        """The classes, and the macros that stand for more than plain values."""
        return frozenset({*self._classes, "extern",
                          *(name for name, words in self._macros.items() if words - self._plain_types)})

    def _visible(self, path: str) -> frozenset[str]:
        """The variables outside functions that a file and the headers it includes declare."""
        if path not in self._seen:
            files, found = [path], {path}
            for file in files:
                new = [row for row in self._included.get(file, ()) if row not in found]
                found.update(new)
                files += new
            self._seen[path] = frozenset(name for file in files for name in self._variables.get(file, ()))
        return self._seen[path]

    def _plain(self, text: str) -> bool:
        """Whether a declaration is of a plain value, or of a pointer or reference to a constant one."""
        text = re.sub(r"\[[^\]]*\]", "*", _SPECIFIER.sub(" ", text.split("=")[0])).strip()
        named = re.fullmatch(r"(.*?)(\w+)\s*(\**)", text, re.DOTALL)
        if named and named[1].strip() and named[2] not in self._plain_types | self._classes.keys():
            text = named[1] + named[3]
        found = _TYPE.fullmatch(text)
        words = found[1].split() if found else []
        return (bool(set(words) - {"const"}) and self._plain_types.issuperset(words)
                and (found is None or found[2] is None or "const" in words))

    def _place(self, key: str) -> tuple[str, int, int] | None:
        row = self._graph.rows[key]
        starts = self._starts.get(row.source_path or "")
        if starts is None or row.start_line is None or (row.end_line or row.start_line) >= len(starts):
            return None
        return self._texts[row.source_path or ""], starts[row.start_line - 1], starts[row.end_line or row.start_line]

    def _head(self, key: str) -> str:
        """What a function's definition says before its body, or nothing if that is not known."""
        found = self._place(key)
        if found is None:
            return ""
        text, first, last = found
        brace = text.find("{", first, last)
        head = "" if brace < 0 else text[max(text.rfind(mark, 0, first) for mark in ";{}") + 1:brace]
        return re.sub(r"\b(?:public|private|protected)\s*:(?!:)", " ", head)

    def _types(self, key: str) -> tuple[str, ...]:
        """The result and the parameters of a function as they are written, or nothing if that is not clear."""
        name = split_name(self._graph.rows[key].qualified_name)[1]
        head = re.split(r"[;}]", self._head(key))[-1]
        found = list(re.finditer(rf"\b{re.escape(name)}\s*\(", head))
        if len(found) != 1:
            return ()
        inside, closed, rest = head[found[0].end():].partition(")")
        if not closed or "(" in inside or _AFTER_HEAD.fullmatch(rest) is None:
            return ()
        result = re.sub(r"(?:\b\w+\s*::\s*)+$", "", head[:found[0].start()])
        return (result, *(inside.split(",") if inside.strip() else ()))

    def _in_head(self, key: str) -> frozenset[str]:
        scope = split_name(self._graph.rows[key].qualified_name)[0]
        return _words(self._head(key)) | {scope.rsplit("::", 1)[-1]}

    def _names(self, key: str) -> frozenset[str]:
        found = self._place(key)
        return self._in_head(key) | (_words(found[0][found[1]:found[2]]) if found else frozenset())

    def clear(self, key: str) -> bool:
        """Whether nothing in a function can get an object of the program or change one."""
        if key not in self._clear:
            self._clear[key] = self._is_clear(key)
        return self._clear[key]

    def _is_clear(self, key: str) -> bool:
        row, types = self._graph.rows[key], self._types(key)
        if not types or row.has_indirect_calls or not all(map(self._plain, types)):
            return False
        if split_name(row.qualified_name)[0].rsplit("::", 1)[-1] not in self._namespaces:
            return False
        names = self._names(key)
        own = {words[-1] for row in types[1:] if (words := _WORD.findall(row.split("=")[0]))}
        if names & self._unclear_names or names & (self._visible(row.source_path or "") - own):
            return False
        results = [self._types(item)[:1] for item in row.callees if self._graph.rows[item].in_target]
        return all(result and self._plain(result[0]) for result in results)

    def classes_of(self, keys: Iterable[str]) -> frozenset[str]:
        """The classes that the heads of all these functions name, or of any if they have none in common."""
        heads = [found for key in keys if key in self._graph.rows and (found := self._classes.keys() & self._in_head(key))]
        return frozenset(set.intersection(*heads) or set.union(*heads)) if heads else frozenset()

    def leading_to(self, classes: Iterable[str]) -> frozenset[str]:
        """These classes, and every class, variable and macro whose definition names one, or names one that does."""
        found = set(classes)
        named = [*self._classes.items(), *self._macros.items(),
                 *(row for declared in self._variables.values() for row in declared.items())]
        while more := {name for name, words in named if name not in found and words & found}:
            found |= more
        return frozenset(found)

    def having(self, names: frozenset[str]) -> Iterator[str]:
        """The functions of the program that use one of these names, or call one that takes or returns it."""
        if not names:
            return
        rows = self._graph.rows
        using = {key for key, row in rows.items() if row.in_target and self._names(key) & names}
        giving = {key for key in using if self._in_head(key) & names}
        yield from sorted(using | {caller for key in giving for caller in self._graph.callers(key) if rows[caller].in_target})
