"""Code-only text of C and C++ sources, for lexical rules that must not match comments or string contents."""
from __future__ import annotations

from collections.abc import Iterable
import re


CODE_TEXT_LANGUAGES = frozenset({"lang:c", "lang:cpp", "lang:c-cpp-header"})

# Include paths and numbers are kept whole: a path is needed as evidence, and 1'000 opens no character literal.
_TOKEN = re.compile(r"""
    (?P<keep>^[ \t]*\#[ \t]*(?:include|import)\b[ \t]*(?:<[^>\n]*>|"[^"\n]*")|\b[0-9](?:'?[\w.])*)
  | (?P<comment>//(?:\\\n|[^\n])*|/\*.*?(?:\*/|\Z))
  | (?P<string>\b(?:u8|[uUL])?R"(?P<tag>[^()\\\s"]{0,16})\(.*?\)(?P=tag)"
      |"(?:\\.|[^"\\\n])*(?:"|$)
      |'(?:\\.|[^'\\\n])+')
""", re.MULTILINE | re.DOTALL | re.VERBOSE)
_NOT_NEWLINE = re.compile(r"[^\n]")
# What may stand before a call of a free function. A member access, a scope name or a return type may not.
_CALL_POSITION = (r"(?:^|[=(,;{})!|?+<]|&&|(?<!:):|(?<=\s)>(?=\s)"
                  r"|\b(?:return|else|do|case|co_await|co_return|co_yield)\b)\s*")


def _blank(match: re.Match[str]) -> str:
    text = match[0]
    if match["keep"] is not None:
        return text
    if match["comment"] is not None or len(text) < 2:
        return _NOT_NEWLINE.sub(" ", text)
    return text[0] + _NOT_NEWLINE.sub(" ", text[1:-1]) + text[-1]


def code_lines(lines: Iterable[str]) -> list[str]:
    """The same lines with comments and string contents replaced by spaces."""
    lines = list(lines)
    return _TOKEN.sub(_blank, "\n".join(lines)).split("\n") if lines else []


def call_pattern(names: Iterable[str]) -> re.Pattern[str]:
    """Calls of free functions with two or more arguments; ``::name`` stands for the globally qualified call only."""
    bare = [re.escape(name) for name in names if not name.startswith("::")]
    qualified = [re.escape(name[2:]) for name in names if name.startswith("::")]
    options = [prefix + "(?:" + "|".join(group) + ")"
               for prefix, group in ((r"(?:::\s*)?", bare), (r"::\s*", qualified)) if group]
    return re.compile(_CALL_POSITION + "(?:" + "|".join(options) + r")\s*\(\s*(?:\\?\s*$|[^;]*,)")
