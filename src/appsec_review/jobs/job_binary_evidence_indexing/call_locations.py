"""Conservative lexical anchors in Ghidra pseudo-C, not an address-to-source map."""

from __future__ import annotations

from dataclasses import dataclass
import re


_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_@$.]*")
_NON_CODE = re.compile(
    r'//(?:\\\r?\n|[^\n])*|/\*[\s\S]*?(?:\*/|\Z)|'
    r'(?:u8|[uUL])?R"([^()\\\s]{0,16})\([\s\S]*?\)\1"|'
    r'(?:u8|[uUL])?"(?:\\[\s\S]|[^"\\])*(?:"|\Z)|'
    r"(?:u8|[uUL])?'(?:\\[\s\S]|[^'\\])*(?:'|\Z)|"
    r"(?m:^[ \t]*\#(?:\\\r?\n|[^\n])*)"
)
_TOKEN = re.compile(r"[A-Za-z_][A-Za-z0-9_@$.]*|::|->|\+\+|--|&&|\|\||==|!=|<=|>=|\S")
_UNEVALUATED = {"sizeof", "_Alignof", "alignof", "decltype", "typeof", "__typeof__"}
_EXPRESSION_PREFIX = {"return", "if", "while", "for", "switch", "else", "do", "case", "goto"}
_NON_CALLEE_KEYWORDS = _UNEVALUATED | {
    "if", "while", "for", "switch", "return", "catch", "case",
    "__attribute__", "__declspec", "asm", "__asm", "__asm__",
    "noexcept", "static_assert", "_Static_assert", "new", "delete", "throw",
}
_TYPE_SCOPE_KEYWORDS = {"extern", "namespace", "struct", "class", "union", "enum"}
_POST_PARAM_QUALIFIERS = {
    "const", "volatile", "noexcept", "override", "final", "restrict", "__restrict", "__restrict__",
}


@dataclass(frozen=True, slots=True)
class LexicalCallSite:
    callee: str
    qualified_callee: str
    ordinal: int
    line: int
    start_byte: int
    end_byte: int
    end_column: int
    ambiguous_line: bool


def _mask(match: re.Match[str]) -> str:
    raw = match.group()
    value = re.sub(r"[^\n]", " ", raw)
    # Keep a non-name primary-expression marker so sizeof "literal" does not absorb
    # the next evaluated operand. Neither literal contents nor this marker can match a callee.
    stripped = raw.lstrip("uUL8R")
    return "@" + value[1:] if stripped and stripped[0] in ('"', "'") else value


def _operand_end(values: list[str], start: int, closes: dict[int, int]) -> int:
    """End of a unary/postfix operand, not the rest of its containing statement."""
    while start < len(values) and values[start] in _UNEVALUATED | {"+", "-", "!", "~", "*", "&", "++", "--", "::"}:
        start += 1
    if start == len(values):
        return start
    end = closes.get(start, start) + 1
    while end < len(values):
        if values[end] in ("(", "[") and end in closes:
            end = closes[end] + 1
        elif values[end] in ("::", "->", ".") and end + 1 < len(values):
            end += 2
        elif values[end] in ("++", "--"):
            end += 1
        else:
            break
    return end


def _after_function_declarator_qualifiers(values: list[str], start: int, closes: dict[int, int]) -> int:
    """Advance past C/C++ post-parameter qualifiers (const, noexcept, __attribute__, -> T)."""
    idx = start
    while idx < len(values):
        tok = values[idx]
        if tok in _POST_PARAM_QUALIFIERS:
            idx += 1
            if idx < len(values) and values[idx] == "(" and idx in closes:
                idx = closes[idx] + 1
        elif tok in {"__attribute__", "__declspec", "throw", "asm", "__asm", "__asm__"}:
            idx += 1
            if idx < len(values) and values[idx] == "(" and idx in closes:
                idx = closes[idx] + 1
        elif tok == "->":
            idx += 1
            while idx < len(values) and (
                _NAME.fullmatch(values[idx]) or values[idx] in {"*", "&", "::", "<", ">", ","}
            ):
                idx += 1
        else:
            break
    return idx


def _opens_function_body(values: list[str], brace_index: int, opens: dict[int, int], closes: dict[int, int],
                         statement_start: int) -> bool:
    """Return True when ``{`` at ``brace_index`` opens a function body rather than extern/namespace/type."""
    header = values[statement_start:brace_index]
    if not header:
        return False
    if header[0] in {"namespace", "struct", "class", "union", "enum"}:
        return False
    if len(header) >= 2 and header[0] == "extern" and header[1] == "@":
        return False
    for idx in range(statement_start, brace_index):
        if values[idx] == "(" and idx in closes:
            after = _after_function_declarator_qualifiers(values, closes[idx] + 1, closes)
            if after == brace_index:
                return True
            if after < brace_index and values[after] == ":":
                return True
    return False


def _is_declarator_prefix(prefix: list[str], followed_by_semicolon: bool) -> bool:
    """Return True when tokens preceding ``name(...)`` form a type/storage declarator rather than a call."""
    if not prefix or _EXPRESSION_PREFIX.intersection(prefix):
        return False
    if all(_NAME.fullmatch(part) or part in ("*", "&", "::", "(", ")", "@") for part in prefix):
        return True
    if followed_by_semicolon and "<" in prefix and ">" in prefix:
        angle = 0
        for part in prefix:
            if part == "<":
                angle += 1
            elif part == ">":
                angle -= 1
                if angle < 0:
                    return False
            elif angle > 0:
                if not (_NAME.fullmatch(part) or part in ("*", "&", "::", ",", "[", "]", "(", ")")):
                    return False
            elif not (_NAME.fullmatch(part) or part in ("*", "&", "::", "(", ")", "@")):
                return False
        return angle == 0
    return False


def _scan_call_tokens(
    text: str, *, target_callee: str | None = None
) -> list[tuple[str, str, int]]:
    """Return ``(short_callee, qualified_callee, char_offset)`` for evaluated call expressions."""
    code = _NON_CODE.sub(_mask, text)
    tokens = list(_TOKEN.finditer(code))
    values = [token.group() for token in tokens]
    closes: dict[int, int] = {}
    opens: dict[int, int] = {}
    stack: list[int] = []
    for index, value in enumerate(values):
        if value in ("(", "["):
            stack.append(index)
        elif value in (")", "]"):
            if not stack or values[stack[-1]] != {")": "(", "]": "["}[value]:
                return []
            open_idx = stack.pop()
            closes[open_idx] = index
            opens[index] = open_idx
    if stack:
        return []

    unevaluated: set[int] = set()
    index = 0
    while index < len(values):
        if values[index] in _UNEVALUATED:
            end = _operand_end(values, index + 1, closes)
            unevaluated.update(range(index + 1, end))
            index = end
        else:
            index += 1

    brace_in_fn: list[bool] = []
    statement = 0
    found: list[tuple[str, str, int]] = []
    for index, value in enumerate(values):
        if value == "{":
            already_in_fn = bool(brace_in_fn and brace_in_fn[-1])
            header_first = values[statement] if statement < index else ""
            if already_in_fn and header_first not in _TYPE_SCOPE_KEYWORDS:
                brace_in_fn.append(True)
            else:
                brace_in_fn.append(_opens_function_body(values, index, opens, closes, statement))
            statement = index + 1
            continue
        if value == "}":
            if brace_in_fn:
                brace_in_fn.pop()
            statement = index + 1
            continue
        if value == ";":
            statement = index + 1
            continue

        if not (brace_in_fn and brace_in_fn[-1]):
            continue
        if target_callee is not None and value != target_callee:
            continue
        if not _NAME.fullmatch(value) or value in _NON_CALLEE_KEYWORDS:
            continue
        if index + 1 not in closes or values[index + 1] != "(":
            continue
        if index in unevaluated:
            continue

        end = closes[index + 1]
        after = _after_function_declarator_qualifiers(values, end + 1, closes)
        if after < len(values) and values[after] == "{":
            continue
        if after < len(values) and values[after] == ":" and index == statement:
            continue

        prefix = list(values[statement:index])
        qual_parts = [value]
        while len(prefix) >= 2 and prefix[-1] == "::" and _NAME.fullmatch(prefix[-2]):
            qual_parts.append(prefix[-2])
            prefix = prefix[:-2]
        if prefix == ["::"]:
            prefix = []
        followed_by_semi = after < len(values) and values[after] in {";", ","}
        if _is_declarator_prefix(prefix, followed_by_semi):
            continue

        qualified = "::".join(reversed(qual_parts))
        found.append((value, qualified, tokens[index].start()))
        if target_callee is not None and len(found) == 2:
            break
    return found


def _line_span(text: str, position: int) -> tuple[int, int, int, int]:
    start = text.rfind("\n", 0, position) + 1
    end = text.find("\n", position)
    if end < 0:
        end = len(text)
    return (
        text.count("\n", 0, start) + 1,
        len(text[:start].encode("utf-8")),
        len(text[:end].encode("utf-8")),
        end - start + 1,
    )


def call_line(text: str, callee: str) -> tuple[int, int, int, int, bool] | None:
    """Return one candidate line and whether multiple expressions prevent a unique anchor."""
    if not _NAME.fullmatch(callee) or callee in _NON_CALLEE_KEYWORDS:
        return None
    found = _scan_call_tokens(text, target_callee=callee)
    if not found:
        return None
    line_no, start_b, end_b, end_col = _line_span(text, found[0][2])
    return (line_no, start_b, end_b, end_col, len(found) > 1)


def extract_lexical_calls(text: str, *, max_calls: int = 4096) -> list[LexicalCallSite]:
    """Extract evaluated pseudo-C call sites when P-code/address call records are absent."""
    raw_hits = _scan_call_tokens(text, target_callee=None)[:max_calls]
    if not raw_hits:
        return []
    counts: dict[str, int] = {}
    for short_name, _, _ in raw_hits:
        counts[short_name] = counts.get(short_name, 0) + 1
    sites: list[LexicalCallSite] = []
    for ordinal, (short_name, qualified, pos) in enumerate(raw_hits):
        line_no, start_b, end_b, end_col = _line_span(text, pos)
        sites.append(
            LexicalCallSite(
                callee=short_name,
                qualified_callee=qualified,
                ordinal=ordinal,
                line=line_no,
                start_byte=start_b,
                end_byte=end_b,
                end_column=end_col,
                ambiguous_line=counts[short_name] > 1,
            )
        )
    return sites
