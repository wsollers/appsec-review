"""Tell from the source text which functions pass a secret-like value to a logging, print or trace call.

The answer only decides when, and whether, the question about secrets in logs is asked (``engine.question_ranks``,
``control_groups.leave_out``). It is never sent to a model and is no finding: a name is a hint, not proof.
"""
from __future__ import annotations

from collections.abc import Mapping
from functools import lru_cache
import re
from typing import Any

from . import c_subjects
from .crypto_code import secret_name
from .session_code import words

CONTROLS = frozenset({"V16.2.5"})

# A logging call may be a method: ``logger->info(...)``, ``Log().Warn(...)``.
_CALL = re.compile(r"(?:(?P<owner>[A-Za-z_]\w*)\s*(?:\(\s*\)\s*)?(?:\.|->|::)\s*)?(?P<name>[A-Za-z_]\w*)\s*\(")
_PRINTS = c_subjects._LOG_CALLS | c_subjects._STDOUT_CALLS | {
    "OutputDebugString", "OutputDebugStringA", "OutputDebugStringW"}

_SECRETS = frozenset({"credential", "credentials", "pwd", "bearer", "apikey"})
_SECRET_PAIRS = frozenset({("api", "key"), ("access", "key"), ("auth", "header"), ("authorization", "header")})
_PERSONAL = frozenset({"email", "phone", "birthday", "birthdate", "dob", "ssn", "passport"})
_PERSONAL_PAIRS = frozenset({("e", "mail"), ("birth", "date"), ("date", "birth"), ("real", "name"), ("first", "name"),
                             ("last", "name"), ("card", "number")})
_NOT_THE_VALUE = frozenset({
    "size", "length", "len", "count", "type", "kind", "state", "status", "result", "error", "err", "code", "index",
    "flag", "time", "timeout", "expiry", "expired", "valid", "invalid", "is", "has", "redact", "redacted", "mask",
    "masked", "hash", "hashed", "public", "iv", "nonce"})
_LANGUAGE_TOKEN = frozenset({"tokenize", "tokenizer", "lex", "lexer", "parse", "parser", "compile", "compiler",
                             "script", "syntax", "grammar"})
# These hand on the same value in another form.
_SAME_VALUE = frozenset({"c_str", "data", "str", "string", "get", "value", "tostring", "to_string", "getstring", "cstr"})
_ABOUT_A_VALUE = frozenset({"sizeof", "strlen", "wcslen", "strnlen", "bool"})


def _secret(identifier: str) -> bool:
    value = words(identifier)
    # A name in capitals is a constant or a macro, such as the code of an error.
    if not value or identifier.isupper() or _NOT_THE_VALUE.intersection(value):
        return False
    pairs = set(zip(value, value[1:]))
    return (secret_name(identifier) or bool((_SECRETS | _PERSONAL).intersection(value))
            or bool((_SECRET_PAIRS | _PERSONAL_PAIRS).intersection(pairs)))


def _closing(text: str, opened: int) -> int:
    depth = 0
    for position in range(opened, len(text)):
        depth += {"(": 1, "[": 1, ")": -1, "]": -1}.get(text[position], 0)
        if not depth:
            return position
    return len(text)


def _passes_secret(logged: str, *, code_text: bool) -> bool:
    """``logged`` is what a logging call is given, without texts and comments."""
    inside: list[bool] = []  # For every open parenthesis, whether only something about the value comes out.
    called = ""
    for match in re.finditer(r"[A-Za-z_]\w*|[()]", logged):
        text = match.group()
        if text == "(":
            inside.append(called.lower() in _ABOUT_A_VALUE or bool(_NOT_THE_VALUE.intersection(words(called))))
            called = ""
            continue
        if text == ")":
            if inside:
                inside.pop()
            continue
        before, after = logged[:match.start()].rstrip(), logged[match.end():].lstrip()
        called = text if after.startswith("(") else ""
        if any(inside) or not _secret(text) or code_text and words(text) == ("token",):
            continue
        if before.endswith("::") and not called or before.endswith("!"):
            continue  # ``Field::Password`` names a field.
        while True:
            while after.startswith(("(", "[")):
                after = after[_closing(after, 0) + 1:].lstrip()
            member = re.match(r"(?:\.|->)\s*([A-Za-z_]\w*)\s*", after)
            if member is None or member.group(1).lower() not in _SAME_VALUE:
                break
            after = after[member.end():]
        if member is None and not re.match(r"[!=]=|\?", after):
            return True
    return False


@lru_cache(maxsize=4096)
def _logs_secret(text: str, name: str) -> bool:
    blanked = c_subjects.blank_excerpt(text)
    body = blanked[blanked.find("{") + 1:]
    code_text = bool(_LANGUAGE_TOKEN.intersection(words(name)))
    for match in _CALL.finditer(body):
        call, owner = match["name"], match["owner"]
        if not (call in _PRINTS or c_subjects.logging_name(call) or owner and c_subjects.logging_name(owner)):
            continue
        end = _closing(body, match.end() - 1)
        logged = body[match.end():end]
        if re.match(r"\)\s*<<", body[end:end + 80]):  # ``LOG(INFO) << value;``
            logged += " " + body[end + 1:].partition(";")[0]
        if _passes_secret(logged, code_text=code_text):
            return True
    return any(_passes_secret(body[match.end():].partition(";")[0], code_text=code_text)
               for match in c_subjects._STREAM_STDERR.finditer(body))


def logs_secret(control: str, item: Mapping[str, Any], records: Mapping[str, Mapping[str, Any]]) -> bool:
    """Whether this question is about secrets in logs and its function passes one to a logging call."""
    if control not in CONTROLS:
        return False
    for evidence_id in item.get("evidence_ids") or ():
        record = records.get(evidence_id) or {}
        subject = record.get("source_subject") or {}
        if (subject.get("language") == "c-cpp" and isinstance(record.get("excerpt"), str)
                and _logs_secret(record["excerpt"], str(subject.get("name") or ""))):
            return True
    return False
