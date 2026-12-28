"""Tell from the words around a value whether the text presents it as a credential.

A passphrase made of words looks exactly like a code symbol, so its shape cannot decide; only its surroundings can.
The redactor asks this module before it keeps a long value readable because it looks like a name. The answer is
one-sided: when a credential word is joined to the value and the relation is unclear, the value counts as a credential.
"""
from __future__ import annotations

import re

_REACH = 128

# Parts of an identifier or a phrase that name a credential. ``pass`` and the two and three letter forms also occur in
# ordinary words (bypass, compass, passed), so they count only as a whole word of an identifier.
_STRONG = (
    r"pass[_ -]?(?:words?|phrases?|codes?|wd)|pwd|secrets?|tokens?(?!i[sz])|credentials?|bearer|cookie|authorization|secure[_ -]?string|"
    r"identified\s+by|connection[_ -]?string|session[_ -]?id|"
    r"(?:api|access|private|secret|login|logon|licen[sc]e|encryption|decryption|shared|account|storage|session|client|"
    r"master|signing|signature|hmac|aes|ssh|wi-?fi|wpa2?|network|admin|root|user|auth|server|host|db|database|vault|"
    r"recovery|activation|product|unlock)[_ -]?keys?"
)
_GLUED_OWNER = (
    r"d|db|database|user|usr|admin|adm|root|my|sql|mysql|pg|ssh|smtp|imap|ftp|sftp|mail|email|login|key|store|"
    r"keystore|truststore|sa|svc|service|app|test|old|new|def|default|enc|raw|plain|the|www|web|vpn|wifi|proxy|redis|ht"
)
_SHORT = r"pass|pw|psk|passw|pswd|psw|pwrd|creds?|auth|oauth|salt"
_CREDENTIAL = re.compile(
    rf"(?:(?i:{_STRONG}))"
    # A quoted text that is already hidden may have been the credential word itself.
    r"|(?<=[\"'])<redacted:[0-9]+ chars>"
    r"|(?<![A-Za-z])(?!(?i:by|com|encom|sur|tres|over|under)(?i:pass))(?i:[a-z]{1,16}(?:pass|pw|psk))(?![A-Za-z])"
    rf"|(?:(?<![A-Za-z])|(?<=[a-z0-9])(?=[A-Z]))(?:(?i:{_GLUED_OWNER}))?(?i:{_SHORT})(?![a-z])(?!(?<=[A-Z])[A-Z])"
)
# A stage of a renderer or a compiler, not a password.
_OTHER_PASS = re.compile(
    r"(?i)(?:render|compute|shadow|depth|light|lighting|geometry|blur|draw|shader|sub|multi|single|frame|function|module|by|com)[_ ]?pass$"
)

# What may stand between the joining word and the value: an opening bracket or quote, with a string prefix.
_OPENING = r"(?:!!\w+\s|</?[A-Za-z][\w:.-]*(?:\s[^<>\n]*)?>|[\s\"'`(\[{<>*\\\u201c\u201d\u2018\u2019]|(?<![A-Za-z0-9_])(?:u8|[LuUbBfFrR@$]{1,2})(?=[\"'`]))*"
_FILLER = (
    r"(?:(?:still|now|currently|always|just|only|simply|literally|actually|probably|not|the|a|an|string|literal|"
    r"constant|value|text|hard-?coded|set|reset|changed|to|as|like|e\.g\.,?|i\.e\.,?|such|either|or)\s+)*"
)
_WRAPPING_CALL = r"(?:(?:new\s+)?[A-Za-z_][\w.:]{0,63}\s?\(\s*)?"
# Values listed before this one, which may already be hidden: "the passwords are <first>, <second> and <third>".
_LISTED = (
    r"(?:(?:\"[^\"]{1,64}\"|'[^']{1,64}'|[\"'`]?<redacted:[0-9]+ chars>[\"'`]?|(?=[^\s,]*[0-9])[^\s,\"'`]{8,64})(?:\s*,|\s+(?:and|or))\s*(?:and\s+|or\s+)?)"
    r"{0,4}"
)
_JOIN = (
    r"(?:(?:\b(?:is|was|are|were|be|been|being|equals?|becomes?|became|remains?|holds?|contains?|has|had|stores?|carries|reads|says|namely|like|such\s+as|enter|type|"
    r"(?:starts?|begins?|ends?)\s+with|from\s+\S+\s+to|"
    r"e\.g\.,?|i\.e\.,?|(?:defaults?|defaulted|set|reset|changed?|updated|rotated|equal|assigned|initiali[sz]ed|"
    r"hard-?coded|stored|compared?|compares)\s+(?:to|as|with|against))\s)"
    r"|=>?|(?<!:):(?!:)|->|<-|\||:-|\s(?:/|-|\+|\?\??|[\u2013\u2014\u2192])\s)"
)
# "compares the password with 'x'": a quoted text there is the value, a bare name is more likely a function.
_COMPARED = re.compile(rf"[^;\n]*\b(?:with|against|to|by)\s+{_FILLER}{_OPENING}(?<=[\"'`\u201c\u2018])")
_APPOSED = re.compile(rf"\w*[\"'`)\]*]*,{_OPENING}")
_APPOSED_END = re.compile(r"[\"'`)\]*]*\s*(?:,|[.!]?\s*$|\.\s)")
_ACCESSORS = re.compile(r"\{[^{}\n]*\}")
_SENTENCE_END = re.compile(r"[;\n]|(?<=[\w\"'`)>])[.!?]\s+(?=[A-Z\"'`(])")
_ADJACENT = re.compile(rf"\w*[\"'`)\]}}>*:]*(?<!::)(?:\s+(?:of|and|with|or|value|string|literal|text))?\s*{_LISTED}{_OPENING}")
_CALL = re.compile(rf"\w*(?:(?:\.|->|::)\w+)*\s*[(\[{{]{_OPENING}")
_JOINED = re.compile(rf"[^;\n]*{_JOIN}\s*{_FILLER}{_LISTED}{_WRAPPING_CALL}{_OPENING}")
_ARGUMENT = re.compile(rf"[^;\n]*,{_OPENING}")
_ONE_WORD_BETWEEN = re.compile(rf"\w*\s+[\w.@-]+\s+{_OPENING}")
# A value on its own line below the name it belongs to, as in a list of environment entries.
_NEXT_LINE = re.compile(rf"\w*[\"'`,:=({{\[\\|>\s*-]*(?:\b(?:is|was|are|to|as)\s*:?)?\n\s*(?:[-*]\s+)?(?:[\"']?(?:value|val|default|data)[\"']?\s*[:=]\s*)?{_OPENING}")

_LOGIN_CALL = re.compile(
    rf"(?i:log[io]n|sign_?in|authenticate|impersonate)\w*\s*\([^()\n]*,{_OPENING}$"
)
_LOGIN_OPTION = re.compile(r"(?:^|\s)(?:-[upPwa]|--user|--auth)[\s=]+[\"']?(?:[^\s:\"']+:)?[\"']?$")
_VERB_PASS = re.compile(r"(?i)(?<![\w-])pass$")
_VERB_OBJECT = re.compile(
    r"[\"'`)]*\s+(?:to|into|as|through|via|by|and|or|instead|when|on|in|here|from|for|directly|unchanged)\b"
)
_NAMED_AFTERWARDS = re.compile(
    r"[\"'`)\]*]*\s*(?:(?:,\s*)?(?:which\s+)?(?:is|was|are|as|being|=|for)\s+|[(\[,-]\s*)"
    r"(?:(?!(?:with|by|after|before|when|while|if|and|to|from|in|on|that|which|without|called|\w+ing)\b)[\w'-]+\s+){0,4}"
    r"[\w-]*$"
)
_PROMPT = re.compile(r"[\"'`)\]]*\s+(?:at|into|in)\s+(?:the|a|an)\s+(?:[\w-]+\s+){0,2}$")
_PROMPT_END = re.compile(r"\w*[\"'`]*\s+(?:prompt|field|box|dialog|form)\b")
_QUOTE_REACH = 64
_QUOTES = "\"'\u2018\u2019\u201c\u201d"
_PIPED = re.compile(r"[\"'`]*\s*\|\s*(?:sudo\s+)?[\w./-]*pass")
_COMMENTED = re.compile(r"[\"'`)\]};,\s]*(?://|#|/\*|<!--)[\s*]*(?:[\w'-]+\s+){0,3}[\w-]*$")
_PHRASE_END = re.compile(r"\w*[\"'`]*\s*(?:$|[.,;:)\]!?*|/-]|(?:for|of|in|on|to|and|used|that|which|here)\b)")

# Only the joining words, a short "of the admin user" and an opening quote between the credential word and the value.
_RIGHT_AFTER = re.compile(
    rf"(?:'s)?[\"')\]*]*(?:\s+(?:of|for)(?:\s+[\w-]+){{1,4}}?)?\s*(?:{_JOIN}\s*)?{_FILLER}(?:[\w.-]{{1,32}}\s+/\s+)?{_LISTED}{_OPENING}"
)
_USED_AS_CODE = re.compile(r"\(|\[|->|::|\.\w")
_SUBSCRIPT = re.compile(r"[\w)\]]\[[\"']$")


def names_credential(text: str) -> bool:
    """Whether an identifier or option name such as ``dbPw`` or ``--admin-pass`` names a credential."""
    return any(not _is_other_pass(text, match) for match in _CREDENTIAL.finditer(text))


def _is_other_pass(text: str, match: re.Match[str]) -> bool:
    return match.group(0).lower().endswith("pass") and _OTHER_PASS.search(text[:match.end()]) is not None


def _joined(between: str, after: str, *, bracket_open: bool) -> bool:
    between = _ACCESSORS.sub("", between)
    if _NEXT_LINE.fullmatch(between):
        return True
    if _SENTENCE_END.search(between):
        return False
    return bool(
        _ADJACENT.fullmatch(between)
        or _CALL.fullmatch(between)
        or _JOINED.fullmatch(between)
        or _COMPARED.fullmatch(between)
        or (bracket_open and _ARGUMENT.fullmatch(between))
        or (_APPOSED.fullmatch(between) and _APPOSED_END.match(after))
    )


def _is_quoted_near_credential(before: str, after: str) -> bool:
    """A value in quotes with a credential word in the same clause; a bare name there is more likely a function."""
    if before[-1:] not in _QUOTES or after[:1] not in _QUOTES or not before or not after:
        return False
    ahead = before[-_QUOTE_REACH:]
    for match in _CREDENTIAL.finditer(ahead):
        if _VERB_PASS.search(ahead[:match.end()]) and _VERB_OBJECT.match(after):
            continue
        if not _is_other_pass(ahead, match) and not _SENTENCE_END.search(ahead[match.end():]):
            return True
    behind = after[:_QUOTE_REACH]
    return any(
        not _is_other_pass(behind, match) and not _SENTENCE_END.search(behind[:match.start()])
        for match in _CREDENTIAL.finditer(behind)
    )


def presented_as_credential(text: str, start: int, end: int) -> bool:
    """Whether the surroundings of ``text[start:end]`` say that this value is a password, key or token."""
    before = text[max(0, start - _REACH):start]
    after = text[end:end + _REACH].split("\n", 1)[0]
    if after.startswith("@") and before.endswith(":"):
        return True
    line_before = before.rsplit("\n", 1)[-1]
    if _is_quoted_near_credential(before, after):
        return True
    if text.startswith("-p", start) and not before[-1:].strip():
        return True
    if _LOGIN_OPTION.search(line_before) or _LOGIN_CALL.search(line_before):
        return True
    for match in _CREDENTIAL.finditer(before):
        if _is_other_pass(before, match):
            continue
        between = before[match.end():]
        if _VERB_PASS.search(before[:match.end()]) and between[:1].isspace() and _VERB_OBJECT.match(after):
            continue
        if _joined(between, after, bracket_open=before.count("(") + before.count("[") + before.count("{")
                   > before.count(")") + before.count("]") + before.count("}")):
            return True
        if match.group(0).lower().startswith("cred") and _ONE_WORD_BETWEEN.fullmatch(between):
            return True
    if _PIPED.match(after):
        return True
    for match in _CREDENTIAL.finditer(after):
        lead = after[:match.start()]
        if _is_other_pass(after, match):
            continue
        if _PROMPT.fullmatch(lead) and _PROMPT_END.match(after, match.end()):
            return True
        if _COMMENTED.fullmatch(lead) or (_NAMED_AFTERWARDS.fullmatch(lead) and _PHRASE_END.match(after, match.end())):
            return True
    return False


def follows_credential_word(text: str, start: int, end: int) -> bool:
    """Whether ``text[start:end]`` comes right after a credential word, as in ``The password is <value>``.

    Stricter than :func:`presented_as_credential`, for a snake_case word: prose is full of those as names of
    functions and fields, so a value in backticks, one that is called or indexed, or a subscript is read as code.
    """
    before = text[max(0, start - _REACH):start]
    if before.endswith("`") or _SUBSCRIPT.search(before) or _USED_AS_CODE.match(text, end):
        return False
    for match in _CREDENTIAL.finditer(before):
        between = before[match.end():]
        if _is_other_pass(before, match) or _SENTENCE_END.search(between):
            continue
        if _VERB_PASS.search(before[:match.end()]) and between[:1].isspace() and _VERB_OBJECT.match(text[end:end + _REACH]):
            continue
        if _RIGHT_AFTER.fullmatch(between):
            return True
    return False


__all__ = ["follows_credential_word", "names_credential", "presented_as_credential"]
