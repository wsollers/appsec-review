"""Find literal passwords, keys and tokens that code passes on, for text that only people read.

``login(user, "hunter2pass")`` holds a password although no credential name is assigned. This module reads code, or
prose that quotes code, as a sequence of calls and arguments and reports the literals whose *place* says that they are
a credential: the called function, a keyword or parameter name, the argument before, a comparison, a copy.

The result must never be used for a model request: a paid answer is stored under the bytes of its request.

One pass over the text, without backtracking: the depth of calls, the literals kept per argument and the search for
the end of a multi-line literal all have fixed bounds, so a very long line costs time in proportion to its length.
"""
from __future__ import annotations

from collections.abc import Iterator
from functools import lru_cache
import re

from appsec_review.review.readable_names import split_known_suffix

_MAX_DEPTH = 64
_MAX_STRINGS = 64
_MAX_NAMES = 8
_MAX_PENDING = 4096
_MAX_NAME = 128
_LITERAL_REACH = 4096
_MAX_UNCLOSED = 32

# Text without one of these words, or without a quote, holds nothing to find.
_TRIGGER = re.compile(
    r"(?i)pass|pwd|psk|secret|token|key|cred|log_?[io]n|sign_?in|auth|impersonat|connect|bind|open|dial|mount|ftp|pdo"
    r"|create_?user|add_?user|pword|pswd|\bpw|_pw|identified|tochararray"
)
_QUOTE = re.compile(r"[\"'`]")
_TOKEN = re.compile(
    r"""(?P<raw>(?:u8|[LuU])?R"(?P<delimiter>[^\s()\\"]{0,16})\()"""
    r"""|(?P<triple>(?:[bBrRuUfF]{1,2})?(?P<three>\"{3}|'{3}))"""
    r"""|(?P<verbatim>(?:@\$|\$@|@)")"""
    r"""|(?P<string>(?:u8|[LuU$]|[bBrRfF]{1,2})?(?P<quote>["']))"""
    r"""|(?P<tick>`)"""
    r"""|(?P<comment>//|\#(?=[\s!]))|(?P<open_comment>/\*)|(?P<close_comment>\*/)"""
    r"""|(?P<word>[A-Za-z_$][A-Za-z0-9_$]*)"""
    r"""|(?P<number>[0-9][0-9A-Za-z_.]*)"""
    r"""|(?P<op>::|->|\?\.|\?\?=?|=>|:=|===?|!==?|<=|>=|\+=|&&|\|\||[(){}\[\],;=:+.?\\\n])"""
)
_DOUBLE = re.compile(r"(?:[^\"\\\n]|\\[\s\S])*")
_SINGLE = re.compile(r"(?:[^'\\\n]|\\[\s\S])*")
_VERBATIM = re.compile(r"[^\"]*(?:\"\"[^\"]*)*")
_NAMED_BY_COMMENT = re.compile(r"/\*\s*(?P<name>[A-Za-z_][A-Za-z0-9_]{0,63})\s*[=:]?\s*\*/")

_WORD = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|[0-9]+")
_PASSWORD_WORD = re.compile(r"password|passwd|passwort|passphrase|passcode|pswd|^(?:db|user|usr|my)?pwords?$|(?:db|user|usr)(?:pwd|pass)$|^pwds?$|^psk$")
_SECRET_WORD = re.compile(r"^(?:client|app|my|shared|super)?secrets?$|^credentials?$|^creds?$")
_KEY_OWNERS = frozenset(
    "api private access session signing encryption encrypt master hmac auth client crypto aes cipher secret shared "
    "account subscription service".split()
)
_KEY_WORD = re.compile(r"^(?:api|private|secret|access|encryption|signing|auth)keys?$")
_TOKEN_OWNERS = frozenset(
    "access auth bearer api session secret refresh oauth jwt github gitlab slack bot personal deploy security".split()
)
_TOKEN_WORD = re.compile(r"^(?:auth|access|refresh|bearer|api)tokens?$")
_PASS_OWNERS = frozenset(
    "user usr db my admin root mysql smtp ftp ssh login proxy auth mail email rcon server default wifi sudo database "
    "sql redis ldap imap".split()
)
# A name that ends with one of these after the credential word is about the credential and does not hold it.
_ABOUT = frozenset(
    "field fields name names label labels prompt placeholder title url urls uri path paths dir file files filename "
    "header headers type types alg algorithm method policy length len min max size count hint error errors err msg "
    "message messages regex pattern format prefix suffix id ids env var param params parameter parameters column table "
    "enabled disabled required expired expiry expires timeout ttl manager provider providers service store storage "
    "event handler listener log logger view dialog page form screen test tests spec state status mode kind scope "
    "scopes less exception failed failure invalid missing mismatch validator strength rules rule callback button link "
    "text input box edit entry widget control changed attempts attempt usage limit budget cap tokens factory builder "
    "encoder resolver repository controller dto schema index position offset flag is ok success audit info source "
    "functions terms words classes markers prefixes hints families tags kinds operations keywords num number available "
    "collected output exposure finding findings detection"
    .split()
)
_WIDGETS = frozenset("field box input edit text entry widget control".split())
_NOT_GIVEN = frozenset(
    "get read prompt ask find load fetch has is delete remove log print show on handle report input request parse "
    "lookup forgot generate gen clear mask redact hide need require display render warn error missing invalid expect "
    "next peek consume accept match skip count list describe export import revoke rotate no can should will test about "
    "retrieve resolve query select drop free destroy wipe erase zero scrub sanitize"
    .split()
)
_TAKES = frozenset("set change reset update with use login connect unlock".split())
_STORES = frozenset("add create store save put register insert write new upsert make".split())
_CHECKS = frozenset("check verify validate compare hash encrypt derive crack try equals matches".split())
_MAKERS = frozenset("new of from create parse valueof fromstring init make".split())
_LOGIN = re.compile(r"^(?:re)?(?:login|logon|signin|authenticate|impersonate)$")
_REPORTS = _NOT_GIVEN - {"request"}
_CONNECTS = frozenset("connect open bind dial attach mount connection reconnect".split())
_POSITIONS = {
    "mysqlrealconnect": 3, "mysqlirealconnect": 3, "mysqliconnect": 2, "mysqlconnect": 2, "mysqlpconnect": 2,
    "mysqli": 2, "pdo": 2, "logonuser": 2, "logonusera": 2, "logonuserw": 2, "createprocesswithlogonw": 2,
    "getconnection": 2, "pqsetdblogin": 6, "ldapsimplebind": 2, "ldapsimplebinds": 2, "ldapbind": 2, "ldapbinds": 2,
    "sqlconnect": 5, "sqlconnecta": 5, "sqlconnectw": 5, "internetconnect": 4, "internetconnecta": 4,
    "internetconnectw": 4, "httpbasicauth": 1, "basicauth": 1, "setbasicauth": 1, "networkcredential": 1, "ftp": 2,
    "ftplogin": 2, "wnetaddconnection2": 1, "wnetaddconnection2a": 1, "wnetaddconnection2w": 1,
    "passwordauthentication": 1, "secretkeyspec": 0, "pbekeyspec": 0, "hmacshakeyfor": 0, "sshuserauthpassword": 2, "sshauthpassword": 2, "ssh2authpassword": 2,
}
_PAIR = "pair"  # ``auth=("user", "password")``
_PAIRS = (("auth",), ("credentials",), ("creds",), ("login",))
_KEY_STORES = frozenset("load store init getkey setkeyentry getentry".split())
_USER_WORDS = frozenset("user username usr uid login account admin userid email principal uname owner".split())
_NOT_A_USER = frozenset("hkey path dir file folder agent url uri config settings".split())
_COMMON_USERS = frozenset("admin root sa user guest administrator test anonymous postgres oracle system ftp".split())
_WRAPPERS = frozenset(
    "t text string str qstring qbytearray wstring bytes byte bytearray encode decode from of buffer array char chars "
    "strdup wcsdup sha sha1 sha256 sha512 md5 hash digest hex base64 btoa atob xor xorstr obf obfuscate encrypt decrypt "
    "protect secure securestring move forward cstr literal sv view ptr ref some box wrap utf utf8 ansi unicode l w"
    .split()
)
_COPIES = re.compile(r"^(?:[lw]?str[nl]?(?:cpy|cat)(?:_s|a|w)?|wcs[nl]?(?:cpy|cat)(?:_s)?|memcpy(?:_s)?|v?s[nw]?n?w?printf(?:_s)?)$")
_COMPARES = re.compile(
    r"(?i)^_?(?:l?str[in]*(?:case|coll)?cmpi?[aw]?|strn?icmp|str(?:n)?casecmp|wcs[in]*cmp|memcmp|equals\w*|compare\w*|"
    r"contentequals|assert_?(?:equals?|eq)|expect_(?:str)?eq|assert_(?:str)?eq|is_?equal\w*|hash_equals|to_?(?:be|equal))$"
)
_FILLS = frozenset("val settext sendkeys send_keys fill type setvalue set assign append insert copy put copyfrom setstring".split())
_NOT_FOR_PEOPLE_NAMES = frozenset(
    "log print printf println warn warning error info debug trace fail throw exception translate tr gettext label "
    "message format field column attribute attr replace rename style class alias type schema rule rules join "
    "split concat path index sprintf snprintf fprintf title describe annotate header addheader assert find select "
    "element css html render relabel".split()
)
_KEYWORDS = frozenset(
    "if while for switch return catch sizeof typeof and or not in elif else do foreach using lock when assert yield "
    "await throw case function defined".split()
)
_IN_EXPRESSIONS = frozenset("in for if not is lambda new await else".split())
_BLOCKS = frozenset("class struct enum namespace interface union if else elif case default for while with except def "
                    "try catch switch do match impl trait module record object".split())
_STATEMENTS = frozenset("def elif return raise except".split())
_BEFORE_VALUE = frozenset("new const str await or by return is".split())

_FORMAT = re.compile(r"%[-+ #0-9.*]*(?:hh|h|ll|l|z|j|t|I64)?[diouxXcsSfFeEgGpnv@](?![A-Za-z])|\$?\{[^{}]{0,64}\}|%%")
_TEMPLATE = re.compile(r"(?:%[a-z]|%?\([^()]*\)s?|\$?\{+[^{}]*\}+|\$[A-Za-z_][A-Za-z0-9_]*|<[^<>]*>|[:*?.])+")
_TYPES = frozenset("any bool boolean byte bytes char int integer long number object optional str string text varchar void".split())
_NOTHING = frozenset(
    "true false null none nil undefined n/a nan jwt oauth oauth2 saml basic bearer digest ntlm kerberos negotiate".split()
)
_COMMON_WORDS = frozenset(
    "required optional hidden yes no on off changed input value name id invalid missing empty set unset error ok "
    "username email file env config prompt basic plain bearer default disabled enabled redacted masked unknown example "
    "placeholder public private readonly encrypted hashed login logout user utf-8 utf8 application database remote local "
    "keychain vault read write admin jwt oauth ssl tls host port".split()
)
_VOCABULARY = _ABOUT | _KEY_OWNERS | _TOKEN_OWNERS | _PASS_OWNERS | _TYPES | _COMMON_WORDS | frozenset(
    "pass key keys token old new current confirm confirmation repeat again reset change forgot show verify for the a "
    "x http https www db pg new form data body json query show with grant change your enter".split()
)
_MESSAGE_WORDS = frozenset(
    "enter invalid please must failed failure incorrect wrong required cannot can missing your is not error empty match "
    "short long expired for was were has have should could would unable denied accepted rejected unknown again verify "
    "to of in with the no when if this that successful successfully which will may also any an or as by from be it its are "
    "must do does".split()
)
_PLAIN_WORD = re.compile(r"[A-Za-z][A-Za-z'/-]*[.,:;!?)]*|\(?[A-Za-z][A-Za-z'/-]*\)?[.,:;!?]*|[-:=>|&]+")
_SELECTOR = re.compile(r"[#.]?[A-Za-z_][A-Za-z0-9_-]*")
_NAME = re.compile(r"[A-Za-z_$][A-Za-z0-9_$.:-]*")
_SCHEME = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*://")
_PATH = re.compile(r"(?:~|\.{1,2}|[A-Za-z]:|%[A-Z]+%)?(?:[/\\]+(?:[A-Za-z_.-]+[0-9]{0,4}|\*+)){1,32}[/\\]*|(?:[A-Za-z_.-]+/)+[A-Za-z_-]+[0-9]{0,3}\.[a-z]{1,5}")
_REGISTRY_PATH = re.compile(r"(?:[A-Za-z_. -]+\\+){2,}[A-Za-z_. -]*")
_REGEX = re.compile(r"\\[bdwsBDWS](?![a-z])|\(\?[:=!<P]|\[\^|\][+*{]")
_ESCAPE = re.compile(r"\\(?:x[0-9A-Fa-f]{1,2}|u[0-9A-Fa-f]{4}|[0-7]{1,3}|[abfnrtv])")
_STANDARD = re.compile(
    r"(?i)utf[-_ ]?(?:8|16|32)(?:[-_ ]?(?:le|be|sig))?|latin[-_ ]?1|ascii|cp[0-9]+|iso[-_]8859[-_][0-9]+"
    r"|(?:hmac|sha|md|hs|rs|es|ps|aes|des|rc|blake)[-_]?[0-9][a-z0-9]{0,3}(?:[-_][a-z0-9]{2,8}){0,3}"
)
_FILE = re.compile(r"[A-Za-z_-]+[0-9]{0,3}\.(?:[a-z]{1,4}|json|yaml|conf|properties|[ch]pp)")
_LOCATION = re.compile(r"(?P<path>(?:[A-Za-z]:)?[^\s:\"'`]{1,512})(?P<lines>:L?[0-9]{1,7}(?:[:-]L?[0-9]{1,7}){0,3})?")
_REFERENCE = re.compile(r"(?i)(?:cwe|cve|capec|owasp|asvs|rfc|iso|fips)[-_: ]?v?[0-9][0-9.:-]*|a[0-9]{2}:20[0-9]{2}|[0-9]{1,3}(?:,[0-9]{3})+")
_TAG = re.compile(r"(?P<head>[a-z][a-z_-]{1,31}):(?P<rest>[a-z][a-z_-]{1,63})")
_TAG_HEADS = frozenset(
    "asset surface sink source kind type rule category boundary class lane component check tool scanner finding claim "
    "language job status severity tag label".split()
)
_IN_CONNECTION = re.compile(
    r"(?i)(?:^|[;&?\s])(?:password|passwd|pwd|pass|secret|client_secret|accountkey|sharedaccesskey)[ \t]{0,8}="
    r"[ \t]{0,8}(?:\{(?P<braced>(?:[^{}]|\}\}){1,512}+)\}|'(?P<quoted>(?:[^'\\]|\\.|''){1,512}+)'"
    r"|(?P<value>[^;&\s\"'()]{1,512}+)(?!\())"
)
_BESIDE_PASSWORD = re.compile(  # too short a name to say it alone
    r"(?i)(?:^|[;&?\s])(?:pin|otp|totp|mfa|passcode|pass_?phrase|token)[ \t]{0,8}=[ \t]{0,8}(?P<value>[^;&\s\"'()]{1,512}+)(?!\()"
)
_ONE_LITERAL = re.compile(r"(?P<quote>[\"'])(?:(?!(?P=quote))[^\\]|\\.)+(?P=quote)")
_QUALIFIED = re.compile(r"[A-Za-z_]\w*(?:(?:\.|->|::)[A-Za-z_]\w*)*")
_FIELD = re.compile(r"[A-Za-z0-9_.:!\[\]]*")  # what a format string has between braces
_SETTING = re.compile(r"(?:^|[;&?])[ \t]{0,8}[A-Za-z][A-Za-z _]{0,40}=|(?:^|\s)[a-z_]{2,32}=[^\s=]")


@lru_cache(maxsize=4096)
def _words(name: str) -> tuple[str, ...]:
    return tuple(word.lower() for word in _WORD.findall(name[-_MAX_NAME:]))


@lru_cache(maxsize=4096)
def _credential(name: str, widget: bool = False) -> str:
    """``password``, ``secret``, ``key``, ``pass`` or ``token`` when the name holds such a value; otherwise empty."""
    words = _words(name)
    kind, last = "", -1
    for index, word in enumerate(words):
        before = words[index - 1] if index else ""
        found = (
            "password" if _PASSWORD_WORD.search(word) or word == "pw"
            else "secret" if _SECRET_WORD.search(word)
            else "key" if _KEY_WORD.search(word) or (word in ("key", "keys") and before in _KEY_OWNERS)
            else "pass" if word == "pass" and (len(words) == 1 or before in _PASS_OWNERS)
            else "key" if _TOKEN_WORD.search(word) or (word in ("token", "tokens") and before in _TOKEN_OWNERS)
            else "token" if word == "token"
            else ""
        )
        if found and (not kind or found != "token"):
            kind, last = found, index
    if not kind or "passwordless" in name.lower():
        return ""
    after = {word for word in words[last + 1:]}
    return "" if after & (_ABOUT - _WIDGETS if widget else _ABOUT) else kind


def _names_category(key: str) -> bool:
    """``"asset:credentials"`` or ``"secrets"``: the key of a table about a kind of data."""
    return ":" in key or "/" in key or _words(key)[-1:] in (("secrets",), ("credentials",), ("keys",), ("tokens",))


def _mixed(value: str) -> bool:
    return any(char.isdigit() for char in value) and any(char.isalpha() for char in value)


def _names_user(name: str, literal: bool) -> bool:
    if literal:
        return name.lower() in _COMMON_USERS
    words = _words(name)
    return bool(_USER_WORDS.intersection(words)) and not _NOT_A_USER.intersection(words)


def _names_itself(value: str, key: str) -> bool:
    """``SHARED_KEY = "shared_key"`` or ``TOKEN_REMOVE = "remove"``: a constant with its own name as its text."""
    said, name = "".join(_words(value)), "".join(_words(key))
    return said == name or (key.isupper() and bool(said) and (
        (said in name and (not _credential(value) or len(_words(value)) > 1)) or set(_words(key)) <= set(_words(value))
    ))


def _is_message(value: str, weak: bool) -> bool:
    words = value.split()
    if len(words) > 5 and len(_MESSAGE_WORDS.intersection(value.lower().split())) > 1 and "PRIVATE KEY" not in value:
        return True
    if len(words) < 2 or not all(_PLAIN_WORD.fullmatch(word) for word in words):
        return False
    plain = [word.strip("().,:;!?'").lower() for word in words]
    return (weak and len(words) > 2) or bool(_MESSAGE_WORDS.intersection(plain)) or set(plain) <= _VOCABULARY or (
        any(_credential(word) for word in plain) and (weak or value.rstrip()[-1] in ":?.!")
    )


def _names_a_place(text: str) -> bool:
    """``src/net/login.cpp:42``, ``CWE-798`` or ``asset:credentials``: where or what a finding is."""
    if _REFERENCE.fullmatch(text):
        return True
    tag = _TAG.fullmatch(text)
    if tag is not None and (tag["head"] in _TAG_HEADS or set(_words(tag["rest"])) <= _VOCABULARY) and not (
        _names_user(tag["head"], False) or tag["head"] in _COMMON_USERS
    ):
        return True
    place = _LOCATION.fullmatch(text)
    return place is not None and bool(place["lines"] or "/" in text or "\\" in text) and bool(split_known_suffix(place["path"])[1])


def _is_shown(value: str, kind: str, weak: bool) -> bool:
    """Whether a literal in a credential's place is no credential: a format, a path, a name or a message."""
    text = value.strip()
    lower = text.lower()
    if (
        len(text) < 3
        or _STANDARD.fullmatch(text)
        or _REGEX.search(text)
        or _REGISTRY_PATH.fullmatch(text)
        or not any(char.isalnum() for char in _ESCAPE.sub("", text))
        or not any(char.isalnum() for char in text)
        or "<redacted" in lower
        or "[redacted" in lower
        or lower in _TYPES
        or lower in _NOTHING
        or _TEMPLATE.fullmatch(text)
    ):
        return True
    if _FORMAT.search(text) and not any(_mixed(word) for word in _FORMAT.sub(" ", text).split()):
        return True
    if (_SCHEME.match(text) and "@" not in text) or _PATH.fullmatch(text) or _FILE.fullmatch(text) or _is_message(text, weak):
        return True
    if text[:1] == "." and _NAME.fullmatch(text[1:]):
        return True
    if _names_a_place(text):
        return True
    if _NAME.fullmatch(text) and not any(char.isdigit() for char in text):
        words = set(_words(text))
        named = bool(_credential(text) or any(_credential(word) for word in words))
        if named and (text.isupper() or "." in text) and text != text.strip("._"):
            return True
        if named and text.isupper() and "_" in text:
            return True
        if weak and (lower in _COMMON_WORDS or (text.islower() and "_" in text)):
            return True
        if weak and words <= _VOCABULARY | {word for word in words if len(word) == 1 or _credential(word)}:
            return True
    if kind == "token":
        return len(text) < (16 if weak else 8) or not _mixed(text) or " " in text
    if weak and kind == "key":
        return len(text) < 16 and not _mixed(text)
    return False


class _Argument:
    """What is known about the argument, element or statement that is being read."""

    __slots__ = ("key", "names", "strings", "compared", "ternary", "words", "first", "as_characters")

    def __init__(self) -> None:
        self.key: str | None = None
        self.names: list[str] = []
        self.strings: list[tuple[int, int, bool]] = []  # start, end, only as weak evidence
        self.compared = False
        self.ternary = False
        self.words = 0
        self.first = ""
        self.as_characters = False


class _Frame:
    __slots__ = ("opener", "name", "receiver", "received", "index", "argument", "previous", "chain", "inherited",
                 "found", "characters", "given", "line_ended", "last_name", "attached")

    def __init__(self, opener: str = "", name: str = "", receiver: str = "", inherited: str = "",
                 attached: bool = False) -> None:
        self.opener, self.name, self.receiver, self.inherited = opener, name, receiver, inherited
        self.received: list[tuple[int, int, bool]] = []  # the literal a method is called on
        self.index = 0
        self.argument = _Argument()
        self.previous: tuple[str, bool] = ("", False)
        self.chain: list[str] = []
        self.found: list[tuple[int, int, bool]] = []
        self.characters: list[tuple[int, int]] | None = []
        self.given = False
        self.line_ended = False
        self.last_name = ""
        self.attached = attached  # the bracket follows its name without a space


class _Scan:
    """``prose`` reads sentences that quote code: text between backticks is code of its own and not an argument."""

    def __init__(self, text: str, *, prose: bool = False) -> None:
        self.text = text
        self.prose = prose
        self.fenced = False
        self.start = 0
        self.hits: dict[int, int] = {}
        self.stack = [_Frame()]
        self.outer: list[list[_Frame]] = []  # the code around a comment
        self.skipped = 0
        self.unclosed: set[str] = set()
        self.before = ""  # kind of the previous token: word, string, close, or the operator itself
        self.declared: set[tuple[str, int]] = set()
        self.pending: list[tuple[str, int, int, int]] = []

    def run(self) -> list[tuple[int, int]]:
        text, position, no_single_until, line_comment = self.text, 0, 0, False
        while (token := _TOKEN.search(text, position)) is not None:
            kind, start, position = token.lastgroup, token.start(), token.end()
            self.start = start
            if kind == "delimiter" or kind == "raw":
                close = f"){token['delimiter']}\""
                end = self._find_end(close, position)
                if end < 0:  # another language's string that only starts like a raw one, or its end was cut off
                    position = text.index('"', start) + 1
                    end = _DOUBLE.match(text, position).end()
                    close = '"'
                self._string(position, end)
                position = end + len(close)
            elif kind == "three" or kind == "triple":
                end = self._find_end(token["three"], position)
                if end >= 0:
                    self._string(position, end)
                    if "\n" in text[position:end]:  # an example in a docstring, or a script
                        for inner, inner_end in _Scan(text[position:end]).run():
                            self.hits.setdefault(position + inner, position + inner_end)
                    position = end + 3
            elif kind == "verbatim":
                end = _VERBATIM.match(text, position).end()
                self._string(position, end)
                position = end + 1
            elif kind == "quote" or kind == "string":
                if token["quote"] == "'" and (
                    start < no_single_until or (start == token.start("quote") and start and text[start - 1].isalnum())
                ):
                    continue
                end = (_DOUBLE if token["quote"] == '"' else _SINGLE).match(text, position).end()
                if token["quote"] == "'" and text[end:end + 1] != "'":
                    no_single_until = end
                    continue
                self._string(position, end, character=token["quote"] == "'")
                position = end + 1
            elif kind == "tick" and self.prose and text.startswith("``", position):
                self.fenced, position = not self.fenced, position + 2
            elif kind == "tick" and self.prose and not self.fenced:
                position = self._quoted_code(position)
            elif kind == "tick":
                end = text.find("`", position, position + _LITERAL_REACH)
                if end >= 0 and self.before in ("(", ",", "=", ":", "+", "=>", "[", "||", "??"):
                    if not re.search(r"[\"'()\n]", text[position:end]):
                        self._string(position, end, weak=True)
                        position = end + 1
            elif kind == "comment":
                if not line_comment and not (start and text[start - 1] == ":"):
                    line_comment = True
                    self._enter_comment()
            elif kind == "open_comment":
                named = _NAMED_BY_COMMENT.match(text, start)
                if named is not None:
                    self._continue_or_end("word")
                    self.stack[-1].argument.key = named["name"]
                    self.before, position = "=", named.end()
                elif not self.outer:
                    self._enter_comment()
            elif kind == "close_comment":
                if self.outer and not line_comment:
                    self._leave_comment()
            elif kind == "word":
                passed = self.prose and token[0] == "PASS" and not text[position:position + 8].lstrip(" ").startswith("=")
                self._word("passed" if passed else token[0])
            elif kind == "number":
                self._continue_or_end("word")
                self.stack[-1].characters = None if token[0] != "0" else self.stack[-1].characters
                self.before = "word"
                self.stack[-1].chain = []
            else:
                operator = token[0]
                if operator == "\n" and line_comment:
                    line_comment = False
                    self._leave_comment()
                self._operator(operator)
        while self.outer:
            self._leave_comment()
        self._end_all()
        for name, index, start, end in self.pending:
            if (name, index) in self.declared and " " not in self.text[start:end]:
                self._hide(start, end, "password", True)
        return sorted(self.hits.items())

    def _quoted_code(self, position: int) -> int:
        """Read the code between two backticks of a sentence, and return where the sentence goes on."""
        end = self.text.find("`", position, position + _LITERAL_REACH)
        code = self.text[position:end] if end >= 0 else "\n"
        if "\n" in code:
            return position
        if _ONE_LITERAL.fullmatch(code):
            self._string(position + 1, end - 1, character=code[0] == "'")
        elif not re.search(r"[\"'()]", code) and (
            self.before in ("=", ":", "=>", "||", "??", "+") or self.before in ("(", ",", "[") and self.stack[-1].attached
        ):
            self._string(position, end, weak=True)
        elif _QUALIFIED.fullmatch(code):
            self._word(re.split(r"\W+", code)[-1])
        else:
            inner = _Scan(code)
            for start, stop in inner.run():
                self.hits.setdefault(position + start, position + stop)
            self.declared |= inner.declared
            self.pending += [(name, index, position + start, position + stop) for name, index, start, stop
                             in inner.pending[:_MAX_PENDING - len(self.pending)]]
        return end + 1

    def _find_end(self, close: str, position: int) -> int:
        """Where ``close`` is next, or -1. Each search that finds nothing reads all the text, so their number is limited."""
        if close in self.unclosed or len(self.unclosed) >= _MAX_UNCLOSED:
            return -1
        end = self.text.find(close, position)
        if end < 0:
            self.unclosed.add(close)
        return end

    def _enter_comment(self) -> None:
        self.outer.append(self.stack)
        self.stack, self.before = [_Frame()], ""

    def _leave_comment(self) -> None:
        self._end_all()
        self.stack = self.outer.pop()
        self.before = ""

    def _end_all(self) -> None:
        while len(self.stack) > 1:
            self._close()
        self._end_argument(True)

    def _continue_or_end(self, kind: str) -> None:
        """A statement without a semicolon ends with its line, unless the next line goes on with a literal or operator."""
        frame = self.stack[-1]
        if frame.line_ended:
            frame.line_ended = False
            if kind not in ("string", "+", ".", "||", "??", "?", ")", "]", "}", "{", "=", "&&"):
                self._end_argument(True)
                frame.chain = []

    def _word(self, word: str) -> None:
        self._continue_or_end("word")
        if word in _STATEMENTS and self.stack[-1].opener in ("(", "["):
            while self.stack[-1].opener in ("(", "["):  # a closing parenthesis was cut off or not recognised
                self._close()
            self._end_argument(True)
            self.stack[-1].chain = []
        frame = self.stack[-1]
        argument = frame.argument
        if word in ("and", "or"):
            self._operator("&&" if word == "and" else "||")
            return
        if self.before in (".", "->", "::", "?.") and frame.chain:
            frame.chain = [*frame.chain[-3:], word]
            if argument.names:
                argument.names[-1] = word
        else:
            frame.chain = [word]
            argument.words += 1
            argument.first = argument.first or word
            if len(argument.names) >= _MAX_NAMES:
                del argument.names[1]
            argument.names.append(word)
        frame.characters = None
        self.before = "word"

    def _string(self, start: int, end: int, *, character: bool = False, weak: bool = False) -> None:
        self._continue_or_end("string")
        frame = self.stack[-1]
        argument = frame.argument
        value = self.text[start:end]
        self._connection_string(start, value)
        if character and frame.characters is not None and (len(value) == 1 or (value[:1] == "\\" and len(value) < 6)):
            if value != "\\0" and len(frame.characters) < _LITERAL_REACH:
                frame.characters.append((start, end))
        else:
            frame.characters = None
        if self.before == "word":
            word = frame.chain[-1] if frame.chain else ""
            if argument.key is None and _credential(word) not in ("", "token") and (
                argument.words == 1 or _credential(word) != "pass"
            ) and frame.opener in ("", "{") and "\n" not in self.text[max(0, start - 3):start]:
                argument.key, weak = word, True
            elif argument.key is not None and word.lower() not in _BEFORE_VALUE:
                argument.key = ""
        if not character or frame.opener not in ("{", "[") or len(value) > 2:
            argument.strings.append((start, end, weak))
        if len(argument.strings) >= _MAX_STRINGS:
            self._judge(frame, False)
            argument.strings.clear()
        frame.chain = [""]
        self.before = "string"

    def _operator(self, operator: str) -> None:
        if operator == "\\":
            return
        if operator == "\n":
            frame = self.stack[-1]
            frame.line_ended = frame.opener in ("", "{") and self.before not in ("=", ":", "+", ".", "=>", ":=", "+=", "||", "??")
            return
        self._continue_or_end(operator)
        frame = self.stack[-1]
        argument = frame.argument
        before, self.before = self.before, operator
        if operator in "([{":
            self._open(operator, before)
        elif operator in ")]}":
            if self.skipped:
                self.skipped -= 1
            elif any(open_frame.opener == "([{"[")]}".index(operator)] for open_frame in self.stack):
                while self.stack[-1].opener != "([{"[")]}".index(operator)]:
                    self._close()
                self._close()
            self.before = "close"
        elif operator == ",":
            self._end_argument(False)
            frame.chain = []
        elif operator == ";":
            self._end_argument(True)
            frame.chain = []
        elif operator in ("=", ":=", "+=", "=>", ":", "??="):
            self._bind(operator, before)
        elif operator in ("==", "===", "!=", "!=="):
            argument.compared = True
        elif operator in ("&&", "||", "??", "?"):
            if argument.strings:
                self._judge(frame, False)
            argument.strings.clear()
            argument.names.clear()
            argument.compared = False
            argument.ternary = argument.ternary or operator == "?"

    def _bind(self, operator: str, before: str) -> None:
        frame = self.stack[-1]
        argument = frame.argument
        if operator == ":" and (argument.compared or argument.first in _BLOCKS) and not argument.ternary:
            self._end_argument(True)
            frame.chain = []
            return
        if operator == ":" and (argument.ternary or argument.first in _BLOCKS or before not in ("word", "string")):
            return
        if argument.key and _credential(argument.key) and operator == "=":
            return  # ``password: str = "x"``
        name = frame.chain[-1] if frame.chain else ""
        if before == "string" and argument.strings:
            start, end, _ = argument.strings.pop()
            name = self.text[start:min(end, start + _MAX_NAME)]
        if before in ("word", "string", "close") and (name or operator != ":"):
            argument.key = name
            argument.strings.clear()

    def _open(self, operator: str, before: str) -> None:
        parent = self.stack[-1]
        if len(self.stack) >= _MAX_DEPTH or self.skipped:
            self.skipped += 1
            return
        named = before == "word" and bool(parent.chain) and parent.chain[-1] not in _KEYWORDS
        name = parent.chain[-1] if named and operator != "[" else ""
        if parent.argument.first in _BLOCKS and (operator == "{" or parent.argument.first == "class"):
            name = ""
        inherited = ""
        if operator == "(" and not name and before == "=" and _words(parent.argument.key or "")[-1:] in _PAIRS:
            inherited = _PAIR
        if operator != "(" and before in ("=", ":", "=>", "(", ",", "{", "["):
            inherited = parent.argument.key or (parent.inherited if parent.argument.key is None else "")
        frame = _Frame(operator, name, parent.chain[-2] if name and len(parent.chain) > 1 else "", inherited,
                       named and re.match(r"\w", self.text[self.start - 1:self.start]) is not None)
        if name and parent.argument.strings and len(parent.chain) == 2 and parent.chain[0] == "":
            frame.received = parent.argument.strings[-1:]
            parent.argument.as_characters = name == "toCharArray"
        self.stack.append(frame)

    def _close(self) -> None:
        frame = self.stack[-1]
        self._end_argument(True)
        self.stack.pop()
        parent = self.stack[-1]
        argument = parent.argument
        words = _words(frame.name)
        if frame.opener != "(" and frame.characters and len(frame.characters) > 2:
            argument.strings.append((frame.characters[0][0], frame.characters[-1][1], False))
        elif frame.opener == "(" and frame.index == 1 and (not frame.name or _WRAPPERS.intersection(words)) and not frame.last_name:
            argument.strings.extend(frame.found[:_MAX_STRINGS - len(argument.strings)])
        if frame.last_name:
            parent.chain = [frame.last_name]
            argument.names.append(frame.last_name)
        elif frame.opener == "(":
            parent.chain = [frame.name or "group"]
        parent.characters = None
        del argument.names[:-_MAX_NAMES]

    def _end_argument(self, last: bool) -> None:
        frame = self.stack[-1]
        argument = frame.argument
        if argument.strings:
            self._judge(frame, last)
            frame.found.extend(argument.strings[:max(0, _MAX_STRINGS - len(frame.found))])
            start, end, _ = argument.strings[-1]
            frame.previous = (self.text[start:min(end, start + _MAX_NAME)], True)
        else:
            name = argument.names[-1] if argument.names else ""
            if frame.opener == "(" and frame.name:
                holder = argument.key or name
                if _credential(holder) not in ("", "token"):
                    frame.given = True
                    if (argument.words > 1 or argument.key) and not _IN_EXPRESSIONS.intersection(argument.names) and len(self.declared) < _MAX_PENDING:
                        self.declared.add((frame.name.lower(), frame.index))
                if _COMPARES.match(frame.name) and _credential(name):
                    for start, end, _ in frame.received + frame.found:
                        self._hide(start, end, _credential(name), True)
            if argument.words or argument.names:
                frame.previous = (name, False)
        text, literal = frame.previous
        if (_SELECTOR if literal else _NAME).fullmatch(text) and _credential(text, True):
            frame.last_name = text
        elif literal or frame.opener != "[":
            frame.last_name = ""
        frame.argument = _Argument()
        frame.index += 1

    def _judge(self, frame: _Frame, last: bool) -> None:
        argument = frame.argument
        if argument.compared:
            kind = next((found for name in argument.names if (found := _credential(name)) not in ("", "token")), "")
            for start, end, _ in argument.strings if kind else ():
                self._hide(start, end, kind, True)
            return
        if argument.key is not None:
            kind = _credential(argument.key)
            category = _names_category(argument.key)
            for start, end, weak in argument.strings if kind else ():
                value = self.text[start:end]
                if not _names_itself(value, argument.key) and not (category and value.replace("_", "").replace("-", "").replace(" ", "").isalpha()):
                    self._hide(start, end, kind, weak)
            return
        for start, end, weak in argument.strings:
            if frame.inherited:
                kind = "password" if frame.inherited is _PAIR and frame.index == 1 else _credential(frame.inherited)
                if kind in ("password", "pass") and not (
                    frame.inherited is not _PAIR and _names_category(frame.inherited) and self.text[start:end].replace("-", "").replace("_", "").isalpha()
                ):
                    self._hide(start, end, kind, True)
                continue
            if not frame.name:
                continue
            kind, by_place = self._called(frame, self.text[start:end], last)
            if kind:
                self._hide(start, end, kind, by_place or weak)
            elif len(self.pending) < _MAX_PENDING and frame.opener == "(":
                self.pending.append((frame.name.lower(), frame.index, start, end))

    def _called(self, frame: _Frame, value: str, last: bool) -> tuple[str, bool]:
        """What the call says about a literal at the current place: a kind of credential, and if that is weak evidence."""
        name, index = frame.name, frame.index
        previous, literal = frame.previous
        words = _words(name)
        first = words[0] if words else ""
        plain = name.replace("_", "").lower()
        alone = index == 0 and last
        if frame.opener == "{":
            return (_credential(name), False) if alone else ("", False)
        if plain in _POSITIONS:
            if index == _POSITIONS[plain]:
                return "password", False
            if plain not in ("ftp", "pdo", "getconnection"):
                return "", False
        reports = first in _REPORTS or first == "log" and words[:2] not in (("log", "in"), ("log", "on"))
        if not reports and not _ABOUT.intersection(words[1:]) and (
            any(_LOGIN.match(word) for word in words) or words[:2] in (("log", "in"), ("log", "on"), ("sign", "in"))
        ):
            if alone:
                return ("password", True) if _mixed(value) and not re.match(
                    r"(?i)user|admin|test|guest|account|client", value) and "@" not in value else ("", False)
            if index and not frame.given and (
                last or literal or _mixed(value) or _names_user(previous, literal)
            ) and (last or value.lower() not in _COMMON_USERS):
                return "password", literal and bool(_credential(previous))
        if plain in ("createuser", "adduser", "useradd", "netuseradd") and index and "@" not in value:
            return "password", not last
        if _CONNECTS.intersection(words) and index and previous and _names_user(previous, literal):
            return "password", False
        if plain == "auth" and last and (alone or _mixed(value)):
            return "password", True
        if frame.argument.as_characters and plain in _KEY_STORES:
            return "password", False
        kind = _credential(name)
        if not kind and plain in _MAKERS and frame.receiver:
            kind, words, first = _credential(frame.receiver), ("set",), "set"
        if kind and first not in _NOT_GIVEN:
            if kind == "token":
                return ("token", True) if first in ("set", "with", "use") else ("", False)
            if index and not frame.given and not (kind == "key" and len(value) < 8) and (
                last or _mixed(value) or first in _TAKES or first in _CHECKS or first in _STORES
            ):
                return kind, literal and _credential(previous) != ""
            if index == 0 and (alone or first in _CHECKS or (first not in _STORES and _mixed(value))):
                return kind, first in _STORES
        if frame.receiver and _credential(frame.receiver, True) and (plain in _FILLS or _COMPARES.match(name)):
            return _credential(frame.receiver, True), True
        if not index or not previous:
            return "", False
        copied = _COPIES.match(name) or _COMPARES.match(name)
        if copied and not literal and _credential(previous) not in ("", "token"):
            return _credential(previous), True
        if literal and previous[:1] == "#" and _SELECTOR.fullmatch(previous):
            return _credential(previous), True
        if copied or _NOT_FOR_PEOPLE_NAMES.intersection(words):
            return "", False
        if literal or (previous.isupper() and len(previous) > 3) or re.match(r"k[A-Z]", previous):
            if _NAME.fullmatch(previous) and "$" not in previous and not any(char.isdigit() for char in previous):
                return _credential(previous), True
        return "", False

    def _connection_string(self, start: int, value: str) -> None:
        if "=" not in value or len(value) > _LITERAL_REACH:
            return
        found = list(_IN_CONNECTION.finditer(value))
        for match in (*found, *(_BESIDE_PASSWORD.finditer(value) if found else ())):
            group = match.lastgroup
            first, end = match.span(group)
            secret = match[group]
            if group == "braced" and _FIELD.fullmatch(secret):
                continue
            if _names_itself(secret.rstrip("])}>.,"), "password") or secret.isupper():
                continue
            if len(_SETTING.findall(value)) > 1 or value[:first].count("=") > 1:
                if group == "value" and ";" in value:  # there a value goes on over spaces
                    stop = value.find(";", end)
                    rest = value[end:stop if stop >= 0 else len(value)]
                    end += 0 if "=" in rest or "&" in rest else len(rest.rstrip())
                self._hide(start + first, start + end, "password", False)

    def _hide(self, start: int, end: int, kind: str, weak: bool) -> None:
        value = self.text[start:end]
        if "','" in value or "', '" in value:
            value = "".join(re.findall(r"'?(\\?[^'])'", value + "'"))
        if start < end and not _is_shown(value, kind, weak):
            self.hits[start] = max(end, self.hits.get(start, 0))


def is_shown_literal(value: str, name: str) -> bool:
    """Whether the value of the macro ``name`` is no credential: a format, a path, a message or the name once more."""
    return _is_shown(value, "password", True) or _names_itself(value, name)


def credential_arguments(text: str, *, prose: bool = False) -> Iterator[tuple[int, int]]:
    """Yield the start and end of each literal in ``text`` whose place in the code says that it is a credential.

    ``prose`` is for sentences that quote code, such as a finding's text or a log message.
    """
    if _TRIGGER.search(text) is None or _QUOTE.search(text) is None:
        return
    reached = 0
    for start, end in _Scan(text, prose=prose).run():
        if start >= reached:
            yield start, end
            reached = end


__all__ = ["credential_arguments", "is_shown_literal"]
