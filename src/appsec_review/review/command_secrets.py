"""Find the password that a well-known command takes on its command line.

``-p`` or ``-k`` alone says nothing: it is a port, a path or a flag for most programs. So a value counts only when the
option belongs to a command for which it means a password, on the same command line.
"""
from __future__ import annotations

from collections.abc import Iterator
import re

_REACH = 1024
_LINE = r"(?:[\\^`]?\s)+"
# Between an option and its value: white space, ``=``, or the next entry of an argument list.
_GAP = rf"(?:[\"']\s*,\s*(?=[\"'])|{_LINE}|=)"
# A quoted text that starts like the middle of a string concatenation is code, not a value.
_VALUE = (
    r"(?:(?P<quote>\\?[\"'])(?P<quoted>(?![\s+.,)&\"'])(?:(?!(?P=quote))[^\n]){1,256})(?P=quote)"
    r"|(?P<bare>[^\s\"'`]{1,256}))"
)
_LOGIN = (
    r"(?P<open>\\?[\"'])?[^\s:%\"'`]{0,128}[:%]"
    r"(?P<login>(?(open)(?:(?!(?P=open))[^\n])|[^\s\"'`]){1,256})"
)
_START = r"(?<![\w/-])"
_WORD = rf"[\"']?(?:{_LINE}|,\s*)[\"']?"


def _option(names: str, *, attached: bool = False) -> re.Pattern[str]:
    return re.compile(rf"{_START}(?:{names}){'' if attached else _GAP}{_VALUE}")


_COMMANDS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (r"mysql(?:dump|admin|import|show|check|_upgrade)?|mariadb(?:-dump|-admin)?|7z[ar]?", _option("-p", attached=True)),
    # The command that sshpass starts has options of its own, such as the port of ssh.
    (r"sshpass", re.compile(rf"(?<=sshpass){_WORD}(?:-v{_WORD}|-P{_GAP}\S+\s+)*-p(?:{_GAP})?{_VALUE}")),
    (r"curl", re.compile(rf"{_START}(?:-[A-Za-z]{{0,8}}[uU]|--user|--proxy-user)(?:{_GAP})?{_LOGIN}")),
    (r"smbclient|rpcclient", re.compile(rf"{_START}(?:-U|--user)(?:{_GAP})?{_LOGIN}")),
    (rf"psexec(?:64)?|paexec|certutil|(?:docker|podman|buildah|az|helm{_WORD}registry){_WORD}login", _option("-p|/p")),
    (r"signtool", _option("(?i:[/-]p)")),
    (r"runas|cmdkey", re.compile(rf"{_START}(?i:[/-]pass(?:word)?)[:=]{_VALUE}")),
    (r"schtasks", _option("(?i:[/-]rp)")),
    (r"openssl", re.compile(rf"{_START}(?:-(?:k|K|hmac){_GAP}{_VALUE}|-pass(?:in|out|word)?{_GAP}(?=[\"'\\]{{0,2}}pass:){_LOGIN})")),
    (rf"net{_WORD}use", re.compile(
        rf"(?i:(?<=use)){_WORD}(?:(?:[A-Za-z]:|\*|/[^\s,\"']+){_WORD}){{0,4}}(?:\\\\|https?://)[^\s,\"']+"
        rf"(?:{_WORD}/[^\s,\"']+){{0,4}}(?:[\"']\s*,\s*(?=[\"'])|[\"']?{_LINE})(?!/){_VALUE}"
    )),
    (rf"net{_WORD}user", re.compile(rf"(?i:(?<=user)){_WORD}[\w.\\-]+(?:[\"']\s*,\s*(?=[\"'])|[\"']?{_LINE})(?!/){_VALUE}")),
    (r"plink|pscp|psftp|putty", _option("-pw")),
    (r"sqlcmd|osql|bcp|unzip|zip", _option("-P")),
    (r"redis-cli", _option("-a|--pass")),
    (r"ldap(?:search|modify|add|delete|whoami|passwd)", _option("-w")),
    (r"keytool|jarsigner", _option("-(?:store|key|new|srcstore|deststore|srckey|destkey)pass")),
)
_COMMAND = re.compile(
    r"(?i)(?<![\w.-])(?:" + "|".join(f"(?P<c{index}>{name})" for index, (name, _) in enumerate(_COMMANDS))
    + r")(?:\.exe)?(?=[\"'\s])"
)
_LINE_END = re.compile(r"(?<![\\^`])\r?\n")
_NEXT_COMMAND = re.compile(r";|\|\|?|&&|\s&\s")
_VARIABLE = re.compile(r"[$%{][({]|\$[A-Za-z_][\w:.]*$|\$[0-9@*]$|%[^%\s]+%$|%{1,2}[A-Za-z0-9]$|\{[^{}]*\}$|<|\[|\*$")


def _is_literal(value: str, *, may_be_a_word: bool) -> bool:
    """Whether ``value`` is a written-out password and not a variable, a placeholder or the next word of a sentence."""
    if not value or _VARIABLE.match(value):
        return False
    if value.isalpha() and value.lower() in {"password", "passwd", "passphrase", "pass", "secret", "token", "pw", "pwd"}:
        return False
    return not (may_be_a_word and value.isalpha() and value.islower() and len(value) < 12)


def command_secret_spans(text: str) -> Iterator[tuple[int, int]]:
    """The ``(start, end)`` of every password written on a command line in ``text``, in order and without overlap."""
    done = 0
    commands = list(_COMMAND.finditer(text))
    # The same command again starts a new command line, which also keeps a text full of commands cheap to read.
    again: dict[str | None, int] = {}
    limits: list[int] = []
    for command in reversed(commands):
        limits.append(min(again.get(command.lastgroup, len(text)), command.end() + _REACH))
        again[command.lastgroup] = command.start()
    for command, limit in zip(commands, reversed(limits), strict=True):
        start = command.end()
        line_end = _LINE_END.search(text, start, limit)
        limit = line_end.start() if line_end else limit
        following = _NEXT_COMMAND.search(text, start, limit)
        last_option = following.start() if following else limit
        option = _COMMANDS[int(command.lastgroup[1:])][1]
        # From the command name on, so that a rule can look back at it.
        for match in option.finditer(text, command.start(), limit):
            if match.start() >= last_option:
                break
            group = next(name for name in ("quoted", "bare", "login") if match.groupdict().get(name) is not None)
            low, high = match.span(group)
            if low < done or not _is_literal(match.group(group), may_be_a_word=group == "bare"):
                continue
            if group == "bare" or (group == "login" and not match.group("open")):
                high = low + len(text[low:high].rstrip(".,;:)]}\\"))
            if _is_literal(text[low:high], may_be_a_word=group == "bare"):
                yield low, high
                done = high


__all__ = ["command_secret_spans"]
