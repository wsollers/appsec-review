"""What the code of one C or C++ file does with sockets: whether it waits for others or only calls them.

Collation needs this to tell a network service from a network client, and the OWASP workbench to find the functions
of a linked library that listen. Only code counts; comments and string contents are blanked before. The result is
evidence by line, not a tag: an outgoing connection alone gives a component no facet and no class.
"""
from __future__ import annotations

from collections.abc import Iterable, Sequence
from dataclasses import dataclass
import re

from .code_text import call_pattern

# A file that shows none of these uses ``accept``, ``listen``, ``bind`` or ``connect`` for something else.
SOCKET_FILE = (
    r"^\s*#\s*include\s*[<\"](?i:sys/socket|sys/un|netinet/\w+|arpa/inet|winsock2?|ws2tcpip|mswsock)\.h[>\"]",
    r"\bsockaddr(?:_\w+)?\b", r"\bSOCKADDR(?:_\w+)?\b", r"\b(?:SOCKET|INVALID_SOCKET|SOCK_STREAM|socklen_t)\b",
    r"\b[AP]F_(?:INET6?|UNIX|LOCAL)\b", r"\bWSAStartup\s*\(",
)
_ASIO_FILE = (r"^\s*#\s*include\s*[<\"](?:boost/)?asio(?:\.hpp|/)", r"\basio::")
_LOCAL = (r"\b[AP]F_(?:UNIX|LOCAL)\b", r"\bsockaddr_un\b", r"\bsocketpair\s*\(", r"\blocal::\w+_protocol\b")
_INET = (r"\b[AP]F_INET6?\b", r"\bAF_UNSPEC\b", r"(?i:\bsockaddr_(?:in6?|storage)\b)", r"(?i:\bgetaddrinfo[aw]?\s*\()",
         r"\bINADDR_ANY\b", r"\bin6?addr_any\b", r"\b(?:tcp|udp)::")
_CALLBACK = re.compile(r"\b(?:bind|connect)\s*\(\s*&?\s*\w+(?:::\w+)+\s*[,)]|\bplaceholders::|\b_[1-9]\b"
                       r"|\b(?:SIGNAL|SLOT)\s*\(|,\s*&\s*\w+(?:::\w+)+\s*[,)]")


@dataclass(frozen=True, slots=True)
class SocketUse:
    """The lines that show each use. ``local`` says that the file names local socket addresses and no others."""

    listens: tuple[int, ...] = ()   # listens, accepts, or receives datagrams or requests
    binds: tuple[int, ...] = ()     # gives a socket an address of this machine
    reads: tuple[int, ...] = ()     # reads a stream that either side can have opened
    connects: tuple[int, ...] = ()  # opens a connection to another machine
    local: bool = False

    @property
    def incoming(self) -> tuple[int, ...]:
        """The lines that can show a service, the strongest kind only."""
        return self.listens or self.binds


@dataclass(frozen=True, slots=True)
class _Rule:
    use: str
    callback: bool   # the name also stands for binding or connecting a function
    patterns: tuple[re.Pattern[str], ...]
    requires: tuple[re.Pattern[str], ...] = ()


def _rule(use: str, *calls: str, patterns: Sequence[str] = (), requires: Sequence[str] = ()) -> _Rule:
    return _Rule(use, calls in {("bind",), ("connect",)}, (*((call_pattern(calls),) if calls else ()), *map(re.compile, patterns)),
                 tuple(map(re.compile, requires)))


_MEMBER = r"(?:\.|->)\s*"
_RULES = (
    _rule("listens", "recvfrom", "recvmsg", "WSAAccept", "AcceptEx", "WSARecvFrom", "WSARecvMsg",
          "::accept", "::accept4", "::listen", patterns=(r"\bWSAID_ACCEPTEX\b",)),
    _rule("listens", "accept", "accept4", "listen", requires=SOCKET_FILE),
    _rule("listens", "uv_listen", "uv_udp_recv_start", "evconnlistener_new", "evconnlistener_new_bind",
          "evhttp_bind_socket", "evhttp_bind_socket_with_handle", "evhttp_accept_socket",
          "evhttp_accept_socket_with_handle"),
    _rule("listens", "HttpReceiveHttpRequest", "HttpAddUrl", "HttpAddUrlToUrlGroup"),
    _rule("listens", patterns=(r"\btcp::acceptor\b", r"\bbasic_socket_acceptor\b", _MEMBER + r"async_accept\s*\(",
                               _MEMBER + r"(?:async_)?receive_from\s*\("), requires=_ASIO_FILE),
    _rule("binds", "bind", requires=SOCKET_FILE),
    _rule("binds", "uv_tcp_bind", "uv_udp_bind"),
    _rule("binds", patterns=(_MEMBER + r"bind\s*\(",), requires=_ASIO_FILE),
    _rule("reads", "recv", "WSARecv"),
    _rule("connects", "connect", requires=SOCKET_FILE),
    _rule("connects", "WSAConnect", "WSAConnectByNameA", "WSAConnectByNameW", "WSAConnectByName", "ConnectEx",
          "uv_tcp_connect", "bufferevent_socket_connect", "bufferevent_socket_connect_hostname",
          patterns=(r"\bWSAID_CONNECTEX\b",)),
    _rule("connects", patterns=(r"\basync_connect\s*\(", r"\basio::connect\s*\(", _MEMBER + r"connect\s*\("),
          requires=_ASIO_FILE),
)
_LOCAL_PATTERNS, _INET_PATTERNS = (tuple(map(re.compile, items)) for items in (_LOCAL, _INET))
# Most files have none of these words. Every pattern above needs one of them.
_ANY = re.compile(r"accept|listen|bind|recv|receive_from|connect|ConnectEx|AcceptEx|WSA|HttpReceive|HttpAddUrl")


# Headers named check.h or unity.h also exist outside tests, so they do not count here.
_TEST_INCLUDE = re.compile(r"^\s*#\s*include\s*[<\"](?:gtest/|gmock/|catch2/|catch\.hpp|doctest|cmocka)")


def includes_test_framework(code: Iterable[str]) -> bool:
    return any(_TEST_INCLUDE.search(text) for text in code)


def may_use_sockets(text: str) -> bool:
    """A quick look that can only be wrong by saying yes."""
    return _ANY.search(text) is not None


def socket_use(code: Iterable[str]) -> SocketUse:
    """The socket use of a file, from its lines without comments and string contents (``code_lines``)."""
    lines = list(code)
    wanted = [(number, text) for number, text in enumerate(lines, 1) if _ANY.search(text)]
    if not wanted:
        return SocketUse()

    def shows(patterns: Iterable[re.Pattern[str]]) -> bool:
        patterns = tuple(patterns)
        return any(pattern.search(text) for text in lines for pattern in patterns)

    found: dict[str, set[int]] = {"listens": set(), "binds": set(), "reads": set(), "connects": set()}
    known: dict[tuple[re.Pattern[str], ...], bool] = {}
    for rule in _RULES:
        hits = {number for number, text in wanted if any(pattern.search(text) for pattern in rule.patterns)
                and not (rule.callback and _CALLBACK.search(text))}
        if hits and rule.requires:
            if rule.requires not in known:
                known[rule.requires] = shows(rule.requires)
            if not known[rule.requires]:
                continue
        found[rule.use] |= hits
    if not any(found.values()):
        return SocketUse()
    return SocketUse(**{use: tuple(sorted(hits)) for use, hits in found.items()},
                     local=shows(_LOCAL_PATTERNS) and not shows(_INET_PATTERNS))


__all__ = ["SOCKET_FILE", "SocketUse", "includes_test_framework", "may_use_sockets", "socket_use"]
