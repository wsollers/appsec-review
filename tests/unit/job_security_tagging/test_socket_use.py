"""Which socket code makes a component a network service, and which does not."""
from __future__ import annotations

import pytest

from appsec_review.jobs.job_security_tagging.code_text import code_lines
from appsec_review.jobs.job_security_tagging.socket_use import socket_use

from .test_collation import CLI_MAIN, SOCKET_SERVER, by_tag, facets

SOCKETS = "#include <sys/socket.h>\n#include <netinet/in.h>\n"
SERVICE = "target:network-service"
CLIENT = SOCKETS + "int ask(int s, char *b) {\n  connect(s, a, n);\n  return recv(s, b, 8, 0);\n}\n"
TOOL = ("tools/main.c", CLI_MAIN, "C")


def _use(source: str):
    return socket_use(code_lines(source.splitlines()))


@pytest.mark.parametrize(("source", "use"), [
    (SOCKETS + "listen(s, 4);", "listens"),
    (SOCKETS + "bind(s, (struct sockaddr *)&a, sizeof a);", "binds"),
    ("recvfrom(s, b, n, 0, a, l);", "listens"),
    ("WSARecvFrom(s, b, 1, n, f, a, l, o, 0);", "listens"),
    ("AcceptEx(l, s, b, 0, 1, 1, n, o);", "listens"),
    ("GUID id = WSAID_ACCEPTEX;", "listens"),
    ("#include <boost/asio.hpp>\ntcp::acceptor door(io, tcp::endpoint(tcp::v4(), port));", "listens"),
    ("#include <asio/ip/udp.hpp>\nsocket.async_receive_from(buffer, sender, done);", "listens"),
    ("uv_listen((uv_stream_t *)&server, 128, on_connection);", "listens"),
    ("uv_udp_recv_start(&udp, alloc, on_read);", "listens"),
    ("evconnlistener_new_bind(base, cb, 0, f, -1, a, n);", "listens"),
    ("evhttp_bind_socket(http, address, port);", "listens"),
    ("HttpReceiveHttpRequest(q, id, 0, r, n, got, 0);", "listens"),
    ("HttpAddUrlToUrlGroup(g, url, 0, 0);", "listens"),
    (SOCKETS + "connect(s, a, n);", "connects"),
    ("bufferevent_socket_connect(bev, a, n);", "connects"),
    ("#include <asio.hpp>\nasio::async_connect(socket, ends, done);", "connects"),
], ids=["listen", "bind", "recvfrom", "WSARecvFrom", "AcceptEx", "AcceptEx-by-id", "asio-acceptor", "asio-datagram",
        "uv-listen", "uv-udp", "evconnlistener", "evhttp", "http-sys", "http-sys-url", "connect", "libevent-connect",
        "asio-connect"])
def test_each_socket_api_has_its_use(source: str, use: str) -> None:
    found = _use(source)
    last = len(source.splitlines())
    assert {name: getattr(found, name) for name in ("listens", "binds", "connects")} == {
        "listens": (), "binds": (), "connects": (), use: (last,)} and not found.local


@pytest.mark.parametrize("source", [
    "// listen(s, 4);\nconst char *t = \"bind(s, a, n) recvfrom(s)\";",
    SOCKETS + "auto f = std::bind(&Panel::close, this);",
    SOCKETS + "auto f = boost::bind(&Panel::close, this, _1);",
    SOCKETS + "connect(button, SIGNAL(clicked()), SLOT(close()));",
    "listen(events, handler);\nbind(key, action);",
    "ConnectNamedPipe(pipe, 0);\nCreateNamedPipeA(name, 3, 0, 1, 9, 9, 0, 0);",
    "WinHttpOpen(agent, 0, 0, 0, 0);\nWinHttpReceiveResponse(request, 0);",
], ids=["comment-and-string", "std-bind", "boost-bind", "signal-slot", "no-socket-code", "named-pipe", "winhttp-client"])
def test_look_alikes_show_nothing(source: str) -> None:
    assert not _use(source).incoming


def _classes(*files):
    records, gaps, document = facets(*files)
    return document["components"][0]["target_classes"], records, gaps


@pytest.mark.parametrize("call", [
    "bind(s, (struct sockaddr *)&a, sizeof a);", "uv_listen(server, 8, on_connection);",
    "HttpReceiveHttpRequest(q, id, 0, r, n, got, 0);",
])
def test_a_tool_that_also_opens_a_port_has_both_classes_with_the_line(call: str) -> None:
    source = f"{SOCKETS}int serve(int s) {{\n  {call}\n  return 0;\n}}\n"
    found, records, _ = _classes(TOOL, ("src/serve.c", source, "C"))
    assert found == ["target:cli", SERVICE]
    [listener] = [item for item in by_tag(records)["mechanism:networked-listener"]
                  if item["producer"]["rule_id"] == "socket-use"]
    assert [item["span"]["start_line"] for item in listener["evidence"]] == [4]
    assert listener["evidence"][0]["location"]["path"] == "src/serve.c"


def test_a_component_that_connects_and_listens_is_a_service() -> None:
    assert SERVICE in _classes(("src/ask.c", CLIENT, "C"), ("src/serve.c", SOCKET_SERVER, "C"))[0]


LOCAL = SOCKET_SERVER.replace("int serve(", "struct sockaddr_un place;\nint serve(")
IN_TEST = "#include <gtest/gtest.h>\n" + SOCKET_SERVER


@pytest.mark.parametrize(("name", "source", "reason"), [
    ("src/ask.c", CLIENT, "a network client"),
    ("src/door.c", LOCAL, "only sockets of this machine"),
    ("src/door_check.cpp", IN_TEST, "only test code listens"),
], ids=["outgoing-only", "local-socket", "test-code"])
def test_a_tool_that_serves_no_network_stays_a_tool(name: str, source: str, reason: str) -> None:
    found, _, gaps = _classes(TOOL, (name, source, "C" if name.endswith(".c") else "C++"))
    assert found == ["target:cli"]
    [gap] = [gap for gap in gaps if gap.startswith("collation:not_a_network_service:")]
    assert reason in gap and name in gap


def test_a_stream_read_without_an_own_connection_still_shows_a_service() -> None:
    """The component may get the socket from elsewhere, so nothing says that it is only a client."""
    source = "#include <sys/socket.h>\nint pull(int s, char *b) { return recv(s, b, 8, 0); }\n"
    assert SERVICE in _classes(TOOL, ("src/pull.c", source, "C"))[0]
