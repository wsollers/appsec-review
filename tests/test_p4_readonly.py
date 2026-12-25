"""The read-only p4 runner: closed command list, strict decoders, typed errors and bounds.

No test runs a real ``p4``. Process tests use a small script that replays canned output; every path,
name and changelist here is invented.
"""

from __future__ import annotations

import inspect
import json
import marshal
import os
from pathlib import Path
import re
import sys
from typing import Any

import pytest

from appsec_review.source_control import p4_readonly as p4
from appsec_review.source_control.p4_readonly import FileSpec, P4Acquisition, P4Error, P4Limits, P4ReadOnly


ROOT = Path(__file__).parents[1]
posix_only = pytest.mark.skipif(os.name == "nt", reason="the fake p4 is a POSIX script")
GLOBALS = ["-zprog=appsec-review-export", "-zversion=1", "--aliases=no"]
FILE = "//depot/example/a.txt"
FINGERPRINT = ":".join(["AB"] * 20)

FAKE = r'''#!{python}
import json, os, sys, time
plan = json.loads(open({plan!r}, encoding="utf-8").read())
args = sys.argv[1:]
lines = sys.stdin.buffer.read().decode("utf-8", "surrogateescape").splitlines()
names = ("P4PORT", "P4USER", "P4CLIENT", "P4CHARSET", "P4CONFIG", "P4LOGINSSO", "P4EDITOR", "P4PAGER")
with open({log!r}, "a", encoding="utf-8") as handle:
    env = {{name: os.environ.get(name) for name in names}}
    handle.write(json.dumps({{"argv": args, "lines": lines, "env": env}}) + "\n")
if args == ["-V"]:
    print(plan.get("version", "Rev. P4/EXAMPLE/2019.2/1000001 (2020/01/01)."))
    sys.exit(0)
key = next(word for word in args if word in plan["replies"])
reply = plan["replies"][key].get("tagged" if "-ztag" in args else "marshal", plan["replies"][key])
sys.stdout.buffer.write(bytes.fromhex(reply.get("stdout", "")) * reply.get("repeat", 1))
sys.stdout.flush()
sys.stderr.write(reply.get("stderr", ""))
sys.stderr.flush()
time.sleep(reply.get("sleep", 0))
sys.exit(reply.get("exit", 0))
'''


def packed(*records: dict[str, Any]) -> bytes:
    return b"".join(marshal.dumps({key.encode(): value.encode() if isinstance(value, str) else value
                                   for key, value in record.items()}, 0) for record in records)


def reply(data: bytes = b"", **extra: Any) -> dict[str, Any]:
    return {"stdout": data.hex(), **extra}


def error(text: str, severity: int = 3, generic: int = 4) -> dict[str, Any]:
    return {"code": "error", "data": text, "severity": severity, "generic": generic}


def fake(tmp_path: Path, replies: dict[str, Any], **plan: Any) -> tuple[str, Path]:
    (tmp_path / "plan.json").write_text(json.dumps({"replies": replies, **plan}), encoding="utf-8")
    script, log = tmp_path / "p4", tmp_path / "log.jsonl"
    script.write_text(FAKE.format(python=sys.executable, plan=str(tmp_path / "plan.json"), log=str(log)),
                      encoding="utf-8")
    script.chmod(0o755)
    return str(script), log


def calls(log: Path) -> list[dict[str, Any]]:
    return [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()]


# ------------------------------------------------------------------------------ the closed command list


@pytest.fixture
def no_process(monkeypatch: pytest.MonkeyPatch) -> list[Any]:
    started: list[Any] = []
    monkeypatch.setattr(p4, "_Process", lambda *args, **kwargs: started.append(args))
    monkeypatch.setattr(p4, "_find_executable", lambda *_args: "/invented/p4")
    return started


REFUSED = [
    *([word] for word in ("submit", "edit", "add", "delete", "move", "integrate", "merge", "resolve", "revert",
                          "shelve", "unshelve", "sync", "flush", "lock", "reconcile", "status", "change",
                          "obliterate", "admin", "set", "login", "client", "print", "trust", "protect", "help")),
    *([word, FILE] for word in ("submit", "edit", "add", "delete", "sync", "revert", "reconcile", "obliterate")),
    ["sync", "-n", FILE], ["client", "-i"], ["client", "-d", "example-ws"], ["client", "-o", "-d", "example-ws"],
    ["client", "-o", "-f"], ["login", "-a"], ["login", "-p"], ["login", "-s", "example-user"], ["trust", "-y"],
    ["trust", "-i", FINGERPRINT], ["print", "-q", "-o", "/scratch/x", f"{FILE}#1"], ["info"],
    ["changes", "-s", "submitted", "-m", "5", "//depot/example/..."],
    ["changes", "-s", "pending", "-m", "5", "//depot/example/...@1,@5"],
    ["changes", "-s", "submitted", "//depot/example/...@1,@5"],
    ["changes", "-s", "submitted", "-m", "5", "-m", "6", "//depot/example/...@1,@5"],
    ["changes", "-s", "submitted", "-m", "0", "//depot/example/...@1,@5"],
    ["describe", "-m", "5", "7"], ["describe", "-s", "7"], ["describe", "-s", "-ds", "-m", "5", "7"],
    ["describe", "-s", "-S", "-m", "5", "7"], ["describe", "-s", "-m", "5", "-f"],
    ["fstat", FILE], ["fstat", "-Ol", "//depot/example/..."], ["fstat", "-Ol", "-T", "a,-b", FILE],
    ["filelog", FILE], ["annotate", FILE], ["annotate", "-a", f"{FILE}#2"], ["opened", "-a"], ["have"],
    ["files", "//depot/example/*"], ["files", f"{FILE}#head"], ["fixes", "-i", "-m", "5", f"{FILE}@1,@2"],
]


@pytest.mark.parametrize("command", REFUSED, ids=lambda command: "-".join(command)[:40].replace("/", ""))
def test_everything_else_is_refused_before_a_process_starts(no_process: list[Any], command: list[str]) -> None:
    runner = P4ReadOnly()
    with pytest.raises(p4.P4CommandRefused) as caught:
        runner._start([*GLOBALS, "-G", *command], (), 1e12)
    assert caught.value.reason == "perforce_command_refused"
    assert no_process == []


@pytest.mark.parametrize("arguments, lines", [
    (["-G", "info", "-s"], ()),
    ([*GLOBALS, "info", "-s"], ()),
    ([*GLOBALS, "-G", "-p", "perforce.example.test:1666", "info", "-s"], ()),
    ([*GLOBALS, "-G", "-x", "/scratch/list", "files"], ()),
    ([*GLOBALS, "-G", "files"], (FILE,)),
    ([*GLOBALS, "-G", "-b", "128", "-x", "-", "files"], ("-a",)),
    ([*GLOBALS, "-G", "-b", "128", "-x", "-", "files"], (FILE,) * (p4.BATCH_ARGUMENTS + 1)),
    ([*GLOBALS, "-ztag", "-Mj", "info", "-s"], ()),
    (["-V", "info"], ()),
])
def test_global_options_and_argument_lists_are_checked(no_process: list[Any], arguments: list[str],
                                                       lines: tuple[str, ...]) -> None:
    with pytest.raises(p4.P4CommandRefused):
        P4ReadOnly()._start(arguments, lines, 1e12)
    assert no_process == []


def test_acquisition_has_its_own_narrower_list(no_process: list[Any], tmp_path: Path) -> None:
    runner = P4Acquisition("p4", environment={}, scratch=tmp_path, port="perforce.example.test:1666", user="reader")
    prefix = [*GLOBALS, "-ztag", "-Mj"]
    for arguments in ([*GLOBALS, "trust", "-y"], [*GLOBALS, "trust", "-i", "bad"], [*prefix, "client", "-o"],
                      [*GLOBALS, "print", "-q", f"{FILE}#1"], [*GLOBALS, "print", "-q", "-o", "relative", f"{FILE}#1"],
                      [*GLOBALS, "print", "-q", "-o", "/scratch/x", FILE], [*prefix, "sync", "-n", FILE]):
        with pytest.raises(p4.P4CommandRefused):
            runner._start(arguments, (), 1e12)
    assert no_process == []
    runner._start([*GLOBALS, "trust", "-i", FINGERPRINT], (), 1e12)
    assert len(no_process) == 1


def test_no_method_accepts_a_command_or_flags() -> None:
    public = {name for name in dir(P4ReadOnly) if not name.startswith("_")}
    assert public == {"client_version", "info", "select_format", "output_format", "login_status", "client_spec",
                      "have", "files", "fstat", "opened", "changes", "describe", "filelog", "integrated", "annotate",
                      "fixes"}
    assert {name for name in dir(P4Acquisition) if not name.startswith("_")} - public == {
        "use_utf8", "trust_install", "latest_change", "tree_files", "print_file"}
    for name in public - {"output_format"}:
        parameters = inspect.signature(getattr(P4ReadOnly, name)).parameters
        assert not {"args", "argv", "command", "flags", "options"} & set(parameters)
        assert all(item.kind is not item.VAR_POSITIONAL for item in parameters.values())


def test_nothing_else_in_the_repository_starts_p4() -> None:
    names_p4 = re.compile(r"""["'/\\]p4(?:\.exe)?["'\s]|^\s*(?:&|exec|sudo|env|call)?\s*p4(?:\.exe)?\s+-?\w"""
                          r"""|p4_executable""", re.MULTILINE)
    runner = "src/appsec_review/source_control/p4_readonly.py"
    allowed = {
        runner,  # the only starter
        "src/appsec_review/config/target_acquisition.py",  # the p4_executable setting
        "src/appsec_review/target_acquisition/acquire.py",  # passes that setting to the session
        "src/appsec_review/target_acquisition/perforce.py",  # message text
        "src/appsec_review/threat_model/tm7.py",  # "p4" is a priority label
    }
    suffixes = {".py", ".sh", ".ps1", ".bat", ".cmd", ".toml", ".yaml", ".yml", ".json", ""}
    found = set()
    for root in ("deploy", "scripts", "src"):
        for path in sorted((ROOT / root).rglob("*")):
            if path.is_file() and path.suffix in suffixes and names_p4.search(
                    path.read_text(encoding="utf-8", errors="replace")):
                found.add(path.relative_to(ROOT).as_posix())
    assert found <= allowed
    perforce = (ROOT / "src/appsec_review/target_acquisition/perforce.py").read_text(encoding="utf-8")
    assert "subprocess" not in perforce and "run_command" not in perforce
    source = (ROOT / runner).read_text(encoding="utf-8")
    assert source.count("subprocess.Popen(") == 1 and "subprocess.run" not in source
    assert "marshal.loads(" not in source and "import marshal" not in source
    assert "from appsec_review" not in source and "from ." not in source


# ------------------------------------------------------------------------------------ argument validation


@pytest.mark.parametrize("name", ["plain.txt", "a@b#c*d%e.txt", "100%40.txt", "caf\u00e9 menu.txt"])
def test_escaping_round_trip(name: str) -> None:
    escaped = p4.escape_depot(name)
    assert not set("@#*") & set(escaped)
    assert p4.unescape_depot(escaped) == name
    FileSpec(f"//depot/example/{escaped}")


@pytest.mark.parametrize("path", [
    "", "-a", "a.txt", "/depot/a.txt", "//depot", "//depot/", "//depot//a.txt", "//depot/../a.txt", "//depot/./a.txt",
    "//depot/a\nb", "//depot/a\x00b", "//depot/a@b", "//depot/a#1", "//depot/*", "//depot/...", "//depot/a%zz",
    "//depot/\ud800"])
def test_a_literal_file_is_required(path: str) -> None:
    with pytest.raises(p4.P4InvalidArgument) as caught:
        FileSpec(path)
    assert isinstance(caught.value, ValueError) and "depot" not in str(caught.value)


def test_invalid_values_never_start_a_process(no_process: list[Any]) -> None:
    runner = P4ReadOnly()
    tree = "//depot/example/..."
    for call in (lambda: runner.changes(tree, 9, 3, 5), lambda: runner.changes(tree, 1, 2 ** 31, 5),
                 lambda: runner.changes(tree, 1, 3, 0), lambda: runner.changes("//depot/ex*", 1, 3, 5),
                 lambda: runner.describe([7, 7], 5), lambda: runner.describe([], 5), lambda: runner.describe([True], 5),
                 lambda: runner.client_spec("-d"), lambda: runner.fstat([FILE], ["-Oh"]), lambda: runner.files([]),
                 lambda: runner.annotate(FileSpec(FILE)), lambda: FileSpec(FILE, revision=0),
                 lambda: P4ReadOnly(port="-x"), lambda: P4ReadOnly("-V")):
        with pytest.raises(p4.P4InvalidArgument):
            call()
    assert no_process == []


# ------------------------------------------------------------------------------------------- decoders


def pieces(data: bytes, size: int) -> list[bytes]:
    return [data[start:start + size] for start in range(0, len(data), size)]


@pytest.mark.parametrize("size", [1, 7, 10_000])
def test_marshal_decoder_accepts_string_and_integer_dictionaries(size: int) -> None:
    data = packed({"code": "stat", "change": "7", "desc": "one\n\n... change 8\n"},
                  {"code": "error", "data": "x", "severity": 2, "generic": 17}) + b"{u\x04\0\0\0codeu\x04\0\0\0info0"
    assert list(p4._decode_marshal(pieces(data, size))) == [
        ("stat", {"change": "7", "desc": "one\n\n... change 8\n"}),
        ("error", {"data": "x", "severity": "2", "generic": "17"}), ("info", {})]


def test_marshal_decoder_keeps_bytes_that_are_not_utf8() -> None:
    [(_code, fields)] = p4._decode_marshal([marshal.dumps({b"code": b"stat", b"depotFile": b"//depot/caf\xe9"}, 0)])
    assert fields["depotFile"].encode("utf-8", "surrogateescape") == b"//depot/caf\xe9"


@pytest.mark.parametrize("data", [
    b"... userName reader\n\n", b'{"userName": "reader"}\n', marshal.dumps([b"a"], 0),
    marshal.dumps({b"code": [b"stat"]}, 0), marshal.dumps({b"code": None}, 0), marshal.dumps({1: b"stat"}, 0),
    marshal.dumps({b"code": b"stat", b"x": {b"y": b"z"}}, 0), marshal.dumps({b"code": b"stat"}, 4),
    marshal.dumps(compile("1", "x", "eval")), marshal.dumps({b"code": b"binary"}, 0),
    marshal.dumps({b"a": b"b"}, 0),
    b"{s\x04\0\0\0codes\x04\0\0\0stats\x01\0\0\0as\x01\0\0\0bs\x01\0\0\0as\x01\0\0\0c0", b"{s\xff\xff\xff\xff",
    packed({"code": "stat"})[:-1], packed({"code": "stat"}) + b"\r\n"],
    ids=["tagged", "json", "list", "nested-list", "none", "integer-key", "nested-dict", "reference-flags", "code",
         "binary-record", "no-code", "duplicate-key", "negative-size", "truncated", "trailing-text"])
def test_marshal_decoder_rejects_everything_else(data: bytes) -> None:
    with pytest.raises(p4._Failure) as caught:
        list(p4._decode_marshal([data]))
    assert caught.value.reason == "perforce_protocol_error"


def test_marshal_decoder_bounds_one_value() -> None:
    with pytest.raises(p4._Failure) as caught:
        list(p4._decode_marshal([b"{s\xff\xff\xff\x7f"]))
    assert (caught.value.reason, caught.value.detail) == ("perforce_output_limit", "value_bytes")


def tagged(data: bytes, **options: bool) -> list[tuple[str, dict[str, str]]]:
    return list(p4._decode_tagged(pieces(data, 5), **{"allow_text": False, "split_repeats": False, **options}))


@pytest.mark.parametrize("newline", [b"\n", b"\r\n"])
def test_tagged_decoder_reads_multi_line_values_and_nested_fields(newline: bytes) -> None:
    data = (b"... change 7\n... desc First line\n\nThird line\n\n... status submitted\n... ... otherOpen0 a@b\n\n"
            b"... change 8\n... desc \n... status submitted\n\n").replace(b"\n", newline)
    assert tagged(data) == [
        ("stat", {"change": "7", "desc": "First line\n\nThird line\n", "status": "submitted", "otherOpen0": "a@b"}),
        ("stat", {"change": "8", "desc": "", "status": "submitted"})]


def test_tagged_decoder_reads_annotate_header_and_repeated_lines() -> None:
    data = (b"... depotFile //depot/example/a.txt\n... rev 2\n\n... upper 7\n... lower 3\n... data one\n\n\n"
            b"... upper 7\n... lower 5\n... data \n\n\n")
    assert [fields for _code, fields in tagged(data, split_repeats=True)] == [
        {"depotFile": FILE, "rev": "2"}, {"upper": "7", "lower": "3", "data": "one\n"},
        {"upper": "7", "lower": "5", "data": "\n"}]


@pytest.mark.parametrize("data", [
    b"plain text\n", packed({"code": "stat"}), b"... change 7\n", b"... change 7\n... desc a\n... change 8\n\n"],
    ids=["text", "marshal", "truncated", "forged-field"])
def test_tagged_decoder_rejects_other_output(data: bytes) -> None:
    with pytest.raises(p4._Failure) as caught:
        tagged(data)
    assert caught.value.reason == "perforce_protocol_error"


# ------------------------------------------------------------------------------------------- queries


@posix_only
def test_queries_build_fixed_arguments_and_pass_settings_through_the_environment(tmp_path: Path) -> None:
    stat = reply(packed({"code": "stat", "change": "7"}))
    executable, log = fake(tmp_path, {word: stat for word in (
        "info", "client", "have", "files", "fstat", "opened", "changes", "describe", "filelog", "integrated",
        "annotate", "fixes")})
    runner = P4ReadOnly(executable, port="perforce.example.test:1666", user="reader", client="example-ws",
                        charset="utf8", ignore_p4config=True)
    runner.info()
    runner.client_spec("example-ws")
    for records in (
            runner.have([FILE]), runner.files([FileSpec(FILE, changelist=9)]),
            runner.fstat([FILE], ["headRev"], mapped_only=True, synced_only=True), runner.opened(),
            runner.changes("//depot/example/...", 3, 9, 5, long_descriptions=True),
            runner.describe([7], 10), runner.describe([7], 10, line_counts=True),
            runner.filelog([FILE], 4, follow_integrations=True, contributory_only=True), runner.integrated([FILE]),
            runner.annotate(FileSpec(FILE, revision=2), follow_integrations=True, whitespace="ignore_all"),
            runner.fixes(FILE, 3, 9, 5)):
        assert [record.fields for record in records] == [{"change": "7"}]
    seen = calls(log)
    assert seen[0]["argv"] == ["-V"]
    assert all(call["argv"][:4] == [*GLOBALS, "-G"] for call in seen[1:])
    assert [" ".join(call["argv"][4:]) for call in seen[1:]] == [
        "info -s", "client -o example-ws", f"have {FILE}", f"files {FILE}@9",
        f"fstat -Ol -Rc -Rh -T depotFile,headRev {FILE}", "opened",
        "changes -l -s submitted -m 5 //depot/example/...@3,@9", "describe -s -m 10 7", "describe -ds -m 10 7",
        f"filelog -i -s -m 4 {FILE}", f"integrated {FILE}", f"annotate -c -I -q -dw {FILE}#2",
        f"fixes -m 5 {FILE}@3,@9"]
    environment = seen[1]["env"]
    assert environment["P4PORT"] == "perforce.example.test:1666" and environment["P4USER"] == "reader"
    assert environment["P4CLIENT"] == "example-ws" and environment["P4CHARSET"] == "utf8"
    assert environment["P4CONFIG"] == environment["P4LOGINSSO"] == "" and environment["P4EDITOR"] == "false"


@posix_only
def test_many_files_go_through_stdin_in_batches(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(p4, "BATCH_ARGUMENTS", 2)
    executable, log = fake(tmp_path, {"files": reply(packed({"code": "stat", "rev": "1"}))})
    paths = [f"//depot/example/{name}" for name in ("a.txt", "caf\u00e9.txt", "c.txt")]
    assert len(list(P4ReadOnly(executable).files(paths))) == 2
    first, second = calls(log)[1:]
    assert first["argv"] == [*GLOBALS, "-G", "-b", "128", "-x", "-", "files"]
    assert (first["lines"], second["lines"]) == (paths[:2], paths[2:])


@posix_only
@pytest.mark.parametrize("version, supported", [
    ("Rev. P4/EXAMPLE/2016.1/1 (2016/01/01).", True), ("Rev. P4/EXAMPLE/2015.2/1 (2015/01/01).", False),
    ("something else", False)])
def test_a_client_that_cannot_disable_aliases_is_refused(tmp_path: Path, version: str, supported: bool) -> None:
    executable, log = fake(tmp_path, {"info": reply(packed({"code": "stat", "x": "y"}))}, version=version)
    if supported:
        assert P4ReadOnly(executable).info().fields == {"x": "y"}
        return
    with pytest.raises(P4Error) as caught:
        P4ReadOnly(executable).info()
    assert (caught.value.reason, caught.value.detail) == ("perforce_client_unsupported", "disable_aliases")
    assert [call["argv"] for call in calls(log)] == [["-V"]]


@posix_only
def test_format_selection_falls_back_when_the_client_ignores_marshal(tmp_path: Path) -> None:
    text = b"... userName reader\n\n"
    executable, _log = fake(tmp_path, {"info": {"marshal": reply(text), "tagged": reply(text)},
                                       "files": {"tagged": reply(stderr=f"{FILE} - no such file(s).\n")}})
    with pytest.raises(P4Error) as caught:
        P4ReadOnly(executable).info()
    assert caught.value.reason == "perforce_protocol_error"
    runner = P4ReadOnly(executable)
    assert runner.select_format() == runner.output_format == "tagged"
    assert list(runner.files([FILE])) == []
    with pytest.raises(P4Error, match="perforce_client_unsupported"):
        runner.describe([7], 5, line_counts=True)


@posix_only
def test_text_on_stderr_alone_is_not_an_empty_marshal_result(tmp_path: Path) -> None:
    executable, _log = fake(tmp_path, {"files": reply(stderr=f"{FILE} - no such file(s).\n")})
    with pytest.raises(P4Error) as caught:
        list(P4ReadOnly(executable).files([FILE]))
    assert caught.value.reason == "perforce_protocol_error"


@posix_only
@pytest.mark.parametrize("output_format, answer, seconds", [
    ("marshal", reply(packed({"code": "stat", "User": "reader", "TicketExpiration": "3600"})), 3600),
    ("marshal", reply(packed({"code": "info", "data": "User reader ticket expires in 2 hours 5 minutes.",
                              "level": 0})), 7500),
    ("tagged", reply(b"User reader ticket expires in 1 hour 0 minutes.\n"), 3600),
    ("tagged", reply(b"'login' not necessary, no password set for this user.\n"), None)])
def test_login_status(tmp_path: Path, output_format: str, answer: dict[str, Any], seconds: int | None) -> None:
    executable, log = fake(tmp_path, {"login": answer})
    assert P4ReadOnly(executable, output_format=output_format).login_status().seconds_remaining == seconds
    assert calls(log)[-1]["argv"][4:] == ["login", "-s"]


@posix_only
def test_an_unrequested_changelist_is_a_protocol_error(tmp_path: Path) -> None:
    text = b"... change 7\n... desc a\n\n... change 5\n... status submitted\n\n"
    executable, _log = fake(tmp_path, {"describe": reply(text)})
    with pytest.raises(P4Error) as caught:
        list(P4ReadOnly(executable, output_format="tagged").describe([7], 5))
    assert caught.value.reason == "perforce_protocol_error"


# -------------------------------------------------------------------------------- errors and bounds


MESSAGES = [
    ("Your session has expired, please login again.", 3, 4, "perforce_login_expired", ""),
    ("Perforce password (P4PASSWD) invalid or unset.", 3, 4, "perforce_login_expired", ""),
    ("You don't have permission for this operation.", 3, 6, "perforce_permission_denied", ""),
    ("//depot/secret-name/x - no permission for operation on file(s).", 2, 17, "perforce_permission_denied", ""),
    ("//depot/secret-name/x - protected namespace - access denied.", 2, 17, "perforce_permission_denied", ""),
    ("Request too large (over 5000); see 'p4 help maxresults'.", 3, 39, "perforce_server_limit", "MaxResults"),
    ("Too many rows scanned (over 9); see 'p4 help maxscanrows'.", 3, 39, "perforce_server_limit", "MaxScanRows"),
    ("Operation took too long (over 9 seconds); see 'p4 help maxlocktime'.", 3, 39, "perforce_server_limit",
     "MaxLockTime"),
    ("Opening too many files (over 9); see 'p4 help maxopenfiles'.", 3, 39, "perforce_server_limit", "MaxOpenFiles"),
    ("Request too large for server memory (try later?).", 3, 39, "perforce_server_limit", "MaxMemory"),
    ("TCP connect to secret-name.example.test:1666 failed.", 3, 38, "perforce_connection_failed", ""),
    ("Something about secret-name.", 3, 1, "perforce_query_failed", ""),
    ("//depot/secret-name/x - no such file(s).", 3, 17, "perforce_query_failed", ""),
]


@posix_only
@pytest.mark.parametrize("text, severity, generic, reason, detail", MESSAGES,
                         ids=[f"{index}-{item[3][9:]}" for index, item in enumerate(MESSAGES)])
def test_error_records_are_classified_without_values(tmp_path: Path, text: str, severity: int, generic: int,
                                                     reason: str, detail: str) -> None:
    executable, _log = fake(tmp_path, {"files": reply(packed(error(text, severity, generic)))})
    with pytest.raises(P4Error) as caught:
        list(P4ReadOnly(executable).files([FILE]))
    failure = caught.value
    assert (failure.reason, failure.query, failure.detail) == (reason, "files", detail)
    assert failure.__cause__ is None and failure.__context__ is None
    assert "secret-name" not in repr(vars(failure)) + str(failure) and "example" not in str(failure)


def test_the_login_message_tells_the_user_to_log_in() -> None:
    message = str(P4Error("perforce_login_expired", "files"))
    assert "saved Perforce login has expired" in message and "yourself" in message


@posix_only
@pytest.mark.parametrize("text", ["//depot/example/a.txt - no such file(s).", "a - file(s) not on client.",
                                  "File(s) not opened on this client.", "a - no file(s) at that changelist number."])
@pytest.mark.parametrize("output_format", ["marshal", "tagged"])
def test_no_matches_is_an_empty_result(tmp_path: Path, text: str, output_format: str) -> None:
    answer = {"marshal": reply(packed(error(text, 2, 17)), exit=1), "tagged": reply(stderr=text + "\n", exit=1)}
    executable, _log = fake(tmp_path, {"have": answer})
    assert list(P4ReadOnly(executable, output_format=output_format).have([FILE])) == []


@posix_only
def test_exit_status_without_a_message_is_a_failure(tmp_path: Path) -> None:
    executable, _log = fake(tmp_path, {"have": reply(exit=1), "files": reply(
        stderr="Perforce client error:\n\tConnect to server failed; check $P4PORT.\n", exit=1)})
    runner = P4ReadOnly(executable)
    with pytest.raises(P4Error, match="perforce_query_failed"):
        list(runner.have([FILE]))
    with pytest.raises(P4Error, match="perforce_connection_failed"):
        list(runner.files([FILE]))


def test_a_missing_client_is_named(tmp_path: Path) -> None:
    with pytest.raises(P4Error) as caught:
        P4ReadOnly(str(tmp_path / "absent")).info()
    assert caught.value.reason == "perforce_client_missing" and str(tmp_path) not in str(caught.value)


@posix_only
@pytest.mark.parametrize("limits, reason, detail", [
    ({"timeout_seconds": 1.0}, "perforce_command_timeout", "wall_time"),
    ({"max_records": 3}, "perforce_output_limit", "records"),
    ({"max_output_bytes": 500}, "perforce_output_limit", "output_bytes")])
def test_a_bound_kills_the_process_and_is_named(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                limits: dict[str, Any], reason: str, detail: str) -> None:
    started: list[Any] = []

    class Recorded(p4._Process):
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            super().__init__(*args, **kwargs)
            started.append(self)

    monkeypatch.setattr(p4, "_Process", Recorded)
    executable, _log = fake(tmp_path, {"files": reply(packed({"code": "stat", "rev": "1"}),
                                                      repeat=1 if "timeout_seconds" in limits else 50, sleep=60)})
    observed: list[p4.P4Observation] = []
    runner = P4ReadOnly(executable, limits=P4Limits(**limits), observer=observed.append)
    with pytest.raises(P4Error) as caught:
        list(runner.files([FILE]))
    assert (caught.value.reason, caught.value.detail) == (reason, detail)
    assert started[-1]._popen.returncode == -9
    assert [item.outcome for item in observed] == ["ok", reason]


@posix_only
def test_the_observer_sees_counts_only(tmp_path: Path) -> None:
    data = packed({"code": "stat", "depotFile": FILE}, {"code": "stat", "depotFile": FILE})
    executable, _log = fake(tmp_path, {"files": reply(data)})
    observed: list[p4.P4Observation] = []
    runner = P4ReadOnly(executable, observer=observed.append)
    assert len(list(runner.files([FILE]))) == 2
    partial = runner.files([FILE])
    next(partial)
    partial.close()
    assert [(item.kind, item.records, item.outcome) for item in observed] == [
        ("client_version", 1, "ok"), ("files", 2, "ok"), ("files", 1, "cancelled")]
    assert observed[1].bytes == len(data) and FILE not in repr(observed)
