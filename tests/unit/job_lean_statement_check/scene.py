"""A small target with real source lines, and a checking agent whose replies are made up."""
from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import fields, replace
import json
from pathlib import Path
import re
import threading
from types import SimpleNamespace
from typing import Any

from appsec_review.inference import ModelRequest, ModelResult
from appsec_review.jobs.job_lean_statement_check import failure_classes
from appsec_review.jobs.job_lean_statement_check.asking import ANSWER_SCHEMA, Checker
from appsec_review.jobs.job_lean_statement_check.settings import StatementCheckSettings
from appsec_review.jobs.job_lean_statement_check.sources import Code, SourceFiles
from appsec_review.lean.determination.claims import Claim
from appsec_review.lean.determination.identity import SourceLocation, lines_sha256
from appsec_review.lean.determination.inventory import FunctionFingerprint
from tests.unit.lean_determination.examples import PATH, ROOT, Target, buffered, claim, function, shared
from tests.unit.lean_determination.scenes import Scene

SOURCE = """\
#include <cstdint>
constexpr int kHeader = 2;
int read_u16(const uint8_t *buffer) {
    return buffer[0] | buffer[1] << 8;
}
int parse(const uint8_t *buffer, size_t length) {
    return length < 1 ? 0 : read_u16(buffer);
}
int serve(const uint8_t *packet, size_t size) {
    return parse(packet, size);
}
int unrelated() {
    return 7;
}
"""
PLACES = {"read_u16": (3, 5, ()), "parse": (6, 8, ("read_u16",)), "serve": (9, 11, ("parse",)),
          "unrelated": (12, 14, ())}
BUFFER_SOURCE = SOURCE + """\
namespace net {
Buffer::Buffer() : count(0) {}
void Buffer::add() { if (count < 4) ++count; }
Buffer::~Buffer() { count = 0; }
void Buffer::drop() { --count; }
}
void fill(net::Buffer &buffer) { buffer.add(); }
"""
BUFFER_PLACES = {"buffer_new": (16, "net::Buffer::Buffer", ()), "buffer_add": (17, "net::Buffer::add", ()),
                 "buffer_free": (18, "net::Buffer::~Buffer", ()), "buffer_drop": (19, "net::Buffer::drop", ()),
                 "fill": (21, "fill", ("buffer_add",))}


def target(called: tuple[str, ...] = (), text: str | None = None) -> Target:
    """``called`` names what the network calls. Without it nothing is known to call ``parse``."""
    content = (text or SOURCE).encode()
    return Target(called=called, functions=tuple(
        function(name, first, name, callees, end_line=last, source_text_sha256=lines_sha256(content, first, last))
        for name, (first, last, callees) in PLACES.items()))


def buffer_target(**settings: Any) -> Target:
    """``parse`` relies on what the class ``net::Buffer`` keeps true. ``drop`` is a member nobody listed."""
    return buffered(*_with_buffer(), **{"called": (), **settings})


def shared_target() -> Target:
    """The same with the class in a second contract, ``buffers``, which is ``beside[0]``."""
    return shared(*_with_buffer(), packet={"called": ()})


def _with_buffer() -> tuple[FunctionFingerprint, ...]:
    content = BUFFER_SOURCE.encode()
    return (*target().functions, *(
        function(name, line, name, callees, end_line=line, qualified_name=qualified,
                 source_text_sha256=lines_sha256(content, line, line))
        for name, (line, qualified, callees) in BUFFER_PLACES.items()))


def functions_in(text: str, calls: Mapping[str, tuple[str, ...]]) -> tuple[FunctionFingerprint, ...]:
    """The functions of ``text`` that ``calls`` names, each with the ones it calls.

    A name such as ``net::Buffer::add`` is called by its last part. Each definition is on one line, or
    ends at the next line that is only a closing brace.
    """
    lines, found = text.splitlines(), []
    for qualified, callees in calls.items():
        name = qualified.rsplit("::", 1)[-1]
        first = next(number for number, line in enumerate(lines, 1)
                     if re.match(rf"[^\s#(][^(]*\b{name}\(", line) and "{" in line)
        last = first if "}" in lines[first - 1] else lines.index("}", first) + 1
        found.append(function(name, first, name, callees, end_line=last, qualified_name=qualified,
                              source_text_sha256=lines_sha256(text.encode(), first, last)))
    return tuple(found)


def write_source(root: Path, text: str | None = SOURCE) -> Path:
    (root / PATH).parent.mkdir(parents=True, exist_ok=True)
    if text is not None:
        (root / PATH).write_text(text)
    return root


def code(root: Path, *, text: str = SOURCE, limit: int = 60_000, called: tuple[str, ...] = ()) -> Code:
    return code_of(target(called), root, text, limit)


def code_of(scene: Target | Scene, root: Path, text: str = BUFFER_SOURCE, limit: int = 60_000) -> Code:
    return Code(scene.contract, scene.manifest, scene.graph, SourceFiles(write_source(root, text)), limit)


def finding(number: int = 1, **changes: Any) -> Claim:
    return claim(target(), claim_id=f"FINDING-{number}", source_finding_id=f"UPSTREAM-{number}",
                 locations=(SourceLocation(PATH, 7, 7),), **changes)


def checker(**settings: Any) -> Checker:
    return Checker.configured(StatementCheckSettings.from_mapping(settings), ROOT)


def failure_reader() -> Checker:
    """The agent that names the failures in a finding."""
    return failure_classes.configured(StatementCheckSettings.from_mapping({}), ROOT)


def configuration() -> Any:
    """What the command reads its settings from."""
    return SimpleNamespace(job=lambda _: SimpleNamespace(typed_settings=StatementCheckSettings.from_mapping({})))


def reply(document: Mapping[str, Any]) -> ModelResult:
    empty = dict.fromkeys(row.name for row in fields(ModelResult))
    return ModelResult(**{**empty, "proposal": dict(document), "raw_response": json.dumps(document),
                          "input_tokens": 100, "output_tokens": 10})


def says(answer: str = "yes", reason: str = "src/packet.cpp:7 shows it.", passes_on: str | None = "no") -> ModelResult:
    """``passes_on`` only counts where a question also asks what the direct callers hand on."""
    more = {} if passes_on is None else {"passes_on": passes_on}
    return reply({"schema": ANSWER_SCHEMA, "reason": reason, "answer": answer, **more})


def names(*classes: str, reason: str = "The text says so.") -> ModelResult:
    """The kinds of failure that a finding reports."""
    return reply({"schema": "appsec-review/failure-classes-answer/1", "reason": reason,
                  "failure_classes": list(classes)})


class Model:
    """Answers each question with what ``choose`` returns for the request, and remembers the requests.

    ``about`` is the part of a request that ``choose`` gets, or None for all of it.
    """

    def __init__(self, choose: Callable[[Mapping[str, Any]], ModelResult | Exception],
                 about: str | None = "check") -> None:
        self._choose, self._about, self._lock = choose, about, threading.Lock()
        self.requests: list[ModelRequest] = []

    def __call__(self, request: ModelRequest, *, timeout_seconds: int) -> ModelResult:
        with self._lock:
            self.requests.append(request)
            said = self._choose(request.summary if self._about is None else request.summary[self._about])
        if isinstance(said, Exception):
            raise said
        return said


def another_model(agent_of: Checker) -> Checker:
    return replace(agent_of, agent=replace(agent_of.agent, model="another-model"))
