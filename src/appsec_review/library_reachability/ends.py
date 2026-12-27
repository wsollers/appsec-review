"""Does untrusted input get to the start of a path? One question behind one function.

The facts used here are the security tags of the run. The shared reachability core is meant to answer the same
question later; it replaces ``attacker_input`` and nothing else.

A path that doesn't pass a function which receives input proves nothing: such functions often return the data to
their caller. So the answer is ``shown`` or ``not_shown``, never "no".
"""
from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
import re

REMOTE = frozenset("surface:entry:" + item for item in ("remote-input", "http-public", "cloud-public", "mobile-deeplink", "http-internal",
                                                      "rpc", "message-consumer"))
LOCAL = frozenset("surface:entry:" + item for item in ("file-input", "local-ipc", "cli", "env-config", "ci-untrusted"))
SHOWN, NOT_SHOWN = "shown", "not_shown"


@dataclass(frozen=True, slots=True)
class Entry:
    """A function that receives data from outside, as an earlier job recorded it."""
    path: str
    line: int
    tag: str
    name: str = ""


@dataclass(slots=True)
class InputAnswer:
    verdict: str = NOT_SHOWN
    reason: str = ""
    entries: list[dict] = field(default_factory=list)
    nodes: list[tuple[int, int]] = field(default_factory=list)
    returned_to: list[dict] = field(default_factory=list)
    local: list[dict] = field(default_factory=list)


def attacker_input(entry_nodes: Mapping[tuple[int, int], Sequence[str]], entry_callers: Mapping[tuple[int, int], Sequence[str]],
                   reached: Iterable[tuple[int, int]], name: Mapping | object) -> InputAnswer:
    """``reached`` holds every function that can lead to the vulnerable one; ``name`` turns a node into text."""
    answer = InputAnswer()
    known = reached if hasattr(reached, "__contains__") else set(reached)
    for node, tags in sorted(entry_nodes.items()):
        if node not in known:
            continue
        row = {"function": name(node), "tags": sorted(tags)}
        if REMOTE.intersection(tags):
            answer.entries.append(row)
            answer.nodes.append(node)
        else:
            answer.local.append(row)
    answer.returned_to = [{"function": name(node), "reads_through": sorted(names)}
                          for node, names in sorted(entry_callers.items()) if node in known and node not in entry_nodes]
    if answer.entries:
        answer.verdict = SHOWN
        answer.reason = "a function that receives remote input is on a call path to it; the data itself was not followed"
    elif answer.returned_to:
        answer.reason = "a function on the path calls one that reads remote input, which may be handed on; not proven"
    elif answer.local:
        answer.reason = "the path passes a function that reads a file, the command line or the environment; who controls it isn't known"
    else:
        answer.reason = "no recorded input function is on the path; that doesn't show that input can't arrive"
    return answer


_ROLES = (("test", re.compile(r"(?i)(?:^|[^a-z])(?:unit|smoke)?tests?(?:[^a-z]|$)|gtest|benchmark")),
          ("server", re.compile(r"(?i)server|dedicated|backend|matchmak")),
          ("tool", re.compile(r"(?i)editor|tool|cook|convert|compil|builder|import(?:er)?(?:[^a-z]|$)|crashreport|launcher|install")),
          ("client", re.compile(r"(?i)client|game|shipping")))


def role_of(name: str, delivery: str = "", tests: Iterable[str] = ()) -> tuple[str, str]:
    """Shipped client, server, tool or test, from what the run knows. The reason goes into the record."""
    if name in set(tests):
        return "test", "built as a test"
    for role, pattern in _ROLES:
        if pattern.search(name):
            return role, "file name"
    return "unknown", f"delivery status is {delivery}" if delivery else "neither the name nor the run tells"
