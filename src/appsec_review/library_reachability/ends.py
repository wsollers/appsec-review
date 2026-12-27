"""Does untrusted input get to the start of a path? One question behind one function.

The facts used here are the security tags of the run. The shared reachability core is meant to answer the same
question later; it replaces ``attacker_input`` and nothing else.

A path that doesn't pass a function which receives input proves nothing: such functions often return the data to
their caller. So the answer is ``shown``, ``trusted`` or ``not_shown``, never "no".

``declared:<sender>`` marks a function that the operator listed (``config/declared_entry_points.py``),
``declared:possible:<sender>`` one that may be meant or may read outside data.
"""
from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
import re

REMOTE = frozenset("surface:entry:" + item for item in ("remote-input", "http-public", "cloud-public", "mobile-deeplink", "http-internal",
                                                      "rpc", "message-consumer"))
LOCAL = frozenset("surface:entry:" + item for item in ("file-input", "local-ipc", "cli", "env-config", "ci-untrusted"))
DECLARED, POSSIBLE, LOCAL_USER = "declared:", "declared:possible:", "declared:local_user"
SHOWN, TRUSTED_INPUT, NOT_SHOWN = "shown", "trusted", "not_shown"


@dataclass(frozen=True, slots=True)
class Entry:
    """A function that receives data from outside, as an earlier job recorded it."""
    path: str
    line: int
    tag: str
    name: str = ""
    binary: str = ""  # with ``rva``: the function in this binary; then path and line only say what it was found by
    rva: int = 0


def is_remote(tags: Iterable[str]) -> bool:
    """Whether somebody outside the program certainly controls what the function receives."""
    return any(tag in REMOTE or tag.startswith(DECLARED) and tag != LOCAL_USER and not tag.startswith(POSSIBLE) for tag in tags)


@dataclass(slots=True)
class InputAnswer:
    verdict: str = NOT_SHOWN
    reason: str = ""
    entries: list[dict] = field(default_factory=list)
    nodes: list[tuple[int, int]] = field(default_factory=list)
    returned_to: list[dict] = field(default_factory=list)
    local: list[dict] = field(default_factory=list)
    possible: list[dict] = field(default_factory=list)


def attacker_input(entry_nodes: Mapping[tuple[int, int], Sequence[str]], entry_callers: Mapping[tuple[int, int], Sequence[str]],
                   reached: Iterable[tuple[int, int]], name: Callable[[tuple[int, int]], str],
                   sure: Callable[[tuple[int, int]], bool] = lambda _node: True) -> InputAnswer:
    """``reached`` holds every function that can lead to the vulnerable one; ``name`` turns a node into text.

    ``sure`` tells whether the way from a node rests on real calls only. Guessed calls never show that input arrives.
    """
    answer = InputAnswer()
    known = reached if hasattr(reached, "__contains__") else set(reached)
    for node, tags in sorted(entry_nodes.items()):
        if node not in known:
            continue
        row = {"function": name(node), "tags": sorted(tags)}
        if is_remote(tags) and sure(node):
            answer.entries.append(row)
            answer.nodes.append(node)
        elif is_remote(tags) or any(tag.startswith(POSSIBLE) for tag in tags) or LOCAL_USER in tags and not sure(node):
            answer.possible.append(row)
        else:
            answer.local.append(row)
    answer.returned_to = [{"function": name(node), "reads_through": sorted(names)}
                          for node, names in sorted(entry_callers.items()) if node in known and node not in entry_nodes]
    if answer.entries:
        answer.verdict = SHOWN
        answer.reason = "a function that receives remote input is on a call path to it; the data itself was not followed"
    elif answer.returned_to:
        answer.reason = "a function on the path calls one that reads remote input, which may be handed on; not proven"
    elif answer.possible:
        answer.reason = "a function that may receive outside data may lead to it: the call or the kind of input isn't certain"
    elif any(LOCAL_USER in row["tags"] for row in answer.local):
        answer.verdict = TRUSTED_INPUT
        answer.reason = ("a function that receives input of the local user is on a call path to it, and no recorded remote input function; "
                         "the list of input functions may be incomplete")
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
