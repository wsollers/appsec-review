"""Continue a model conversation in its own Copilot session, so that the provider reads it from its prompt cache.

Every request states its whole conversation, and that is what is recorded and keyed. A new session for each of them
gives the provider a new beginning each time, so it caches the conversation again instead of reading it. Here the
next turn reopens the session of the turn before and sends only what changed in the request.

Between two turns nothing stays open or on disk: a checkpoint holds the closed session's history file in memory.
A checkpoint never changes. If a request does not certainly follow from one, it is sent whole in a new session.
"""
from __future__ import annotations

from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, replace
import json
from pathlib import Path
import re
from typing import Any

from .errors import ProviderError
from .request import ReviewModelRequest

_KEPT = 2  # the last turn, and the one before it for when the last answer is rejected
_MAX_HISTORY_BYTES = 32 * 1024 * 1024
#: The part of the prompt limit up to which a session is continued. The runtime starts to summarize a session at
#: 80% and removes its oldest messages at the limit; a whole text in a new session does neither.
_CONTINUE_UP_TO = 0.75

#: What may differ between two turns of one conversation. Any other difference is another task.
_CHANGING = (
    ("response_schema",), ("response_contract",), ("capability_artifact_card",), ("repair",),
    ("task_input", "turn_protocol"), ("task_input", "protocol"), ("task_input", "remaining_budget"),
    ("task_input", "contract"), ("task_input", "review_stage"), ("task_input", "capability_limits", "max_turns"),
)
#: The answer a turn asks for. Another one replaces it as a whole, not field by field.
_WHOLE = ("task_input", "contract")

# The OWASP assessor numbers the turn and the try in the cell's name.
_NUMBERED_CELL = re.compile(r"(owasp:.+):\d+:\d+((?::part[^:]+)?(?::rescue)?)")

UPDATE_NOTE = (
    "This continues the request above, which still applies in full as it stood after the last message, with only "
    "these changes: a value under 'set' replaces or adds the value at that JSON Pointer, the values at the pointers "
    "under 'remove' no longer apply, and the entries under 'append_to_transcript' come after the last entry of "
    "'transcript'. Answer the request as it now stands."
)


class HistoryCut(ProviderError):
    """The model answered, but the runtime had taken a part of the request out of the session before."""

    def __init__(self) -> None:
        super().__init__("Copilot runtime shortened the request", retryable=True, code="network")


class SessionNotContinued(ProviderError):
    """The runtime did not reopen the session of the turn before. Nothing was sent."""

    def __init__(self) -> None:
        super().__init__("Copilot session could not be continued", retryable=True, code="network")


def _text(value: Any) -> str:
    return json.dumps(value, separators=(",", ":"), sort_keys=True)


@dataclass(frozen=True, slots=True)
class Continuation:
    """A session to reopen, and the one message to send in it."""

    session_id: str
    history: bytes
    text: str

    def restore(self, config_directory: str | Path) -> None:
        path = history_path(config_directory, self.session_id)
        path.parent.mkdir(parents=True, mode=0o700)
        path.write_bytes(self.history)


@dataclass(frozen=True, slots=True)
class Turn:
    """One request on its way, and after a usable answer the closed session that holds both."""

    identity: tuple[str, ...]
    prompt: Mapping[str, Any]
    continuation: Continuation | None = None
    session_id: str = ""
    history: bytes = b""
    context_tokens: int = 0
    token_limit: int | None = None

    def answered(self, config_directory: str | Path, *, session_id: str, message_id: Any,
                 context_tokens: int | None, token_limit: int | None = None) -> Turn:
        """This turn with the history of its closed session, or without one if that is not certainly whole.

        `context_tokens` is the size of the session with the answer, and `token_limit` the limit the runtime applies.
        """
        if "repair" in self.prompt or not context_tokens or not isinstance(message_id, str) or not message_id:
            return self  # after a repair, the next turn must not see the rejected answer again
        path = history_path(config_directory, session_id)
        try:
            if path.stat().st_size > _MAX_HISTORY_BYTES:
                return self
            history = path.read_bytes()
        except OSError:
            return self
        if not history.endswith(b"\n") or json.dumps(message_id).encode() not in history:
            return self
        return replace(self, session_id=session_id, history=history, context_tokens=context_tokens,
                       token_limit=token_limit)


class Conversation:
    """The last turns of one bounded conversation. It belongs to one `Execution` and is never shared."""

    def __init__(self) -> None:
        self._turns: list[Turn] = []

    def next_turn(self, request: ReviewModelRequest, prompt_text: str, *, max_input_tokens: int,
                  resume: bool = True) -> Turn | None:
        """The turn for this request. Its `continuation` is None when the whole text must be sent."""
        try:
            prompt = json.loads(prompt_text)
        except ValueError:
            return None
        if not isinstance(prompt, dict) or not isinstance(prompt.get("transcript"), list):
            return None
        identity = (request.provider, request.model, request.reasoning,
                    _NUMBERED_CELL.sub(r"\1\2", request.cell_id))
        for before in reversed(self._turns if resume else ()):
            update = _update(before.prompt, prompt) if before.history and before.identity == identity else None
            if update is None:
                continue
            text = _text(update)
            limit = min(max_input_tokens, before.token_limit or max_input_tokens)
            # Two bytes for a token is a careful estimate of a message that nobody has counted yet.
            if before.context_tokens + len(text.encode("utf-8")) // 2 <= limit * _CONTINUE_UP_TO:
                return Turn(identity, prompt, Continuation(before.session_id, before.history, text))
        return Turn(identity, prompt)

    def record(self, turn: Turn) -> None:
        """Keep an answered turn. An earlier answer to the same transcript was rejected, so it goes."""
        length = len(turn.prompt["transcript"])
        earlier = [item for item in self._turns if len(item.prompt["transcript"]) < length]
        self._turns = [*earlier, *([turn] if turn.history else [])][-_KEPT:]

    def clear(self) -> None:
        self._turns = []


def history_path(config_directory: str | Path, session_id: str) -> Path:
    return Path(config_directory) / "session-state" / session_id / "events.jsonl"


def _update(old: Mapping[str, Any], new: Mapping[str, Any]) -> dict[str, Any] | None:
    """The message that turns the old request into exactly the new one, or None if this is not its next turn."""
    entries, before = new["transcript"], old["transcript"]
    if _text(entries[:len(before)]) != _text(before) or (len(entries) == len(before) and "repair" not in new):
        return None
    changed: dict[str, Any] = {}
    removed: list[str] = []
    for path in _differences({**old, "transcript": None}, {**new, "transcript": None}):
        if not any(path[:len(allowed)] == allowed for allowed in _CHANGING):
            return None
        pointer = "".join("/" + part.replace("~", "~0").replace("/", "~1") for part in path)
        value: Any = new
        for part in path:
            if part not in value:
                removed.append(pointer)
                break
            value = value[part]
        else:
            changed[pointer] = value
    update: dict[str, Any] = {"conversation_update": UPDATE_NOTE}
    if changed:
        update["set"] = changed
    if removed:
        update["remove"] = removed
    if len(entries) > len(before):
        update["append_to_transcript"] = entries[len(before):]
    return update if _text(apply_update(old, update)) == _text(new) else None


def _differences(old: Any, new: Any, path: tuple[str, ...] = ()) -> Iterator[tuple[str, ...]]:
    if isinstance(old, Mapping) and isinstance(new, Mapping) and path != _WHOLE:
        for key in sorted(old.keys() | new.keys()):
            if key in old and key in new:
                yield from _differences(old[key], new[key], (*path, key))
            else:
                yield (*path, key)
    elif _text(old) != _text(new):
        yield path


def apply_update(prompt: Mapping[str, Any], update: Mapping[str, Any]) -> dict[str, Any]:
    """The request that stands after this message, read the way its note says."""
    result: dict[str, Any] = json.loads(json.dumps(prompt))

    def parent(pointer: str) -> tuple[dict[str, Any], str]:
        *parts, last = (part.replace("~1", "/").replace("~0", "~") for part in pointer.split("/")[1:])
        value = result
        for part in parts:
            value = value[part]
        return value, last

    for pointer, item in update.get("set", {}).items():
        owner, name = parent(pointer)
        owner[name] = item
    for pointer in update.get("remove", ()):
        owner, name = parent(pointer)
        del owner[name]
    result["transcript"] = [*result["transcript"], *update.get("append_to_transcript", ())]
    return result


_CURRENT: ContextVar[Conversation | None] = ContextVar("appsec_model_conversation", default=None)


@contextmanager
def conversation_scope(conversation: Conversation | None) -> Iterator[None]:
    """Name the conversation that a request sent in this scope belongs to; without one it is sent whole."""
    token = _CURRENT.set(conversation)
    try:
        yield
    finally:
        _CURRENT.reset(token)


def current_conversation() -> Conversation | None:
    return _CURRENT.get()
