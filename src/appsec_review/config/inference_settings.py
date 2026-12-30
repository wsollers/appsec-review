"""Repository-wide settings of the shared inference layer."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from functools import lru_cache
import json
from pathlib import Path
from typing import Any

from appsec_review.machine_faults import raise_machine_fault

#: Models that get a request another Copilot model refused, in this order.
DEFAULT_REFUSAL_FALLBACK_MODELS: tuple[str, ...] = (
    "gemini-4-neon",
    "gemini-helium",
    "gemini-4-hydrogen",
    "claude-opus-5.5",
)
INFERENCE_KEYS = frozenset({"refusal_fallback_models", "continue_copilot_sessions", "provider_wait_seconds"})
_MAX_MODELS = 16


@dataclass(frozen=True, slots=True)
class InferenceSettings:
    """``[inference]``: an empty ``refusal_fallback_models`` switches the refusal fallback off.

    ``provider_wait_seconds``: how long a job waits for a model provider that is down before it stops. It and
    ``continue_copilot_sessions`` are written out only when they are not the default, so that the resolved
    configuration of a run from before these settings stays the same.
    """

    refusal_fallback_models: tuple[str, ...] = DEFAULT_REFUSAL_FALLBACK_MODELS
    continue_copilot_sessions: bool = True
    provider_wait_seconds: int = 600

    def view(self) -> dict[str, Any]:
        view: dict[str, Any] = {"refusal_fallback_models": list(self.refusal_fallback_models)}
        if not self.continue_copilot_sessions:
            view["continue_copilot_sessions"] = False
        if self.provider_wait_seconds != InferenceSettings().provider_wait_seconds:
            view["provider_wait_seconds"] = self.provider_wait_seconds
        return view


def valid_model_list(value: Any) -> bool:
    return (isinstance(value, (list, tuple)) and len(value) <= _MAX_MODELS
            and all(isinstance(item, str) and item and item == item.strip() for item in value)
            and len({item.lower() for item in value}) == len(value))


def parse_inference_settings(raw: Any) -> InferenceSettings:
    if raw is None:
        return InferenceSettings()
    if not isinstance(raw, Mapping):
        raise ValueError("[inference] must be a TOML table")
    unknown = sorted(set(raw) - INFERENCE_KEYS)
    if unknown:
        raise ValueError(f"unknown [inference] field(s): {', '.join(unknown)}")
    models = raw.get("refusal_fallback_models", DEFAULT_REFUSAL_FALLBACK_MODELS)
    if not valid_model_list(models):
        raise ValueError(
            "inference.refusal_fallback_models must be a list of at most "
            f"{_MAX_MODELS} different model names; an empty list switches the fallback off")
    continued = raw.get("continue_copilot_sessions", True)
    if type(continued) is not bool:
        raise ValueError("inference.continue_copilot_sessions must be true or false")
    wait = raw.get("provider_wait_seconds", InferenceSettings().provider_wait_seconds)
    if type(wait) is not int or not 1 <= wait <= 3_600:
        raise ValueError("inference.provider_wait_seconds must be an integer in 1..3600")
    return InferenceSettings(tuple(models), continued, wait)


@lru_cache(maxsize=16)
def _section(path: str, _mtime_ns: int, _size: int) -> Mapping[str, Any]:
    document = json.loads(Path(path).read_text(encoding="utf-8"))
    section = document.get("inference") if isinstance(document, Mapping) else None
    return section if isinstance(section, Mapping) else {}


def run_inference_setting(run_root: Path | None, name: str) -> Any:
    """This ``[inference]`` setting for the active attempt, or None for the default.

    An attempt that was admitted with settings adopted at a restart uses only those; otherwise the run's original
    configuration counts.
    """
    if run_root is None:
        return None
    from appsec_review.runtime.configuration import attempt_configuration_revision

    revision = attempt_configuration_revision(run_root)
    if revision is not None:
        adopted = revision.get("inference")
        return adopted.get(name) if isinstance(adopted, Mapping) else None
    for document in ("resolved-configuration.json", "resolved.json"):
        path = Path(run_root) / "data" / "configuration" / document
        try:
            status = path.stat()
            section = _section(str(path), status.st_mtime_ns, status.st_size)
        except (OSError, ValueError) as exc:
            raise_machine_fault(exc)  # The default would replace what the run was started with.
            continue
        if name in section:
            return section[name]
    return None
