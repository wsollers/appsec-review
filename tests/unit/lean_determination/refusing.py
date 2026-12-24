"""Copilot models of which some refuse every question, for the jobs that ask one."""
from __future__ import annotations

from collections.abc import Callable, Collection
from dataclasses import replace
import threading
from typing import Any

from appsec_review.inference import ModelRequest, ModelResult
from appsec_review.inference.errors import ProviderError

ORDER = ("gemini-4-neon", "gemini-helium", "gemini-4-hydrogen", "claude-opus-5.5")
OPUS = {"provider": "copilot-sdk", "model": "claude-opus-5.6", "reasoning": "high"}
SETTINGS: dict[str, Any] = {"models": {"default": OPUS}}


class Models:
    """The models in ``refuses`` refuse, every other one gives ``answer``, which can also be an exception."""

    def __init__(self, answer: Callable[[], ModelResult | Exception], refuses: Collection[str] = ()) -> None:
        self._answer, self._refuses, self._lock = answer, refuses, threading.Lock()
        self.requests: list[ModelRequest] = []

    @property
    def asked(self) -> list[str]:
        return [request.model for request in self.requests]

    def __call__(self, request: ModelRequest, *, timeout_seconds: int) -> ModelResult:
        with self._lock:
            self.requests.append(request)
            said = self._answer()
        if request.model in self._refuses:
            raise ProviderError("The model returned no content because the response was blocked by content filtering.",
                                retryable=False, code="content_filter")
        if isinstance(said, Exception):
            raise said
        return replace(said, served_model=request.model, served_provider=request.provider)
