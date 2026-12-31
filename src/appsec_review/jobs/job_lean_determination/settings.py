"""Settings of ``job_lean_determination``.

The Lean image, its limits and the earlier rounds are settings of ``job_lean_model_generation``. They
are read from there, because compiled models are only usable under the same Lean options.
"""
from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import asdict, dataclass
import hashlib
from pathlib import Path
from types import MappingProxyType
from typing import Any

from appsec_review.lean.contracts import LeanModelProfile, LeanRetrySettings, _bool, _pos_int
from appsec_review.lean.determination import counterexample
from appsec_review.lean.determination.counterexample import Budget
from appsec_review.lean.map_lemmas import map_lemmas_digest
from appsec_review.lean.map_lemmas.shapes import shapes_digest
from appsec_review.lean.proof_library import proof_library_digest
from appsec_review.storage.atomic import canonical_json_sha256

JOB_ID = "job_lean_determination"
#: Raise this when the job starts to search differently, so that earlier failed searches are repeated.
_SEARCH_VERSION = 3


@dataclass(frozen=True, slots=True)
class DeterminationSettings:
    """``workers`` proof searches run side by side. The host limits how many Lean containers they get.

    A proof is made of lemmas about one function after another. ``tries_per_function`` limits the refused
    answers for each of them, ``proof_seconds`` the search for one proof, and ``retry.max_attempts`` the
    calls for one question. ``rounds``, ``cases``, ``seed`` and ``edits`` limit the search for a
    counterexample. A claim that is not reached within ``total_seconds`` stays undecided.
    """

    enabled: bool = False
    workers: int = 2
    tries_per_function: int = 8
    proof_seconds: int = 7_200
    rounds: int = 3
    cases: int = 300
    seed: int = 1
    edits: int = 12
    total_seconds: int = 14_400
    models: Mapping[str, LeanModelProfile] = MappingProxyType({"default": LeanModelProfile()})
    retry: LeanRetrySettings = LeanRetrySettings()

    @classmethod
    def from_mapping(cls, raw: Mapping[str, Any]) -> DeterminationSettings:
        unknown = set(raw) - set(cls.__dataclass_fields__)
        if unknown:
            raise ValueError(f"jobs.{JOB_ID}.settings has unknown keys: {', '.join(sorted(unknown))}")
        try:
            return cls._read(raw)
        except ValueError as error:
            raise ValueError(f"jobs.{JOB_ID}.settings: {error}") from error

    @classmethod
    def _read(cls, raw: Mapping[str, Any]) -> DeterminationSettings:
        def number(name: str, minimum: int, maximum: int) -> int:
            return _pos_int(raw.get(name, defaults[name]), name, minimum=minimum, maximum=maximum)

        defaults = {name: field.default for name, field in cls.__dataclass_fields__.items()}
        models = raw.get("models", {"default": {}})
        if not isinstance(models, Mapping) or set(models) != {"default"}:
            raise ValueError("models must be a table with exactly 'default'")
        return cls(
            enabled=_bool(raw.get("enabled", False), "enabled"),
            workers=number("workers", 1, 8),
            tries_per_function=number("tries_per_function", 1, 32),
            proof_seconds=number("proof_seconds", 60, 86_400),
            rounds=number("rounds", 1, 16),
            cases=number("cases", 10, 5_000),
            seed=number("seed", 0, 2**31 - 1),
            edits=number("edits", 1, 64),
            total_seconds=number("total_seconds", 60, 86_400),
            models=MappingProxyType({
                "default": LeanModelProfile.from_mapping(models["default"], field="models.default")}),
            retry=LeanRetrySettings.from_mapping(raw.get("retry")),
        )

    @property
    def model(self) -> LeanModelProfile:
        return self.models["default"]

    @property
    def budget(self) -> Budget:
        return Budget(rounds=self.rounds, cases=self.cases, seed=self.seed, edits=self.edits)

    def search_sha256(self, guidance_sha256: str, fixed_text_sha256: str, fallback_models: Sequence[str] = ()) -> str:
        """Everything that decides what a search may find. An earlier failure counts only while it is equal.

        ``fallback_models`` may have written some of the proofs that failed.
        """
        return canonical_json_sha256({
            "version": _SEARCH_VERSION, "guidance": guidance_sha256, "fixed_text": fixed_text_sha256,
            "inputs": hashlib.sha256(Path(counterexample.__file__).read_bytes()).hexdigest(),
            "lemmas": [proof_library_digest(), map_lemmas_digest(), shapes_digest()],
            "tries": self.tries_per_function, "seconds": self.proof_seconds,
            "model": asdict(self.model), "counterexample": asdict(self.budget),
            **({"fallback_models": list(fallback_models)} if fallback_models else {})})
