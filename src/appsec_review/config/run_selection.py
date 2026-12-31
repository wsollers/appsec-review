"""Per-run runtime profile, capacity overlay and compiler target selection from launch tags.

The code location loads one base configuration from its environment (``APPSEC_REVIEW_PROFILE`` and
``APPSEC_REVIEW_CONFIG_OVERLAY``). A run launched with ``appsec/profile`` and/or ``appsec/overlay`` tags
resolves its own configuration from the same base file instead. ``appsec/compiler_target`` chooses
the native debug-symbol lane independently; a run without selection tags keeps the base.

What a per-run selection may not change, and is therefore refused rather than ignored:

- the provider family (``dev``/``prod`` use the Claude image, ``copilot-*`` the Copilot image and login);
- anything under native execution, whose operator contract pins one configuration and resource budget;
- the overlay location: it must be a file under ``<repository>/test/acceptance``.

The profile allowlist and the overlay capacity-key allowlist are enforced by ``load_config`` itself.
"""
from __future__ import annotations

from dataclasses import replace
from pathlib import Path
import threading
from typing import Any, Mapping

from .loader import AppConfig, PROFILES, load_config
from .compiler_target import COMPILER_TARGET_TAG, compiler_target
from .collection import COLLECTION_GRAPH, publication_prefix

PROFILE_TAG = "appsec/profile"
OVERLAY_TAG = "appsec/overlay"
NO_BUILD_TAG = "appsec/no_build"
CBMC_TAG = "appsec/cbmc"
ESBMC_TAG = "appsec/esbmc"
NO_OVERLAY = "none"


def _no_build_from_tags(tags: Mapping[str, str]) -> bool:
    if NO_BUILD_TAG not in tags:
        return False
    raw = str(tags[NO_BUILD_TAG]).strip().lower()
    if raw in {"true", "1"}:
        return True
    if raw in {"false", "0", ""}:
        return False
    raise ValueError(f"{NO_BUILD_TAG} must be 'true' or 'false': {tags[NO_BUILD_TAG]!r}")


def _switch_from_tags(tags: Mapping[str, str], tag: str) -> bool | None:
    if tag not in tags:
        return None
    raw = str(tags[tag]).strip().lower()
    if raw == "":
        return None
    if raw in {"true", "1"}:
        return True
    if raw in {"false", "0"}:
        return False
    raise ValueError(f"{tag} must be 'true' or 'false': {tags[tag]!r}")


SELECTION_SOURCE = "run_tags"
ACCEPTANCE_DIRECTORY = ("test", "acceptance")
_CACHE_LIMIT = 8


def provider_family(profile: str) -> str:
    """``copilot`` for the Copilot SDK profiles, ``claude`` otherwise; fixed per container image."""
    return "copilot" if profile.startswith("copilot-") else "claude"


def _overlay_path(base: AppConfig, value: str) -> Path | None:
    if value == NO_OVERLAY:
        return None
    acceptance = base.runtime.repository_root.joinpath(*ACCEPTANCE_DIRECTORY).resolve()
    candidate = Path(value)
    if not candidate.is_absolute():
        raise ValueError(f"{OVERLAY_TAG} must be an absolute path under {acceptance} or {NO_OVERLAY!r}: {value!r}")
    try:
        resolved = candidate.resolve(strict=True)
    except OSError as error:
        raise ValueError(f"{OVERLAY_TAG} names no readable file: {value!r}") from error
    if not resolved.is_file() or not resolved.is_relative_to(acceptance):
        raise ValueError(f"{OVERLAY_TAG} must be a file under {acceptance}: {value!r}")
    return resolved


def _base_overlay(base: AppConfig) -> Path | None:
    return base.overlay_path.resolve() if base.overlay_path is not None else None


def requested_selection(base: AppConfig, tags: Mapping[str, str]) -> tuple[str, Path | None] | None:
    """The (profile, overlay) a run's tags select, validated; None when they select the base configuration."""
    if PROFILE_TAG not in tags and OVERLAY_TAG not in tags:
        return None
    profile = tags.get(PROFILE_TAG, base.profile)
    if profile not in PROFILES:
        raise ValueError(f"{PROFILE_TAG}={profile!r} is not a runtime profile; expected one of: {', '.join(PROFILES)}")
    if provider_family(profile) != provider_family(base.profile):
        raise ValueError(f"{PROFILE_TAG}={profile} needs the {provider_family(profile)} provider, but this code "
                         f"location runs {base.profile} ({provider_family(base.profile)}); the provider is fixed "
                         "when the container is created (scripts/stack-restart --profile)")
    overlay = _overlay_path(base, tags[OVERLAY_TAG]) if OVERLAY_TAG in tags else _base_overlay(base)
    if profile == base.profile and overlay == _base_overlay(base):
        return None
    from .native_dagster import native_execution_requested
    if native_execution_requested():
        raise ValueError("native execution pins one configuration and resource budget per operator contract; "
                         "a per-run profile or overlay is refused")
    return profile, overlay


class RunConfigurations:
    """The base configuration plus the per-run configurations that launch tags select (cached)."""

    def __init__(self, base: AppConfig):
        self.base = base
        self._cache: dict[tuple[str, str, str, bool, bool, bool | None, bool | None], AppConfig] = {}
        self._lock = threading.Lock()

    def for_tags(self, tags: Mapping[str, str], *, collection_only: bool = False) -> AppConfig:
        target = compiler_target(tags.get(COMPILER_TARGET_TAG, self.base.compiler_target.value))
        if target != self.base.compiler_target:
            from .native_dagster import native_execution_requested
            if native_execution_requested():
                raise ValueError("native execution pins one configuration and resource budget per operator "
                                 "contract; a per-run compiler target is refused")
        tag_no_build = _no_build_from_tags(tags)
        if tag_no_build and not self.base.no_build:
            from .native_dagster import native_execution_requested
            if native_execution_requested():
                raise ValueError("native execution pins one configuration and resource budget per operator "
                                 "contract; a per-run no-build override is refused")
        tag_cbmc = _switch_from_tags(tags, CBMC_TAG)
        tag_esbmc = _switch_from_tags(tags, ESBMC_TAG)
        for label, choice, deployed_choice in (("CBMC", tag_cbmc, self.base.cbmc_override),
                                               ("ESBMC", tag_esbmc, self.base.esbmc_override)):
            if choice is not None and choice != deployed_choice:
                from .native_dagster import native_execution_requested
                if native_execution_requested():
                    raise ValueError("native execution pins one configuration and resource budget per operator "
                                     f"contract; a per-run {label} override is refused")
        selection = requested_selection(self.base, tags)
        if (
            selection is None
            and target == self.base.compiler_target
            and collection_only == self.base.collection_only
            and not tag_no_build
            and (tag_cbmc is None or tag_cbmc == self.base.cbmc_override)
            and (tag_esbmc is None or tag_esbmc == self.base.esbmc_override)
        ):
            return self.base
        effective_cbmc = tag_cbmc if tag_cbmc is not None else self.base.cbmc_override
        # Collection leaves ESBMC out whatever the stack's setting; only asking for it in this run is refused.
        effective_esbmc = tag_esbmc if tag_esbmc is not None or collection_only else self.base.esbmc_override
        profile, overlay = selection or (self.base.profile, _base_overlay(self.base))
        key = (profile, str(overlay) if overlay is not None else "", target.value, collection_only, tag_no_build,
               effective_cbmc, effective_esbmc)
        with self._lock:
            cached = self._cache.get(key)
        if cached is not None:
            return cached
        exclusions_arg = str(self.base.exclusions_path) if self.base.exclusions_path is not None else ""
        resolved = replace(load_config(self.base.source_path, profile=profile, overlay=key[1],
                                       exclusions=exclusions_arg,
                                       compiler_target=target.value, collection_only=collection_only,
                                       no_build=tag_no_build, cbmc=effective_cbmc,
                                       esbmc=effective_esbmc,
                                       product=self.base.product or "",
                                       _use_cbmc_env=False),
                           selection_source=SELECTION_SOURCE)
        if collection_only:
            from appsec_review.runtime.selection import active_job_ids
            from appsec_review.orchestration.topology import wave1_dependencies
            deployed = wave1_dependencies(set(active_job_ids(self.base, self.base.jobs)))
            if publication_prefix(deployed or {}, self.base.jobs) != resolved.collection_graph:
                raise ValueError("profile changes the deployed collection graph's jobs or dependencies")
        with self._lock:
            if len(self._cache) >= _CACHE_LIMIT:
                self._cache.pop(next(iter(self._cache)))
            self._cache[key] = resolved
        return resolved

    def for_run(self, run: Any) -> AppConfig:
        collection = getattr(run, "job_name", None) == COLLECTION_GRAPH
        if collection and (getattr(run, "parent_run_id", None) or getattr(run, "op_selection", None)):
            raise ValueError("collection requires a fresh, complete graph; subsets and re-execution are refused")
        return self.for_tags(dict(getattr(run, "tags", None) or {}), collection_only=collection)


def configurations(config: AppConfig | RunConfigurations) -> RunConfigurations:
    return config if isinstance(config, RunConfigurations) else RunConfigurations(config)


def reject_run_selection(config: AppConfig, tags: Mapping[str, str], job_name: str) -> None:
    """For jobs whose executor is fixed at definition time: refuse a tag selecting another configuration."""
    target = compiler_target(tags.get(COMPILER_TARGET_TAG, config.compiler_target.value))
    tag_no_build = _no_build_from_tags(tags)
    tag_cbmc = _switch_from_tags(tags, CBMC_TAG)
    tag_esbmc = _switch_from_tags(tags, ESBMC_TAG)
    if (
        requested_selection(config, tags) is not None
        or target != config.compiler_target
        or (tag_no_build and not config.no_build)
        or (tag_cbmc is not None and tag_cbmc != config.cbmc_override)
        or (tag_esbmc is not None and tag_esbmc != config.esbmc_override)
    ):
        raise ValueError(
            f"{job_name} uses the code location's configuration ({config.profile}); "
            f"launch it without {PROFILE_TAG}/{OVERLAY_TAG}/{COMPILER_TARGET_TAG}/{NO_BUILD_TAG}/{CBMC_TAG}/"
            f"{ESBMC_TAG} tags that select another"
        )
