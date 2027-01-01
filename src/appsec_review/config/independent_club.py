"""Typed configuration for ``job_independent_review_club``.

All tunables are explicit, range-checked, and frozen in the run manifest without inferring team
counts from model names. ``max_concurrent_inflight_calls`` is a capacity bound (stripped from
:func:`semantic_club_settings_sha256`), whereas ``teams``, composition, deadlines, model
assignments, and SAST-blindness are semantic. ``auto`` for either count follows free capacity.
"""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
import hashlib
import json
import re
from types import MappingProxyType
from typing import Any

from appsec_review.config.limits import CountLimit, CountOrAuto, parse_count_limit, parse_count_or_auto
from appsec_review.review.independent_club import JOB_ID
from appsec_review.review.models import Role

SEMANTIC_VIEW_SCHEMA = "appsec-review/independent-club-semantic-settings/1"
REASONING_LEVELS = ("low", "medium", "high", "xhigh", "max")
QUICK_LOOK_PROFILE = "quick_look"
MAX_REMAINING_CLAIM_ROUNDS = 20
_PROFILE_RE = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
_NONEMPTY_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:/-]{0,127}$")
_PREFIX = f"jobs.{JOB_ID}.settings"


def _table(value: object, field: str, required: set[str], optional: set[str] = frozenset()) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise ValueError(f"{field} must be a table")
    unknown = set(value) - required - optional
    if unknown:
        raise ValueError(f"{field} has unknown settings: {', '.join(sorted(map(str, unknown)))}")
    missing = required - set(value)
    if missing:
        raise ValueError(f"{field} is missing settings: {', '.join(sorted(missing))}")
    return value


def _bool(value: object, field: str) -> bool:
    if type(value) is not bool:
        raise ValueError(f"{field} must be a boolean")
    return value


def _int(value: object, field: str, low: int = 1, high: int = 2**53) -> int:
    if type(value) is not int or not low <= value <= high:
        raise ValueError(f"{field} must be an integer between {low} and {high}")
    return value


def _str(value: object, field: str, pattern: re.Pattern[str] = _NONEMPTY_RE) -> str:
    if not isinstance(value, str) or not pattern.fullmatch(value):
        raise ValueError(f"{field} is invalid: {value!r}")
    return value


@dataclass(frozen=True, slots=True)
class IndependentClubModelSettings:
    provider: str
    model: str
    reasoning: str
    max_input_tokens: int
    max_output_tokens: int
    max_queries: int
    max_turns: int
    timeout_seconds: int
    thinking_min_output_tokens: int = 4096

    def to_dict(self) -> dict[str, Any]:
        return {
            "provider": self.provider,
            "model": self.model,
            "reasoning": self.reasoning,
            "max_input_tokens": self.max_input_tokens,
            "max_output_tokens": self.max_output_tokens,
            "max_queries": self.max_queries,
            "max_turns": self.max_turns,
            "timeout_seconds": self.timeout_seconds,
            "thinking_min_output_tokens": self.thinking_min_output_tokens,
        }


@dataclass(frozen=True, slots=True)
class IndependentClubBudgetSettings:
    max_model_turns: int
    max_input_tokens: int
    max_output_tokens: int
    max_retrieval_queries: int
    page_size: int
    max_depth: int
    max_result_bytes: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "max_model_turns": self.max_model_turns,
            "max_input_tokens": self.max_input_tokens,
            "max_output_tokens": self.max_output_tokens,
            "max_retrieval_queries": self.max_retrieval_queries,
            "page_size": self.page_size,
            "max_depth": self.max_depth,
            "max_result_bytes": self.max_result_bytes,
        }


@dataclass(frozen=True, slots=True)
class IndependentClubSettings:
    enabled: bool
    sast_blind: bool
    teams: CountOrAuto
    leads_per_team: int
    reviewers_per_team: int
    blue_per_team: int
    managers_per_club: int
    club_deadline_seconds: int
    worker_assignment_timeout_seconds: int
    max_concurrent_inflight_calls: CountOrAuto
    max_areas_per_run: CountLimit
    max_peer_exchanges_per_area: int
    max_cross_team_questions_per_team: int
    max_autonomous_followups_per_team: int
    max_followup_depth: int
    models: Mapping[str, IndependentClubModelSettings]
    role_models: Mapping[Role, str]
    budgets: IndependentClubBudgetSettings
    max_reanalysis_bounces: int = 0
    # The club ends when nothing has finished for this long; 0 leaves only the total cap.
    stage_stall_seconds: int = 0
    # A quick look by ``models.quick_look`` chooses this many more areas from those over ``max_areas_per_run``; 0 is none.
    quick_look_promoted_areas: int = 0
    # How often a team lead is asked again for the claims that its answer had no room for or left out; 0 is never.
    remaining_claim_rounds: int = 0

    def __post_init__(self) -> None:
        if type(self.max_reanalysis_bounces) is not int or not 0 <= self.max_reanalysis_bounces <= 4:
            raise ValueError(f"{_PREFIX}.coordination.max_reanalysis_bounces must be an integer between 0 and 4")
        _int(self.quick_look_promoted_areas, f"{_PREFIX}.coordination.quick_look_promoted_areas", 0, 100_000)
        _int(self.remaining_claim_rounds, f"{_PREFIX}.coordination.remaining_claim_rounds", 0, MAX_REMAINING_CLAIM_ROUNDS)
        if self.quick_look_promoted_areas and QUICK_LOOK_PROFILE not in self.models:
            raise ValueError(f"{_PREFIX}.coordination.quick_look_promoted_areas needs a [{_PREFIX}.models.{QUICK_LOOK_PROFILE}] table: "
                             "its model takes the quick look")

    def participants_for(self, teams: int) -> int:
        """Managers plus the members of ``teams`` teams; with ``auto`` only the club knows the number."""
        return self.managers_per_club + teams * (
            self.leads_per_team + self.reviewers_per_team + self.blue_per_team
        )

    def model_for_role(self, role: Role) -> IndependentClubModelSettings:
        profile_name = self.role_models.get(role, "default")
        return self.models[profile_name]

    def effective_assignment_timeout(self, remaining_club_seconds: float) -> int:
        clipped = max(0, int(remaining_club_seconds))
        return min(self.worker_assignment_timeout_seconds, clipped)

    def to_dict(self) -> dict[str, Any]:
        return {
            "enabled": self.enabled,
            "sast_blind": self.sast_blind,
            "teams": self.teams,
            "team_composition": {
                "leads_per_team": self.leads_per_team,
                "reviewers_per_team": self.reviewers_per_team,
                "blue_per_team": self.blue_per_team,
                "managers_per_club": self.managers_per_club,
            },
            "deadlines": {
                "club_deadline_seconds": self.club_deadline_seconds,
                **({"stage_stall_seconds": self.stage_stall_seconds} if self.stage_stall_seconds else {}),
                "worker_assignment_timeout_seconds": self.worker_assignment_timeout_seconds,
            },
            "concurrency": {
                "max_concurrent_inflight_calls": self.max_concurrent_inflight_calls,
            },
            "coordination": {
                "max_areas_per_run": self.max_areas_per_run,
                "max_peer_exchanges_per_area": self.max_peer_exchanges_per_area,
                "max_cross_team_questions_per_team": self.max_cross_team_questions_per_team,
                "max_autonomous_followups_per_team": self.max_autonomous_followups_per_team,
                "max_followup_depth": self.max_followup_depth,
                **(
                    {"max_reanalysis_bounces": self.max_reanalysis_bounces}
                    if self.max_reanalysis_bounces > 0
                    else {}
                ),
                **({"quick_look_promoted_areas": self.quick_look_promoted_areas} if self.quick_look_promoted_areas else {}),
                **({"remaining_claim_rounds": self.remaining_claim_rounds} if self.remaining_claim_rounds else {}),
            },
            "models": {name: profile.to_dict() for name, profile in sorted(self.models.items())},
            "roles": {role.value: {"model_profile": profile}
                      for role, profile in sorted(self.role_models.items(), key=lambda item: item[0].value)},
            "budgets": self.budgets.to_dict(),
        }


def _parse_model(name: str, raw: Mapping[str, Any], default: IndependentClubModelSettings | None
                 ) -> IndependentClubModelSettings:
    field = f"{_PREFIX}.models.{name}"
    keys = {"provider", "model", "reasoning", "max_input_tokens", "max_output_tokens",
            "max_queries", "max_turns", "timeout_seconds", "thinking_min_output_tokens"}
    required = {"provider", "model", "reasoning", "max_input_tokens", "max_output_tokens",
                "max_queries", "max_turns", "timeout_seconds"} if default is None else set()
    table = _table(raw, field, required, keys - required)
    provider = _str(table.get("provider", default.provider if default else None), f"{field}.provider")
    model = _str(table.get("model", default.model if default else None), f"{field}.model")
    reasoning = str(table.get("reasoning", default.reasoning if default else ""))
    if reasoning not in REASONING_LEVELS:
        raise ValueError(f"{field}.reasoning must be one of {REASONING_LEVELS}")
    return IndependentClubModelSettings(
        provider=provider,
        model=model,
        reasoning=reasoning,
        max_input_tokens=_int(table.get("max_input_tokens", default.max_input_tokens if default else None),
                              f"{field}.max_input_tokens", 1024, 10_000_000),
        max_output_tokens=_int(table.get("max_output_tokens", default.max_output_tokens if default else None),
                               f"{field}.max_output_tokens", 256, 2_000_000),
        max_queries=_int(table.get("max_queries", default.max_queries if default else None),
                         f"{field}.max_queries", 0, 500),
        max_turns=_int(table.get("max_turns", default.max_turns if default else None),
                       f"{field}.max_turns", 1, 64),
        timeout_seconds=_int(table.get("timeout_seconds", default.timeout_seconds if default else None),
                             f"{field}.timeout_seconds", 1, 14_400),
        thinking_min_output_tokens=_int(
            table.get("thinking_min_output_tokens", default.thinking_min_output_tokens if default else 4096),
            f"{field}.thinking_min_output_tokens", 0, 262_144),
    )


def parse_independent_club_settings(raw: Mapping[str, Any]) -> IndependentClubSettings:
    table = _table(
        raw,
        _PREFIX,
        {"enabled", "teams", "team_composition", "deadlines", "concurrency", "coordination", "models", "budgets"},
        {"sast_blind", "roles"},
    )
    enabled = _bool(table["enabled"], f"{_PREFIX}.enabled")
    sast_blind = _bool(table.get("sast_blind", True), f"{_PREFIX}.sast_blind")
    if not sast_blind:
        raise ValueError(f"{_PREFIX}.sast_blind must remain true for Independent Review Club")
    teams = parse_count_or_auto(table["teams"], f"{_PREFIX}.teams", 1, 16)

    comp = _table(
        table["team_composition"],
        f"{_PREFIX}.team_composition",
        {"leads_per_team", "reviewers_per_team", "blue_per_team", "managers_per_club"},
    )
    leads_per_team = _int(comp["leads_per_team"], f"{_PREFIX}.team_composition.leads_per_team", 1, 1)
    reviewers_per_team = _int(comp["reviewers_per_team"], f"{_PREFIX}.team_composition.reviewers_per_team", 2, 2)
    blue_per_team = _int(comp["blue_per_team"], f"{_PREFIX}.team_composition.blue_per_team", 1, 1)
    managers_per_club = _int(comp["managers_per_club"], f"{_PREFIX}.team_composition.managers_per_club", 1, 1)

    deadlines = _table(
        table["deadlines"],
        f"{_PREFIX}.deadlines",
        {"club_deadline_seconds", "worker_assignment_timeout_seconds"},
        {"stage_stall_seconds"},
    )
    club_deadline = _int(deadlines["club_deadline_seconds"], f"{_PREFIX}.deadlines.club_deadline_seconds", 0, 86_400)
    if 0 < club_deadline < 60:
        raise ValueError(f"{_PREFIX}.deadlines.club_deadline_seconds must be 0 (no total cap) or at least 60")
    stage_stall = _int(deadlines.get("stage_stall_seconds", 0), f"{_PREFIX}.deadlines.stage_stall_seconds",
                       0, 604_800)
    if not club_deadline and not stage_stall:
        raise ValueError(f"{_PREFIX}.deadlines needs a club_deadline_seconds or a stage_stall_seconds above 0")
    worker_timeout = _int(
        deadlines["worker_assignment_timeout_seconds"],
        f"{_PREFIX}.deadlines.worker_assignment_timeout_seconds",
        10,
        14_400,
    )
    if club_deadline and worker_timeout > club_deadline:
        raise ValueError("worker_assignment_timeout_seconds cannot exceed club_deadline_seconds")
    if stage_stall and worker_timeout >= stage_stall:
        raise ValueError("worker_assignment_timeout_seconds must be shorter than stage_stall_seconds")

    conc = _table(table["concurrency"], f"{_PREFIX}.concurrency", {"max_concurrent_inflight_calls"})
    max_inflight = parse_count_or_auto(conc["max_concurrent_inflight_calls"],
                                       f"{_PREFIX}.concurrency.max_concurrent_inflight_calls", 1, 32)

    coord = _table(
        table["coordination"],
        f"{_PREFIX}.coordination",
        {"max_areas_per_run", "max_peer_exchanges_per_area", "max_cross_team_questions_per_team",
         "max_autonomous_followups_per_team", "max_followup_depth"},
        {"max_reanalysis_bounces", "quick_look_promoted_areas", "remaining_claim_rounds"},
    )
    max_areas = parse_count_limit(coord["max_areas_per_run"], f"{_PREFIX}.coordination.max_areas_per_run")
    max_peer = _int(coord["max_peer_exchanges_per_area"], f"{_PREFIX}.coordination.max_peer_exchanges_per_area", 0, 4)
    max_cross = _int(coord["max_cross_team_questions_per_team"],
                     f"{_PREFIX}.coordination.max_cross_team_questions_per_team", 0, 8)
    max_followups = _int(coord["max_autonomous_followups_per_team"],
                         f"{_PREFIX}.coordination.max_autonomous_followups_per_team", 0, 4)
    max_depth = _int(coord["max_followup_depth"], f"{_PREFIX}.coordination.max_followup_depth", 0, 1)
    max_reanalysis_bounces = _int(
        coord.get("max_reanalysis_bounces", 0),
        f"{_PREFIX}.coordination.max_reanalysis_bounces",
        0,
        4,
    )

    models_raw = table["models"]
    if not isinstance(models_raw, Mapping) or "default" not in models_raw:
        raise ValueError(f"{_PREFIX}.models must define a 'default' table")
    default_model = _parse_model("default", models_raw["default"], None)
    models: dict[str, IndependentClubModelSettings] = {"default": default_model}
    for name, item in sorted(models_raw.items()):
        if name == "default":
            continue
        _str(name, f"{_PREFIX}.models.<name>", _PROFILE_RE)
        models[name] = _parse_model(name, item, default_model)

    allowed_roles = {
        Role.CLUB_TEAM_LEAD,
        Role.CLUB_OUTSIDE_IN_REVIEWER,
        Role.CLUB_INSIDE_OUT_REVIEWER,
        Role.CLUB_BLUE_CHALLENGER,
    }
    role_models: dict[Role, str] = {role: "default" for role in allowed_roles}
    roles_raw = table.get("roles", {})
    if not isinstance(roles_raw, Mapping):
        raise ValueError(f"{_PREFIX}.roles must be a table")
    for role_key, role_cfg in roles_raw.items():
        try:
            role = Role(str(role_key))
        except ValueError as exc:
            raise ValueError(f"{_PREFIX}.roles names unknown role: {role_key!r}") from exc
        if role not in allowed_roles:
            raise ValueError(f"{_PREFIX}.roles names non-club role: {role.value}")
        rt = _table(role_cfg, f"{_PREFIX}.roles.{role.value}", {"model_profile"})
        prof = _str(rt["model_profile"], f"{_PREFIX}.roles.{role.value}.model_profile", _PROFILE_RE)
        if prof not in models:
            raise ValueError(f"{_PREFIX}.roles.{role.value}.model_profile references unknown model {prof!r}")
        role_models[role] = prof

    budgets_raw = _table(
        table["budgets"],
        f"{_PREFIX}.budgets",
        {"max_model_turns", "max_input_tokens", "max_output_tokens", "max_retrieval_queries",
         "page_size", "max_depth", "max_result_bytes"},
    )
    budgets = IndependentClubBudgetSettings(
        max_model_turns=_int(budgets_raw["max_model_turns"], f"{_PREFIX}.budgets.max_model_turns", 1, 1_000_000),
        max_input_tokens=_int(budgets_raw["max_input_tokens"], f"{_PREFIX}.budgets.max_input_tokens", 1024, 10**12),
        max_output_tokens=_int(budgets_raw["max_output_tokens"], f"{_PREFIX}.budgets.max_output_tokens", 256, 10**11),
        max_retrieval_queries=_int(budgets_raw["max_retrieval_queries"],
                                   f"{_PREFIX}.budgets.max_retrieval_queries", 0, 1_000_000),
        page_size=_int(budgets_raw["page_size"], f"{_PREFIX}.budgets.page_size", 1, 100),
        max_depth=_int(budgets_raw["max_depth"], f"{_PREFIX}.budgets.max_depth", 1, 8),
        max_result_bytes=_int(budgets_raw["max_result_bytes"], f"{_PREFIX}.budgets.max_result_bytes", 1024, 1_048_576),
    )

    return IndependentClubSettings(
        enabled=enabled,
        sast_blind=sast_blind,
        teams=teams,
        leads_per_team=leads_per_team,
        reviewers_per_team=reviewers_per_team,
        blue_per_team=blue_per_team,
        managers_per_club=managers_per_club,
        club_deadline_seconds=club_deadline,
        worker_assignment_timeout_seconds=worker_timeout,
        max_concurrent_inflight_calls=max_inflight,
        max_areas_per_run=max_areas,
        max_peer_exchanges_per_area=max_peer,
        max_cross_team_questions_per_team=max_cross,
        max_autonomous_followups_per_team=max_followups,
        max_followup_depth=max_depth,
        models=MappingProxyType(models),
        role_models=MappingProxyType(role_models),
        quick_look_promoted_areas=coord.get("quick_look_promoted_areas", 0),
        remaining_claim_rounds=coord.get("remaining_claim_rounds", 0),
        budgets=budgets,
        max_reanalysis_bounces=max_reanalysis_bounces,
        stage_stall_seconds=stage_stall,
    )


def parse_frozen_independent_club_settings(raw: Mapping[str, Any]) -> IndependentClubSettings:
    return parse_independent_club_settings(raw)


def semantic_club_settings_view(settings: IndependentClubSettings) -> dict[str, Any]:
    view = settings.to_dict()
    view.pop("concurrency", None)
    return {"schema": SEMANTIC_VIEW_SCHEMA, **view}


def semantic_club_settings_sha256(settings: IndependentClubSettings) -> str:
    return hashlib.sha256(
        json.dumps(semantic_club_settings_view(settings), sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
