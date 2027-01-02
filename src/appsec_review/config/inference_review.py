"""Typed settings for ``job_inference_security_review``.

Every table rejects unknown keys. ``teams.review_teams`` and the ``result_cache`` table are capacity,
not semantics: they are the only job settings a local overlay may change, and
:func:`semantic_settings_view` strips them so that runs at different concurrency or cache placement
share cell, lane, and round fingerprints. ``decision_audit`` is publication-only and has its
own projection identity; it cannot change model-cell semantics or be changed by capacity overlays.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, replace
import hashlib
import json
import math
import re
from types import MappingProxyType
from typing import Any, Mapping

from appsec_review.review.bounded_club import ClubNomination, ClubQuestion, ClubRegister
from appsec_review.review.bounded_club_settings import parse_club_register
from appsec_review.review.models import Role
from appsec_review.review.ranking import RankWeights
from appsec_review.review.lead_families import FAMILIES as LEAD_FAMILIES
from appsec_review.review.dispositions import SourceDispositions
from appsec_review.review.lead_filters import LeadFilters
from appsec_review.review.hunt_plan_settings import HuntingSettings
from appsec_review.review.lead_triage_settings import FirstCheckSettings, PreVettingSettings, TriageSettings
from appsec_review.review.reach_judgment_settings import ReachJudgmentSettings
from appsec_review.review.red_discovery import LEAD_ACCOUNTING_CEILING, RED_ROLES, RedOutputLimits
from appsec_review.review.scoring.cwe_impact import MAX_REASON_CHARS as MAX_OVERRIDE_REASON, ImpactOverride
from appsec_review.review.scoring.risk_model import DEFAULT_MODEL_DOCUMENT, DimensionModel, RiskModel
from appsec_review.review.ship_block import ShipBlockSettings
from appsec_review.review.slicing.registry import validate_names as validate_slice_strategies
from appsec_review.review.verifier_models import VerifierSlot, model_family, same_model
from appsec_review.config.attack_chains import AttackChainSettings
from appsec_review.config.limits import CountLimit, CountOrAuto, parse_count_limit, parse_count_or_auto
from appsec_review.config.vetting import SEVERITY_LEVELS


JOB_ID = "job_inference_security_review"
REVIEW_TEAMS_KEY = f"jobs.{JOB_ID}.settings.teams.review_teams"
RESULT_CACHE_KEY = f"jobs.{JOB_ID}.settings.result_cache.*"
POOLS_KEY = "orchestration.dagster.pools.*"
CAPACITY_KEYS: tuple[str, ...] = (REVIEW_TEAMS_KEY, RESULT_CACHE_KEY, POOLS_KEY, "review_policy.resources.*")
SEMANTIC_VIEW_SCHEMA = "appsec-review/inference-review-semantic-settings/1"
TeamPackageBudget = CountLimit

REPORTED_SEVERITIES = ("critical", "high", "medium", "low", "info", "unknown")
# lanes.lead_admission_basis: which severity of a lead is weighed against lanes.lead_admission.
LEAD_ADMISSION_BASES = ("reported", "assessed", "either")
REASONING_LEVELS = ("low", "medium", "high", "xhigh", "max")
SCORING_PROVIDERS = ("cvss_v4", "cvss_v31_compat", "application_risk_matrix", "ssvc_decision")
RISK_MATRIX_IMPLEMENTATIONS = ("application_risk_matrix/1", "application_risk_matrix/3")
RISK_MODEL_KEYS = ("exploitability", "environmental", "technical_severity")
CVSS_METRIC_GROUPS = ("base", "threat", "environmental", "supplemental")
IMPACT_CLASSES = ("critical", "high", "medium", "low")
ELIGIBILITY_OPERATORS = ("in",)
_RULE_ID = re.compile(r"[a-z][a-z0-9_-]{0,63}/[1-9][0-9]{0,3}")
_IDENTIFIER = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}")
_PROFILE = re.compile(r"[a-z][a-z0-9_]{0,63}")
_CWE = re.compile(r"CWE-[1-9][0-9]{0,5}")
_FIELD = re.compile(r"[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*){0,7}")

_PREFIX = f"jobs.{JOB_ID}.settings"


def _table(value: object, field: str, required: set[str], optional: set[str] = frozenset()
           ) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise ValueError(f"{field} must be a table")
    unknown = set(value) - required - optional
    if unknown:
        raise ValueError(f"{field} has unknown settings: {', '.join(sorted(map(str, unknown)))}")
    missing = required - set(value)
    if missing:
        raise ValueError(f"{field} is missing settings: {', '.join(sorted(missing))}")
    return value


def _int(value: object, field: str, low: int = 1, high: int = 2**53) -> int:
    if type(value) is not int or not low <= value <= high:
        raise ValueError(f"{field} must be an integer between {low} and {high}")
    return value


def parse_team_package_budget(value: object, field: str) -> TeamPackageBudget:
    return parse_count_limit(value, field)


def _ratio(value: object, field: str) -> float:
    if type(value) not in {int, float} or not math.isfinite(value) or not 0 <= value <= 1:
        raise ValueError(f"{field} must be a number between 0 and 1")
    return float(value)


def _bool(value: object, field: str) -> bool:
    if not isinstance(value, bool):
        raise ValueError(f"{field} must be a Boolean")
    return value


def _str(value: object, field: str, pattern: re.Pattern[str] = _IDENTIFIER) -> str:
    if not isinstance(value, str) or not pattern.fullmatch(value):
        raise ValueError(f"{field} is invalid")
    return value


def _choices(value: object, field: str, allowed: tuple[str, ...], *, empty: bool = False) -> tuple[str, ...]:
    if (not isinstance(value, list) or (not value and not empty) or
            any(not isinstance(item, str) for item in value) or len(set(value)) != len(value)):
        raise ValueError(f"{field} must be an array of distinct strings")
    unknown = set(value) - set(allowed)
    if unknown:
        raise ValueError(f"{field} has unknown values: {', '.join(sorted(unknown))}")
    return tuple(value)


@dataclass(frozen=True, slots=True)
class RoundSettings:
    max_rounds: int
    stable_rounds_required: int
    max_active_claims: int
    #: Attack-chain candidates whose edges are challenged; ``"all"``: every candidate, 0 composes none.
    max_attack_chains: CountLimit
    selective_followup_enabled: bool = False
    max_reanalysis_bounces: int = 0

    def __post_init__(self) -> None:
        if self.stable_rounds_required > self.max_rounds:
            raise ValueError(f"{_PREFIX}.rounds.stable_rounds_required must not exceed max_rounds")
        if type(self.max_reanalysis_bounces) is not int or not 0 <= self.max_reanalysis_bounces <= 4:
            raise ValueError(f"{_PREFIX}.rounds.max_reanalysis_bounces must be an integer between 0 and 4")


@dataclass(frozen=True, slots=True)
class TeamSettings:
    review_teams: CountOrAuto  # capacity only; never fingerprinted
    red_per_team: int
    blue_per_team: int
    verifier_per_team: int


@dataclass(frozen=True, slots=True)
class LaneSettings:
    lead_admission: tuple[str, ...]
    lead_budget_share: float
    lead_max_claims_per_package: int
    hunt_max_units: CountLimit
    hunt_max_claims_per_package: int
    hunt_panel_rule: str
    incomplete_gap_ratio: float
    # Lane A also admits every KEV-listed advisory lead, whatever its reported severity. EPSS is
    # context only and has no admission effect.
    lead_admission_kev: bool = True
    # Which severity lead_admission is weighed against: "reported" (the earlier policy: the effective
    # severity, reported when known, else assessed), "assessed" (the assessed severity when one exists, else the
    # reported one) or "either" (admitted when either value qualifies; the default).
    lead_admission_basis: str = "either"
    exploration_enabled: bool = False
    exploration_reserve: int = 1
    hunt_scanner_blind: bool = False
    hunt_unit_keys: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        # Lane A always reviews critical and high. A lead reported ``unknown`` enters through its assessed
        # severity (lead triage); listing "unknown" here admits unassessed leads as well. Unknown is never
        # treated as low: an unassessed lead outside the policy is a named ``lead_admission`` gap.
        if not {"critical", "high"} <= set(self.lead_admission):
            raise ValueError(f"{_PREFIX}.lanes.lead_admission must admit critical and high severity")
        if self.lead_admission_basis not in LEAD_ADMISSION_BASES:
            raise ValueError(f"{_PREFIX}.lanes.lead_admission_basis must be one of: "
                             f"{', '.join(LEAD_ADMISSION_BASES)}")
        if len(self.hunt_unit_keys) > 100_000:
            raise ValueError(f"{_PREFIX}.lanes.hunt_unit_keys exceeds 100000 units")
        seen_keys: set[str] = set()
        for key in self.hunt_unit_keys:
            if not isinstance(key, str) or not key or key != key.strip() or any(ch.isspace() for ch in key):
                raise ValueError(f"{_PREFIX}.lanes.hunt_unit_keys entries must be non-empty whitespace-free strings")
            if key in seen_keys:
                raise ValueError(f"{_PREFIX}.lanes.hunt_unit_keys must not contain duplicates: {key}")
            seen_keys.add(key)

    @property
    def hunt_budget_share(self) -> float:
        return 1.0 - self.lead_budget_share


@dataclass(frozen=True, slots=True)
class PackageAssemblySettings:
    """Package assembly bounds (review-package contract gates 3-6); admission and the hunt cutoff
    come from ``lanes.lead_admission`` and ``lanes.hunt_max_units``."""

    unit_max_files: int
    max_context_entries: int
    max_package_bytes: int
    max_page_size: int
    max_pages: int
    max_depth: int
    max_memory_context_entries: int
    max_callers: int
    caller_depth: int
    # Dataflow-bounded slice of a lead with a correlated path (review.slicing): strategy names run and
    # unioned, the slice line budget, and the per-function cap.
    slice_strategies: tuple[str, ...]
    max_slice_lines: int
    max_slice_lines_per_function: int
    # Model-facing package view (review-protocol-v2.md section 4): byte budget of one view, the longest
    # function source excerpt in lines, and how many type declarations a view may embed.
    max_view_bytes: int
    max_view_source_lines: int
    max_view_type_declarations: int
    # Of it, the functions called before a lead's line that are shown with it: bytes together (0: none), lines of one.
    max_view_setup_bytes: int = 0
    max_view_setup_lines: int = 80
    # Of it, the nearest callers of a lead's function with the source around each call: bytes together (0: none), lines of
    # one caller, and how many callers.
    max_view_caller_bytes: int = 0
    max_view_caller_lines: int = 60
    max_view_callers: int = 6
    max_operation_records: CountLimit = 2000
    max_behavior_artifact_bytes: CountLimit = 32 * 1024 * 1024
    # Lane A leads of one defect site share a package (review.packages.cluster_leads); 0 keeps one lead per package.
    lead_cluster_lines: int = 8
    max_leads_per_package: int = 16
    max_operations_per_hunt_package: int = 10


#: Job totals that follow the queued work when they are ``"all"``; an integer is an explicit cost ceiling.
BUDGET_COUNTS = ("max_model_turns", "max_input_tokens", "max_output_tokens", "max_retrieval_queries")


@dataclass(frozen=True, slots=True)
class BudgetSettings:
    budget_team_packages: TeamPackageBudget
    max_model_turns: CountLimit
    max_input_tokens: CountLimit
    max_output_tokens: CountLimit
    max_retrieval_queries: CountLimit
    timeout_seconds: int
    min_requests_per_turn: int = 1
    max_requests_per_turn: int = 32
    max_window_lines: int = 240
    page_size: int | None = None
    # The stage ends when nothing has finished for this long; 0 leaves only the total cap ``timeout_seconds``.
    stage_stall_seconds: int = 0

    def recorded(self) -> dict[str, Any]:
        """The limits as a ledger or a configuration records them; an unused stall limit is left out."""
        return {name: value for name, value in asdict(self).items() if name != "stage_stall_seconds" or value}

    def __post_init__(self) -> None:
        for name, low, high in (
            ("min_requests_per_turn", 1, 128),
            ("max_requests_per_turn", 1, 128),
            ("max_window_lines", 1, 2000),
        ):
            value = getattr(self, name)
            if type(value) is not int or not low <= value <= high:
                raise ValueError(f"budgets.{name} must be an integer between {low} and {high}")
        if self.page_size is not None and (type(self.page_size) is not int or not 1 <= self.page_size <= 100):
            raise ValueError("budgets.page_size must be an integer between 1 and 100")
        if self.min_requests_per_turn > self.max_requests_per_turn:
            raise ValueError("budgets.min_requests_per_turn must not exceed max_requests_per_turn")


@dataclass(frozen=True, slots=True)
class RetrySettings:
    max_attempts: int
    retry_on_timeout: bool
    retry_on_provider_error: bool
    retry_on_invalid_output: bool
    backoff_seconds: tuple[int, ...]


@dataclass(frozen=True, slots=True)
class ModelProfileSettings:
    """One ``settings.models.<profile>``; the existing ``settings.model`` field shape plus cell caps."""

    provider: str
    model: str
    reasoning: str
    max_input_tokens: int
    max_output_tokens: int
    max_queries: int
    max_turns: int
    timeout_seconds: int
    retries: int = 0
    enabled: bool = True
    thinking_min_output_tokens: int = 0

    def __post_init__(self) -> None:
        _int(self.thinking_min_output_tokens, "thinking_min_output_tokens", 0, 1_000_000)
        if (self.reasoning in {"medium", "high", "xhigh", "max"}
                and self.max_output_tokens < self.thinking_min_output_tokens):
            raise ValueError("max_output_tokens must be >= thinking_min_output_tokens for reasoning models")


@dataclass(frozen=True, slots=True)
class RoleSettings:
    model_profile: str
    workers: int
    require_distinct_from_roles: tuple[Role, ...] = ()


JUDGE_WHEN = ("all", "disagreement", "conflict")
POC_RATINGS = ("low", "medium", "high", "critical")


@dataclass(frozen=True, slots=True)
class JudgeSettings(RoleSettings):
    """``settings.roles.adjudication_judge`` (docs/architecture/review-judge-and-poc.md section 3).

    ``when`` selects the claims that get a judge cell: ``all`` (every claim on which red affirmed a predicate) or
    ``disagreement`` (red affirmed and a blue cell contradicts, qualifies, leaves a predicate unresolved, or the blue
    cells disagree). The judge never sets a claim state. The bounds limit what each side may show the judge.
    """

    when: str = "all"
    judges_per_claim: int = 1
    enabled: bool = True
    max_why_chars: int = 600
    max_cited_rows_per_side: int = 12
    max_cited_row_chars: int = 400
    r3_tiebreak_enabled: bool = False


AdjudicationJudgeSettings = JudgeSettings


@dataclass(frozen=True, slots=True)
class PocCandidateSettings:
    """``settings.poc_candidates`` (review-judge-and-poc.md section 4): which claims the handoff lists for a PoC.

    A claim is a candidate when it is ``supported`` or ``confirmed``, the judge sided with red (``red_correct``, or
    also ``partly`` when ``accept_partly``), it carries a resolved ``poc_basis``, and its risk-matrix technical
    severity is one of ``risk_ratings``.
    """

    accept_partly: bool = False
    risk_ratings: tuple[str, ...] = ("medium", "high", "critical")

    @classmethod
    def from_mapping(cls, value: object, field: str) -> "PocCandidateSettings":
        if value is None:
            return cls()
        table = _table(value, field, set(), {"accept_partly", "risk_ratings"})
        return cls(_bool(table.get("accept_partly", False), f"{field}.accept_partly"),
                   _choices(table.get("risk_ratings", ["medium", "high", "critical"]), f"{field}.risk_ratings",
                            POC_RATINGS, empty=True))


@dataclass(frozen=True, slots=True)
class RoutingSettings:
    persona_rule: str
    stack_rule: str


@dataclass(frozen=True, slots=True)
class ScoringProviderSettings:
    implementation: str
    metric_groups: tuple[str, ...] = ()
    # application_risk_matrix/3 only: the declarative exploitability/environmental/severity model.
    model: RiskModel | None = None


@dataclass(frozen=True, slots=True)
class ScoringSettings:
    enabled_providers: tuple[str, ...]
    priority_policy: str
    override_policy: str
    providers: Mapping[str, ScoringProviderSettings]
    # Exceptions to cwe-impact-derivation/1 (decision 11); every other CWE's impact class is derived
    # from the run's pinned MITRE CWE catalog.
    cwe_impact_overrides: Mapping[str, ImpactOverride]
    assume_real: bool = False


@dataclass(frozen=True, slots=True)
class PocEligibilityRule:
    provider: str
    field: str
    operator: str
    values: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class PocSettings:
    execution_enabled: bool
    require_target_authorization: bool
    require_isolation: bool
    network: str
    read_only_target: bool
    allow_host_execution: bool
    allow_production_services: bool
    allow_real_credentials: bool
    allow_privileged_containers: bool
    allow_docker_socket: bool
    allow_deploy_sign_publish: bool
    max_attempts_per_claim: int
    cpu_limit: float
    memory_mb: int
    timeout_seconds: int
    scratch_mb: int
    eligibility_rules: tuple[PocEligibilityRule, ...]


@dataclass(frozen=True, slots=True)
class ClubVerificationSettings:
    """``settings.club_verification``: which of the club's claims the paid verifiers get (``review.verification_queue``).

    Without the section it is every claim that passed the issue gate. A claim that is left out isn't dismissed: it is
    reported as not verified, and a gap counts these. The order is a known route from untrusted input first, then the
    lowest severity the claim may have, then the highest.
    """

    known_route_only: bool = False      # leave out a claim if it is open whether untrusted input gets there
    min_floor: str = ""                 # the least lower end of the rating, e.g. "high"; empty: any
    min_ceiling: str = ""               # the same for the upper end
    max_claims: int = 0                 # 0: no limit

    @classmethod
    def from_mapping(cls, value: object, field: str) -> "ClubVerificationSettings":
        if value is None:
            return cls()
        table = _table(value, field, set(), {"known_route_only", "min_floor", "min_ceiling", "max_claims"})
        for name in ("min_floor", "min_ceiling"):
            if table.get(name, "") not in ("", *SEVERITY_LEVELS):
                raise ValueError(f"{field}.{name} must be empty or one of: {', '.join(SEVERITY_LEVELS)}")
        return cls(_bool(table.get("known_route_only", False), f"{field}.known_route_only"),
                   table.get("min_floor", ""), table.get("min_ceiling", ""),
                   _int(table.get("max_claims", 0), f"{field}.max_claims", 0, 100_000))


@dataclass(frozen=True, slots=True)
class VerificationSettings:
    """``settings.verification`` (decision 2).

    ``require_distinct_model_for_ship_blocking``: a ship-blocking candidate is published as
    ``ship_blocking`` only when its verifier's model profile (provider and model) differs from every
    red cell's on the claim; otherwise ``ship-block-policy/1`` publishes it as
    ``ship_blocking_pending_distinct_verification``. Confirmation itself (R5/R6) never depends on it.

    ``independent_verifiers``: the model profiles that each check every claim on their own; only when all of
    them confirm the same fault is it confirmed (``independent-verifiers/3``). Empty (the default) means the one
    profile of the ``independent_verifier`` role.
    """

    require_distinct_model_for_ship_blocking: bool = True
    independent_verifiers: tuple[str, ...] = ()

    @classmethod
    def from_mapping(cls, value: object, field: str) -> "VerificationSettings":
        if value is None:
            return cls()
        table = _table(value, field, set(), {"require_distinct_model_for_ship_blocking", "independent_verifiers"})
        return cls(_bool(table.get("require_distinct_model_for_ship_blocking", True),
                         f"{field}.require_distinct_model_for_ship_blocking"),
                   independent_verifier_names(table["independent_verifiers"], f"{field}.independent_verifiers")
                   if "independent_verifiers" in table else ())

    def checked_against(self, field: str, role_profile: str,
                        models: Mapping[str, ModelProfileSettings]) -> "VerificationSettings":
        """Refuse verifiers that are not configured or that are not independent of each other."""
        names = self.independent_verifiers
        for name in names:
            if name not in models:
                raise ValueError(f"{field}.independent_verifiers names an unconfigured model profile: {name}")
            if not models[name].enabled:
                raise ValueError(f"{field}.independent_verifiers names a disabled model profile: {name}")
        if names and role_profile not in names:
            raise ValueError(f"{field}.independent_verifiers must contain {role_profile}, the profile of the "
                             "independent_verifier role")
        for index, name in enumerate(names):
            for other in names[:index]:
                if same_model(models[name].model, models[other].model):
                    raise ValueError(f"{field}.independent_verifiers {other} and {name} are the same model "
                                     f"({models[name].provider}/{models[name].model}); two answers of one model "
                                     "confirm nothing")
                if model_family(models[name].model) == model_family(models[other].model):
                    raise ValueError(f"{field}.independent_verifiers {other} and {name} are models of the same family "
                                     f"({models[other].model}, {models[name].model}); they share their mistakes")
        return self


MAX_VERIFIERS = 8


def independent_verifier_names(value: object, field: str) -> tuple[str, ...]:
    """The list of verifier profile names, 1..n and unique."""
    if not isinstance(value, list) or not value:
        raise ValueError(f"{field} must be a non-empty array of model profile names")
    names = tuple(_str(item, field, _PROFILE) for item in value)
    if len(names) > MAX_VERIFIERS:
        raise ValueError(f"{field} must name at most {MAX_VERIFIERS} model profiles")
    if len(set(names)) != len(names):
        raise ValueError(f"{field} must not name a profile twice")
    return names


@dataclass(frozen=True, slots=True)
class WarrantPolicySettings:
    """``settings.warrant_policy`` (T-152, ``predicate-warrants/1``).

    When ``enabled`` is ``True``, re-resolved evidence citations are bound to scoped propositions and polarity
    through :mod:`appsec_review.review.warrants`, and R5 adjudication and ``score-factors/2`` require matching
    decisive ``PredicateWarrant`` records. ``enabled = False`` (default) preserves ``evidence-admissibility/3``,
    ``adjudication-rules/1`` and ``score-factors/2`` unchanged.
    """

    enabled: bool = False

    @classmethod
    def from_mapping(cls, value: object, field: str) -> "WarrantPolicySettings":
        if value is None:
            return cls()
        table = _table(value, field, set(), {"enabled"})
        return cls(_bool(table.get("enabled", False), f"{field}.enabled"))


MEMO_ROLES = ("blue_control", "blue_reachability")
_REDIS_ENDPOINT = re.compile(r"redis://(?P<host>[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?)"
                             r":(?P<port>[1-9][0-9]{0,4})(?:/(?P<db>[0-9]|1[0-5]))?")


@dataclass(frozen=True, slots=True)
class ResultCacheSettings:
    """The run-scoped blue-cell result memo (``settings.result_cache``, review/result_cache.py).

    Cost and capacity, not review semantics: a memo hit reuses a result this run already produced for
    the same round-free request, so :func:`semantic_settings_view` strips the table and a local overlay
    may set it. ``roles`` names blue tasks only; red, the blind verifier (R6) and the judge are never
    memoized. Storage and expiry belong to the external Garnet (Redis protocol) service; absent means off.
    """

    enabled: bool = False
    roles: tuple[str, ...] = MEMO_ROLES
    endpoint: str = "redis://result-cache:6379/0"
    ttl_seconds: int = 604_800
    connect_timeout_seconds: float = 0.5

    @classmethod
    def from_mapping(cls, value: object, field: str) -> "ResultCacheSettings":
        if value is None:
            return cls()
        table = _table(value, field, {"enabled", "roles", "endpoint", "ttl_seconds", "connect_timeout_seconds"})
        roles = table["roles"]
        if isinstance(roles, list) and any(item not in MEMO_ROLES for item in roles if isinstance(item, str)):
            raise ValueError(f"{field}.roles may name only blue tasks ({', '.join(MEMO_ROLES)}); red, the "
                             "independent verifier and the adjudication judge are never memoized")
        endpoint = table["endpoint"]
        match = _REDIS_ENDPOINT.fullmatch(endpoint) if isinstance(endpoint, str) else None
        if match is None or not 1 <= int(match["port"]) <= 65_535:
            raise ValueError(f"{field}.endpoint must be a redis://host:port[/db] URL without credentials")
        timeout = table["connect_timeout_seconds"]
        if type(timeout) not in {int, float} or not math.isfinite(timeout) or not 0.05 <= timeout <= 10:
            raise ValueError(f"{field}.connect_timeout_seconds must be a number between 0.05 and 10")
        return cls(enabled=_bool(table["enabled"], f"{field}.enabled"),
                   roles=_choices(roles, f"{field}.roles", MEMO_ROLES),
                   endpoint=endpoint,
                   ttl_seconds=_int(table["ttl_seconds"], f"{field}.ttl_seconds", 60, 2_592_000),
                   connect_timeout_seconds=float(timeout))


@dataclass(frozen=True, slots=True)
class DecisionAuditSettings:
    """Publication-only bounds; an absent table preserves historical audit unavailability."""

    enabled: bool = False
    max_input_bytes: int = 1 << 36
    max_records: int = 100_000_000
    shard_records: int = 5000
    shard_bytes: int = 8 * 1024 * 1024
    page_size: int = 50
    max_page_size: int = 200

    @classmethod
    def from_mapping(cls, value: object, field: str) -> DecisionAuditSettings:
        if value is None:
            return cls()
        table = _table(value, field, {
            "enabled", "max_input_bytes", "max_records", "shard_records", "shard_bytes",
            "page_size", "max_page_size",
        })
        result = cls(
            enabled=_bool(table["enabled"], f"{field}.enabled"),
            max_input_bytes=_int(table["max_input_bytes"], f"{field}.max_input_bytes",
                                 4096, 1 << 40),
            max_records=_int(table["max_records"], f"{field}.max_records", 1, 1_000_000_000),
            shard_records=_int(table["shard_records"], f"{field}.shard_records", 1, 5000),
            shard_bytes=_int(table["shard_bytes"], f"{field}.shard_bytes", 4096, 8 * 1024 * 1024),
            page_size=_int(table["page_size"], f"{field}.page_size", 1, 200),
            max_page_size=_int(table["max_page_size"], f"{field}.max_page_size", 1, 200),
        )
        if result.page_size > result.max_page_size:
            raise ValueError(f"{field}.page_size must not exceed max_page_size")
        if result.shard_bytes > result.max_input_bytes:
            raise ValueError(f"{field}.shard_bytes must not exceed max_input_bytes")
        return result


@dataclass(frozen=True, slots=True)
class InferenceSecurityReviewSettings:
    rounds: RoundSettings
    teams: TeamSettings
    lanes: LaneSettings
    packages: PackageAssemblySettings
    budgets: BudgetSettings
    retry: RetrySettings
    models: Mapping[str, ModelProfileSettings]
    roles: Mapping[Role, RoleSettings]
    routing: RoutingSettings
    scoring: ScoringSettings
    poc: PocSettings
    # Lane B review-unit rank weights (``settings.ranking``); semantic, defaults reproduce rank/2.
    ranking: RankWeights = RankWeights()
    # Closed red-discovery-result/1 limits (``settings.red_output``); semantic: they decide admission.
    red_output: RedOutputLimits = RedOutputLimits()
    # ship-block-policy/1 thresholds (``settings.ship_block``, decision 1) and verifier model
    # distinctness (``settings.verification``, decision 2); both semantic.
    ship_block: ShipBlockSettings = ShipBlockSettings()
    verification: VerificationSettings = VerificationSettings()
    # Which of the club's claims are verified (``settings.club_verification``); never in the semantic view: it changes
    # no question, so a limit that is raised later keeps the answers already there. Absent means all.
    club_verification: ClubVerificationSettings = ClubVerificationSettings()
    # Lead severity triage (``settings.triage``, review/lead_triage.py); semantic. Absent means off.
    triage: TriageSettings = TriageSettings()
    # First check of leads before the full review (``settings.first_check``, review/lead_first_check.py);
    # semantic. Absent means off.
    first_check: FirstCheckSettings = FirstCheckSettings()
    # Quick rating of the candidate issues before they are vetted (``settings.pre_vetting``, review/pre_vetting.py).
    pre_vetting: PreVettingSettings = PreVettingSettings()
    # Model answers about unknown reachability (``settings.reach_judgments``, review/reach_judgments.py); semantic.
    # Absent means off.
    reach_judgments: ReachJudgmentSettings = ReachJudgmentSettings()
    # Hunting campaign planner (``settings.hunting``, review/hunt_plan.py; T-5030 first piece); semantic. Absent
    # means the deterministic rank selects hunt units.
    hunting: HuntingSettings = HuntingSettings()
    # PoC candidates the handoff lists (review-judge-and-poc.md section 4); semantic.
    poc_candidates: PocCandidateSettings = PocCandidateSettings()
    attack_chains: AttackChainSettings = AttackChainSettings()
    # Source dispositions (``settings.source_dispositions``, T-165): which accepted source files the review
    # lanes reason over; semantic. Absent means every file is first-party.
    source_dispositions: SourceDispositions = SourceDispositions()
    # Lead filters (``settings.lead_filters``, T-167): stylistic rule classes that are never leads; semantic.
    lead_filters: LeadFilters = LeadFilters()
    # Scoped proposition/polarity warrants (``settings.warrant_policy``, T-152); semantic, off by default.
    warrant_policy: WarrantPolicySettings = WarrantPolicySettings()
    # Blue-cell result memo (``settings.result_cache``); capacity, never in the semantic view.
    result_cache: ResultCacheSettings = ResultCacheSettings()
    decision_audit: DecisionAuditSettings = DecisionAuditSettings()
    bounded_club: ClubRegister | None = None

    @property
    def judge(self) -> JudgeSettings | None:
        """The adjudication judge's settings when the role is configured and enabled, else ``None``."""
        configured = self.roles.get(Role.ADJUDICATION_JUDGE)
        return configured if isinstance(configured, JudgeSettings) and configured.enabled else None

    @property
    def r3_tiebreak_enabled(self) -> bool:
        """Whether R3 verifier+judge conflict resolution is enabled on an active adjudication judge."""
        return bool(self.judge and self.judge.r3_tiebreak_enabled)

    def verifier_distinctness(self) -> dict[str, Any]:
        """How the configured verifier profile relates to the red roles' profiles.

        ``distinct`` is true when the ``independent_verifier`` profile's (provider, model) differs
        from every red role's. With the requirement on and ``distinct`` false, every ship-blocking
        candidate is published pending distinct verification; ``warning`` names that state.
        """
        verifier = self.profile_for(Role.INDEPENDENT_VERIFIER)
        verifiers = self.verifier_slots()
        reds = {role.value: self.profile_for(role) for role in sorted(RED_ROLES, key=lambda item: item.value)}
        same = sorted(role for role, profile in reds.items()
                      if (profile.provider, profile.model) == (verifier.provider, verifier.model))
        if len(verifiers) > 1:
            red_models = {(profile.provider, profile.model) for profile in reds.values()}
            if any((item.provider, item.model) not in red_models for item in verifiers):
                same = []                    # one confirming verifier that is no finder is enough
        required = self.verification.require_distinct_model_for_ship_blocking
        warning = None
        if required and same:
            warning = (f"verification.require_distinct_model_for_ship_blocking is on but the independent_verifier "
                       f"profile resolves to the same model ({verifier.provider}/{verifier.model}) as "
                       f"{', '.join(same)}; ship-blocking candidates will be published as "
                       "ship_blocking_pending_distinct_verification")
        return {"require_distinct_model_for_ship_blocking": required,
                "verifier": {"provider": verifier.provider, "model": verifier.model},
                "red": {role: {"provider": profile.provider, "model": profile.model} for role, profile in reds.items()},
                "distinct": not same, "warning": warning,
                **({"verifiers": [{"profile": item.name, "provider": item.provider, "model": item.model}
                                  for item in verifiers]} if len(verifiers) > 1 else {})}

    def verifier_slots(self) -> tuple[VerifierSlot, ...]:
        """The independent verifiers every claim is checked by, in their configured order."""
        configured = self.roles.get(Role.INDEPENDENT_VERIFIER)
        names = self.verification.independent_verifiers or (configured.model_profile if configured else "default",)
        return tuple(VerifierSlot(name, self.models[name].provider, self.models[name].model) for name in names)

    def profile_for(self, role: Role) -> ModelProfileSettings:
        """The model profile a role uses; an unconfigured role uses ``default``."""
        configured = self.roles.get(Role(role))
        return self.models[configured.model_profile if configured else "default"]

    def as_document(self) -> dict[str, Any]:
        """Canonical JSON-compatible form of every setting."""
        document = _jsonable(self)
        if not self.verification.independent_verifiers:
            del document["verification"]["independent_verifiers"]  # One verifier: identities are unchanged.
        if self.budgets.page_size is None:
            del document["budgets"]["page_size"]
        if not self.budgets.stage_stall_seconds:
            del document["budgets"]["stage_stall_seconds"]
        if self.bounded_club is None:
            del document["bounded_club"]  # Keep pre-register configuration and semantic identities unchanged.
        if self.first_check == FirstCheckSettings():
            del document["first_check"]  # Same: a configuration without the section keeps its identities.
        if self.pre_vetting == PreVettingSettings():
            del document["pre_vetting"]
        if self.reach_judgments == ReachJudgmentSettings():
            del document["reach_judgments"]
        if self.club_verification == ClubVerificationSettings():
            del document["club_verification"]
        return document


def _jsonable(value: Any) -> Any:
    if hasattr(value, "__dataclass_fields__"):
        fields = {name: _jsonable(getattr(value, name)) for name in value.__dataclass_fields__}
        if isinstance(value, ClubQuestion) and not value.preconditions:
            del fields["preconditions"]
        if isinstance(value, (ClubQuestion, ClubNomination)):
            return {name: item for name, item in fields.items() if item is not None}
        return fields
    if isinstance(value, Mapping):
        return {str(key): _jsonable(item) for key, item in sorted(value.items(), key=lambda pair: str(pair[0]))}
    if isinstance(value, (list, tuple)):
        return [_jsonable(item) for item in value]
    if isinstance(value, Role):
        return value.value
    return value


def semantic_settings_view(settings: InferenceSecurityReviewSettings) -> dict[str, Any]:
    """Model semantics only; capacity and audit-publication settings have separate identities.

    Pool limits live outside job settings and are therefore never part of this view.
    """
    document = settings.as_document()
    del document["teams"]["review_teams"]
    del document["result_cache"]
    del document["decision_audit"]
    document.pop("club_verification", None)
    if not settings.rounds.selective_followup_enabled:
        document["rounds"].pop("selective_followup_enabled", None)
    if not settings.rounds.max_reanalysis_bounces:
        document["rounds"].pop("max_reanalysis_bounces", None)
    if not settings.lanes.hunt_scanner_blind:
        del document["lanes"]["hunt_scanner_blind"]
    if not settings.lanes.hunt_unit_keys:
        del document["lanes"]["hunt_unit_keys"]
    if settings.packages.max_leads_per_package == 16:
        document["packages"].pop("max_leads_per_package", None)
    if settings.packages.max_operations_per_hunt_package == 10:
        document["packages"].pop("max_operations_per_hunt_package", None)
    if not settings.packages.max_view_setup_bytes:          # as before it was added, for reviews that have none
        for name in ("max_view_setup_bytes", "max_view_setup_lines"):
            del document["packages"][name]
    if not settings.packages.max_view_caller_bytes:         # likewise
        for name in ("max_view_caller_bytes", "max_view_caller_lines", "max_view_callers"):
            del document["packages"][name]
    if settings.ranking.model_check == RankWeights().model_check:
        document["ranking"].pop("model_check", None)       # added later: older reviews keep their identity
    if not settings.scoring.assume_real:
        document["scoring"].pop("assume_real", None)
    if "first_check" in document:
        for name in ("max_unusable_share", "max_questions"):    # they stop the job, and change no result
            del document["first_check"][name]
        for name in ("admit_not_real", "outage_fallback_model", "second_opinion_profile"):
            if not getattr(settings.first_check, name):
                del document["first_check"][name]
        if not settings.first_check.max_setup_bytes:
            del document["first_check"]["max_setup_lines"]
        for name in ("max_setup_bytes", "max_context_setup_bytes"):
            if not getattr(settings.first_check, name):
                del document["first_check"][name]
        if not settings.first_check.third_look:
            for name in [name for name in document["first_check"] if name.startswith("third_look")]:
                del document["first_check"][name]
        if settings.first_check.check_admitted == "none":
            del document["first_check"]["check_admitted"]
    judge = settings.roles.get(Role.ADJUDICATION_JUDGE)
    if isinstance(judge, JudgeSettings) and not judge.r3_tiebreak_enabled:
        document["roles"][Role.ADJUDICATION_JUDGE.value].pop("r3_tiebreak_enabled", None)
    return {"schema": SEMANTIC_VIEW_SCHEMA, "settings": document}


def semantic_settings_sha256(settings: InferenceSecurityReviewSettings) -> str:
    encoded = json.dumps(semantic_settings_view(settings), sort_keys=True, separators=(",", ":"),
                         ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _model_profile(name: str, value: object) -> ModelProfileSettings:
    field = f"{_PREFIX}.models.{name}"
    table = _table(value, field, {"provider", "model", "reasoning", "max_input_tokens", "max_output_tokens",
                                  "max_queries", "max_turns", "timeout_seconds"},
                   {"retries", "enabled", "thinking_min_output_tokens"})
    reasoning = table["reasoning"]
    if reasoning not in REASONING_LEVELS:
        raise ValueError(f"{field}.reasoning must be one of: {', '.join(REASONING_LEVELS)}")
    return ModelProfileSettings(
        provider=_str(table["provider"], f"{field}.provider"),
        model=_str(table["model"], f"{field}.model"),
        reasoning=reasoning,
        max_input_tokens=_int(table["max_input_tokens"], f"{field}.max_input_tokens", 1, 2_000_000),
        max_output_tokens=_int(table["max_output_tokens"], f"{field}.max_output_tokens", 1, 1_000_000),
        max_queries=_int(table["max_queries"], f"{field}.max_queries", 0, 10_000),
        max_turns=_int(table["max_turns"], f"{field}.max_turns", 1, 1_000),
        timeout_seconds=_int(table["timeout_seconds"], f"{field}.timeout_seconds", 1, 86_400),
        retries=_int(table.get("retries", 0), f"{field}.retries", 0, 10),
        enabled=_bool(table.get("enabled", True), f"{field}.enabled"),
        thinking_min_output_tokens=_int(table.get("thinking_min_output_tokens", 0),
                                        f"{field}.thinking_min_output_tokens", 0, 1_000_000),
    )


def _role(name: str, value: object, profiles: Mapping[str, ModelProfileSettings]) -> tuple[Role, RoleSettings]:
    field = f"{_PREFIX}.roles.{name}"
    try:
        role = Role(name)
    except ValueError as exc:
        raise ValueError(f"{_PREFIX}.roles has unknown role: {name}") from exc
    judge_keys = {"when", "judges_per_claim", "enabled", "max_why_chars", "max_cited_rows_per_side",
                  "max_cited_row_chars", "r3_tiebreak_enabled"}
    table = _table(value, field, {"model_profile", "workers"},
                   {"require_distinct_from_roles"} | (judge_keys if role is Role.ADJUDICATION_JUDGE else set()))
    profile = _str(table["model_profile"], f"{field}.model_profile", _PROFILE)
    if profile not in profiles:
        raise ValueError(f"{field}.model_profile names an unconfigured model profile: {profile}")
    distinct = _choices(table.get("require_distinct_from_roles", []), f"{field}.require_distinct_from_roles",
                        tuple(item.value for item in Role), empty=True)
    if role.value in distinct:
        raise ValueError(f"{field}.require_distinct_from_roles must not name the role itself")
    workers = _int(table["workers"], f"{field}.workers", 1, 64)
    if role is Role.ADJUDICATION_JUDGE:
        when = table.get("when", "all")
        if when not in JUDGE_WHEN:
            raise ValueError(f"{field}.when must be one of: {', '.join(JUDGE_WHEN)}")
        return role, JudgeSettings(
            profile, workers, tuple(Role(item) for item in distinct), when,
            _int(table.get("judges_per_claim", 1), f"{field}.judges_per_claim", 1, 5),
            _bool(table.get("enabled", True), f"{field}.enabled"),
            _int(table.get("max_why_chars", 600), f"{field}.max_why_chars", 1, 2000),
            _int(table.get("max_cited_rows_per_side", 12), f"{field}.max_cited_rows_per_side", 1, 32),
            _int(table.get("max_cited_row_chars", 400), f"{field}.max_cited_row_chars", 50, 2000),
            _bool(table.get("r3_tiebreak_enabled", False), f"{field}.r3_tiebreak_enabled"))
    return role, RoleSettings(profile, workers, tuple(Role(item) for item in distinct))


def _scoring(value: object) -> ScoringSettings:
    field = f"{_PREFIX}.scoring"
    if isinstance(value, Mapping) and "cwe_impact_classes" in value:
        raise ValueError(f"{field}.cwe_impact_classes was replaced by {field}.cwe_impact_overrides: impact classes "
                         "are derived from the pinned MITRE CWE catalog and the table lists only exceptions")
    table = _table(value, field, {"enabled_providers", "priority_policy", "override_policy", "providers"},
                   {"cwe_impact_overrides", "assume_real"})
    enabled = _choices(table["enabled_providers"], f"{field}.enabled_providers", SCORING_PROVIDERS)
    providers_value = table["providers"]
    if not isinstance(providers_value, Mapping):
        raise ValueError(f"{field}.providers must be a table")
    providers: dict[str, ScoringProviderSettings] = {}
    for name, provider_value in providers_value.items():
        provider_field = f"{field}.providers.{name}"
        if name not in SCORING_PROVIDERS:
            raise ValueError(f"{field}.providers has unknown provider: {name}")
        if name not in enabled:
            raise ValueError(f"{provider_field} configures a provider that is not enabled")
        is_cvss = name in {"cvss_v4", "cvss_v31_compat"}
        is_matrix = name == "application_risk_matrix"
        provider = _table(provider_value, provider_field, {"implementation"},
                          {"metric_groups"} if is_cvss else set(RISK_MODEL_KEYS) if is_matrix else set())
        groups = _choices(provider.get("metric_groups", ["base"] if is_cvss else []),
                          f"{provider_field}.metric_groups", CVSS_METRIC_GROUPS, empty=not is_cvss)
        if is_cvss and "base" not in groups:
            raise ValueError(f"{provider_field}.metric_groups must include base")
        implementation = _str(provider["implementation"], f"{provider_field}.implementation", _RULE_ID)
        model = None
        if is_matrix:
            if implementation not in RISK_MATRIX_IMPLEMENTATIONS:
                raise ValueError(f"{provider_field}.implementation must be one of: "
                                 f"{', '.join(RISK_MATRIX_IMPLEMENTATIONS)}")
            if implementation == "application_risk_matrix/3":
                model = _risk_model(provider, provider_field)
            elif set(provider) & set(RISK_MODEL_KEYS):
                raise ValueError(f"{provider_field}: application_risk_matrix/1 takes no "
                                 f"{'/'.join(RISK_MODEL_KEYS)} tables")
        providers[name] = ScoringProviderSettings(implementation, groups, model)
    return ScoringSettings(
        enabled_providers=enabled,
        priority_policy=_str(table["priority_policy"], f"{field}.priority_policy", _RULE_ID),
        override_policy=_str(table["override_policy"], f"{field}.override_policy", _RULE_ID),
        providers=MappingProxyType(providers),
        cwe_impact_overrides=_impact_overrides(table.get("cwe_impact_overrides", {}),
                                               f"{field}.cwe_impact_overrides"),
        assume_real=_bool(table.get("assume_real", False), f"{field}.assume_real"),
    )


def _impact_overrides(value: object, field: str) -> Mapping[str, ImpactOverride]:
    """Exceptions to ``cwe-impact-derivation/1``: ``"CWE-n" = { impact_class = "...", reason = "..." }``."""
    if not isinstance(value, Mapping):
        raise ValueError(f"{field} must be a table")
    overrides: dict[str, ImpactOverride] = {}
    for cwe, entry_value in value.items():
        if not isinstance(cwe, str) or not _CWE.fullmatch(cwe):
            raise ValueError(f"{field} has an invalid CWE id: {cwe}")
        entry = _table(entry_value, f"{field}.{cwe}", {"impact_class", "reason"})
        if entry["impact_class"] not in IMPACT_CLASSES:
            raise ValueError(f"{field}.{cwe}.impact_class must be one of: {', '.join(IMPACT_CLASSES)}")
        reason = entry["reason"]
        if not isinstance(reason, str) or not reason.strip() or len(reason) > MAX_OVERRIDE_REASON:
            raise ValueError(f"{field}.{cwe}.reason must be a non-empty string of at most "
                             f"{MAX_OVERRIDE_REASON} characters")
        overrides[cwe] = ImpactOverride(entry["impact_class"], reason)
    return MappingProxyType(dict(sorted(overrides.items())))


def _risk_model(provider: Mapping[str, Any], field: str) -> RiskModel:
    """``application_risk_matrix/3`` model; an absent table keeps its documented default whole."""
    dimensions: dict[str, DimensionModel] = {}
    for name in ("exploitability", "environmental"):
        default = DEFAULT_MODEL_DOCUMENT[name]
        value = _table(provider.get(name, default), f"{field}.{name}", {"points", "bands"})
        points = value["points"]
        if not isinstance(points, Mapping) or any(not isinstance(table, Mapping) for table in points.values()):
            raise ValueError(f"{field}.{name}.points must be a table of factor tables")
        try:
            dimensions[name] = DimensionModel(name, points, value["bands"])
        except ValueError as exc:
            raise ValueError(f"{field}.{exc}") from exc
    matrix = provider.get("technical_severity", DEFAULT_MODEL_DOCUMENT["technical_severity"])
    if not isinstance(matrix, Mapping):
        raise ValueError(f"{field}.technical_severity must be a table")
    try:
        return RiskModel(dimensions["exploitability"], dimensions["environmental"], matrix)
    except ValueError as exc:
        raise ValueError(f"{field}.{exc}") from exc


_POC_DENY_ONLY = ("allow_host_execution", "allow_production_services", "allow_real_credentials",
                  "allow_privileged_containers", "allow_docker_socket", "allow_deploy_sign_publish")
_POC_REQUIRED_TRUE = ("require_target_authorization", "require_isolation", "read_only_target")


def _poc(value: object, enabled_providers: tuple[str, ...]) -> PocSettings:
    field = f"{_PREFIX}.poc"
    table = _table(value, field, {"execution_enabled", "network", "max_attempts_per_claim", "cpu_limit",
                                  "memory_mb", "timeout_seconds", "scratch_mb", "eligibility_rules",
                                  *_POC_DENY_ONLY, *_POC_REQUIRED_TRUE})
    flags = {name: _bool(table[name], f"{field}.{name}")
             for name in ("execution_enabled", *_POC_DENY_ONLY, *_POC_REQUIRED_TRUE)}
    # Configuration may narrow, never widen, the default-deny proof-of-trigger policy.
    for name in _POC_DENY_ONLY:
        if flags[name]:
            raise ValueError(f"{field}.{name} must be false; the proof-of-trigger policy cannot be widened")
    for name in _POC_REQUIRED_TRUE:
        if not flags[name]:
            raise ValueError(f"{field}.{name} must be true; the proof-of-trigger policy cannot be widened")
    if table["network"] != "none":
        raise ValueError(f"{field}.network must be none")
    cpu = table["cpu_limit"]
    if type(cpu) not in {int, float} or not math.isfinite(cpu) or not 0 < cpu <= 8:
        raise ValueError(f"{field}.cpu_limit must be a number in (0, 8]")
    rules_value = table["eligibility_rules"]
    if not isinstance(rules_value, list) or len(rules_value) > 32:
        raise ValueError(f"{field}.eligibility_rules must be an array of at most 32 tables")
    rules: list[PocEligibilityRule] = []
    for index, rule_value in enumerate(rules_value):
        rule_field = f"{field}.eligibility_rules[{index}]"
        rule = _table(rule_value, rule_field, {"provider", "field", "operator", "values"})
        if rule["provider"] not in enabled_providers:
            raise ValueError(f"{rule_field}.provider must name an enabled scoring provider")
        if rule["operator"] not in ELIGIBILITY_OPERATORS:
            raise ValueError(f"{rule_field}.operator must be one of: {', '.join(ELIGIBILITY_OPERATORS)}")
        values = rule["values"]
        if (not isinstance(values, list) or not values or len(set(values)) != len(values) or
                any(not isinstance(item, str) or not _IDENTIFIER.fullmatch(item) for item in values)):
            raise ValueError(f"{rule_field}.values must be a non-empty array of distinct strings")
        rules.append(PocEligibilityRule(rule["provider"], _str(rule["field"], f"{rule_field}.field", _FIELD),
                                        rule["operator"], tuple(values)))
    return PocSettings(
        **flags,
        network="none",
        max_attempts_per_claim=_int(table["max_attempts_per_claim"], f"{field}.max_attempts_per_claim", 1, 3),
        cpu_limit=float(cpu),
        memory_mb=_int(table["memory_mb"], f"{field}.memory_mb", 64, 16_384),
        timeout_seconds=_int(table["timeout_seconds"], f"{field}.timeout_seconds", 1, 3_600),
        scratch_mb=_int(table["scratch_mb"], f"{field}.scratch_mb", 1, 16_384),
        eligibility_rules=tuple(rules),
    )


# Settings that only frozen snapshots still have, by table; the value says whether 0 is refused.
_RETIRED_KEYS: dict[str, dict[str, bool]] = {
    "attack_chains": {"max_challenge_cells": False, "max_queries": True, "max_turns": True},
    "packages": {"hunt_max_menu_partitions": False, "hunt_menu_partition_size": True},
}


def parse_frozen_inference_review_settings(value: Mapping[str, Any]) -> InferenceSecurityReviewSettings:
    """Parse frozen run-snapshot inference settings, stripping valid retired operational keys."""
    for name, retired in _RETIRED_KEYS.items() if isinstance(value, Mapping) else ():
        table = value.get(name)
        if not isinstance(table, Mapping) or retired.keys().isdisjoint(table):
            continue
        for key, strictly_positive in retired.items():
            if key in table:
                item = table[key]
                if type(item) is not int or (item <= 0 if strictly_positive else item < 0):
                    raise ValueError(f"jobs.job_inference_security_review.settings.{name}.{key} is invalid")
        value = {**value, name: {key: item for key, item in table.items() if key not in retired}}
    return parse_inference_review_settings(value)


def parse_inference_review_settings(value: Mapping[str, Any]) -> InferenceSecurityReviewSettings:
    """Validate ``jobs.job_inference_security_review.settings`` into frozen typed settings."""
    settings = _table(value, _PREFIX, {"rounds", "teams", "lanes", "packages", "budgets", "retry", "models",
                                       "roles", "routing", "scoring", "poc"},
                      {"ranking", "red_output", "ship_block", "verification", "triage", "poc_candidates",
                       "attack_chains", "result_cache", "decision_audit", "source_dispositions",
                       "lead_filters", "warrant_policy", "hunting", "bounded_club", "first_check",
                       "pre_vetting", "reach_judgments", "club_verification"})

    field = f"{_PREFIX}.rounds"
    rounds_value = _table(settings["rounds"], field, {"max_rounds", "stable_rounds_required",
                                                      "max_active_claims", "max_attack_chains"},
                          {"selective_followup_enabled", "max_reanalysis_bounces"})
    rounds = RoundSettings(
        max_rounds=_int(rounds_value["max_rounds"], f"{field}.max_rounds", 1, 16),
        stable_rounds_required=_int(rounds_value["stable_rounds_required"],
                                    f"{field}.stable_rounds_required", 1, 16),
        max_active_claims=_int(rounds_value["max_active_claims"], f"{field}.max_active_claims", 1, 100_000),
        max_attack_chains=parse_count_limit(rounds_value["max_attack_chains"], f"{field}.max_attack_chains", 0),
        selective_followup_enabled=_bool(rounds_value.get("selective_followup_enabled", False),
                                         f"{field}.selective_followup_enabled"),
        max_reanalysis_bounces=_int(rounds_value.get("max_reanalysis_bounces", 0),
                                    f"{field}.max_reanalysis_bounces", 0, 4),
    )

    field = f"{_PREFIX}.teams"
    teams_value = _table(settings["teams"], field, {"review_teams", "red_per_team", "blue_per_team",
                                                    "verifier_per_team"})
    teams = TeamSettings(
        review_teams=parse_count_or_auto(teams_value["review_teams"], f"{field}.review_teams", 1, 64),
        red_per_team=_int(teams_value["red_per_team"], f"{field}.red_per_team", 1, 16),
        blue_per_team=_int(teams_value["blue_per_team"], f"{field}.blue_per_team", 0, 16),   # 0: refuter opt-in (v3 D8)
        verifier_per_team=_int(teams_value["verifier_per_team"], f"{field}.verifier_per_team", 1, 16),
    )

    field = f"{_PREFIX}.lanes"
    lanes_value = _table(settings["lanes"], field, {
        "lead_admission", "lead_budget_share", "lead_max_claims_per_package", "hunt_max_units",
        "hunt_max_claims_per_package", "hunt_panel_rule", "incomplete_gap_ratio"},
        {"lead_admission_kev", "lead_admission_basis", "exploration_enabled", "exploration_reserve",
         "hunt_scanner_blind", "hunt_unit_keys"})
    basis = lanes_value.get("lead_admission_basis", "either")
    if not isinstance(basis, str) or basis not in LEAD_ADMISSION_BASES:
        raise ValueError(f"{field}.lead_admission_basis must be one of: {', '.join(LEAD_ADMISSION_BASES)}")
    raw_unit_keys = lanes_value.get("hunt_unit_keys", [])
    if not isinstance(raw_unit_keys, list) or any(not isinstance(item, str) for item in raw_unit_keys):
        raise ValueError(f"{field}.hunt_unit_keys must be an array of strings")
    lanes = LaneSettings(
        lead_admission=_choices(lanes_value["lead_admission"], f"{field}.lead_admission", REPORTED_SEVERITIES),
        lead_budget_share=_ratio(lanes_value["lead_budget_share"], f"{field}.lead_budget_share"),
        lead_max_claims_per_package=_int(lanes_value["lead_max_claims_per_package"],
                                         f"{field}.lead_max_claims_per_package", 1, 100),
        hunt_max_units=parse_count_limit(lanes_value["hunt_max_units"], f"{field}.hunt_max_units", 0, 100_000),
        hunt_max_claims_per_package=_int(lanes_value["hunt_max_claims_per_package"],
                                         f"{field}.hunt_max_claims_per_package", 1, 100),
        hunt_panel_rule=_str(lanes_value["hunt_panel_rule"], f"{field}.hunt_panel_rule", _RULE_ID),
        incomplete_gap_ratio=_ratio(lanes_value["incomplete_gap_ratio"], f"{field}.incomplete_gap_ratio"),
        lead_admission_kev=_bool(lanes_value.get("lead_admission_kev", True), f"{field}.lead_admission_kev"),
        lead_admission_basis=basis,
        exploration_enabled=_bool(lanes_value.get("exploration_enabled", False), f"{field}.exploration_enabled"),
        exploration_reserve=_int(lanes_value.get("exploration_reserve", 1), f"{field}.exploration_reserve", 1, 100_000),
        hunt_scanner_blind=_bool(lanes_value.get("hunt_scanner_blind", False), f"{field}.hunt_scanner_blind"),
        hunt_unit_keys=tuple(raw_unit_keys),
    )

    field = f"{_PREFIX}.packages"
    packages_value = _table(settings["packages"], field, {
        "unit_max_files", "max_context_entries", "max_package_bytes",
        "max_page_size", "max_pages", "max_depth", "max_memory_context_entries", "max_callers", "caller_depth",
        "max_view_bytes", "max_view_source_lines", "max_view_type_declarations",
        "slice_strategies", "max_slice_lines", "max_slice_lines_per_function"},
        {"max_operation_records", "max_behavior_artifact_bytes", "lead_cluster_lines",
         "max_view_setup_bytes", "max_view_setup_lines",
         "max_view_caller_bytes", "max_view_caller_lines", "max_view_callers",
         "max_leads_per_package", "max_operations_per_hunt_package"})
    slice_strategies = packages_value["slice_strategies"]
    if not isinstance(slice_strategies, list):
        raise ValueError(f"{field}.slice_strategies must be an array of strategy names")
    max_slice_lines = _int(packages_value["max_slice_lines"], f"{field}.max_slice_lines", 1, 2000)
    packages = PackageAssemblySettings(
        unit_max_files=_int(packages_value["unit_max_files"], f"{field}.unit_max_files", 1, 100_000),
        max_context_entries=_int(packages_value["max_context_entries"], f"{field}.max_context_entries", 1, 10_000),
        max_package_bytes=_int(packages_value["max_package_bytes"], f"{field}.max_package_bytes", 1, 16 * 1024 * 1024),
        max_page_size=_int(packages_value["max_page_size"], f"{field}.max_page_size", 1, 100),
        max_pages=_int(packages_value["max_pages"], f"{field}.max_pages", 1, 100),
        max_depth=_int(packages_value["max_depth"], f"{field}.max_depth", 1, 8),
        max_memory_context_entries=_int(packages_value["max_memory_context_entries"],
                                        f"{field}.max_memory_context_entries", 1, 1_000),
        max_callers=_int(packages_value["max_callers"], f"{field}.max_callers", 1, 1_000),
        caller_depth=_int(packages_value["caller_depth"], f"{field}.caller_depth", 1, 4),
        slice_strategies=validate_slice_strategies(slice_strategies, f"{field}.slice_strategies"),
        max_slice_lines=max_slice_lines,
        max_slice_lines_per_function=_int(packages_value["max_slice_lines_per_function"],
                                          f"{field}.max_slice_lines_per_function", 1, max_slice_lines),
        max_view_bytes=_int(packages_value["max_view_bytes"], f"{field}.max_view_bytes", 4096, 1024 * 1024),
        max_view_source_lines=_int(packages_value["max_view_source_lines"], f"{field}.max_view_source_lines", 10, 2000),
        max_view_type_declarations=_int(packages_value["max_view_type_declarations"],
                                        f"{field}.max_view_type_declarations", 0, 32),
        max_view_setup_bytes=_int(packages_value.get("max_view_setup_bytes", 0), f"{field}.max_view_setup_bytes", 0,
                                  256 * 1024),
        max_view_setup_lines=_int(packages_value.get("max_view_setup_lines", 80), f"{field}.max_view_setup_lines", 1,
                                  1_000),
        max_view_caller_bytes=_int(packages_value.get("max_view_caller_bytes", 0), f"{field}.max_view_caller_bytes", 0,
                                   256 * 1024),
        max_view_caller_lines=_int(packages_value.get("max_view_caller_lines", 60), f"{field}.max_view_caller_lines", 5,
                                   400),
        max_view_callers=_int(packages_value.get("max_view_callers", 6), f"{field}.max_view_callers", 1, 40),
        max_operation_records=parse_count_limit(packages_value.get("max_operation_records", 2000),
                                   f"{field}.max_operation_records", 1, 100_000),
        max_behavior_artifact_bytes=parse_count_limit(packages_value.get("max_behavior_artifact_bytes", 32 * 1024 * 1024),
                                         f"{field}.max_behavior_artifact_bytes", 1, 64 * 1024 * 1024),
        lead_cluster_lines=_int(packages_value.get("lead_cluster_lines", 8), f"{field}.lead_cluster_lines", 0, 500),
        max_leads_per_package=_int(packages_value.get("max_leads_per_package", 16),
                                   f"{field}.max_leads_per_package", 1, LEAD_ACCOUNTING_CEILING),
        max_operations_per_hunt_package=_int(packages_value.get("max_operations_per_hunt_package", 10),
                                             f"{field}.max_operations_per_hunt_package", 1, 256),
    )
    field = f"{_PREFIX}.budgets"
    if isinstance(settings["budgets"], Mapping) and "max_cost_usd" in settings["budgets"]:
        raise ValueError(f"{field}.max_cost_usd is not supported: model results report tokens, not cost; "
                         "bound spend with max_input_tokens and max_output_tokens")
    budgets_value = _table(
        settings["budgets"],
        field,
        {
            "budget_team_packages", "max_model_turns", "max_input_tokens", "max_output_tokens",
            "max_retrieval_queries", "timeout_seconds",
        },
        {"min_requests_per_turn", "max_requests_per_turn", "max_window_lines", "page_size", "stage_stall_seconds"},
    )
    min_requests_per_turn = _int(
        budgets_value.get("min_requests_per_turn", 1), f"{field}.min_requests_per_turn", 1, 128)
    max_requests_per_turn = _int(
        budgets_value.get("max_requests_per_turn", 32), f"{field}.max_requests_per_turn", 1, 128)
    if min_requests_per_turn > max_requests_per_turn:
        raise ValueError(f"{field}.min_requests_per_turn must not exceed max_requests_per_turn")
    max_window_lines = _int(
        budgets_value.get("max_window_lines", 240), f"{field}.max_window_lines", 1, 2000)
    budget_page_size = (
        _int(budgets_value["page_size"], f"{field}.page_size", 1, 100)
        if "page_size" in budgets_value
        else None
    )
    if budget_page_size is not None:
        packages = replace(packages, max_page_size=budget_page_size)
    budgets = BudgetSettings(
        budget_team_packages=parse_team_package_budget(budgets_value["budget_team_packages"],
                                                       f"{field}.budget_team_packages"),
        **{name: parse_count_limit(budgets_value[name], f"{field}.{name}") for name in BUDGET_COUNTS},
        timeout_seconds=_int(budgets_value["timeout_seconds"], f"{field}.timeout_seconds", 0),
        min_requests_per_turn=min_requests_per_turn,
        max_requests_per_turn=max_requests_per_turn,
        max_window_lines=max_window_lines,
        page_size=budget_page_size,
        stage_stall_seconds=_int(budgets_value.get("stage_stall_seconds", 0), f"{field}.stage_stall_seconds", 0),
    )
    if not budgets.timeout_seconds and not budgets.stage_stall_seconds:
        raise ValueError(f"{field} needs a timeout_seconds or a stage_stall_seconds above 0")

    field = f"{_PREFIX}.retry"
    retry_value = _table(settings["retry"], field, {"max_attempts", "retry_on_timeout", "retry_on_provider_error",
                                                    "retry_on_invalid_output", "backoff_seconds"})
    backoff = retry_value["backoff_seconds"]
    if (not isinstance(backoff, list) or len(backoff) > 16 or
            any(type(item) is not int or not 0 <= item <= 3_600 for item in backoff) or
            list(backoff) != sorted(backoff)):
        raise ValueError(f"{field}.backoff_seconds must be a non-decreasing array of seconds in [0, 3600]")
    retry = RetrySettings(
        max_attempts=_int(retry_value["max_attempts"], f"{field}.max_attempts", 1, 10),
        retry_on_timeout=_bool(retry_value["retry_on_timeout"], f"{field}.retry_on_timeout"),
        retry_on_provider_error=_bool(retry_value["retry_on_provider_error"], f"{field}.retry_on_provider_error"),
        retry_on_invalid_output=_bool(retry_value["retry_on_invalid_output"], f"{field}.retry_on_invalid_output"),
        backoff_seconds=tuple(backoff),
    )

    models_value = settings["models"]
    if not isinstance(models_value, Mapping) or "default" not in models_value:
        raise ValueError(f"{_PREFIX}.models must be a table with a default profile")
    models = {_str(name, f"{_PREFIX}.models profile name", _PROFILE): _model_profile(name, profile)
              for name, profile in sorted(models_value.items())}
    slow = [name for name, profile in models.items() if profile.timeout_seconds >= budgets.stage_stall_seconds]
    if budgets.stage_stall_seconds and slow:
        raise ValueError(f"{_PREFIX}.models: timeout_seconds must be shorter than budgets.stage_stall_seconds: "
                         + ", ".join(slow))

    roles_value = settings["roles"]
    if not isinstance(roles_value, Mapping):
        raise ValueError(f"{_PREFIX}.roles must be a table")
    roles = dict(_role(str(name), role_value, models) for name, role_value in sorted(roles_value.items()))

    field = f"{_PREFIX}.routing"
    routing_value = _table(settings["routing"], field, {"persona_rule", "stack_rule"})
    routing = RoutingSettings(_str(routing_value["persona_rule"], f"{field}.persona_rule", _RULE_ID),
                              _str(routing_value["stack_rule"], f"{field}.stack_rule", _RULE_ID))

    scoring = _scoring(settings["scoring"])
    triage = TriageSettings.from_mapping(settings.get("triage"), f"{_PREFIX}.triage")
    if triage.enabled and triage.model_profile not in models:
        raise ValueError(f"{_PREFIX}.triage.model_profile names an unconfigured model profile: "
                         f"{triage.model_profile}")
    if triage.enabled and models[triage.model_profile].max_queries != 0:
        raise ValueError(f"{_PREFIX}.models.{triage.model_profile}.max_queries must be 0: lead triage grants no "
                         "retrieval")
    first_check = FirstCheckSettings.from_mapping(settings.get("first_check"), f"{_PREFIX}.first_check")
    if first_check.enabled and first_check.model_profile not in models:
        raise ValueError(f"{_PREFIX}.first_check.model_profile names an unconfigured model profile: "
                         f"{first_check.model_profile}")
    if first_check.enabled and models[first_check.model_profile].max_queries != 0:
        raise ValueError(f"{_PREFIX}.models.{first_check.model_profile}.max_queries must be 0: the first check "
                         "grants no retrieval")
    if first_check.enabled and first_check.third_look:
        name = first_check.third_look_profile
        if name not in models:
            raise ValueError(f"{_PREFIX}.first_check.third_look_profile names an unconfigured model profile: {name}")
        if models[name].max_queries != 0:
            raise ValueError(f"{_PREFIX}.models.{name}.max_queries must be 0: the third look asks for source in its "
                             "answer")
    if first_check.enabled and (name := first_check.second_opinion_profile):
        if name not in models:
            raise ValueError(f"{_PREFIX}.first_check.second_opinion_profile names an unconfigured model profile: {name}")
        if models[name].max_queries != 0:
            raise ValueError(f"{_PREFIX}.models.{name}.max_queries must be 0: a second opinion grants no retrieval")
    pre_vetting = PreVettingSettings.from_mapping(settings.get("pre_vetting"), f"{_PREFIX}.pre_vetting")
    if "pre_vetting" in settings:
        if pre_vetting.model_profile not in models:
            raise ValueError(f"{_PREFIX}.pre_vetting.model_profile names an unconfigured model profile: "
                             f"{pre_vetting.model_profile}")
        if models[pre_vetting.model_profile].max_queries != 0:
            raise ValueError(f"{_PREFIX}.models.{pre_vetting.model_profile}.max_queries must be 0: the rating before "
                             "vetting grants no retrieval")
    reach_judgments = ReachJudgmentSettings.from_mapping(settings.get("reach_judgments"), f"{_PREFIX}.reach_judgments")
    if reach_judgments.enabled and reach_judgments.model_profile not in models:
        raise ValueError(f"{_PREFIX}.reach_judgments.model_profile names an unconfigured model profile: "
                         f"{reach_judgments.model_profile}")
    if reach_judgments.enabled and models[reach_judgments.model_profile].max_queries != 0:
        raise ValueError(f"{_PREFIX}.models.{reach_judgments.model_profile}.max_queries must be 0: the reachability "
                         "questions grant no retrieval")
    hunting = HuntingSettings.from_mapping(settings.get("hunting"), f"{_PREFIX}.hunting")
    if hunting.enabled and hunting.planner_profile not in models:
        raise ValueError(f"{_PREFIX}.hunting.planner_profile names an unconfigured model profile: "
                         f"{hunting.planner_profile}")
    if hunting.enabled and models[hunting.planner_profile].max_queries != 0:
        raise ValueError(f"{_PREFIX}.models.{hunting.planner_profile}.max_queries must be 0: the hunt planner "
                         "grants no retrieval")
    verifier_role = roles.get(Role.INDEPENDENT_VERIFIER)
    verification = VerificationSettings.from_mapping(
        settings.get("verification"), f"{_PREFIX}.verification").checked_against(
            f"{_PREFIX}.verification", verifier_role.model_profile if verifier_role else "default", models)
    return InferenceSecurityReviewSettings(
        rounds=rounds, teams=teams, lanes=lanes, packages=packages, budgets=budgets, retry=retry,
        models=MappingProxyType(models), roles=MappingProxyType(roles), routing=routing,
        scoring=scoring, poc=_poc(settings["poc"], scoring.enabled_providers),
        ranking=RankWeights.from_mapping(settings.get("ranking", {}), f"{_PREFIX}.ranking"),
        red_output=RedOutputLimits.from_mapping(settings.get("red_output", {}), f"{_PREFIX}.red_output"),
        ship_block=ShipBlockSettings.from_mapping(settings.get("ship_block"), f"{_PREFIX}.ship_block",
                                                  known_families=LEAD_FAMILIES),
        verification=verification,
        club_verification=ClubVerificationSettings.from_mapping(
            settings.get("club_verification"), f"{_PREFIX}.club_verification"),
        triage=triage,
        first_check=first_check,
        pre_vetting=pre_vetting,
        reach_judgments=reach_judgments,
        hunting=hunting,
        poc_candidates=PocCandidateSettings.from_mapping(settings.get("poc_candidates"), f"{_PREFIX}.poc_candidates"),
        attack_chains=AttackChainSettings.from_mapping(settings.get("attack_chains")),
        source_dispositions=SourceDispositions.from_mapping(settings.get("source_dispositions"),
                                                            f"{_PREFIX}.source_dispositions"),
        lead_filters=LeadFilters.from_mapping(settings.get("lead_filters"), f"{_PREFIX}.lead_filters"),
        warrant_policy=WarrantPolicySettings.from_mapping(settings.get("warrant_policy"),
                                                          f"{_PREFIX}.warrant_policy"),
        result_cache=ResultCacheSettings.from_mapping(settings.get("result_cache"), f"{_PREFIX}.result_cache"),
        decision_audit=DecisionAuditSettings.from_mapping(settings.get("decision_audit"),
                                                          f"{_PREFIX}.decision_audit"),
        bounded_club=(parse_club_register(settings["bounded_club"], f"{_PREFIX}.bounded_club")
                      if "bounded_club" in settings else None),
    )
