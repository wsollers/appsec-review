"""Closed execution and budget settings for the OWASP lane."""
from __future__ import annotations

from dataclasses import dataclass, field, fields
from enum import StrEnum
import re
from typing import Any, Mapping

from appsec_review.config.turn_limits import TurnLimitSettings
from appsec_review.review.dispositions import SourceDispositions
from appsec_review.review.verifier_models import stand_in_allowed


# The shipped max_batches: more batches than a review has, so nothing is kept back.
NO_BATCH_CAP = 10_000


def batch_names(value: Any) -> tuple[str, ...]:
    """The ids listed in ``only_batches``; whether the run has them is known only once it has its batches."""
    if not isinstance(value, (list, tuple)):
        raise ValueError("OWASP only_batches must be a list of batch ids")
    for position, name in enumerate(value):
        if not isinstance(name, str) or not re.fullmatch(r"batch-[0-9a-f]{20}", name):
            raise ValueError(f"OWASP only_batches: not a batch id: {name!r}")
        if name in value[:position]:
            raise ValueError(f"OWASP only_batches names {name} twice")
    return tuple(value)


def control_names(setting: str, value: Any) -> tuple[str, ...]:
    """The control ids listed in ``setting``; whether the run asks about them is known only with its controls."""
    if not isinstance(value, (list, tuple)) or any(not isinstance(name, str) or not name.strip() for name in value):
        raise ValueError(f"OWASP {setting} must be a list of control ids")
    if repeated := sorted({name for name in value if value.count(name) > 1}):
        raise ValueError(f"OWASP {setting} names {repeated[0]} twice")
    return tuple(value)


def compiler_records(name: str, value: Mapping[str, Any]) -> tuple[str, str]:
    """The file with a compiler front end's records that this setting names and its hash; both are empty for none."""
    path, sha256 = value[name], value[f"{name}_sha256"]
    if not isinstance(path, str) or not isinstance(sha256, str) or bool(path) != bool(sha256):
        raise ValueError(f"OWASP {name} and {name}_sha256 must be set together")
    if not macro_facts_path(path):
        raise ValueError(f"OWASP {name} must be a file below data/ of the repository, without .. or links")
    if sha256 and not re.fullmatch(r"[0-9a-f]{64}", sha256):
        raise ValueError(f"OWASP {name}_sha256 must be 64 lower-case hexadecimal digits")
    return path, sha256


def macro_facts_path(value: str) -> bool:
    parts = value.split("/")
    return not value or (len(parts) > 1 and parts[0] == "data" and not {"", ".", ".."} & {*parts}
                         and not re.search(r"[\\\x00-\x1f]", value))


class AssessmentMode(StrEnum):
    QUALIFICATION = "qualification"
    ASSESSMENT = "assessment"


class ReviewFlow(StrEnum):
    STAGED = "staged"
    DIRECT = "direct"


class GroupEffort(StrEnum):
    FULL = "full"
    SAMPLE = "sample"
    MODEL = "model"
    OFF = "off"


@dataclass(frozen=True, slots=True)
class ControlGroups:
    """Controls by the worst result a failure could have, and how each group is assessed; unlisted ones are high."""

    low: tuple[str, ...] = ()
    medium: tuple[str, ...] = ()
    low_effort: GroupEffort = GroupEffort.FULL
    medium_effort: GroupEffort = GroupEffort.FULL
    high_effort: GroupEffort = GroupEffort.FULL
    sample_share: float = 0.1
    model_profile: str = ""

    def group(self, control: str) -> str:
        return "low" if control in self.low else "medium" if control in self.medium else "high"

    def effort(self, control: str) -> GroupEffort:
        return getattr(self, f"{self.group(control)}_effort")

    @classmethod
    def parse(cls, value: object, models: Mapping[str, Any]) -> "ControlGroups":
        names = {item.name for item in fields(cls)}
        if not isinstance(value, Mapping) or set(value) - names:
            raise ValueError(f"OWASP control_groups must be a table with only {sorted(names)}")
        value = {item.name: item.default for item in fields(cls)} | dict(value)
        for name in ("low", "medium"):
            if (not isinstance(value[name], (list, tuple))
                    or not all(isinstance(item, str) and item.strip() for item in value[name])):
                raise ValueError(f"OWASP control_groups.{name} must be a list of control ids")
            value[name] = tuple(value[name])
        if len({*value["low"], *value["medium"]}) != len(value["low"]) + len(value["medium"]):
            raise ValueError("OWASP control_groups must name each control once")
        for name in ("low_effort", "medium_effort", "high_effort"):
            value[name] = GroupEffort(value[name])
        share, profile = value["sample_share"], value["model_profile"]
        if type(share) not in (int, float) or not 0 <= share <= 1:
            raise ValueError("OWASP control_groups.sample_share must be a number between 0 and 1")
        if not isinstance(profile, str) or profile and profile not in models:
            raise ValueError("OWASP control_groups.model_profile must be empty or name a configured models profile")
        if not profile and GroupEffort.MODEL in {value["low_effort"], value["medium_effort"], value["high_effort"]}:
            raise ValueError("OWASP control_groups.model_profile is required when a group's effort is model")
        return cls(**{**value, "sample_share": float(share)})


@dataclass(frozen=True, slots=True)
class CheckCards:
    """Whether the assessor also gets the questions of the check cards, after its own reading of a place."""

    enabled: bool = False
    # Ask at most this many places; 0 asks at all of them. The others are recorded as not checked.
    max_places: int = 0
    # With a limit, each control that no control question answered gets this many places before anything else.
    min_places_per_control: int = 3

    @classmethod
    def parse(cls, value: object) -> "CheckCards":
        names = {item.name for item in fields(cls)}
        if not isinstance(value, Mapping) or set(value) - names:
            raise ValueError(f"OWASP check_cards must be a table with only {sorted(names)}")
        result = cls(**value)
        if type(result.enabled) is not bool:
            raise ValueError("OWASP check_cards.enabled must be true or false")
        if type(result.max_places) is not int or result.max_places < 0:
            raise ValueError("OWASP check_cards.max_places must be a whole number, 0 for no limit")
        if type(result.min_places_per_control) is not int or result.min_places_per_control < 1:
            raise ValueError("OWASP check_cards.min_places_per_control must be a whole number above 0")
        return result


@dataclass(frozen=True, slots=True)
class OwaspSettings:
    enabled: bool
    mode: AssessmentMode
    reviewer_profile: str
    max_evidence_per_component: int
    max_source_lines: int
    max_subjects_per_control: int
    max_batches: int
    max_turns: int
    max_queries: int
    min_requests_per_turn: int = 1
    max_requests_per_turn: int = 24
    max_text_chars: int = 8000
    max_list_items: int = 40
    max_citations: int = 24
    max_hypotheses: int = 8
    max_obligations_per_batch: int = 48
    max_obligations_per_part: int = 12
    high_reasoning_tokens_per_subject: int = 1_250
    standard_tokens_per_subject: int = 250
    max_discovery_files: int = 512
    max_discovery_bytes: int = 8_388_608
    # D1: the tags-index scan bound for classification; separate from the priority/graph context cap.
    max_tag_records: int = 20_000
    # T-165 source dispositions the loader copies from the inference review (config/first_party.py); the
    # workbench selects subjects only from first_party sources. Empty (the default) keeps every file first-party.
    source_dispositions: SourceDispositions = field(default_factory=SourceDispositions)
    review_flow: ReviewFlow = ReviewFlow.STAGED
    # Rounds of the direct flow's assessor. Its requests name this limit, and the last one accepts only verdicts.
    max_assessor_rounds: int = 2
    # Verdicts are always reviewed; this is the share of the assessor's cannot_verify answers reviewed too.
    cannot_verify_review_share: float = 0.0
    # The models profile that first says which questions have nothing to look at; empty asks the assessor everything.
    first_pass_profile: str = ""
    # The models profile that checks once more, blind, what assessor and reviewer both fail; empty asks nobody.
    failure_verifier_profile: str = ""
    control_groups: ControlGroups = field(default_factory=ControlGroups)
    # Ask only the questions of these batches; empty asks all of them.
    only_batches: tuple[str, ...] = ()
    # Ask only about these controls, or about all but these; empty asks about all of them.
    only_controls: tuple[str, ...] = ()
    skip_controls: tuple[str, ...] = ()
    # What a compiler front end recorded for macro uses, as a file below data/ and its hash; empty when there is none.
    macro_facts: str = ""
    macro_facts_sha256: str = ""
    # The same for the lines that the preprocessor left out of a build.
    compiled_branches: str = ""
    compiled_branches_sha256: str = ""
    # Also ask about declared handlers of remote messages, and about functions that only the second reading finds.
    handler_questions: bool = False
    # Launch, and under a limit keep, the questions about places that network input reaches first.
    network_first: bool = False
    # Ask at most this many questions; 0 asks all of them. The others are recorded as not checked.
    max_questions: int = 0
    # Ask once also when components differ in their roles, or one is shown more linked source than the other.
    wider_repeats: bool = False
    # Give the models what the whole reviewed source defines of the names that an answer calls missing, and each question
    # its own room for looked-up source in the review. It changes the requests after an assessor's first one.
    whole_source_lookups: bool = False
    check_cards: CheckCards = field(default_factory=CheckCards)


def parse_settings(value: Mapping[str, Any], *, turn_limits: TurnLimitSettings | None = None) -> OwaspSettings:
    defaults = turn_limits or TurnLimitSettings()
    required = {
        "enabled", "mode", "reviewer_profile", "max_evidence_per_component", "max_source_lines",
        "max_subjects_per_control", "max_batches", "max_turns", "max_queries", "asvs_level",
        "masvs_profile", "max_batch_size", "max_components_per_batch", "max_components",
        "dynamic_authorized", "model", "models", "standards", "parser_versions",
    }
    optional = {
        "review_flow": ReviewFlow.STAGED.value,
        "min_requests_per_turn": defaults.min_requests_per_turn,
        "max_requests_per_turn": defaults.max_requests_per_turn,
        "max_text_chars": 8000,
        "max_list_items": 40,
        "max_citations": 24,
        "max_hypotheses": 8,
        "max_obligations_per_batch": 48,
        "max_obligations_per_part": 12,
        "high_reasoning_tokens_per_subject": 1_250,
        "standard_tokens_per_subject": 250,
        "max_discovery_files": 512,
        "max_discovery_bytes": 8_388_608,
        "max_tag_records": 20_000,
        "source_dispositions": None,
        "max_assessor_rounds": 2,
        "cannot_verify_review_share": 0.0,
        "first_pass_profile": "",
        "failure_verifier_profile": "",
        "control_groups": {},
        "check_cards": {},
        "only_batches": (),
        "only_controls": (),
        "skip_controls": (),
        "macro_facts": "",
        "macro_facts_sha256": "",
        "compiled_branches": "",
        "compiled_branches_sha256": "",
        "handler_questions": False,
        "network_first": False,
        "max_questions": 0,
        "wider_repeats": False,
        "whole_source_lookups": False,
    }
    if not required <= set(value) or set(value) - required - optional.keys():
        raise ValueError(f"OWASP settings missing={sorted(required - set(value))}, "
                         f"unknown={sorted(set(value) - required - optional.keys())}")
    value = {**optional, **value}
    dispositions = SourceDispositions.from_mapping(
        value["source_dispositions"], "jobs.job_owasp_control_assessment.settings.source_dispositions")
    for key in ("enabled", "dynamic_authorized", "handler_questions", "network_first", "wider_repeats",
                "whole_source_lookups"):
        if type(value[key]) is not bool:
            raise ValueError(f"OWASP {key} must be Boolean")
    mode = AssessmentMode(value["mode"])
    flow = ReviewFlow(value["review_flow"])
    models = value["models"]
    profile = value["reviewer_profile"]
    if not isinstance(models, Mapping) or not isinstance(profile, str) or profile not in models:
        raise ValueError("OWASP reviewer_profile must name a configured models profile")
    first_pass = value["first_pass_profile"]
    if not isinstance(first_pass, str) or first_pass and first_pass not in models:
        raise ValueError("OWASP first_pass_profile must be empty or name a configured models profile")
    checker = value["failure_verifier_profile"]
    if not isinstance(checker, str) or checker and checker not in models:
        raise ValueError("OWASP failure_verifier_profile must be empty or name a configured models profile")
    groups = ControlGroups.parse(value["control_groups"], models)
    # Unselected profiles remain visible to the repository's model preflight.
    for model in (value["model"], *(models[name] for name in (profile, first_pass, checker, groups.model_profile) if name)):
        expected = {"enabled", "provider", "model", "reasoning", "max_input_tokens", "max_output_tokens",
                  "timeout_seconds", "retries"}
        if not isinstance(model, Mapping) or set(model) != expected:
            raise ValueError("OWASP selected model profile is incomplete or has unknown settings")
        if type(model["enabled"]) is not bool:
            raise ValueError("OWASP model enabled must be Boolean")
        for key in ("provider", "model", "reasoning"):
            if not isinstance(model[key], str) or not model[key].strip():
                raise ValueError(f"OWASP model {key} must be a nonempty string")
        for key in ("max_input_tokens", "max_output_tokens", "timeout_seconds", "retries"):
            low = 0 if key == "retries" else 1
            if type(model[key]) is not int or not low <= model[key] <= 10_000_000:
                raise ValueError(f"OWASP model {key} is outside its bound")
        if value["enabled"] and model["enabled"] != (mode is AssessmentMode.ASSESSMENT):
            raise ValueError("OWASP assessment requires enabled worker/reviewer; qualification forbids inference")
    if checker and not stand_in_allowed(models[checker]["model"], (value["model"]["model"], models[profile]["model"])):
        raise ValueError(f"OWASP failure_verifier_profile {checker} must use another model than the assessor and the "
                         "reviewer, and a model of another family")
    bounds = {
        "max_evidence_per_component": 1000, "max_source_lines": 2000,
        "max_subjects_per_control": 256, "max_batches": 100000, "max_turns": 16, "max_queries": 100,
        "max_assessor_rounds": 16,
        "min_requests_per_turn": 100, "max_requests_per_turn": 100,
        "max_text_chars": 65_536, "max_list_items": 256, "max_citations": 128, "max_hypotheses": 64,
        "max_obligations_per_batch": 512,
        "max_obligations_per_part": 512,
        "high_reasoning_tokens_per_subject": 32_000, "standard_tokens_per_subject": 32_000,
        "max_batch_size": 10_000, "max_components_per_batch": 512, "max_components": 100_000,
        "max_discovery_files": 500_000, "max_discovery_bytes": 67_108_864, "max_tag_records": 2_000_000,
    }
    for key, maximum in bounds.items():
        if type(value[key]) is not int or not 1 <= value[key] <= maximum:
            raise ValueError(f"OWASP {key} must be between 1 and {maximum}")
    if type(value["max_questions"]) is not int or not 0 <= value["max_questions"] <= 10_000_000:
        raise ValueError("OWASP max_questions must be 0 (no limit) or a positive integer")
    only_batches = batch_names(value["only_batches"])
    if only_batches and value["max_batches"] != NO_BATCH_CAP:
        raise ValueError(f"OWASP only_batches and max_batches cannot both be set: leave max_batches at {NO_BATCH_CAP} "
                         f"(it is {value['max_batches']})")
    only_controls, skip_controls = (control_names(name, value[name]) for name in ("only_controls", "skip_controls"))
    if only_controls and skip_controls:
        raise ValueError("OWASP only_controls and skip_controls cannot both be set")
    facts, facts_sha256 = compiler_records("macro_facts", value)
    branches, branches_sha256 = compiler_records("compiled_branches", value)
    share = value["cannot_verify_review_share"]
    if type(share) not in (int, float) or not 0 <= share <= 1:
        raise ValueError("OWASP cannot_verify_review_share must be a number between 0 and 1")
    if value["min_requests_per_turn"] > value["max_requests_per_turn"]:
        raise ValueError("OWASP min_requests_per_turn cannot exceed max_requests_per_turn")
    if value["enabled"] and mode is AssessmentMode.ASSESSMENT and flow is ReviewFlow.STAGED and value["max_turns"] < 4:
        raise ValueError("staged OWASP assessment requires max_turns >= 4")
    if type(value["asvs_level"]) is not int or value["asvs_level"] not in {1, 2, 3}:
        raise ValueError("OWASP asvs_level must be 1, 2 or 3")
    if value["masvs_profile"] not in {"L1", "L2"}:
        raise ValueError("OWASP masvs_profile must be L1 or L2")
    return OwaspSettings(value["enabled"], mode, profile, **{key: value[key] for key in (
        "max_evidence_per_component", "max_source_lines", "max_subjects_per_control",
        "max_batches", "max_turns", "max_queries", "min_requests_per_turn", "max_requests_per_turn",
        "max_text_chars", "max_list_items", "max_citations", "max_hypotheses",
        "max_obligations_per_batch", "max_obligations_per_part", "high_reasoning_tokens_per_subject", "standard_tokens_per_subject",
        "max_discovery_files", "max_discovery_bytes", "max_tag_records", "max_assessor_rounds")},
        source_dispositions=dispositions, review_flow=flow, cannot_verify_review_share=float(share),
        first_pass_profile=first_pass, failure_verifier_profile=checker, control_groups=groups,
        check_cards=CheckCards.parse(value["check_cards"]),
        only_batches=only_batches, only_controls=only_controls, skip_controls=skip_controls,
        macro_facts=facts, macro_facts_sha256=facts_sha256,
        compiled_branches=branches, compiled_branches_sha256=branches_sha256,
        **{key: value[key] for key in ("handler_questions", "network_first", "max_questions", "wider_repeats",
                                         "whole_source_lookups")})


def parse_resolved_settings(value: Mapping[str, Any], *, turn_limits: TurnLimitSettings | None = None) -> OwaspSettings:
    """New runs pin these during loading. Only an older resolved job lacks them, and it ran as said here."""
    return parse_settings({"review_flow": ReviewFlow.DIRECT.value, "max_assessor_rounds": 16,
                           "cannot_verify_review_share": 1.0, **value}, turn_limits=turn_limits)
