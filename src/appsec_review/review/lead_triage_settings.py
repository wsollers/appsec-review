"""Typed settings of lead severity triage and the first check, and the versioned deterministic rule table.

``jobs.job_inference_security_review.settings.triage`` holds the switch, the batching and prompt bounds, the
model profile name, and the ``lead-severity-rules/1`` table that decides the clearly decidable leads before any
model call. The table is semantic configuration: it enters the configuration hash, and every triage fingerprint
names its version and content hash, so editing a row invalidates cached triage results.

``jobs.job_inference_security_review.settings.first_check`` holds the switch and the prompt bounds of the first
check (``review/lead_first_check.py``): the cheap look every in-scope lead gets that admission would leave out.

Light on purpose (no guidance, retrieval or scoring imports): the central configuration parser imports it.
"""
from __future__ import annotations

from dataclasses import dataclass, fields
import fnmatch
import hashlib
import json
import re
from typing import Any, Mapping

from appsec_review.config.limits import ALL, CountLimit, parse_count_limit

RULE_TABLE_VERSION = "lead-severity-rules/1"
ASSESSABLE = ("critical", "high", "medium", "low", "info")
RULE_BASES = ("rule_semantics", "exposure")
_CWE = re.compile(r"CWE-[1-9][0-9]{0,5}")
_SCANNER = re.compile(r"\*|[a-z0-9][a-z0-9_.-]{0,63}")
_PROFILE = re.compile(r"[a-z][a-z0-9_]{0,63}")
_OPTIONAL_MODEL = re.compile(r"(?:[A-Za-z0-9][A-Za-z0-9._-]{0,127})?")
MAX_REASON = 200


def scanner_key(scanner: str) -> str:
    """``tool-gitleaks:8.2:adapter-1`` -> ``gitleaks``: the scanner id the table is keyed by."""
    name = str(scanner).split(":", 1)[0].strip().lower()
    return name[5:] if name.startswith("tool-") else name


@dataclass(frozen=True, slots=True)
class TriageRule:
    """One row of ``lead-severity-rules/1``: (scanner, rule id) or CWE -> severity, with its basis and reason.

    ``scanner = "*"`` with a ``cwe`` matches any scanner's lead carrying that rule CWE; a scanner with
    ``rule = "*"`` matches every rule of that scanner. A ``rule`` holding ``*`` or ``?`` beside other text is a
    case-insensitive glob over the rule id (``*cpp-banned-function-high`` matches the id however the engine
    prefixes the rule file path). The most specific matching row decides: scanner and rule, then scanner alone,
    then CWE.
    """

    scanner: str
    severity: str
    basis: str
    reason: str
    rule: str = "*"
    cwe: str | None = None

    def __post_init__(self) -> None:
        if not _SCANNER.fullmatch(self.scanner) or self.scanner != self.scanner.lower():
            raise ValueError(f"triage rule scanner is invalid: {self.scanner!r}")
        if self.severity not in ASSESSABLE:
            raise ValueError(f"triage rule severity must be one of: {', '.join(ASSESSABLE)}")
        if self.basis not in RULE_BASES:
            raise ValueError(f"triage rule basis must be one of: {', '.join(RULE_BASES)}")
        if not isinstance(self.reason, str) or not self.reason.strip() or len(self.reason) > MAX_REASON:
            raise ValueError(f"triage rule reason must be 1-{MAX_REASON} characters")
        if not isinstance(self.rule, str) or not self.rule or len(self.rule) > 200:
            raise ValueError("triage rule rule must be a rule id or '*'")
        if self.cwe is not None and not _CWE.fullmatch(self.cwe):
            raise ValueError(f"triage rule cwe is invalid: {self.cwe!r}")
        if self.cwe is None and self.scanner == "*":
            raise ValueError("a triage rule needs a scanner or a CWE")
        if self.cwe is not None and (self.scanner != "*" or self.rule != "*"):
            raise ValueError("a CWE triage rule takes scanner '*' and rule '*'")

    @property
    def key(self) -> str:
        return self.cwe if self.cwe else f"{self.scanner}/{self.rule}"

    def matches(self, scanner: str, rule_id: str, cwes: tuple[str, ...]) -> int:
        """Specificity (3 scanner+rule, 2 scanner, 1 CWE) when the row matches the lead, else 0."""
        if self.cwe is not None:
            return 1 if self.cwe in cwes else 0
        if scanner_key(scanner) != self.scanner:
            return 0
        if self.rule == "*":
            return 2
        pattern, candidate = self.rule.lower(), rule_id.strip().lower()
        if "*" in pattern or "?" in pattern:
            return 3 if fnmatch.fnmatchcase(candidate, pattern) else 0
        return 3 if candidate == pattern else 0

    def record(self) -> dict[str, Any]:
        return {"key": self.key, "scanner": self.scanner, "rule": self.rule, "cwe": self.cwe,
                "severity": self.severity, "basis": self.basis, "reason": self.reason}


def table_sha256(rules: tuple[TriageRule, ...]) -> str:
    body = {"version": RULE_TABLE_VERSION, "rules": [rule.record() for rule in rules]}
    return hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
                          .encode("utf-8")).hexdigest()


@dataclass(frozen=True, slots=True)
class TriageSettings:
    """``settings.triage``. Absent from a configuration means triage is off and no model profile is needed.

    ``max_leads`` is retired: every lead the table and the catalog leave undecided gets its model turn, in batches,
    whatever the count. The field stays accepted and validated so frozen configurations still parse; nothing reads
    it as a limit.
    """

    enabled: bool = False
    batch_size: int = 20
    model_profile: str = "triage"
    max_leads: int = 200
    max_excerpt_lines: int = 24
    max_reason_chars: int = MAX_REASON
    rules: tuple[TriageRule, ...] = ()

    def __post_init__(self) -> None:
        if not isinstance(self.enabled, bool):
            raise ValueError("triage.enabled must be a Boolean")
        for name, low, high in (("batch_size", 1, 100), ("max_leads", 0, 100_000), ("max_excerpt_lines", 1, 200),
                                ("max_reason_chars", 20, MAX_REASON)):
            value = getattr(self, name)
            if type(value) is not int or not low <= value <= high:
                raise ValueError(f"triage.{name} must be an integer between {low} and {high}")
        if not isinstance(self.model_profile, str) or not _PROFILE.fullmatch(self.model_profile):
            raise ValueError("triage.model_profile is invalid")
        keys = [rule.key for rule in self.rules]
        if len(set(keys)) != len(keys):
            raise ValueError("triage.rules repeats a (scanner, rule) or CWE row")

    @property
    def table_sha256(self) -> str:
        return table_sha256(self.rules)

    @classmethod
    def from_mapping(cls, value: object, field: str) -> "TriageSettings":
        if value is None:
            return cls()
        if not isinstance(value, Mapping):
            raise ValueError(f"{field} must be a table")
        known = {item.name for item in fields(cls)}
        unknown = sorted(str(key) for key in set(value) - known)
        if unknown:
            raise ValueError(f"{field} has unknown settings: {', '.join(unknown)}")
        if "enabled" not in value:
            raise ValueError(f"{field} is missing settings: enabled")
        rows = value.get("rules", [])
        if not isinstance(rows, list):
            raise ValueError(f"{field}.rules must be an array of tables")
        rules = []
        for index, row in enumerate(rows):
            if not isinstance(row, Mapping):
                raise ValueError(f"{field}.rules[{index}] must be a table")
            extra = sorted(str(key) for key in set(row) - {"scanner", "rule", "cwe", "severity", "basis", "reason"})
            if extra:
                raise ValueError(f"{field}.rules[{index}] has unknown settings: {', '.join(extra)}")
            try:
                rules.append(TriageRule(**dict(row)))
            except (TypeError, ValueError) as exc:
                raise ValueError(f"{field}.rules[{index}]: {exc}") from exc
        try:
            return cls(**{**{key: item for key, item in value.items() if key != "rules"}, "rules": tuple(rules)})
        except ValueError as exc:
            raise ValueError(f"{field}: {exc}") from exc


CHECK_ADMITTED = ("none", "assessed", "all")
UNDECIDED_REVIEW, UNDECIDED_HOLD = THIRD_LOOK_UNDECIDED = ("review", "hold")


@dataclass(frozen=True, slots=True)
class FirstCheckSettings:
    """``settings.first_check``. Absent from a configuration means the first check is off, which the configuration
    refuses while ``[vetting]`` filters anything.

    There is deliberately no lead limit: the batches run until every lead has an answer or a named cause why it has
    none. The line bounds limit one lead's evidence, and a shortened excerpt is recorded.

    Where ``job.vetting`` leaves severities out, a lead's rating decides whether it gets the full review: at a vetted
    level it does, and without a usable rating it is held. The three switches concern the answer to whether the report
    holds. What they admit still needs that rating:

    ``admit_true_but_harmless`` sends the leads whose report holds without a visible effect to the full review. Off, they
    stay out with that reason on record. It decides only where every severity is vetted.

    ``admit_undecided`` concerns only the leads whose own code was shown whole and that the model still could not
    decide. Undecided leads without source text, or with only a part of it, are admitted in any case.

    ``admit_not_real`` sends the leads whose evidence speaks against the report to the full review as well, by the same
    rule for their rating.

    ``outage_fallback_model`` answers the remaining leads when the profile's model cannot be reached any more, with the
    profile's other values. Empty means none: the job stops then.

    ``second_opinion_profile`` names the model profile that is asked when one answer is not enough: for every "does not
    look real" and for a rating below ``job.vetting`` against a serious report, of leads and claims. It should be another
    model than the one of ``model_profile``. Empty asks that one again.

    ``check_admitted`` names the leads that admission takes and that are checked first all the same: ``none``,
    ``assessed`` (those taken only for their assessed severity, whose scanner reported a known, lower one) or ``all``
    (every one but the KEV-listed). Their answer decides as it does for a left-out lead.

    ``max_unusable_share`` is the largest share of the asked leads that may stay without a usable answer (refused,
    invalid, missing, timed out) after all tries, of all of them and of the last ones in a row
    (``lead_first_check.answers_in_a_row``). Above it the job stops, because those leads would be held without a rating
    and nobody would have looked at them. 1 never stops.

    ``max_questions`` limits how many scoring questions the whole run asks, for the leads and for the claims of every job
    (``scoring_total``). Above it the job stops before the next question. It leaves no lead or claim out. ``all`` sets no
    limit.

    ``third_look`` asks the model of ``third_look_profile`` about the leads that the second look left undecided
    (``lead_third_look``): ``third_look_batch_size`` leads in a request and up to ``third_look_rounds`` requests, with
    up to ``third_look_reads`` lookups and ``third_look_bytes`` bytes of source for a lead after each but the last.
    ``third_look_undecided`` says what happens to a lead that it can't decide either: ``review`` sends it to the full
    review when its scanner's own severity is vetted, ``hold`` holds it as not scored. Its row names the missing fact.
    """

    enabled: bool = False
    batch_size: int = 10
    model_profile: str = "first_check"
    max_function_lines: int = 160  # an enclosing function up to this size is sent whole
    max_excerpt_lines: int = 80    # window around the cited line when no function of that size is known
    max_context_lines: int = 400   # second look: lines of callees, callers and types; the function has no line limit
    max_setup_bytes: int = 0       # first look: functions that prepare the values at the line; 0 shows none
    max_setup_lines: int = 40      # of one such function in the first look
    max_context_setup_bytes: int = 0    # second look: the same, instead of the nearest calls; 0 shows the nearest calls
    admit_undecided: bool = True
    admit_true_but_harmless: bool = False
    admit_not_real: bool = False
    outage_fallback_model: str = ""
    second_opinion_profile: str = ""
    check_admitted: str = "none"
    max_unusable_share: float = 1.0
    max_questions: CountLimit = ALL
    third_look: bool = False
    third_look_profile: str = "third_look"
    third_look_batch_size: int = 1
    third_look_rounds: int = 4
    third_look_reads: int = 4
    third_look_bytes: int = 24_576
    third_look_undecided: str = UNDECIDED_REVIEW

    def __post_init__(self) -> None:
        for name in ("enabled", "admit_undecided", "admit_true_but_harmless", "admit_not_real",
                     "third_look"):
            if not isinstance(getattr(self, name), bool):
                raise ValueError(f"first_check.{name} must be a Boolean")
        if self.check_admitted not in CHECK_ADMITTED:
            raise ValueError(f"first_check.check_admitted must be one of {', '.join(CHECK_ADMITTED)}")
        for name, low, high in (("batch_size", 1, 100), ("max_function_lines", 1, 1_000),
                                ("max_excerpt_lines", 1, 1_000), ("max_context_lines", 1, 4_000),
                                ("max_setup_bytes", 0, 65_536), ("max_setup_lines", 1, 1_000),
                                ("max_context_setup_bytes", 0, 65_536), ("third_look_batch_size", 1, 20),
                                ("third_look_rounds", 1, 10), ("third_look_reads", 1, 10),
                                ("third_look_bytes", 2_000, 200_000)):
            value = getattr(self, name)
            if type(value) is not int or not low <= value <= high:
                raise ValueError(f"first_check.{name} must be an integer between {low} and {high}")
        if self.max_context_lines < self.max_excerpt_lines:
            raise ValueError("first_check.max_context_lines must not be below max_excerpt_lines")
        if not isinstance(self.model_profile, str) or not _PROFILE.fullmatch(self.model_profile):
            raise ValueError("first_check.model_profile is invalid")
        if not isinstance(self.third_look_profile, str) or not _PROFILE.fullmatch(self.third_look_profile):
            raise ValueError("first_check.third_look_profile is invalid")
        if not isinstance(self.second_opinion_profile, str) or (
                self.second_opinion_profile and not _PROFILE.fullmatch(self.second_opinion_profile)):
            raise ValueError("first_check.second_opinion_profile is invalid")
        if self.third_look_undecided not in THIRD_LOOK_UNDECIDED:
            raise ValueError(f"first_check.third_look_undecided must be one of {', '.join(THIRD_LOOK_UNDECIDED)}")
        if not isinstance(self.outage_fallback_model, str) or not _OPTIONAL_MODEL.fullmatch(self.outage_fallback_model):
            raise ValueError("first_check.outage_fallback_model must be a model name, or empty for none")
        if type(self.max_unusable_share) not in (int, float) or not 0 <= self.max_unusable_share <= 1:
            raise ValueError("first_check.max_unusable_share must be a share between 0 and 1")
        parse_count_limit(self.max_questions, "first_check.max_questions")

    @classmethod
    def from_mapping(cls, value: object, field: str) -> "FirstCheckSettings":
        if value is None:
            return cls()
        if not isinstance(value, Mapping):
            raise ValueError(f"{field} must be a table")
        unknown = sorted(str(key) for key in set(value) - {item.name for item in fields(cls)})
        if unknown:
            raise ValueError(f"{field} has unknown settings: {', '.join(unknown)}")
        if "enabled" not in value:
            raise ValueError(f"{field} is missing settings: enabled")
        try:
            return cls(**value)
        except ValueError as exc:
            raise ValueError(f"{field}: {exc}") from exc


@dataclass(frozen=True, slots=True)
class PreVettingSettings:
    """``settings.pre_vetting``: the quick questions about a candidate before it is vetted (``review.pre_vetting``).

    ``first_check.outage_fallback_model`` also stands in for this profile's model when it cannot be reached, and
    ``first_check.second_opinion_profile`` gives the second opinions here too.
    """

    model_profile: str = "first_check"
    batch_size: int = 20           # issues of one package in one request

    def __post_init__(self) -> None:
        if not isinstance(self.model_profile, str) or not _PROFILE.fullmatch(self.model_profile):
            raise ValueError("pre_vetting.model_profile is invalid")
        if type(self.batch_size) is not int or not 1 <= self.batch_size <= 100:
            raise ValueError("pre_vetting.batch_size must be an integer between 1 and 100")

    @classmethod
    def from_mapping(cls, value: object, field: str) -> "PreVettingSettings":
        if value is None:
            return cls()
        if not isinstance(value, Mapping):
            raise ValueError(f"{field} must be a table")
        unknown = sorted(str(key) for key in set(value) - {item.name for item in fields(cls)})
        if unknown:
            raise ValueError(f"{field} has unknown settings: {', '.join(unknown)}")
        try:
            return cls(**value)
        except ValueError as exc:
            raise ValueError(f"{field}: {exc}") from exc


__all__ = ["ASSESSABLE", "CHECK_ADMITTED", "FirstCheckSettings", "MAX_REASON", "PreVettingSettings", "RULE_BASES",
           "RULE_TABLE_VERSION", "TriageRule", "TriageSettings", "scanner_key", "table_sha256"]
