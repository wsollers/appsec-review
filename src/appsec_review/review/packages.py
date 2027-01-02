"""Deterministic review-package assembly and membership audits (contract gates 3-6).

Lane A: every accepted lead of every family whose normalized reported severity is in the admitted
list (default critical, high, unknown), and every KEV-listed advisory lead when
``admit_kev`` is set, gets exactly one ``finding_lead`` package, including suppressed and
duplicate leads; each lead records its ``admission_reasons``. With ``first_check.check_admitted`` the first check
may set such a lead aside; its answer is then the residual coverage. Lane B: ranked review units above
the cutoff get one ``hunt`` package per share of their source, and every lead of the unit is listed with
the share it points at, in the package's lead menu or, when that is full, in the unit context. Lane A
leads carry the bounded ``advisory_context``; hunt-menu leads carry the compact ``advisory_summary``;
every lead with a CWE carries ``weaknesses`` blocks (CWE id, name, abstraction) from the run-pinned
MITRE catalog or, failing that, the accepted ``reference_intelligence`` facts.

Schema v4 adds accepted code-graph context (docs/architecture/code-graph-precomputation.md section
7.5): ``context`` roles ``entry_point``, ``sink``, ``path``, ``guard`` and ``range``;
``retrieval.graph_families`` naming the graph families accepted (any coverage state but
``unavailable``) for the package scope; ``retrieval.graph_scopes`` naming the CodeQL scope ids of
those facts, which bound the scope-checked graph grant of every cell capability for the package; and ``code_graph`` coverage gaps for the scope's graph
lane. A lead package embeds the ``dataflow_path`` facts correlated ``bridged`` or ``partial`` with
its observation, their sink and entry point, and the sink's ``guard_fact``/``range_fact`` facts. A
hunt package embeds, per unit, ``sink_site`` and ``entry_point`` identities taken round-robin by
class within ``max_context_entries``; the rest are counted in ``omitted_context``. Graph context is
a search aid: each embedded identity is cited and re-resolved like any other.

Schema v5 adds lead-level C/C++ context (docs/architecture/svf-alias-producer.md section 7):
``points_to``, ``indirect_call`` and ``memory_object`` entries joining the lead's source line to
accepted ``job_svf_alias_analysis`` records, whatever scanner reported the lead, and ``caller``
entries naming the accepted ``call_site`` facts that reach the lead's enclosing function, to
``caller_depth`` (default 2). Missing, partial and bounded context is a named gap.

A finding-lead neighborhood (``package-neighborhood/3``) is bounded by the lead's correlated
``dataflow_path`` facts when it has any (``bound.kind == "dataflow_path"``): flows, sinks, entries
and the calls between the paths' functions only, plus a composed ``slice`` (``review.slicing``) of the
path's lines. Without a correlated path it keeps the call-depth neighborhood and names a
``dataflow_slice`` ``dataflow_path_unavailable`` gap. When the tool observation itself reported path steps,
the record also carries them, bounded, as ``tool_path`` (``review.tool_paths``): the tool's own path, not a
``dataflow_path``, and the gap is ``tool_path_unmatched`` instead. The manifest counts packages by bound.

Schema v7 (T-5000) stops embedding unit-wide material in every hunt partition. ``_Assembler.hunts``
publishes each hunted unit's context entries, source identities and unit-wide retrieval entity ids
once as a *unit context document* (``package-unit-context/1``, canonical JSON under
``unit-context/<sha256>.json`` beside the packages, listed in the manifest under ``unit_contexts``).
A hunt body carries only its partition (``lead_menu``, partition record, per-lead evidence) plus a
``unit_context`` reference ``{schema, path, sha256, size_bytes, counts}``; its ``context`` is empty,
its ``scope`` has no ``source_ids`` and its ``retrieval.entity_ids`` hold only the partition's own
identities. The document also lists the sinks, entry points, campaign rows and leads of the unit in full, also
those a body has no room for. Consumers read the stored body through :func:`resolve_package_document`, which verifies
the referenced document and merges it back, so the citable identities are those of schema v6.
A ``finding_lead`` body keeps its own context entries. When it had to leave something out, the complete list
of its context entries, coverage gaps and retrieval identities is published the same way and referenced by the
body, so that routing decides on everything and a reviewer can page through what the body doesn't show. A body
that shows everything has no reference (``unit_context`` is ``null``).

Packages are canonical JSON. ``package_id`` is the kind plus the SHA-256 of the canonical body
without ``package_id``; arrays sort by stable identity; nothing time- or order-dependent enters a
package. Reassembly from the same accepted inputs is byte-identical. A missing producer is a
named gap; a membership or integrity failure raises :class:`IntegrityError`.
"""
from __future__ import annotations

from bisect import bisect_left, bisect_right
from collections import Counter, OrderedDict, defaultdict
from contextlib import closing
import copy
from collections.abc import Collection, Iterable, Iterator, Mapping, Sequence
from dataclasses import asdict, dataclass, field, fields, replace
from functools import cached_property, lru_cache
import hashlib
from itertools import zip_longest
import json
from pathlib import Path, PurePosixPath
import re
import sys
import threading
from typing import Callable, Any

from appsec_review.config.limits import CountLimit, parse_count_limit
from appsec_review.debug_symbols.filtering import (
    is_stdlib_or_compiler_symbol,
    is_system_or_builtin_path,
    is_third_party_path,
    strip_type_decorators,
)
from appsec_review.graph.contract import FAMILY_KINDS, GRAPH_INDEX, Family, GraphSettings
from appsec_review.graph.settings import run_graph_settings
from appsec_review.inference.errors import shows_machine_fault
from appsec_review.review.artifact_context import ArtifactContext
from appsec_review.review.bounded_analysis import BoundedAnalysisContext
from appsec_review.graph.svf_crosscheck import function_tail
from appsec_review.indexing.store import ShardSet, shard_key
from appsec_review.retrieval.model import EntityKind, LogicalIdentity
from appsec_review.retrieval.observations import REPORTED_SEVERITIES, SEVERITY_ORDER
from appsec_review.retrieval.short_rows import GRAPH_MISSES
from appsec_review.review import advisories as advisory_reference
from appsec_review.review.dispositions import DISPOSITION_RULE, FIRST_PARTY, UNDECIDED
from appsec_review.review.fact_summary import SUMMARY_RULE, is_own_declaration, summarize_fact
from appsec_review.review.identity import sha256_hex
from appsec_review.review.lead_families import (
    FAMILIES, FAMILY_RULES, FIRST_CHECK_REASONS, FIRST_CHECK_RESIDUALS, SET_ASIDE_BY_GATE, STOPPED_AT_ONE_PLACE,
    Lead, LeadCollection, collect_leads, lead_manifest_group_key, scanner_of,
)
from appsec_review.review.memory_context import C_FAMILY_SUFFIXES, MEMORY_CONTEXT_RULE, MemoryContext
from appsec_review.review.models import (
    SECURITY_PREDICATE_CWE_ROLLUP, IntegrityError, Predicate, SecurityPredicate,
)
from appsec_review.review.neighborhood import (
    BUILD_RULE, MAX_FUNCTION_LINES, NEIGHBORHOOD_RULE, SECTIONS as NEIGHBORHOOD_SECTIONS, BuildContext,
    NeighborhoodRow, empty_record,
)
from appsec_review.review.ranking import DEFAULT_RANK_WEIGHTS, RankWeights
from appsec_review.review.references import CweReference
from appsec_review.review.repeated_patterns import (
    RESIDUAL as REPEATED_PATTERN_RESIDUAL, grouped_members, reviewed_patterns,
)
from appsec_review.review.schemas import (
    MANIFEST_SCHEMA_FILE, UNIT_CONTEXT_SCHEMA_FILE, validate as validate_schema,
)
from appsec_review.review.scope import AcceptedScope, ScopeGap, sorted_gaps
from appsec_review.review.slicing import anchors as slice_anchors
from appsec_review.review.slicing.compose import compose as compose_slice
from appsec_review.review.slicing.contract import (
    GAP_FAILED, GAP_NOT_APPLICABLE, GAP_PATH_UNAVAILABLE, GAP_SOURCE_UNAVAILABLE, GAP_TRUNCATED, SLICE_PRODUCER,
    SLICE_RULE, SliceBudget,
)
from appsec_review.review.slicing.registry import (
    DEFAULT_STRATEGIES as DEFAULT_SLICE_STRATEGIES, load_all as load_slice_strategies,
    validate_names as validate_slice_strategies,
)
from appsec_review.review.slicing.sources import AcceptedSliceSources, UnavailableSliceSources
from appsec_review.review.slicing.spans import Header as SpanHeader, function_extents, resolve as resolve_function_span
from appsec_review.review.source_windows import (
    SourceBudget, SourceText, SourceWindow, UnitSource, UnitWindows, assign as assign_windows, holds_program,
    never_shown,
)
from appsec_review.review.threat_links import (
    BOUNDARY_ROLE, MODEL_CHECK_ROLE, QUERY_SET as THREAT_LINKS, Placement, ThreatLinks, reduced_record,
)
from appsec_review.review.tool_paths import (
    PACKAGE_TIERS, compact_tool_path, merge_tool_paths, omitted_tool_path_gap, reduce_tool_path, tool_path_gap,
    unread_tool_path_gap,
)
from appsec_review.review.units import (
    CUTOFF_REASON, RANK_RULE, ContextEntry, RankedUnit, ReviewUnit, Signal, _priority_score, _unit_key,
    build_units, context_entry, lead_hints, rank_units, select_hunts,
)
from appsec_review.jobs.job_security_tagging.taxonomy import (
    BASIS_RANK, COLLATION_NAMESPACES, TARGET_NAMESPACE,
)
from appsec_review.review.package_workers import (
    MIN_ITEMS,
    SplitAssembler,
    SplitBuild,
    WorkersAllowed,
    split_work,
)
from appsec_review.stall import work_finished
from appsec_review.storage import atomic_bytes, file_sha256
from appsec_review.storage.atomic import canonical_json


PACKAGE_SCHEMA = "appsec-review/review-package/7"
ASSEMBLY_RULE = "appsec-review/assemble-review-packages/20"
UNIT_CONTEXT_SCHEMA = "appsec-review/package-unit-context/2"
UNIT_FACETS_RULE = "appsec-review/unit-facets/2"
HUNT_FACET_OBLIGATION_RULE = "appsec-review/hunt-facet-obligations/1"
# Closed hunt obligations a unit's collation facets derive (T-5008). Each names the facets it rests on;
# the view renders them beside the predicate obligations as bounded questions, never as findings.
FACET_OBLIGATIONS: Mapping[str, tuple[str, ...]] = {
    "authentication_enforced": ("role:auth",),
    "session_lifecycle": ("role:session", "state:session"),
    "input_validation": ("trust:user-tainted",),
    "authorization_checked": ("role:authorization",),
    "secret_handling": ("asset:credentials", "asset:keys"),
    "deserialization_safety": ("role:serialization",),
    "storage_query_safety": ("role:storage",),
    "crypto_misuse": ("role:crypto",),
    "path_and_file_handling": ("mechanism:file",),
    "logging_hygiene": ("role:logging",),
}
UNIT_CONTEXT_DIRECTORY = "unit-context"
GRAPH_CONTEXT_RULE = "appsec-review/package-graph-context/2"
CALLER_ROLE = "caller"
CALLER_PRODUCER = "code_graph_callers"
MAX_INLINE_GAP = 300   # characters of a gap line, producer and state included, that a view states
GRAPH_PRODUCER = "code_graph"
# Graph fact kind -> package context role (schema v4). call_site and flow_summary are not embedded.
GRAPH_ROLES: Mapping[str, str] = {"entry_point": "entry_point", "sink_site": "sink", "dataflow_path": "path",
                                  "guard_fact": "guard", "range_fact": "range"}
CORRELATED_STATES = frozenset({"bridged", "partial"})
_GRAPH_KINDS = tuple(sorted(kind.value for kind in FAMILY_KINDS.values()))
MAX_WEAKNESSES = 8
MAX_CORROBORATION = 16
# Lead families whose observations name a source line and may therefore share a package (``cluster_leads``).
CLUSTER_FAMILIES = frozenset({"source_sast", "codeql"})
# Graph sink classes (``graph.contract.SinkClass``) rolled up to the security predicate their weakness normally
# implies, so a lead without a rule CWE still has a weakness class for ``cluster_leads``.
_SP = SecurityPredicate
SINK_CLASS_PREDICATES: Mapping[str, str] = {
    "memory_write": _SP.MEMORY_CORRUPTION.value, "memory_read": _SP.OUT_OF_BOUNDS_READ.value,
    "format_string": _SP.MEMORY_CORRUPTION.value, "integer_conversion": _SP.INTEGER_ERROR.value,
    "allocation_size": _SP.RESOURCE_EXHAUSTION.value, "command_execution": _SP.COMMAND_INJECTION.value,
    "path_access": _SP.PATH_TRAVERSAL.value, "sql_query": _SP.SQL_INJECTION.value,
    "code_injection": _SP.CODE_INJECTION.value, "deserialization": _SP.DESERIALIZATION.value,
    "crypto_misuse": _SP.CRYPTO_WEAKNESS.value, "log_output": _SP.INFO_DISCLOSURE.value,
    "network_output": _SP.INFO_DISCLOSURE.value,
}
# Scanner rule ids (lower-cased suffixes) rolled up the same way, for leads whose observation carries no CWE
# (CodeQL, clang and cppcheck rows in run 2026-11-16-0005 carry none). Routing data for ``cluster_leads`` only;
# a longer suffix wins over a shorter one.
RULE_PREDICATES: Mapping[str, str] = {
    "cpp/tainted-format-string": _SP.MEMORY_CORRUPTION.value, "cpp/non-constant-format": _SP.MEMORY_CORRUPTION.value,
    "cpp/unbounded-write": _SP.MEMORY_CORRUPTION.value, "cpp/overrun-write": _SP.MEMORY_CORRUPTION.value,
    "cpp/very-likely-overrunning-write": _SP.MEMORY_CORRUPTION.value,
    "clang-diagnostic-format-security": _SP.MEMORY_CORRUPTION.value,
    "security.insecureapi.strcpy": _SP.MEMORY_CORRUPTION.value,
    "security.insecureapi.deprecatedorunsafebufferhandling": _SP.MEMORY_CORRUPTION.value,
    "alpha.security.arrayboundv2": _SP.MEMORY_CORRUPTION.value, "alpha.unix.cstring.outofbounds": _SP.MEMORY_CORRUPTION.value,
    "arrayindexoutofbounds": _SP.MEMORY_CORRUPTION.value, "arrayindexoutofboundscond": _SP.MEMORY_CORRUPTION.value,
    "cpp-banned-function-high": _SP.MEMORY_CORRUPTION.value, "cpp-copy-length-not-bounded": _SP.MEMORY_CORRUPTION.value,
    "cpp/command-line-injection": _SP.COMMAND_INJECTION.value,
    "cpp/uncontrolled-process-operation": _SP.COMMAND_INJECTION.value,
    "cert-env33-c": _SP.COMMAND_INJECTION.value, "env33-c.command-processor-call": _SP.COMMAND_INJECTION.value,
    "env33-c.exec-shell-command-string": _SP.COMMAND_INJECTION.value,
    "cpp/path-injection": _SP.PATH_TRAVERSAL.value,
    "cpp/use-after-free": _SP.USE_AFTER_FREE.value, "cpp/double-free": _SP.USE_AFTER_FREE.value,
    "unix.malloc": _SP.USE_AFTER_FREE.value, "cplusplus.newdelete": _SP.USE_AFTER_FREE.value,
    "deallocuse": _SP.USE_AFTER_FREE.value, "doublefree": _SP.USE_AFTER_FREE.value,
    "cpp/integer-overflow": _SP.INTEGER_ERROR.value, "cpp/uncontrolled-arithmetic": _SP.INTEGER_ERROR.value,
    "cpp-narrow-size-product": _SP.INTEGER_ERROR.value,
    "cpp-allocation-size-from-narrow-product": _SP.RESOURCE_EXHAUSTION.value,
    "cpp/uncontrolled-allocation-size": _SP.RESOURCE_EXHAUSTION.value,
}
del _SP
# Entry-point source classes (``graph.contract.SourceClass``) by attacker reach, strongest first. The entry chain
# prefers a remote, IPC, local-user, argv or environment entry reached through callers over a read of a stream the
# program itself opened (``file``) in the lead's own function; unclassified entries sit between the two.
ENTRY_CLASS_RANK: Mapping[str, int] = {"remote": 0, "ipc": 1, "local_user": 2, "argv": 3, "environment": 4,
                                       "database": 5, "unclassified": 6, "file": 7, "internal": 8}
_ENTRY_RANK_DEFAULT = 6
PROGRAM_STREAM_CLASSES = frozenset({"file", "internal", "database"})
MANIFEST_SCHEMA = "appsec-review/review-package-manifest/1"
OBLIGATION_RULE = "appsec-review/package-obligations/2"
SUPPRESSION_STATES = ("suppressed", "possibly_suppressed", "not_suppressed", "unknown")
_P = Predicate
# Deterministic obligation table keyed by lead family; every predicate starts open.
OBLIGATIONS: Mapping[str, tuple[Predicate, ...]] = {
    "source_sast": (_P.AFFECTED_CONSTRUCT, _P.ATTACKER_INPUT_CONTROL, _P.SOURCE_TO_SINK_REACHABILITY,
                    _P.MISSING_OR_INEFFECTIVE_GUARD, _P.SECURITY_IMPACT),
    "codeql": (_P.AFFECTED_CONSTRUCT, _P.ATTACKER_INPUT_CONTROL, _P.SOURCE_TO_SINK_REACHABILITY,
               _P.MISSING_OR_INEFFECTIVE_GUARD, _P.SECURITY_IMPACT),
    "dependency_advisory": (_P.AFFECTED_CONSTRUCT, _P.SOURCE_TO_SINK_REACHABILITY, _P.CONFIGURATION_ENABLES,
                            _P.SECURITY_IMPACT),
    "artifact_scanner": (_P.AFFECTED_CONSTRUCT, _P.CONFIGURATION_ENABLES, _P.SECURITY_IMPACT),
    "post_build_hardening": (_P.AFFECTED_CONSTRUCT, _P.CONFIGURATION_ENABLES, _P.SECURITY_IMPACT),
    "ci_rule": (_P.AFFECTED_CONSTRUCT, _P.ATTACKER_INPUT_CONTROL, _P.CONFIGURATION_ENABLES, _P.SECURITY_IMPACT),
    "owasp_control": (_P.AFFECTED_CONSTRUCT, _P.MISSING_OR_INEFFECTIVE_GUARD, _P.SECURITY_IMPACT),
    "secret": (_P.AFFECTED_CONSTRUCT, _P.CONFIGURATION_ENABLES, _P.SECURITY_IMPACT),
    "config_scanner": (_P.AFFECTED_CONSTRUCT, _P.CONFIGURATION_ENABLES, _P.SECURITY_IMPACT),
    "hunt": tuple(Predicate),
}


#: ``lanes.lead_admission_basis``: which severity of a lead lane A weighs against ``lead_admission``.
#: ``reported`` is the earlier policy (the effective severity: reported when known, else assessed); ``assessed``
#: weighs the assessed severity when one exists, else the reported one; ``either`` (default) admits a lead when
#: either value qualifies, so a scanner's confidence label never hides the impact of the weakness class.
ADMISSION_BASES = ("reported", "assessed", "either")


DEFAULT_MAX_LEADS_PER_PACKAGE = 16
DEFAULT_MAX_OPERATIONS_PER_HUNT_PACKAGE = 10


@dataclass(frozen=True, slots=True)
class PackageSettings:
    admit_severities: tuple[str, ...] = ("critical", "high", "unknown")
    admission_basis: str = "either"
    admit_kev: bool = True
    exploration_enabled: bool = False
    exploration_reserve: int = 1
    hunt_max_units: CountLimit = 8
    hunt_scanner_blind: bool = False
    hunt_unit_keys: tuple[str, ...] = ()
    unit_max_files: int = 200
    max_context_entries: int = 64
    max_package_bytes: int = 64 * 1024
    max_page_size: int = 20
    max_pages: int = 5
    max_depth: int = 4
    max_memory_context_entries: int = 24
    max_callers: int = 16
    caller_depth: int = 2
    # Lane A leads of one defect site share a package: same path, within this many lines of a member and,
    # where graph facts name both enclosing functions, the same function (``cluster_leads``). 0 disables.
    lead_cluster_lines: int = 8
    # Dataflow-bounded slice of a lead with a correlated path (review.slicing; review-protocol-v2.md section 4).
    slice_strategies: tuple[str, ...] = DEFAULT_SLICE_STRATEGIES
    max_slice_lines: int = 120
    max_slice_lines_per_function: int = 40
    # What one package view holds. A hunt unit's program source is split into packages of this many lines, and of
    # half the bytes: the other half is left to the facts (review.source_windows).
    max_view_source_lines: int = 800
    max_view_bytes: int = 72 * 1024
    rank_weights: RankWeights = DEFAULT_RANK_WEIGHTS   # lane B rank weights (``settings.ranking``)
    max_operation_records: CountLimit = 2000
    max_behavior_artifact_bytes: CountLimit = 32 * 1024 * 1024
    max_leads_per_package: int = DEFAULT_MAX_LEADS_PER_PACKAGE
    max_operations_per_hunt_package: int = DEFAULT_MAX_OPERATIONS_PER_HUNT_PACKAGE

    def __post_init__(self) -> None:
        if not isinstance(self.rank_weights, RankWeights):
            raise ValueError("rank_weights must be RankWeights")
        admitted = tuple(self.admit_severities)
        if not admitted or len(set(admitted)) != len(admitted) or any(
                item not in REPORTED_SEVERITIES for item in admitted):
            raise ValueError("admit_severities must be distinct normalized reported severities")
        object.__setattr__(self, "admit_severities", tuple(sorted(admitted, key=SEVERITY_ORDER.__getitem__)))
        if self.admission_basis not in ADMISSION_BASES:
            raise ValueError(f"admission_basis must be one of: {', '.join(ADMISSION_BASES)}")
        if not isinstance(self.admit_kev, bool):
            raise ValueError("admit_kev must be a Boolean")
        if not isinstance(self.exploration_enabled, bool):
            raise ValueError("exploration_enabled must be a Boolean")
        if type(self.exploration_reserve) is not int or self.exploration_reserve < 1:
            raise ValueError("exploration_reserve must be a positive integer")
        for name in ("unit_max_files", "max_context_entries", "max_package_bytes",
                     "max_memory_context_entries", "max_callers", "max_view_source_lines", "max_view_bytes"):
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, int) or value < 1:
                raise ValueError(f"{name} must be a positive integer")
        for name, low in (("hunt_max_units", 0), ("max_operation_records", 1), ("max_behavior_artifact_bytes", 1)):
            parse_count_limit(getattr(self, name), name, low)
        if not isinstance(self.hunt_scanner_blind, bool):
            raise ValueError("hunt_scanner_blind must be a Boolean")
        if isinstance(self.hunt_unit_keys, (str, bytes)) or not isinstance(self.hunt_unit_keys, Iterable):
            raise ValueError("hunt_unit_keys must be a sequence of distinct unit keys")
        normalized_hunt_keys = tuple(self.hunt_unit_keys)
        for key_item in normalized_hunt_keys:
            if not isinstance(key_item, str) or not key_item or any(ch.isspace() for ch in key_item):
                raise ValueError("hunt_unit_keys entries must be non-empty whitespace-free strings")
        if len(set(normalized_hunt_keys)) != len(normalized_hunt_keys):
            raise ValueError("hunt_unit_keys must be distinct")
        object.__setattr__(self, "hunt_unit_keys", normalized_hunt_keys)
        for name, bound in (("max_page_size", 100), ("max_pages", 100), ("max_depth", 8), ("caller_depth", 4)):
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= bound:
                raise ValueError(f"{name} must be between 1 and {bound}")
        if isinstance(self.lead_cluster_lines, bool) or not isinstance(self.lead_cluster_lines, int) \
                or not 0 <= self.lead_cluster_lines <= 500:
            raise ValueError("lead_cluster_lines must be between 0 and 500")
        if isinstance(self.max_leads_per_package, bool) or not isinstance(self.max_leads_per_package, int) \
                or not 1 <= self.max_leads_per_package <= 1024:
            raise ValueError("max_leads_per_package must be between 1 and 1024")
        if (isinstance(self.max_operations_per_hunt_package, bool)
                or not isinstance(self.max_operations_per_hunt_package, int)
                or not 1 <= self.max_operations_per_hunt_package <= 256):
            raise ValueError("max_operations_per_hunt_package must be between 1 and 256")
        object.__setattr__(self, "slice_strategies", validate_slice_strategies(self.slice_strategies))
        SliceBudget(self.max_slice_lines, self.max_slice_lines_per_function)

    @property
    def slice_budget(self) -> SliceBudget:
        return SliceBudget(self.max_slice_lines, self.max_slice_lines_per_function)

    @property
    def source_budget(self) -> SourceBudget:
        return SourceBudget(self.max_view_source_lines, self.max_view_bytes // 2)

    @classmethod
    def from_review_settings(cls, settings: Any) -> "PackageSettings":
        """Package settings from the central ``InferenceSecurityReviewSettings`` (the job's only source).

        Admission is ``lanes.lead_admission`` weighed under ``lanes.lead_admission_basis``, plus
        ``lanes.lead_admission_kev``, the hunt cutoff
        ``lanes.hunt_max_units``, the assembly bounds ``packages.*``, and the lane B rank weights
        ``ranking``. The dataclass defaults exist for library and test use only.
        """
        bounds = settings.packages
        package_budget = settings.budgets.budget_team_packages
        exploration_reserve = settings.lanes.exploration_reserve
        if package_budget != "all":
            exploration_reserve = min(exploration_reserve, package_budget)
        return cls(admit_severities=tuple(settings.lanes.lead_admission),
                   admission_basis=settings.lanes.lead_admission_basis,
                   admit_kev=settings.lanes.lead_admission_kev,
                   exploration_enabled=settings.lanes.exploration_enabled,
                   exploration_reserve=exploration_reserve,
                   hunt_max_units=settings.lanes.hunt_max_units,
                   hunt_scanner_blind=settings.lanes.hunt_scanner_blind,
                   hunt_unit_keys=tuple(settings.lanes.hunt_unit_keys),
                   rank_weights=settings.ranking,
                   **{item.name: getattr(bounds, item.name) for item in fields(cls)
                      if item.name not in {"admit_severities", "admission_basis", "admit_kev", "exploration_enabled",
                                           "exploration_reserve", "hunt_max_units", "hunt_scanner_blind",
                                           "hunt_unit_keys", "rank_weights"}})

    @classmethod
    def from_mapping(cls, value: Mapping[str, Any] | None) -> "PackageSettings":
        value = dict(value or {})
        known = {item.name for item in fields(cls)}
        unknown = sorted(set(value) - known)
        if unknown:
            raise ValueError(f"unknown package settings: {unknown}")
        if "admit_severities" in value:
            value["admit_severities"] = tuple(value["admit_severities"])
        if "slice_strategies" in value:
            value["slice_strategies"] = tuple(value["slice_strategies"])
        if "hunt_unit_keys" in value:
            if isinstance(value["hunt_unit_keys"], (str, bytes)):
                raise ValueError("hunt_unit_keys must be a sequence of distinct unit keys")
            value["hunt_unit_keys"] = tuple(value["hunt_unit_keys"])
        if "rank_weights" in value and not isinstance(value["rank_weights"], RankWeights):
            value["rank_weights"] = RankWeights.from_mapping(value["rank_weights"], "rank_weights")
        return cls(**value)

    def record(self) -> dict[str, Any]:
        base = {
            key: val
            for key, val in asdict(self).items()
            if key not in {
                "hunt_scanner_blind",
                "hunt_unit_keys",
                "max_leads_per_package",
                "max_operations_per_hunt_package",
            }
        }
        base["admit_severities"] = list(self.admit_severities)
        base["slice_strategies"] = list(self.slice_strategies)
        if self.hunt_scanner_blind:
            base["hunt_scanner_blind"] = True
        if self.hunt_unit_keys:
            base["hunt_unit_keys"] = list(self.hunt_unit_keys)
        if self.max_leads_per_package != DEFAULT_MAX_LEADS_PER_PACKAGE:
            base["max_leads_per_package"] = int(self.max_leads_per_package)
        if self.max_operations_per_hunt_package != DEFAULT_MAX_OPERATIONS_PER_HUNT_PACKAGE:
            base["max_operations_per_hunt_package"] = int(self.max_operations_per_hunt_package)
        return base


@dataclass(frozen=True)
class UnitContext:
    """Context published once beside the packages and referenced by hash: a hunted unit's by its partitions, a lead
    package's complete lists by the body that had to leave some of them out."""

    unit_key: str
    document: Mapping[str, Any]
    body: bytes

    @property
    def size_bytes(self) -> int:
        return len(self.body)

    @cached_property
    def sha256(self) -> str:
        return hashlib.sha256(self.body).hexdigest()

    @cached_property
    def entity_ids(self) -> frozenset[str]:
        return frozenset(self.document["entity_ids"])

    @property
    def path(self) -> str:
        """Path relative to the assembly directory, the parent of ``packages/``."""
        return f"{UNIT_CONTEXT_DIRECTORY}/{self.sha256}.json"

    @property
    def counts(self) -> dict[str, int]:
        return {"context_entries": len(self.document["context"]),
                "source_ids": len(self.document["scope"]["source_ids"]),
                "entity_ids": len(self.document["entity_ids"])}

    def reference(self) -> dict[str, Any]:
        """The hash-pinned reference a body carries in place of the material."""
        return {"schema": UNIT_CONTEXT_SCHEMA, "path": self.path, "sha256": self.sha256,
                "size_bytes": len(self.body), "counts": self.counts}

    def entry(self) -> dict[str, Any]:
        return {"unit_key": self.unit_key, "schema": UNIT_CONTEXT_SCHEMA, "path": self.path,
                "sha256": self.sha256, "bytes": len(self.body), "counts": self.counts}


@dataclass(frozen=True, slots=True)
class Package:
    package_id: str
    kind: str
    lane: str
    lead_family: str | None
    partition_key: str
    lead_ids: tuple[str, ...]
    unit_key: str | None
    body: bytes
    # The document a hunt body references, or a finding-lead body that had to leave something out.
    unit_context: UnitContext | None = None

    @property
    def size_bytes(self) -> int:
        return len(self.body)

    @property
    def sha256(self) -> str:
        return hashlib.sha256(self.body).hexdigest()

    def document(self) -> dict[str, Any]:
        """The stored body exactly as published (a hunt body carries the ``unit_context`` reference)."""
        return json.loads(self.body)

    def resolved(self) -> dict[str, Any]:
        """The body with its unit context merged back (what every consumer reads; see
        :func:`merge_unit_context`)."""
        document = self.document()
        if self.unit_context is None:
            return document
        return merge_unit_context(document, self.unit_context.document)

    def entry(self) -> dict[str, Any]:
        return {"package_id": self.package_id, "kind": self.kind, "lane": self.lane,
                "lead_family": self.lead_family, "partition_key": self.partition_key, "unit_key": self.unit_key,
                "lead_count": len(self.lead_ids), "sha256": self.sha256, "bytes": len(self.body),
                "unit_context_sha256": self.unit_context.sha256 if self.unit_context is not None else None}


@dataclass(frozen=True, slots=True)
class Assembly:
    packages: tuple[Package, ...]
    manifest: Mapping[str, Any]
    gaps: tuple[ScopeGap, ...]
    unit_contexts: tuple[UnitContext, ...] = ()
    # unit_key -> reason a unit received no hunt package (``below_hunt_cutoff`` under the rank; the campaign plan's
    # ``not_reached:<area>``, ``unassigned``, ``not_in_plan`` or ``beyond_hunt_max_units:<area>`` otherwise).
    hunt_gaps: Mapping[str, str] = field(default_factory=dict)
    # unit_key -> campaign area id for every hunted unit under a plan; empty under the rank.
    hunt_areas: Mapping[str, str] = field(default_factory=dict)

    @property
    def manifest_bytes(self) -> bytes:
        return canonical_json(self.manifest)


def merge_unit_context(document: Mapping[str, Any], unit_document: Mapping[str, Any]) -> dict[str, Any]:
    """A body with its referenced unit context merged back into the schema v6 shape.

    ``context`` becomes the document's entries, ``scope.source_ids`` its source identities and
    ``retrieval.entity_ids`` the sorted union of the body's own identities and the document's. The coverage gaps
    are the body's, which say what it leaves out, and then those only the document lists. ``campaign_listing``,
    ``neighborhood_listing`` and ``lead_listing`` are the complete lists of which a hunt body may have room for
    only a part; the leads are those at the partition's own source. ``trust_boundary_listing`` holds the candidate
    trust boundaries the body doesn't name. The ``unit_context`` reference stays, so a
    view can show the reference instead of the entries; the entries a finding-lead body embeds itself are named in
    ``embedded_context``.
    """
    reference = document.get("unit_context")
    if not isinstance(reference, Mapping):
        return dict(document)
    if unit_document.get("schema") != UNIT_CONTEXT_SCHEMA:
        raise IntegrityError("unsupported package unit context schema")
    scope = document["scope"]
    unit_scope = unit_document["scope"]
    if any(scope.get(key) != unit_scope.get(key) for key in ("component_id", "trust_boundary_id", "build_unit_id")):
        raise IntegrityError("package unit context names another unit scope")
    retrieval = {**document["retrieval"],
                 "entity_ids": sorted({*document["retrieval"]["entity_ids"], *unit_document["entity_ids"]})}
    stated = {gap["gap_id"] for gap in document["coverage_gaps"]}
    merged = {**document, "scope": {**scope, "source_ids": list(unit_scope["source_ids"])},
              "context": [dict(item) for item in unit_document["context"]], "retrieval": retrieval,
              "coverage_gaps": [*document["coverage_gaps"], *(dict(gap) for gap in unit_document.get("coverage_gaps", ())
                                                              if gap["gap_id"] not in stated)],
              # The unit's collation facets and derived hunt obligations (T-5008), for the view and routing.
              "unit_facets": dict(unit_document.get("facets") or {})}
    if document["kind"] == "finding_lead":
        merged["embedded_context"] = [[item["role"], item["id"]] for item in document["context"]]
    if "campaign" in unit_document:
        merged["campaign_listing"] = unit_document["campaign"]
    if document["kind"] == "hunt":
        if "neighborhood" in unit_document:
            merged["neighborhood_listing"] = unit_document["neighborhood"]
        if "trust_boundaries" in unit_scope:
            named = {item["boundary_id"] for item in scope["trust_boundaries"].get("candidates", ())}
            merged["trust_boundary_listing"] = [item for item in unit_scope["trust_boundaries"]["candidates"]
                                                if item["boundary_id"] not in named]
        if "scanner_leads" in unit_document:
            number = document["partition"]["number"]
            merged["lead_listing"] = [lead for lead in unit_document["scanner_leads"] if lead["partition"] == number]
    return merged


def load_unit_context(assembly_dir: Path, reference: Mapping[str, Any]) -> dict[str, Any]:
    """Read the unit context document a body references and hold it to the reference's hash and size.

    Its content was validated against the schema when it was assembled. The same bytes can't fail that check later, and
    on a large target the check takes minutes for every reader.
    """
    if reference.get("schema") != UNIT_CONTEXT_SCHEMA:
        raise IntegrityError("unsupported package unit context schema")
    path = Path(assembly_dir) / str(reference["path"])
    body = path.read_bytes() if path.is_file() else None
    if body is None or hashlib.sha256(body).hexdigest() != reference["sha256"]:
        raise IntegrityError(f"package unit context does not match its reference: {reference.get('sha256')}")
    if len(body) != reference["size_bytes"]:
        raise IntegrityError("package unit context size does not match its reference")
    return json.loads(body.decode("utf-8"))


def resolve_package_document(package_path: Path, *,
                             unit_contexts: dict[str, dict[str, Any]] | None = None) -> dict[str, Any]:
    """A stored package read for consumption: the body, with the unit context it references verified and merged.

    ``package_path`` is ``<assembly>/packages/<package_id>.json``; the unit context lives under the same
    assembly directory. A body without a reference is returned as stored. ``unit_contexts`` keeps each verified unit
    context by its hash, so a caller with many packages of one unit reads it once.
    """
    package_path = Path(package_path)
    document = json.loads(package_path.read_text(encoding="utf-8"))
    reference = document.get("unit_context")
    if not isinstance(reference, Mapping):
        return document
    assembly_dir = package_path.parent.parent
    if unit_contexts is None:
        return merge_unit_context(document, load_unit_context(assembly_dir, reference))
    if reference["sha256"] not in unit_contexts:
        unit_contexts[reference["sha256"]] = load_unit_context(assembly_dir, reference)
    return merge_unit_context(document, unit_contexts[reference["sha256"]])


class UnitContextCache:
    """The last few verified unit contexts by hash. All of a large target's don't fit in memory together."""

    def __init__(self, limit: int = 4) -> None:
        self._limit = limit
        self._documents: OrderedDict[str, dict[str, Any]] = OrderedDict()
        self._lock = threading.Lock()

    def load(self, assembly_dir: Path, reference: Mapping[str, Any]) -> dict[str, Any]:
        sha256 = str(reference["sha256"])
        with self._lock:
            if sha256 in self._documents:
                self._documents.move_to_end(sha256)
                return self._documents[sha256]
        document = load_unit_context(assembly_dir, reference)
        with self._lock:
            self._documents[sha256] = document
            self._documents.move_to_end(sha256)
            while len(self._documents) > self._limit:
                self._documents.popitem(last=False)
        return document


def _read_published(path: Path, sha256: str, label: str) -> bytes:
    try:
        body = path.read_bytes()
    except OSError as exc:
        raise IntegrityError(f"{label} is missing or unreadable") from exc
    if hashlib.sha256(body).hexdigest() != sha256:
        raise IntegrityError(f"{label} changed after assembly")
    return body


@dataclass(frozen=True, slots=True)
class StoredUnitContext:
    """A published unit context that is read, and checked against its hash, each time it is used."""

    unit_key: str
    sha256: str
    path: str
    size_bytes: int
    counts: Mapping[str, int]
    assembly_dir: Path
    cache: UnitContextCache

    @classmethod
    def from_entry(
        cls, entry: Mapping[str, Any], assembly_dir: Path, cache: UnitContextCache,
    ) -> StoredUnitContext:
        return cls(
            str(entry["unit_key"]), str(entry["sha256"]), str(entry["path"]), int(entry["bytes"]),
            dict(entry["counts"]), assembly_dir, cache,
        )

    @property
    def document(self) -> dict[str, Any]:
        return self.cache.load(self.assembly_dir, self.reference())

    @property
    def entity_ids(self) -> frozenset[str]:
        return frozenset(self.document["entity_ids"])

    @property
    def body(self) -> bytes:
        return _read_published(self.assembly_dir / self.path, self.sha256, f"unit context {self.sha256}")

    def reference(self) -> dict[str, Any]:
        return {
            "schema": UNIT_CONTEXT_SCHEMA, "path": self.path, "sha256": self.sha256,
            "size_bytes": self.size_bytes, "counts": dict(self.counts),
        }

    def entry(self) -> dict[str, Any]:
        return {
            "unit_key": self.unit_key, "schema": UNIT_CONTEXT_SCHEMA, "path": self.path,
            "sha256": self.sha256, "bytes": self.size_bytes, "counts": dict(self.counts),
        }


@dataclass(frozen=True, slots=True)
class StoredPackage:
    """A published package whose body stays on disk."""

    package_id: str
    kind: str
    lane: str
    lead_family: str | None
    partition_key: str
    lead_ids: tuple[str, ...]
    unit_key: str | None
    sha256: str
    size_bytes: int
    file: Path
    unit_context: StoredUnitContext | None = None

    @property
    def body(self) -> bytes:
        return _read_published(self.file, self.sha256, f"review package {self.package_id}")

    def document(self) -> dict[str, Any]:
        return json.loads(self.body)

    def resolved(self) -> dict[str, Any]:
        document = self.document()
        if self.unit_context is None:
            return document
        return merge_unit_context(document, self.unit_context.document)

    def entry(self) -> dict[str, Any]:
        return {
            "package_id": self.package_id, "kind": self.kind, "lane": self.lane,
            "lead_family": self.lead_family, "partition_key": self.partition_key,
            "unit_key": self.unit_key, "lead_count": len(self.lead_ids), "sha256": self.sha256,
            "bytes": self.size_bytes,
            "unit_context_sha256": None if self.unit_context is None else self.unit_context.sha256,
        }


class PackageDocumentCache:
    """The last few merged package documents, and the unit contexts they came from."""

    def __init__(self, limit: int = 16) -> None:
        self._limit = limit
        self._documents: OrderedDict[str, dict[str, Any]] = OrderedDict()
        self._lock = threading.Lock()
        self._contexts = UnitContextCache()

    def load(
        self, package_id: str, path: Path, sha256: str, reference: Mapping[str, Any] | None,
    ) -> dict[str, Any]:
        with self._lock:
            if sha256 in self._documents:
                self._documents.move_to_end(sha256)
                return self._documents[sha256]
        document = json.loads(_read_published(path, sha256, f"review package {package_id}"))
        if reference is not None:
            document = merge_unit_context(document, self._contexts.load(path.parent.parent, reference))
        with self._lock:
            self._documents[sha256] = document
            self._documents.move_to_end(sha256)
            while len(self._documents) > self._limit:
                self._documents.popitem(last=False)
        return document


class PackageDocument(Mapping[str, Any]):
    """A package's merged document, read and checked when it is used."""

    __slots__ = ("package_id", "_path", "_sha256", "_reference", "_cache")

    def __init__(
        self, package_id: str, path: Path, sha256: str, reference: Mapping[str, Any] | None,
        cache: PackageDocumentCache,
    ) -> None:
        self.package_id = package_id
        self._path = path
        self._sha256 = sha256
        self._reference = reference
        self._cache = cache

    def load(self) -> dict[str, Any]:
        return self._cache.load(self.package_id, self._path, self._sha256, self._reference)

    def __getitem__(self, key: str) -> Any:
        # The reference answers how large a package is without reading it.
        if key == "unit_context" and self._reference is not None:
            return self._reference
        return self.load()[key]

    def __iter__(self) -> Iterator[str]:
        return iter(self.load())

    def __len__(self) -> int:
        return len(self.load())


def loaded_document(document: Mapping[str, Any]) -> Mapping[str, Any]:
    """``document`` as a plain mapping, read once. For code that looks at many of its parts."""
    return document.load() if isinstance(document, PackageDocument) else document


def severity_admission(lead: Lead, settings: PackageSettings) -> list[str]:
    """Which severities of ``lead`` qualify under ``settings.admission_basis`` (``lead-admission-basis/1``).

    ``reported_severity`` names the scanner's value, ``assessed_severity`` the audited assessment; both may
    appear under ``either``. A reported ``unknown`` counts as a reported severity only when the policy lists
    ``unknown`` and no assessment exists (listing ``unknown`` admits *unassessed* leads).
    """
    admit = settings.admit_severities
    reported, assessed = lead.reported_severity, lead.assessed_value
    reasons: list[str] = []
    if settings.admission_basis == "reported":
        if lead.effective_severity in admit:
            reasons.append("reported_severity" if lead.effective_from == "reported" else "assessed_severity")
        return reasons
    if settings.admission_basis == "assessed":
        if assessed is not None:
            if assessed in admit:
                reasons.append("assessed_severity")
        elif reported in admit:
            reasons.append("reported_severity")
        return reasons
    if reported in admit and (reported != "unknown" or assessed is None):
        reasons.append("reported_severity")
    if assessed is not None and assessed in admit:
        reasons.append("assessed_severity")
    return reasons


def admission_reasons(lead: Lead, settings: PackageSettings) -> list[str]:
    """Why lane A admits ``lead``: reported and/or assessed severity, a KEV listing, the first check, or nothing.

    A lead that was checked although its severity qualifies (``first_check_first``) has both reasons when the check
    lets it through, and none when it does not.
    """
    if lead.first_check in SET_ASIDE_BY_GATE:           # the first check keeps what another reason admits
        return []
    reasons = severity_admission(lead, settings)
    if settings.admit_kev and lead.kev_listed is True:
        reasons.append("kev_listed")
    elif reasons and lead.first_check in FIRST_CHECK_RESIDUALS:
        return []
    if lead.first_check in FIRST_CHECK_REASONS:
        reasons.append(FIRST_CHECK_REASONS[lead.first_check])
    if not reasons and settings.exploration_enabled and lead.effective_severity in {"medium", "low"}:
        reasons.append("exploration_reserve")
    return reasons


def first_check_first(lead: Lead, settings: PackageSettings, check_admitted: str) -> bool:
    """Whether ``first_check.check_admitted`` wants ``lead``, which admission takes, checked before its review.

    ``assessed``: the assessed severity alone admits it, and its scanner reported a known severity that does not.
    ``all``: any reason admits it. A KEV-listed lead always goes to the review directly.
    """
    if check_admitted == "none" or lead.kev_listed is True:
        return False
    return check_admitted == "all" or (
        severity_admission(lead, settings) == ["assessed_severity"]
        and lead.reported_severity not in {"unknown", *settings.admit_severities})


def reviewable_leads(collection: LeadCollection) -> list[Lead]:
    """The leads judged on their own: a repeated pattern (``review/repeated_patterns.py``) counts by representatives."""
    grouped = grouped_members(collection.repeated_patterns)
    return [lead for lead in collection.leads if lead.observation_id not in grouped]


def admitted_leads(collection: LeadCollection, settings: PackageSettings) -> list[Lead]:
    """The lane A leads."""
    leads = reviewable_leads(collection)
    urgent = [lead for lead in leads
              if admission_reasons(lead, settings) and admission_reasons(lead, settings) != ["exploration_reserve"]]
    populations = [sorted((lead for lead in leads if lead.effective_severity == severity
                           and lead.first_check not in FIRST_CHECK_RESIDUALS
                           and admission_reasons(lead, settings) == ["exploration_reserve"]),
                          key=lambda lead: lead.observation_id) for severity in ("medium", "low")]
    exploratory = [lead for pair in zip_longest(*populations) for lead in pair if lead is not None]
    return urgent + exploratory[:settings.exploration_reserve]


MAX_COVERAGE_GAPS_TIER = 2


def largest_part(body: bytes) -> tuple[str, int]:
    """The path and size in bytes of the deepest part of a package that still holds more than half of it (at the
    top level: the largest part)."""
    path, node, size = "", json.loads(body), len(body)
    while isinstance(node, (dict, list)) and node:
        parts = node.items() if isinstance(node, dict) else enumerate(node)
        # Without the line end that ``canonical_json`` adds.
        key, child, child_size = max(((key, value, len(canonical_json(value)) - 1) for key, value in parts),
                                     key=lambda part: part[2])
        if path and child_size * 2 <= len(body):
            break
        path += f"[{key}]" if isinstance(node, list) else f".{key}" if path else str(key)
        node, size = child, child_size
    return path, size


def _dropped_bytes(before: Sequence[ContextEntry], after: Sequence[ContextEntry]) -> int:
    """What a package body loses with the entries of ``before`` that ``after`` lacks. Their identities are in the
    complete lists beside the body, not in the body."""
    if len(before) == len(after):
        return 0
    kept = {(item.role, item.id) for item in after}
    return sum(len(canonical_json(item.record())) + 1 for item in before if (item.role, item.id) not in kept)


# The query_code_graph mode that lists each neighborhood section to its end: with the function as subject, and for
# guards and ranges with each sink.
FUNCTION_MODES = {"callees": "callees", "callers": "callers", "flows": "paths", "entries": "entry_points",
                  "sinks": "sinks"}
SINK_MODES = {"guards": "guards", "ranges": "ranges"}


def section_routes(sections: Iterable[str], depth: int) -> str:
    """How a reviewer reads on where the byte trim or the graph bound cut these sections, as clauses of the gap
    text. ``depth`` is the package's own call depth; the tool looks one call step far unless it is told more.
    A gap reaches every role that reviews the package, so it names lookups all of them have: ``search`` and
    ``query_observations`` are not among them."""
    sections = set(sections)
    by_function = sorted(FUNCTION_MODES[section] for section in sections if section in FUNCTION_MODES)
    by_sink = sorted(SINK_MODES[section] for section in sections if section in SINK_MODES)
    return "".join((
        f"; query_code_graph lists them page by page with the function's S label as subject and depth {depth} "
        "(mode " + ", ".join(by_function) + ")" if by_function else "",
        "; query_code_graph mode " + " and ".join(by_sink) + " lists them page by page with a sink as subject (mode "
        "sinks with the function's S label names the sinks)" if by_sink else "",
        "; read_excerpt returns the source lines" if "slice" in sections else "",
        "; find with kind tool_observation and the lead's locator lists the other tools' results"
        if "corroboration" in sections else ""))


def oversize_gap(producer: str, subject: str, body: bytes, limit: int) -> ScopeGap:
    """The mark of a one-lead package that stays above ``max_package_bytes`` with nothing left to leave out."""
    part, size = largest_part(body)
    return ScopeGap(producer, subject, "partial",
                    f"the package stays above max_package_bytes ({limit}) after everything that can be left out was "
                    f"left out; it is written at its size. Largest part: {part}, {size} bytes")


def compact_coverage_gaps(gaps: Sequence[ScopeGap], subject: str, tier: int = 0) -> list[ScopeGap]:
    """Deterministically bound package coverage_gaps when gap entries alone threaten max_package_bytes."""
    items = list(gaps)
    if tier <= 0 or not items:
        return items
    max_items, max_chars = (32, 360) if tier == 1 else (10, 180)
    clip_suffix = " ... [compacted]"

    def _clip_reason(reason: str) -> str:
        if len(reason) <= max_chars:
            return reason
        return reason[: max(32, max_chars - len(clip_suffix))].rstrip() + clip_suffix

    indexed = sorted(
        enumerate(items),
        key=lambda pair: (1 if pair[1].state == "partial" else 0, pair[0]),
    )
    chosen_indices = {idx for idx, _ in indexed[:max_items]}
    compacted: list[ScopeGap] = []
    clipped_any = False
    for idx, gap in enumerate(items):
        if idx not in chosen_indices:
            continue
        new_reason = _clip_reason(gap.reason)
        if new_reason != gap.reason:
            clipped_any = True
            compacted.append(ScopeGap(gap.producer, gap.scope, gap.state, new_reason))
        else:
            compacted.append(gap)
    omitted = len(items) - len(compacted)
    if omitted > 0 or clipped_any:
        detail = (
            f"{omitted} coverage_gaps entries omitted and long gap reasons clipped to respect max_package_bytes"
            if omitted > 0 and clipped_any
            else (
                f"{omitted} coverage_gaps entries omitted to respect max_package_bytes"
                if omitted > 0
                else "long coverage_gaps reasons clipped to respect max_package_bytes"
            )
        )
        compacted.append(ScopeGap("package_assembly", subject, "truncated", detail))
    return compacted


MAX_CONTROL_ASSESSMENT_TIER = 4
MAX_COMPACTED_CONTROL_BYTES = 4096
MAX_COMPACTED_FAILURES = 8
OVERSIZED_CONTROL_ASSESSMENT_BYTES = 16_384
_SCHEMA_ARTIFACT_KEYS = (
    "identity", "name", "path", "workspace_path", "sha256", "build_unit_id", "provenance", "provenance_omitted",
)


def _bounded_provenance(record: Mapping[str, Any], rows: int, commands: int) -> dict[str, Any]:
    """An artifact record with its first ``rows`` build and link rows and the first ``commands`` of each."""
    provenance = record["provenance"]
    return {
        **{key: record[key] for key in _SCHEMA_ARTIFACT_KEYS if key in record},
        "provenance": [{**row, "commands": row["commands"][:commands]} for row in provenance[:rows]],
        "provenance_omitted": record["provenance_omitted"] + len(provenance[rows:]),
    }


_OBLIGATION_SPEC_KEYS = (
    "obligation_id", "rule_version", "control_identity", "component_id", "subject_id", "subject_scope",
    "scope", "invariant", "supported", "material", "evidence_mode", "required_categories",
    "required_outcome", "omitted_subject_count",
)


def _clip_control_text(value: Any, limit: int) -> str:
    text = str(value)
    return text if len(text) <= limit else text[:max(0, limit - 3)] + "..."


def _dedupe_control_strings(items: Iterable[Any], *, max_items: int, max_chars: int) -> tuple[list[str], int]:
    seen: set[str] = set()
    kept: list[str] = []
    omitted = 0
    for raw in items:
        clipped = _clip_control_text(raw, max_chars)
        if clipped in seen:
            continue
        seen.add(clipped)
        if len(kept) < max_items:
            kept.append(clipped)
        else:
            omitted += 1
    return kept, omitted


def _compact_obligation_spec(spec: Any, *, max_chars: int = 320) -> dict[str, Any]:
    if not isinstance(spec, Mapping):
        return {}
    out: dict[str, Any] = {}
    for key in _OBLIGATION_SPEC_KEYS:
        if key not in spec:
            continue
        val = spec[key]
        out[key] = _clip_control_text(val, max_chars) if key in {"scope", "invariant"} and isinstance(val, str) else val
    return out


def _compact_citation_item(item: Any, *, drop_excerpt: bool) -> Any:
    if not isinstance(item, Mapping):
        return item
    copied = dict(item)
    if drop_excerpt and isinstance(copied.get("locator"), Mapping) and "excerpt" in copied["locator"]:
        copied["locator"] = {k: v for k, v in copied["locator"].items() if k != "excerpt"}
    return copied


def _around_failures(row: Mapping[str, Any]) -> dict[str, Any]:
    """The row without its failed answers: each is told on its own, next to the function it is about."""
    failed = {str(item["obligation_id"]) for item in row["failures"]}
    return {**row, "message": f"{row['failure_count']} failed answer(s) of this control are told one by one, with their function",
            "obligations": [item for item in row["obligations"]
                            if str(item["obligation"]["obligation_id"]) not in failed],
            "observations": [item for item in row["observations"] if str(item.get("obligation_id")) not in failed]}


def compact_control_assessment(assessment: Mapping[str, Any], tier: int) -> dict[str, Any]:
    """Deterministically compact an oversized OWASP ``control_assessment`` to fit byte budgets.

    ``tier <= 0`` returns a shallow copy untouched so within-budget packages and views stay lossless.
    Higher tiers shed static obligation template bloat and redundant validator receipts first (tier 1),
    non-adverse uncited sibling obligations second (tier 2), excess inline citation excerpts third
    (tier 3), and fall back to a minimal schema-valid authority-pinned envelope last (tier 4).
    """
    if tier <= 0:
        return dict(assessment)
    if assessment.get("failures"):
        assessment = {**assessment, "failures": list(assessment["failures"])[:MAX_COMPACTED_FAILURES]}

    if tier >= MAX_CONTROL_ASSESSMENT_TIER:
        up = assessment.get("accepted_upstream_manifest") or {}
        wb = assessment.get("workbench_reference") or {}
        resolved_ev = [
            _compact_citation_item(ev, drop_excerpt=True)
            for ev in (assessment.get("evidence") or ())
            if isinstance(ev, Mapping) and ev.get("resolved")
        ][:2]
        obs_min: list[dict[str, Any]] = []
        for obs in (assessment.get("observations") or ())[:1]:
            if isinstance(obs, Mapping):
                entry: dict[str, Any] = {}
                for k in ("observation_id", "obligation_id", "kind", "severity", "dispute"):
                    if k in obs:
                        entry[k] = obs[k]
                if "mechanism" in obs and obs["mechanism"] is not None:
                    entry["mechanism"] = _clip_control_text(obs["mechanism"], 200)
                obs_min.append(entry)
        gaps_min, _ = _dedupe_control_strings(assessment.get("gaps") or (), max_items=1, max_chars=200)
        minimal: dict[str, Any] = {
            "assessment_mode": assessment["assessment_mode"],
            "control_status": assessment["control_status"],
            "verification_status": assessment["verification_status"],
            "lead_eligible": bool(assessment["lead_eligible"]),
            "provisional": True,
            "evidence": resolved_ev,
            "obligations": [],
            "observations": obs_min,
            "disagreements": [],
            "limitations": [
                f"control_assessment compacted at tier={tier} for byte budget; full row pinned by workbench_reference"
            ],
            "gaps": gaps_min,
            "accepted_upstream_manifest": {"path": up["path"], "sha256": up["sha256"]},
            "workbench_reference": dict(wb),
        }
        for key in (
            "control_identity", "component_id", "applicability", "production_eligible", "verified_gap", "untrusted_input",
            "failure", "failures", "failure_count", "failures_without_lead", "failures_beyond_fact_bound", "execution_completion", "coverage_completeness", "unresolved_evidence", "evidence_truncated",
            "rule_cwe", "interpretation", "dispute",
        ):
            if key in assessment:
                minimal[key] = assessment[key]
        if "failures" in minimal:
            minimal["failures"] = minimal["failures"][:MAX_COMPACTED_FAILURES // 2]
        if "failure" in minimal:
            minimal["failure"] = {key: value for key, value in minimal["failure"].items() if key != "answers"}
        if "message" in assessment and assessment["message"] is not None:
            minimal["message"] = _clip_control_text(assessment["message"], 240)
        if len(canonical_json(minimal)) > MAX_COMPACTED_CONTROL_BYTES:
            minimal["evidence"] = minimal["evidence"][:1]
            if "message" in minimal and isinstance(minimal["message"], str):
                minimal["message"] = _clip_control_text(minimal["message"], 160)
        if len(canonical_json(minimal)) > MAX_COMPACTED_CONTROL_BYTES:
            minimal["observations"] = []
            minimal["gaps"] = minimal["gaps"][:1]
            if isinstance(minimal.get("interpretation"), str):
                minimal["interpretation"] = _clip_control_text(minimal["interpretation"], 160)
        if len(canonical_json(minimal)) > MAX_COMPACTED_CONTROL_BYTES:
            minimal["evidence"] = []
        return minimal

    rationale_cap = 600 if tier == 1 else (480 if tier == 2 else 280)
    list_items_cap = 4 if tier <= 2 else 2
    list_chars_cap = 240 if tier == 1 else (200 if tier == 2 else 180)
    cite_cap = None if tier < 3 else 2
    drop_excerpt = tier >= 3

    cited_ob_ids = {
        str(item.get("obligation_id"))
        for group in (assessment.get("observations") or (), assessment.get("disagreements") or ())
        for item in group
        if isinstance(item, Mapping) and item.get("obligation_id")
    }

    compacted_obs_list: list[dict[str, Any]] = []
    raw_obligations = list(assessment.get("obligations") or ())
    for ob in raw_obligations:
        if not isinstance(ob, Mapping):
            continue
        spec = _compact_obligation_spec(ob.get("obligation"), max_chars=list_chars_cap)
        ob_id = str(spec.get("obligation_id") or "")
        adverse = (
            ob.get("final_outcome") == "not_satisfied"
            or ob.get("outcome") == "not_satisfied"
            or ob.get("disposition") == "dissent"
            or ob.get("verification_status") == "dissent"
            or (ob_id and ob_id in cited_ob_ids)
        )
        if tier >= 2 and not adverse:
            continue
        ob_rat_cap = rationale_cap if adverse else min(rationale_cap, 240)
        ob_items_cap = list_items_cap if adverse else 1
        ob_chars_cap = list_chars_cap if adverse else 160
        ob_copy = dict(ob)
        ob_copy["obligation"] = spec
        if "citation_checks" in ob_copy:
            ob_copy["citation_checks"] = []
        if isinstance(ob_copy.get("rationale"), str):
            ob_copy["rationale"] = _clip_control_text(ob_copy["rationale"], ob_rat_cap)
        for lkey in ("limitations", "gaps", "assumptions", "evidence_requests", "hypotheses"):
            if isinstance(ob_copy.get(lkey), list):
                ob_copy[lkey], _ = _dedupe_control_strings(
                    ob_copy[lkey], max_items=ob_items_cap, max_chars=ob_chars_cap
                )
        for ckey in ("supporting", "contradictory"):
            if isinstance(ob_copy.get(ckey), list):
                citems = ob_copy[ckey][:cite_cap] if cite_cap is not None else ob_copy[ckey]
                ob_copy[ckey] = [_compact_citation_item(c, drop_excerpt=drop_excerpt or not adverse) for c in citems]
        ind = ob_copy.get("independent_assessment")
        if isinstance(ind, Mapping):
            if adverse:
                ind_copy = dict(ind)
                ind_copy["obligation"] = {"obligation_id": ob_id} if ob_id else {}
                if "citation_checks" in ind_copy:
                    ind_copy["citation_checks"] = []
                if isinstance(ind_copy.get("rationale"), str):
                    ind_copy["rationale"] = _clip_control_text(ind_copy["rationale"], rationale_cap)
                for lkey in ("limitations", "gaps", "assumptions", "evidence_requests", "hypotheses"):
                    if isinstance(ind_copy.get(lkey), list):
                        ind_copy[lkey], _ = _dedupe_control_strings(
                            ind_copy[lkey], max_items=list_items_cap, max_chars=list_chars_cap
                        )
                for ckey in ("supporting", "contradictory"):
                    if isinstance(ind_copy.get(ckey), list):
                        citems = ind_copy[ckey][:cite_cap] if cite_cap is not None else ind_copy[ckey]
                        ind_copy[ckey] = [_compact_citation_item(c, drop_excerpt=drop_excerpt) for c in citems]
            else:
                ind_copy = {"obligation": {"obligation_id": ob_id} if ob_id else {}}
                for ikey in ("outcome", "final_outcome", "disposition", "role"):
                    if ikey in ind:
                        ind_copy[ikey] = ind[ikey]
                if isinstance(ind.get("rationale"), str):
                    ind_copy["rationale"] = _clip_control_text(ind["rationale"], 200)
            ob_copy["independent_assessment"] = ind_copy
        compacted_obs_list.append(ob_copy)

    if tier >= 2 and not compacted_obs_list and raw_obligations:
        first_ob = raw_obligations[0]
        if isinstance(first_ob, Mapping):
            fallback = dict(first_ob)
            fallback["obligation"] = _compact_obligation_spec(first_ob.get("obligation"), max_chars=list_chars_cap)
            fallback["citation_checks"] = []
            if isinstance(fallback.get("independent_assessment"), Mapping):
                fallback["independent_assessment"] = {
                    k: v for k, v in fallback["independent_assessment"].items() if k not in {"obligation", "citation_checks"}
                }
            compacted_obs_list.append(fallback)

    if tier >= 3:
        compacted_obs_list = compacted_obs_list[:3]

    out = dict(assessment)
    out["obligations"] = compacted_obs_list

    lim_cap = 12 if tier == 1 else (6 if tier == 2 else 3)
    lims, omitted_lims = _dedupe_control_strings(
        assessment.get("limitations") or (), max_items=lim_cap, max_chars=list_chars_cap
    )
    omitted_obs_count = max(0, len(raw_obligations) - len(compacted_obs_list))
    if omitted_lims or omitted_obs_count:
        lims.append(
            f"compacted at tier={tier} ({omitted_obs_count} non-adverse obligations and "
            f"{omitted_lims} duplicate/excess limitations omitted; see workbench_reference)"
        )
    out["limitations"] = lims

    gap_cap = 8 if tier == 1 else (6 if tier == 2 else 3)
    gaps, omitted_gaps = _dedupe_control_strings(
        assessment.get("gaps") or (), max_items=gap_cap, max_chars=list_chars_cap
    )
    if omitted_gaps:
        gaps.append(f"... ({omitted_gaps} additional gap entries omitted for byte budget)")
    out["gaps"] = gaps

    if tier >= 3:
        obs_out: list[dict[str, Any]] = []
        for item in (assessment.get("observations") or ())[:3]:
            if not isinstance(item, Mapping):
                continue
            item_copy = dict(item)
            if isinstance(item_copy.get("mechanism"), str):
                item_copy["mechanism"] = _clip_control_text(item_copy["mechanism"], 320)
            if isinstance(item_copy.get("evidence"), list):
                item_copy["evidence"] = [
                    _compact_citation_item(ev, drop_excerpt=True) for ev in item_copy["evidence"][:2]
                ]
            obs_out.append(item_copy)
        out["observations"] = obs_out

        dis_out: list[dict[str, Any]] = []
        for item in (assessment.get("disagreements") or ())[:3]:
            if not isinstance(item, Mapping):
                continue
            item_copy = dict(item)
            for tkey in ("worker_rationale", "reviewer_rationale", "second_verifier_rationale", "rationale",
                         "reason"):
                if isinstance(item_copy.get(tkey), str):
                    item_copy[tkey] = _clip_control_text(item_copy[tkey], 320)
            dis_out.append(item_copy)
        out["disagreements"] = dis_out

        raw_ev = [ev for ev in (assessment.get("evidence") or ()) if isinstance(ev, Mapping)]
        resolved_first = sorted(raw_ev, key=lambda ev: (0 if ev.get("resolved") else 1))
        out["evidence"] = [_compact_citation_item(ev, drop_excerpt=True) for ev in resolved_first[:6]]

    return out


def _is_adverse_control_assessment(assessment: Mapping[str, Any] | None) -> bool:
    if not isinstance(assessment, Mapping) or not assessment:
        return False
    return (
        assessment.get("control_status") in {"not_satisfied", "absent", "weak"}
        or assessment.get("verified_gap") is True
        or assessment.get("lead_eligible") is True
        or assessment.get("verification_status") == "dissent"
    )


def compact_context_control_assessment(
    assessment: Mapping[str, Any],
    tier: int = 0,
    *,
    max_bytes: int = MAX_COMPACTED_CONTROL_BYTES,
) -> dict[str, Any]:
    eff_tier = max(0, tier)
    compacted = compact_control_assessment(assessment, eff_tier)
    size = len(canonical_json(compacted))
    if size <= max_bytes:
        return compacted
    if eff_tier == 0 and size <= OVERSIZED_CONTROL_ASSESSMENT_BYTES:
        return compacted
    while eff_tier < MAX_CONTROL_ASSESSMENT_TIER and len(canonical_json(compacted)) > max_bytes:
        eff_tier += 1
        compacted = compact_control_assessment(assessment, eff_tier)
    return compacted


def _context_entry_record(entry: ContextEntry, control_tier: int = 0) -> dict[str, Any]:
    if entry.control_assessment is None:
        return entry.record()
    return {
        "id": entry.id,
        "kind": entry.kind,
        "role": entry.role,
        "control_assessment": compact_context_control_assessment(entry.control_assessment, control_tier),
    }


def _place(location: Mapping[str, Any]) -> dict[str, Any]:
    """``path``, ``line`` and ``end_line`` of an indexed location, as far as it has them."""
    path, line, end = location.get("path"), location.get("start_line"), location.get("end_line")
    if not isinstance(path, str) or not path:
        return {}
    return {"path": path, **({"line": line} if line else {}), **({"end_line": end} if line and end and end > line else {})}


def _tag_reach(subject: Mapping[str, Any], evidence: Any) -> str | tuple[tuple[str, int, int], ...]:
    """``component`` for a tag of the whole component, the lines of a tag that sits on a span, else ``file``."""
    if subject.get("kind") == "component":
        return "component"
    spans = {(row["path"], span["start_line"], span.get("end_line") or span["start_line"])
             for row in (evidence if isinstance(evidence, (list, tuple)) else ())
             if isinstance(row, Mapping) and isinstance(span := row.get("span"), Mapping)
             and isinstance(row.get("path"), str) and isinstance(span.get("start_line"), int)}
    return tuple(sorted(spans)) if subject.get("kind") == "source_span" and spans else "file"


def _strip_source_prefix(path: str | None) -> str | None:
    if not isinstance(path, str) or not path.strip():
        return None
    norm = path.replace("\\", "/").strip().strip("/")
    while norm.startswith("./"):
        norm = norm[2:]
    while norm.startswith("source/") and len(norm) > len("source/"):
        norm = norm[len("source/"):]
    return norm or None


SCA_TIER_SYMBOL_REACHABLE = "symbol_reachable_unpatched_version"
SCA_TIER_LIBRARY_LINKED = "library_linked_unpatched_version"
SCA_TIER_ECOSYSTEM_MISMATCH = "ecosystem_mismatch"
SCA_TIER_VERSION_FIXED = "version_fixed"
SCA_TIER_UNBUILT_OPTIONAL_MODULE = "unbuilt_optional_module"
SCA_TIER_UNVERIFIED = "unverified"
SCA_REFUTED_TIERS = frozenset({
    SCA_TIER_ECOSYSTEM_MISMATCH,
    SCA_TIER_VERSION_FIXED,
    SCA_TIER_UNBUILT_OPTIONAL_MODULE,
})
SCA_APPLICABLE_TIERS = frozenset({
    SCA_TIER_SYMBOL_REACHABLE,
    SCA_TIER_LIBRARY_LINKED,
})
DEFAULT_SCA_LENS = "supply_chain_dependencies"
DEFAULT_SCA_PERSONA = "build_supply_chain"

_ECOSYSTEM_ALIASES: Mapping[str, str] = {
    "native": "native", "generic": "native", "c": "native", "cpp": "native",
    "c++": "native", "conan": "native", "vcpkg": "native", "cmake": "native",
    "pypi": "pypi", "pip": "pypi", "python": "pypi",
    "npm": "npm", "node": "npm", "nodejs": "npm", "javascript": "npm",
    "rubygems": "rubygems", "gem": "rubygems", "ruby": "rubygems",
    "maven": "maven", "gradle": "maven", "java": "maven",
    "cargo": "cargo", "crates": "cargo", "crates.io": "cargo", "rust": "cargo",
    "golang": "golang", "go": "golang",
    "nuget": "nuget", "dotnet": "nuget", ".net": "nuget",
    "composer": "composer", "packagist": "composer", "php": "composer",
    "hex": "hex", "pub": "pub", "cocoapods": "cocoapods", "swift": "swift",
}
_MANAGED_VENDOR_ECOSYSTEMS: Mapping[str, str] = {
    "ruby-lang": "rubygems", "rubygems": "rubygems",
    "pypa": "pypi", "pypi": "pypi", "python": "pypi",
    "nodejs": "npm", "npmjs": "npm", "golang": "golang",
    "rust-lang": "cargo", "packagist": "composer", "php": "composer",
    "perl": "cpan", "cpan": "cpan", "nuget": "nuget",
}
_LANGUAGE_WRAPPER_DESC_RE = re.compile(
    r"\bis\s+an?\s+(?P<lang>ruby|python|node(?:\.js)?|javascript|typescript|java|kotlin|rust|go|golang|php|perl|c#|\.net|lua|r)\s+"
    r"(?:interface|binding|wrapper|extension|gem|module|crate|package|client|adapter)\s+(?:for|to|around)\b",
    re.IGNORECASE,
)
_CONTRIB_SUBPATH_RE = re.compile(r"\bcontrib/([A-Za-z0-9_./-]+)")
_IMPL_FILE_ATTR_RE = re.compile(
    r"\b(?:in|at|within|inside|via)\s+(?:(?:the\s+)?[A-Za-z_][A-Za-z0-9_]*\s*(?:\(\s*\)\s+)?(?:function\s+)?(?:in|at)\s+)?"
    r"([A-Za-z0-9_/-]+\.(?:c|cc|cpp|cxx))\b"
)
_UNSUPPORTED_SUBPRODUCT_NOTE_RE = re.compile(
    r"\bNOTE:\s*([A-Za-z0-9_-]+)\s+is\s+not\s+a\s+supported\s+part\b",
    re.IGNORECASE,
)
_LEADING_SUBPRODUCT_IN_PKG_RE = re.compile(
    r"^\s*([A-Za-z0-9_-]+)\s+in\s+([A-Za-z0-9_-]+)\s+(?:through|before|prior\s+to|up\s+to|versions?)\b"
)
_STANDALONE_UTILITY_RE = re.compile(
    r"\b(?:in\s+(?:the\s+)?([A-Za-z0-9_-]+)\s+utility\b|vulnerability\s+in\s+([A-Za-z0-9_-]+)\s+in\s+([A-Za-z0-9_-]+)\b)",
    re.IGNORECASE,
)
_OPTIONAL_UTILS_API_RE = re.compile(r"\b([A-Za-z0-9]+Utils)_[A-Za-z0-9_]+\s*\(")
_VERSION_TOKEN_RE = re.compile(r"[0-9]+|[A-Za-z]+")


def resolve_sca_review_lens(
    lead_family: str | None,
    *,
    configured_lens: str | None = None,
    fallback_lens: str = DEFAULT_SCA_LENS,
) -> str | None:
    """Deterministically assign a supply-chain review lens for every ``dependency_advisory`` lead."""
    if lead_family != "dependency_advisory":
        return None
    if isinstance(configured_lens, str) and configured_lens.strip():
        return configured_lens.strip()
    return fallback_lens


def _normalize_sca_ecosystem(ecosystem: Any = None, purl: Any = None) -> str | None:
    if isinstance(ecosystem, str) and ecosystem.strip():
        raw = ecosystem.strip().lower()
        return _ECOSYSTEM_ALIASES.get(raw, raw)
    if isinstance(purl, str) and purl.strip().lower().startswith("pkg:"):
        ptype = purl.strip()[4:].split("/", 1)[0].strip().lower()
        if ptype:
            return _ECOSYSTEM_ALIASES.get(ptype, ptype)
    return None


def _parse_version_key(version: Any) -> tuple[tuple[int, int | str], ...] | None:
    if not isinstance(version, str):
        return None
    cleaned = version.strip()
    if not cleaned or cleaned in {"*", "-"}:
        return None
    if cleaned.startswith(("v", "V")) and len(cleaned) > 1 and cleaned[1].isdigit():
        cleaned = cleaned[1:]
    if re.fullmatch(r"[0-9a-f]{12,64}|r[0-9]+", cleaned, re.IGNORECASE):
        return None
    tokens = _VERSION_TOKEN_RE.findall(cleaned)
    if not tokens or not tokens[0].isdigit():
        return None
    out: list[tuple[int, int | str]] = []
    for tok in tokens:
        if tok.isdigit():
            out.append((1, int(tok)))
        else:
            low = tok.lower()
            out.append((-1 if low in {"alpha", "a", "beta", "b", "rc", "pre", "dev"} else 0, low))
    return tuple(out)


def _compare_versions(left: Any, right: Any) -> int | None:
    lk, rk = _parse_version_key(left), _parse_version_key(right)
    if lk is None or rk is None:
        return None
    for idx in range(max(len(lk), len(rk))):
        lt = lk[idx] if idx < len(lk) else (1, 0)
        rt = rk[idx] if idx < len(rk) else (1, 0)
        if lt == rt:
            continue
        return -1 if (lt[0], lt[1]) < (rt[0], rt[1]) else 1
    return 0


def _version_is_fixed(
    installed_version: str | None,
    *,
    matched_row: Mapping[str, Any] | None = None,
    fixed_versions: Sequence[str] = (),
    affected_ranges: Sequence[Any] = (),
) -> bool:
    if not installed_version or _parse_version_key(installed_version) is None:
        return False
    if isinstance(matched_row, Mapping) and matched_row:
        exact_v = matched_row.get("version")
        has_bounds = any(
            matched_row.get(k) not in (None, "", "*", "-")
            for k in ("versionStartIncluding", "versionStartExcluding", "versionEndIncluding", "versionEndExcluding")
        )
        if isinstance(exact_v, str) and exact_v.strip() not in {"", "*", "-"} and not has_bounds:
            cmp_exact = _compare_versions(installed_version, exact_v)
            if cmp_exact is not None and cmp_exact != 0:
                return True
        for key, pred in (
            ("versionStartIncluding", lambda c: c < 0),
            ("versionStartExcluding", lambda c: c <= 0),
            ("versionEndIncluding", lambda c: c > 0),
            ("versionEndExcluding", lambda c: c >= 0),
        ):
            bound = matched_row.get(key)
            if bound not in (None, "", "*", "-"):
                c = _compare_versions(installed_version, bound)
                if c is not None and pred(c):
                    return True

    range_decisions: list[bool] = []
    for rng in affected_ranges:
        if not isinstance(rng, Mapping) or not isinstance(rng.get("events"), Sequence):
            continue
        intro = fixed = last_aff = None
        for ev in rng["events"]:
            if isinstance(ev, Mapping):
                intro = ev.get("introduced") if isinstance(ev.get("introduced"), str) else intro
                fixed = ev.get("fixed") if isinstance(ev.get("fixed"), str) else fixed
                last_aff = ev.get("last_affected") if isinstance(ev.get("last_affected"), str) else last_aff
        in_range = True
        if intro and intro not in {"0", "*"} and (_c := _compare_versions(installed_version, intro)) is not None and _c < 0:
            in_range = False
        if fixed and (_c := _compare_versions(installed_version, fixed)) is not None and _c >= 0:
            in_range = False
        if last_aff and (_c := _compare_versions(installed_version, last_aff)) is not None and _c > 0:
            in_range = False
        range_decisions.append(in_range)
    if range_decisions and not any(range_decisions):
        return True

    clean_fixed = [str(fv).strip() for fv in fixed_versions if isinstance(fv, str) and str(fv).strip()]
    if clean_fixed and not range_decisions and not (isinstance(matched_row, Mapping) and matched_row):
        inst_key = _parse_version_key(installed_version)
        branch_fixes = [
            fv for fv in clean_fixed
            if (fk := _parse_version_key(fv)) is not None
            and inst_key is not None and len(fk) >= 2 and len(inst_key) >= 2 and fk[:2] == inst_key[:2]
        ]
        valid_cmps = [c for fv in (branch_fixes or clean_fixed) if (c := _compare_versions(installed_version, fv)) is not None]
        if valid_cmps and all(c >= 0 for c in valid_cmps):
            return True
    return False


def classify_sca_advisory_tier(
    *,
    advisory_id: str,
    lead_message: str | None = None,
    lead_advisory: Mapping[str, Any] | None = None,
    obs_payload: Mapping[str, Any] | None = None,
    dep_payloads: Sequence[Mapping[str, Any]] = (),
    signal_payloads: Sequence[Mapping[str, Any]] = (),
    vendored_paths: Sequence[str] = (),
    compiled_paths: Sequence[str] = (),
    executable_names: Sequence[str] = (),
    has_manifest_declaration: bool = False,
) -> dict[str, Any]:
    obs = obs_payload if isinstance(obs_payload, Mapping) else {}
    adv_items = (
        [item for item in (lead_advisory.get("advisories") or ()) if isinstance(item, Mapping)]
        if isinstance(lead_advisory, Mapping) else []
    )
    primary_adv = adv_items[0] if adv_items else {}
    pkg_name = next(
        (
            str(m.get("package_name") or m.get("name") or m.get("package") or "").strip()
            for m in (*signal_payloads, *dep_payloads, obs, primary_adv)
            if str(m.get("package_name") or m.get("name") or m.get("package") or "").strip()
        ),
        "",
    )
    installed_version: str | None = None
    for m in (*dep_payloads, *signal_payloads, obs, primary_adv):
        for vkey in ("version", "package_version", "installed_version"):
            val = m.get(vkey)
            if isinstance(val, str) and val.strip():
                installed_version = val.strip()
                break
        if installed_version:
            break
    if not installed_version:
        for m in (*dep_payloads, *signal_payloads, obs):
            purl_val = m.get("purl")
            if isinstance(purl_val, str) and "@" in purl_val:
                installed_version = purl_val.rsplit("@", 1)[-1].split("?", 1)[0].split("#", 1)[0].strip() or None
                if installed_version:
                    break

    target_eco = next(
        (ec for m in (*dep_payloads, *signal_payloads) if (ec := _normalize_sca_ecosystem(m.get("ecosystem"), m.get("purl")))),
        _normalize_sca_ecosystem(None, obs.get("purl")) if obs.get("purl") else None,
    )
    obs_eco_raw = obs.get("advisory_ecosystem") or obs.get("ecosystem")
    adv_eco = next(
        (ec for item in adv_items if (ec := _normalize_sca_ecosystem(item.get("ecosystem"), item.get("purl")))),
        _normalize_sca_ecosystem(obs_eco_raw, obs.get("advisory_purl")) if obs_eco_raw else None,
    )
    vendor = str(obs.get("vendor") or primary_adv.get("vendor") or "").strip().lower()
    if not vendor and isinstance(lead_message, str):
        m_vendor = re.search(r"vendor\s+([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)", lead_message)
        if m_vendor:
            vendor = m_vendor.group(1).lower()
        else:
            for cand_v in _MANAGED_VENDOR_ECOSYSTEMS:
                if re.search(rf"{re.escape(cand_v)}/[A-Za-z0-9_.-]+", lead_message, re.IGNORECASE):
                    vendor = cand_v
                    break

    full_desc = " ".join(
        t.strip() for t in (obs.get("description"), primary_adv.get("summary"), primary_adv.get("details"), lead_message)
        if isinstance(t, str) and t.strip()
    )
    reachability_classes = [
        str(sig.get("reachability") or sig.get("reachability_class") or "").strip().lower()
        for sig in signal_payloads
        if str(sig.get("reachability") or sig.get("reachability_class") or "").strip()
    ]
    primary_rc = reachability_classes[0] if reachability_classes else "unknown"

    def _res(tier: str, reason: str, eco: str | None = None, rc: str | None = None) -> dict[str, Any]:
        return {
            "advisory_id": advisory_id,
            "tier": tier,
            "package_name": pkg_name,
            "package_version": installed_version,
            "ecosystem": eco or target_eco or adv_eco or "unknown",
            "reachability_class": rc or primary_rc,
            "reason": reason,
        }

    if target_eco and adv_eco and target_eco != adv_eco:
        return _res(SCA_TIER_ECOSYSTEM_MISMATCH, f"advisory ecosystem '{adv_eco}' != target ecosystem '{target_eco}'", target_eco)
    if target_eco in {None, "native"} and vendor in _MANAGED_VENDOR_ECOSYSTEMS:
        mapped_v_eco = _MANAGED_VENDOR_ECOSYSTEMS[vendor]
        if mapped_v_eco != (target_eco or "native"):
            return _res(SCA_TIER_ECOSYSTEM_MISMATCH, f"advisory vendor '{vendor}' ({mapped_v_eco}) != native '{pkg_name}'", target_eco or "native")
    if target_eco in {None, "native"} and full_desc and (m_wrap := _LANGUAGE_WRAPPER_DESC_RE.search(full_desc)):
        wrap_lang = m_wrap.group("lang").lower()
        if _ECOSYSTEM_ALIASES.get(wrap_lang, wrap_lang) != "native":
            return _res(SCA_TIER_ECOSYSTEM_MISMATCH, f"advisory targets {wrap_lang} wrapper, not native '{pkg_name}'", target_eco or "native")

    if any(rc in {"version_not_affected", "patched", "fixed", "not_affected"} for rc in reachability_classes):
        return _res(SCA_TIER_VERSION_FIXED, f"reachability signal reports {primary_rc}")
    fixed_versions: list[str] = []
    affected_ranges: list[Any] = []
    for m in (obs, *adv_items, *signal_payloads):
        for fv_key in ("fixed_versions", "patched_versions"):
            fvs = m.get(fv_key)
            if isinstance(fvs, Sequence) and not isinstance(fvs, (str, bytes)):
                fixed_versions.extend(str(x) for x in fvs if isinstance(x, str) and x.strip())
        if isinstance(m.get("fixed_version"), str) and m["fixed_version"].strip():
            fixed_versions.append(m["fixed_version"].strip())
        if isinstance(m.get("affected_ranges"), Sequence) and not isinstance(m.get("affected_ranges"), (str, bytes)):
            affected_ranges.extend(m["affected_ranges"])
    matched_row = obs.get("matched_row") if isinstance(obs.get("matched_row"), Mapping) else None
    if _version_is_fixed(installed_version, matched_row=matched_row, fixed_versions=fixed_versions, affected_ranges=affected_ranges):
        return _res(SCA_TIER_VERSION_FIXED, f"resolved version {pkg_name}@{installed_version} is fixed or outside affected range")

    if reachability_classes and all(
        rc == "unreachable_in_target" or (rc == "transitive_only" and not any(sig.get("direct") for sig in signal_payloads))
        for rc in reachability_classes
    ):
        return _res(SCA_TIER_UNBUILT_OPTIONAL_MODULE, f"dependency reachability is {primary_rc}")

    pkg_roots = [
        _strip_source_prefix(dp.get("package_root")).rstrip("/")
        for dp in dep_payloads
        if isinstance(dp.get("package_root"), str) and _strip_source_prefix(dp.get("package_root"))
    ]
    norm_vendored = [_strip_source_prefix(p) or p for p in vendored_paths if isinstance(p, str) and p]
    norm_compiled = [_strip_source_prefix(p) or p for p in compiled_paths if isinstance(p, str) and p]
    exe_stems = {PurePosixPath(e).stem.lower() for e in executable_names if isinstance(e, str) and e}
    pkg_files = [p for proot in pkg_roots for p in norm_vendored if p == proot or p.startswith(proot + "/")]
    if not pkg_files and pkg_name and norm_vendored:
        pn_low = pkg_name.lower()
        pkg_files = [p for p in norm_vendored if f"/{pn_low}/" in f"/{p.lower()}/"]

    if pkg_files:
        pkg_files_lower = [p.lower() for p in pkg_files]
        pkg_basenames_lower = {PurePosixPath(p).name.lower() for p in pkg_files}
        pkg_stems_lower = {PurePosixPath(p).stem.lower() for p in pkg_files}
        pkg_segments_lower = {seg.lower() for p in pkg_files for seg in p.split("/") if seg}
        compiled_lower = [p.lower() for p in norm_compiled]
        compiled_basenames_lower = {PurePosixPath(p).name.lower() for p in norm_compiled}

        contrib_hits = [m.group(1).rstrip(".,;:").strip("/").lower() for m in _CONTRIB_SUBPATH_RE.finditer(full_desc) if m.group(1).rstrip(".,;:").strip("/")]
        if contrib_hits and (
            not any(any(f"contrib/{sub}" in pf for pf in pkg_files_lower) for sub in contrib_hits)
            or (compiled_lower and not any(any(f"contrib/{sub}" in cp for cp in compiled_lower) for sub in contrib_hits))
        ):
            return _res(SCA_TIER_UNBUILT_OPTIONAL_MODULE, f"optional 'contrib/{contrib_hits[0]}' uncompiled or absent from {pkg_name}")

        impl_files = [m.group(1) for m in _IMPL_FILE_ATTR_RE.finditer(full_desc)]
        if impl_files and not any(
            (
                (
                    PurePosixPath(imf.lower()).name in pkg_basenames_lower
                    or any(pf.endswith("/" + imf.lower()) or pf == imf.lower() for pf in pkg_files_lower)
                )
                and (not compiled_basenames_lower or PurePosixPath(imf.lower()).name in compiled_basenames_lower)
            )
            for imf in impl_files
        ):
            return _res(SCA_TIER_UNBUILT_OPTIONAL_MODULE, f"affected module '{impl_files[0]}' uncompiled or absent from {pkg_name}")

        subproducts = [m.group(1) for m in _UNSUPPORTED_SUBPRODUCT_NOTE_RE.finditer(full_desc)]
        if (m_ls := _LEADING_SUBPRODUCT_IN_PKG_RE.match(full_desc)):
            lead_sub = m_ls.group(1)
            lsl = lead_sub.strip().lower()
            if "not a supported part" in full_desc.lower():
                subproducts.append(lead_sub)
            elif lsl and lsl != pkg_name.lower() and any(f"/contrib/{lsl}/" in f"/{pf}/" for pf in pkg_files_lower):
                if compiled_lower and not any(f"/contrib/{lsl}/" in f"/{cp}/" for cp in compiled_lower):
                    return _res(SCA_TIER_UNBUILT_OPTIONAL_MODULE, f"optional contrib subproduct '{lead_sub}' is not compiled in target build")
        for subp in subproducts:
            sl = subp.strip().lower()
            if sl and sl != pkg_name.lower() and sl not in pkg_segments_lower and sl not in pkg_stems_lower and sl not in exe_stems:
                return _res(SCA_TIER_UNBUILT_OPTIONAL_MODULE, f"optional subproduct '{subp}' absent from vendored {pkg_name}")

        for m_util in _STANDALONE_UTILITY_RE.finditer(full_desc):
            util_name = (m_util.group(1) or m_util.group(2) or "").strip()
            ul = util_name.lower()
            if ul and ul != pkg_name.lower() and "_" not in ul and ul not in pkg_stems_lower and ul not in exe_stems:
                return _res(SCA_TIER_UNBUILT_OPTIONAL_MODULE, f"standalone utility '{util_name}' absent from target build")

        if (m_uapi := _OPTIONAL_UTILS_API_RE.search(full_desc)):
            norm_stems = {s.replace("_", "").replace("-", "") for s in pkg_stems_lower}
            if m_uapi.group(1).lower().replace("_", "") not in norm_stems:
                return _res(SCA_TIER_UNBUILT_OPTIONAL_MODULE, f"optional module '{m_uapi.group(1)}' absent from vendored {pkg_name}")

    affected_syms = {
        str(sym).strip()
        for sig in signal_payloads for sym in (sig.get("affected_symbols") or ())
        if isinstance(sym, str) and str(sym).strip()
    }
    all_call_sites = [cs for sig in signal_payloads for cs in (sig.get("call_sites") or ()) if isinstance(cs, Mapping)]
    has_direct_symbol_call = any(
        str(cs.get("kind") or "").lower() not in {"package_import", "header_include", "import"}
        and (not affected_syms or str(cs.get("symbol") or "").strip() in affected_syms)
        for cs in all_call_sites
    )
    if any(rc in {"symbol_reachable", "reachable", "call_reachable"} for rc in reachability_classes) or has_direct_symbol_call:
        return _res(
            SCA_TIER_SYMBOL_REACHABLE,
            f"unpatched {pkg_name}@{installed_version or 'unknown'} has evidenced call-site reachability",
            rc=primary_rc if primary_rc != "unknown" else "symbol_reachable",
        )

    has_library_link = (
        any(rc in {"package_imported", "library_linked", "package_present"} for rc in reachability_classes)
        or bool(all_call_sites)
        or any(bool(sig.get("direct")) for sig in signal_payloads)
        or (bool(dep_payloads) and bool(installed_version) and (has_manifest_declaration or bool(pkg_roots)))
    )
    if has_library_link and (installed_version or signal_payloads):
        return _res(
            SCA_TIER_LIBRARY_LINKED,
            f"unpatched {pkg_name}@{installed_version or 'unknown'} linked/declared in 1P build (vulnerable-symbol call unverified; r6_supported)",
            rc=primary_rc if primary_rc != "unknown" else "package_imported",
        )

    return _res(SCA_TIER_UNVERIFIED, "insufficient dependency intelligence or reachability linkage")


class _ScaReachabilityContext:
    def __init__(self, scope: AcceptedScope):
        self._signals_by_advisory: dict[str, list[tuple[str, str, Mapping[str, Any]]]] = defaultdict(list)
        self._signals_by_pkg: dict[str, list[tuple[str, str, Mapping[str, Any]]]] = defaultdict(list)
        self._dep_by_id: dict[str, tuple[str, str, Mapping[str, Any]]] = {}
        self._dep_by_name: dict[str, list[tuple[str, str, Mapping[str, Any]]]] = defaultdict(list)
        self._dep_obs_refs: dict[str, list[tuple[str, str]]] = defaultdict(list)
        self._obs_payload_by_id: dict[str, Mapping[str, Any]] = {}
        self._adv_meta_by_key: dict[str, dict[str, Any]] = {}
        self._all_source_paths: tuple[str, ...] = tuple(sf.path for sf in scope.source_files if sf.path)
        self._compiled_paths: list[str] = []
        self._executable_names: list[str] = []
        self._manifest_sources: tuple[Any, ...] = tuple(
            sf for sf in scope.source_files
            if sf.disposition == FIRST_PARTY and PurePosixPath(sf.path).name.lower() in {
                "cmakelists.txt", "makefile", "meson.build", "conanfile.txt", "conanfile.py",
                "vcpkg.json", "cargo.toml", "package.json", "pyproject.toml", "requirements.txt",
                "go.mod", "pom.xml", "build.gradle", "build.gradle.kts",
                "package-lock.json", "pnpm-lock.yaml", "yarn.lock", "cargo.lock", "poetry.lock", "uv.lock",
            }
        )
        dep_shards = scope.select(
            lambda shard: shard.get("name") in {"inventory", "components", "observations"}
            and (shard.get("producer") or {}).get("job") == "job_dependency_intelligence"
        )
        shard_by_entity: dict[str, str] = {}
        for shard in dep_shards:
            sha = scope.shard_sha256(shard)
            for row in scope.store.entities((shard,)):
                identity = str(row["identity"])
                shard_by_entity[identity] = sha
                kind = row.get("kind")
                payload = row.get("payload") if isinstance(row.get("payload"), Mapping) else {}
                if kind == "dependency_package":
                    dep_id = payload.get("dependency_id")
                    rec = (identity, sha, payload)
                    if isinstance(dep_id, str) and dep_id:
                        self._dep_by_id[dep_id] = rec
                    pkg_name = str(payload.get("name") or row.get("name") or "").strip().lower()
                    if pkg_name:
                        self._dep_by_name[pkg_name].append(rec)
                elif kind == "review_signal" and payload.get("signal_kind") == "sca_reachability":
                    rec = (identity, sha, payload)
                    adv_keys = {str(payload.get("advisory_id") or "").strip().upper()}
                    for cid in (*(payload.get("cve_ids") or ()), *(payload.get("aliases") or ())):
                        if isinstance(cid, str) and cid.strip():
                            adv_keys.add(cid.strip().upper())
                    adv_keys.discard("")
                    for akey in sorted(adv_keys):
                        self._signals_by_advisory[akey].append(rec)
                    pkg_name = str(payload.get("package_name") or "").strip().lower()
                    if pkg_name:
                        self._signals_by_pkg[pkg_name].append(rec)
                elif kind == "tool_observation":
                    self._obs_payload_by_id[identity] = payload
                    akey = str(payload.get("advisory_id") or payload.get("rule_id") or "").strip().upper()
                    if akey:
                        meta = self._adv_meta_by_key.setdefault(akey, {})
                        for mk in ("description", "vendor", "product", "confidence", "matched_row"):
                            if payload.get(mk) and not meta.get(mk):
                                meta[mk] = payload[mk]
            for rel in scope.store.relations((shard,), kinds=("DERIVED_FROM",)):
                src_id, tgt_id = str(rel["source_id"]), str(rel["target_id"])
                if src_id.startswith("asr:dependency_package:") and tgt_id.startswith("asr:"):
                    self._dep_obs_refs[src_id].append((tgt_id, shard_by_entity.get(tgt_id, sha)))

        obs_shards = scope.select(
            lambda shard: shard.get("name") == "observations"
            and (shard.get("producer") or {}).get("job") != "job_dependency_intelligence"
        )
        for shard in obs_shards:
            for row in scope.store.entities((shard,), kinds=("tool_observation",)):
                pl = row.get("payload")
                if isinstance(pl, Mapping) and (
                    pl.get("observation_class") == "dependency_advisory"
                    or pl.get("category") in {"dependency", "dependency_advisory", "vulnerability_matching"}
                    or isinstance(pl.get("advisory_id"), str)
                ):
                    self._obs_payload_by_id.setdefault(str(row["identity"]), pl)

        for shard in scope.select(lambda s: s.get("name") in {"artifacts", "build"}):
            for row in scope.store.entities((shard,)):
                rkind = row.get("kind")
                if rkind == "executable":
                    nm = str(row.get("name") or (row.get("payload") or {}).get("name") or "").strip()
                    if nm:
                        self._executable_names.append(nm)
                elif rkind in {"compile_unit", "object_file"}:
                    loc = row.get("location") if isinstance(row.get("location"), Mapping) else {}
                    p = loc.get("path") or row.get("name")
                    if isinstance(p, str) and p.strip():
                        self._compiled_paths.append(p.strip())

        for shard in scope.select(
            lambda s: s.get("name") == "precomputed"
            and (s.get("producer") or {}).get("query_set") == "reference_intelligence"
        ):
            for row in scope.store.entities((shard,), kinds=("precomputed_fact",)):
                pl = row.get("payload") if isinstance(row.get("payload"), Mapping) else {}
                res = pl.get("result") if isinstance(pl.get("result"), Mapping) else pl
                akey = str(res.get("cve_id") or res.get("advisory_id") or row.get("name") or "").strip().upper()
                desc = res.get("description") or res.get("summary")
                if akey and isinstance(desc, str) and desc.strip():
                    self._adv_meta_by_key.setdefault(akey, {}).setdefault("description", desc.strip())

        pre_shards = scope.select(
            lambda shard: shard.get("name") == "precomputed"
            and (shard.get("producer") or {}).get("query_set") in {"sca_reachability", "dependency_advisories"}
        )
        for shard in pre_shards:
            sha = scope.shard_sha256(shard)
            for row in scope.store.entities((shard,), kinds=("precomputed_fact",)):
                payload = row.get("payload") if isinstance(row.get("payload"), Mapping) else {}
                res = payload.get("result") if isinstance(payload.get("result"), Mapping) else payload
                rc = res.get("reachability") or res.get("reachability_class")
                if not isinstance(rc, str) or not rc:
                    continue
                rec = (str(row["identity"]), sha, res)
                adv_keys = {str(res.get("advisory") or res.get("advisory_id") or "").strip().upper()}
                for cid in (*(res.get("cve_ids") or ()), *(res.get("aliases") or ())):
                    if isinstance(cid, str) and cid.strip():
                        adv_keys.add(cid.strip().upper())
                adv_keys.discard("")
                for akey in sorted(adv_keys):
                    self._signals_by_advisory[akey].append(rec)

    @staticmethod
    def _lead_advisory_keys(lead: Lead) -> tuple[set[str], set[str]]:
        adv_ids: set[str] = set()
        pkg_names: set[str] = set()
        if isinstance(lead.rule_id, str) and lead.rule_id.strip():
            adv_ids.add(lead.rule_id.strip().upper())
        for item in (lead.advisory or {}).get("advisories", ()) if isinstance(lead.advisory, Mapping) else ():
            if not isinstance(item, Mapping):
                continue
            if isinstance(item.get("advisory_id"), str) and item["advisory_id"].strip():
                adv_ids.add(item["advisory_id"].strip().upper())
            for cid in item.get("cve_ids") or ():
                if isinstance(cid, str) and cid.strip():
                    adv_ids.add(cid.strip().upper())
            if isinstance(item.get("package"), str) and item["package"].strip():
                pkg_names.add(item["package"].strip().lower())
        return adv_ids, pkg_names

    def matching_signals(self, lead: Lead) -> list[tuple[str, str, Mapping[str, Any]]]:
        if lead.family != "dependency_advisory":
            return []
        adv_ids, pkg_names = self._lead_advisory_keys(lead)
        obs_pl = self._obs_payload_by_id.get(lead.observation_id) or {}
        obs_pkg = str(obs_pl.get("package_name") or obs_pl.get("package") or "").strip().lower()
        if obs_pkg:
            pkg_names.add(obs_pkg)
        matched: dict[str, tuple[str, str, Mapping[str, Any]]] = {}
        for akey in sorted(adv_ids):
            for sig_id, sha, payload in self._signals_by_advisory.get(akey, ()):
                sig_pkg = str(payload.get("package_name") or payload.get("package") or "").strip().lower()
                if pkg_names and sig_pkg and sig_pkg not in pkg_names:
                    continue
                matched.setdefault(sig_id, (sig_id, sha, payload))
        if not matched and len(pkg_names) == 1 and not adv_ids:
            only_pkg = next(iter(pkg_names))
            for sig_id, sha, payload in self._signals_by_pkg.get(only_pkg, ()):
                matched.setdefault(sig_id, (sig_id, sha, payload))
        return [matched[k] for k in sorted(matched)]

    def matching_dependencies(self, lead: Lead) -> list[tuple[str, str, Mapping[str, Any]]]:
        if lead.family != "dependency_advisory":
            return []
        _, pkg_names = self._lead_advisory_keys(lead)
        obs_pl = self._obs_payload_by_id.get(lead.observation_id) or {}
        obs_pkg = str(obs_pl.get("package_name") or obs_pl.get("package") or "").strip().lower()
        if obs_pkg:
            pkg_names.add(obs_pkg)
        found: dict[str, tuple[str, str, Mapping[str, Any]]] = {}
        for dep_id in obs_pl.get("dependency_ids") or ():
            if isinstance(dep_id, str) and dep_id in self._dep_by_id:
                rec = self._dep_by_id[dep_id]
                found.setdefault(rec[0], rec)
        for _sig_id, _sha, sig_pl in self.matching_signals(lead):
            sig_pkg = str(sig_pl.get("package_name") or sig_pl.get("package") or "").strip().lower()
            if sig_pkg:
                pkg_names.add(sig_pkg)
            for dep_id in sig_pl.get("dependency_ids") or ():
                if isinstance(dep_id, str) and dep_id in self._dep_by_id:
                    rec = self._dep_by_id[dep_id]
                    found.setdefault(rec[0], rec)
        for pkg_nm in sorted(pkg_names):
            for rec in self._dep_by_name.get(pkg_nm, ())[:2]:
                found.setdefault(rec[0], rec)
        return [found[k] for k in sorted(found)]

    def evaluate_lead_tier(self, lead: Lead) -> dict[str, Any]:
        sigs = self.matching_signals(lead)
        deps = self.matching_dependencies(lead)
        raw_obs_pl = self._obs_payload_by_id.get(lead.observation_id)
        adv_id = str(lead.rule_id or (raw_obs_pl or {}).get("advisory_id") or lead.observation_id)
        shared_meta = self._adv_meta_by_key.get(adv_id.strip().upper(), {})
        if isinstance(raw_obs_pl, Mapping):
            obs_pl: Mapping[str, Any] | None = {**shared_meta, **{k: v for k, v in raw_obs_pl.items() if v is not None}}
        elif shared_meta:
            obs_pl = dict(shared_meta)
        else:
            obs_pl = None
        info = classify_sca_advisory_tier(
            advisory_id=adv_id,
            lead_message=lead.message,
            lead_advisory=lead.advisory if isinstance(lead.advisory, Mapping) else None,
            obs_payload=obs_pl,
            dep_payloads=[d[2] for d in deps],
            signal_payloads=[s[2] for s in sigs],
            vendored_paths=self._all_source_paths,
            compiled_paths=self._compiled_paths,
            executable_names=self._executable_names,
            has_manifest_declaration=bool(self._manifest_sources),
        )
        ref_id, ref_sha = (deps[0][0], deps[0][1]) if deps else ((lead.observation_id, None) if lead.observation_id else (None, None))
        return {
            **info,
            "observation_id": lead.observation_id,
            "signal_ids": [s[0] for s in sigs],
            "dependency_entity_ids": [d[0] for d in deps],
            "corroboration_ref": ref_id,
            "corroboration_sha256": ref_sha,
            "review_lens": resolve_sca_review_lens(lead.family),
        }

    def primary_path(self, lead: Lead, scope: AcceptedScope) -> str | None:
        for _sig_id, _sha, payload in self.matching_signals(lead):
            for cs in payload.get("call_sites") or ():
                if isinstance(cs, Mapping):
                    clean_p = _strip_source_prefix(cs.get("path"))
                    if clean_p and scope.source_for(clean_p) is not None:
                        return clean_p
        return None

    def corroboration_for_leads(self, leads: Sequence[Lead]) -> tuple[list[dict[str, Any]], list[ContextEntry]]:
        rows: list[dict[str, Any]] = []
        nb_entries: list[ContextEntry] = []
        seen_refs: set[str] = set()
        for member in leads:
            if member.family != "dependency_advisory":
                continue
            tier_info = self.evaluate_lead_tier(member)
            cref = tier_info.get("corroboration_ref")
            csha = tier_info.get("corroboration_sha256")
            if not isinstance(cref, str) or not cref.startswith("asr:"):
                continue
            summary = (
                f"sca_reachability tier={tier_info['tier']} lens={tier_info['review_lens']}: "
                f"{tier_info['package_name'] or 'dependency'}@{tier_info['package_version'] or 'unknown'} "
                f"({tier_info['advisory_id']}) ? {tier_info['reason']}"
            )[:512]
            rows.append({
                "ref": cref,
                "line": None,
                "summary": summary,
                "sca_tier": tier_info["tier"],
                "advisory_id": tier_info["advisory_id"],
                "observation_id": member.observation_id,
                "package_name": tier_info["package_name"],
                "package_version": tier_info["package_version"],
                "ecosystem": tier_info["ecosystem"],
                "reachability_class": tier_info["reachability_class"],
                "review_lens": tier_info["review_lens"],
                "signal_ids": list(tier_info["signal_ids"]),
                "dependency_entity_ids": list(tier_info["dependency_entity_ids"]),
            })
            if cref not in seen_refs and not cref.startswith("asr:tool_observation:"):
                seen_refs.add(cref)
                nb_entries.append(context_entry(cref, "corroboration", csha))
        return rows, nb_entries

    def for_leads(self, leads: Sequence[Lead], scope: AcceptedScope) -> tuple[list[ContextEntry], list[str], list[str]]:
        if not any(m.family == "dependency_advisory" for m in leads):
            return [], [], []
        entries: list[ContextEntry] = []
        seen_entries: set[tuple[str, str]] = set()
        source_ids: list[str] = []
        seen_sources: set[str] = set()
        call_paths: list[str] = []
        seen_paths: set[str] = set()

        def _add_entry(eid: str, role: str, sha: str | None) -> None:
            if not isinstance(eid, str) or not eid.startswith("asr:"):
                return
            try:
                LogicalIdentity.parse(eid)
            except ValueError:
                return
            if (role, eid) not in seen_entries:
                seen_entries.add((role, eid))
                entries.append(context_entry(eid, role, sha))

        def _add_source(src_obj: Any) -> None:
            if src_obj is not None and src_obj.identity not in seen_sources:
                seen_sources.add(src_obj.identity)
                source_ids.append(src_obj.identity)

        matched_pkg_names: set[str] = set()
        for member in leads:
            if member.family != "dependency_advisory":
                continue
            _, lead_pkgs = self._lead_advisory_keys(member)
            matched_pkg_names.update(lead_pkgs)
            for dep_eid, dep_sha, dep_pl in self.matching_dependencies(member):
                _add_entry(dep_eid, "dependency", dep_sha)
                for obs_id, obs_sha in self._dep_obs_refs.get(dep_eid, ())[:4]:
                    _add_entry(obs_id, "dependency", obs_sha)
                pkg_root = _strip_source_prefix(dep_pl.get("package_root"))
                if pkg_root:
                    for sf in scope.source_files:
                        if sf.path == pkg_root or sf.path.startswith(pkg_root.rstrip("/") + "/"):
                            _add_source(sf)
                            break
            for sig_id, sha, payload in self.matching_signals(member):
                _add_entry(sig_id, "dependency", sha)
                sig_pkg = str(payload.get("package_name") or payload.get("package") or "").strip().lower()
                if sig_pkg:
                    matched_pkg_names.add(sig_pkg)
                for dep_id in payload.get("dependency_ids") or ():
                    if isinstance(dep_id, str) and dep_id in self._dep_by_id:
                        dep_eid, dep_sha, dep_pl = self._dep_by_id[dep_id]
                        _add_entry(dep_eid, "dependency", dep_sha)
                        for obs_id, obs_sha in self._dep_obs_refs.get(dep_eid, ())[:4]:
                            _add_entry(obs_id, "dependency", obs_sha)
                        pkg_root = _strip_source_prefix(dep_pl.get("package_root"))
                        if pkg_root:
                            for sf in scope.source_files:
                                if sf.path == pkg_root or sf.path.startswith(pkg_root.rstrip("/") + "/"):
                                    _add_source(sf)
                                    break
                for ev_ref in payload.get("evidence_refs") or ():
                    if isinstance(ev_ref, str):
                        _add_entry(ev_ref, "dependency", sha)
                    elif isinstance(ev_ref, Mapping):
                        cand = ev_ref.get("identity") or ev_ref.get("entity_id") or ev_ref.get("ref")
                        if isinstance(cand, str):
                            _add_entry(cand, "dependency", sha)
                for cs in (payload.get("call_sites") or ())[:8]:
                    if isinstance(cs, Mapping) and (clean_p := _strip_source_prefix(cs.get("path"))):
                        src = scope.source_for(clean_p)
                        if src is not None:
                            _add_source(src)
                            if clean_p not in seen_paths:
                                seen_paths.add(clean_p)
                                call_paths.append(clean_p)

        for pkg_nm in sorted(matched_pkg_names):
            for dep_eid, dep_sha, dep_pl in self._dep_by_name.get(pkg_nm, ())[:2]:
                _add_entry(dep_eid, "dependency", dep_sha)
                for obs_id, obs_sha in self._dep_obs_refs.get(dep_eid, ())[:4]:
                    _add_entry(obs_id, "dependency", obs_sha)
                pkg_root = _strip_source_prefix(dep_pl.get("package_root"))
                if pkg_root:
                    for sf in scope.source_files:
                        if sf.path == pkg_root or sf.path.startswith(pkg_root.rstrip("/") + "/"):
                            _add_source(sf)
                            break

        if entries or call_paths:
            for msf in self._manifest_sources[:2]:
                _add_source(msf)
        return entries, source_ids, call_paths


_MAX_UNLOCATED_DETAIL = 400


def lead_record(lead: Lead, component_id: str, build_unit_id: str | None, *,
                weaknesses: list[dict[str, Any]] | None = None,
                admission: list[str] | None = None,
                control_tier: int = 0) -> dict[str, Any]:
    """One lead-menu entry; ``admission`` is given only for lane A, which also gets the full context."""
    duplicate = lead.duplicate_of
    if duplicate is not None:
        LogicalIdentity.parse(duplicate)
    lane_a: dict[str, Any] = {} if admission is None else {"admission_reasons": list(admission),
                                                            "advisory_context": lead.advisory}
    return {**lane_a, **({"control_assessment": compact_control_assessment(lead.control_assessment, control_tier)}
                        if lead.control_assessment is not None else {}),
        "weaknesses": list(weaknesses or ()),
            "advisory_summary": advisory_reference.summary_of(lead.advisory),
        "observation_id": lead.observation_id, "lead_family": lead.family, "scanner": lead.scanner,
        "rule_id": lead.rule_id, "message": lead.message, "rule_cwe": list(lead.rule_cwe),
        **({"rule_tags": list(lead.rule_tags)} if lead.rule_tags else {}),
        "native_severity": lead.native_severity, "reported_severity": lead.reported_severity,
        "severity_rule": lead.severity_rule, "severity_basis": lead.severity_basis,
        "severity_record": lead.severity_record(),
        "component_id": component_id, "build_unit_id": build_unit_id,
        "suppression_status": lead.suppression_status if lead.suppression_status in SUPPRESSION_STATES else "unknown",
        "duplicate_of": duplicate, "location_exact": lead.location_exact, "flow_ids": list(lead.flow_ids),
        **({"reported_flow": True} if lead.reported_flow and not lead.flow_ids else {}),
        **({"unlocated_disposition": lead.unlocated_disposition,
            "unlocated_detail": _clip_control_text(lead.unlocated_detail or "", _MAX_UNLOCATED_DETAIL)}
           if lead.unlocated_disposition is not None else {}),
    }


def _listed_lead(partition: int, lead: Lead) -> dict[str, Any]:
    """One scanner lead of a hunted unit as its unit context lists it, with the partition that shows its source."""
    record = {"partition": partition, "observation_id": lead.observation_id, "lead_family": lead.family,
              "scanner": lead.scanner, "rule_id": lead.rule_id, "reported_severity": lead.reported_severity,
              "message": lead.message, "rule_cwe": list(lead.rule_cwe), "path": lead.path, "line": lead.start_line,
              "unlocated_disposition": lead.unlocated_disposition}
    return {name: value for name, value in record.items() if value is not None}


def _evidence(lead: Lead) -> dict[str, Any]:
    if lead.location_exact and lead.path is not None:
        resolution = "source_line"
    elif any(role == "artifact" for _identity, role in lead.related):
        resolution = "run_artifact"
    else:
        resolution = "unresolved"
    return {"entity_id": lead.observation_id, "relation": "nominates", "shard_id": lead.shard_label,
            "shard_sha256": lead.shard_sha256, "resolution": resolution}


# Code graph ----------------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class _Fact:
    identity: str
    kind: str
    path: str | None
    klass: str | None                  # sink_class or source_class
    sink: str | None                   # the sink_site a path, guard or range fact names
    entry: str | None                  # the entry_point a path names
    shard_sha256: str
    line: int | None = None
    function: str | None = None        # the enclosing function symbol a sink_site or entry_point names
    summary: str = ""                  # fact-summary/1


@dataclass(frozen=True, slots=True)
class _Call:
    identity: str
    caller_symbol: str | None
    caller_name: str                   # unqualified caller name (function_tail of its display)
    callee_symbol: str | None
    callee_name: str
    path: str | None
    line: int | None
    shard_sha256: str
    summary: str = ""
    placed: bool = True                # the caller is known to enclose the line (not a whole translation unit)
    joined: bool = False               # a side was joined to an accepted symbol by name, see _joined_calls
    callers: tuple[str, ...] = ()      # every symbol either side stands for (overloads share a qualified name)
    callees: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class _Symbol:
    identity: str
    name: str
    path: str
    line: int
    file_sha256: str | None
    shard_sha256: str


@dataclass(frozen=True, slots=True)
class _GraphShard:
    label: str
    sha256: str
    families: frozenset[str]
    build_unit_ids: frozenset[str]
    paths: frozenset[str]
    scope_ids: frozenset[str]          # CodeQL scope ids of the shard (producer and fact payloads)
    state: str                         # complete | partial | unavailable
    reason: str | None


def _function_name(symbol: _Symbol) -> str:
    """The unqualified name of a function; a lambda has none and keeps its whole name, which no call site carries."""
    return function_tail(symbol.name) or symbol.name


def _nested(value: Any, *keys: str) -> Any:
    for key in keys:
        value = value.get(key) if isinstance(value, Mapping) else None
    return value


def _identity_or_none(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    try:
        return LogicalIdentity.parse(value).value
    except ValueError:
        return None


def _shard_state(rows: list[Mapping[str, Any]]) -> tuple[str, str | None]:
    statuses = {str(row["status"]) for row in rows}
    reasons = sorted({str(row["gap"]) for row in rows if row["gap"]})
    reason = "; ".join(reasons)[:500] or None
    if not statuses or statuses == {"unavailable"}:
        return "unavailable", reason or "graph shard publishes no available coverage"
    if statuses == {"complete"}:
        return "complete", None
    return "partial", reason or "graph shard coverage is partial"


class GraphContext:
    """Accepted ``graph`` facts indexed for package assembly; pure reads of verified shards.

    A graph shard applies to a package scope when it names the scope's build unit (shard producer
    ``build_unit_id`` or a fact's ``scope.build_unit_id``) or holds a fact located in one of the
    scope's paths. A family is accepted for the scope when an applying shard covers it in any
    state but ``unavailable``. Absence is a named ``code_graph`` gap, never an empty clean result.
    """

    def __init__(self, scope: AcceptedScope):
        shards = scope.select(lambda shard: shard["name"] == GRAPH_INDEX)
        self.available = bool(shards)
        self.shards: list[_GraphShard] = []
        self.facts: dict[str, _Fact] = {}
        self.correlated: dict[str, set[str]] = defaultdict(set)
        self.calls: list[_Call] = []
        self.symbols: dict[str, _Symbol] = {}
        self.symbols_by_path: dict[str, list[_Symbol]] = defaultdict(list)
        # (path, line) -> enclosing functions named by sink_site and call_site facts on that line.
        self.enclosing: dict[tuple[str, int], set[tuple[str | None, str]]] = defaultdict(set)
        # dataflow_path payloads (result + gaps) for slice anchors, and guard/range locations to anchor them.
        self.path_payloads: dict[str, dict[str, Any]] = {}
        self.locations: dict[str, dict[str, Any]] = {}
        store = scope.store
        family_names = {item.value for item in Family}
        calls: list[tuple[_Call, str, str, bool]] = []
        for shard in sorted(shards, key=shard_key):
            sha = scope.shard_sha256(shard)
            producer = shard.get("producer") or {}
            families: set[str] = set()
            units: set[str] = set()
            paths: set[str] = set()
            scope_ids: set[str] = set()
            if isinstance(producer.get("scope_id"), str) and producer["scope_id"]:
                scope_ids.add(str(producer["scope_id"]))
            if producer.get("family") in family_names:
                families.add(str(producer["family"]))
            if isinstance(producer.get("build_unit_id"), str) and producer["build_unit_id"]:
                units.add(str(producer["build_unit_id"]))
            for row in store.entities((shard,), kinds=(*_GRAPH_KINDS, "symbol")):
                payload = row["payload"] if isinstance(row["payload"], Mapping) else {}
                result = payload.get("result") if isinstance(payload.get("result"), Mapping) else {}
                kind = str(row["kind"])
                path = (row.get("location") or {}).get("path")
                if kind == "symbol":
                    location = row.get("location") or {}
                    if path and location.get("start_line") and payload.get("kind") == "function":
                        symbol = _Symbol(str(row["identity"]), str(payload.get("qualified_name") or row["native_id"]),
                                         str(path), int(location["start_line"]), location.get("file_sha256"), sha)
                        self.symbols[symbol.identity] = symbol
                        self.symbols_by_path[symbol.path].append(symbol)
                    continue
                families.add(kind)
                unit = _nested(payload, "scope", "build_unit_id")
                if isinstance(unit, str) and unit:
                    units.add(unit)
                scope_id = _nested(payload, "scope", "scope_id")
                if isinstance(scope_id, str) and scope_id:
                    scope_ids.add(scope_id)
                if path:
                    paths.add(str(path))
                line = (row.get("location") or {}).get("start_line")
                if kind == "dataflow_path":
                    self.path_payloads[str(row["identity"])] = {
                        "result": dict(result), "gaps": [str(gap) for gap in payload.get("gaps") or ()]}
                elif kind in {"guard_fact", "range_fact"} and row.get("location"):
                    self.locations[str(row["identity"])] = dict(row["location"])
                if kind == "call_site" and not is_own_declaration(payload):
                    caller, callee = result.get("caller") or {}, result.get("callee") or {}
                    call = _Call(str(row["identity"]), _identity_or_none(caller.get("symbol")),
                                 function_tail(caller.get("display")), _identity_or_none(callee.get("symbol")),
                                 function_tail(callee.get("display")), str(path) if path else None,
                                 int(line) if line else None, sha, summarize_fact(kind, payload),
                                 (row.get("location") or {}).get("mapping_method") != "ir-translation-unit")
                    calls.append((call, str(caller.get("display") or ""), str(callee.get("display") or ""),
                                  callee.get("dispatch") == "secondary_only"))
                elif kind == "sink_site" and path and line:
                    function = result.get("enclosing_function") or {}
                    self.enclosing[(str(path), int(line))].add(
                        (_identity_or_none(function.get("symbol")), function_tail(function.get("display"))))
                klass = (result.get("sink_class") if kind == "sink_site" else
                         result.get("source_class") if kind == "entry_point" else None)
                self.facts[str(row["identity"])] = _Fact(
                    str(row["identity"]), kind, str(path) if path else None,
                    str(klass) if isinstance(klass, str) and klass else None,
                    _identity_or_none(_nested(result, "sink", "sink_site")),
                    _identity_or_none(_nested(result, "source", "entry_point")), sha,
                    int(line) if line else None, _identity_or_none(_nested(result, "enclosing_function", "symbol")),
                    summarize_fact(kind, payload, line=int(line) if line else None))
            state, reason = _shard_state(store.coverage((shard,)))
            self.shards.append(_GraphShard(f"{shard['name']}/{shard.get('shard_id', 'default')}", sha,
                                           frozenset(families), frozenset(units), frozenset(paths),
                                           frozenset(scope_ids), state, reason))
        for items in self.symbols_by_path.values():
            items.sort(key=lambda item: (item.line, item.identity))
        self.calls = list(self._joined_calls(calls))
        self.calls_by_id = {call.identity: call for call in self.calls}
        self.calls_by_callee_symbol: dict[str, list[_Call]] = defaultdict(list)
        self.calls_by_callee_name: dict[str, list[_Call]] = defaultdict(list)
        self.calls_by_caller_symbol: dict[str, list[_Call]] = defaultdict(list)
        self.calls_by_caller_name: dict[str, list[_Call]] = defaultdict(list)
        for call in self.calls:
            for symbol in call.callees:
                self.calls_by_callee_symbol[symbol].append(call)
            self.calls_by_callee_name[call.callee_name].append(call)
            for symbol in call.callers:
                self.calls_by_caller_symbol[symbol].append(call)
            self.calls_by_caller_name[call.caller_name].append(call)
            if call.path and call.line and call.placed:
                self.enclosing[(call.path, call.line)].add((call.caller_symbol, call.caller_name))
        for relation in store.relations(shards, kinds=("DERIVED_FROM",)):
            source = self.facts.get(str(relation["source_id"]))
            if (source is not None and source.kind == "dataflow_path"
                    and _nested(relation["payload"], "state") in CORRELATED_STATES):
                self.correlated[str(relation["target_id"])].add(source.identity)
        # Indexes for package neighborhoods: facts by enclosing function, by sink, and by source line.
        self.by_function: dict[str, list[_Fact]] = defaultdict(list)
        self.by_sink: dict[str, list[_Fact]] = defaultdict(list)
        self.at_line: dict[tuple[str, int], list[_Fact]] = defaultdict(list)
        for fact in sorted(self.facts.values(), key=lambda item: (item.line or 0, item.identity)):
            if fact.function:
                self.by_function[fact.function].append(fact)
            if fact.sink and fact.kind in {"guard_fact", "range_fact", "dataflow_path"}:
                self.by_sink[fact.sink].append(fact)
            if fact.path and fact.line:
                self.at_line[(fact.path, fact.line)].append(fact)
        self.entry_functions = {fact.function for fact in self.facts.values()
                                if fact.function and fact.kind == "entry_point" and self._attacker_entry(fact)}
        self.sink_functions = {fact.function for fact in self.facts.values()
                               if fact.function and fact.kind == "sink_site"}

    def _joined_calls(self, rows: Iterable[tuple[_Call, str, str, bool]]) -> Iterator[_Call]:
        """The call sites with each side named by the accepted function symbols it stands for.

        CodeQL, clangd, tree-sitter and LLVM IR give one function separate identities, so a call site a second
        producer adds names functions no accepted symbol row has. Such a side is joined by qualified name; a caller
        named only by its class or by a syntax node is the nearest preceding definition of that class in the file. A
        joined side counts as a match by name. A qualified name no accepted symbol has stays foreign, because its
        unqualified tail would match every method of that name. A call site another producer already reports (same
        line, caller and callee) is listed once.
        """
        by_name: dict[str, list[_Symbol]] = defaultdict(list)
        for symbol in sorted(self.symbols.values(), key=lambda item: item.identity):
            by_name[symbol.name].append(symbol)

        def joined(symbol: str | None, display: str) -> tuple[str | None, tuple[str, ...]]:
            if symbol is None or symbol in self.symbols:
                return symbol, (symbol,) if symbol else ()
            found = tuple(item.identity for item in by_name.get(display, ()))
            if found:
                return found[0], found
            foreign = "::" in display or LogicalIdentity.parse(symbol).kind is EntityKind.SYMBOL
            return (symbol, (symbol,)) if foreign else (None, ())
        listed: set[tuple[str | None, int | None, str, str]] = set()
        for call, caller, callee, secondary in sorted(rows, key=lambda row: (row[3], row[0].identity)):
            caller_symbol, callers = joined(call.caller_symbol, caller)
            callee_symbol, callees = joined(call.callee_symbol, callee)
            placed = call.placed
            if secondary and placed and caller_symbol not in self.symbols:
                placed, near = False, self._preceding(call.path, call.line)
                if near and (not caller or near.name.startswith(f"{caller}::")):
                    caller_symbol, callers = near.identity, (near.identity,)
            name = function_tail(self.symbols[caller_symbol].name) if caller_symbol in self.symbols else call.caller_name
            joins = (caller_symbol, callee_symbol) != (call.caller_symbol, call.callee_symbol)
            call = replace(call, caller_symbol=caller_symbol, callee_symbol=callee_symbol, caller_name=name,
                           joined=joins, callers=callers, callees=callees, placed=placed)
            site = (call.path, call.line, call.caller_name, call.callee_name)
            if secondary and call.line and site in listed:
                continue
            listed.add(site)
            yield call

    def applying(self, build_unit_id: str | None, paths: Iterable[str]) -> list[_GraphShard]:
        members = set(paths)
        return [item for item in self.shards
                if (build_unit_id is not None and build_unit_id in item.build_unit_ids) or item.paths & members]

    def scopes(self, build_unit_id: str | None, paths: Iterable[str]) -> list[str]:
        """CodeQL scope ids whose accepted (not ``unavailable``) graph facts apply to a package scope.

        These become ``retrieval.graph_scopes``: a review cell may receive and cite graph rows whose
        own ``scope.scope_id`` is listed, and nothing from any other scope.
        """
        return sorted({scope_id for item in self.applying(build_unit_id, paths) if item.state != "unavailable"
                       for scope_id in item.scope_ids})

    def families(self, build_unit_id: str | None, paths: Iterable[str], subject: str
                 ) -> tuple[list[str], list[str], list[ScopeGap]]:
        """Accepted families, applying shard hashes and ``code_graph`` gaps for one package scope."""
        if not self.available:
            return [], [], [ScopeGap(GRAPH_PRODUCER, subject, "missing",
                                     "no accepted graph index in the accepted index set; graph facts, sink_up and "
                                     "entry_down are unavailable for this scope, not clean")]
        applying = self.applying(build_unit_id, paths)
        states: dict[str, set[str]] = defaultdict(set)
        reasons: dict[str, set[str]] = defaultdict(set)
        for item in applying:
            for family in item.families:
                states[family].add(item.state)
                if item.reason:
                    reasons[family].add(item.reason)
        accepted = sorted(family for family, values in states.items() if values != {"unavailable"})
        gaps: list[ScopeGap] = []
        partial = sorted(family for family in accepted if states[family] != {"complete"})
        absent = sorted(family.value for family in Family if family.value not in accepted)
        if partial:
            detail = "; ".join(sorted({reason for family in partial for reason in reasons[family]}))
            gaps.append(ScopeGap(GRAPH_PRODUCER, subject, "partial",
                                 f"graph families partial for this scope: {', '.join(partial)}"
                                 + (f" ({detail})" if detail else "")))
        if absent:
            gaps.append(ScopeGap(GRAPH_PRODUCER, subject, "unavailable",
                                 f"graph families unavailable for this scope: {', '.join(absent)}; "
                                 "absence of a graph fact is a gap, never evidence"))
        return accepted, sorted({item.sha256 for item in applying}), gaps

    def lead_context(self, observation_id: str) -> list[ContextEntry]:
        """Correlated paths of one observation with their sink, entry point, guards and ranges."""
        entries: list[ContextEntry] = []
        sinks: set[str] = set()
        for identity in sorted(self.correlated.get(observation_id, ())):
            path = self.facts[identity]
            entries.append(context_entry(identity, GRAPH_ROLES["dataflow_path"], path.shard_sha256))
            for related in (path.sink, path.entry):
                fact = self.facts.get(related) if related else None
                if fact is not None and fact.kind in GRAPH_ROLES:
                    entries.append(context_entry(fact.identity, GRAPH_ROLES[fact.kind], fact.shard_sha256))
            if path.sink:
                sinks.add(path.sink)
        for fact in sorted((fact for sink in sinks for fact in self.by_sink.get(sink, ())
                            if fact.kind in {"guard_fact", "range_fact"}), key=lambda item: item.identity):
            entries.append(context_entry(fact.identity, GRAPH_ROLES[fact.kind], fact.shard_sha256))
        return entries

    def lead_site(self, lead: Lead) -> tuple[frozenset[str], frozenset[str]]:
        """(weakness classes, ``sink_site`` identities) of a lead for :func:`cluster_leads`.

        The classes are the rule CWEs' predicates, else the rule id's (``RULE_PREDICATES``), else the predicates of
        the classified sink facts on its line (``SINK_CLASS_PREDICATES``); the sinks are the sink facts on its line.
        """
        facts = ([fact for fact in self.at_line.get((str(lead.path), int(lead.start_line)), ()) if fact.kind == "sink_site"]
                 if lead.path and lead.start_line else [])
        classes = lead_classes(lead) or frozenset(
            SINK_CLASS_PREDICATES[fact.klass] for fact in facts if fact.klass in SINK_CLASS_PREDICATES)
        return classes, frozenset(fact.identity for fact in facts)

    @staticmethod
    def entry_rank(fact: _Fact) -> int:
        return ENTRY_CLASS_RANK.get(fact.klass or "unclassified", _ENTRY_RANK_DEFAULT)

    @staticmethod
    def _attacker_entry(fact: _Fact) -> bool:
        """An entry an attacker drives directly; a read of a program-opened stream is not one."""
        return (fact.klass or "unclassified") not in PROGRAM_STREAM_CLASSES

    def entry_order(self, facts: Iterable[_Fact]) -> list[_Fact]:
        """Entry facts strongest reach first (``ENTRY_CLASS_RANK``), then by line and identity."""
        return sorted({fact.identity: fact for fact in facts}.values(),
                      key=lambda fact: (self.entry_rank(fact), fact.line or 0, fact.identity))

    def enclosing_functions(self, path: str | None, line: int | None) -> set[tuple[str | None, str]]:
        """(symbol, unqualified name) of the functions graph facts place on one source line.

        A name without a symbol is dropped when a fact on the line names the same function with its symbol."""
        if not path or not line:
            return set()
        found = {item for item in self.enclosing.get((str(path), int(line)), set()) if item[1]}
        named = {name for symbol, name in found if symbol}
        return {(symbol, name) for symbol, name in found if symbol or name not in named}

    def _matching_calls(self, frontier: Iterable[tuple[str | None, str]], *, callers: bool) -> list[tuple[_Call, bool]]:
        """Call sites into (``callers``) or out of ``frontier``, each with whether it matched by name only.

        A call matches by symbol, or by unqualified name when the call or the function has no symbol. The calls from
        functions holding an attacker-driven entry point (or into functions holding a sink) come first, then the
        symbol matches, then by identity, so a bounded list keeps the calls that matter most.
        """
        by_symbol, by_name, important = (
            (self.calls_by_callee_symbol, self.calls_by_callee_name, self.entry_functions) if callers else
            (self.calls_by_caller_symbol, self.calls_by_caller_name, self.sink_functions))
        found = {call.identity: (call, call.joined) for symbol, _name in frontier if symbol
                 for call in by_symbol.get(symbol, ())}
        for symbol, name in frontier:
            for call in by_name.get(name, ()):
                if not symbol or (call.callee_symbol if callers else call.caller_symbol) is None:
                    found.setdefault(call.identity, (call, True))
        return sorted(found.values(), key=lambda item: (
            (item[0].caller_symbol if callers else item[0].callee_symbol) not in important, item[1], item[0].identity))

    def _reach(self, functions: Iterable[tuple[str | None, str]], *, callers: bool, depth: int
               ) -> Iterable[tuple[int, _Call, bool]]:
        """(level, call site, matched by name) breadth-first from ``functions`` to ``depth`` levels."""
        frontier = {(symbol, name) for symbol, name in functions if name}
        seen, taken = set(frontier), set()
        for level in range(1, depth + 1):
            following: set[tuple[str | None, str]] = set()
            for call, named in self._matching_calls(frontier, callers=callers):
                if call.identity in taken:
                    continue
                taken.add(call.identity)
                yield level, call, named
                far = ((call.caller_symbol, call.caller_name) if callers else (call.callee_symbol, call.callee_name))
                if far[1] and far not in seen:
                    seen.add(far)
                    following.add(far)
            if not following:
                return
            frontier = following

    def callers(self, functions: Iterable[tuple[str | None, str]], *, depth: int, limit: int
                ) -> tuple[list[ContextEntry], int, bool]:
        """``call_site`` facts reaching ``functions``, breadth-first to ``depth``, at most ``limit``.

        The callers from functions an attacker drives directly come first within a level (:meth:`_matching_calls`).
        The direct callers of several ``functions`` take turns, so that ``limit`` is not used up by one of them.
        Returns the entries, the number of matches beyond ``limit``, and whether any match was by name, which a
        caller of this method reports as an ambiguity gap.
        """
        taken: Counter[str] = Counter()
        turns: list[tuple[int, int, tuple[int, _Call, bool]]] = []
        for item in self._reach(functions, callers=True, depth=depth):
            level, call, _named = item
            taken[call.callee_name] += level == 1
            turns.append((level, taken[call.callee_name] if level == 1 else 0, item))
        found = [item for _level, _turn, item in sorted(turns, key=lambda row: row[:2])]
        return ([context_entry(call.identity, CALLER_ROLE, call.shard_sha256) for _level, call, _named in found[:limit]],
                max(0, len(found) - limit), any(named for _level, _call, named in found))

    def uncalled(self, functions: Iterable[tuple[str | None, str]]) -> list[str]:
        """What to say of each of ``functions`` that no accepted call site reaches, with what the graph has instead.

        A function is judged by its own symbols: calls of another function with its name are no calls of it. A name
        without a symbol says nothing of its own beside a symbol of that name.
        """
        functions = set(functions)
        named = {name for symbol, name in functions if symbol}
        places: dict[tuple[Any, ...], list[tuple[str | None, str]]] = defaultdict(list)
        for symbol, name in functions:
            if symbol or name not in named:
                known = self.symbols.get(symbol or "")
                places[(known.name, known.path, known.line) if known else (name, symbol)].append((symbol, name))
        found = set()
        for (display, *_place), members in places.items():
            if self._matching_calls(members, callers=True):
                continue
            tail = function_tail(display)
            others = self.calls_by_callee_name.get(tail, ()) if tail else ()
            again = sum(call.callee_symbol in self.symbols and self.symbols[call.callee_symbol].name == display
                        for call in others)
            if again:
                case = f"It ties calls ({again}) to another ", display, ""
            elif others:
                case = "It ties the calls named ", tail, f" ({len(others)}) to other functions"
            elif tail:
                case = "It has no call of ", display, ""
            else:
                case = "It lists calls of ", display, " as operator()"
            # What the empty list does not mean comes first, and a long name loses its beginning, never the statement.
            before, name, after = f"callers may exist: {GRAPH_MISSES}. {case[0]}", case[1], case[2]
            room = MAX_INLINE_GAP - len(f"{CALLER_PRODUCER}: unavailable: {before}{after}")
            found.add(before + (name if len(name) <= room else "..." + name[3 - room:]) + after)
        return sorted(found)

    def unit_context(self, paths: Iterable[str], budget: int) -> tuple[list[ContextEntry], list[ContextEntry]]:
        """Sink and entry-point identities in ``paths``, round-robin by (role, class): the first ``budget``, the rest."""
        members = set(paths)
        buckets: dict[tuple[str, str], list[_Fact]] = defaultdict(list)
        for fact in self.facts.values():
            if fact.kind in {"sink_site", "entry_point"} and fact.path in members:
                buckets[(GRAPH_ROLES[fact.kind], fact.klass or "unclassified")].append(fact)
        queues = [sorted(buckets[key], key=lambda item: item.identity) for key in sorted(buckets)]
        ordered = [context_entry(fact.identity, GRAPH_ROLES[fact.kind], fact.shard_sha256)
                   for depth in range(max(map(len, queues), default=0))
                   for queue in queues if depth < len(queue) for fact in (queue[depth],)]
        budget = max(0, budget)
        return ordered[:budget], ordered[budget:]


    # -- package neighborhood (package-neighborhood/3) --------------------------------------------------
    def function_at(self, path: str | None, line: int | None) -> tuple[_Symbol | None, str]:
        """The function a lead line belongs to and how it was chosen.

        A function that a sink or call fact on the line names is exact. Otherwise the nearest preceding
        function definition in the same file is used and the choice is recorded as an inference.
        """
        if not path or not line:
            return None, "none"
        direct = sorted(symbol for symbol, _name in self.enclosing_functions(path, line) if symbol in self.symbols)
        if direct:
            return self.symbols[direct[0]], "enclosing_fact_on_line"
        best = self._preceding(path, line)
        return (best, "nearest_preceding_definition") if best else (None, "none")

    def _preceding(self, path: str | None, line: int | None) -> _Symbol | None:
        """The last function defined at or before ``line`` in ``path``."""
        items = self.symbols_by_path.get(str(path), ())
        position = bisect_right(items, int(line or 0), key=lambda item: item.line)
        return items[position - 1] if position else None

    def _walk(self, functions: Iterable[tuple[str | None, str]], *, direction: str, depth: int, limit: int
              ) -> tuple[list[NeighborhoodRow], int, bool]:
        """Call sites reaching (``callers``) or leaving (``callees``) ``functions``, breadth-first to ``depth``."""
        found = list(self._reach(functions, callers=direction == "callers", depth=depth))
        role = "caller" if direction == "callers" else "callee"
        return ([NeighborhoodRow(call.identity, role, call.summary, call.line, {"depth": level})
                 for level, call, _named in found[:limit]],
                max(0, len(found) - limit), any(named for _level, _call, named in found))

    def entry_chain(self, functions: Iterable[tuple[str | None, str]], depth: int
                    ) -> tuple[list[NeighborhoodRow], list[NeighborhoodRow], bool, bool]:
        """The upward call chain from ``functions`` to the nearest function holding an attacker-driven ``entry_point``.

        Breadth-first over call sites to ``depth`` levels (existing ``CALLS`` edges: ``call_site`` facts). The
        shallowest level holding an entry an attacker drives directly (remote, IPC, local user, argv, environment;
        ``ENTRY_CLASS_RANK``) wins and ties break by identity, so the chain is deterministic. A function whose only
        entries read a stream the program itself opened (``file``) does not stop the search: run 2026-11-16-0005
        showed ``fgets`` on a ``popen`` pipe as the chain entry of ``handle_request`` while ``recv`` in its caller
        was the remote entry. Such a weak entry is kept as the fallback when no stronger one lies within ``depth``
        levels, and it stays listed among the neighborhood's ``entries`` either way. Returns (hops from the lead's
        function upward, entry points reached strongest first, reached, matched by name). ``reached`` is false when
        no entry point lies within ``depth`` levels; that is a gap, not a finding.
        """
        start = sorted({(symbol, name) for symbol, name in functions if name}, key=repr)

        def entries_of(nodes: Iterable[tuple[str | None, str]]) -> list[_Fact]:
            return self.entry_order(fact for symbol, _name in nodes if symbol
                                    for fact in self.by_function.get(symbol, ()) if fact.kind == "entry_point")

        def rows(facts: Iterable[_Fact]) -> list[NeighborhoodRow]:
            return [NeighborhoodRow(fact.identity, "entry_point", fact.summary, fact.line) for fact in facts]

        fallback: tuple[list[NeighborhoodRow], list[_Fact], bool] | None = None
        found = entries_of(start)
        if found:
            if any(self._attacker_entry(fact) for fact in found):
                return [], rows(found), True, False
            fallback = ([], found, False)
        parents: dict[tuple[str | None, str], tuple[tuple[str | None, str], _Call]] = {}
        seen = set(start)
        frontier = list(start)
        by_name = False
        for _level in range(depth):
            following: list[tuple[str | None, str]] = []
            for node in frontier:
                symbol, name = node
                matches = {call.identity: call for call in self.calls_by_callee_symbol.get(symbol, ())} if symbol else {}
                for call in self.calls_by_callee_name.get(name, ()):
                    if call.callee_symbol is None or not symbol:
                        matches.setdefault(call.identity, call)
                        by_name = True
                for call in sorted(matches.values(), key=lambda item: item.identity):
                    far = (call.caller_symbol, call.caller_name)
                    if not far[1] or far in seen:
                        continue
                    seen.add(far)
                    parents[far] = (node, call)
                    reached = entries_of([far])
                    if reached:
                        hops: list[NeighborhoodRow] = []
                        cursor = far
                        while cursor in parents:
                            cursor, via = parents[cursor][0], parents[cursor][1]
                            hops.append(NeighborhoodRow(via.identity, "caller", via.summary, via.line))
                        hops.reverse()
                        hops = [NeighborhoodRow(hop.ref, hop.role, hop.summary, hop.line, {"depth": number})
                                for number, hop in enumerate(hops, start=1)]
                        if any(self._attacker_entry(fact) for fact in reached):
                            return hops, rows(reached), True, by_name
                        if fallback is None:
                            fallback = (hops, reached, by_name)
                    following.append(far)
            if not following:
                break
            frontier = following
        if fallback is not None:
            hops, reached, named = fallback
            return hops, rows(reached), True, named
        return [], [], False, by_name

    def neighborhood(self, observation_id: str, path: str | None, line: int | None, settings: GraphSettings,
                     subject: str) -> tuple[dict[str, Any], list[ContextEntry], list[ScopeGap]]:
        """The ``package-neighborhood/3`` record for one lead, its context entries and gaps.

        A lead with correlated (``bridged``/``partial``) ``dataflow_path`` facts is bounded by those paths
        (:meth:`path_neighborhood`); any other lead keeps the call-depth neighborhood and a named
        ``dataflow_path_unavailable`` gap. The slice itself, and the tool's own reported path of a lead without
        correlated paths, are added by the package assembler.
        """
        paths = sorted(identity for identity in self.correlated.get(observation_id, ()) if identity in self.facts)
        if self.available and path and line and paths:
            return self.path_neighborhood(paths, path, line, settings, subject)
        record, context, gaps = self.call_depth_neighborhood(path, line, settings, subject)
        if path and line:
            gaps.append(ScopeGap(SLICE_PRODUCER, subject, "unavailable",
                                 f"{GAP_PATH_UNAVAILABLE}: no correlated dataflow path for this lead; the "
                                 f"neighborhood is bounded by call depth {settings.max_call_depth}"))
        return record, context, gaps

    def _lead_function(self, record: dict[str, Any], path: str, line: int, subject: str,
                       context: list[ContextEntry], gaps: list[ScopeGap]) -> _Symbol | None:
        """Fill ``record["function"]`` exactly as the call-depth neighborhood does; returns the symbol."""
        fn, basis = self.function_at(path, line)
        if fn:
            record["function"] = {"symbol": fn.identity, "name": fn.name, "path": fn.path, "start_line": fn.line,
                                  "file_sha256": fn.file_sha256, "basis": basis}
            context.append(context_entry(fn.identity, "function", fn.shard_sha256))
            if basis != "enclosing_fact_on_line":
                gaps.append(ScopeGap("code_graph_neighborhood", subject, "ambiguous",
                                     f"the lead's function {fn.name} is the nearest preceding definition in the file, "
                                     "not a function a fact on the lead's line names"))
        else:
            gaps.append(ScopeGap("code_graph_neighborhood", subject, "unavailable",
                                 "no accepted graph symbol places the lead's line inside a known function; only facts "
                                 "on the line itself are listed"))
        return fn

    def _fact_entry(self, row: NeighborhoodRow) -> ContextEntry:
        fact = self.facts.get(row.ref)
        return context_entry(row.ref, row.role, fact.shard_sha256 if fact else
                             self.calls_by_id[row.ref].shard_sha256 if row.ref in self.calls_by_id else None)

    def path_steps(self, identity: str) -> list[Mapping[str, Any]]:
        steps = _nested(self.path_payloads.get(identity), "result", "steps")
        return [step for step in steps if isinstance(step, Mapping)] if isinstance(steps, list) else []

    def path_functions(self, paths: Iterable[str], fn: _Symbol | None) -> list[tuple[str | None, str]]:
        """Functions on the paths, in step order: step symbols, the functions enclosing step locations, the
        functions of the paths' entry points and sinks, and the lead's own function."""
        ordered: dict[tuple[str | None, str], None] = {}

        def add(symbol: str | None, name: str = "") -> None:
            if symbol and symbol in self.symbols:
                name = name or function_tail(self.symbols[symbol].name)
            if symbol or name:
                ordered.setdefault((symbol, name), None)
        for identity in paths:
            fact = self.facts[identity]
            entry = self.facts.get(fact.entry or "")
            if entry is not None and entry.function:
                add(entry.function)
            for step in self.path_steps(identity):
                add(_identity_or_none(step.get("symbol")))
                location = step.get("location") if isinstance(step.get("location"), Mapping) else {}
                where, at = location.get("path"), location.get("start_line")
                if isinstance(where, str) and type(at) is int:
                    for symbol, name in sorted(self.enclosing_functions(where, at), key=repr):
                        add(symbol, name)
                    found, _basis = self.function_at(where, at)
                    if found:
                        add(found.identity)
            sink = self.facts.get(fact.sink or "")
            if sink is not None and sink.function:
                add(sink.function)
        if fn:
            add(fn.identity)
        # A symbol-less (name only) entry is dropped when the same name is also known with a symbol.
        named = {name for symbol, name in ordered if symbol and name}
        return [key for key in ordered if key[0] or key[1] not in named]

    def path_neighborhood(self, paths: list[str], path: str, line: int, settings: GraphSettings, subject: str
                          ) -> tuple[dict[str, Any], list[ContextEntry], list[ScopeGap]]:
        """The dataflow-path-bounded neighborhood: only the paths, their functions, entries, sinks and calls."""
        record = empty_record(settings.max_call_depth)
        gaps: list[ScopeGap] = []
        context: list[ContextEntry] = []
        omitted = record["omitted"]
        rows: dict[str, list[NeighborhoodRow]] = {section: [] for section in NEIGHBORHOOD_SECTIONS}
        fn = self._lead_function(record, path, line, subject, context, gaps)
        selected = paths[:settings.max_paths_per_sink]
        omitted["flows"] = len(paths) - len(selected)
        record["bound"] = {"kind": "dataflow_path", "paths": list(selected), "call_depth": None}
        flows = [self.facts[identity] for identity in selected]
        rows["flows"] = [NeighborhoodRow(fact.identity, "path", fact.summary, fact.line) for fact in flows]

        sinks = sorted({fact.sink: self.facts[fact.sink] for fact in flows if fact.sink in self.facts}.values(),
                       key=lambda fact: (fact.line or 0, fact.identity))
        rows["sinks"] = [NeighborhoodRow(fact.identity, "sink", fact.summary, fact.line)
                         for fact in sinks[:settings.max_neighbors_per_function]]
        omitted["sinks"] = max(0, len(sinks) - settings.max_neighbors_per_function)
        for sink in sinks[:settings.max_neighbors_per_function]:
            related = self.by_sink.get(sink.identity, ())
            for kind, section, role in (("range_fact", "ranges", "range"), ("guard_fact", "guards", "guard")):
                members = [fact for fact in related if fact.kind == kind]
                rows[section].extend(NeighborhoodRow(fact.identity, role, fact.summary, fact.line)
                                     for fact in members[:settings.max_guards_per_sink])
                omitted[section] += max(0, len(members) - settings.max_guards_per_sink)
        entries = self.entry_order(self.facts[fact.entry] for fact in flows if fact.entry in self.facts)
        rows["entries"] = [NeighborhoodRow(fact.identity, "entry_point", fact.summary, fact.line)
                           for fact in entries[:settings.max_neighbors_per_function]]
        omitted["entries"] = max(0, len(entries) - settings.max_neighbors_per_function)

        functions = self.path_functions(selected, fn)
        order = {key: number for number, key in enumerate(functions)}
        names = {name for _symbol, name in functions if name}
        by_name = False

        def on_path(symbol: str | None, name: str) -> tuple[tuple[str | None, str] | None, bool]:
            if symbol is not None:
                return next((key for key in functions if key[0] == symbol), None), False
            if name in names:
                return next(key for key in functions if key[1] == name), True
            return None, False
        hops: list[tuple[int, int, _Call]] = []
        candidates = {call.identity: call for symbol, name in functions
                      for call in (*self.calls_by_caller_symbol.get(symbol or "", ()),
                                   *self.calls_by_caller_name.get(name, ()))}
        for call in candidates.values():
            caller, caller_named = on_path(call.caller_symbol, call.caller_name)
            callee, callee_named = on_path(call.callee_symbol, call.callee_name)
            if caller is None or callee is None:
                continue
            by_name = by_name or caller_named or callee_named
            hops.append((order[caller], order[callee], call))
        hops.sort(key=lambda item: (item[0], item[1], item[2].identity))

        def from_lead(call: _Call) -> bool:
            if fn is None:
                return False
            return (call.caller_symbol == fn.identity if call.caller_symbol
                    else call.caller_name == function_tail(fn.name))
        # Path-internal calls only: a call leaving the lead's function is a callee, every other a caller.
        for section, members in (("callees", [call for _a, _b, call in hops if from_lead(call)]),
                                 ("callers", [call for _a, _b, call in hops if not from_lead(call)])):
            rows[section] = [NeighborhoodRow(call.identity, section[:-1], call.summary, call.line, {"depth": 1})
                             for call in members[:settings.max_neighbors_per_function]]
            omitted[section] = max(0, len(members) - settings.max_neighbors_per_function)
        # The chain is the path's own hops in step order, bounded like the call-depth chain.
        chain = [NeighborhoodRow(call.identity, "caller", call.summary, call.line, {"depth": number})
                 for number, (_a, _b, call) in enumerate(hops[:settings.max_call_depth], start=1)]
        record["chain"] = {"reached": bool(entries), "depth_limit": settings.max_call_depth,
                           "hops": [row.record() for row in chain],
                           "entries": [row.record() for row in rows["entries"]]}
        if by_name:
            gaps.append(ScopeGap("code_graph_neighborhood", subject, "ambiguous",
                                 "some call sites between the path's functions were matched by unqualified function "
                                 "name because a call site or a function has no symbol; overloads and same-named "
                                 "functions may be included"))
        if not entries:
            gaps.append(ScopeGap(
                "code_graph_neighborhood", subject, "unavailable",
                "no correlated dataflow path names an accepted entry_point fact; whether an attacker can reach the "
                "lead is unknown, not excluded"))
        if not sinks:
            gaps.append(ScopeGap("code_graph_neighborhood", subject, "unavailable",
                                 "no correlated dataflow path names an accepted sink_site fact; absence of a sink "
                                 "fact is a gap, not evidence that the code has no sink"))
        context.extend(self._fact_entry(row) for row in (*chain, *rows["entries"]))
        for section in NEIGHBORHOOD_SECTIONS:
            record[section] = [row.record() for row in rows[section]]
            context.extend(self._fact_entry(row) for row in rows[section])
        gaps.extend(self._bound_gap(subject, rows, omitted, settings.max_call_depth))
        return record, context, gaps

    @staticmethod
    def _bound_gap(subject: str, rows: Mapping[str, Sequence[Any]], omitted: Mapping[str, int],
                   depth: int) -> list[ScopeGap]:
        """The gap that says how many rows of each bounded section are shown out of how many were found."""
        cut = [f"{section} {len(rows[section])} of {len(rows[section]) + omitted[section]}"
               for section in sorted(rows) if omitted.get(section)]
        return [ScopeGap("code_graph_neighborhood", subject, "truncated",
                         f"neighborhood rows shown of those found: {', '.join(cut)}; the others exceed the code-graph "
                         "bounds" + section_routes((section for section in rows if omitted.get(section)), depth)
                         )] if cut else []

    def slice_paths(self, paths: Iterable[str]) -> list[tuple[str, dict[str, Any]]]:
        """``(identity, {"result", "gaps"})`` path payloads for ``slicing.anchors.build_request``; bare guard
        identities are resolved to ``{identity, location}`` from the accepted guard facts so they anchor."""
        found: list[tuple[str, dict[str, Any]]] = []
        for identity in sorted(paths):
            payload = self.path_payloads.get(identity) or {"result": {}, "gaps": []}
            result = dict(payload["result"])
            for key in ("guards", "ranges"):
                if isinstance(result.get(key), list):
                    result[key] = [
                        {"identity": entry, "location": self.locations[entry]}
                        if isinstance(entry, str) and entry in self.locations else entry
                        for entry in result[key]]
            found.append((identity, {"result": result, "gaps": list(payload["gaps"])}))
        return found

    def function_headers(self) -> dict[tuple[str, str], tuple[SpanHeader, ...]]:
        """Function-name lines of the accepted graph symbols by ``(path, file_sha256)``, for function spans.

        A symbol without a recorded file hash is not used: its line cannot be tied to the verified text."""
        cached = getattr(self, "_function_headers", None)
        if cached is not None:
            return cached
        found: dict[tuple[str, str], list[SpanHeader]] = defaultdict(list)
        for path, symbols in self.symbols_by_path.items():
            for symbol in symbols:
                if symbol.file_sha256:
                    found[(path, symbol.file_sha256)].append(SpanHeader(symbol.line, symbol.name, symbol.identity))
        self._function_headers = {key: tuple(values) for key, values in found.items()}
        return self._function_headers

    def call_depth_neighborhood(self, path: str | None, line: int | None, settings: GraphSettings, subject: str
                                ) -> tuple[dict[str, Any], list[ContextEntry], list[ScopeGap]]:
        """The call-depth-bounded record for one lead location, its context entries and gaps."""
        record = empty_record(settings.max_call_depth)
        gaps: list[ScopeGap] = []
        if not self.available or not path or not line:
            return record, [], gaps
        fn, basis = self.function_at(path, line)
        symbol = fn.identity if fn else None
        omitted = record["omitted"]
        rows: dict[str, list[NeighborhoodRow]] = {section: [] for section in NEIGHBORHOOD_SECTIONS}

        chosen = {fact.identity: fact for fact in self.at_line.get((str(path), int(line)), ()) if fact.kind == "sink_site"}
        if symbol:
            chosen.update((fact.identity, fact) for fact in self.by_function.get(symbol, ()) if fact.kind == "sink_site")
        ordered = sorted(chosen.values(), key=lambda fact: (abs((fact.line or 0) - int(line)), fact.line or 0, fact.identity))
        sinks = ordered[:settings.max_neighbors_per_function]
        omitted["sinks"] = len(ordered) - len(sinks)
        rows["sinks"] = [NeighborhoodRow(fact.identity, "sink", fact.summary, fact.line) for fact in sinks]
        flow_facts: list[_Fact] = []
        for sink in sinks:
            related = self.by_sink.get(sink.identity, ())
            for kind, section, role, bound in (("range_fact", "ranges", "range", settings.max_guards_per_sink),
                                               ("guard_fact", "guards", "guard", settings.max_guards_per_sink),
                                               ("dataflow_path", "flows", "path", settings.max_paths_per_sink)):
                members = [fact for fact in related if fact.kind == kind]
                rows[section].extend(NeighborhoodRow(fact.identity, role, fact.summary, fact.line)
                                     for fact in members[:bound])
                omitted[section] += max(0, len(members) - bound)
                if kind == "dataflow_path":
                    flow_facts.extend(members[:bound])
        entry_ids = {fact.entry for fact in flow_facts if fact.entry}
        entry_facts = {fact.identity: fact for fact in self.by_function.get(symbol, ()) if fact.kind == "entry_point"} \
            if symbol else {}
        entry_facts.update((identity, self.facts[identity]) for identity in entry_ids if identity in self.facts)
        entries = self.entry_order(entry_facts.values())
        rows["entries"] = [NeighborhoodRow(fact.identity, "entry_point", fact.summary, fact.line)
                           for fact in entries[:settings.max_neighbors_per_function]]
        omitted["entries"] = max(0, len(entries) - settings.max_neighbors_per_function)
        functions = set(self.enclosing_functions(path, line))
        if fn:
            functions.add((fn.identity, _function_name(fn)))
        by_name = False
        for direction, section in (("callers", "callers"), ("callees", "callees")):
            found, dropped, named = self._walk(functions, direction=direction, depth=settings.max_call_depth,
                                               limit=settings.max_neighbors_per_function)
            rows[section], omitted[section], by_name = found, dropped, by_name or named
        if by_name:
            gaps.append(ScopeGap("code_graph_neighborhood", subject, "ambiguous",
                                 "some callers or callees were matched by unqualified function name because a call "
                                 "site or the function has no symbol; overloads and same-named functions may be included"))
        hops, reached_entries, reached, chain_by_name = self.entry_chain(functions, settings.max_call_depth)
        record["chain"] = {"reached": reached, "depth_limit": settings.max_call_depth,
                           "hops": [row.record() for row in hops], "entries": [row.record() for row in reached_entries]}
        if chain_by_name and reached:
            by_name = True
        if not reached:
            gaps.append(ScopeGap(
                "code_graph_neighborhood", subject, "unavailable",
                f"no entry_point fact is reachable from the lead\'s function within {settings.max_call_depth} call "
                "levels of accepted call sites; whether an attacker can reach the lead is unknown, not excluded"))
        context: list[ContextEntry] = [
            context_entry(row.ref, row.role, self.calls_by_id[row.ref].shard_sha256 if row.ref in self.calls_by_id
                          else self.facts[row.ref].shard_sha256 if row.ref in self.facts else None)
            for row in (*hops, *reached_entries)]
        if fn:
            record["function"] = {"symbol": fn.identity, "name": fn.name, "path": fn.path, "start_line": fn.line,
                                  "file_sha256": fn.file_sha256, "basis": basis}
            context.append(context_entry(fn.identity, "function", fn.shard_sha256))
            if basis != "enclosing_fact_on_line":
                gaps.append(ScopeGap("code_graph_neighborhood", subject, "ambiguous",
                                     f"the lead's function {fn.name} is the nearest preceding definition in the file, "
                                     "not a function a fact on the lead's line names"))
        else:
            gaps.append(ScopeGap("code_graph_neighborhood", subject, "unavailable",
                                 "no accepted graph symbol places the lead's line inside a known function; only facts "
                                 "on the line itself are listed"))
        if not sinks:
            gaps.append(ScopeGap("code_graph_neighborhood", subject, "unavailable",
                                 "no accepted sink_site fact is located in the lead's function or on its line; absence "
                                 "of a sink fact is a gap, not evidence that the code has no sink"))
        for section in NEIGHBORHOOD_SECTIONS:
            record[section] = [row.record() for row in rows[section]]
            for row in rows[section]:
                fact = self.facts.get(row.ref)
                context.append(context_entry(row.ref, row.role, fact.shard_sha256 if fact else
                                             self.calls_by_id[row.ref].shard_sha256 if row.ref in self.calls_by_id
                                             else None))
        gaps.extend(self._bound_gap(subject, rows, omitted, settings.max_call_depth))
        return record, context, gaps

    def unit_neighborhood(self, entries: Iterable[ContextEntry], depth: int) -> dict[str, Any]:
        """The neighborhood record of a hunt package: summaries of its embedded sink and entry-point facts."""
        record = empty_record(depth)
        for entry in sorted(entries, key=lambda item: (item.role, item.id)):
            fact = self.facts.get(entry.id)
            section = {"sink": "sinks", "entry_point": "entries"}.get(entry.role)
            if fact is not None and section is not None:
                record[section].append(NeighborhoodRow(fact.identity, entry.role, fact.summary, fact.line).record())
        return record


_SLICE_UNAVAILABLE_PREFIXES = (GAP_PATH_UNAVAILABLE, GAP_NOT_APPLICABLE, GAP_SOURCE_UNAVAILABLE,
                               slice_anchors.GAP_FUNCTION_UNRESOLVED)
_PRECISION_RANK = {"lexical": 1, "syntax": 2, "compiler": 3, "path": 4}
MAX_GAP_REASON = 1000
MAX_CACHED_TOOL_PATHS = 4096       # compact records, about 10 KB each at most


def slice_gap(reason: str, subject: str) -> ScopeGap:
    """The package gap of one slice gap: ``truncated`` for a cut slice, ``failed`` for a raising strategy,
    ``unavailable`` for missing paths, sources, functions or inapplicable strategies, ``partial`` otherwise."""
    if reason.startswith(GAP_TRUNCATED):
        state = "truncated"
    elif reason.startswith(GAP_FAILED):
        state = "failed"
    elif reason.startswith(_SLICE_UNAVAILABLE_PREFIXES):
        state = "unavailable"
    else:
        state = "partial"
    return ScopeGap(SLICE_PRODUCER, subject, state, reason[:MAX_GAP_REASON])


def trim_slice(record: dict[str, Any]) -> bool:
    """Drop one non-anchor slice line, lowest precision first and then the highest line; False when only
    anchor (``path``) lines remain. Records the omission in the slice and keeps empty functions out."""
    found = record.get("slice")
    if not isinstance(found, dict):
        return False
    candidates = [(_PRECISION_RANK.get(line["precision"], 0), -line["line"], -number, number, index)
                  for number, function in enumerate(found["functions"])
                  for index, line in enumerate(function["lines"]) if line["precision"] != "path"]
    if not candidates:
        return False
    *_order, number, index = min(candidates)
    function = found["functions"][number]
    del function["lines"][index]
    if not function["lines"]:
        del found["functions"][number]
    found["omitted"]["lines"] += 1
    found["gaps"] = sorted({*found["gaps"], f"{GAP_TRUNCATED}: slice lines omitted to respect max_package_bytes"})
    return True


def _same_function(ours: set[tuple[str | None, str]], theirs: set[tuple[str | None, str]]) -> bool:
    symbols = {symbol for symbol, _name in ours if symbol} & {symbol for symbol, _name in theirs if symbol}
    return bool(symbols) or bool({name for _s, name in ours} & {name for _s, name in theirs})


def weakness_classes(cwes: Iterable[str]) -> frozenset[str]:
    """The security predicates (``security-predicates/1``) the rule CWEs roll up to; empty when none maps."""
    return frozenset(SECURITY_PREDICATE_CWE_ROLLUP[cwe].value for cwe in cwes if cwe in SECURITY_PREDICATE_CWE_ROLLUP)


def rule_classes(rule_id: str) -> frozenset[str]:
    """The predicate ``RULE_PREDICATES`` gives a scanner rule id (longest matching suffix); empty when none does."""
    normalized = str(rule_id or "").strip().lower()
    for suffix in sorted(RULE_PREDICATES, key=lambda item: (-len(item), item)):
        if normalized == suffix or normalized.endswith(("/" + suffix, "." + suffix, "-" + suffix, ":" + suffix)) \
                or (suffix.startswith("cpp-") and normalized.endswith(suffix)):
            return frozenset({RULE_PREDICATES[suffix]})
    return frozenset()


def lead_classes(lead: Lead) -> frozenset[str]:
    """A lead's weakness classes without graph facts: the rule CWEs' predicates, else the rule id's."""
    return weakness_classes(lead.rule_cwe) or rule_classes(lead.rule_id)


def _same_defect(classes: frozenset[str], sinks: frozenset[str], group_classes: set[str], group_sinks: set[str]) -> bool:
    """Leads of one site report one defect when they share a ``sink_site`` fact or a weakness class. A lead whose
    class is unknown (no rule CWE that rolls up and no classified sink on its line) never splits a group."""
    if sinks & group_sinks:
        return True
    if not classes or not group_classes:
        return True
    return bool(classes & group_classes)


LeadSite = Callable[[Lead], tuple[frozenset[str], frozenset[str]]]


def cluster_leads(leads: Iterable[Lead], enclosing: Callable[[str | None, int | None], set[tuple[str | None, str]]],
                  window: int, *, site: LeadSite | None = None) -> list[tuple[Lead, ...]]:
    """Group admitted leads that report one defect site, so one package reviews it once with every tool's view.

    Two leads share a group when both belong to a source-location family (``CLUSTER_FAMILIES``), name the same
    path with an exact line, lie within ``window`` lines of a member of the group, where the accepted graph
    facts name the enclosing function of both sides name the same function, and report the same defect: they
    share a ``sink_site`` fact or a weakness class (``site`` gives a lead's classes and the sink facts on its line;
    without it the rule CWEs' or the rule id's predicates decide). Different classes within the window are distinct defects and
    become separate packages whose neighborhoods may overlap (run 2026-11-16-0005 merged a CWE-134 format string
    with the CWE-78 popen seven lines below and the claim cap then covered neither). Membership is transitive
    within a group, so observations spread along one function join it. Leads of other families, unlocated leads
    and every lead when ``window`` is 0 stay alone. The result depends only on the leads and the facts, never on order.
    """
    ordered = sorted(leads, key=lambda item: (item.path or "", item.start_line or 0, item.observation_id))
    groups: list[tuple[bool, list[Lead], set[str], set[str]]] = []
    for lead in ordered:
        clusterable = (window > 0 and lead.family in CLUSTER_FAMILIES and lead.location_exact
                       and lead.path is not None and lead.start_line is not None)
        if clusterable:
            functions = enclosing(lead.path, lead.start_line)
            classes, sinks = site(lead) if site is not None else (lead_classes(lead), frozenset())
            for open_group, members, group_classes, group_sinks in groups:
                if not open_group or members[0].path != lead.path:
                    continue
                if min(abs(int(lead.start_line) - int(member.start_line)) for member in members) > window:
                    continue
                theirs: set[tuple[str | None, str]] = set()
                for member in members:
                    theirs |= enclosing(member.path, member.start_line)
                if functions and theirs and not _same_function(functions, theirs):
                    continue
                if not _same_defect(classes, sinks, group_classes, group_sinks):
                    continue
                members.append(lead)
                group_classes |= classes
                group_sinks |= sinks
                break
            else:
                groups.append((True, [lead], set(classes), set(sinks)))
        else:
            groups.append((False, [lead], set(), set()))
    return [tuple(members) for _open, members, _classes, _sinks in groups]


MAX_DEBUG_ENTITIES_PER_SOURCE = 32
_DEBUG_AGGREGATE_TYPE_KINDS = frozenset({
    "structure_type",
    "class_type",
    "union_type",
    "array_type",
    "typedef",
    "LF_STRUCTURE",
    "LF_CLASS",
    "LF_UNION",
    "LF_ARRAY",
})
_DEBUG_PRIMITIVE_TYPE_KINDS = frozenset({"base_type", "pointer_type", "enumeration_type", "LF_ENUM"})


@lru_cache(maxsize=None)
def _debug_path_variants(raw_path: str | None, vendored_globs: tuple[str, ...] = ()) -> tuple[str, ...]:
    if not isinstance(raw_path, str):
        return ()
    cleaned = raw_path.strip().replace("\\", "/").lstrip("/")
    if (
        not cleaned
        or is_system_or_builtin_path(raw_path)
        or is_system_or_builtin_path(cleaned)
        or is_third_party_path(raw_path, vendored_globs)
        or is_third_party_path(cleaned, vendored_globs)
    ):
        return ()
    variants = (
        (cleaned, cleaned.removeprefix("source/"))
        if cleaned.startswith("source/")
        else (cleaned, f"source/{cleaned}")
    )
    out: list[str] = []
    for item in variants:
        if item and item not in out:
            out.append(item)
    return tuple(out)


def _debug_sig_type_tokens(sig: Any) -> set[str]:
    if not isinstance(sig, Mapping):
        return set()
    tokens: set[str] = set()
    for raw in (sig.get("return_type"), *(sig.get("parameter_types") or ())):
        if isinstance(raw, str) and raw:
            cleaned = strip_type_decorators(raw)
            if cleaned and not cleaned.startswith("<"):
                tokens.add(cleaned)
                tokens.add(cleaned.split("::")[-1])
    return tokens


class _DebugSymbolContext:
    """Accepted first-party ``debug_symbols`` entity ids indexed by file/source_id for ``retrieval.entity_ids``."""

    def __init__(self, scope: AcceptedScope):
        shards = sorted(scope.select(lambda shard: shard["name"] == "debug_symbols"), key=shard_key)
        self.available = bool(shards)
        self._vendored = scope.dispositions.vendored
        self._by_path: dict[str, tuple[str, ...]] = {}
        self._by_source_id: dict[str, tuple[str, ...]] = {}
        self._by_fn_name: dict[str, tuple[str, ...]] = {}
        self._shard_by_entity: dict[str, str] = {}
        if not shards:
            return

        first_party_path_by_sid = {
            sf.identity: sf.path for sf in scope.source_files if sf.disposition == FIRST_PARTY
        }
        outside_sids = {sf.identity for sf in scope.source_files if sf.disposition != FIRST_PARTY}
        outside_paths = {sf.path for sf in scope.source_files if sf.disposition != FIRST_PARTY}
        sid_by_path: dict[str, str] = {}
        for sid, path in first_party_path_by_sid.items():
            for pv in _debug_path_variants(path, self._vendored):
                sid_by_path.setdefault(pv, sid)

        layout_buckets: dict[
            tuple[str, str],
            list[tuple[tuple[int, int, str, str], tuple[str, int], str]],
        ] = defaultdict(list)
        inline_buckets: dict[
            tuple[str, str],
            list[tuple[tuple[int, str, int, str, str], tuple[str, str, str, int], str]],
        ] = defaultdict(list)

        store = scope.store
        for shard in shards:
            shard_sha = scope.shard_sha256(shard)
            shard_rows: list[tuple[str, str, str, str | None, str, str | None, str, Mapping[str, Any], str | None, int | None]] = []
            used_sql = False
            if hasattr(store, "_open_shard"):
                with closing(store._open_shard(shard)) as db:
                    has_ds = (
                        db.execute(
                            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='debug_symbol_records'"
                        ).fetchone()
                        is not None
                    )
                    if has_ds:
                        used_sql = True
                        sql = (
                            "SELECT d.identity, d.artifact_identity, d.record_kind, d.source_identity, "
                            "d.native_key, d.parent_key, e.name, e.payload_json, l.path, l.start_line "
                            "FROM debug_symbol_records d "
                            "JOIN entities e ON e.identity = d.identity "
                            "LEFT JOIN locations l ON l.entity_id = d.identity "
                            "WHERE d.record_kind IN ('compilation_unit', 'symbol', 'type_layout', 'inline_frame') "
                            "ORDER BY d.identity"
                        )
                        for eid, art_id, rkind, src_id, nkey, pkey, ename, pjson, lpath, sline in db.execute(sql):
                            try:
                                pdata = json.loads(pjson) if pjson else {}
                            except ValueError:
                                continue
                            if isinstance(pdata, Mapping):
                                shard_rows.append((
                                    str(eid),
                                    str(art_id or ""),
                                    str(rkind or ""),
                                    src_id if isinstance(src_id, str) else None,
                                    str(nkey or ""),
                                    pkey if isinstance(pkey, str) else None,
                                    str(ename or ""),
                                    pdata,
                                    lpath if isinstance(lpath, str) else None,
                                    sline if isinstance(sline, int) and not isinstance(sline, bool) else None,
                                ))
            if not used_sql:
                for row in store.entities((shard,), kinds=("compile_unit", "symbol", "ir_entity")):
                    pdata = row["payload"] if isinstance(row.get("payload"), Mapping) else {}
                    rkind = str(pdata.get("record_kind") or "")
                    if rkind not in {"compilation_unit", "symbol", "type_layout", "inline_frame"}:
                        continue
                    loc = row.get("location") if isinstance(row.get("location"), Mapping) else {}
                    lpath = loc.get("path") if isinstance(loc.get("path"), str) else None
                    sline = loc.get("start_line")
                    shard_rows.append((
                        str(row["identity"]),
                        str(pdata.get("artifact_identity") or ""),
                        rkind,
                        pdata.get("source_identity") if isinstance(pdata.get("source_identity"), str) else None,
                        str(pdata.get("native_key") or ""),
                        pdata.get("parent_key") if isinstance(pdata.get("parent_key"), str) else None,
                        str(row.get("name") or ""),
                        pdata,
                        lpath,
                        sline if isinstance(sline, int) and not isinstance(sline, bool) else None,
                    ))

            parent_map: dict[tuple[str, str], tuple[str, str | None, str]] = {}
            for _eid, art_id, rkind, _src_id, nkey, pkey, ename, _pdata, _lpath, _sline in shard_rows:
                if art_id and nkey:
                    parent_map[(art_id, nkey)] = (rkind, pkey, ename)

            def _ancestors(art_id: str, start_pkey: str | None) -> tuple[set[str], set[str], str]:
                cu_keys: set[str] = set()
                sym_keys: set[str] = set()
                nearest_sym = ""
                if not art_id or not start_pkey:
                    return cu_keys, sym_keys, nearest_sym
                cu_keys.add(start_pkey)
                seen: set[str] = set()
                cur: str | None = start_pkey
                while cur is not None and cur not in seen:
                    seen.add(cur)
                    info = parent_map.get((art_id, cur))
                    if info is None:
                        break
                    p_rkind, p_next, p_ename = info
                    if p_rkind == "compilation_unit":
                        cu_keys.add(cur)
                    elif p_rkind == "symbol":
                        sym_keys.add(cur)
                        if not nearest_sym and p_ename:
                            nearest_sym = p_ename
                    cur = p_next
                return cu_keys, sym_keys, nearest_sym

            cu_keys_by_pair: dict[tuple[str, str], set[tuple[str, str]]] = defaultdict(set)
            sym_keys_by_pair: dict[tuple[str, str], set[tuple[str, str]]] = defaultdict(set)
            sig_type_keys: dict[str, set[tuple[str, str]]] = defaultdict(set)

            for _eid, art_id, rkind, src_id, nkey, pkey, ename, pdata, lpath, _sline in shard_rows:
                if rkind not in {"compilation_unit", "symbol"}:
                    continue
                eff_path = lpath or (pdata.get("source_path") if isinstance(pdata.get("source_path"), str) else None)
                if isinstance(eff_path, str) and eff_path:
                    if is_system_or_builtin_path(eff_path) or is_third_party_path(eff_path, self._vendored):
                        continue
                    rel_clean = eff_path.strip().replace("\\", "/").lstrip("/").removeprefix("source/")
                    if rel_clean in outside_paths:
                        continue
                if src_id in outside_sids:
                    continue
                tkeys: set[tuple[str, str]] = set()
                for pv in _debug_path_variants(eff_path, self._vendored):
                    if pv.removeprefix("source/") not in outside_paths:
                        tkeys.add(("p", pv))
                    if pv in sid_by_path:
                        tkeys.add(("s", sid_by_path[pv]))
                if isinstance(src_id, str) and src_id.startswith(("asr:source_file:", "asr:source_span:")):
                    tkeys.add(("s", src_id))
                    if src_id in first_party_path_by_sid:
                        for pv in _debug_path_variants(first_party_path_by_sid[src_id], self._vendored):
                            tkeys.add(("p", pv))
                if rkind == "symbol" and ename.strip():
                    qname = str(pdata.get("qualified_name") or "")
                    lname = str(pdata.get("linkage_name") or "")
                    if not is_stdlib_or_compiler_symbol(ename.strip(), linkage_name=lname, qualified_name=qname):
                        unqual = ename.strip().split("::")[-1]
                        if unqual:
                            tkeys.add(("f", unqual))
                if not tkeys:
                    continue
                if rkind == "compilation_unit" and art_id and nkey:
                    cu_keys_by_pair[(art_id, nkey)] |= tkeys
                elif rkind == "symbol" and art_id and nkey:
                    sym_keys_by_pair[(art_id, nkey)] |= tkeys
                    cu_cands, _, _ = _ancestors(art_id, pkey)
                    for ck in cu_cands:
                        cu_keys_by_pair[(art_id, ck)] |= tkeys
                    for tok in _debug_sig_type_tokens(pdata.get("signature")):
                        sig_type_keys[tok] |= tkeys

            for eid, art_id, rkind, src_id, _nkey, pkey, ename, pdata, lpath, sline in shard_rows:
                if rkind not in {"type_layout", "inline_frame"}:
                    continue
                if not eid.startswith("asr:ir_entity:"):
                    continue
                try:
                    LogicalIdentity.parse(eid)
                except ValueError:
                    continue
                eff_path = lpath or (pdata.get("source_path") if isinstance(pdata.get("source_path"), str) else None)
                if isinstance(eff_path, str) and eff_path:
                    if is_system_or_builtin_path(eff_path) or is_third_party_path(eff_path, self._vendored):
                        continue
                    rel_clean = eff_path.strip().replace("\\", "/").lstrip("/").removeprefix("source/")
                    if rel_clean in outside_paths:
                        continue
                if src_id in outside_sids:
                    continue

                direct_tkeys: set[tuple[str, str]] = set()
                for pv in _debug_path_variants(eff_path, self._vendored):
                    if pv.removeprefix("source/") not in outside_paths:
                        direct_tkeys.add(("p", pv))
                    if pv in sid_by_path:
                        direct_tkeys.add(("s", sid_by_path[pv]))
                if isinstance(src_id, str) and src_id.startswith(("asr:source_file:", "asr:source_span:")):
                    direct_tkeys.add(("s", src_id))
                    if src_id in first_party_path_by_sid:
                        for pv in _debug_path_variants(first_party_path_by_sid[src_id], self._vendored):
                            direct_tkeys.add(("p", pv))

                cu_cands, sym_cands, nearest_sym = _ancestors(art_id, pkey)
                qname = str(pdata.get("qualified_name") or "").strip()
                lname = str(pdata.get("linkage_name") or "").strip()

                if rkind == "type_layout":
                    if not eff_path and is_stdlib_or_compiler_symbol(
                        ename, linkage_name=lname, qualified_name=qname
                    ):
                        continue
                    tkind = str(pdata.get("type_kind") or "structure_type")
                    if tkind in _DEBUG_PRIMITIVE_TYPE_KINDS or tkind not in _DEBUG_AGGREGATE_TYPE_KINDS:
                        continue
                    disp = (qname or ename).strip()[:160]
                    if not disp or disp.startswith(("source-name-sha256:", "<")):
                        continue
                    bsize = pdata.get("byte_size") if pdata.get("byte_size") is not None else pdata.get("size_bytes")
                    if not isinstance(bsize, int) or isinstance(bsize, bool) or bsize <= 0:
                        continue
                    raw_members = pdata.get("members") if isinstance(pdata.get("members"), (list, tuple)) else ()
                    valid_members = [m for m in raw_members if isinstance(m, Mapping)]
                    if tkind == "typedef" and not valid_members and not pdata.get("dimensions"):
                        continue
                    buf_prio = (
                        0
                        if any(m.get("array_bounds") or "[" in str(m.get("type") or "") for m in valid_members)
                        else 1
                    )
                    named_tkeys: set[tuple[str, str]] = set()
                    for probe in (ename, ename.split("::")[-1], qname, qname.split("::")[-1]):
                        if probe:
                            named_tkeys |= sig_type_keys.get(probe, set())
                    cu_tkeys: set[tuple[str, str]] = set()
                    for ck in cu_cands:
                        cu_tkeys |= cu_keys_by_pair.get((art_id, ck), set())
                    for sk in sym_cands:
                        cu_tkeys |= sym_keys_by_pair.get((art_id, sk), set())
                    tier0 = direct_tkeys | named_tkeys
                    tier1 = cu_tkeys - tier0
                    if not tier0 and not tier1:
                        continue
                    self._shard_by_entity[eid] = shard_sha
                    dedup_tl = (disp, int(bsize))
                    # One tuple per tier, shared by every key: a large program has tens of millions of entries.
                    entry_tier0 = ((0, buf_prio, disp, eid), dedup_tl, eid)
                    entry_tier1 = ((1, buf_prio, disp, eid), dedup_tl, eid)
                    for tk in tier0:
                        layout_buckets[tk].append(entry_tier0)
                    for tk in tier1:
                        layout_buckets[tk].append(entry_tier1)
                else:
                    if pdata.get("inlinee_is_system") is True or pdata.get("inlinee_is_third_party") is True:
                        continue
                    if is_stdlib_or_compiler_symbol(ename, linkage_name=lname, qualified_name=qname):
                        continue
                    disp = (qname or ename).strip()[:160]
                    if not disp or disp.startswith(("source-name-sha256:", "<")):
                        continue
                    sym_tkeys: set[tuple[str, str]] = set()
                    for sk in sym_cands:
                        sym_tkeys |= sym_keys_by_pair.get((art_id, sk), set())
                    cu_tkeys_if: set[tuple[str, str]] = set()
                    for ck in cu_cands:
                        cu_tkeys_if |= cu_keys_by_pair.get((art_id, ck), set())
                    tier0_if = direct_tkeys
                    tier1_if = (sym_tkeys | cu_tkeys_if) - tier0_if
                    if not tier0_if and not tier1_if:
                        continue
                    self._shard_by_entity[eid] = shard_sha
                    raw_line = sline if sline is not None else pdata.get("line")
                    line_val = int(raw_line) if isinstance(raw_line, int) and not isinstance(raw_line, bool) and raw_line > 0 else 0
                    path_str = eff_path[:240] if isinstance(eff_path, str) and eff_path else ""
                    dedup_if = (disp, nearest_sym[:160], path_str, line_val)
                    frame_tier0 = ((0, path_str, line_val, disp, eid), dedup_if, eid)
                    frame_tier1 = ((1, path_str, line_val, disp, eid), dedup_if, eid)
                    for tk in tier0_if:
                        inline_buckets[tk].append(frame_tier0)
                    for tk in tier1_if:
                        inline_buckets[tk].append(frame_tier1)

        for tk in sorted(set(layout_buckets) | set(inline_buckets)):
            seen_tl: set[tuple[str, int]] = set()
            deduped_tl: list[tuple[tuple[int, int, str, str], str]] = []
            for skey, dkey, eid in layout_buckets.get(tk, ()):
                if dkey not in seen_tl:
                    seen_tl.add(dkey)
                    deduped_tl.append((skey, eid))
            deduped_tl.sort(key=lambda pair: pair[0])

            seen_if: set[tuple[str, str, str, int]] = set()
            deduped_if: list[tuple[tuple[int, str, int, str, str], str]] = []
            for skey_if, dkey_if, eid in inline_buckets.get(tk, ()):
                if dkey_if not in seen_if:
                    seen_if.add(dkey_if)
                    deduped_if.append((skey_if, eid))
            deduped_if.sort(key=lambda pair: pair[0])

            inline_quota = (
                min(len(deduped_if), 8)
                if deduped_tl
                else min(len(deduped_if), MAX_DEBUG_ENTITIES_PER_SOURCE)
            )
            layout_quota = MAX_DEBUG_ENTITIES_PER_SOURCE - inline_quota
            pool = [
                *(eid for _, eid in deduped_tl[:layout_quota]),
                *(eid for _, eid in deduped_if[:inline_quota]),
                *(eid for _, eid in deduped_tl[layout_quota:]),
                *(eid for _, eid in deduped_if[inline_quota:]),
            ]
            chosen: list[str] = []
            seen_eids: set[str] = set()
            for eid in pool:
                if len(chosen) >= MAX_DEBUG_ENTITIES_PER_SOURCE:
                    break
                if eid not in seen_eids:
                    seen_eids.add(eid)
                    chosen.append(eid)
            if not chosen:
                continue
            final_tuple = tuple(sorted(chosen))
            kind_tag, val = tk
            if kind_tag == "p":
                self._by_path[val] = final_tuple
            elif kind_tag == "s":
                self._by_source_id[val] = final_tuple
            elif kind_tag == "f":
                self._by_fn_name[val] = final_tuple

    def for_scope(
        self,
        *,
        source_ids: Iterable[str] = (),
        paths: Iterable[str] = (),
        function_names: Iterable[str] = (),
    ) -> tuple[tuple[str, ...], tuple[str, ...]]:
        if not self.available:
            return (), ()
        matched: set[str] = set()
        for sid in source_ids:
            if isinstance(sid, str) and sid in self._by_source_id:
                matched.update(self._by_source_id[sid])
        for raw_p in paths:
            for pv in _debug_path_variants(raw_p, self._vendored):
                if pv in self._by_path:
                    matched.update(self._by_path[pv])
        for fn in function_names:
            if isinstance(fn, str) and fn.strip():
                unqual = fn.strip().split("::")[-1]
                if unqual in self._by_fn_name:
                    matched.update(self._by_fn_name[unqual])
        if not matched:
            return (), ()
        ordered = tuple(sorted(matched))
        shards = tuple(sorted({self._shard_by_entity[eid] for eid in ordered if eid in self._shard_by_entity}))
        return ordered, shards


class _Assembler:
    def __init__(self, scope: AcceptedScope, settings: PackageSettings, collection: LeadCollection,
                 cwe_reference: CweReference | None = None, graph_settings: GraphSettings | None = None,
                 slice_sources: Any = None, *, admitted_ids: Iterable[str] = ()):
        self.scope = scope
        self.admitted_ids: frozenset[str] = frozenset(admitted_ids)
        self._source_text_cache: dict[str, tuple[tuple[str, ...], str] | None] = {}
        self.unit_windows: dict[str, UnitWindows] = {}
        # Compact tool paths of the observations of recently read files, by (shard name, shard id, path).
        self._tool_paths: OrderedDict[tuple[str, str, str], dict[str, dict[str, Any]]] = OrderedDict()
        self._source_identities: dict[str, str] | None = None
        self.slice_strategies = load_slice_strategies(settings.slice_strategies)
        if slice_sources is None:
            try:
                slice_sources = AcceptedSliceSources(scope)
            except Exception as exc:  # noqa: BLE001 - without sources a slice keeps its anchors and names the gap
                if shows_machine_fault(exc):
                    raise
                slice_sources = UnavailableSliceSources(f"slice sources unavailable: {type(exc).__name__}")
        self.slice_sources = slice_sources
        self.bound_counts: Counter[str] = Counter()
        self.settings = settings
        self.graph_settings = graph_settings if graph_settings is not None else GraphSettings()
        self.build_context = BuildContext(scope)
        self.artifacts = ArtifactContext(scope)
        self.artifact_context = {
            lead.observation_id: self.artifacts.for_lead(lead, limit=settings.max_context_entries)
            for lead in collection.leads if any(role == "artifact" for _, role in lead.related)
        }
        self.at_location: dict[tuple[str, int], list[Lead]] = defaultdict(list)
        for lead in collection.leads:
            if lead.path and lead.start_line:
                self.at_location[(lead.path, lead.start_line)].append(lead)
        self.collection = collection
        # Source identities outside the first-party disposition: no hunt menu or hunt scope may name one.
        self.outside_scope_ids = frozenset(item.identity for item in scope.source_files
                                           if item.disposition != FIRST_PARTY)
        self.correlation_hashes = tuple(sorted(str(item["sha256"]) for item in collection.correlation_shards))
        self.extra_gaps: list[ScopeGap] = []
        self.threat_links = ThreatLinks.load(scope)
        if not self.threat_links.available:
            self.extra_gaps.append(ScopeGap(
                THREAT_LINKS, "packages", "missing",
                "the accepted index has no threat boundary facts; no package names a trust boundary or a check that "
                "the threat model points at"))
        self.priority_routes = _priority_routes(scope)
        self.priority_by_key = _routing_index(self.priority_routes)
        self.unit_contexts: dict[str, UnitContext] = {}
        self.cwe_reference = cwe_reference
        self.reference_weaknesses = _reference_weaknesses(scope)
        self.graph = GraphContext(scope)
        self.memory = MemoryContext(scope, max_entries=settings.max_memory_context_entries)
        self.debug_symbols = _DebugSymbolContext(scope)
        self.bounded_analysis = BoundedAnalysisContext(scope)
        self.sca_reachability = _ScaReachabilityContext(scope)
        self.routing_tags: dict[str, list[ContextEntry]] = defaultdict(list)
        self.tag_names: dict[str, str] = {}
        self.tag_reach: dict[str, str | tuple[tuple[str, int, int], ...]] = {}
        # What the context documents say about an entry besides its identity, and the entries as they are listed.
        self.entry_names: dict[str, dict[str, Any]] = {}
        self.stored_names: dict[tuple[str, str], dict[str, Any]] = {}
        self.listed_entries: dict[tuple[str, str, str | None], dict[str, Any]] = {}
        self.tags_on_tool_results: set[str] = set()
        # Collation facets (T-5008) by subject logical id, path and component id: tag, basis, ids.
        self.facet_rows: dict[str, list[dict[str, Any]]] = defaultdict(list)
        self.control_context: dict[tuple[str, str], list[ContextEntry]] = defaultdict(list)
        self.document_context: dict[str, list[ContextEntry]] = defaultdict(list)
        self.document_gaps: list[ScopeGap] = []
        from appsec_review.indexing.products import control_evidence_candidate, load_control_assessment
        control_cache: dict[str, Any] = {}
        control_rows = (
            scope.control_evidence_rows()
            if hasattr(scope, "control_evidence_rows")
            else tuple(
                (row, str(shard["name"]), str(shard.get("shard_id", "default")), scope.shard_sha256(shard))
                for shard in scope.producer("control_evidence").shards
                for row in scope.store.entities((shard,), kinds=("precomputed_fact",))
            )
        )
        for row, _shard_name, _shard_id, shard_sha in control_rows:
            result = row["payload"].get("result", {})
            if result.get("assessment_mode") != "assessment":
                continue
            result = load_control_assessment(scope.run_root, scope.target_snapshot, result, cache=control_cache)
            if not control_evidence_candidate(result):
                continue
            if result.get("failures") and not result.get("failures_beyond_fact_bound"):
                result = _around_failures(result)
            owners = (result.get("failure") or {}).get("components") or [str(result.get("component_id"))]
            resolved = {item["source_identity"] for item in result["evidence"] if item["resolved"]}
            sources: dict[str, str] = {}
            for item in result["obligations"]:
                if not item["obligation"].get("supported") or not item["obligation"].get("subject_id"):
                    continue
                for assessment in (item, item.get("independent_assessment") or {}):
                    for check in assessment.get("citation_checks", ()):
                        ref = check.get("reference", {})
                        if (check.get("subject_binding") is True and check.get("resolution") == "resolved"
                                and ref.get("source_identity") in resolved):
                            source = scope.source_for(ref.get("locator", {}).get("path"))
                            if source:
                                sources[source.identity] = source.path
            for source_id, path in sorted(sources.items()):
                for owner in sorted({owner for cid in owners for owner in scope.review_components(cid, path)}):
                    self.control_context[(owner, source_id)].append(context_entry(
                        row["identity"], "control_context", shard_sha, control_assessment=result))
        for shard in scope.producer("security_tagging").shards:
            for row in scope.store.entities((shard,), kinds=("tag_assignment",)):
                subject = row["payload"].get("subject") or {}
                keys = [subject.get("logical_id"), subject.get("path")]
                if subject.get("kind") == "component":
                    keys.append(subject.get("component_id"))
                payload = row["payload"]
                # The entity name carries the tag: the index sanitizer redacts payload strings that look like
                # secrets (``asset:credentials``, ``asset:session-tokens``), the name column does not.
                tag = row.get("name") if isinstance(row.get("name"), str) and ":" in str(row.get("name")) \
                    else payload.get("tag")
                namespace = tag.split(":", 1)[0] if isinstance(tag, str) else None
                if isinstance(tag, str) and tag:
                    self.tag_names[row["identity"]] = tag
                    self.tag_reach[row["identity"]] = _tag_reach(subject, payload.get("evidence"))
                    self.entry_names[row["identity"]] = {
                        "tag": tag, **_place(row["location"] or {"path": subject.get("path")})}
                    if subject.get("kind") == "tool_observation":
                        self.tags_on_tool_results.add(row["identity"])
                for key in {key for key in keys if isinstance(key, str) and key}:
                    self.routing_tags[key].append(context_entry(row["identity"], "tag",
                                                               shard_sha256=scope.shard_sha256(shard)))
                    if namespace in COLLATION_NAMESPACES and isinstance(tag, str):
                        self.facet_rows[key].append({
                            "identity": row["identity"], "tag": tag, "namespace": namespace,
                            "basis": str(payload.get("basis") or "declared"),
                            "assignment_id": str(payload.get("assignment_id") or row["identity"]),
                            "subject": str(subject.get("logical_id") or ""),
                            "subject_kind": str(subject.get("kind") or "")})

    def load_document_navigation(self) -> None:
        """Late provisional context shares the existing bounded context lane, not scanner admission."""
        shards = [shard for shard in self.scope.shards
                  if shard["name"] == "precomputed"
                  and shard.get("producer", {}).get("job") == "job_document_issue_analysis"]
        if not shards:
            self.document_gaps.append(ScopeGap(
                "job_document_issue_analysis", "document_navigation", "missing",
                "accepted document navigation is unavailable; document review coverage is unknown"))
        for shard in shards:
            for coverage in self.scope.store.coverage((shard,)):
                if coverage["status"] != "complete":
                    self.document_gaps.append(ScopeGap(
                        "job_document_issue_analysis", "document_navigation", "partial",
                        coverage["gap"] or "document navigation remains provisional"))
            for row in self.scope.store.entities((shard,), kinds=("precomputed_fact",)):
                payload = row["payload"]
                result = payload.get("result") or {}
                if (payload.get("fact_type") not in {"document_drift", "document_mapping"}
                        or result.get("authority") != "provisional_navigation_lead"):
                    raise IntegrityError("document navigation projection is not provisional")
                paths = {payload.get("subject_path")}
                if payload["fact_type"] == "document_mapping":
                    paths.update(source.get("location", {}).get("path")
                                 for source in result.get("source_evidence", ())
                                 if source.get("index") == "source" and source.get("location"))
                paths = {path for path in paths if path and self.scope.source_for(path) is not None}
                if not paths:
                    self.document_gaps.append(ScopeGap(
                        "job_document_issue_analysis", row["identity"], "unavailable",
                        "document navigation has no accepted source unit; no implementation claim is admitted"))
                    continue
                for path in sorted(paths):
                    self.document_context[path].append(context_entry(
                        row["identity"], "control_context", self.scope.shard_sha256(shard)))
        self.extra_gaps.extend(self.document_gaps)

    def document_entries(self, paths: Iterable[str]) -> list[ContextEntry]:
        return [entry for path in sorted(set(paths)) for entry in self.document_context.get(path, ())]

    def unit_facets(self, component_id: str, source_ids: Iterable[str], paths: Iterable[str]) -> dict[str, Any]:
        """``unit-facets/1``: the unit's facet tags (union over its files and component) and target classes.

        Each tag row carries the strongest basis, the number of distinct subjects and the assignment ids,
        so a worker can ``trace`` any facet to the line or the assignment it rests on. Routing data only.
        """
        rows: dict[str, dict[str, Any]] = {}
        targets: set[str] = set()
        for key in sorted({component_id, *source_ids, *paths}):
            for item in self.facet_rows.get(key, ()):
                if item["namespace"] == TARGET_NAMESPACE:
                    if item["subject_kind"] == "component":
                        targets.add(item["tag"])
                    continue
                row = rows.setdefault(item["tag"], {"tag": item["tag"], "namespace": item["namespace"],
                                                   "basis": item["basis"], "subjects": set(),
                                                   "assignment_ids": set(), "entity_ids": set()})
                if BASIS_RANK.get(item["basis"], 0) > BASIS_RANK.get(row["basis"], 0):
                    row["basis"] = item["basis"]
                row["subjects"].add(item["subject"])
                row["assignment_ids"].add(item["assignment_id"])
                row["entity_ids"].add(item["identity"])
        present = set(rows)
        obligations = [{"obligation": name, "basis_tags": sorted(present & set(tags))}
                       for name, tags in sorted(FACET_OBLIGATIONS.items()) if present & set(tags)]
        return {"rule": UNIT_FACETS_RULE, "obligation_rule": HUNT_FACET_OBLIGATION_RULE,
                "tags": [{"tag": row["tag"], "namespace": row["namespace"], "basis": row["basis"],
                          "subjects": len(row["subjects"]), "assignment_ids": sorted(row["assignment_ids"]),
                          "entity_ids": sorted(row["entity_ids"])}
                         for _tag, row in sorted(rows.items())],
                "target_classes": sorted(targets), "obligations": obligations}

    def scoped_tags(self, component_id: str, source_ids: Iterable[str], paths: Iterable[str]) -> list[ContextEntry]:
        return [entry for key in {component_id, *source_ids, *paths} for entry in self.routing_tags.get(key, ())]

    def routing_names(self, tags: Iterable[ContextEntry], leads: Iterable[Lead]) -> dict[str, list[str]]:
        """The names of a lead package's tags by how near they are to its leads: on a lead's own line, elsewhere in
        its files, or only on the component as a whole. A package that shows few of its tags is routed by all."""
        lines = {(lead.path, lead.start_line) for lead in leads if lead.path and lead.start_line}
        names: dict[str, set[str]] = {"line": set(), "file": set(), "component": set()}
        for entry in tags:
            if (name := self.tag_names.get(entry.id)) is None:
                continue
            reach = self.tag_reach[entry.id]
            if isinstance(reach, str):
                names[reach].add(name)
            else:
                names["line" if any(path == at and first <= line <= last for path, first, last in reach
                                    for at, line in lines) else "file"].add(name)
        return {key: sorted(value) for key, value in names.items()}

    def scoped_controls(self, component_id: str, source_ids: Iterable[str]) -> list[ContextEntry]:
        entries = {entry.id: entry for source_id in source_ids
                   for entry in self.control_context.get((component_id, source_id), ())}
        return [entries[key] for key in sorted(entries)]

    def corroboration(self, lead: Lead) -> tuple[list[NeighborhoodRow], int]:
        """Other observations on the lead's own line, strongest first, bounded by ``MAX_CORROBORATION``."""
        if not lead.path or not lead.start_line:
            return [], 0
        others = sorted((item for item in self.at_location.get((lead.path, lead.start_line), ())
                         if item.observation_id != lead.observation_id),
                        key=lambda item: (SEVERITY_ORDER[item.reported_severity], item.observation_id))
        rows = [NeighborhoodRow(item.observation_id, "corroboration", f"{item.scanner} {item.rule_id}: "
                                f"{(item.message or '')[:120]}".strip(), item.start_line,
                                {"scanner": item.scanner, "rule": item.rule_id,
                                 "severity": item.reported_severity, "relation": "same_location"})
                for item in others[:MAX_CORROBORATION]]
        return rows, max(0, len(others) - MAX_CORROBORATION)

    def lead_neighborhood(self, lead: Lead, subject: str, unit_id: str | None
                          ) -> tuple[dict[str, Any], list[ContextEntry], list[ScopeGap]]:
        """Neighborhood record, context entries and gaps of a lane A lead."""
        record, entries, gaps = self.graph.neighborhood(lead.observation_id, lead.path, lead.start_line,
                                                        self.graph_settings, subject)
        if record["bound"]["kind"] == "dataflow_path":
            record["slice"], slice_gaps = self.lead_slice(record["bound"]["paths"])
            gaps.extend(slice_gap(reason, subject) for reason in slice_gaps)
        elif lead.reported_flow:
            gaps = [gap for gap in gaps if not gap.reason.startswith(GAP_PATH_UNAVAILABLE)]
            tool_path = self.tool_path(lead)
            if tool_path is not None:
                record["tool_path"] = tool_path       # its gap depends on the byte budget: ``finding_leads``
            else:
                gaps.append(ScopeGap(SLICE_PRODUCER, subject, "unavailable",
                                     unread_tool_path_gap(record["bound"]["call_depth"])))
        rows, dropped = self.corroboration(lead)
        record["corroboration"] = [row.record() for row in rows]
        record["omitted"]["corroboration"] = dropped
        entries.extend(context_entry(row.ref, row.role) for row in rows)
        build = self.build_context.summary(lead.path)
        art_ids = [ident for ident, role in lead.related if role == "artifact"]
        bin_hardening = self.artifacts.hardening_for(artifact_ids=art_ids, build_unit_id=unit_id)
        if build is not None:
            if bin_hardening:
                existing_h = list(build.get("hardening") or ())
                build = {**build, "hardening": [*existing_h, *(h for h in bin_hardening if h not in existing_h)]}
            record["build"] = build
            entries.append(context_entry(build["ref"], "build"))
        else:
            unit_obj = next((u for u in self.scope.build_units if u.build_unit_id == unit_id), None) if unit_id else None
            fallback_ref = (
                unit_obj.identity
                if unit_obj is not None and str(getattr(unit_obj, "identity", "")).startswith("asr:")
                else (art_ids[0] if art_ids else None)
            )
            if bin_hardening and fallback_ref:
                record["build"] = {
                    "rule": BUILD_RULE,
                    "ref": fallback_ref,
                    "compiler": None,
                    "flags": [],
                    "flags_omitted": 0,
                    "hardening": list(bin_hardening),
                    "actions": 1,
                    "complete": True,
                }
            elif lead.path and Path(lead.path).suffix.lower() in C_FAMILY_SUFFIXES:
                gaps.append(ScopeGap("build_provenance", subject, "unavailable" if self.build_context.available else "missing",
                                     "no accepted build command fact compiles this file; compiler, flags and hardening are "
                                     "unknown for it, not absent"))
        return record, entries, gaps

    def tool_path(self, lead: Lead) -> dict[str, Any] | None:
        """The bounded path the lead's own observation reported (``package-tool-path/1``), or None.

        Observations are read one file at a time through the path index, and only their compact paths are kept.
        """
        if not lead.path:
            return None
        key = (lead.shard_name, lead.shard_id, lead.path)
        if key not in self._tool_paths:
            if self._source_identities is None:
                self._source_identities = {item.path: item.identity for item in self.scope.source_files}
            shards = self.scope.select(lambda shard: shard["name"] == lead.shard_name
                                       and str(shard.get("shard_id", "default")) == lead.shard_id)
            found: dict[str, dict[str, Any]] = {}
            for row in self.scope.store.entities(shards, kinds=("tool_observation",), paths=[lead.path]):
                compact = compact_tool_path(row["identity"], scanner_of(row["payload"]), row["payload"],
                                            self._source_identities)
                if compact is not None:
                    found[row["identity"]] = compact
            self._tool_paths[key] = found
            while len(self._tool_paths) > 1 and sum(map(len, self._tool_paths.values())) > MAX_CACHED_TOOL_PATHS:
                self._tool_paths.popitem(last=False)
        self._tool_paths.move_to_end(key)
        return self._tool_paths[key].get(lead.observation_id)

    def merged_neighborhood(self, built: Sequence[tuple[dict[str, Any], list[ContextEntry], list[ScopeGap]]],
                            members: set[str], subject: str
                            ) -> tuple[dict[str, Any], list[ContextEntry], list[ScopeGap]]:
        """One neighborhood for the leads of one defect site: the anchor lead's record, with every other
        member's rows, entries and gaps folded in.

        Rows merge by identity per section and the omitted counts add up. A member with correlated dataflow
        paths makes the merged bound ``dataflow_path`` over the union of the paths, and the slice is then
        recomposed over that union. The anchor keeps its function and chain unless it has none and a member
        does. Members are menu entries, so they leave the corroboration rows. The members' own tool paths are
        kept together, bounded, whatever the merged bound is.
        """
        record, entries, gaps = built[0]
        tool_path = merge_tool_paths(item[0].get("tool_path") for item in built)
        if tool_path is not None:
            record["tool_path"] = tool_path
        entries = list(entries)
        gaps = list(gaps)
        paths_before = list(record["bound"]["paths"])
        for other, other_entries, other_gaps in built[1:]:
            for section in NEIGHBORHOOD_SECTIONS:
                seen = {row["ref"] for row in record[section]}
                record[section].extend(row for row in other[section] if row["ref"] not in seen)
                record["omitted"][section] = record["omitted"].get(section, 0) + other["omitted"].get(section, 0)
            if other["bound"]["kind"] == "dataflow_path":
                if record["bound"]["kind"] != "dataflow_path":
                    record["bound"] = {"kind": "dataflow_path", "paths": list(other["bound"]["paths"]), "call_depth": None}
                else:
                    record["bound"]["paths"] = sorted({*record["bound"]["paths"], *other["bound"]["paths"]})
            if not record["chain"]["reached"] and other["chain"]["reached"]:
                record["chain"] = other["chain"]
            for key in ("function", "build"):
                if record.get(key) is None and other.get(key) is not None:
                    record[key] = other[key]
            known = {(item.role, item.id) for item in entries}
            entries.extend(item for item in other_entries if (item.role, item.id) not in known)
            gaps.extend(other_gaps)
        record["corroboration"] = [row for row in record["corroboration"] if row["ref"] not in members]
        entries = [item for item in entries if not (item.role == "corroboration" and item.id in members)]
        if record["bound"]["kind"] == "dataflow_path" and list(record["bound"]["paths"]) != paths_before:
            record["slice"], slice_gaps = self.lead_slice(list(record["bound"]["paths"]))
            gaps.extend(slice_gap(reason, subject) for reason in slice_gaps)
        return record, entries, gaps

    def lead_slice(self, paths: list[str]) -> tuple[dict[str, Any], list[str]]:
        """The ``package-slice/2`` record composed from ``paths`` and the slice gaps (record order).

        Facade gaps of the slice's files are added to the record; an unexpected error keeps an empty slice
        with a named ``slice_strategy_failed`` gap rather than failing the package."""
        start = getattr(self.slice_sources, "start_slice", None)
        if callable(start):
            start()
        try:
            request, anchor_gaps = slice_anchors.build_request(
                self.graph.slice_paths(paths), self.slice_sources, max_function_lines=MAX_FUNCTION_LINES,
                function_headers=self.graph.function_headers())
            result = compose_slice(request, self.slice_strategies, self.settings.slice_budget,
                                   inherited_gaps=anchor_gaps, paths=paths)
            found = result.record()
            facade = getattr(self.slice_sources, "gaps", None)
            if callable(facade):
                found["gaps"] = sorted({*found["gaps"], *facade({span.path for span in request.functions})})
        except Exception as exc:  # noqa: BLE001 - a slice failure is a named gap, never a package failure
            if shows_machine_fault(exc):
                raise
            found = {"rule": SLICE_RULE, "paths": sorted(paths), "functions": [], "strategies": [],
                     "omitted": {"lines": 0}, "gaps": [f"{GAP_FAILED}: compose: {type(exc).__name__}"]}
        return found, list(found["gaps"])

    # Byte-trim order of a finding-lead package (run 2026-11-16-0005 trimmed every neighborhood section to nothing,
    # the content the package exists to carry, before a single tag or precomputed context entry): capped context
    # entries go first, tags and precomputed signals before derived graph context and the component last; then
    # neighborhood rows and slice lines, least valuable first; the anchor floor (``neighborhood_floor``) goes last
    # of all and only with a named gap.
    CONTEXT_TRIM_ORDER = ("tag", "control_context", "openssf_scorecard", "dependency", "test_coverage",
                          "profile_hotspot", "priority", "history", "hotspot", "trust_boundary", "model_check",
                          "caller", "flow", "duplicate_of",
                          "points_to", "indirect_call", "memory_object", "range", "guard", "path", "entry_point",
                          "sink", "artifact", "source", "build_unit", "component")
    NEIGHBORHOOD_TRIM_ORDER = ("corroboration", "callees", "callers", "slice", "flows", "ranges", "guards", "entries",
                               "sinks")

    @staticmethod
    def trim_context(capped: list[ContextEntry]) -> str | None:
        """Drop the least valuable capped context entry (non-gap ``control_context`` first, then ``CONTEXT_TRIM_ORDER``
        while preserving adverse OWASP gaps ahead of ``caller``, and ``component`` last; ties by inverse tier and id)."""
        if not capped:
            return None
        order = {role: number + 1 for number, role in enumerate(_Assembler.CONTEXT_TRIM_ORDER)}
        default = order["caller"]
        adverse_control_rank = order["hotspot"] + 0.5

        def _trim_key(number: int) -> tuple[float, int, str]:
            entry = capped[number]
            if entry.role == "control_context":
                role_rank = adverse_control_rank if _is_adverse_control_assessment(entry.control_assessment) else 0.0
            else:
                role_rank = float(order.get(entry.role, default))
            return (role_rank, -_Assembler._context_order(entry)[1], entry.id)

        index = min(range(len(capped)), key=_trim_key)
        role = capped[index].role
        del capped[index]
        return role

    @staticmethod
    def trim_neighborhood(record: dict[str, Any], entries: list[ContextEntry],
                          floor: frozenset[str] = frozenset()) -> str | None:
        """Drop the least valuable neighborhood row or slice line outside ``floor`` to respect ``max_package_bytes``
        and return the section trimmed (``slice`` for a slice line), or None when only floor rows remain.

        ``NEIGHBORHOOD_TRIM_ORDER``: corroboration, callees and callers go before the slice's non-anchor lines
        (lowest precision, then highest line; path anchors stay), then flows, ranges, guards, entries and sinks,
        the last row of a section first. A context entry stays while any row the view still labels names its
        identity: the sections and the entry chain (run 2026-11-16-0005 trimmed an ``entries`` row whose entry
        point the chain still showed as E1, so the cell was denied ``expand`` on a label its own view presented)."""
        for section in _Assembler.NEIGHBORHOOD_TRIM_ORDER:
            if section == "slice":
                if trim_slice(record):
                    return section
                continue
            rows = record[section]
            index = next((number for number in range(len(rows) - 1, -1, -1) if rows[number]["ref"] not in floor), None)
            if index is None:
                continue
            row = rows.pop(index)
            record["omitted"][section] += 1
            chain = record.get("chain") if isinstance(record.get("chain"), Mapping) else {}
            shown = {other["ref"] for name in NEIGHBORHOOD_SECTIONS for other in record[name]}
            shown |= {other["ref"] for key in ("hops", "entries") for other in chain.get(key, ())}
            entries[:] = [item for item in entries if item.id != row["ref"] or item.role == "build"
                          or item.id in shown]
            return section
        return None

    @classmethod
    def _without_routing_rows(cls, neighborhood: Mapping[str, Any], campaign: Mapping[str, Any] | None, count: int
                              ) -> tuple[Mapping[str, Any], Mapping[str, Any] | None, Counter, int]:
        """Copies of a hunt package's neighborhood and campaign area without their ``count`` least valuable rows,
        the area's first, with the rows dropped per neighborhood section and the number of routing entries dropped."""
        if not count:
            return neighborhood, campaign, Counter(), 0
        left, area = count, dict(campaign) if campaign is not None else None
        for name in ("entry_points", "functions") if area is not None else ():
            kept = list(area.get(name) or ())
            area[name] = kept[:max(0, len(kept) - left)]
            left -= len(kept) - len(area[name])
        routes = count - left
        part, rows = copy.deepcopy(dict(neighborhood)), Counter()
        while left and (section := cls.trim_neighborhood(part, [])) is not None:
            rows[section] += 1
            left -= 1
        return part, area, rows, routes

    def neighborhood_floor(self, record: Mapping[str, Any], lead: Lead) -> frozenset[str]:
        """The rows the byte trim keeps while anything else can go: the sink rows on the anchor lead's line (else
        the nearest sink row), the guard and range rows of those sinks, every entry row and the chain's hops and
        entries. Cutting into the floor is recorded as a named gap (``trim_gaps``)."""
        sinks = [row["ref"] for row in record["sinks"]
                 if lead.start_line is not None and row.get("line") == lead.start_line]
        if not sinks and record["sinks"]:
            sinks = [record["sinks"][0]["ref"]]
        anchored = set(sinks)
        protected = set(sinks)
        for section in ("guards", "ranges"):
            for row in record[section]:
                fact = self.graph.facts.get(row["ref"])
                if fact is not None and fact.sink in anchored:
                    protected.add(row["ref"])
        protected.update(row["ref"] for row in record["entries"])
        chain = record.get("chain") if isinstance(record.get("chain"), Mapping) else {}
        protected.update(row["ref"] for key in ("hops", "entries") for row in chain.get(key, ()))
        return frozenset(protected)

    @staticmethod
    def trim_gaps(family: str, subject: str, context: Counter, rows: Counter, breached: Counter, *,
                  control_tier: int = 0, kept_context: int = 0,
                  neighborhood: Mapping[str, Any] | None = None) -> list[ScopeGap]:
        """The package's record of what the byte trim removed and why, one ``truncated`` gap per kind. ``kept_context``
        and ``neighborhood`` are what is left, so that each gap says how many were cut out of how many."""
        def breakdown(counter: Counter) -> str:
            return ", ".join(f"{key}={counter[key]}" for key in sorted(counter))
        gaps: list[ScopeGap] = []
        if control_tier > 0:
            gaps.append(ScopeGap(
                "owasp_control", subject, "truncated",
                f"OWASP control_assessment compacted at tier={control_tier} to respect max_package_bytes; "
                "full authority row remains pinned via workbench_reference"))
        if context:
            total = sum(context.values())
            gaps.append(ScopeGap(family, subject, "truncated",
                                 f"{total} of {total + kept_context} context entries omitted to respect "
                                 f"max_package_bytes, tags and precomputed signals first (by role: {breakdown(context)}); "
                                 "unit_context.jsonl lists all of them"))
        if rows:
            total = sum(rows.values())
            kept = sum(len((neighborhood or {}).get(section) or ()) for section in NEIGHBORHOOD_SECTIONS)
            kept += sum(len(function["lines"]) for function in ((neighborhood or {}).get("slice") or {}).get("functions", ()))
            gaps.append(ScopeGap("code_graph_neighborhood", subject, "truncated",
                                 f"{total} of {total + kept} neighborhood rows and slice lines omitted to respect max_package_bytes "
                                 f"after the context (by section: {breakdown(rows)})"
                                 + section_routes(rows, int((neighborhood or {}).get("call_depth") or 1))
                                 + ("; omitted_rows.jsonl lists them" if family == "lane_b_hunt" else "")))
        if breached:
            gaps.append(ScopeGap("code_graph_neighborhood", subject, "truncated",
                                 "the anchor floor was cut to respect max_package_bytes: the package no longer carries "
                                 f"the anchor site's full sinks, entries, guards and chain (by section: {breakdown(breached)})"))
        return gaps

    def weaknesses(self, lead: Lead) -> list[dict[str, Any]]:
        """Weakness blocks for the lead's rule CWEs and its advisories' NVD CWEs (bounded).

        ``cert_rule`` marks a CWE the scanner did not state: the reference map gives it for the rule's CERT id."""
        origins: dict[str, str] = {cwe: "cert_rule" if cwe in lead.mapped_cwe else "rule" for cwe in lead.rule_cwe}
        for cwe in advisory_reference.nvd_cwes(lead.advisory):
            origins.setdefault(cwe, "nvd")
        if not origins and lead.family == "dependency_advisory" and (
            self.sca_reachability.matching_signals(lead) or self.sca_reachability.matching_dependencies(lead)
        ):
            origins["CWE-1395"] = "rule"
        blocks = []
        for cwe in sorted(origins, key=lambda value: int(value[4:]))[:MAX_WEAKNESSES]:
            entry = self.cwe_reference.lookup(cwe) if self.cwe_reference is not None else None
            if entry is not None:
                blocks.append({"cwe_id": cwe, "name": entry.name, "abstraction": entry.abstraction,
                               "source": "mitre_catalog", "origin": origins[cwe]})
            elif cwe in self.reference_weaknesses:
                name, abstraction = self.reference_weaknesses[cwe]
                blocks.append({"cwe_id": cwe, "name": name, "abstraction": abstraction,
                               "source": "reference_intelligence", "origin": origins[cwe]})
            else:
                blocks.append({"cwe_id": cwe, "name": None, "abstraction": None, "source": "unresolved",
                               "origin": origins[cwe]})
        return blocks

    def _locate(self, lead: Lead) -> tuple[str, str | None, Any, Any]:
        artifacts = self.artifact_context.get(lead.observation_id, ([], [], ()))[0]
        path = lead.path or next((item["workspace_path"] for item in artifacts if item["workspace_path"]), None)
        if path is None and lead.family == "dependency_advisory":
            path = self.sca_reachability.primary_path(lead, self.scope)
        component = self.scope.component_for(path)
        unit = self.scope.build_unit_for(path)
        if component is None and lead.component_hint:
            component = next((item for item in self.scope.components
                              if item.component_id == lead.component_hint), None)
        if unit is None and lead.build_unit_hint:
            unit = next((item for item in self.scope.build_units
                         if item.build_unit_id == lead.build_unit_hint), None)
        return (component.component_id if component else lead.component_hint or "unassigned",
                unit.build_unit_id if unit else None, component, unit)

    _CONTEXT_ROLE_RETENTION_RANK: Mapping[str, int] = {
        "component": 0, "build_unit": 1, "source": 2, "artifact": 3, "build": 4,
        "sink": 5, "entry_point": 6, "path": 7, "guard": 8, "range": 9,
        "memory_object": 10, "indirect_call": 11, "points_to": 12, "bounded_analysis": 13,
        "dependency": 14, "control_context": 15, "tag": 16, "duplicate_of": 17, "flow": 18,
        "caller": 19, "callee": 20, "function": 21, "corroboration": 22,
        "hotspot": 23, "history": 24, "priority": 25, "profile_hotspot": 26,
        "test_coverage": 27, "openssf_scorecard": 28,
        # Beside the entry points and guards that they are about.
        BOUNDARY_ROLE: 6, MODEL_CHECK_ROLE: 8,
    }

    @staticmethod
    def _context_order(entry: ContextEntry) -> tuple[int, int, str, str, str]:
        assessment = entry.control_assessment
        base_rank = _Assembler._CONTEXT_ROLE_RETENTION_RANK.get(entry.role, 20)
        if entry.role == "control_context":
            if _is_adverse_control_assessment(assessment):
                tier = 0
            elif isinstance(assessment, Mapping) and assessment:
                if assessment.get("control_status") == "satisfied":
                    tier = 1
                elif any(
                    item.get("resolved") is True and item.get("locator", {}).get("kind") == "source"
                    for item in assessment.get("evidence", ())
                    if isinstance(item, Mapping)
                ):
                    tier = 2
                else:
                    tier = 3
                base_rank = 24
            else:
                tier = 4
                base_rank = 29
        else:
            tier = 0
        ctrl_id = str((assessment or {}).get("control_identity", "")) if isinstance(assessment, Mapping) else ""
        return (base_rank, tier, entry.role, ctrl_id, entry.id)

    def _cap(self, context: Iterable[ContextEntry]) -> tuple[list[ContextEntry], list[ContextEntry]]:
        """The ``max_context_entries`` entries a package embeds and the others, each strongest role first."""
        unique = {(item.role, item.id): item for item in context}
        ordered = sorted(unique.values(), key=self._context_order)
        bound = self.settings.max_context_entries
        if len(ordered) <= bound:
            return ordered, []
        # Preserve representation from every context role under pressure. In particular, a large
        # dependency inventory must not consume the whole budget before its Scorecard seeds are
        # admitted. Within the control role, assessed/source-backed evidence precedes declarations.
        buckets = {role: [entry for entry in ordered if entry.role == role]
                   for role in sorted({key[0] for key in unique})}
        balanced: list[ContextEntry] = []
        depth = 0
        while len(balanced) < bound and any(depth < len(bucket) for bucket in buckets.values()):
            for bucket in buckets.values():
                if depth < len(bucket) and len(balanced) < bound:
                    balanced.append(bucket[depth])
            depth += 1
        chosen = {(entry.role, entry.id) for entry in balanced}
        return balanced, [entry for entry in ordered if (entry.role, entry.id) not in chosen]

    def _cap_gap(self, producer: str, subject: str, shown: Sequence[ContextEntry], rest: Sequence[ContextEntry],
                 where: str) -> ScopeGap:
        roles = Counter(entry.role for entry in rest)
        return ScopeGap(producer, subject, "truncated",
                        f"{len(shown)} of {len(shown) + len(rest)} context entries shown "
                        f"(max_context_entries={self.settings.max_context_entries}); {where}; not shown by role: "
                        + ", ".join(f"{role}={count}" for role, count in sorted(roles.items())))

    def _build(self, *, kind: str, lead_family: str | None, scope_record: Mapping[str, Any],
               partition: tuple[int, int], rank: Mapping[str, Any] | None, menu: list[tuple[Lead, str, str | None]],
               context: list[ContextEntry], obligations: Iterable[Predicate], gaps: Iterable[ScopeGap],
               truncation: Mapping[str, Any], graph_families: Iterable[str] = (),
               graph_shards: Iterable[str] = (), graph_scopes: Iterable[str] = (),
               neighborhood: Mapping[str, Any] | None = None,
               unit_context: UnitContext | None = None,
               embed_context: bool = False,
               campaign: Mapping[str, Any] | None = None,
               scanner_blind: bool = False,
               control_tier: int = 0,
               provenance_rows: int = 0,
               provenance_commands: int = 0,
               routing_tags: Mapping[str, Sequence[str]] | None = None) -> tuple[str, bytes]:
        """Render one package body. With ``unit_context`` the unit-wide material is referenced, not embedded: the
        body's ``context`` is empty, its ``scope`` omits ``source_ids`` and its ``retrieval.entity_ids`` exclude
        the identities the unit context document lists. With ``embed_context`` (lead lane) the body still embeds
        ``context`` and its source identities. The fingerprint covers the whole scope, every shard and the unit
        context hash."""
        leads = sorted(menu, key=lambda item: (SEVERITY_ORDER[item[0].effective_severity], item[0].observation_id))
        lead_ids = sorted(item[0].observation_id for item in leads)
        artifact_records = {
            lead.observation_id: [
                _bounded_provenance(record, provenance_rows, provenance_commands)
                for record in self.artifact_context.get(lead.observation_id, ([],))[0]]
            for lead, *_ in leads}
        artifact_refs = set()
        for records in artifact_records.values():
            for artifact in records:
                artifact_refs.add(artifact["identity"])
                for relation in artifact["provenance"]:
                    artifact_refs.update((relation["source_id"], relation["target_id"]))
                    artifact_refs.update(command["ref"] for command in relation["commands"])
        assessments = [lead.control_assessment for lead, *_ in leads if lead.control_assessment is not None]
        assessments.extend(item.control_assessment for item in context if item.control_assessment is not None)
        underlying = [item for assessment in assessments for item in assessment["evidence"] if item["resolved"]]
        debug_sids: list[str] = [
            *scope_record.get("source_ids", ()),
            *(item["source_identity"] for item in underlying),
        ]
        debug_paths: list[str] = [lead.path for lead, *_ in leads if lead.path]
        debug_fns: list[str] = []
        if isinstance(op := scope_record.get("operation"), Mapping):
            if isinstance(op.get("path"), str):
                debug_paths.append(op["path"])
            if isinstance(op.get("source_id"), str):
                debug_sids.append(op["source_id"])
        if isinstance(neighborhood, Mapping):
            if isinstance(fn_rec := neighborhood.get("function"), Mapping):
                if isinstance(fn_rec.get("path"), str):
                    debug_paths.append(fn_rec["path"])
                if isinstance(fn_rec.get("name"), str):
                    debug_fns.append(fn_rec["name"])
            if isinstance(sl_rec := neighborhood.get("slice"), Mapping):
                for sfn in sl_rec.get("functions", ()):
                    if isinstance(sfn, Mapping) and isinstance(sfn.get("path"), str):
                        debug_paths.append(sfn["path"])
        if isinstance(campaign, Mapping):
            for cfn in campaign.get("functions", ()):
                if isinstance(cfn, Mapping):
                    if isinstance(cfn.get("path"), str):
                        debug_paths.append(cfn["path"])
                    if isinstance(cfn.get("name"), str):
                        debug_fns.append(cfn["name"])
            for cep in campaign.get("entry_points", ()):
                if isinstance(cep, Mapping) and isinstance(cep.get("path"), str):
                    debug_paths.append(cep["path"])
        debug_entity_ids, debug_shards = self.debug_symbols.for_scope(
            source_ids=debug_sids,
            paths=debug_paths,
            function_names=debug_fns,
        )
        entities = sorted({*lead_ids, *scope_record["source_ids"], *scope_record["artifact_ids"],
                           *(item.id for item in context), *artifact_refs,
                           *(item["source_identity"] for item in underlying),
                           *debug_entity_ids})
        if unit_context is not None:
            entities = [item for item in entities if item not in unit_context.entity_ids]
        if scanner_blind:
            entities = [item for item in entities if not item.startswith("asr:tool_observation:")]
        shard_hashes = sorted({*(item[0].shard_sha256 for item in leads),
                               *(item.shard_sha256 for item in context if item.shard_sha256), *graph_shards,
                               *debug_shards,
                               *(item["publication"]["sha256"] for item in underlying),
                               *(assessment["workbench_reference"]["manifest_sha256"] for assessment in assessments),
                               *(self.correlation_hashes if any(item[0].family in {"source_sast", "codeql"}
                                                                for item in leads) else ())})
        retrieval = {"indexes": list(self.scope.index_names), "query_sets": list(self.scope.query_sets),
                     "graph_families": sorted(set(graph_families)), "graph_scopes": sorted(set(graph_scopes)),
                     "entity_ids": entities, "max_page_size": self.settings.max_page_size,
                     "max_pages": self.settings.max_pages, "max_depth": self.settings.max_depth}
        fingerprint = sha256_hex({
            "manifest_sha256": self.scope.manifest_sha256, "scope": dict(scope_record), "shards": shard_hashes,
            "lead_ids": lead_ids, "rules": {"assembly": ASSEMBLY_RULE, "obligations": OBLIGATION_RULE,
                                            "rank": RANK_RULE, "families": FAMILY_RULES,
                                            "advisory_context": advisory_reference.CONTEXT_RULE,
                                            "graph_context": GRAPH_CONTEXT_RULE,
                                            "memory_context": MEMORY_CONTEXT_RULE,
                                            "neighborhood": NEIGHBORHOOD_RULE, "fact_summary": SUMMARY_RULE,
                                            "build_summary": BUILD_RULE},
            "cwe_reference": self.cwe_reference.record() if self.cwe_reference is not None else None,
            "caps": self.settings.record(), "graph_caps": asdict(self.graph_settings),
            "unit_context_sha256": unit_context.sha256 if unit_context is not None else None})
        body_scope = dict(scope_record) if unit_context is None or embed_context else {
            key: value for key, value in scope_record.items() if key != "source_ids"}
        body = {
            "schema": PACKAGE_SCHEMA, "kind": kind, "lane": "lead" if kind == "finding_lead" else "hunt",
            "lead_family": lead_family, "run_id": self.scope.run_id, "manifest_sha256": self.scope.manifest_sha256,
            "target_snapshot": self.scope.target_snapshot, "input_fingerprint": fingerprint,
            "assembly_rule": ASSEMBLY_RULE, "scope": body_scope,
            "partition": {"number": partition[0], "count": partition[1]}, "rank": rank,
            "persona": None, "stack_profile": None,
            "lead_menu": [{**lead_record(*item, weaknesses=self.weaknesses(item[0]),
                                      admission=admission_reasons(item[0], self.settings)
                                      if kind == "finding_lead" else None,
                                      control_tier=control_tier),
                           **({"artifacts": artifact_records[item[0].observation_id]}
                              if artifact_records[item[0].observation_id] else {})}
                          for item in leads],
            "evidence": sorted((_evidence(item[0]) for item in leads), key=lambda value: value["entity_id"]),
            "context": [_context_entry_record(item, control_tier) for item in context]
            if unit_context is None or embed_context else [],
            "unit_context": unit_context.reference() if unit_context is not None else None,
            "neighborhood": dict(neighborhood) if neighborhood is not None
            else empty_record(self.graph_settings.max_call_depth),
            "proof_obligations": sorted(item.value for item in obligations),
            "retrieval": retrieval, "coverage_gaps": [gap.record() for gap in sorted_gaps(gaps)],
            "truncation": dict(truncation),
        }
        if routing_tags is not None:
            body["routing_tags"] = {key: list(names) for key, names in routing_tags.items()}
        if kind == "hunt" and campaign is not None:
            # The hunting campaign plan's area record (review/hunt_plan.py): routing context for the hunters, never
            # evidence. Absent when the rank selected the unit, so those bodies keep their pre-plan identity.
            body["campaign_area"] = dict(campaign)
        package_id = f"{kind}-{sha256_hex(body)}"
        return package_id, canonical_json({**body, "package_id": package_id})

    def listed_context(self, entries: Sequence[ContextEntry], control_tier: int = 0, *,
                       scanner_blind: bool = False) -> list[dict[str, Any]]:
        """The entries as a context document lists them: with the tag or name and the place the index has for each,
        so that a reader can tell what an entry is and whether it is about its own code."""
        unknown: dict[str, set[str]] = defaultdict(set)
        held_by: dict[str, str | None] = {}
        for entry in entries:
            # An entry that doesn't say which shard holds it is looked up where the graph has it. What an entry is
            # called never depends on the documents listed before, so every process writes the same one.
            shard_sha256 = entry.shard_sha256
            if shard_sha256 is None and (fact := self.graph.facts.get(entry.id)) is not None:
                shard_sha256 = fact.shard_sha256
            if shard_sha256 is not None or entry.id not in held_by:
                held_by[entry.id] = shard_sha256
        for identity, shard_sha256 in held_by.items():
            if (shard_sha256 is not None and identity not in self.entry_names
                    and (shard_sha256, identity) not in self.stored_names):
                unknown[shard_sha256].add(identity)
        if unknown:
            store = self.scope.store
            for shard in self.scope.shards:
                identities = unknown.get(str(shard["sha256"]))
                if not identities:
                    continue
                self.stored_names.update(((str(shard["sha256"]), identity), {}) for identity in identities)
                for row in store.names(shard, identities):
                    place = _place(row)
                    named = isinstance(row["name"], str) and row["name"] and row["name"] != place.get("path")
                    self.stored_names[str(shard["sha256"]), row["identity"]] = {
                        **({"name": row["name"]} if named else {}), **place}
        listed = []
        for entry in entries:
            # Where a scanner reported something is not told to a hunter that works without the scanners' results.
            shard_sha256 = held_by[entry.id]
            names = ({} if scanner_blind and entry.id in self.tags_on_tool_results
                     else self.entry_names.get(entry.id) or self.stored_names.get((shard_sha256 or "", entry.id), {}))
            if entry.control_assessment is not None or not names:
                listed.append({**_context_entry_record(entry, control_tier), **names})
                continue
            # The same entry is in the context of many units: one record serves them all.
            record = self.listed_entries.get((entry.id, entry.role, shard_sha256))
            if record is None:
                record = self.listed_entries[entry.id, entry.role, shard_sha256] = {**entry.record(), **names}
            listed.append(record)
        return listed

    # Lane A ---------------------------------------------------------------------------------------
    def lead_context_document(self, scope_record: Mapping[str, Any], paths: Iterable[str],
                              context: Sequence[ContextEntry], gaps: Iterable[ScopeGap],
                              entity_ids: Iterable[str]) -> UnitContext:
        """The complete lists of a finding-lead package whose body can't show them all: every context entry with its
        name and place, every coverage gap and every identity the package grants."""
        document = {
            "schema": UNIT_CONTEXT_SCHEMA, "assembly_rule": ASSEMBLY_RULE, "unit_key": scope_record["partition_key"],
            "scope": {key: scope_record[key]
                      for key in ("component_id", "trust_boundary_id", "build_unit_id", "source_ids")},
            "context": self.listed_context(context),
            "facets": self.unit_facets(scope_record["component_id"], scope_record["source_ids"], paths),
            "entity_ids": sorted(entity_ids),
            "coverage_gaps": [gap.record() for gap in sorted_gaps(gaps)],
        }
        validate_schema(UNIT_CONTEXT_SCHEMA_FILE, document, "package unit context")
        return UnitContext(scope_record["partition_key"], document, canonical_json(document))

    def finding_lead(self, lead: Lead) -> Package:
        return self.finding_leads((lead,))

    def finding_leads(self, group: Sequence[Lead]) -> Package:
        """One lane A package for the leads of one defect site (``cluster_leads``); a single lead is a group of one.

        The package is anchored at its highest-severity lead, which is also the first menu entry and gives the
        package its family: its line is the neighborhood's subject and the memory context's anchor. Every lead
        keeps its own menu entry, evidence row, flows, duplicates, artifacts, graph context and gaps, and the
        obligations are the union of the members' families.
        """
        leads = sorted(group, key=lambda item: (SEVERITY_ORDER[item.effective_severity], item.observation_id))
        lead = leads[0]
        members = {item.observation_id for item in leads}
        component_id, unit_id, component, unit = self._locate(lead)
        context: list[ContextEntry] = []
        sources = {
            src.identity
            for member in leads
            if member.path and (src := self.scope.source_for(member.path)) is not None
        }
        artifacts: set[str] = set()
        for member in leads:
            for identity, role in member.related:
                if role == "source":
                    sources.add(identity)
                elif role == "artifact":
                    artifacts.add(identity)
                else:
                    context.append(context_entry(identity, role))
        sca_entries, sca_source_ids, sca_paths = self.sca_reachability.for_leads(leads, self.scope)
        context.extend(sca_entries)
        sources.update(sca_source_ids)
        if component is not None:
            context.append(context_entry(component.identity, "component"))
        if unit is not None:
            context.append(context_entry(unit.identity, "build_unit"))
        paths = tuple(dict.fromkeys([*(member.path for member in leads if member.path), *sca_paths]))
        context.extend(context_entry(item.identity, "component")
                       for item in self.scope.shared_owners(component_id, paths))
        placement = self.threat_links.place(self.scope, [*(member.path for member in leads), *sca_paths])
        context.extend(context_entry(fact.identity, BOUNDARY_ROLE, fact.shard_sha256) for fact in placement.facts)
        tags = self.scoped_tags(component_id, sources, paths)
        context.extend(tags)
        routing_tags = self.routing_names(tags, leads)
        context.extend(self.scoped_controls(component_id, sources))
        context.extend(self.document_entries(paths))
        context.extend(context_entry(row["identity"], "priority", row["shard_sha256"])
                       for row in _matching_routes(self.priority_by_key, paths, leads))
        for member in leads:
            if member.duplicate_of:
                context.append(context_entry(member.duplicate_of, "duplicate_of"))
            context.extend(context_entry(identity, "flow") for identity in member.flow_ids)
        artifact_records: list[Any] = []
        artifact_gaps: list[ScopeGap] = []
        for member in leads:
            records, artifact_entries, member_gaps = self.artifact_context.get(member.observation_id, ([], [], ()))
            artifact_records.extend(records)
            context.extend(artifact_entries)
            artifact_gaps.extend(member_gaps)
        binary_only = bool(artifact_records) and lead.path is None
        for member in leads:
            context.extend(self.graph.lead_context(member.observation_id))
        partition_key = (f"lead/{lead.observation_id}" if len(leads) == 1
                         else "lead-group/" + sha256_hex(sorted(members)))
        memory = self.memory.lead_context(lead.path, lead.start_line, partition_key)
        context.extend(memory.entries)
        context_gaps = list(memory.gaps)
        bounded_entries, bounded_gaps = self.bounded_analysis.for_leads(leads)
        context.extend(bounded_entries)
        context_gaps.extend(bounded_gaps)
        functions: set[tuple[str | None, str]] = {(None, name) for name in memory.functions}
        inferred: set[str] = set()
        for member in leads:
            enclosing = self.graph.enclosing_functions(member.path, member.start_line)
            if not enclosing:
                placed, _basis = self.graph.function_at(member.path, member.start_line)
                if placed is not None:
                    enclosing = {(placed.identity, _function_name(placed))}
                    inferred.add(placed.name)
            functions |= enclosing
        if functions:
            callers, caller_omitted, by_name = self.graph.callers(
                functions, depth=self.settings.caller_depth, limit=self.settings.max_callers)
            context.extend(callers)
            if caller_omitted:
                context_gaps.append(ScopeGap(CALLER_PRODUCER, partition_key, "truncated",
                                             f"{len(callers)} of {len(callers) + caller_omitted} caller call sites "
                                             f"shown (max_callers={self.settings.max_callers}), those from functions "
                                             "an attacker drives directly first"
                                             + section_routes(("callers",), self.settings.caller_depth)))
            context_gaps.extend(ScopeGap(CALLER_PRODUCER, partition_key, "unavailable", reason) for reason in (
                self.graph.uncalled(functions) if self.graph.available else
                ["the callers were not looked up: the run has no accepted code graph"]))
            if inferred:
                context_gaps.append(ScopeGap(CALLER_PRODUCER, partition_key, "ambiguous",
                                             "no accepted fact names the function enclosing the lead's line; the "
                                             "callers are those of the nearest preceding definition: "
                                             + ", ".join(sorted(inferred))[:400]))
            if by_name:
                context_gaps.append(ScopeGap(CALLER_PRODUCER, partition_key, "ambiguous",
                                             "some callers were matched by unqualified function name because a "
                                             "call site or the enclosing function has no symbol; overloads and "
                                             "same-named functions may be included"))
        elif lead.path and lead.start_line and self.graph.available:
            context_gaps.append(ScopeGap(CALLER_PRODUCER, partition_key, "unavailable",
                                         "no accepted fact names the function enclosing the lead's line; its "
                                         "callers were not looked up"))
        families, graph_shards, graph_gaps = (self.graph.families(unit_id, paths, partition_key)
                                              if not binary_only else ([], [], []))
        capped, beyond = self._cap(context)
        omitted = len(beyond)
        # What this body leaves out, apart from the gaps of the evidence itself.
        cap_gaps = [self._cap_gap(lead.family, partition_key, capped, beyond,
                                  "unit_context.jsonl lists all of them")] if beyond else []
        gaps: list[ScopeGap] = []
        neighborhood, nb_entries, nb_gaps = self.merged_neighborhood(
            [self.lead_neighborhood(member, partition_key, unit_id) for member in leads], members, partition_key)
        sca_corrob_rows, sca_corrob_entries = self.sca_reachability.corroboration_for_leads(leads)
        if sca_corrob_rows:
            existing_corrob_refs = {row["ref"] for row in neighborhood.get("corroboration", ())}
            extra_corrob = [
                row for row in sca_corrob_rows
                if row["ref"] not in existing_corrob_refs and row["ref"] not in members
            ]
            if extra_corrob:
                neighborhood["corroboration"] = [*extra_corrob, *neighborhood.get("corroboration", ())]
                nb_entries.extend(
                    ent for ent in sca_corrob_entries
                    if ent.id in {row["ref"] for row in extra_corrob}
                )
        if neighborhood.get("build") is None and sca_paths:
            for sp in sca_paths:
                sca_build = self.build_context.summary(sp)
                if sca_build is not None:
                    neighborhood["build"] = sca_build
                    nb_entries.append(context_entry(sca_build["ref"], "build"))
                    break
        extra_hardening: list[str] = []
        for rec in artifact_records:
            for h_tok in rec.get("hardening") or ():
                if isinstance(h_tok, str) and h_tok not in extra_hardening:
                    extra_hardening.append(h_tok)
        for h_tok in self.artifacts.hardening_for(artifact_ids=artifacts, build_unit_id=unit_id):
            if h_tok not in extra_hardening:
                extra_hardening.append(h_tok)
        if extra_hardening:
            if isinstance(neighborhood.get("build"), Mapping):
                cur_h = list(neighborhood["build"].get("hardening") or ())
                neighborhood["build"] = {
                    **neighborhood["build"],
                    "hardening": [*cur_h, *(h for h in extra_hardening if h not in cur_h)],
                }
            else:
                fb_ref = (
                    unit.identity
                    if unit is not None and str(getattr(unit, "identity", "")).startswith("asr:")
                    else next((e.id for e in (*context, *nb_entries) if e.role == "build"), None)
                )
                if fb_ref is not None:
                    neighborhood["build"] = {
                        "rule": BUILD_RULE,
                        "ref": fb_ref,
                        "compiler": None,
                        "flags": [],
                        "flags_omitted": 0,
                        "hardening": extra_hardening,
                        "actions": 1,
                        "complete": True,
                    }
        self.bound_counts[neighborhood["bound"]["kind"]] += 1
        gaps.extend(nb_gaps)
        gaps.extend(graph_gaps)
        gaps.extend(context_gaps)
        gaps.extend(ScopeGap(THREAT_LINKS, item.boundary_id, "truncated", item.reason) for item in placement.cut)
        for member in leads:
            gaps.extend(member.coverage_gaps)
        gaps.extend(artifact_gaps)
        subjects = {partition_key, *members, *paths,
                    *(identity for member in leads for identity, _ in member.related)}
        gaps.extend(gap for gap in self.collection.gaps if gap.scope in subjects)
        # Reference-feed limitations belong only to the advisories actually joined to these leads.
        for member in leads:
            for advisory in (member.advisory or {}).get("advisories", ()):
                for feed, reference in advisory.get("feeds", {}).items():
                    if reference.get("stale"):
                        gaps.append(ScopeGap(feed, partition_key, "stale", "joined advisory reference feed is stale"))
                gaps.extend(ScopeGap("advisory_reference", partition_key, "partial", str(reason))
                            for reason in advisory.get("gaps", ()))
        if not lead.location_exact and not artifact_records:
            gaps.append(ScopeGap(lead.family, partition_key, "ambiguous",
                                 "lead location is unresolved or ambiguous; no source line is cited"))
        scope_record = {"component_id": component_id, "trust_boundary_id": placement.boundary_id,
                        "trust_boundaries": dict(placement.record), "build_unit_id": unit_id,
                        "partition_key": partition_key, "source_ids": sorted(sources), "artifact_ids": sorted(artifacts)}
        obligations = sorted({predicate for member in leads for predicate in OBLIGATIONS[member.family]},
                             key=lambda item: item.value)
        floor = self.neighborhood_floor(neighborhood, lead)
        trimmed_context: Counter[str] = Counter()
        trimmed_rows: Counter[str] = Counter()
        breached: Counter[str] = Counter()
        control_tier = 0
        provenance_rows = max((len(record["provenance"]) for record in artifact_records), default=0)
        provenance_commands = max((len(row["commands"]) for record in artifact_records
                                   for row in record["provenance"]), default=0)
        provenance_cut = False
        oversize: list[ScopeGap] = []
        has_control = any(member.control_assessment is not None for member in leads) or any(
            item.control_assessment is not None for item in capped
        )

        section_bytes: dict[str, int] = {}

        def trim_rows(excess: int) -> bool:
            """Trim rows until they could account for ``excess`` bytes, so that the body is not rendered in vain after
            each of them; False when no row was left. No row is trimmed that a look at the body would have kept."""
            trimmed = False
            while excess > 0:
                entries = list(capped)
                role = self.trim_context(capped)
                if role is not None:
                    trimmed_context[role] += 1
                    excess -= _dropped_bytes(entries, capped)
                else:
                    entries = list(nb_entries)
                    if not section_bytes:
                        section_bytes.update((name, len(canonical_json(neighborhood[name])))
                                             for name in self.NEIGHBORHOOD_TRIM_ORDER)
                    section = self.trim_neighborhood(neighborhood, nb_entries, floor)
                    if section is None and neighborhood.pop("tool_path", None) is not None:
                        return True              # the tool's path leaves before the anchor rows do
                    if section is None:
                        section = self.trim_neighborhood(neighborhood, nb_entries)
                        if section is None:
                            return trimmed
                        breached[section] += 1
                    trimmed_rows[section] += 1
                    left = len(canonical_json(neighborhood[section]))
                    excess -= section_bytes[section] - left + _dropped_bytes(entries, nb_entries)
                    section_bytes[section] = left
                trimmed = True
                # The retrieval identities a control assessment or a slice function brings along go with it.
                if has_control or (role is None and section == "slice"):
                    break
            return trimmed

        everything = sorted({(item.role, item.id): item for item in (*capped, *beyond, *nb_entries)}.values(),
                            key=self._context_order)
        menu = [(member, *self._locate(member)[:2]) for member in leads]
        shards = (*graph_shards, *(item.shard_sha256 for item in everything if item.shard_sha256))
        graph_scopes = self.graph.scopes(unit_id, paths) if not binary_only else ()
        complete: UnitContext | None = None
        uncalled = [gap for gap in gaps if gap.producer == CALLER_PRODUCER and gap.state == "unavailable"]

        def render(context: Iterable[ContextEntry], shown_gaps: Iterable[ScopeGap]) -> tuple[str, bytes]:
            return self._build(
                kind="finding_lead", lead_family=lead.family, scope_record=scope_record, partition=(0, 1), rank=None,
                menu=menu, context=sorted(context, key=self._context_order), obligations=obligations, gaps=shown_gaps,
                truncation={"omitted_leads": 0, "omitted_context": omitted + sum(trimmed_context.values()),
                            "next_partition": None},
                graph_families=families, graph_shards=shards, graph_scopes=graph_scopes,
                neighborhood=neighborhood, unit_context=complete, embed_context=True, control_tier=control_tier,
                provenance_rows=provenance_rows, provenance_commands=provenance_commands, routing_tags=routing_tags)

        def complete_lists() -> UnitContext:
            _identity, body = render(everything, ())
            granted = set(json.loads(body)["retrieval"]["entity_ids"]) - members
            return self.lead_context_document(scope_record, paths, everything, gaps, granted)

        full_tool_path, tool_tier = neighborhood.get("tool_path"), 0
        if beyond:
            complete = complete_lists()
        while True:
            tool_gaps = []
            if full_tool_path is not None:
                depth = neighborhood["bound"]["call_depth"]
                shown = neighborhood.get("tool_path")
                tool_gaps = [ScopeGap(SLICE_PRODUCER, partition_key, "partial", tool_path_gap(shown, depth)
                                      if shown is not None else omitted_tool_path_gap(full_tool_path, depth))]
            own_gaps = [
                *cap_gaps,
                *tool_gaps,
                *self.trim_gaps(
                    lead.family, partition_key, trimmed_context, trimmed_rows, breached, control_tier=control_tier,
                    kept_context=len(capped), neighborhood=neighborhood,
                ),
                *([ScopeGap("artifact_provenance", partition_key, "truncated",
                            f"at most {provenance_rows} build and link records of an artifact shown, with at most "
                            f"{provenance_commands} commands each, to respect max_package_bytes; unit_context.jsonl "
                            "names all of them (roles build and artifact), and expand with a ref opens one")]
                  if provenance_cut else []),
            ]
            # The gaps of the evidence never displace evidence: with the complete lists beside it the body
            # states only what it leaves out itself, and that no caller was found, which its empty list does not say.
            package_id, body = render(
                {(item.role, item.id): item for item in (*capped, *nb_entries)}.values(),
                [*(gaps if complete is None else uncalled), *own_gaps, *oversize])
            if oversize or len(body) <= self.settings.max_package_bytes:
                break
            if complete is None:
                complete = complete_lists()
                continue
            # The tool's path shrinks to one source and sink before any other evidence goes.
            if "tool_path" in neighborhood and tool_tier < len(PACKAGE_TIERS) - 1:
                tool_tier += 1
                neighborhood["tool_path"] = reduce_tool_path(full_tool_path, *PACKAGE_TIERS[tool_tier])
                continue
            # One build action can list the commands of a whole build, so commands go before build and link rows.
            if provenance_commands > 1 or provenance_rows > 1:
                provenance_cut = True
                if provenance_commands > 1:
                    provenance_commands //= 2
                else:
                    provenance_rows //= 2
                continue
            if has_control and control_tier < MAX_CONTROL_ASSESSMENT_TIER:
                control_tier += 1
                continue
            if trim_rows(len(body) - self.settings.max_package_bytes):
                continue
            if len(leads) > 1:
                raise IntegrityError(f"finding-lead package for {partition_key} exceeds max_package_bytes; "
                                     "its leads need packages of their own")
            oversize = [oversize_gap("package_size", partition_key, body, self.settings.max_package_bytes)]
        self.extra_gaps.extend((*(gap for gap in (*gaps, *own_gaps) if gap.state == "truncated"), *oversize))
        return Package(package_id, "finding_lead", "lead", lead.family, partition_key, tuple(sorted(members)),
                       None, body, complete)

    def _source_lines_for_consolidation(self, path: str) -> tuple[tuple[str, ...], str] | None:
        if path in self._source_text_cache:
            return self._source_text_cache[path]
        result: tuple[tuple[str, ...], str] | None = None
        source = self.scope.source_for(path)
        if source is not None and isinstance(self.slice_sources, AcceptedSliceSources):
            try:
                found, _reason = self.slice_sources._reader()(source.identity)
                if isinstance(found, Mapping):
                    sha = (found.get("location") or {}).get("file_sha256")
                    lines = found.get("lines")
                    if isinstance(sha, str) and sha and isinstance(lines, Sequence):
                        result = (tuple(str(line) for line in lines), sha)
            except Exception as exc:  # noqa: BLE001 - best-effort span lookup; missing sources never fail assembly
                if shows_machine_fault(exc):
                    raise
                result = None
        self._source_text_cache[path] = result
        return result

    def _code_consolidation_key(self, path: str, start_line: int) -> tuple[Any, ...]:
        loaded = self._source_lines_for_consolidation(path)
        if loaded is not None:
            lines, sha = loaded
            syntax_rows = None
            if isinstance(self.slice_sources, AcceptedSliceSources):
                try:
                    syntax_rows = self.slice_sources.syntax_rows(path)
                except Exception as exc:  # noqa: BLE001
                    if shows_machine_fault(exc):
                        raise
                    syntax_rows = None
            headers = self.graph.function_headers().get((path, sha), ())
            res = resolve_function_span(
                lines,
                int(start_line),
                path,
                sha,
                rows=syntax_rows,
                headers=headers,
                max_lines=max(1, len(lines)),       # the key names the whole function, however long it is
            )
            if res.extent is not None:
                return ("code_fn", path, res.extent.first, res.extent.last, res.extent.name or "")
            if len(lines) <= 200:
                return ("code_file", path)
            return ("code_region", path, int(start_line) // 100)
        enclosing = self.graph.enclosing_functions(path, start_line)
        if enclosing:
            sym, name = min(enclosing, key=lambda item: (item[0] or "", item[1]))
            return ("code_graph_fn", path, sym or name)
        fn, _basis = self.graph.function_at(path, start_line)
        if fn is not None:
            return ("code_graph_sym", path, fn.identity)
        return ("code_window", path, int(start_line) // 80)

    def _consolidates(self) -> bool:
        return self.settings.lead_cluster_lines != 0 and self.settings.max_leads_per_package > 1

    def _code_site(self, cluster: Sequence[Lead]) -> tuple[str, int] | None:
        """The place whose function a code cluster is joined by; None for any other cluster."""
        anchor = cluster[0]
        manifest_key = lead_manifest_group_key(anchor)
        if manifest_key is not None and all(lead_manifest_group_key(m) == manifest_key for m in cluster):
            return None
        if (self.settings.lead_cluster_lines < 8 or anchor.family not in CLUSTER_FAMILIES
                or not anchor.location_exact or anchor.path is None or anchor.start_line is None):
            return None
        return anchor.path, int(anchor.start_line)

    def code_sites(self, groups: Sequence[tuple[Lead, ...]]) -> list[tuple[str, list[int]]]:
        """The places ``consolidate_lead_groups`` needs the function of, by path."""
        lines: dict[str, set[int]] = defaultdict(set)
        for cluster in groups if self._consolidates() else ():
            site = self._code_site(cluster) if cluster else None
            if site is not None:
                lines[site[0]].add(site[1])
        return [(path, sorted(found)) for path, found in sorted(lines.items())]

    def code_keys(self, path: str, lines: Sequence[int]) -> dict[tuple[str, int], tuple[Any, ...]]:
        return {(path, line): self._code_consolidation_key(path, line) for line in lines}

    def consolidate_lead_groups(self, groups: Sequence[tuple[Lead, ...]],
                                keys: Mapping[tuple[str, int], tuple[Any, ...]] | None = None,
                                ) -> list[tuple[Lead, ...]]:
        """Coalesce per-manifest findings and same-function code findings up to ``max_leads_per_package``.

        ``keys`` holds the ``code_keys`` of every ``code_sites`` of ``groups`` when they are already known."""
        if not self._consolidates():
            return list(groups)
        cap = self.settings.max_leads_per_package
        bucketed: dict[tuple[Any, ...], list[tuple[Lead, ...]]] = defaultdict(list)
        standalone: list[tuple[Lead, ...]] = []
        for cluster in groups:
            if not cluster:
                continue
            anchor = cluster[0]
            manifest_key = lead_manifest_group_key(anchor)
            if manifest_key is not None and all(lead_manifest_group_key(m) == manifest_key for m in cluster):
                bucket_key: tuple[Any, ...] | None = ("manifest", *manifest_key)
            elif (site := self._code_site(cluster)) is not None:
                bucket_key = self._code_consolidation_key(*site) if keys is None else keys[site]
            else:
                bucket_key = None
            if bucket_key is None:
                standalone.append(cluster)
            else:
                bucketed[bucket_key].append(cluster)
        consolidated: list[tuple[Lead, ...]] = list(standalone)
        for _key, clusters in sorted(bucketed.items(), key=lambda pair: (
            pair[1][0][0].path or "",
            pair[1][0][0].start_line or 0,
            pair[1][0][0].observation_id,
        )):
            current: list[Lead] = []
            for cluster in clusters:
                if current and len(current) + len(cluster) > cap:
                    consolidated.append(tuple(sorted(
                        current,
                        key=lambda item: (item.path or "", item.start_line or 0, item.observation_id),
                    )))
                    current = list(cluster)
                else:
                    current.extend(cluster)
            if current:
                consolidated.append(tuple(sorted(
                    current,
                    key=lambda item: (item.path or "", item.start_line or 0, item.observation_id),
                )))
        consolidated.sort(key=lambda grp: (grp[0].path or "", grp[0].start_line or 0, grp[0].observation_id))
        return consolidated

    def finding_leads_packages(
        self, groups: Sequence[tuple[Lead, ...]]
    ) -> tuple[list[tuple[Lead, ...]], list[Package]]:
        """Build lane A packages, splitting oversized multi-lead groups cleanly within ``max_package_bytes``. A single
        lead whose package stays too big gets it at its size, with a ``package_size`` gap."""
        final_groups: list[tuple[Lead, ...]] = []
        built_packages: list[Package] = []

        def build_group(group: tuple[Lead, ...]) -> None:
            saved_bounds = Counter(self.bound_counts)
            saved_extra_len = len(self.extra_gaps)
            try:
                pkg = self.finding_leads(group)
            except IntegrityError:
                if len(group) <= 1:
                    raise
                self.bound_counts = saved_bounds
                del self.extra_gaps[saved_extra_len:]
                mid = len(group) // 2
                build_group(group[:mid])
                build_group(group[mid:])
                return
            if pkg.unit_context is not None:
                self.unit_contexts[pkg.partition_key] = pkg.unit_context
            final_groups.append(group)
            built_packages.append(pkg)
            work_finished()

        for group in groups:
            build_group(group)
        return final_groups, built_packages

    # Lane B ---------------------------------------------------------------------------------------
    def unit_context_document(self, unit: Any, context: Sequence[ContextEntry], *,
                              rest: Sequence[ContextEntry] = (), leads: Sequence[tuple[int, Lead]] = (),
                              neighborhood: Mapping[str, Any] | None = None,
                              gaps: Iterable[ScopeGap] = (), campaign: Mapping[str, Any] | None = None,
                              scanner_blind: bool = False, placement: Placement | None = None) -> UnitContext:
        """The unit-wide material of one hunted unit, published once and referenced by every partition.

        ``entity_ids`` are the identities every partition of the unit grants: the unit's source files,
        its context entries and the resolved underlying evidence of context-level control assessments.
        ``context`` are the entries the packages embed too, ``rest`` those beyond ``max_context_entries``: the
        document lists both, so nothing of the unit is missing from it. ``leads`` are the unit's scanner leads, each
        with the number of the partition that shows its source, ``gaps`` the unit's coverage gaps, ``campaign`` its
        area record and ``neighborhood`` its sinks and entry points: the document lists them all and grants the
        identities of the leads, functions and entry points, also where a partition has no room for them.
        ``placement`` gives the boundary the packages of the unit name and every candidate, of which a package may
        have room for none.
        """
        listing = {key: [{name: value for name, value in item.items() if value is not None}
                         for item in campaign.get(key, ())] for key in ("functions", "entry_points")} if campaign else None
        if scanner_blind:
            context, rest = ([item for item in items if item.kind != "tool_observation"
                              and not item.id.startswith("asr:tool_observation:")] for items in (context, rest))
        facets = self.unit_facets(unit.component_id, unit.source_ids, unit.paths)
        op_anchors = (
            [str(aid) for aid in (unit.operation.get("anchor_ids") or ())]
            if unit.operation is not None
            else []
        )
        unit_debug_paths = list(unit.paths)
        unit_debug_sids = list(unit.source_ids)
        if isinstance(unit.operation, Mapping):
            if isinstance(unit.operation.get("path"), str):
                unit_debug_paths.append(unit.operation["path"])
            if isinstance(unit.operation.get("source_id"), str):
                unit_debug_sids.append(unit.operation["source_id"])
        unit_debug_ids, _ = self.debug_symbols.for_scope(
            source_ids=unit_debug_sids,
            paths=unit_debug_paths,
        )
        unit_ids = {*unit.source_ids, *op_anchors, *unit_debug_ids, *(lead.observation_id for _, lead in leads),
                    *(item["identity"] for items in (listing or {}).values() for item in items if "identity" in item),
                    *(identity for row in facets["tags"] for identity in row["entity_ids"])}

        # Pure content, with no run or manifest identity: the same accepted facts give the same document
        # and reference in any run. The hunt body that references it pins run_id and manifest_sha256.
        def content(entries: Sequence[ContextEntry], tier: int) -> dict[str, Any]:
            underlying = (item["source_identity"] for entry in entries if entry.control_assessment is not None
                          for item in entry.control_assessment["evidence"] if item["resolved"])
            entity_ids = sorted({*unit_ids, *(item.id for item in entries), *underlying})
            if scanner_blind:
                entity_ids = [identity for identity in entity_ids if not identity.startswith("asr:tool_observation:")]
            return {
                "schema": UNIT_CONTEXT_SCHEMA, "assembly_rule": ASSEMBLY_RULE, "unit_key": unit.key,
                "scope": {"component_id": unit.component_id, "trust_boundary_id": placement.boundary_id if placement else None,
                          "build_unit_id": unit.build_unit_id, "source_ids": list(unit.source_ids),
                          **({"trust_boundaries": dict(placement.listing)} if placement else {})},
                "context": [_context_entry_record(item, tier) for item in entries],
                "facets": facets,
                "entity_ids": entity_ids,
            }

        # The byte bound compacts control assessments by the embedded entries alone; the rest never makes them shorter.
        has_control = any(item.control_assessment is not None for item in context)
        control_tier = 0
        while (has_control and control_tier < MAX_CONTROL_ASSESSMENT_TIER
               and len(canonical_json(content(context, control_tier))) > self.settings.max_package_bytes):
            control_tier += 1
        everything = [*context, *rest]
        document = {**content(everything, control_tier),
                    "context": self.listed_context(everything, control_tier, scanner_blind=scanner_blind),
                    "coverage_gaps": [gap.record() for gap in sorted_gaps(gaps)
                                      if not (scanner_blind and gap.scope.startswith("asr:tool_observation:"))],
                    **({"campaign": listing} if listing is not None else {}),
                    **({"neighborhood": {section: list(neighborhood[section]) for section in ("sinks", "entries")}}
                       if neighborhood is not None else {}),
                    **({"scanner_leads": [_listed_lead(number, lead) for number, lead in leads]}
                       if leads and not scanner_blind else {})}
        encoded = canonical_json(document)
        validate_schema(UNIT_CONTEXT_SCHEMA_FILE, document, "package unit context")
        return UnitContext(unit.key, document, encoded)

    def assign_source(self, hunted: Sequence[RankedUnit]) -> None:
        """Give every program source line of the hunted units' files to a package.

        A unit about operations shows the functions around their sites; a unit about files shows all of its files,
        those with the most severe leads first. A package that starts without source could only guess or read every
        function with lookups of its own.
        """
        if not isinstance(self.slice_sources, AcceptedSliceSources) or not hunted:
            return
        identities = {item.path: item.identity for item in self.scope.source_files}

        def text_of(path: str) -> SourceText | None:
            loaded = self._source_lines_for_consolidation(path)
            if loaded is None or path not in identities:
                return None
            starts = [(symbol.line, symbol.name) for symbol in self.graph.symbols_by_path.get(path, ())]
            return SourceText(path, identities[path], loaded[0],
                              function_extents(loaded[0], path, starts or None), self.settings.source_budget)

        def sites_of(operation: Mapping[str, Any]) -> dict[str, tuple[int, ...]]:
            sites: dict[str, set[int]] = defaultdict(set)
            for identity in operation.get("anchor_ids") or ():
                fact = self.graph.facts.get(str(identity))
                if fact is not None and fact.path and fact.line:
                    sites[fact.path].add(int(fact.line))
            if not sites:
                sites[str(operation["path"])] |= {int(operation["start_line"]), int(operation["end_line"])}
            return {path: tuple(sorted(lines)) for path, lines in sites.items()}

        sources = []
        for item in hunted:
            unit = item.unit
            files = [path for path in unit.paths if holds_program(path) and not never_shown(path)]
            if unit.operation is not None:
                sources.append(UnitSource(unit.key, tuple(files), sites_of(unit.operation)))
                continue
            severity: dict[str, int] = {}
            for lead in unit.leads:
                if lead.path:
                    group = _source_group(lead.path)
                    severity[group] = min(SEVERITY_ORDER[lead.reported_severity],
                                          severity.get(group, len(SEVERITY_ORDER)))
            files.sort(key=lambda path: (severity.get(_source_group(path), len(SEVERITY_ORDER)),
                                         _source_group(path), path))
            sources.append(UnitSource(unit.key, tuple(files)))
        self.unit_windows = assign_windows(sources, text_of, self.settings.source_budget)

    def _source_gaps(self, unit: ReviewUnit, windows: UnitWindows) -> list[ScopeGap]:
        """What of the unit's files none of its packages shows."""
        gaps = []
        if windows.without_source:
            gaps.append(ScopeGap("lane_b_hunt", unit.key, "unavailable",
                                 f"{len(windows.without_source)} of {len(unit.paths)} files of this unit could not be "
                                 f"read, their source is not shown: {_named(windows.without_source)}"))
        withheld = [path for path in unit.paths if never_shown(path)]
        if withheld:
            gaps.append(ScopeGap("lane_b_hunt", unit.key, "skipped",
                                 f"{len(withheld)} of {len(unit.paths)} files of this unit are instructions for coding "
                                 "agents or evaluation material and are never shown"))
        other = [path for path in unit.paths if not holds_program(path) and not never_shown(path)]
        if other:
            kinds = Counter(PurePosixPath(path).suffix.lower() or PurePosixPath(path).name for path in other)
            gaps.append(ScopeGap(
                "lane_b_hunt", unit.key, "skipped",
                f"{len(other)} of {len(unit.paths)} files of this unit hold data, documentation or configuration and "
                "are not shown (" + _named([f"{kind} {count}" for kind, count in kinds.most_common()], 12)
                + "); read_excerpt reads them"))
        return gaps

    @staticmethod
    def _windows_gap(unit: ReviewUnit, windows: UnitWindows, index: int) -> ScopeGap:
        """States a package's share of the unit's source, so that no package reads as the whole unit."""
        shown = windows.packages[index] if windows.packages else ()
        lines = sum(item.end_line - item.start_line + 1 for item in shown)
        text = (f"source share {index + 1} of {max(1, len(windows.packages))} of this unit: {lines} lines in "
                f"{len({item.path for item in shown})} files, every one of them to be reviewed here")
        if unit.operation is not None:
            text += "; the rest of the file is not part of this unit"
        return ScopeGap("lane_b_hunt", unit.key, "partial", text)

    def hunts(self, ranked: RankedUnit, campaign: Mapping[str, Any] | None = None, *,
              scanner_blind: bool = False) -> list[Package]:
        """The hunt partitions of one unit; ``campaign`` is the hunting campaign plan's area record for the unit
        (``hunting-campaign/1``, review/hunt_plan.py), carried by every partition as ``campaign_area``."""
        unit = ranked.unit
        all_leads = [(lead, *self._locate(lead)[:2]) for lead in unit.leads]
        all_leads.sort(key=lambda item: (SEVERITY_ORDER[item[0].reported_severity], item[0].observation_id))
        # First-party scope gate (T-165): the menu and the package scope hold only first-party leads and files.
        outside = sorted(lead.observation_id for lead, *_ in all_leads
                         if self.scope.disposition_for(lead.path) != FIRST_PARTY)
        outside_sources = sorted(set(unit.source_ids) & self.outside_scope_ids)
        if outside or outside_sources:
            raise IntegrityError(f"hunt unit {unit.key} reaches outside the first-party scope: leads={outside[:5]} "
                                 f"sources={outside_sources[:5]}")
        # One share of the unit's source per package, and the leads next to the source they point at.
        unit_windows = self.unit_windows.get(unit.key)
        shares: list[tuple[SourceWindow, ...] | None] = [None]
        if unit_windows is not None:
            shares = list(unit_windows.packages) or [()]
        menus: list[list] = [[] for _ in shares]
        for item in [] if scanner_blind else all_leads:
            menus[_share_of(item[0], shares)].append(item)
        grouped = grouped_members(self.collection.repeated_patterns)
        for found in menus:                      # what a package has no room for goes from the end
            found.sort(key=lambda item: (item[0].observation_id in grouped, item[0].observation_id in self.admitted_ids,
                                         item[0].duplicate_of is not None,
                                         SEVERITY_ORDER[item[0].reported_severity], item[0].observation_id))
        unit_base_context: Sequence[ContextEntry] = unit.context
        if scanner_blind:
            promoted_ids = {
                row["identity"] for row in self.priority_routes
                if row["payload"].get("routing_kind") == "promoted_lead"
            }
            unit_base_context = [
                item for item in unit.context
                if item.kind != "tool_observation"
                and not item.id.startswith("asr:tool_observation:")
                and item.role not in {"bounded_analysis", "corroboration", "duplicate_of"}
                and item.id not in promoted_ids
            ]
        bound = self.settings.max_context_entries
        budget = bound - len({(item.role, item.id) for item in unit_base_context})
        graph_context, graph_rest = ([], []) if unit.operation else self.graph.unit_context(unit.paths, budget)
        bounded_entries, bounded_gaps = (
            ([], []) if scanner_blind else self.bounded_analysis.for_leads([lead for lead, *_ in all_leads])
        )
        placement = self.threat_links.place(self.scope, unit.paths, flow_boundary=unit.trust_boundary_id)
        raw_candidates: tuple[ContextEntry, ...] = (
            *unit_base_context, *graph_context, *bounded_entries,
            *(context_entry(fact.identity, BOUNDARY_ROLE, fact.shard_sha256) for fact in placement.facts),
            *self.scoped_tags(unit.component_id, unit.source_ids, unit.paths),
            *self.scoped_controls(unit.component_id, unit.source_ids), *self.document_entries(unit.paths),
        )
        if scanner_blind:
            raw_candidates = tuple(
                item for item in raw_candidates
                if item.kind != "tool_observation"
                and not item.id.startswith("asr:tool_observation:")
                and item.role not in {"bounded_analysis", "corroboration", "duplicate_of"}
            )
        embedded, beyond = self._cap(raw_candidates)
        context = list({(item.role, item.id): item for item in (*embedded, *graph_rest, *beyond)}.values())
        beyond = context[len(embedded):]
        unit_gaps = [self._cap_gap("lane_b_hunt", unit.key, embedded, beyond,
                                   "unit_context.jsonl lists all of them")] if beyond else []
        if unit_windows is not None:
            unit_gaps.extend(self._source_gaps(unit, unit_windows))
        else:
            unit_gaps.append(ScopeGap("lane_b_hunt", unit.key, "unavailable",
                                      f"the source of this unit's {len(unit.paths)} files is not divided over its "
                                      "packages: no accepted source could be read"))
        unit_gaps.extend(self.document_gaps)
        cut_gaps = [ScopeGap(THREAT_LINKS, item.boundary_id, "truncated", item.reason) for item in placement.cut]
        unit_gaps.extend(cut_gaps)
        families, graph_shards, graph_gaps = self.graph.families(unit.build_unit_id, unit.paths, unit.key)
        graph_scopes = self.graph.scopes(unit.build_unit_id, unit.paths)
        neighborhood = self.graph.unit_neighborhood(embedded, self.graph_settings.max_call_depth)
        hunt_build = next((b for p in unit.paths if (b := self.build_context.summary(p)) is not None), None)
        hunt_hardening = self.artifacts.hardening_for(build_unit_id=unit.build_unit_id)
        if hunt_build is not None:
            if hunt_hardening:
                existing_hh = list(hunt_build.get("hardening") or ())
                hunt_build = {
                    **hunt_build,
                    "hardening": [*existing_hh, *(h for h in hunt_hardening if h not in existing_hh)],
                }
            neighborhood = {**neighborhood, "build": hunt_build}
        elif hunt_hardening:
            unit_ref = next(
                (item.id for item in context if item.role in {"build_unit", "build"} and item.id.startswith("asr:")),
                None,
            )
            if unit_ref is not None:
                neighborhood = {
                    **neighborhood,
                    "build": {
                        "rule": BUILD_RULE,
                        "ref": unit_ref,
                        "compiler": None,
                        "flags": [],
                        "flags_omitted": 0,
                        "hardening": list(hunt_hardening),
                        "actions": 1,
                        "complete": True,
                    },
                }
        missing = [
            gap for gap in (*self.scope.gaps, *self.collection.gaps)
            if gap.state == "missing" and not (scanner_blind and gap.scope.startswith("asr:tool_observation:"))
        ]
        scope_record = {"component_id": unit.component_id, "trust_boundary_id": placement.boundary_id,
                        "trust_boundaries": dict(placement.record),
                        "build_unit_id": unit.build_unit_id, "source_ids": list(unit.source_ids),
                        "artifact_ids": [] if scanner_blind else sorted(
                            {identity for lead in unit.leads for identity, role in lead.related
                             if role == "artifact"})}
        if unit.operation is not None:
            scope_record["operation"] = dict(unit.operation)
        rank = ranked.rank_record()
        # The unit-wide material is published once (T-5000); every partition references it by hash, so the byte cap
        # below applies to the partition's own body. A unit has one package per share of its source: a second one
        # would show, and bill, the same source again. The document lists what a body has no room for.
        unit_context = self.unit_context_document(
            unit, embedded, rest=beyond, neighborhood=neighborhood,
            leads=[(share, lead) for share, found in enumerate(menus) for lead, *_ in found],
            gaps=(*unit_gaps, *bounded_gaps, *graph_gaps, *missing), campaign=campaign, scanner_blind=scanner_blind,
            placement=placement)
        self.unit_contexts[unit.key] = unit_context
        limit = self.settings.max_package_bytes
        whole = len(canonical_json([neighborhood, campaign]))
        _nb, _campaign, trimmed, routing = self._without_routing_rows(neighborhood, campaign, sys.maxsize)
        all_rows = trimmed.total() + routing

        def saved(dropped: int) -> int:
            return whole - len(canonical_json(list(self._without_routing_rows(neighborhood, campaign, dropped)[:2])))

        def render(share: int) -> tuple[str, bytes, list[ScopeGap], list]:
            found = menus[share]
            key = f"{unit.key}#{share:05d}"
            following = f"{unit.key}#{share + 1:05d}" if share + 1 < len(shares) else None
            source_gaps = [] if unit_windows is None else [self._windows_gap(unit, unit_windows, share)]

            links_reduced = False

            def build(dropped: int = 0, shown: int = len(found), control_tier: int = 0, gap_tier: int = 0,
                      oversize: Sequence[ScopeGap] = ()) -> tuple[str, bytes, list[ScopeGap], list]:
                chunk = found[:shown]
                part_scope = {**scope_record, "partition_key": key, "artifact_ids": sorted(
                    {identity for lead, *_ in chunk for identity, role in lead.related if role == "artifact"})}
                if (windows := shares[share]) is not None:
                    part_scope["source_windows"] = [item.record() for item in windows]
                part_nb, part_campaign, rows, routes = self._without_routing_rows(neighborhood, campaign, dropped)
                extra = self.trim_gaps("lane_b_hunt", key, Counter(), rows, Counter(), control_tier=control_tier,
                                       neighborhood=part_nb)
                if routes:
                    extra.append(ScopeGap(
                        "hunting_campaign", key, "truncated",
                        f"{routes} campaign_area routing entr{'y' if routes == 1 else 'ies'} "
                        "omitted to respect max_package_bytes; omitted_rows.jsonl lists them"))
                if shown < len(found):
                    extra.append(ScopeGap(
                        "lane_b_hunt", key, "truncated",
                        f"{shown} of {len(found)} leads of kind tool_observation at this source listed to respect "
                        "max_package_bytes, those without a lead package of their own first, omitted_rows.jsonl "
                        "lists the others"))
                _, lead_gaps = ([], []) if scanner_blind else self.bounded_analysis.for_leads(
                    [lead for lead, *_ in chunk])
                own_gaps = unit_gaps
                if links_reduced:
                    part_scope["trust_boundaries"] = reduced_record(placement.record)
                    if len(cut_gaps) > 1:
                        own_gaps = [*(gap for gap in unit_gaps if gap not in cut_gaps), ScopeGap(
                            THREAT_LINKS, key, "truncated",
                            f"files are missing from the file lists of {len(cut_gaps)} trust boundaries, so a file "
                            "that is not listed there can still belong to them; gaps.jsonl names each")]
                gaps = [*own_gaps, *lead_gaps, *graph_gaps, *missing]
                if scanner_blind:
                    gaps = [gap for gap in gaps if not gap.scope.startswith("asr:tool_observation:")]
                if gap_tier:
                    # Only what the unit's document has whole; what this package shows and leaves out stays named.
                    gaps = compact_coverage_gaps(gaps, key, gap_tier)
                    extra = [*(gap for gap in gaps if gap.state == "truncated"), *extra]
                    gaps = [*source_gaps, *(gap for gap in gaps if gap.state != "truncated"), *extra]
                else:
                    gaps = [*source_gaps, *gaps, *extra]
                package_id, body = self._build(
                    kind="hunt", lead_family=None, scope_record=part_scope,
                    partition=(share, len(shares)), rank=rank, menu=chunk, context=context,
                    obligations=OBLIGATIONS["hunt"], gaps=[*gaps, *oversize],
                    truncation={"omitted_leads": len(found) - shown, "omitted_context": 0, "next_partition": following},
                    graph_families=families, graph_shards=graph_shards, graph_scopes=graph_scopes,
                    neighborhood=part_nb, unit_context=unit_context, campaign=part_campaign,
                    scanner_blind=scanner_blind, control_tier=control_tier)
                return package_id, body, [*extra, *oversize], chunk

            built = build()
            if len(built[1]) <= limit:
                return built
            assessments = [lead.control_assessment for lead, *_ in found if lead.control_assessment is not None]
            control_tier = 0
            while (len(built[1]) > limit and control_tier < MAX_CONTROL_ASSESSMENT_TIER
                   and any(len(canonical_json(compact_control_assessment(item, control_tier))) > limit // 2
                           for item in assessments)):
                control_tier += 1
                built = build(control_tier=control_tier)
            # Routing rows go before leads: the leads are about the source this package shows.
            dropped = excess = 0
            while (over := len(built[1]) - limit) > 0 and dropped < all_rows:
                excess += over
                dropped = bisect_left(range(all_rows), excess, key=saved)
                built = build(dropped, control_tier=control_tier)
            if len(built[1]) <= limit:
                return built
            shown = len(found)
            if placement.record["candidates"] or len(cut_gaps) > 1:
                # What the threat model says about the place goes before leads; the unit's document has it whole.
                links_reduced = True
                built = build(all_rows, shown, control_tier)
                if len(built[1]) <= limit:
                    return built
            if shown > 1:
                shown = max(1, bisect_right(range(1, shown + 1), limit,
                                            key=lambda count: len(build(all_rows, count, control_tier)[1])))
                built = build(all_rows, shown, control_tier)
                if len(built[1]) <= limit:
                    return built
            while assessments and control_tier < MAX_CONTROL_ASSESSMENT_TIER:
                control_tier += 1
                built = build(all_rows, shown, control_tier)
                if len(built[1]) <= limit:
                    return built
            for gap_tier in range(1, MAX_COVERAGE_GAPS_TIER + 1):
                built = build(all_rows, shown, control_tier, gap_tier)
                if len(built[1]) <= limit:
                    return built
            return build(all_rows, shown, control_tier, MAX_COVERAGE_GAPS_TIER,
                         [oversize_gap("lane_b_hunt", key, built[1], limit)])

        self.extra_gaps.extend((*unit_gaps, *bounded_gaps))
        packages = []
        for share in range(len(shares)):
            package_id, body, trim_extra, chunk = render(share)
            self.extra_gaps.extend(trim_extra)
            packages.append(Package(package_id, "hunt", "hunt", None, f"{unit.key}#{share:05d}",
                                    tuple(sorted(lead.observation_id for lead, *_ in chunk)), unit.key, body,
                                    unit_context))
        work_finished()
        return packages


def _source_group(path: str) -> str:
    """A header and its implementation belong together."""
    return str(PurePosixPath(path).with_suffix(""))


def _named(items: Sequence[str], limit: int = 5) -> str:
    text = ", ".join(items[:limit])
    return f"{text} and {len(items) - limit} more" if len(items) > limit else text


def _share_of(lead: Lead, shares: Sequence[Sequence[SourceWindow] | None]) -> int:
    """The share that shows the lead's line, else the first one that shows its file, else the first."""
    line, near = lead.start_line, None
    for index, windows in enumerate(shares):
        for window in windows or ():
            if window.path == lead.path:
                if line is not None and window.start_line <= line <= window.end_line:
                    return index
                near = index if near is None else near
    return near or 0


def audit_membership(collection: LeadCollection, packages: Iterable[Package],
                     admit: Iterable[str], admit_kev: bool = False, exploration_enabled: bool = False,
                     exploration_reserve: int = 1, admission_basis: str = "either") -> dict[str, Any]:
    """Gate 5 for lane A: E ⊆ F per family and severity, exactly once, with no invented lead.

    ``E`` holds every lead whose effective severity is admitted and, with ``admit_kev``, every
    KEV-listed lead whatever its effective severity.
    """
    admitted = set(admit)
    expected = {lead.observation_id: lead for lead in admitted_leads(
        collection, PackageSettings(admit_severities=tuple(admitted), admit_kev=admit_kev,
                                    exploration_enabled=exploration_enabled,
                                    exploration_reserve=exploration_reserve, admission_basis=admission_basis))}
    seen: Counter[str] = Counter()
    for package in packages:
        if package.kind == "finding_lead":
            seen.update(package.lead_ids)
    missing = sorted(set(expected) - set(seen))
    repeated = sorted(key for key, count in seen.items() if count > 1)
    invented = sorted(set(seen) - set(expected))
    if missing or repeated or invented:
        raise IntegrityError(f"lane A membership audit failed: missing={missing[:5]} repeated={repeated[:5]} "
                             f"invented={invented[:5]}")
    by_cell: dict[str, dict[str, dict[str, int]]] = {}
    severities = admitted | {lead.effective_severity for lead in expected.values()}
    for family in FAMILIES:
        by_cell[family] = {}
        for severity in sorted(severities, key=SEVERITY_ORDER.__getitem__):
            members = [key for key, lead in expected.items() if lead.family == family
                       and lead.effective_severity == severity]
            packaged = sum(seen[key] for key in members)
            if packaged != len(members):
                raise IntegrityError(f"lane A membership audit failed for {family}/{severity}")
            by_cell[family][severity] = len(members)
    return {"status": "passed", "expected": len(expected), "packaged": sum(seen.values()), "by_family": by_cell,
            "suppressed": sum(1 for lead in expected.values() if lead.suppression_status == "suppressed"),
            "duplicates": sum(1 for lead in expected.values() if lead.duplicate_of),
            "kev_admitted": sum(1 for lead in expected.values()
                                if lead.kev_listed is True and lead.effective_severity not in admitted)}


def audit_hunts(hunted: Iterable[RankedUnit], packages: Iterable[Package], *,
                scanner_blind: bool = False) -> dict[str, Any]:
    """Every lead of a hunted unit is in the menu of one partition or counted as omitted there; none is invented."""
    if scanner_blind:
        by_unit: dict[str, list[Package]] = defaultdict(list)
        for package in packages:
            if package.kind == "hunt":
                by_unit[str(package.unit_key)].append(package)
        for item in hunted:
            found_pkgs = by_unit.pop(item.unit.key, [])
            if not found_pkgs or any(package.lead_ids for package in found_pkgs):
                raise IntegrityError(f"scanner-blind lane B hunt membership failed for {item.unit.key}")
        if by_unit:
            raise IntegrityError(f"hunt packages exist for units that were not selected: {sorted(by_unit)[:5]}")
        return {"status": "passed", "listed_leads": 0}
    menus: dict[str, Counter[str]] = defaultdict(Counter)
    omitted_by_unit: Counter[str] = Counter()
    for package in packages:
        if package.kind == "hunt":
            menus[str(package.unit_key)].update(package.lead_ids)
            omitted_by_unit[str(package.unit_key)] += int(package.document()["truncation"].get("omitted_leads", 0))
    listed = 0
    for item in hunted:
        expected = set(item.unit.lead_ids)
        found = menus.pop(item.unit.key, Counter())
        omitted_count = omitted_by_unit.pop(item.unit.key, 0)
        if (
            not (set(found) <= expected)
            or any(count != 1 for count in found.values())
            or len(found) + omitted_count != len(expected)
        ):
            raise IntegrityError(f"lane B hunt menu membership failed for {item.unit.key}")
        listed += len(found)
    if menus:
        raise IntegrityError(f"hunt packages exist for units that were not selected: {sorted(menus)[:5]}")
    return {"status": "passed", "listed_leads": listed}


@dataclass(frozen=True, slots=True)
class HuntCandidates:
    """The ranked review units of a scope and the gaps of the operations and behaviour model they rest on."""

    ranked: tuple[RankedUnit, ...]
    gaps: tuple[ScopeGap, ...]
    model_identity: Any


def _priority_routes(scope: AcceptedScope) -> list[dict[str, Any]]:
    """Read the full accepted routing population without promoting it to scanner evidence."""
    rows = []
    for shard in scope.producer("review_prioritization").shards:
        if shard.get("producer", {}).get("job") != "job_review_prioritization":
            continue
        for row in scope.store.entities((shard,), kinds=("review_signal",)):
            payload = row["payload"]
            if payload.get("routing_kind") not in {"promoted_lead", "hunt_candidate"}:
                continue
            if (payload.get("authority") != "provisional_navigation_lead"
                    or payload.get("target_snapshot") != scope.target_snapshot
                    or payload.get("run_id") != scope.run_id):
                raise IntegrityError("priority routing identity or provisional authority differs")
            rows.append({**row, "shard_sha256": scope.shard_sha256(shard)})
    return sorted(rows, key=lambda row: (row["payload"]["routing_kind"],
                                        row["payload"]["routing_ordinal"], row["identity"]))


def _routing_matches(row: Mapping[str, Any], paths: Iterable[str], leads: Iterable[Lead] = (),
                     operation: Mapping[str, Any] | None = None) -> bool:
    payload, location = row["payload"], row.get("location")
    if location and location["path"] in paths:
        if operation is None or payload.get("scope") != "function":
            return True
        start, end = payload.get("start_byte"), payload.get("end_byte")
        first, last = operation.get("start_byte"), operation.get("end_byte")
        return (all(type(value) is int for value in (start, end, first, last))
                and isinstance(payload.get("function_id"), str)
                and location.get("file_sha256") == operation.get("file_sha256")
                and start <= first < end and first <= last <= end
                and payload["start_line"] <= operation["start_line"]
                and operation["end_line"] <= payload["end_line"])
    return any(payload.get("observation_identity") == lead.observation_id or
               any(payload.get("subject_artifact") == identity for identity, role in lead.related
                   if role == "artifact") for lead in leads)


def _routing_index(rows: Iterable[dict[str, Any]]) -> dict[tuple[str, str], list[dict[str, Any]]]:
    by_key: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for row in rows:
        payload, location = row["payload"], row.get("location")
        keys = [("path", location["path"])] if location else []
        keys.extend((key, payload[key]) for key in ("observation_identity", "subject_artifact")
                    if payload.get(key))
        for key in keys:
            by_key[key].append(row)
    return by_key


def _matching_routes(by_key: Mapping[tuple[str, str], list[dict[str, Any]]], paths: Iterable[str],
                     leads: Iterable[Lead] = (), operation: Mapping[str, Any] | None = None) -> list[dict[str, Any]]:
    paths, leads = tuple(paths), tuple(leads)
    keys = {("path", path) for path in paths}
    for lead in leads:
        keys.add(("observation_identity", lead.observation_id))
        keys.update(("subject_artifact", identity) for identity, role in lead.related if role == "artifact")
    candidates = {row["identity"]: row for key in keys for row in by_key.get(key, ())}
    matching = [row for _, row in sorted(candidates.items()) if _routing_matches(row, paths, leads, operation)]
    functions = [row for row in matching if row["payload"].get("scope") == "function"]
    if operation is not None and functions:
        best = min(functions, key=lambda row: row["payload"]["end_byte"] - row["payload"]["start_byte"])["payload"]
        span = best["start_byte"], best["end_byte"]
        owners = {row["payload"]["function_id"] for row in functions
                  if (row["payload"]["start_byte"], row["payload"]["end_byte"]) == span}
        unambiguous = len(owners) == 1 and all(
            row["payload"]["start_byte"] <= span[0] and span[1] <= row["payload"]["end_byte"]
            for row in functions)
        matching = [row for row in matching if row["payload"].get("scope") != "function" or (
            unambiguous and row["payload"]["function_id"] in owners
            and (row["payload"]["start_byte"], row["payload"]["end_byte"]) == span)]
    return matching


def _merge_operation_signals(
    chunk: Sequence[ReviewUnit],
    merged_leads: Sequence[Lead],
    weights: RankWeights,
    repeated: Collection[str] = frozenset(),
) -> tuple[Signal, ...]:
    merged: list[Signal] = []
    for template in chunk[0].signals:
        name = template.signal
        if name == "tag_density":
            vals = [
                sig.value
                for unit in chunk
                for sig in unit.signals
                if sig.signal == "tag_density" and sig.value is not None
            ]
            merged.append(Signal("tag_density", min(weights.tag_density, sum(vals)), None) if vals else template)
        elif name == "lead_hints":
            if template.value is None:
                merged.append(template)
            else:
                merged.append(lead_hints(merged_leads, weights, repeated))
        else:
            vals = [
                sig.value
                for unit in chunk
                for sig in unit.signals
                if sig.signal == name and sig.value is not None
            ]
            merged.append(Signal(name, max(vals), None) if vals else template)
    return tuple(merged)


def _coalesce_operation_chunk(chunk: Sequence[ReviewUnit], settings: PackageSettings,
                              repeated: Collection[str] = frozenset()) -> ReviewUnit:
    if len(chunk) == 1:
        return chunk[0]
    from appsec_review.review.behavior import RULE as BEHAVIOR_RULE

    base = chunk[0]
    ops = [unit.operation for unit in chunk if unit.operation is not None]
    op_ids = sorted(str(op["operation_id"]) for op in ops)
    merged_op_id = "operation-" + sha256_hex({"rule": BEHAVIOR_RULE, "coalesced_operations": op_ids})
    start_bytes = [op.get("start_byte") for op in ops]
    end_bytes = [op.get("end_byte") for op in ops]
    all_have_bytes = all(type(b) is int for b in start_bytes) and all(type(b) is int for b in end_bytes)
    mc_by_hash: dict[str, dict[str, Any]] = {}
    for op in ops:
        for mc in op.get("model_context", ()):
            mc_copy = dict(mc)
            mc_by_hash.setdefault(sha256_hex(mc_copy), mc_copy)
    unshown_contexts = max(0, len(mc_by_hash) - settings.max_context_entries)
    merged_op: dict[str, Any] = {
        "schema": str(ops[0]["schema"]),
        "authority": "routing_context",
        "operation_id": merged_op_id,
        "path": str(ops[0]["path"]),
        "file_sha256": str(ops[0]["file_sha256"]),
        "start_line": min(int(op["start_line"]) for op in ops),
        "end_line": max(int(op["end_line"]) for op in ops),
        "start_byte": min(int(b) for b in start_bytes) if all_have_bytes else None,
        "end_byte": max(int(b) for b in end_bytes) if all_have_bytes else None,
        "source_id": str(ops[0]["source_id"]),
        "anchor_ids": sorted({str(aid) for op in ops for aid in op.get("anchor_ids", ())}),
        "classes": sorted({str(cls) for op in ops for cls in op.get("classes", ())}),
        "questions": sorted({str(q) for op in ops for q in op.get("questions", ())}),
        "model_context": [mc_by_hash[k] for k in sorted(mc_by_hash)][: settings.max_context_entries],
        "limitations": [*ops[0].get("limitations", ()),
                        *([f"{settings.max_context_entries} of {len(mc_by_hash)} generated-model contexts of these "
                           "operations are shown."] if unshown_contexts else [])],
    }
    leads_by_id = {lead.observation_id: lead for unit in chunk for lead in unit.leads}
    merged_leads = tuple(leads_by_id[lid] for lid in sorted(leads_by_id))
    ctx_by_key = {(entry.role, entry.id): entry for unit in chunk for entry in unit.context}
    merged_ctx = tuple(ctx_by_key[key] for key in sorted(ctx_by_key))
    merged_paths = tuple(dict.fromkeys(path for unit in chunk for path in unit.paths))
    merged_sources = tuple(sorted({sid for unit in chunk for sid in unit.source_ids}))
    merged_signals = _merge_operation_signals(chunk, merged_leads, settings.rank_weights, repeated)
    merged_key = _unit_key(base.component_id, base.trust_boundary_id, base.build_unit_id, merged_op_id)
    return replace(
        base,
        key=merged_key,
        range_label=merged_op_id,
        paths=merged_paths,
        source_ids=merged_sources,
        leads=merged_leads,
        context=merged_ctx,
        signals=merged_signals,
        operation=merged_op,
    )


def _coalesce_operation_units(units: Sequence[ReviewUnit], settings: PackageSettings,
                              repeated: Collection[str] = frozenset()) -> list[ReviewUnit]:
    """Coalesce sibling single-function ``operation-*`` units in the same source file into cohesive Hunt units."""
    if settings.lead_cluster_lines == 0 or settings.max_operations_per_hunt_package <= 1:
        return list(units)
    pinned_keys = set(settings.hunt_unit_keys)
    passthrough: list[ReviewUnit] = []
    by_file: dict[tuple[str, str | None, str | None, str, str, str], list[ReviewUnit]] = defaultdict(list)
    for unit in units:
        op = unit.operation
        if op is None or unit.key in pinned_keys:
            passthrough.append(unit)
            continue
        file_key = (
            unit.component_id,
            unit.build_unit_id,
            unit.trust_boundary_id,
            str(op["path"]),
            str(op["source_id"]),
            str(op["file_sha256"]),
        )
        by_file[file_key].append(unit)
    if all(len(group) <= 1 for group in by_file.values()):
        return list(units)
    max_ops = settings.max_operations_per_hunt_package
    max_ctx = settings.max_context_entries
    coalesced: list[ReviewUnit] = list(passthrough)
    for file_key in sorted(by_file, key=lambda k: (k[0], k[1] or "", k[2] or "", k[3], k[4])):
        ordered = sorted(
            by_file[file_key],
            key=lambda u: (
                int(u.operation["start_line"]),  # type: ignore[index]
                int(u.operation["end_line"]),    # type: ignore[index]
                str(u.operation["operation_id"]),  # type: ignore[index]
            ),
        )
        current_chunk: list[ReviewUnit] = []
        current_ctx_keys: set[tuple[str, str]] = set()
        for unit in ordered:
            unit_ctx_keys = {(entry.role, entry.id) for entry in unit.context}
            if current_chunk and (
                len(current_chunk) >= max_ops
                or len(current_ctx_keys | unit_ctx_keys) > max_ctx
            ):
                coalesced.append(_coalesce_operation_chunk(current_chunk, settings, repeated))
                current_chunk = [unit]
                current_ctx_keys = set(unit_ctx_keys)
            else:
                current_chunk.append(unit)
                current_ctx_keys |= unit_ctx_keys
        if current_chunk:
            coalesced.append(_coalesce_operation_chunk(current_chunk, settings, repeated))
    coalesced.sort(key=lambda item: item.key)
    return coalesced


def _with_model_checks(units: Sequence[ReviewUnit], links: ThreatLinks, points: int) -> list[ReviewUnit]:
    """The units with the checks the threat model names in their code, as a rank signal and as context.

    A check on the lines of an operation earns that operation the points, not the whole-file unit beside it.
    """
    if not links.available:
        return [replace(unit, signals=(*unit.signals, Signal("model_check", None, "producer_unavailable")))
                for unit in units]
    found = [links.checks_of(unit.paths, unit.operation) for unit in units]
    in_operations = {fact.identity for unit, checks in zip(units, found) if unit.operation is not None for fact in checks}
    result = []
    for unit, checks in zip(units, found):
        earned = any(unit.operation is not None or fact.identity not in in_operations for fact in checks)
        context = {(entry.role, entry.id): entry for entry in (
            *unit.context, *(context_entry(fact.identity, MODEL_CHECK_ROLE, fact.shard_sha256) for fact in checks))}
        result.append(replace(unit, signals=(*unit.signals, Signal("model_check", points if earned else 0, None)),
                              context=tuple(context[key] for key in sorted(context))))
    return result


def rank_hunt_candidates(scope: AcceptedScope, settings: PackageSettings, collection: LeadCollection | None, *,
                         behavior_core: Any = None, threat_links: ThreatLinks | None = None) -> HuntCandidates:
    """Build and rank the review units (``review-unit-rank/6``) exactly as package assembly does.

    The hunting campaign planner (review/hunt_plan.py) reads the same candidates before assembly, so the plan
    and the packages describe the same units.
    """
    from appsec_review.review.behavior import graph_operations, load_model
    effective_collection = collection if collection is not None else LeadCollection((), (), {}, None)
    operations, operation_gaps = graph_operations(scope, limit=settings.max_operation_records)
    model_context, model_gaps, model_identity = {}, (), None
    if behavior_core is not None:
        model_context, model_gaps, model_identity = load_model(
            scope, operations, core=behavior_core, max_bytes=settings.max_behavior_artifact_bytes,
            limit=settings.max_context_entries)
    units = build_units(scope, effective_collection, unit_max_files=settings.unit_max_files,
                        weights=settings.rank_weights, operations=operations, model_context=model_context)
    routes = _routing_index(_priority_routes(scope))
    routed_units = []
    for unit in units:
        matching = _matching_routes(routes, unit.paths, unit.leads, unit.operation)
        scores = [_priority_score(row["payload"], settings.rank_weights.lps) for row in matching
                  if row["payload"]["routing_kind"] == "hunt_candidate"]
        known = [score for score in scores if score is not None]
        signals = tuple(Signal("lps", max(*known, signal.value or 0), None)
                        if signal.signal == "lps" and known else signal for signal in unit.signals)
        context = {(entry.role, entry.id): entry for entry in unit.context}
        for row in matching:
            entry = context_entry(row["identity"], "priority", row["shard_sha256"])
            context[(entry.role, entry.id)] = entry
        routed_units.append(replace(unit, signals=signals,
                                    context=tuple(context[key] for key in sorted(context))))
    repeated = frozenset(grouped_members(effective_collection.repeated_patterns))
    routed_units = _coalesce_operation_units(routed_units, settings, repeated)
    links = threat_links if threat_links is not None else ThreatLinks.load(scope)
    routed_units = _with_model_checks(routed_units, links, settings.rank_weights.model_check)
    ranked_units = (
        rank_units(routed_units, scanner_blind=True)
        if settings.hunt_scanner_blind
        else rank_units(routed_units, repeated=repeated)
    )
    return HuntCandidates(ranked_units, tuple((*operation_gaps, *model_gaps)), model_identity)


def sorted_collection(collection: LeadCollection) -> LeadCollection:
    """The collection with its leads and exclusions in identity order, as assembly reads it."""
    return LeadCollection(tuple(sorted(collection.leads, key=lambda lead: lead.observation_id)),
                          collection.gaps, collection.available, collection.correlation_audit,
                          collection.correlation_shards, collection.non_lead_counts,
                          tuple(sorted(collection.excluded, key=lambda item: item.lead.observation_id)),
                          collection.repeated_patterns, collection.cert_rules_without_cwe)


def assemble_packages(scope: AcceptedScope, settings: PackageSettings | None = None, *,
                      collection: LeadCollection | None = None,
                      cwe_reference: CweReference | None = None,
                      graph_settings: GraphSettings | None = None, slice_sources: Any = None,
                      behavior_core: Any = None, hunt_selection: Any = None,
                      document_navigation: bool = False,
                      scanner_blind: bool = False,
                      split: SplitBuild | None = None) -> Assembly:
    """Assemble both lanes and the package manifest; raises on any membership or integrity failure.

    ``cwe_reference`` is the run-pinned MITRE CWE catalog (``review.references``); without it,
    weakness names come from the accepted ``reference_intelligence`` facts or stay unresolved.
    ``slice_sources`` (``slicing.contract.SliceSources``) backs the slices of dataflow-bounded leads; by
    default it is ``slicing.sources.AcceptedSliceSources`` over ``scope``. When no facade can be built,
    slices keep their path anchors and name the unavailable sources as gaps.
    ``hunt_selection`` (``review.hunt_plan.HuntSelection``) replaces the rank cutoff with the hunting campaign
    plan's unit order and attaches each hunted unit's area record to its packages; without it the top
    ``hunt_max_units`` units by rank are hunted.
    ``split`` builds the packages in several processes and leaves them on disk; the assembly is the same.
    """
    settings = settings or PackageSettings()
    collection = sorted_collection(collection if collection is not None else collect_leads(scope))
    graph_settings = graph_settings if graph_settings is not None else run_graph_settings(scope.run_root)
    assembler = _Assembler(scope, settings, collection, cwe_reference, graph_settings, slice_sources)
    if document_navigation:
        assembler.load_document_navigation()
    admitted = admitted_leads(collection, settings)
    admitted_ids = {lead.observation_id for lead in admitted}
    assembler.admitted_ids = frozenset(admitted_ids)
    # Unknown is never treated as low: a lead the policy leaves out because no assessed severity exists is a
    # named gap on the manifest (and still reaches lane B through its unit), never a silent drop.
    assembler.extra_gaps.extend(
        ScopeGap("lead_admission", lead.observation_id, "skipped",
                 "unknown severity without an assessed severity is outside lanes.lead_admission; the lead is "
                 "not reviewed in lane A and reaches lane B only through its unit")
        for lead in collection.leads
        if lead.effective_severity == "unknown" and lead.observation_id not in admitted_ids)
    reviewed_groups = reviewed_patterns(collection.repeated_patterns, admitted_ids)
    represented_by = {member: representatives[0]
                      for pattern, representatives in reviewed_groups for member in pattern.members}
    # The other sites of a group whose representatives the first check set aside share that answer; no severity rule
    # leaves them out. Whether input reaches a representative, or whether it got a score, says nothing about them, so
    # they only weren't checked.
    set_aside: dict[str, tuple[str, str]] = {}      # site -> the representative, and what the manifest says of the site
    lead_of = {lead.observation_id: lead for lead in collection.leads}
    for pattern in collection.repeated_patterns:
        checked = {lead_id: REPEATED_PATTERN_RESIDUAL if state in STOPPED_AT_ONE_PLACE else FIRST_CHECK_RESIDUALS[state]
                   for lead_id in pattern.representatives
                   if (state := lead_of[lead_id].first_check) in FIRST_CHECK_RESIDUALS}
        members = [lead_id for lead_id in pattern.members if severity_admission(lead_of[lead_id], settings)]
        if not checked or not members or not admitted_ids.isdisjoint(pattern.representatives):
            continue
        set_aside.update(dict.fromkeys(members, min(
            checked.items(), key=lambda item: item[1] == REPEATED_PATTERN_RESIDUAL)))
        assembler.extra_gaps.append(ScopeGap(
            "repeated_patterns", pattern.group_id, "partial",
            f"{pattern.statement}; {pattern.scanner} {pattern.rule_id}: {pattern.shape}; the first check took none of "
            f"its {len(pattern.representatives)} representative(s) further, and its {len(members)} other site(s) were "
            "not checked themselves; excluded-leads.json lists every site"))
    assembler.extra_gaps.extend(
        ScopeGap("repeated_patterns", pattern.group_id, "partial",
                 f"{pattern.statement}; {pattern.scanner} {pattern.rule_id}: {pattern.shape}; "
                 f"{len(representatives)} representative(s) in lane A; excluded-leads.json lists every site")
        for pattern, representatives in reviewed_groups)
    site_groups = cluster_leads(admitted, assembler.graph.enclosing_functions, settings.lead_cluster_lines,
                                site=assembler.graph.lead_site)
    listed = frozenset((*(row["identity"] for row in assembler.priority_routes),
                        *(entry.id for entries in assembler.document_context.values() for entry in entries)))
    splitter = None if split is None else SplitAssembler(assembler, split, listed)
    consolidated_groups = (assembler.consolidate_lead_groups(site_groups) if splitter is None
                           else splitter.consolidate_lead_groups(site_groups))
    in_one: list[Any] = []  # Packages built by this process.
    if split is not None and splitter is not None and len(consolidated_groups) >= split.min_items:
        groups, packages = splitter.lead_packages(consolidated_groups)
    else:
        groups, packages = assembler.finding_leads_packages(consolidated_groups)
        in_one.extend(packages)
    clustered_siblings: dict[str, tuple[str, str]] = {}
    for cluster, pkg in zip(groups, packages, strict=True):
        if len(cluster) > 1:
            canonical_lead_id = cluster[0].observation_id
            for member in cluster:
                if member.observation_id != canonical_lead_id:
                    clustered_siblings[member.observation_id] = (pkg.package_id, canonical_lead_id)
    lane_a = audit_membership(collection, packages, settings.admit_severities, settings.admit_kev,
                             settings.exploration_enabled, settings.exploration_reserve,
                             admission_basis=settings.admission_basis)

    candidates = rank_hunt_candidates(scope, settings, collection, behavior_core=behavior_core,
                                      threat_links=assembler.threat_links)
    ranked, model_identity = candidates.ranked, candidates.model_identity
    effective_scanner_blind = bool(scanner_blind or settings.hunt_scanner_blind)
    if effective_scanner_blind or settings.hunt_unit_keys:
        from appsec_review.review import hunt_plan
        hunted, cutoff_gaps, hunt_areas, hunt_gaps = hunt_plan.select_units(
            ranked,
            settings.hunt_max_units,
            selection=hunt_selection,
            admitted_ids=admitted_ids,
            unit_keys=settings.hunt_unit_keys,
            scanner_blind=effective_scanner_blind,
        )
        if settings.hunt_unit_keys:
            ranked_keys = {item.unit.key for item in ranked}
            missing_gaps = tuple(
                ScopeGap(
                    "lane_b_hunt",
                    unit_key,
                    "skipped",
                    "unit_not_in_scope: configured hunt_unit_keys entry not in review scope",
                )
                for unit_key in settings.hunt_unit_keys
                if unit_key not in ranked_keys
            )
            if missing_gaps:
                cutoff_gaps = (*cutoff_gaps, *missing_gaps)
    elif hunt_selection is not None:
        hunted, cutoff_gaps, hunt_areas, hunt_gaps = hunt_selection.select(ranked, settings.hunt_max_units)
    else:
        hunted, cutoff_gaps = select_hunts(ranked, settings.hunt_max_units)
        hunt_areas = {}
        hunt_gaps = {gap.scope: CUTOFF_REASON for gap in cutoff_gaps}
    assembler.assign_source(hunted)

    def hunts(index: int) -> list[Package]:
        item = hunted[index]
        return assembler.hunts(
            item,
            hunt_selection.campaign(item.unit, hunt_areas[item.unit.key])
            if (hunt_selection is not None and item.unit.key in hunt_areas)
            else None,
            scanner_blind=effective_scanner_blind,
        )

    if split is not None and splitter is not None and len(hunted) >= split.min_items:
        packages.extend(splitter.hunt_packages(len(hunted), hunts))
    else:
        for index in range(len(hunted)):
            in_one.extend(built := hunts(index))
            packages.extend(built)
    lane_b = audit_hunts(hunted, packages, scanner_blind=effective_scanner_blind)
    delivered = set() if splitter is None else splitter.delivered
    if listed:
        for package in in_one:
            delivered.update(listed.intersection(entry["id"] for entry in package.resolved()["context"]))
    for row in assembler.priority_routes:
        if row["identity"] not in delivered:
            assembler.extra_gaps.append(ScopeGap(
                "job_review_prioritization", row["identity"], "truncated",
                f"{row['payload']['routing_kind']} not admitted by source/lead scope, hunt selection or "
                "package context bounds; provisional routing remains unreviewed"))
    if document_navigation:
        for path, entries in sorted(assembler.document_context.items()):
            omitted = sum(entry.id not in delivered for entry in entries)
            if omitted:
                assembler.extra_gaps.append(ScopeGap(
                    "job_document_issue_analysis", path, "truncated",
                    f"{omitted} provisional document records not admitted by package/context bounds or hunt selection"))
    packages.sort(key=lambda package: package.package_id)
    if len({package.package_id for package in packages}) != len(packages):
        raise IntegrityError("package identity collision")
    scope.verify()

    # A missing graph index is already the scope's ``code_graph`` producer gap (review/scope.py).
    gaps = sorted_gaps((*scope.gaps, *collection.gaps, *cutoff_gaps, *assembler.extra_gaps, *candidates.gaps))
    hunted_keys = {item.unit.key for item in hunted}
    unit_packages: dict[str, list[str]] = defaultdict(list)
    for package in packages:
        if package.unit_key is not None:
            unit_packages[package.unit_key].append(package.package_id)
    admitted_counts = {family: {severity: sum(1 for lead in admitted if lead.family == family
                                              and lead.reported_severity == severity)
                                for severity in settings.admit_severities} for family in FAMILIES}
    kev_admitted = {family: sum(1 for lead in admitted if lead.family == family
                                and lead.kev_listed is True
                                and lead.reported_severity not in settings.admit_severities) for family in FAMILIES}
    settings_record = {**settings.record(), "scanner_blind": True} if effective_scanner_blind else settings.record()
    undecided = sum(lead.unlocated_disposition == UNDECIDED for lead in collection.leads)
    document: dict[str, Any] = {
        "schema": MANIFEST_SCHEMA, "assembly_rule": ASSEMBLY_RULE, "package_schema": PACKAGE_SCHEMA,
        "run_id": scope.run_id, "manifest_sha256": scope.manifest_sha256, "target_snapshot": scope.target_snapshot,
        "settings": settings_record, "graph_settings": asdict(graph_settings),
        "admission": sorted([
            *({"lead_id": lead.observation_id, "effective_severity": lead.effective_severity,
               "reported_severity": lead.reported_severity, "assessed_severity": lead.assessed_value,
               "status": "admitted" if lead.observation_id in admitted_ids else "not_admitted",
               "reasons": [] if lead.observation_id in set_aside else admission_reasons(lead, settings),
               "residual_coverage": "review_pending" if lead.observation_id in admitted_ids
               else REPEATED_PATTERN_RESIDUAL if lead.observation_id in represented_by
               else set_aside[lead.observation_id][1] if lead.observation_id in set_aside
               else FIRST_CHECK_RESIDUALS[lead.first_check] if lead.first_check in FIRST_CHECK_RESIDUALS
               else "exploration_reserve_cutoff" if admission_reasons(lead, settings)
               else "unassessed_unknown" if lead.effective_severity == "unknown"
               else "outside_admission_policy",
               **({"package_id": clustered_siblings[lead.observation_id][0],
                   "canonical_lead_id": clustered_siblings[lead.observation_id][1]}
                  if lead.observation_id in clustered_siblings else {}),
               **({"canonical_lead_id": represented_by[lead.observation_id]}
                  if lead.observation_id in represented_by else {}),
               **({"canonical_lead_id": set_aside[lead.observation_id][0]}
                  if lead.observation_id in set_aside else {})} for lead in collection.leads),
            # Leads outside the review scope (T-165 dispositions, T-167 stylistic classes): not admitted
            # by scope, with the reason; the observation remains scanner coverage, never a gap.
            *({"lead_id": item.lead.observation_id, "effective_severity": item.lead.effective_severity,
               "reported_severity": item.lead.reported_severity, "assessed_severity": item.lead.assessed_value,
               "status": "not_admitted", "reasons": [], "residual_coverage": "outside_review_scope",
               "exclusion": item.reason, "exclusion_detail": item.detail[:500]} for item in collection.excluded)],
            key=lambda entry: entry["lead_id"]),
        "source_dispositions": scope.dispositions.record(),
        "rules": {"families": dict(FAMILY_RULES), "rank": RANK_RULE, "obligations": OBLIGATION_RULE,
                  "neighborhood": NEIGHBORHOOD_RULE, "slice": SLICE_RULE},
        "inputs": ShardSet.identities(scope.shards), "evidence_map_sha256": sha256_hex(scope.evidence_map()),
        "packages": [package.entry() for package in packages],
        "unit_contexts": [assembler.unit_contexts[key].entry() for key in sorted(assembler.unit_contexts)],
        "units": [{"unit_key": item.unit.key, **item.rank_record(), "hunted": item.unit.key in hunted_keys,
                   "source_ids": list(item.unit.source_ids), "coverage_scope": "operation" if item.unit.operation else "files",
                   "operation": item.unit.operation,
                   "lead_count": len(item.unit.leads), "package_ids": sorted(unit_packages.get(item.unit.key, ())),
                   # The hunting campaign plan's area for a hunted unit and the named reason an unhunted one was left out.
                   "hunt_area": hunt_areas.get(item.unit.key), "hunt_gap": hunt_gaps.get(item.unit.key)}
                  for item in ranked],
        "behavior_model": model_identity,
        "gaps": [gap.record() for gap in gaps],
        "cwe_reference": cwe_reference.record() if cwe_reference is not None else None,
        "counts": {"leads": collection.counts(), "admitted": admitted_counts, "kev_admitted": kev_admitted,
                   "non_lead_observations": dict(collection.non_lead_counts),
                   **({"cert_rules_without_cwe": dict(collection.cert_rules_without_cwe)}
                      if collection.cert_rules_without_cwe else {}),
                   "dispositions": {"rule": DISPOSITION_RULE, "files": scope.disposition_counts(),
                                    "leads": {FIRST_PARTY: len(collection.leads) - undecided,
                                              **({UNDECIDED: undecided} if undecided else {}),
                                              **collection.exclusion_counts()}},
                   "packages": {"finding_lead": sum(1 for item in packages if item.kind == "finding_lead"),
                                "hunt": sum(1 for item in packages if item.kind == "hunt")},
                   "units": {"total": len(ranked), "hunted": len(hunted), "below_cutoff": len(cutoff_gaps)},
                   "neighborhood_bounds": {kind: assembler.bound_counts[kind]
                                           for kind in ("call_depth", "dataflow_path")}},
        "audit": {"lane_a": lane_a, "lane_b": lane_b,
                  "families_available": {family: bool(collection.available.get(family)) for family in FAMILIES}},
    }
    validate_schema(MANIFEST_SCHEMA_FILE, document, "package manifest")
    document["content_sha256"] = sha256_hex(document)
    return Assembly(tuple(packages), document, gaps,
                    tuple(assembler.unit_contexts[key] for key in sorted(assembler.unit_contexts)),
                    dict(sorted(hunt_gaps.items())), dict(sorted(hunt_areas.items())))


def _reference_weaknesses(scope: AcceptedScope) -> dict[str, tuple[str | None, str | None]]:
    """CWE id -> (name, abstraction) from accepted ``reference_intelligence`` facts."""
    found: dict[str, tuple[str | None, str | None]] = {}
    for row in scope.store.entities(scope.producer("reference_intelligence").shards, kinds=("precomputed_fact",)):
        result = row["payload"].get("result") or {}
        weakness = result.get("weakness") if isinstance(result.get("weakness"), Mapping) else {}
        cwe = result.get("weakness_id")
        if isinstance(cwe, str) and weakness.get("known"):
            name, abstraction = weakness.get("name"), weakness.get("abstraction")
            found[cwe] = (str(name)[:256] if name else None, str(abstraction)[:64] if abstraction else None)
    return dict(sorted(found.items()))


def publish_body(path: Path, body: bytes, differs: str) -> None:
    """Write ``body``; a file that is already there must hold the same bytes."""
    if not path.is_file():
        atomic_bytes(path, body)
    elif path.read_bytes() != body:
        raise IntegrityError(f"published {differs}")


def publish_packages(assembly: Assembly, out_dir: Path, *, run_root: Path | None = None,
                     allowed: WorkersAllowed | None = None) -> Path:
    """Write package bytes and the manifest under a run-owned directory, then verify them.

    What a split build already left there is only verified. ``allowed`` lets several processes verify."""
    out_dir = Path(out_dir)
    for unit_context in assembly.unit_contexts:
        if isinstance(unit_context, StoredUnitContext) and unit_context.assembly_dir == out_dir:
            continue
        publish_body(out_dir / unit_context.path, unit_context.body,
                     f"unit context differs from its reassembly: {unit_context.unit_key}")
    for package in assembly.packages:
        path = out_dir / "packages" / f"{package.package_id}.json"
        if isinstance(package, StoredPackage) and package.file == path:
            continue
        publish_body(path, package.body, f"package differs from its reassembly: {package.package_id}")
    manifest_path = out_dir / "package-manifest.json"
    if manifest_path.is_file() and manifest_path.read_bytes() != assembly.manifest_bytes:
        raise IntegrityError("published package manifest differs from its reassembly")
    atomic_bytes(manifest_path, assembly.manifest_bytes)
    verify_package_manifest(manifest_path, run_root=run_root, allowed=allowed)
    return manifest_path


def verify_package_manifest(manifest_path: Path, *, run_root: Path | None = None,
                            allowed: WorkersAllowed | None = None) -> dict[str, Any]:
    """Verify the manifest hash and every package's bytes before a consumer reads them."""
    manifest_path = Path(manifest_path)
    document = json.loads(manifest_path.read_text(encoding="utf-8"))
    if document.get("schema") != MANIFEST_SCHEMA:
        raise IntegrityError("unsupported package manifest schema")
    claimed = document.pop("content_sha256", None)
    if claimed != sha256_hex(document):
        raise IntegrityError("package manifest content hash mismatch")
    document["content_sha256"] = claimed
    validate_schema(MANIFEST_SCHEMA_FILE, document, "package manifest")
    verify_behavior_model(document, run_root)
    assembly_dir = manifest_path.parent
    packages: dict[str | None, list[Mapping[str, Any]]] = defaultdict(list)
    for entry in document["packages"]:
        packages[entry["unit_context_sha256"]].append(entry)
    alone = packages.pop(None, [])
    with_context = [(entry, packages.pop(entry["sha256"], [])) for entry in document["unit_contexts"]]

    # One unit context at a time with the packages that pin it: each is read once, and they are never all in memory.
    def verify(index: int) -> None:
        if index < len(alone):
            _verify_package(assembly_dir, alone[index])
            return
        entry, pinned = with_context[index - len(alone)]
        reference = {"schema": entry["schema"], "path": entry["path"], "sha256": entry["sha256"],
                     "size_bytes": entry["bytes"]}
        if entry["path"] != f"{UNIT_CONTEXT_DIRECTORY}/{entry['sha256']}.json":
            raise IntegrityError(f"unit context path is not content-addressed: {entry['unit_key']}")
        unit_document = load_unit_context(assembly_dir, reference)
        if unit_document["unit_key"] != entry["unit_key"]:
            raise IntegrityError(f"unit context does not match the manifest: {entry['unit_key']}")
        for package in pinned:
            _verify_package(assembly_dir, package, reference, unit_document)

    count = len(alone) + len(with_context)
    if allowed is not None and count >= MIN_ITEMS:
        split_work(count, verify, what="package checks", allowed=allowed)
    else:
        for index in range(count):
            verify(index)
    for unlisted in packages.values():
        raise IntegrityError(f"package references an unlisted unit context: {unlisted[0]['package_id']}")
    return document


def _verify_package(assembly_dir: Path, entry: Mapping[str, Any], unit_reference: Mapping[str, Any] | None = None,
                    unit_document: Mapping[str, Any] | None = None) -> None:
    """One package against its manifest entry and against the verified unit context that the entry names."""
    path = assembly_dir / "packages" / f"{entry['package_id']}.json"
    if not path.is_file() or file_sha256(path) != entry["sha256"]:
        raise IntegrityError(f"package bytes do not match the manifest: {entry['package_id']}")
    body = json.loads(path.read_text(encoding="utf-8"))
    package_id = body.pop("package_id")
    if package_id != entry["package_id"] or package_id != f"{body['kind']}-{sha256_hex(body)}":
        raise IntegrityError(f"package identity does not match its body: {entry['package_id']}")
    reference = body.get("unit_context")
    if (reference is None) != (entry["unit_context_sha256"] is None) or (
            reference is not None and reference["sha256"] != entry["unit_context_sha256"]):
        raise IntegrityError(f"package unit context reference does not match the manifest: {entry['package_id']}")
    if reference is not None and unit_reference is not None and unit_document is not None:
        # The package's own pin: the bytes verified by the caller, by the same path, hash and size, and they merge cleanly.
        if any(reference.get(key) != value for key, value in unit_reference.items()):
            raise IntegrityError(f"package unit context does not match its reference: {entry['package_id']}")
        merge_unit_context({**body, "package_id": package_id}, unit_document)


def verify_behavior_model(document: Mapping[str, Any], run_root: Path | None) -> None:
    """Recheck generated routing inputs on every package-manifest read, including final publication."""
    model = document.get("behavior_model")
    if model is None:
        return
    if run_root is None or Path(run_root).name != document["run_id"]:
        raise IntegrityError("generated model verification requires the exact run_root")
    from appsec_review.jobs.bound_artifacts import resolve_bound
    for reference in (model["handoff"], *model["artifacts"].values()):
        resolve_bound(run_root, reference)
