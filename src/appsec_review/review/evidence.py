"""Evidence admissibility and re-resolution of model citations (design R3).

A model citation reaches the ledger only as an :class:`EvidenceRelation` produced here, after the
cited logical identity has been re-resolved against the accepted manifest. Anything that cannot be
resolved becomes an ``evidence_gap``; truncated or incomplete resolution is recorded with
``complete=False`` and can never satisfy an obligation.

``evidence-admissibility/3`` changes one mapping of the graph-fact branch added in ``/2``: a ``dominating`` guard or
a bounded range recorded as ``contradicts`` on ``missing_or_ineffective_guard`` stands only when
:mod:`appsec_review.graph.bounds` shows from the exported facts that it bounds the destination and the citing role is
blue, verifier or judge; otherwise the relation is recorded as ``qualifies`` and carries the reason.

``evidence-admissibility/2`` added the graph-fact branch (docs/architecture/code-graph-precomputation.md
section 6): a cited ``call_site``, ``sink_site``, ``entry_point``, ``dataflow_path``, ``guard_fact`` or
``range_fact`` is ``DIRECT_FOR_MAPPED_PREDICATE`` only for the predicates ``graph-fact-predicates/1``
maps for its family (after the family's source-class condition), and only when the payload of the
entity re-resolved from the accepted manifest is a ``graph-fact/1`` record of that family whose
``admissibility.direct_eligible`` is ``true`` and whose ``graph-fact-admissibility/1`` conditions
re-check clean. ``flow_summary`` and every ineligible fact are ``INDIRECT``. The payload is read from
the ``find`` result inside :func:`resolve_relation`; nothing a model writes can set it.

A cited sink, or a symbol, span or AST node containing sinks, supports ``missing_or_ineffective_guard``
directly only when each sink's own guard and range facts were published, none of them bounds it, and none
could have been lost unnoticed (:func:`sinks_shown_unguarded`). A missing fact is a gap, never support.

A refuter's cited call, or function making it, contradicts a claim about the callee directly only when every
caller of the callee, in any file, bounds the argument (:func:`_caller_edge_bounds_callee_sink`). A caller list
that is unreadable, cut off or known to be incomplete never shows that.
"""
from __future__ import annotations

from enum import StrEnum
import math
from pathlib import PurePosixPath
import re
from typing import Any, Callable, Collection, Iterable, Mapping

from appsec_review.graph.contract import (
    ADMISSIBILITY_RULE as GRAPH_FACT_ADMISSIBILITY_RULE, FAMILY_KINDS, GRAPH_FACT_SCHEMA, Coverage, Family,
    ineligibility_reasons, mapped_predicates,
)
from appsec_review.graph.bounds import (
    destination_bytes,
    fact_bounds_destination,
    guard_bounds_destination,
    sink_destination_bytes,
)
from appsec_review.graph.normalize import RANGE_ANALYSIS_METHODS
from appsec_review.machine_faults import raise_machine_fault
from appsec_review.retrieval.core import RetrievalCore, RetrievalGap, RetrievalIntegrityError
from appsec_review.retrieval.model import EntityKind, LogicalIdentity
from appsec_review.review.identity import make_id, sha256_hex
from appsec_review.review.models import (  # make_gap is re-exported for compatibility
    MAX_GAP_REASON, Admissibility, Claim, EvidenceRelation, Gap, GapClass, IntegrityError, Predicate, RelationKind,
    make_gap,
)
from appsec_review.review import admission
from appsec_review.review.numeric_reasoning import normalize_cwe
from appsec_review.review.obligations import ADMISSIBILITY_RULES_VERSION
from appsec_review.review.warrants import (
    WARRANT_RULE_VERSION, PredicateWarrant, WarrantScope, bind_warrant_relation_id, evaluate_warrant,
)
EVIDENCE_RELATION_KINDS = frozenset({RelationKind.SUPPORTS, RelationKind.CONTRADICTS, RelationKind.QUALIFIES})
SATISFYING_ADMISSIBILITY = frozenset({Admissibility.DIRECT, Admissibility.DIRECT_FOR_MAPPED_PREDICATE})

# R3: kinds whose content can bear on a predicate. What each can establish for WHICH predicate is the
# closed ``predicate-admission/2`` table (review/admission.py): DIRECT, ANALYST_ASSESSED or INDIRECT.
DIRECT_KINDS: frozenset[EntityKind] = frozenset({
    EntityKind.SOURCE_SPAN, EntityKind.AST_NODE, EntityKind.IR_ENTITY, EntityKind.SYMBOL,
    EntityKind.BUILD_ACTION, EntityKind.COMPILE_UNIT, EntityKind.OBJECT_FILE, EntityKind.LIBRARY,
    EntityKind.EXECUTABLE, EntityKind.BUILD_ARTIFACT, EntityKind.PACKAGE, EntityKind.ARCHIVE_MEMBER,
    EntityKind.BYTECODE_MODULE, EntityKind.MANAGED_ASSEMBLY, EntityKind.WASM_MODULE,
    EntityKind.EVIDENCE_ARTIFACT, EntityKind.BINARY_FUNCTION, EntityKind.BINARY_CALL_SITE,
})
# R3: direct only for the predicate(s) the producing rule's versioned mapping names.
MAPPED_KINDS: frozenset[EntityKind] = frozenset({EntityKind.TOOL_OBSERVATION})
# R3: may guide search, never satisfies an obligation. Every kind R3 does not list as direct or
# mapped is also treated as indirect (default deny); this set names the ones R3 lists explicitly.
INDIRECT_KINDS: frozenset[EntityKind] = frozenset({
    EntityKind.HOTSPOT, EntityKind.PRIORITY_ITEM, EntityKind.HISTORY_SIGNAL, EntityKind.CHANGE,
    EntityKind.CHANGE_CONTEXT_SIGNAL, EntityKind.REVIEW_SIGNAL, EntityKind.TAG_ASSIGNMENT,
    EntityKind.REVIEW_UNIT,
})
# R3: reference context. OSV, NVD, CISA KEV and FIRST EPSS records (advisories, the scanner-reported
# dependency identities they are matched to, and the precomputed facts that join them to pinned
# feeds, such as ``dependency_advisories`` and ``reference_intelligence``) describe an advisory or a
# weakness in general, never this target. They are INDIRECT for every predicate: they may guide
# search and scoring context but never satisfy an obligation alone. A dependency claim still needs
# target evidence, e.g. the resolved package version from an SBOM, lockfile or artifact inventory
# (``package``/``archive_member`` entities, which are direct for ``affected_construct``).
REFERENCE_KINDS: frozenset[EntityKind] = frozenset({
    EntityKind.ADVISORY, EntityKind.DEPENDENCY_PACKAGE, EntityKind.PRECOMPUTED_FACT,
})
INDIRECT_KINDS = INDIRECT_KINDS | REFERENCE_KINDS
# R3 (evidence-admissibility/2): code-graph fact kinds. Direct only for the predicates the family's
# versioned mapping names, and only when the re-resolved payload is direct-eligible; ``flow_summary``
# has no mapped predicate and is therefore indirect for every predicate.
GRAPH_KINDS: frozenset[EntityKind] = frozenset(FAMILY_KINDS.values())
_EVIDENCE_BEARING = frozenset({EntityKind.TOOL_OBSERVATION, EntityKind.EVIDENCE_ARTIFACT,
                               EntityKind.FINDING_PACKAGE})
if admission.ADMITTED_KINDS != DIRECT_KINDS:     # the table must cover exactly the kinds classify() sends to it
    raise ImportError("predicate-admission table and DIRECT_KINDS differ")
# Binary-derived kinds: a citation must resolve to a binary hash, a function address and pseudo-C lines.
BINARY_KINDS: frozenset[EntityKind] = frozenset({
    EntityKind.BINARY_FUNCTION, EntityKind.BINARY_CALL_SITE, EntityKind.BINARY_IMPORT, EntityKind.BINARY_STRING,
})
BINARY_CITATION_GAP = "binary-derived evidence must cite binary hash, function address and pseudo-C line"

# R3 (evidence-admissibility/3): roles that may contradict ``missing_or_ineffective_guard`` with a graph fact.
# Red's counterevidence is always ``qualifies``.
GUARD_CONTRADICTION_ROLES: frozenset[str] = frozenset({"blue_team_refuter", "independent_verifier", "judge"})
_GUARD_KINDS = frozenset({EntityKind.GUARD_FACT, EntityKind.RANGE_FACT})
NOT_BOUNDING_REASON = "guard_not_shown_to_bound_destination"
CWE113_HTTP_FRAMING_REASON = "cwe_113_requires_http_header_framing"
MAX_RELATION_REASON = 200

_BUILD_OR_DEPENDENCY_MANIFEST_NAMES: frozenset[str] = frozenset({
    "cmakelists.txt", "makefile", "makefile.am", "makefile.in", "gnumakefile",
    "meson.build", "meson_options.txt", "meson.options", "configure.ac", "configure.in",
    "build", "build.bazel", "build.gn", "workspace", "workspace.bazel", "module.bazel",
    "sconstruct", "sconscript", "build.ninja", "conanfile.txt", "conanfile.py",
    "vcpkg.json", "vcpkg-configuration.json", "cargo.toml", "cargo.lock",
    "package.json", "package-lock.json", "npm-shrinkwrap.json", "pnpm-lock.yaml",
    "yarn.lock", "bun.lockb", "bun.lock", "go.mod", "go.sum", "go.work",
    "pyproject.toml", "setup.py", "setup.cfg", "requirements.txt", "pipfile",
    "pipfile.lock", "poetry.lock", "uv.lock", "gemfile", "gemfile.lock",
    "composer.json", "composer.lock", "pom.xml", "build.gradle", "build.gradle.kts",
    "settings.gradle", "settings.gradle.kts", "gradle.lockfile", "libs.versions.toml",
    "packages.config", "packages.lock.json", "directory.packages.props",
    "directory.build.props", "package.swift", "package.resolved", "pubspec.yaml",
    "pubspec.lock", "mix.exs", "mix.lock",
})
_BUILD_OR_DEPENDENCY_MANIFEST_SUFFIXES: tuple[str, ...] = (
    ".cmake", ".pc", ".csproj", ".fsproj", ".vbproj", ".vcxproj", ".props", ".targets",
    ".podspec", ".gradle",
)
_VENDORED_PATH_SEGMENTS: frozenset[str] = frozenset({
    "vendor", "vendors", "third_party", "third-party", "thirdparty", "vendored",
    "external", "externals", "extern", "deps", "dependencies", "subprojects",
    "bundled", "node_modules",
})
_SUPPLY_CHAIN_ADVISORY_SCANNERS: frozenset[str] = frozenset({
    "native-advisory-lookup", "library-reachability", "cve-bin-tool", "tool-cve-bin-tool",
    "tool-osv-scanner", "osv-scanner", "osv", "tool-grype", "grype",
    "tool-trivy", "trivy",
})
_NATIVE_VERSION_EVIDENCE_KINDS: frozenset[str] = frozenset({
    "macro_version", "macro_version_tuple", "pkgconfig_version", "cmake_version",
})
_HTTP_HEADER_FRAMING_RE = re.compile(
    r"HTTP/[123](?:\.[01])?\b"
    r"|\b(?:Content-Type|Content-Length|Content-Disposition|Transfer-Encoding"
    r"|Set-Cookie|WWW-Authenticate|Cache-Control|Strict-Transport-Security"
    r"|Access-Control-Allow-[A-Za-z-]+|X-Frame-Options|X-Content-Type-Options)\s*:"
    r"|\bLocation\s*:"
    r"|\bStatus\s*:\s*\d{3}\b"
    r"|\b(?:set_header|add_header|append_header|write_header|send_header"
    r"|setHeader|addHeader|putHeader|ResponseHeader|HeaderWrite|HttpResponse"
    r"|http_response|HeaderMap)\b"
    r"|\bhttp::(?:response|field|header)\b"
    r"|\bw\.Header\s*\(\s*\)",
    re.IGNORECASE,
)


def is_build_or_dependency_manifest_path(path: str | None) -> bool:
    """Whether ``path`` names a build script or package/dependency manifest."""
    if not isinstance(path, str) or not path.strip():
        return False
    norm = path.replace("\\", "/").strip("/")
    if not norm:
        return False
    base = PurePosixPath(norm).name.casefold()
    if base in _BUILD_OR_DEPENDENCY_MANIFEST_NAMES:
        return True
    if base.startswith("requirements") and base.endswith((".txt", ".in")):
        return True
    return base.endswith(_BUILD_OR_DEPENDENCY_MANIFEST_SUFFIXES)


def _is_vendored_component_path(path: str | None) -> bool:
    if not isinstance(path, str) or not path.strip():
        return False
    parts = [p.casefold() for p in path.replace("\\", "/").split("/") if p and p != "."]
    return any(part in _VENDORED_PATH_SEGMENTS for part in parts[:-1])


def _entity_logical_path(entity: Mapping[str, Any]) -> str | None:
    loc = entity.get("location")
    if isinstance(loc, Mapping) and isinstance(loc.get("path"), str) and loc["path"]:
        return str(loc["path"])
    payload = entity.get("payload")
    if isinstance(payload, Mapping) and isinstance(payload.get("path"), str) and payload["path"]:
        return str(payload["path"])
    name = entity.get("name")
    if isinstance(name, str) and ("/" in name or is_build_or_dependency_manifest_path(name)):
        return name
    return None


def _is_target_inventory_dependency(entity: Mapping[str, Any]) -> bool:
    if entity.get("kind") != EntityKind.DEPENDENCY_PACKAGE.value or entity.get("index") != "inventory":
        return False
    payload = entity.get("payload")
    if not isinstance(payload, Mapping):
        return False
    has_target_binding = any(
        payload.get(k) is not None
        for k in ("dependency_id", "package_root", "native_candidate", "observations")
    )
    has_version_or_purl = bool(
        (isinstance(payload.get("version"), str) and payload["version"].strip())
        or (isinstance(payload.get("purl"), str) and payload["purl"].strip())
    )
    return has_target_binding and has_version_or_purl


def _is_target_sca_reachability_signal(entity: Mapping[str, Any]) -> bool:
    if entity.get("kind") != EntityKind.REVIEW_SIGNAL.value:
        return False
    if entity.get("index") not in {"inventory", "components", "observations"}:
        return False
    payload = entity.get("payload")
    if not isinstance(payload, Mapping) or payload.get("signal_kind") != "sca_reachability":
        return False
    rc = payload.get("reachability") or payload.get("reachability_class")
    if rc not in {"symbol_reachable", "package_imported"}:
        return False
    call_sites = payload.get("call_sites")
    return isinstance(call_sites, list) and len(call_sites) > 0


_BENIGN_PARTIAL_GUARD_GAP_PREFIXES: tuple[str, ...] = (
    "truncated_guards:",
    "guards_left_out:",
    "constrains_sink_operand_unknown:",
    "post_dominating_only:",
)
_LEFT_OUT_FACT_GAP_PREFIXES: tuple[str, ...] = ("truncated_guards:", "guards_left_out:", "ranges_left_out:")
_UNNAMED_FACT_LOSS_GAP_PREFIXES: tuple[str, ...] = (
    "export_truncated: guards ",
    "export_truncated: ranges ",
    "export_unavailable: guards",
    "export_unavailable: ranges",
    "max_facts_per_family_per_scope:",
)
_MASK_ASSIGN_RE = re.compile(
    r"\b(?P<var>[A-Za-z_]\w*)\s*=\s*[^;=]+?&\s*(?P<mask>0x[0-9a-fA-F]+|\d+)[uUlL]*\s*;"
)
_INLINE_MASK_RE = re.compile(r"&\s*(?P<mask>0x[0-9a-fA-F]+|\d+)[uUlL]*\b")
_MIN_CLAMP_RE = re.compile(
    r"\b(?:std::)?(?:min|clamp)\s*(?:<[^>]+>)?\s*\([^;]*?,\s*(?P<bound>0x[0-9a-fA-F]+|\d+)[uUlL]*\s*\)"
)
_EARLY_RETURN_GUARD_RE = re.compile(
    r"\bif\s*\(\s*(?P<var>[A-Za-z_]\w*)\s*(?P<op>>=|>)\s*(?P<bound>0x[0-9a-fA-F]+|\d+)[uUlL]*\s*\)"
    r"\s*\{?\s*return\b"
)
_FIXED_CHAR_ARRAY_RE = re.compile(
    r"\b(?:unsigned\s+char|char|uint8_t|std::byte)\s+\w+\s*\[\s*(?P<cap>0x[0-9a-fA-F]+|\d+)\s*\]"
)


def _is_direct_eligible_graph_payload(entity_kind: EntityKind, payload: Mapping[str, Any] | None) -> bool:
    if not isinstance(payload, Mapping):
        return False
    if payload.get("schema") != GRAPH_FACT_SCHEMA or payload.get("family") != entity_kind.value:
        return False
    block = payload.get("admissibility")
    if not isinstance(block, Mapping) or block.get("rule") != GRAPH_FACT_ADMISSIBILITY_RULE:
        return False
    if block.get("direct_eligible") is not True or list(block.get("ineligibility_reasons") or ()) != []:
        return False
    return not ineligibility_reasons(payload)


def _is_truncated_only_guard_payload(payload: Mapping[str, Any] | None) -> bool:
    if not isinstance(payload, Mapping):
        return False
    if payload.get("schema") != GRAPH_FACT_SCHEMA or payload.get("family") != EntityKind.GUARD_FACT.value:
        return False
    if payload.get("exact") is not True:
        return False
    reasons = ineligibility_reasons(payload)
    if reasons != ("incomplete_coverage",):
        return False
    gaps = payload.get("gaps")
    if not isinstance(gaps, list) or not gaps:
        return False
    return all(isinstance(g, str) and g.startswith(_BENIGN_PARTIAL_GUARD_GAP_PREFIXES) for g in gaps)


def read_all_pages(query: Callable[..., Mapping[str, Any]], /, *, max_pages: int | None = None,
                   last_page_may_be_truncated: bool = False, **parameters: Any) -> list[Mapping[str, Any]] | None:
    """Every result of a cursor-paged query, or ``None`` when some of them could not be read.

    ``last_page_may_be_truncated`` is for a query that also reports results it was not asked for as truncated.
    """
    results: list[Mapping[str, Any]] = []
    cursor: str | None = None
    pages = 0
    while True:
        if pages == max_pages:
            return None
        pages += 1
        response = query(cursor=cursor, **parameters)
        page = response.get("results") or ()
        results.extend(page)
        cursor = (response.get("pagination") or {}).get("next_cursor")
        if response.get("status") != "ok" or (
                cursor is None and response.get("truncated") and not last_page_may_be_truncated):
            return None
        if cursor is None:
            return results
        if not page:  # the response byte budget withheld every result, so the cursor cannot advance
            return None


_MAX_LOOKUP_PAGES = 200
_NOT_READABLE = (RetrievalGap, LookupError, ValueError, TypeError, OSError)  # unless ``raise_machine_fault`` raises


def _read_rows(core: RetrievalCore, query: Callable[..., Mapping[str, Any]], /,
               **parameters: Any) -> list[Mapping[str, Any]] | None:
    """Every result of ``query``, or ``None`` when it failed, was cut off or has over ``_MAX_LOOKUP_PAGES`` pages."""
    try:
        return read_all_pages(query, max_pages=_MAX_LOOKUP_PAGES, limit=min(100, core.limits.max_results), **parameters)
    except RetrievalIntegrityError:
        raise
    except _NOT_READABLE as exc:
        raise_machine_fault(exc)
        return None


def read_sinks(core: RetrievalCore, path: str) -> list[Mapping[str, Any]] | None:
    """Every published ``sink_site`` in ``path``, or ``None`` when some of them could not be read."""
    try:
        return read_all_pages(core.find, kind=EntityKind.SINK_SITE.value, path=path, indexes=("graph",),
                               limit=min(100, core.limits.max_results))
    except RetrievalIntegrityError:
        raise
    except _NOT_READABLE as exc:
        raise_machine_fault(exc)
        return None


def _performs_range_analysis(sink: Mapping[str, Any]) -> bool:
    language = ((sink.get("payload") or {}).get("scope") or {}).get("language")
    return RANGE_ANALYSIS_METHODS.get(str(language)) != "not-performed"


# ``n != 0`` before a sink leaves its operand unbounded. Any other check of the operand may bound it.
_ONLY_EXCLUDES_ONE_VALUE = frozenset({("!=", "true_branch"), ("==", "false_branch")})


def _read_sink_facts(core: RetrievalCore, sink: Mapping[str, Any],
                     ) -> tuple[list[Mapping[str, Any]], list[Mapping[str, Any]], bool]:
    """The results of the sink's own guard and range facts, and whether all of them were read."""
    sink_id = str(sink["identity"])
    related = core.trace(identity=sink_id, relations=("GUARDS", "DERIVED_FROM"), depth=1,
                         limit=min(100, core.limits.max_results))
    complete = related.get("status") == "ok" and not related.get("truncated")
    guard_results: list[Mapping[str, Any]] = []
    range_results: list[Mapping[str, Any]] = []
    for row in related.get("results", ()):
        if row.get("target_id") != sink_id or not isinstance(row.get("source_id"), str):
            continue
        found = core.find(identity=row["source_id"], limit=1).get("results", ())
        if not found:
            complete = False
            continue
        f_ent = found[0]
        f_pl = f_ent.get("payload") if isinstance(f_ent.get("payload"), Mapping) else {}
        f_res = f_pl.get("result") if isinstance(f_pl.get("result"), Mapping) else None
        if f_ent.get("kind") not in {EntityKind.GUARD_FACT.value, EntityKind.RANGE_FACT.value}:
            continue
        if f_res is None or any(str(gap).startswith(_LEFT_OUT_FACT_GAP_PREFIXES) for gap in f_pl.get("gaps") or ()):
            complete = False
        if f_res is not None:
            (guard_results if f_ent["kind"] == EntityKind.GUARD_FACT.value else range_results).append(f_res)
    return guard_results, range_results, complete


def _sink_facts_show_no_bound(core: RetrievalCore, sink: Mapping[str, Any]) -> bool:
    """True only when the sink's own guard and range facts were read, none is missing and none bounds it.

    The export records at least one ``none`` or ``dominating`` guard row for every sink it analysed and,
    where the language has range analysis, one range row per sink operand. A sink without them was not
    analysed: that is a gap, not an unguarded sink.
    """
    guard_results, range_results, complete = _read_sink_facts(core, sink)
    if not complete:
        return False
    if not any(g.get("guard_state") in {"none", "dominating"} for g in guard_results):
        return False
    if not range_results and _performs_range_analysis(sink):
        return False
    for g_res in guard_results:
        if guard_bounds_destination(g_res).bounds:
            return False
        if g_res.get("guard_state") == "dominating":
            constrains = g_res.get("constrains_sink_operand")
            comp = g_res.get("comparison")
            if not isinstance(constrains, bool):
                return False
            operator = comp.get("operator") if isinstance(comp, Mapping) else None
            if constrains and (operator, g_res.get("polarity")) not in _ONLY_EXCLUDES_ONE_VALUE:
                return False
    dest = sink_destination_bytes(guard_results)
    return not any(fact_bounds_destination("range_fact", r_res, dest).bounds for r_res in range_results)


def _scope_loses_no_unnamed_facts(core: RetrievalCore, sinks: Collection[Mapping[str, Any]]) -> bool:
    """True when no guard or range fact of ``sinks`` can be missing without its own facts saying so.

    Seeded scopes are always ``partial``, so the status alone decides nothing. Only a missing export, or a
    gap that drops facts without naming their sink, hides a guard. The normalizer lists those gaps first,
    where a shortened gap list keeps them.
    """
    shards = read_all_pages(core.coverage, indexes=("graph",), limit=min(100, core.limits.max_results))
    if shards is None:
        return False
    rows: dict[str, list[tuple[Any, str]]] = {}
    for shard in shards:
        for row in shard.get("coverage") or ():
            rows.setdefault(str(row.get("area")), []).append((row.get("status"), str(row.get("gap") or "")))
    for sink in sinks:
        families = [Family.GUARD_FACT] + ([Family.RANGE_FACT] if _performs_range_analysis(sink) else [])
        for family in families:
            published = rows.get(f"graph:{sink['payload']['scope']['scope_id']}:{family.value}")
            if not published:
                return False
            for status, text in published:
                if status not in {Coverage.COMPLETE.value, Coverage.PARTIAL.value} or str(sink["identity"]) in text:
                    return False
                if any(gap.startswith(_UNNAMED_FACT_LOSS_GAP_PREFIXES) for gap in text.split("; ")):
                    return False
    return True


def sinks_shown_unguarded(core: RetrievalCore, sinks: Collection[Mapping[str, Any]]) -> bool:
    """True only when each sink's own guard and range facts show that nothing bounds it.

    A fact that is missing, unreadable or could have been lost never shows that a guard is absent.
    """
    for sink in sinks:
        scope = (sink.get("payload") or {}).get("scope")
        if not isinstance(scope, Mapping) or not isinstance(scope.get("scope_id"), str) or not scope["scope_id"]:
            return False
    try:
        return (
            bool(sinks)
            and all(_sink_facts_show_no_bound(core, sink) for sink in sinks)
            and _scope_loses_no_unnamed_facts(core, sinks)
        )
    except RetrievalIntegrityError:
        raise
    except _NOT_READABLE as exc:
        raise_machine_fault(exc)
        return False


class BoundCheck(StrEnum):
    """What the recorded facts say about code that a verifier cites for a missing bound.

    It is the ``reason`` of that relation when no check showed the code unguarded. Only the decision over several
    verifiers reads it: the relation itself never satisfies an obligation.
    """

    NOT_ANALYSED = "machine_check:not_analysed"      # no sink of the code has guard or range facts
    INCONCLUSIVE = "machine_check:inconclusive"      # there are facts, and they do not settle whether a bound holds
    BOUND_RECORDED = "machine_check:bound_recorded"  # the facts of a sink the code may mean show a bound


_BOUND_CHECK_KINDS = frozenset({
    "symbol", "source_span", "ast_node", "ir_entity", "sink_site", "call_site", "binary_function", "binary_call_site"})


def _sinks_meant(core: RetrievalCore, relation: EvidenceRelation, claim: Claim, cited: Collection[str],
                 sinks_of: Callable[[RetrievalCore, str], list[Mapping[str, Any]] | None]) -> list[Mapping[str, Any]]:
    """The sinks ``relation`` may mean.

    These are the sinks that the claim, this citation or the same answer (``cited``) names by identity, and those at
    the single lines this citation and the claim name: a missing bound can be cited at another copy than the one named
    as sink. A whole function or a block of lines names no copy in it, so all of its sinks count only when nothing more
    exact names any.
    """
    def entity(identity: str) -> Mapping[str, Any]:
        found = core.find(identity=identity, limit=1).get("results", ())
        return found[0] if found else {}

    def lines(identity: str) -> tuple[str, int, int] | None:
        place = entity(identity).get("location") or {}
        path, first = place.get("path"), place.get("start_line")
        return (path, first, place.get("end_line") or first) if isinstance(path, str) and isinstance(first, int) else None

    def at(sink: Mapping[str, Any], place: tuple[str, int, int]) -> bool:
        spot = sink.get("location") or {}
        line = spot.get("start_line")
        return isinstance(line, int) and spot.get("path") == place[0] and place[1] <= line <= place[2]

    def function(sink: Mapping[str, Any]) -> str | None:
        return (((sink.get("payload") or {}).get("result") or {}).get("enclosing_function") or {}).get("symbol")

    def of_kind(identity: str, *kinds: EntityKind) -> bool:
        return identity.startswith(tuple(f"asr:{kind.value}:" for kind in kinds))

    named = [entity(identity) for identity in sorted({relation.entity_id, *claim.affected_entities, *cited})
             if of_kind(identity, EntityKind.SINK_SITE)]
    meant = {str(sink["identity"]): sink for sink in named if sink}
    places = {identity: place for identity in dict.fromkeys((relation.entity_id, *claim.affected_entities))
              if (identity == relation.entity_id or not of_kind(identity, EntityKind.SOURCE_FILE))
              and (place := lines(identity))}
    near = [sink for path in sorted({place[0] for place in places.values()}) for sink in sinks_of(core, path) or ()]
    exact = [place for identity, place in places.items()
             if place[1] == place[2] and not of_kind(identity, EntityKind.SYMBOL, EntityKind.BINARY_FUNCTION,
                                                     EntityKind.SOURCE_FILE, EntityKind.SINK_SITE)]
    meant.update((str(sink["identity"]), sink) for sink in near
                 if any(at(sink, place) for place in exact))
    functions = {relation.entity_id, *claim.affected_entities}
    return list(meant.values()) or [
        sink for sink in near if function(sink) in functions or any(at(sink, place) for place in places.values())]


def bound_check(core: RetrievalCore, relation: EvidenceRelation, claim: Claim, *, cited: Collection[str] = (),
                sinks_of: Callable[[RetrievalCore, str], list[Mapping[str, Any]] | None] = read_sinks) -> BoundCheck | None:
    """Say why no machine check confirmed the code ``relation`` cites for a missing bound; ``None`` for other evidence.

    ``cited`` are the entities the same answer cites for the claim. Where several sinks may be meant, one recorded
    bound is enough to say so: the claim must then stay open.
    """
    if (not relation.complete or relation.kind is not RelationKind.SUPPORTS or satisfies(relation)
            or relation.predicate is not Predicate.MISSING_OR_INEFFECTIVE_GUARD
            or relation.entity_kind not in _BOUND_CHECK_KINDS):
        return None
    try:
        analysed = False
        for sink in _sinks_meant(core, relation, claim, cited, sinks_of):
            guards, ranges, _complete = _read_sink_facts(core, sink)
            size = sink_destination_bytes(guards)
            if any(guard_bounds_destination(item).bounds for item in guards) or any(
                    fact_bounds_destination("range_fact", item, size).bounds for item in ranges):
                return BoundCheck.BOUND_RECORDED
            analysed = analysed or bool(guards or ranges)
        return BoundCheck.INCONCLUSIVE if analysed else BoundCheck.NOT_ANALYSED
    except RetrievalIntegrityError:
        raise
    except _NOT_READABLE as exc:
        raise_machine_fault(exc)
        return BoundCheck.NOT_ANALYSED


def _read_accepted_file_lines(core: RetrievalCore, path: str) -> tuple[str, ...] | None:
    norm = path.replace("\\", "/").strip().strip("/")
    while norm.startswith("source/") and len(norm) > len("source/"):
        norm = norm[len("source/"):]
    for qpath in dict.fromkeys((norm, path)):
        try:
            found = core.find(kind=EntityKind.SOURCE_FILE.value, path=qpath, indexes=("source",), limit=1).get("results", ())
        except RetrievalIntegrityError:
            raise
        except (RetrievalGap, LookupError, ValueError, PermissionError, TypeError, OSError) as exc:
            raise_machine_fault(exc)
            found = ()
        if found and isinstance(found[0], Mapping):
            sid = str(found[0].get("identity") or "")
            if sid.startswith("asr:source_file:"):
                try:
                    src_rec, _ = core.read_source_lines(identity=sid)
                except (RetrievalGap, LookupError, ValueError, PermissionError, OSError) as exc:
                    raise_machine_fault(exc)
                    src_rec = None
                if isinstance(src_rec, Mapping) and isinstance(src_rec.get("lines"), (list, tuple)):
                    return tuple(str(x) for x in src_rec["lines"])
    return None


def _c_number(digits: str) -> float:
    """The value of a number in C, in which a leading 0 means octal; infinite, so no bound, for one like 08 that has none."""
    try:
        return int(digits, 16 if digits[:2].lower() == "0x" else 8 if digits[0] == "0" else 10)
    except ValueError:
        return math.inf


def _infer_callee_capacity(core: RetrievalCore, callee: Mapping[str, Any]) -> int | None:
    """The destination size ``callee`` states, or ``None`` when it states none or could not be read."""
    location = callee.get("location") if isinstance(callee.get("location"), Mapping) else {}
    path, callee_line = location.get("path"), location.get("start_line")
    if not isinstance(path, str) or not isinstance(callee_line, int) or callee_line < 1:
        return None
    lines = _read_accepted_file_lines(core, path)
    guards = _read_rows(core, core.find, kind=EntityKind.GUARD_FACT.value, path=path, indexes=("graph",))
    if not lines or guards is None:
        return None
    caps: set[int] = set()
    for g in guards:
        if not isinstance(g, Mapping):
            continue
        gloc = g.get("location") if isinstance(g.get("location"), Mapping) else {}
        gln = gloc.get("start_line")
        if isinstance(gln, int) and not (callee_line <= gln <= callee_line + 30):
            continue
        res = (g.get("payload") or {}).get("result")
        if isinstance(res, Mapping):
            cap = destination_bytes(res)
            if cap is not None:
                caps.add(cap)
    if len(caps) == 1:
        return next(iter(caps))
    scan_end = min(len(lines), callee_line + 25)
    array_caps = {size for ln in lines[:scan_end] for m in _FIXED_CHAR_ARRAY_RE.finditer(ln) if (size := _c_number(m["cap"]))}
    size = array_caps.pop() if len(array_caps) == 1 else math.inf
    return int(size) if size != math.inf else None


def _single_call_site_masks_or_bounds_arg(
    core: RetrievalCore,
    call_entity: Mapping[str, Any],
    *,
    callee_capacity: int,
    files: dict[str, tuple[str, ...] | None],
) -> bool:
    loc = call_entity.get("location")
    if not isinstance(loc, Mapping) or not isinstance(loc.get("path"), str):
        return False
    call_path = str(loc["path"])
    call_line = loc.get("start_line")
    if not isinstance(call_line, int) or isinstance(call_line, bool) or call_line < 1:
        return False
    if call_path not in files:
        files[call_path] = _read_accepted_file_lines(core, call_path)
    lines = files[call_path]
    if not lines or call_line > len(lines):
        return False
    payload = call_entity.get("payload") if isinstance(call_entity.get("payload"), Mapping) else {}
    res = payload.get("result") if isinstance(payload.get("result"), Mapping) else {}
    caller_sym = (res.get("caller") or {}).get("symbol") if isinstance(res.get("caller"), Mapping) else None
    caller_start: int | None = None
    if isinstance(caller_sym, str) and caller_sym.startswith("asr:symbol:"):
        try:
            c_rows = core.find(identity=caller_sym, limit=1).get("results", ())
            if c_rows and isinstance(c_rows[0].get("location"), Mapping):
                c_sl = c_rows[0]["location"].get("start_line")
                if isinstance(c_sl, int) and not isinstance(c_sl, bool) and 1 <= c_sl <= call_line:
                    caller_start = c_sl
        except RetrievalIntegrityError:
            raise
        except (RetrievalGap, LookupError, ValueError, PermissionError, OSError) as exc:
            raise_machine_fault(exc)
            pass
    if caller_start is None:
        return False

    call_stmt = " ".join(lines[call_line - 1 : min(len(lines), call_line + 2)])
    open_paren = call_stmt.find("(")
    args_text = call_stmt[open_paren + 1 :] if open_paren >= 0 else call_stmt
    arg_tokens = {tok.strip() for tok in re.findall(r"\b[A-Za-z_]\w*\b", args_text)}

    def _within_cap(val: float, *, inclusive: bool = False) -> bool:
        if val < 0:
            return False
        return val <= callee_capacity if inclusive else val < callee_capacity

    for im in _INLINE_MASK_RE.finditer(args_text):
        # Ignore ring-slot indexing masks like &g_ring[seq & 0x0fu] by checking comma-level argument outside [...]
        prefix = args_text[:im.start()]
        if prefix.count("[") == prefix.count("]") and _within_cap(_c_number(im.group("mask"))):
            return True

    window = lines[caller_start - 1 : call_line - 1]
    masked_vars: dict[str, float] = {}
    for idx_ln, raw_ln in enumerate(window):
        for mm in _MASK_ASSIGN_RE.finditer(raw_ln):
            vname = mm.group("var")
            mval = _c_number(mm.group("mask"))
            reassigned = any(
                re.search(rf"\b{re.escape(vname)}\s*(?:=|\+=|-=|\*=|<<=)", later)
                for later in window[idx_ln + 1 :]
            )
            if not reassigned:
                masked_vars[vname] = mval
        for cm in _MIN_CLAMP_RE.finditer(raw_ln):
            assign_m = re.search(r"\b(?P<var>[A-Za-z_]\w*)\s*=", raw_ln[:cm.start()])
            if assign_m:
                masked_vars[assign_m.group("var")] = _c_number(cm.group("bound"))
        gm = _EARLY_RETURN_GUARD_RE.search(raw_ln)
        if gm:
            gvar = gm.group("var")
            gbound = _c_number(gm.group("bound"))
            eff_max = gbound - 1 if gm.group("op") == ">=" else gbound
            reassigned = any(
                re.search(rf"\b{re.escape(gvar)}\s*(?:=|\+=|-=|\*=|<<=)", later)
                for later in window[idx_ln + 1 :]
            )
            if not reassigned:
                masked_vars[gvar] = eff_max

    return any(vname in arg_tokens and _within_cap(bound_val) for vname, bound_val in masked_vars.items())


_MAX_CALLEE_SYMBOLS = 32


def _graph_knows_every_call(core: RetrievalCore) -> bool:
    """True only when no scope of the code graph may be missing a call or the target of one.

    Any scope can hold a caller. A ``call_site`` coverage row that is not ``complete`` stands for calls through
    pointers without a named target, calls over a per-function limit and calls that were not exported or not
    mapped. Its text is shortened, so it cannot tell which functions are affected. Calls in third-party files
    are left out of the row and counted on the database card of the scope alone.
    """
    shards = _read_rows(core, core.coverage, indexes=("graph",))
    cards = _read_rows(core, core.find, kind=EntityKind.CODEQL_DATABASE.value, indexes=("graph",))
    if not shards or not cards:
        return False
    suffix = f":{Family.CALL_SITE.value}"
    scopes: set[str] = set()
    for shard in shards:
        rows = [row for row in shard.get("coverage") or () if str(row.get("area")).endswith(suffix)]
        if not rows and (shard.get("producer") or {}).get("family") == Family.CALL_SITE.value:
            return False
        if any(row.get("status") != Coverage.COMPLETE.value for row in rows):
            return False
        scopes.update(str(row["area"]).removeprefix("graph:").removesuffix(suffix) for row in rows)
    carded: set[str] = set()
    for card in cards:
        payload = card.get("payload") if isinstance(card.get("payload"), Mapping) else {}
        calls = (payload.get("families") or {}).get(Family.CALL_SITE.value)
        if not isinstance(calls, Mapping) or not isinstance(calls.get("counts"), Mapping):
            return False
        if any(str(name).startswith("excluded_") and count for name, count in calls["counts"].items()):
            return False
        carded.add(str(payload.get("scope_id")))
    return bool(scopes) and scopes == carded


def _every_caller(core: RetrievalCore, callee: Mapping[str, Any]) -> list[Mapping[str, Any]] | None:
    """Every call of ``callee`` in any file, or ``None`` when one may be missing.

    Each scope has its own symbol for a function, and each template instantiation its own name. So the calls of
    every symbol with the callee's name or definition line are returned. Calls of an overload, or of an unrelated
    function with the same name, are therefore among them; the graph cannot always tell those apart.
    """
    name, location = str(callee.get("name") or ""), callee.get("location")
    if not name or not isinstance(location, Mapping) or not isinstance(location.get("path"), str):
        return None
    symbol, graph = EntityKind.SYMBOL.value, ("graph",)
    named = _read_rows(core, core.find, kind=symbol, name=name, indexes=graph)
    in_file = _read_rows(core, core.find, kind=symbol, path=location["path"], indexes=graph)
    # A callee declared outside the source tree has no symbol. Only the name of the call shows such a caller.
    mentions = _read_rows(core, core.search, query=name, kinds=(EntityKind.CALL_SITE.value,), indexes=graph)
    if named is None or in_file is None or mentions is None:
        return None
    symbols = {str(row["identity"]) for row in named} | {
        str(row["identity"]) for row in in_file
        if (row.get("location") or {}).get("start_line") == location.get("start_line")}
    if str(callee["identity"]) not in symbols or len(symbols) > _MAX_CALLEE_SYMBOLS:
        return None
    for call in mentions:
        target = ((call.get("payload") or {}).get("result") or {}).get("callee") or {}
        if target.get("display") == name and target.get("symbol") not in symbols:
            return None
    calls: dict[str, Mapping[str, Any]] = {}
    for item in sorted(symbols):
        # Callers of the callers are reported as truncated at depth 1. A cut of the callers has a cursor.
        rows = _read_rows(core, core.query_code_graph, mode="callers", subject=item, depth=1,
                          last_page_may_be_truncated=True)
        if rows is None or any("closure_role" in row or not (row.get("matched_symbol") or {}).get("exact", True)
                               for row in rows):
            return None
        calls.update((str(row["identity"]), row) for row in rows)
    return list(calls.values())


def _caller_edge_bounds_callee_sink(
    core: RetrievalCore,
    *,
    parsed_kind: EntityKind,
    entity: Mapping[str, Any],
    claim: Claim | None = None,
) -> bool:
    """True only when the cited call and every other call of the same callee bound the argument.

    False when the callee's callers or its capacity are not fully known: a caller nobody looked at may be the
    one that passes an unbounded value.
    """
    if parsed_kind not in {EntityKind.CALL_SITE, EntityKind.SYMBOL, EntityKind.SOURCE_SPAN, EntityKind.AST_NODE}:
        return False
    loc = entity.get("location") if isinstance(entity.get("location"), Mapping) else {}
    ent_path = loc.get("path") if isinstance(loc.get("path"), str) else None
    call_candidates: list[Mapping[str, Any]] = []
    if parsed_kind is EntityKind.CALL_SITE:
        payload = entity.get("payload") if isinstance(entity.get("payload"), Mapping) else None
        if not _is_direct_eligible_graph_payload(EntityKind.CALL_SITE, payload):
            return False
        call_candidates.append(entity)
    elif ent_path:
        cs_rows = _read_rows(core, core.find, kind=EntityKind.CALL_SITE.value, path=ent_path, indexes=("graph",)) or ()
        ent_id = str(entity.get("identity") or "")
        ent_name = str(entity.get("name") or "").strip().split("::")[-1]
        ent_line = loc.get("start_line") if isinstance(loc.get("start_line"), int) else None
        for cs in cs_rows:
            if not isinstance(cs, Mapping):
                continue
            cs_pl = cs.get("payload") if isinstance(cs.get("payload"), Mapping) else None
            if not _is_direct_eligible_graph_payload(EntityKind.CALL_SITE, cs_pl):
                continue
            cs_res = (cs_pl or {}).get("result") if isinstance((cs_pl or {}).get("result"), Mapping) else {}
            caller_blk = cs_res.get("caller") if isinstance(cs_res.get("caller"), Mapping) else {}
            cs_loc = cs.get("location") if isinstance(cs.get("location"), Mapping) else {}
            cs_ln = cs_loc.get("start_line") if isinstance(cs_loc.get("start_line"), int) else None
            if (
                caller_blk.get("symbol") == ent_id
                or (ent_name and str(caller_blk.get("display") or "").split("::")[-1] == ent_name)
                or (
                    parsed_kind in {EntityKind.SOURCE_SPAN, EntityKind.AST_NODE}
                    and ent_line is not None
                    and cs_ln is not None
                    and 0 <= (cs_ln - ent_line) <= 12
                )
            ):
                call_candidates.append(cs)
    if not call_candidates:
        return False

    affected_set = set(claim.affected_entities) if claim is not None else set()
    affected_paths: set[str] = set()
    for aff_id in affected_set:
        try:
            a_rows = core.find(identity=aff_id, limit=1).get("results", ())
            if a_rows and isinstance(a_rows[0].get("location"), Mapping) and isinstance(a_rows[0]["location"].get("path"), str):
                affected_paths.add(str(a_rows[0]["location"]["path"]))
        except RetrievalIntegrityError:
            raise
        except (RetrievalGap, LookupError, ValueError, PermissionError, OSError) as exc:
            raise_machine_fault(exc)
            continue

    files: dict[str, tuple[str, ...] | None] = {}
    callees: dict[str, tuple[Mapping[str, Any], int] | None] = {}
    bounded_calls: dict[str, frozenset[str]] = {}
    for cs in call_candidates:
        cs_pl = cs.get("payload") if isinstance(cs.get("payload"), Mapping) else {}
        cs_res = cs_pl.get("result") if isinstance(cs_pl.get("result"), Mapping) else {}
        callee_blk = cs_res.get("callee") if isinstance(cs_res.get("callee"), Mapping) else {}
        callee_sym = callee_blk.get("symbol") if isinstance(callee_blk.get("symbol"), str) else None
        cs_path = str((cs.get("location") or {}).get("path") or "")
        if affected_set and callee_sym not in affected_set and cs_path not in affected_paths:
            continue
        if not callee_sym:
            continue
        if callee_sym not in callees:
            found = _read_rows(core, core.find, identity=callee_sym, indexes=("graph",))
            capacity = _infer_callee_capacity(core, found[0]) if found else None
            callees[callee_sym] = (found[0], capacity) if found and capacity is not None else None
        known = callees[callee_sym]
        if known is None or not _single_call_site_masks_or_bounds_arg(core, cs, callee_capacity=known[1], files=files):
            continue
        if not bounded_calls and not _graph_knows_every_call(core):
            return False
        if callee_sym not in bounded_calls:
            callers = _every_caller(core, known[0]) or ()
            bounded = all(
                _is_direct_eligible_graph_payload(EntityKind.CALL_SITE, peer.get("payload"))
                and _single_call_site_masks_or_bounds_arg(core, peer, callee_capacity=known[1], files=files)
                for peer in callers
            )
            bounded_calls[callee_sym] = frozenset(str(peer["identity"]) for peer in callers) if bounded else frozenset()
        if str(cs.get("identity")) in bounded_calls[callee_sym]:
            return True
    return False


def resolve_handoff_target_entities(
    core: RetrievalCore,
    *,
    claim: Claim | None = None,
    evidence_set: Collection[str] = (),
    admitted_references: Collection[str] = (),
) -> tuple[frozenset[str], frozenset[str]]:
    """Resolve direct callee/target entities and admitted target paths from a verifier handoff."""
    raw_ids = {
        str(eid)
        for group in ((claim.affected_entities if claim is not None else ()), evidence_set, admitted_references)
        for eid in group
        if isinstance(eid, str) and eid.startswith("asr:") and not eid.startswith("asr:tool_observation:")
    }
    direct_ids: set[str] = set(raw_ids)
    admitted_paths: set[str] = set()
    caller_names: set[str] = set()
    pseudo_snippets: list[str] = []

    for eid in sorted(raw_ids):
        try:
            rows = core.find(identity=eid, limit=1).get("results", ())
        except RetrievalIntegrityError:
            raise
        except (RetrievalGap, LookupError, ValueError, PermissionError, OSError) as exc:
            raise_machine_fault(exc)
            rows = ()
        if not rows or not isinstance(rows[0], Mapping):
            continue
        row = rows[0]
        rkind = str(row.get("kind") or "")
        loc = row.get("location") if isinstance(row.get("location"), Mapping) else {}
        pl = row.get("payload") if isinstance(row.get("payload"), Mapping) else {}
        raw_p = loc.get("path") or pl.get("source_file") or pl.get("path")
        if isinstance(raw_p, str) and raw_p and not raw_p.startswith("binary:") and "://" not in raw_p:
            norm_p = raw_p.replace("\\", "/").strip().strip("/")
            while norm_p.startswith("source/") and len(norm_p) > len("source/"):
                norm_p = norm_p[len("source/"):]
            if norm_p:
                admitted_paths.add(norm_p)
        if rkind in {EntityKind.BINARY_FUNCTION.value, EntityKind.SYMBOL.value}:
            for key in ("demangled_name", "function", "qualified_name"):
                val = pl.get(key)
                if isinstance(val, str) and val.strip():
                    caller_names.add(val.strip().split("(")[0].split("::")[-1].strip())
            if isinstance(row.get("name"), str) and row["name"].strip():
                caller_names.add(row["name"].strip().split("(")[0].split("::")[-1].strip())
            for pkey in ("decompiled_pseudo_c", "pseudo_c"):
                pval = pl.get(pkey)
                if isinstance(pval, str) and pval:
                    pseudo_snippets.append(pval)

    if admitted_paths:
        for apath in sorted(admitted_paths):
            g_rows = _read_rows(core, core.find, path=apath, indexes=("graph",)) or ()
            callee_syms: set[str] = set()
            for grow in g_rows:
                if not isinstance(grow, Mapping):
                    continue
                gid = str(grow.get("identity") or "")
                gkind = str(grow.get("kind") or "")
                gpl = grow.get("payload") if isinstance(grow.get("payload"), Mapping) else {}
                gres = gpl.get("result") if isinstance(gpl.get("result"), Mapping) else {}
                if gkind == EntityKind.CALL_SITE.value:
                    caller_disp = str((gres.get("caller") or {}).get("display") or "").split("(")[0].split("::")[-1].strip()
                    callee_sym = (gres.get("callee") or {}).get("symbol")
                    if caller_disp in caller_names and isinstance(callee_sym, str) and callee_sym.startswith("asr:symbol:"):
                        callee_syms.add(callee_sym)
                        direct_ids.add(callee_sym)
                elif gkind == EntityKind.SYMBOL.value:
                    sname = str(grow.get("name") or "").split("(")[0].split("::")[-1].strip()
                    if sname and any(sname in snip for snip in pseudo_snippets):
                        callee_syms.add(gid)
                        direct_ids.add(gid)
            for grow in g_rows:
                if not isinstance(grow, Mapping):
                    continue
                gid = str(grow.get("identity") or "")
                gkind = str(grow.get("kind") or "")
                gpl = grow.get("payload") if isinstance(grow.get("payload"), Mapping) else {}
                gres = gpl.get("result") if isinstance(gpl.get("result"), Mapping) else {}
                enc_sym = (gres.get("enclosing_function") or {}).get("symbol") if isinstance(gres.get("enclosing_function"), Mapping) else None
                caller_sym = (gres.get("caller") or {}).get("symbol") if isinstance(gres.get("caller"), Mapping) else None
                if gkind in {EntityKind.SINK_SITE.value, EntityKind.CALL_SITE.value, EntityKind.GUARD_FACT.value, EntityKind.RANGE_FACT.value}:
                    if not callee_syms or enc_sym in callee_syms or caller_sym in callee_syms:
                        direct_ids.add(gid)
                elif gkind == EntityKind.SYMBOL.value and not caller_names:
                    direct_ids.add(gid)

    return frozenset(direct_ids), frozenset(admitted_paths)


def _verifier_target_has_no_effective_guard(core: RetrievalCore, entity: Mapping[str, Any]) -> bool:
    ekind = str(entity.get("kind") or "")
    loc = entity.get("location") if isinstance(entity.get("location"), Mapping) else {}
    path = loc.get("path") if isinstance(loc.get("path"), str) else None
    if ekind == EntityKind.SINK_SITE.value:
        payload = entity.get("payload") if isinstance(entity.get("payload"), Mapping) else None
        if not _is_direct_eligible_graph_payload(EntityKind.SINK_SITE, payload):
            return False
        return sinks_shown_unguarded(core, (entity,))
    if ekind not in {EntityKind.SYMBOL.value, EntityKind.SOURCE_SPAN.value, EntityKind.AST_NODE.value} or not path:
        return False
    start_ln = loc.get("start_line") if isinstance(loc.get("start_line"), int) else None
    end_ln = loc.get("end_line") if isinstance(loc.get("end_line"), int) else start_ln
    if start_ln is None:
        return False
    lines = _read_accepted_file_lines(core, path)
    if ekind == EntityKind.SYMBOL.value and end_ln == start_ln and lines and start_ln <= len(lines):
        # Expand one-line symbol header to brace-matched function body if available
        depth = 0
        opened = False
        for idx in range(start_ln - 1, min(len(lines), start_ln + 80)):
            for ch in lines[idx]:
                if ch == "{":
                    depth += 1
                    opened = True
                elif ch == "}":
                    depth -= 1
            if opened and depth <= 0:
                end_ln = idx + 1
                break
    sinks = read_sinks(core, path)
    if sinks is None:
        return False
    matched_sinks: list[Mapping[str, Any]] = []
    ent_id = str(entity.get("identity") or "")
    for s in sinks:
        if not isinstance(s, Mapping):
            return False
        s_loc = s.get("location") if isinstance(s.get("location"), Mapping) else {}
        s_ln = s_loc.get("start_line") if isinstance(s_loc.get("start_line"), int) else None
        s_res = ((s.get("payload") or {}).get("result") or {})
        enc_sym = (s_res.get("enclosing_function") or {}).get("symbol") if isinstance(s_res.get("enclosing_function"), Mapping) else None
        if enc_sym == ent_id or (s_ln is not None and end_ln is not None and start_ln <= s_ln <= end_ln):
            if not _is_direct_eligible_graph_payload(EntityKind.SINK_SITE, s.get("payload")):
                return False  # the function holds a sink whose guards are not known
            matched_sinks.append(s)
    return sinks_shown_unguarded(core, matched_sinks)


def _infer_supply_chain_tool_predicates(entity: Mapping[str, Any]) -> tuple[Predicate, ...]:
    if entity.get("kind") != EntityKind.TOOL_OBSERVATION.value:
        return ()
    payload = entity.get("payload")
    if not isinstance(payload, Mapping):
        return ()
    if entity.get("index") == "inventory" and payload.get("kind") in _NATIVE_VERSION_EVIDENCE_KINDS:
        return (Predicate.AFFECTED_CONSTRUCT,)
    common = payload.get("common") if isinstance(payload.get("common"), Mapping) else {}
    obs_class = str(common.get("observation_class") or payload.get("observation_class") or "").strip().lower()
    scanner = str(
        common.get("scanner")
        or payload.get("scanner")
        or payload.get("scanner_identity")
        or payload.get("tool_id")
        or ""
    ).split(":", 1)[0].strip().lower()
    if (
        obs_class in {"dependency_advisory", "dependency", "artifact_scanner"}
        or scanner in _SUPPLY_CHAIN_ADVISORY_SCANNERS
        or payload.get("advisory") is not None
        or payload.get("advisory_id") is not None
        or (isinstance(payload.get("observation"), Mapping) and isinstance(payload["observation"].get("matches"), list))
    ):
        return (Predicate.AFFECTED_CONSTRUCT,)
    return ()


def has_http_header_framing(entity: Mapping[str, Any], excerpt: str | None = None) -> bool:
    """Whether ``entity`` or ``excerpt`` demonstrates HTTP header / HTTP status-line framing (``CWE-113``)."""
    payload = entity.get("payload")
    if isinstance(payload, Mapping):
        result = payload.get("result")
        if isinstance(result, Mapping):
            sink = result.get("sink")
            if isinstance(sink, Mapping):
                sink_class = str(sink.get("sink_class") or "").lower()
                sink_cwe = normalize_cwe(str(sink["cwe_family"])) if sink.get("cwe_family") else None
                rule_id = str(sink.get("rule_id") or "").lower()
                if (
                    sink_class == "header_injection"
                    or sink_cwe == "CWE-113"
                    or any(tok in rule_id for tok in ("http", "headerwrite", "response-splitting", "responseheader"))
                ):
                    return True
        common = payload.get("common") if isinstance(payload.get("common"), Mapping) else {}
        rule_text = " ".join(
            str(v)
            for v in (common.get("rule_id"), payload.get("rule_id"), payload.get("rule"))
            if v
        ).lower()
        if any(tok in rule_text for tok in ("http", "response-splitting", "header-injection", "set-cookie")):
            return True
    fragments = [
        text
        for text in (excerpt, entity.get("text"), entity.get("name"))
        if isinstance(text, str) and text
    ]
    return any(_HTTP_HEADER_FRAMING_RE.search(fragment) for fragment in fragments)


def graph_fact_predicates(entity_kind: EntityKind | str, fact_payload: Mapping[str, Any] | None
                          ) -> frozenset[Predicate]:
    """Predicates a re-resolved graph fact may satisfy directly; empty means indirect for all.

    Fail-closed: the payload must be a ``graph-fact/1`` record whose family is the cited kind, whose
    published ``graph-fact-admissibility/1`` block says ``direct_eligible: true`` with no reasons,
    and whose conditions re-check clean here. Any other shape, including a missing payload, an
    unknown family or a kind/family mismatch, yields no predicate (default deny).
    """
    kind = EntityKind(entity_kind)
    if kind not in GRAPH_KINDS or not isinstance(fact_payload, Mapping):
        return frozenset()
    if fact_payload.get("schema") != GRAPH_FACT_SCHEMA or fact_payload.get("family") != kind.value:
        return frozenset()
    block = fact_payload.get("admissibility")
    if not isinstance(block, Mapping) or block.get("rule") != GRAPH_FACT_ADMISSIBILITY_RULE:
        return frozenset()
    if block.get("direct_eligible") is not True or list(block.get("ineligibility_reasons") or ()) != []:
        return frozenset()
    if ineligibility_reasons(fact_payload):
        return frozenset()
    result = fact_payload.get("result")
    return mapped_predicates(Family(kind.value), result if isinstance(result, Mapping) else {})


def classify(entity_kind: EntityKind | str, predicate: Predicate,
             tool_rule_mapping: Collection[Predicate] = (),
             fact_payload: Mapping[str, Any] | None = None) -> Admissibility:
    """Classify a cited entity for ``predicate`` per the R3 table (``evidence-admissibility/3``).

    ``tool_rule_mapping`` is the set of predicates the producing rule's versioned mapping names for
    a ``tool_observation``; it is ignored for every other kind. ``fact_payload`` is the payload of a
    graph-fact entity as re-resolved from the accepted manifest; it is ignored for every other kind,
    and a graph kind without it is indirect.
    """
    kind = EntityKind(entity_kind)
    predicate = Predicate(predicate)
    if kind in REFERENCE_KINDS:            # reference context: indirect for every predicate
        return Admissibility.INDIRECT
    if kind in DIRECT_KINDS:               # predicate-admission/2: relevance is per (kind, predicate)
        return admission.admission(kind, predicate)
    if kind in MAPPED_KINDS:
        mapped = {Predicate(item) for item in tool_rule_mapping}
        return Admissibility.DIRECT_FOR_MAPPED_PREDICATE if predicate in mapped else Admissibility.INDIRECT
    if kind in GRAPH_KINDS:
        return (Admissibility.DIRECT_FOR_MAPPED_PREDICATE if predicate in graph_fact_predicates(kind, fact_payload)
                else Admissibility.INDIRECT)
    return Admissibility.INDIRECT


def _sink_destination(core: RetrievalCore, sink: Any) -> int | None:
    """The destination size the accepted guard facts of ``sink`` agree on, else ``None`` (fail closed)."""
    if not isinstance(sink, str) or not sink:
        return None
    try:
        limit = min(100, core.limits.max_results)
        related = core.trace(identity=sink, relations=("GUARDS",), depth=1, limit=limit)
        results = []
        for row in related["results"]:
            if row.get("target_id") != sink or row.get("source_id") is None:
                continue
            found = core.find(identity=row["source_id"], limit=1)["results"]
            payload = found[0].get("payload") if found and found[0].get("kind") == EntityKind.GUARD_FACT.value else None
            if isinstance(payload, Mapping) and isinstance(payload.get("result"), Mapping):
                results.append(payload["result"])
    except RetrievalIntegrityError:
        raise
    except (RetrievalGap, LookupError, ValueError) as exc:  # unavailable means "not shown", never a contradiction
        raise_machine_fault(exc)
        return None
    return sink_destination_bytes(results)


def guard_relation_kind(core: RetrievalCore, entity_kind: EntityKind, payload: Mapping[str, Any] | None,
                        role: str | None) -> tuple[RelationKind, str | None]:
    """The kind recorded for a direct ``contradicts`` citation of a guard or range fact (``evidence-admissibility/3``).

    ``contradicts`` stands only when the exported facts show the fact bounds its destination and ``role`` may
    contradict; otherwise ``qualifies`` with the reason. The decision never reads model text.
    """
    result = payload.get("result") if isinstance(payload, Mapping) else None
    sink = result.get("sink", {}).get("sink_site") if isinstance(result, Mapping) and isinstance(
        result.get("sink"), Mapping) else None
    destination = _sink_destination(core, sink) if entity_kind is EntityKind.RANGE_FACT else None
    bound = fact_bounds_destination(entity_kind.value, result if isinstance(result, Mapping) else None, destination)
    if not bound.bounds:
        return RelationKind.QUALIFIES, f"{NOT_BOUNDING_REASON}:{bound.reason}"[:MAX_RELATION_REASON]
    if role not in GUARD_CONTRADICTION_ROLES:
        return RelationKind.QUALIFIES, f"contradiction_role_not_permitted:{role}"[:MAX_RELATION_REASON]
    return RelationKind.CONTRADICTS, None


def satisfies(relation: EvidenceRelation) -> bool:
    """Whether ``relation`` may count toward an obligation: complete and (mapped-)direct."""
    return relation.complete and relation.admissibility in SATISFYING_ADMISSIBILITY


def _content_record(entity: Mapping[str, Any], excerpt: str | None) -> dict[str, Any]:
    record = {key: entity.get(key) for key in ("identity", "kind", "native_id", "name", "payload", "location")}
    if excerpt is not None:
        record["excerpt"] = excerpt
    return record


def _locator(entity: Mapping[str, Any]) -> str:
    location = entity.get("location")
    if location:
        return (f"{location['path']}:{location['start_line']}-{location['end_line']}"
                f"#b{location['start_byte']}-{location['end_byte']}@{location['file_sha256']}")
    return f"{entity['index']}/{entity['shard_id']}:{entity['identity']}"


def binary_anchor(entity: Mapping[str, Any]) -> tuple[str, str, int, int] | None:
    """``(binary_sha256, function_address, start_line, end_line)`` of a binary-derived entity.

    Binary evidence is cited by binary hash, function address and pseudo-C line. The anchor exists
    only when the accepted entity carries a pseudo-C location whose logical path names the same
    binary and function as its payload; anything else (an import, a string, a function Ghidra did
    not decompile) has no anchor and cannot be cited as evidence.
    """
    from appsec_review.retrieval.source_resolution import parse_binary_source_path
    location = entity.get("location")
    payload = entity.get("payload")
    if not isinstance(location, Mapping) or not isinstance(payload, Mapping):
        return None
    parsed = parse_binary_source_path(str(location.get("path", "")))
    if parsed is None or parsed != (payload.get("binary_sha256"), payload.get("function_address")):
        return None
    return parsed[0], parsed[1], int(location["start_line"]), int(location["end_line"])


def _resolve_citation_entity(
    core: RetrievalCore, *, claim_id: str, predicate: Predicate, entity_id: str,
    rule_predicates: Iterable[Predicate], round: int,
) -> tuple[LogicalIdentity, Mapping[str, Any], str | None, bool, str, str, str, Admissibility] | Gap:
    def gap(reason: str) -> Gap:
        return make_gap(GapClass.EVIDENCE_GAP, claim_id, reason, predicate=predicate, round=round)

    try:
        parsed = LogicalIdentity.parse(entity_id)
    except ValueError:
        return gap("citation is not a canonical logical identity")
    found = core.find(identity=parsed.value, limit=1)
    if not found["results"]:
        return gap("citation did not resolve in the accepted manifest")
    entity = found["results"][0]
    if entity.get("identity") != parsed.value or entity.get("kind") != parsed.kind.value:
        raise IntegrityError("accepted index returned an entity that differs from the cited identity")
    complete = not found["truncated"]
    excerpt: str | None = None
    if parsed.kind in BINARY_KINDS and binary_anchor(entity) is None:
        return gap(BINARY_CITATION_GAP)
    if entity.get("location") is not None:
        response = core.read_excerpt(identity=parsed.value, context_lines=0)
        if not response["results"]:
            return gap("cited source location did not re-resolve")
        resolved = response["results"][0]
        excerpt = str(resolved["excerpt"])
        complete = complete and not response["truncated"] and not resolved.get("excerpt_truncated", False)
    if parsed.kind in _EVIDENCE_BEARING:
        response = core.resolve_evidence(identity=parsed.value)
        result = response["results"][0] if response["results"] else {}
        if not result.get("entity"):
            return gap("cited evidence did not re-resolve")
        complete = complete and not response["truncated"] and not response["coverage_gaps"]
    shard_id = f"{entity['index']}/{entity['shard_id']}"
    content_sha256 = sha256_hex(_content_record(entity, excerpt))
    locator = _locator(entity)
    # The graph payload is the accepted entity's, never the citation's: a model cannot set it.
    payload = entity.get("payload") if parsed.kind in GRAPH_KINDS else None
    effective_rules = tuple(rule_predicates)
    if not effective_rules and parsed.kind is EntityKind.TOOL_OBSERVATION:
        effective_rules = _infer_supply_chain_tool_predicates(entity)
    admissibility = classify(parsed.kind, predicate, effective_rules,
                             payload if isinstance(payload, Mapping) else None)
    if admissibility not in SATISFYING_ADMISSIBILITY:
        entity_path = _entity_logical_path(entity)
        if (
            parsed.kind in {EntityKind.SOURCE_FILE, EntityKind.SOURCE_SPAN, EntityKind.DOCUMENT_RECORD}
            and is_build_or_dependency_manifest_path(entity_path)
            and predicate in {Predicate.AFFECTED_CONSTRUCT, Predicate.CONFIGURATION_ENABLES}
        ):
            admissibility = Admissibility.DIRECT_FOR_MAPPED_PREDICATE
        elif (
            parsed.kind is EntityKind.SOURCE_FILE
            and _is_vendored_component_path(entity_path)
            and predicate is Predicate.AFFECTED_CONSTRUCT
        ):
            admissibility = Admissibility.DIRECT_FOR_MAPPED_PREDICATE
        elif _is_target_inventory_dependency(entity) and predicate is Predicate.AFFECTED_CONSTRUCT:
            admissibility = Admissibility.DIRECT_FOR_MAPPED_PREDICATE
        elif _is_target_sca_reachability_signal(entity) and predicate in {
            Predicate.SOURCE_TO_SINK_REACHABILITY,
            Predicate.AFFECTED_CONSTRUCT,
        }:
            admissibility = Admissibility.DIRECT_FOR_MAPPED_PREDICATE
    return parsed, entity, excerpt, complete, shard_id, content_sha256, locator, admissibility


def _requires_http_framing_downgrade(
    *,
    effective_cwe: str | None,
    predicate: Predicate,
    kind: RelationKind,
    entity: Mapping[str, Any],
    excerpt: str | None,
) -> bool:
    if effective_cwe != "CWE-113" or kind is not RelationKind.SUPPORTS:
        return False
    if predicate not in {
        Predicate.AFFECTED_CONSTRUCT,
        Predicate.SOURCE_TO_SINK_REACHABILITY,
        Predicate.MISSING_OR_INEFFECTIVE_GUARD,
    }:
        return False
    return not has_http_header_framing(entity, excerpt)


def _qualify_contextual_admissibility(
    core: RetrievalCore,
    *,
    parsed: LogicalIdentity,
    entity: Mapping[str, Any],
    payload: Mapping[str, Any] | None,
    predicate: Predicate,
    kind: RelationKind,
    admissibility: Admissibility,
    role: str | None,
    claim: Claim | None,
    cell_disposition: str | None,
    evidence_set: Collection[str],
    admitted_references: Collection[str],
) -> tuple[RelationKind, Admissibility, str | None]:
    reason: str | None = None
    disp_norm = str(cell_disposition or "").strip().lower()
    refuter_permitted = role in GUARD_CONTRADICTION_ROLES or (
        role is None and disp_norm in {"contradicted", "refuted"}
    )
    eff_role = role if role in GUARD_CONTRADICTION_ROLES else ("independent_verifier" if refuter_permitted else role)

    if kind is RelationKind.CONTRADICTS:
        if predicate is Predicate.MISSING_OR_INEFFECTIVE_GUARD and parsed.kind in _GUARD_KINDS:
            if admissibility is Admissibility.DIRECT_FOR_MAPPED_PREDICATE:
                kind, reason = guard_relation_kind(core, parsed.kind, payload, eff_role)
                return kind, admissibility, reason
            if parsed.kind is EntityKind.GUARD_FACT and refuter_permitted and _is_truncated_only_guard_payload(payload):
                g_kind, _ = guard_relation_kind(core, parsed.kind, payload, eff_role)
                if g_kind is RelationKind.CONTRADICTS:
                    return RelationKind.CONTRADICTS, Admissibility.DIRECT_FOR_MAPPED_PREDICATE, None
        elif (
            refuter_permitted
            and admissibility not in SATISFYING_ADMISSIBILITY
            and predicate in {
                Predicate.MISSING_OR_INEFFECTIVE_GUARD,
                Predicate.SOURCE_TO_SINK_REACHABILITY,
                Predicate.ATTACKER_INPUT_CONTROL,
            }
            and _caller_edge_bounds_callee_sink(core, parsed_kind=parsed.kind, entity=entity, claim=claim)
        ):
            return RelationKind.CONTRADICTS, Admissibility.DIRECT_FOR_MAPPED_PREDICATE, None
        return kind, admissibility, None

    if kind is RelationKind.SUPPORTS and admissibility not in SATISFYING_ADMISSIBILITY:
        has_handoff = bool(evidence_set or admitted_references)
        is_verifier_context = (
            role == "independent_verifier"
            or has_handoff
            or disp_norm == "confirmed"
        )
        if is_verifier_context:
            handoff_ids, handoff_paths = (
                resolve_handoff_target_entities(
                    core, claim=claim, evidence_set=evidence_set, admitted_references=admitted_references
                )
                if (has_handoff or claim is not None)
                else (frozenset(), frozenset())
            )
            raw_ep = _entity_logical_path(entity) or ""
            norm_ep = raw_ep.replace("\\", "/").strip().strip("/")
            while norm_ep.startswith("source/") and len(norm_ep) > len("source/"):
                norm_ep = norm_ep[len("source/"):]
            in_handoff = (
                (not has_handoff)
                or (parsed.value in handoff_ids)
                or (bool(norm_ep) and norm_ep in handoff_paths)
            )
            if in_handoff:
                if (
                    predicate is Predicate.MISSING_OR_INEFFECTIVE_GUARD
                    and _verifier_target_has_no_effective_guard(core, entity)
                ):
                    return kind, Admissibility.DIRECT_FOR_MAPPED_PREDICATE, None
                if has_handoff and predicate in {
                    Predicate.AFFECTED_CONSTRUCT,
                    Predicate.ATTACKER_INPUT_CONTROL,
                    Predicate.SOURCE_TO_SINK_REACHABILITY,
                }:
                    if parsed.kind in {
                        EntityKind.SYMBOL,
                        EntityKind.SOURCE_SPAN,
                        EntityKind.AST_NODE,
                        EntityKind.IR_ENTITY,
                    } or (
                        parsed.kind in {
                            EntityKind.SINK_SITE,
                            EntityKind.CALL_SITE,
                            EntityKind.ENTRY_POINT,
                            EntityKind.DATAFLOW_PATH,
                        }
                        and _is_direct_eligible_graph_payload(parsed.kind, payload)
                    ) or (
                        parsed.kind is EntityKind.SOURCE_FILE
                        and bool(norm_ep)
                        and norm_ep in handoff_paths
                        and predicate is Predicate.AFFECTED_CONSTRUCT
                    ):
                        return kind, Admissibility.DIRECT_FOR_MAPPED_PREDICATE, None

    return kind, admissibility, None


def resolve_relation(core: RetrievalCore, *, claim_id: str, predicate: Predicate, kind: RelationKind,
                     entity_id: str, producing_cell_id: str, retrieval_receipt_sha256: str | None,
                     rule_predicates: Iterable[Predicate] = (), round: int = 0,
                     role: str | None = None, claim: Claim | None = None,
                     weakness_cwe: str | None = None,
                     cell_disposition: str | None = None,
                     evidence_set: Collection[str] = (),
                     admitted_references: Collection[str] = ()) -> EvidenceRelation | Gap:
    """Re-resolve one citation against the accepted manifest and return a relation or gap.

    ``role`` is the citing cell's role value; it matters for refutation and blind-verifier target qualification.
    """
    predicate = Predicate(predicate)
    kind = RelationKind(kind)
    if kind not in EVIDENCE_RELATION_KINDS:
        raise ValueError("evidence relations are supports, contradicts, or qualifies")
    resolved = _resolve_citation_entity(core, claim_id=claim_id, predicate=predicate, entity_id=entity_id,
                                        rule_predicates=rule_predicates, round=round)
    if isinstance(resolved, Gap):
        return resolved
    parsed, entity, excerpt, complete, shard_id, content_sha256, locator, admissibility = resolved
    payload = entity.get("payload") if parsed.kind in GRAPH_KINDS else None
    raw_cwe = weakness_cwe if weakness_cwe is not None else (claim.weakness_cwe if claim is not None else None)
    effective_cwe = normalize_cwe(str(raw_cwe)) if raw_cwe is not None and str(raw_cwe).strip() else None
    kind, admissibility, reason = _qualify_contextual_admissibility(
        core,
        parsed=parsed,
        entity=entity,
        payload=payload if isinstance(payload, Mapping) else None,
        predicate=predicate,
        kind=kind,
        admissibility=admissibility,
        role=role,
        claim=claim,
        cell_disposition=cell_disposition,
        evidence_set=evidence_set,
        admitted_references=admitted_references,
    )
    if reason is None and _requires_http_framing_downgrade(
        effective_cwe=effective_cwe, predicate=predicate, kind=kind, entity=entity, excerpt=excerpt,
    ):
        kind = RelationKind.QUALIFIES
        if admissibility in SATISFYING_ADMISSIBILITY:
            admissibility = Admissibility.ANALYST_ASSESSED
        reason = CWE113_HTTP_FRAMING_REASON
    body = {
        "claim_id": claim_id, "predicate": predicate.value, "kind": kind.value, "entity_id": parsed.value,
        "entity_kind": parsed.kind.value, "admissibility": admissibility.value, "shard_id": shard_id,
        "content_sha256": content_sha256, "locator": locator, "complete": complete,
        "producing_cell_id": producing_cell_id, "retrieval_receipt_sha256": retrieval_receipt_sha256,
        "manifest_sha256": core.manifest_sha256, "admissibility_rules": ADMISSIBILITY_RULES_VERSION,
        "predicate_admission": admission.VERSION,
    }
    if reason is not None:
        body["reason"] = reason
    return EvidenceRelation(
        relation_id=make_id("evidence_relation", 1, body), claim_id=claim_id, predicate=predicate, kind=kind,
        entity_id=parsed.value, entity_kind=parsed.kind.value, admissibility=admissibility,
        shard_id=shard_id, content_sha256=content_sha256, locator=locator, complete=complete,
        producing_cell_id=producing_cell_id, retrieval_receipt_sha256=retrieval_receipt_sha256, reason=reason,
    )


def resolve_warranted_relation(
    core: RetrievalCore, *, claim: Claim, predicate: Predicate, kind: RelationKind,
    entity_id: str, producing_cell_id: str, retrieval_receipt_sha256: str | None,
    rule_predicates: Iterable[Predicate] = (), round: int = 0,
    role: str | None = None, scope: WarrantScope | None = None,
    cell_disposition: str | None = None,
    evidence_set: Collection[str] = (),
    admitted_references: Collection[str] = (),
) -> tuple[EvidenceRelation, PredicateWarrant] | Gap:
    """Re-resolve one citation and evaluate its scoped ``predicate-warrant/1`` record (T-152).

    Used only when ``warrant_policy.enabled`` is ``True``; preserves ``requested_relation`` on the
    emitted :class:`PredicateWarrant`, downgrades unwarranted ``supports``/``contradicts`` stances to
    ``qualifies`` with a machine reason on the emitted :class:`EvidenceRelation`, and versions the
    relation identity under ``WARRANT_RULE_VERSION``.
    """
    predicate = Predicate(predicate)
    requested_kind = RelationKind(kind)
    if requested_kind not in EVIDENCE_RELATION_KINDS:
        raise ValueError("evidence relations are supports, contradicts, or qualifies")
    resolved = _resolve_citation_entity(core, claim_id=claim.claim_id, predicate=predicate, entity_id=entity_id,
                                        rule_predicates=rule_predicates, round=round)
    if isinstance(resolved, Gap):
        return resolved
    parsed, entity, excerpt, complete, shard_id, content_sha256, locator, admissibility = resolved
    payload = entity.get("payload") if parsed.kind in GRAPH_KINDS else None
    _, admissibility, _ = _qualify_contextual_admissibility(
        core,
        parsed=parsed,
        entity=entity,
        payload=payload if isinstance(payload, Mapping) else None,
        predicate=predicate,
        kind=requested_kind,
        admissibility=admissibility,
        role=role,
        claim=claim,
        cell_disposition=cell_disposition,
        evidence_set=evidence_set,
        admitted_references=admitted_references,
    )
    effective_cwe = normalize_cwe(str(claim.weakness_cwe)) if claim.weakness_cwe else None
    if _requires_http_framing_downgrade(
        effective_cwe=effective_cwe, predicate=predicate, kind=requested_kind, entity=entity, excerpt=excerpt,
    ) and admissibility in SATISFYING_ADMISSIBILITY:
        admissibility = Admissibility.ANALYST_ASSESSED
    warrant = evaluate_warrant(
        core, claim=claim, predicate=predicate, requested_relation=requested_kind,
        entity=entity, admissibility=admissibility, complete=complete, shard_id=shard_id,
        content_sha256=content_sha256, locator=locator,
        retrieval_receipt_sha256=retrieval_receipt_sha256, role=role, scope=scope,
    )
    effective_kind = warrant.effective_relation
    reason: str | None = None
    if effective_kind is not requested_kind:
        reason = f"warrant_{warrant.result.value}:{warrant.reason_code.value}"[:MAX_RELATION_REASON]
    body = {
        "claim_id": claim.claim_id, "predicate": predicate.value,
        "requested_kind": requested_kind.value, "kind": effective_kind.value,
        "entity_id": parsed.value, "entity_kind": parsed.kind.value, "admissibility": admissibility.value,
        "shard_id": shard_id, "content_sha256": content_sha256, "locator": locator, "complete": complete,
        "producing_cell_id": producing_cell_id, "retrieval_receipt_sha256": retrieval_receipt_sha256,
        "manifest_sha256": core.manifest_sha256, "admissibility_rules": ADMISSIBILITY_RULES_VERSION,
        "predicate_admission": admission.VERSION, "warrant_rule": WARRANT_RULE_VERSION,
    }
    if reason is not None:
        body["reason"] = reason
    relation = EvidenceRelation(
        relation_id=make_id("evidence_relation", 1, body), claim_id=claim.claim_id, predicate=predicate,
        kind=effective_kind, entity_id=parsed.value, entity_kind=parsed.kind.value, admissibility=admissibility,
        shard_id=shard_id, content_sha256=content_sha256, locator=locator, complete=complete,
        producing_cell_id=producing_cell_id, retrieval_receipt_sha256=retrieval_receipt_sha256, reason=reason,
    )
    return relation, bind_warrant_relation_id(warrant, relation.relation_id)
