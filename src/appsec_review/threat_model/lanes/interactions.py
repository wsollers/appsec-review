"""The interaction lane of the generated threat model (T-107, step ``facts.interactions``).

Turns accepted code-graph facts, tree-sitter call sites and review-prioritization signals into
``Fact`` records of kind ``interaction``. It is a pure function over an ``EvidenceView``: it never
opens a file, a shard or the target. Callee names, paths and symbols come from the target and are
carried as data only; nothing here interprets them.

Producer payload keys this lane relies on (a missing or mistyped key is read as ``None``; a record
whose class or category then maps to no interaction yields no fact):

``job_code_graph_index`` / ``code_graph_facts``, payload built by ``Normalizer.fact``
(``src/appsec_review/graph/normalize.py:476``), closed keys in ``graph/contract.py:207-210``:

- entity kind ``entry_point`` (``build_entries``, ``normalize.py:600``): ``scope.build_unit_id``,
  ``scope.component_id``, ``result.source_class`` (``normalize.py:624``, vocabulary
  ``contract.SourceClass``), ``result.api_or_parameter.api`` (``normalize.py:625-626``, may be
  null), ``result.enclosing_function.display`` and ``.symbol`` (``normalize.py:627``).
- entity kind ``sink_site`` (``build_sinks``, ``normalize.py:552``): the same ``scope`` keys,
  ``result.sink_class`` (``normalize.py:581``, vocabulary ``contract.SinkClass``),
  ``result.api.display`` (``normalize.py:582``), ``result.enclosing_function`` (``normalize.py:585``).

``job_code_graph_index`` / ``alternate_cpg_index``, entity kinds ``entry_point`` and ``symbol``: the
payload holds the graph node as ``cpg_node`` or as JSON text in ``cpg_node_json``. A node of a function
that the operator listed as a receiver of outside data has ``declared_entry_points``, built by
``declared_record`` (``jobs/job_code_graph_index/declared_entries.py``): ``path``, ``line``, ``sender``
and ``source``.

``job_tree_sitter_ast`` / ``tree_sitter_ast``, entity payload built in
``src/appsec_review/jobs/job_tree_sitter_ast/normalize.py:120-129``, ``syntax`` block built by
``project`` (``projection.py:122-128``): ``syntax.category`` (``"call_expression"``),
``syntax.written_name``, ``syntax.enclosing_definition`` (the entity identity of the enclosing
definition node, or null), ``syntax.syntactic_qualifiers`` (written names of the enclosing
definitions, innermost last, ``projection.py:135``), ``build_unit_id`` (``normalize.py:126``).
The payload has no ``component_id``; it is read if present and is otherwise ``None``.

``job_review_prioritization`` / ``priority_items``, entity kind ``review_signal``, payload
``{**record, "authority": ...}`` (``jobs/job_review_prioritization/job.py:752``) over the record of
``Extractor.signal`` (``heuristics.py:203-207``): ``rule_id``, ``basis`` (``observed_syntax``,
``heuristic_inference`` or ``verified_semantic_path``, ``rules.py:17-19``), ``category``,
``surface`` (absent on suppression records, ``heuristics.py:516-519``), ``path``, ``function_id``
(``<path>#<qualified name>@<line>:<column>``, ``complexity.py:357``, or null). Semgrep and CodeQL
records (``semantic.py:72-80`` and ``semantic.py:127-139``) carry the same ``rule_id``, ``basis``,
``category`` and ``surface``. The payload has no build unit or component.

Enclosing symbols are names, so facts from different producers compare: the graph's
``enclosing_function.display`` (else its ``symbol`` identity), tree-sitter's innermost syntactic
qualifier when an enclosing definition exists (else that definition's identity), and the qualified
name inside a signal's ``function_id`` (else the whole ``function_id``).
"""
from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, replace
import json
from typing import Any, Iterable, Iterator, Mapping, Protocol, Sequence

from appsec_review.config.declared_entry_points import SENDERS
from appsec_review.graph.bounds import BOUNDS_RULE, guard_bounds_destination
from appsec_review.graph.contract import Producer, ineligibility_reasons
from appsec_review.interchange import GapCode, producer_gap
from appsec_review.review.dispositions import FIRST_PARTY, SourceDispositions
from appsec_review.threat_model import view as views
from appsec_review.threat_model.contract import (
    BASIS_PRECEDENCE, AuthProof, Basis, EvidenceRecord, EvidenceRef, Fact, FactKind, InputLedgerRow, Interaction, LaneResult,
    Limits, MitigationState, Stride, canonical, canonical_sha256, cite, merge_evidence, strongest,
)
from appsec_review.threat_model.reference import language_matches
from appsec_review.threat_model.view import CallArgument, EvidenceView

GRAPH_INPUT = ("job_code_graph_index", "code_graph_facts")
DECLARED_ENTRY_INPUT = ("job_code_graph_index", "alternate_cpg_index")
SYNTAX_INPUT = ("job_tree_sitter_ast", "tree_sitter_ast")
SIGNAL_INPUT = ("job_review_prioritization", "priority_items")
CLANGD_SYMBOLS_INPUT = ("job_cpp_symbol_index", "clangd_symbols")
SVF_ALIAS_INPUT = ("job_svf_alias_analysis", "svf_alias_sets")
MAX_GAP_FILES = 200  # files one repeated gap names
BINARY_FUNCTIONS_INPUT = ("job_binary_evidence_indexing", "binary_functions")
INTERACTION_INPUTS = (
    GRAPH_INPUT,
    SYNTAX_INPUT,
    SIGNAL_INPUT,
    CLANGD_SYMBOLS_INPUT,
    SVF_ALIAS_INPUT,
    BINARY_FUNCTIONS_INPUT,
    DECLARED_ENTRY_INPUT,
)
SEMANTIC_SIGNAL_BASIS = "verified_semantic_path"
LANE = "interactions"
ENTRY_POINT_BOUND = "interactions.max_entry_points"
CALLEE_QUERY_BOUND = "interactions.max_callee_queries"
MITIGATION_BOUND = "interactions.max_mitigation_hints"
_INTERACTION_VALUES = frozenset(item.value for item in Interaction)
_NON_GUARD_STATES = frozenset({"none", "post_dominating_only", "unguarded", "absent", "missing"})
_FALLBACK_SINK_CLASSES = frozenset({"network_output", "crypto_misuse", "unclassified"})
# The C socket functions of the catalog and how many arguments each takes. Their names are ordinary
# words that UI toolkits, function binders and project classes also use.
SOCKET_CALL_ARGUMENTS: Mapping[str, int] = {
    "accept": 3, "accept4": 4, "bind": 3, "connect": 3, "listen": 2, "recv": 4, "recvfrom": 6, "recvmsg": 3,
}
_C_FAMILY = ("c", "cpp")
_C_FAMILY_SIGNAL_RULE = "sink.outbound.c-family"
_CALLBACK_MACROS = frozenset({"SIGNAL", "SLOT", "Q_SIGNAL", "Q_SLOT", "QMetaMethod::fromSignal"})
_DECLARED_ENTRIES = "declared_entry_points"
# ``source`` of a declared entry. The last one means that the operator is not sure that outside data arrives there.
_DECLARED_POSSIBLE = "declared_possible_entry_point"
_DECLARED_SOURCES = ("declared_entry_point", "declared_local_entry_point", _DECLARED_POSSIBLE)
_EXTRA_GRAPH_KINDS = ("dataflow_path", "taint_flow", "flow_summary", "guard_fact", "guard", "sanitizer", "validator")
_NON_FIRST_PARTY_DISPOSITIONS = frozenset({
    "vendored", "third_party", "sdk", "generated", "test", "tests", "fixture", "fixtures", "benchmark",
})
_DEFAULT_SOURCE_DISPOSITIONS = SourceDispositions.from_mapping({
    "vendored": [
        "third_party/**", "**/third_party/**", "vendor/**", "**/vendor/**",
        "node_modules/**", "**/node_modules/**", "external/**", "**/external/**",
        "submodules/**", "**/submodules/**",
    ],
    "sdk": ["sdk/**", "**/sdk/**"],
    "generated": ["generated/**", "**/generated/**", "*.pb.*", "**/*.pb.*", "*.min.js", "**/*.min.js"],
    "test": [
        "test/**", "**/test/**", "tests/**", "**/tests/**", "spec/**", "**/spec/**",
        "__tests__/**", "**/__tests__/**", "testdata/**", "**/testdata/**",
        "test_*", "**/test_*", "*_test.*", "**/*_test.*", "*.test.*", "**/*.test.*",
        "*.spec.*", "**/*.spec.*", "*Test.java", "**/*Test.java", "*Tests.cs", "**/*Tests.cs",
    ],
})


class InteractionRules(Protocol):
    """The part of the reference data this lane needs (the interaction catalog, design section 5.1)."""

    def interaction_for_source_class(self, source_class: str) -> Interaction | None: ...

    def interaction_for_sink_class(self, sink_class: str) -> Interaction | None: ...

    def interaction_for_signal(self, category: str, surface: str | None) -> Interaction | None: ...

    def callee_names(self) -> tuple[str, ...]: ...  # sorted

    def interaction_for_callee(self, name: str) -> Interaction | None: ...

    def languages_for_callee(self, name: str) -> tuple[str, ...]: ...

    def proof_for_callee(self, name: str) -> AuthProof: ...


@dataclass(frozen=True, slots=True)
class _Candidate:
    """One record's reading: where it is, what it says and the citation that says it."""
    interaction: Interaction
    path: str
    start_line: int
    reference: EvidenceRef
    attributes: Mapping[str, Any]
    identity: Mapping[str, Any]

    @property
    def rank(self) -> tuple[int, str, str]:
        return (BASIS_PRECEDENCE.index(self.reference.basis), self.reference.rule, self.reference.ref)


def _text(value: Any) -> str | None:
    return value if isinstance(value, str) and value.strip() else None


def _mapping(value: Any, key: str) -> Mapping[str, Any]:
    found = value.get(key) if isinstance(value, Mapping) else None
    return found if isinstance(found, Mapping) else {}


def _declared_entries(record: EvidenceRecord) -> list[Mapping[str, Any]]:
    """What the operator's list says about the function of a code graph node."""
    node: Any = record.payload.get("cpg_node")
    if node is None:
        try:
            node = json.loads(str(record.payload.get("cpg_node_json")))
        except ValueError:
            return []
    listed = node.get(_DECLARED_ENTRIES) if isinstance(node, Mapping) else None
    return [item for item in (listed if isinstance(listed, (list, tuple)) else ())
            if isinstance(item, Mapping) and item.get("source") in _DECLARED_SOURCES and item.get("sender") in SENDERS
            and _text(item.get("path")) and isinstance(item.get("line"), int)]


def _declared_candidates(record: EvidenceRecord, listed: list[Mapping[str, Any]],
                         rules: InteractionRules) -> Iterator[_Candidate]:
    """One reading per kind of input: a sure entry counts before a possible one, then the most exposed sender."""
    best: dict[Interaction, Mapping[str, Any]] = {}
    for item in sorted(listed, key=lambda item: (item["source"] == _DECLARED_POSSIBLE, SENDERS.index(item["sender"]))):
        interaction = rules.interaction_for_source_class(
            "local_user" if item["sender"] == "local_user" else "remote")
        if interaction is not None:
            best.setdefault(interaction, item)
    qualified = _text(record.payload.get("qualified_name")) or _text(record.name)
    for interaction, item in best.items():
        possible = item["source"] == _DECLARED_POSSIBLE
        found = _candidate(record, interaction, Basis.DECLARED, item["source"], enclosing_symbol=qualified,
                           source_class=f"{item['sender']} (possible)" if possible else item["sender"])
        yield replace(found, identity={**found.identity, "observation": [_DECLARED_ENTRIES, item["path"], item["line"]]})


def _candidate(record: EvidenceRecord, interaction: Interaction, basis: Basis, rule: str, *,
               source_class: str | None = None, sink_class: str | None = None, callee: str | None = None,
               enclosing_symbol: str | None = None, build_unit_id: str | None = None,
               component_id: str | None = None) -> _Candidate:
    assert record.span is not None
    attributes = {
        "interaction": interaction.value, "path": record.span.path, "source_class": source_class,
        "sink_class": sink_class, "callee": callee, "enclosing_symbol": enclosing_symbol,
        "build_unit_id": build_unit_id, "component_id": component_id}
    identity = {
        "interaction": interaction.value, "path": record.span.path, "start_line": record.span.start_line,
        "end_line": record.span.end_line, "file_sha256": record.span.file_sha256,
        "start_byte": record.span.start_byte, "end_byte": record.span.end_byte,
        "enclosing_symbol": enclosing_symbol, "build_unit_id": build_unit_id, "component_id": component_id,
        "scope_id": _text(_mapping(record.payload, "scope").get("scope_id"))
                    or _text(record.payload.get("scope_id")),
    }
    # A line-only observation cannot establish that another record denotes the same call.
    if record.span.start_byte is None or record.span.end_byte is None:
        identity["observation"] = (record.publication.job, record.entity_id)
    return _Candidate(interaction, record.span.path, record.span.start_line, cite(record, basis, rule),
                      attributes, identity)


def _is_socket_call(arguments: tuple[CallArgument, ...] | None, name: str) -> bool:
    """Whether a written C or C++ call has the shape of the socket function it is named like."""
    return arguments is not None and len(arguments) == SOCKET_CALL_ARGUMENTS[name] and not any(
        item.names_scoped_symbol or item.node_type == "lambda_expression" or item.callee in _CALLBACK_MACROS
        for item in arguments)


def _callee_interaction(api_name: str | None, language: str | None,
                        rules: InteractionRules) -> tuple[Interaction, str] | None:
    if api_name is None:
        return None
    stripped = api_name.split("(", 1)[0].strip()
    if not stripped:
        return None
    short = stripped.rsplit("::", 1)[-1].rsplit(".", 1)[-1]
    if short in SOCKET_CALL_ARGUMENTS and (language is None or language_matches(language, _C_FAMILY)) \
            and stripped not in {short, f"::{short}"}:
        return None  # a member or a library function that shares a socket function's name
    seen: list[str] = []
    for candidate in (api_name, stripped, short):
        if candidate and candidate not in seen:
            seen.append(candidate)
    for candidate in seen:
        found = rules.interaction_for_callee(candidate)
        if found is None:
            continue
        allowed = rules.languages_for_callee(candidate)
        if language is not None and allowed and not language_matches(language, allowed):
            continue
        return Interaction(found), candidate
    return None


_REFINING_CALLEE_INTERACTIONS = frozenset({
    Interaction.HTTP_REQUEST_HANDLE,
    Interaction.RPC_HANDLE,
    Interaction.AUTH_VERIFY,
    Interaction.SECRET_READ,
})


def _resolve_source_interaction(klass: str | None, api_name: str | None, language: str | None,
                                rules: InteractionRules) -> tuple[Interaction, str] | None:
    via_callee = _callee_interaction(api_name, language, rules)
    if via_callee is not None and via_callee[0] in _REFINING_CALLEE_INTERACTIONS:
        return via_callee[0], f"graph.entry_point.api.{via_callee[1]}"
    if klass:
        mapped = rules.interaction_for_source_class(klass)
        if mapped is not None:
            return Interaction(mapped), f"graph.entry_point.{klass}"
        if klass in _INTERACTION_VALUES:
            return Interaction(klass), f"graph.entry_point.{klass}"
    if klass in {None, "unclassified"} and via_callee is not None:
        return via_callee[0], f"graph.entry_point.api.{via_callee[1]}"
    return None


def _resolve_sink_interaction(klass: str | None, api_name: str | None, language: str | None,
                              rules: InteractionRules) -> tuple[Interaction, str] | None:
    via_callee = _callee_interaction(api_name, language, rules)
    if via_callee is not None and via_callee[0] in _REFINING_CALLEE_INTERACTIONS:
        return via_callee[0], f"graph.sink_site.api.{via_callee[1]}"
    if klass:
        mapped = rules.interaction_for_sink_class(klass)
        if mapped is not None:
            return Interaction(mapped), f"graph.sink_site.{klass}"
        if klass in _INTERACTION_VALUES:
            return Interaction(klass), f"graph.sink_site.{klass}"
    if klass in _FALLBACK_SINK_CLASSES or klass is None:
        if via_callee is not None:
            return via_callee[0], f"graph.sink_site.api.{via_callee[1]}"
        if klass == "network_output":
            return Interaction.NETWORK_SEND, "graph.sink_site.network_output"
    return None


def _record_path(record: EvidenceRecord) -> str | None:
    if record.span is not None and record.span.path:
        return record.span.path
    payload = record.payload
    result, scope = _mapping(payload, "result"), _mapping(payload, "scope")
    return _text(payload.get("path")) or _text(result.get("path")) or _text(scope.get("path"))


def _is_non_first_party(record: EvidenceRecord, dispositions: SourceDispositions | None = None) -> bool:
    payload = record.payload
    result, scope = _mapping(payload, "result"), _mapping(payload, "scope")
    if payload.get("generated") is True or scope.get("generated") is True or result.get("generated") is True:
        return True
    for raw_disp in (
        payload.get("source_disposition"),
        payload.get("disposition"),
        scope.get("source_disposition"),
        scope.get("disposition"),
        result.get("source_disposition"),
    ):
        if isinstance(raw_disp, str) and raw_disp.strip().lower() in _NON_FIRST_PARTY_DISPOSITIONS:
            return True
    path = _record_path(record)
    if path is None:
        return False
    if dispositions is not None and dispositions.configured and dispositions.classify(path) != FIRST_PARTY:
        return True
    return _DEFAULT_SOURCE_DISPOSITIONS.classify(path) != FIRST_PARTY


def _graph_candidate(
    record: EvidenceRecord,
    kind: str,
    rules: InteractionRules,
    dispositions: SourceDispositions | None = None,
) -> _Candidate | None:
    if _is_non_first_party(record, dispositions):
        return None
    payload = record.payload
    result, scope = _mapping(payload, "result"), _mapping(payload, "scope")
    language = _text(scope.get("language")) or _text(payload.get("language"))
    function = _mapping(result, "enclosing_function")
    enclosing = (_text(function.get("display")) or _text(function.get("symbol"))
                 or _text(result.get("enclosing_symbol")) or _text(payload.get("enclosing_symbol")))
    common = {"enclosing_symbol": enclosing,
              "build_unit_id": _text(scope.get("build_unit_id")) or _text(payload.get("build_unit_id")),
              "component_id": _text(scope.get("component_id")) or _text(payload.get("component_id"))}
    if kind == "entry_point":
        klass = _text(result.get("source_class")) or _text(payload.get("source_class"))
        api_name = (_text(_mapping(result, "api_or_parameter").get("api"))
                    or _text(result.get("callee")) or _text(payload.get("callee")))
        resolved = _resolve_source_interaction(klass, api_name, language, rules)
        if resolved is None:
            return None
        return _candidate(record, resolved[0], Basis.VERIFIED_SEMANTIC, resolved[1],
                          source_class=klass, callee=api_name, **common)
    if kind in {"dataflow_path", "taint_flow"}:
        sink_block, source_block = _mapping(result, "sink"), _mapping(result, "source")
        sink_klass = (_text(sink_block.get("sink_class")) or _text(result.get("sink_class"))
                      or _text(payload.get("sink_class")) or _text(payload.get("interaction")))
        api_name = (_text(sink_block.get("api")) or _text(_mapping(result, "api").get("display"))
                    or _text(result.get("callee")) or _text(payload.get("callee")))
        resolved = _resolve_sink_interaction(sink_klass, api_name, language, rules)
        if resolved is not None:
            flow_rule = resolved[1].replace("graph.sink_site.", f"graph.{kind}.")
            return _candidate(record, resolved[0], Basis.VERIFIED_SEMANTIC, flow_rule,
                              source_class=_text(source_block.get("source_class")) or _text(payload.get("source_class")),
                              sink_class=sink_klass, callee=api_name, **common)
        return None
    klass = _text(result.get("sink_class")) or _text(payload.get("sink_class")) or _text(payload.get("interaction"))
    api_name = (_text(_mapping(result, "api").get("display"))
                or _text(result.get("callee")) or _text(payload.get("callee")))
    resolved = _resolve_sink_interaction(klass, api_name, language, rules)
    if resolved is None:
        return None
    return _candidate(record, resolved[0], Basis.VERIFIED_SEMANTIC, resolved[1],
                      sink_class=klass, callee=api_name, **common)


def _flow_source_id(record: EvidenceRecord, rules: InteractionRules) -> str | None:
    """The entry point a path starts at, when the path's source class is an interaction.

    A path record sits at the path's end, so it can't say where the input arrives. Empty text means
    the path has such a source and names no entry point.
    """
    source = _mapping(_mapping(record.payload, "result"), "source")
    klass = _text(source.get("source_class")) or _text(record.payload.get("source_class"))
    if klass is None or _resolve_source_interaction(klass, None, None, rules) is None:
        return None
    return _text(source.get("entry_point")) or ""


def _syntax_candidate(
    record: EvidenceRecord,
    name: str,
    interaction: Interaction,
    dispositions: SourceDispositions | None = None,
) -> _Candidate | None:
    if _is_non_first_party(record, dispositions):
        return None
    syntax = _mapping(record.payload, "syntax")
    if syntax.get("category") != "call_expression" or syntax.get("written_name") not in {name, f"::{name}"}:
        return None  # not exactly a catalogued callee: nothing is claimed
    enclosing = _text(syntax.get("enclosing_definition"))
    qualifiers = syntax.get("syntactic_qualifiers")
    written = _text(qualifiers[-1]) if enclosing and isinstance(qualifiers, (list, tuple)) and qualifiers else None
    return _candidate(record, interaction, Basis.OBSERVED_SYNTAX, f"syntax.call.{name}", callee=name,
                      enclosing_symbol=written or enclosing, build_unit_id=_text(record.payload.get("build_unit_id")),
                      component_id=_text(record.payload.get("component_id")))


def _join_same_call(candidates: list[_Candidate]) -> list[_Candidate]:
    """Let weaker records confirm the site another producer already located, not add it again.

    The same call means the same interaction at the same bytes of the same file. A syntax call
    confirms the graph's fact, and a review signal the graph's or else the syntax's. A record that
    names a build unit confirms only that unit's fact.
    """
    def site(item: _Candidate) -> tuple[Any, ...]:
        return (item.interaction, item.path, *(item.identity[key] for key in ("file_sha256", "start_byte", "end_byte")))

    order = (GRAPH_INPUT[0], SYNTAX_INPUT[0], SIGNAL_INPUT[0])
    known: dict[str, dict[tuple[Any, ...], dict[bytes, _Candidate]]] = {job: {} for job in order[:-1]}
    for item in candidates:
        job = item.reference.publication.job
        if job in known and item.identity["start_byte"] is not None and item.identity["end_byte"] is not None:
            known[job].setdefault(site(item), {}).setdefault(canonical(item.identity), item)
    joined: list[_Candidate] = []
    for item in candidates:
        job, unit = item.reference.publication.job, item.identity["build_unit_id"]
        same: list[_Candidate] = []
        for stronger in order[:order.index(job)] if job in order else ():
            same = [other for other in known[stronger].get(site(item), {}).values()
                    if unit is None or other.identity["build_unit_id"] == unit]
            if same:
                break
        joined.extend(replace(item, attributes=other.attributes, identity=other.identity) for other in same)
        if not same:
            joined.append(item)
    return joined


def _span_key(record: EvidenceRecord) -> tuple[Any, ...] | None:
    span = record.span
    return None if span is None else (span.path, span.start_line, span.start_byte, span.end_byte)


def _signal_symbol(payload: Mapping[str, Any]) -> str | None:
    function_id, path = _text(payload.get("function_id")), _text(payload.get("path"))
    if function_id is None:
        return None
    if path and function_id.startswith(f"{path}#"):
        return _text(function_id[len(path) + 1:].rpartition("@")[0]) or function_id
    return function_id


def _signal_candidate(
    record: EvidenceRecord,
    rules: InteractionRules,
    dispositions: SourceDispositions | None = None,
) -> _Candidate | None:
    if _is_non_first_party(record, dispositions):
        return None
    payload = record.payload
    category, rule_id = _text(payload.get("category")), _text(payload.get("rule_id"))
    interaction = rules.interaction_for_signal(category, _text(payload.get("surface"))) if category else None
    if interaction is None or rule_id is None:
        return None
    basis = Basis.VERIFIED_SEMANTIC if payload.get("basis") == SEMANTIC_SIGNAL_BASIS else Basis.OBSERVED_SYNTAX
    return _candidate(record, Interaction(interaction), basis, f"signal.{rule_id}",
                      enclosing_symbol=_signal_symbol(payload))


def _clangd_symbol_candidate(
    record: EvidenceRecord,
    rules: InteractionRules,
    dispositions: SourceDispositions | None = None,
) -> _Candidate | None:
    if _is_non_first_party(record, dispositions):
        return None
    payload = record.payload
    raw_lang = (_text(payload.get("lang")) or "").lower()
    lang = "cpp" if raw_lang in {"cpp", "c++", "cxx", "cc"} else ("c" if raw_lang == "c" else None)
    symbol_name = _text(record.name) or _text(payload.get("name"))
    resolved = _callee_interaction(symbol_name, lang, rules)
    if resolved is None or resolved[1] in SOCKET_CALL_ARGUMENTS:
        return None  # a project symbol named like a socket function is not that function
    scope = _text(payload.get("scope"))
    enclosing = f"{scope}{symbol_name}" if scope and symbol_name and not symbol_name.startswith(scope) else symbol_name
    return _candidate(
        record,
        resolved[0],
        Basis.VERIFIED_SEMANTIC,
        f"clangd.symbol.{resolved[1]}",
        callee=resolved[1],
        enclosing_symbol=enclosing,
        build_unit_id=_text(payload.get("build_unit_id")),
        component_id=_text(payload.get("component_id")),
    )


def _svf_candidates(
    record: EvidenceRecord,
    kind: str,
    rules: InteractionRules,
    dispositions: SourceDispositions | None = None,
) -> tuple[_Candidate, ...]:
    if _is_non_first_party(record, dispositions):
        return ()
    payload = record.payload
    enclosing = _text(payload.get("function_demangled")) or _text(payload.get("function"))
    if kind == "points_to_set":
        callee_raw = _text(payload.get("callee"))
        resolved = _callee_interaction(callee_raw, None, rules)
        if resolved is None:
            return ()
        cand = _candidate(
            record,
            resolved[0],
            Basis.VERIFIED_SEMANTIC,
            f"svf.points_to.{resolved[1]}",
            callee=resolved[1],
            enclosing_symbol=enclosing,
            build_unit_id=_text(payload.get("build_unit_id")),
            component_id=_text(payload.get("component_id")),
        )
        return (cand,) if cand is not None else ()
    raw_targets = payload.get("targets")
    if not isinstance(raw_targets, (list, tuple)):
        return ()
    out: list[_Candidate] = []
    seen_callees: set[str] = set()
    for entry in raw_targets:
        if isinstance(entry, Mapping):
            target_name = _text(entry.get("demangled")) or _text(entry.get("name"))
        elif isinstance(entry, str):
            target_name = _text(entry)
        else:
            target_name = None
        resolved = _callee_interaction(target_name, None, rules)
        if resolved is None or resolved[1] in seen_callees:
            continue
        seen_callees.add(resolved[1])
        cand = _candidate(
            record,
            resolved[0],
            Basis.VERIFIED_SEMANTIC,
            f"svf.indirect_call.{resolved[1]}",
            callee=resolved[1],
            enclosing_symbol=enclosing,
            build_unit_id=_text(payload.get("build_unit_id")),
            component_id=_text(payload.get("component_id")),
        )
        if cand is not None:
            out.append(cand)
    return tuple(out)


def _binary_candidate(
    record: EvidenceRecord,
    kind: str,
    rules: InteractionRules,
    dispositions: SourceDispositions | None = None,
) -> _Candidate | None:
    if _is_non_first_party(record, dispositions):
        return None
    payload = record.payload
    if kind == "binary_function":
        if payload.get("is_export") is not True:
            return None
        fn_name = _text(payload.get("name")) or _text(record.name)
        resolved = _callee_interaction(fn_name, None, rules)
        if resolved is None or resolved[1] in SOCKET_CALL_ARGUMENTS:
            return None
        return _candidate(
            record,
            resolved[0],
            Basis.OBSERVED_SYNTAX,
            f"binary.export.{resolved[1]}",
            callee=resolved[1],
            enclosing_symbol=fn_name,
            build_unit_id=_text(payload.get("build_unit_id")),
            component_id=_text(payload.get("component_id")),
        )
    callee_name = _text(payload.get("resolved_name")) or _text(payload.get("callee_name")) or _text(record.name)
    resolved = _callee_interaction(callee_name, None, rules)
    if resolved is None:
        return None
    enclosing = _text(payload.get("caller_name")) or _text(payload.get("function"))
    return _candidate(
        record,
        resolved[0],
        Basis.OBSERVED_SYNTAX,
        f"binary.call_site.{resolved[1]}",
        callee=resolved[1],
        enclosing_symbol=enclosing,
        build_unit_id=_text(payload.get("build_unit_id")),
        component_id=_text(payload.get("component_id")),
    )


def _stride_for_guard(mitigation_kind: str, sink_class: str | None = None) -> tuple[str, ...]:
    lowered = f"{mitigation_kind} {sink_class or ''}".lower()
    if "auth" in lowered or "token" in lowered or "password" in lowered or "jwt" in lowered:
        return (Stride.SPOOFING.value, Stride.ELEVATION_OF_PRIVILEGE.value)
    if "crypto" in lowered or "secret" in lowered or "tls" in lowered or "redact" in lowered:
        return (Stride.INFORMATION_DISCLOSURE.value, Stride.TAMPERING.value)
    if "rate" in lowered or "quota" in lowered or "timeout" in lowered:
        return (Stride.DENIAL_OF_SERVICE.value,)
    if "audit" in lowered or "log" in lowered:
        return (Stride.REPUDIATION.value,)
    return (Stride.TAMPERING.value, Stride.ELEVATION_OF_PRIVILEGE.value)


@dataclass(frozen=True, slots=True)
class _MitigationCandidate:
    native_identity: tuple[str, ...]
    name: str
    reference: EvidenceRef
    attributes: Mapping[str, Any]

    @property
    def rank(self) -> tuple[int, str, str]:
        return (BASIS_PRECEDENCE.index(self.reference.basis), self.reference.rule, self.reference.ref)


def _mitigation_fact(group: list[_MitigationCandidate], limits: Limits) -> Fact:
    lead = min(group, key=lambda item: item.rank)
    evidence = merge_evidence(tuple(item.reference for item in group), limit=limits.max_evidence_refs_per_element)
    return Fact(FactKind.MITIGATION_HINT, list(lead.native_identity), lead.name,
                strongest(*(item.reference.basis for item in group)), evidence, lead.attributes)


def _string_items(value: Any) -> tuple[str, ...]:
    if not isinstance(value, (list, tuple)):
        return ()
    out: list[str] = []
    for item in value:
        if isinstance(item, str) and item.strip():
            out.append(item.strip())
        elif isinstance(item, Mapping):
            label = _text(item.get("api")) or _text(item.get("kind")) or _text(item.get("name")) or _text(item.get("id"))
            if label:
                out.append(label)
    return tuple(out)


def _summarize_guard_tokens(
    sanitizers: tuple[str, ...],
    guards: tuple[str, ...],
    sink_class: str | None,
    fallback: str,
) -> str:
    named_sans = tuple(s for s in sanitizers if not s.startswith("asr:"))
    named_guards = tuple(g for g in guards if not g.startswith("asr:"))
    opaque_sans = len(sanitizers) - len(named_sans)
    opaque_guards = len(guards) - len(named_guards)
    parts: list[str] = []
    if named_sans:
        parts.append(", ".join(named_sans[:3]))
    elif opaque_sans:
        parts.append(f"{opaque_sans} sanitizer(s)")
    if named_guards:
        parts.append(", ".join(named_guards[:3]))
    elif opaque_guards:
        parts.append(f"{opaque_guards} path guard(s)")
    if parts:
        suffix = f" before {sink_class}" if sink_class else ""
        return f"{', '.join(parts)}{suffix}"
    return sink_class or fallback


def _graph_mitigation(
    record: EvidenceRecord,
    kind: str,
    basis: Basis,
    dispositions: SourceDispositions | None = None,
) -> _MitigationCandidate | None:
    if _is_non_first_party(record, dispositions):
        return None
    payload = record.payload
    result, scope = _mapping(payload, "result"), _mapping(payload, "scope")
    path = _record_path(record)
    component_id = _text(scope.get("component_id")) or _text(payload.get("component_id")) or _text(result.get("component_id"))
    build_unit_id = _text(scope.get("build_unit_id")) or _text(payload.get("build_unit_id")) or _text(result.get("build_unit_id"))
    function = _mapping(result, "enclosing_function")
    symbol = (_text(function.get("display")) or _text(function.get("symbol"))
              or _text(result.get("symbol")) or _text(payload.get("symbol")) or _text(record.name))
    sink_class = (_text(_mapping(result, "sink").get("sink_class"))
                  or _text(result.get("sink_class")) or _text(payload.get("sink_class")))
    mitigation_kind: str | None = None
    detail: str | None = None
    guard_state_out: str | None = None
    if kind in {"guard_fact", "guard", "sanitizer", "validator"}:
        guard_state = (_text(result.get("guard_state")) or _text(payload.get("guard_state")) or "").lower()
        if kind == "guard_fact" and guard_state in _NON_GUARD_STATES:
            return None
        if payload.get("verified") is False or result.get("verified") is False:
            return None
        guard_state_out = guard_state or None
        mitigation_kind = (_text(payload.get("mitigation_kind")) or _text(result.get("mitigation_kind"))
                           or _text(result.get("guard_kind")) or _text(payload.get("guard_kind"))
                           or ("guard_condition" if kind == "guard_fact" else kind))
        raw_detail = (_text(result.get("condition_display")) or _text(payload.get("callee"))
                      or _text(result.get("callee")) or guard_state or mitigation_kind)
        detail = raw_detail if not (raw_detail or "").startswith("asr:") else (guard_state or mitigation_kind)
    elif kind == "flow_summary":
        sanitizes = _string_items(result.get("sanitizes") or payload.get("sanitizes"))
        if not sanitizes and payload.get("verified") is not True and result.get("verified") is not True:
            return None
        mitigation_kind = "sanitizer"
        guard_state_out = "dominating"
        named = tuple(s for s in sanitizes if not s.startswith("asr:"))
        detail = ", ".join(named[:4]) if named else (symbol or "flow_sanitizer")
    elif kind in {"dataflow_path", "taint_flow", "sink_site"}:
        guards = _string_items(result.get("guards") or payload.get("guards"))
        sanitizers = _string_items(result.get("sanitizers") or payload.get("sanitizers"))
        dom_sanitizers = result.get("dominating_sanitizer_count")
        has_dom_san = isinstance(dom_sanitizers, int) and not isinstance(dom_sanitizers, bool) and dom_sanitizers > 0
        verified_flag = payload.get("verified") is True or result.get("verified") is True
        if not (guards or sanitizers or has_dom_san or verified_flag):
            return None
        mitigation_kind = (_text(payload.get("mitigation_kind"))
                           or ("sanitizer" if (sanitizers or has_dom_san) else "guard_condition"))
        guard_state_out = "dominating" if (has_dom_san or sanitizers or verified_flag) else "path_guard"
        detail = _summarize_guard_tokens(sanitizers, guards, sink_class, mitigation_kind)
    if mitigation_kind is None:
        return None
    owner = component_id or path or record.entity_id
    locator_or_id = record.span.locator if record.span is not None else record.entity_id
    raw_strides = _string_items(payload.get("stride_hints") or result.get("stride_hints"))
    valid_strides = tuple(item for item in raw_strides if item in {s.value for s in Stride})
    stride_hints = valid_strides or _stride_for_guard(f"{mitigation_kind} {detail or ''}", sink_class)
    summary = (_text(payload.get("summary")) or _text(result.get("summary"))
               or f"Code-level {mitigation_kind} ({detail}) observed at {path or owner}")
    native_identity = ("code_guard", owner, mitigation_kind, locator_or_id)
    attributes = {
        "source": "code_analysis",
        "state_hint": (
            MitigationState.PARTIALLY_MITIGATED.value
            if guard_state_out == "non_dominating"
            else MitigationState.EVIDENCE_FOUND.value
        ),
        "mitigation_kind": mitigation_kind,
        "guard_state": guard_state_out,
        "sink_class": sink_class,
        "detail": detail,
        "component_id": component_id,
        "build_unit_id": build_unit_id,
        "path": path,
        "symbol": symbol,
        "stride_hints": stride_hints,
        "summary": summary,
    }
    return _MitigationCandidate(
        native_identity=native_identity,
        name=f"{mitigation_kind} {path or owner}",
        reference=cite(record, basis, f"graph.mitigation.{kind}"),
        attributes=attributes,
    )


_PROOF_SUMMARIES: Mapping[AuthProof, str] = {
    AuthProof.IDENTITY: "Authentication/token verification ({callee}) observed at {place}",
    # the subject comes first: readers may see only the start of the text
    AuthProof.SHARED_KEY: "Shows that the client holds the shared key, not who the user is: {callee} at {place}",
    AuthProof.PEER_CERTIFICATE: "Own certificate check, its outcome and who the user is not established: {callee} at "
                                "{place}",
}


def _with_proof(candidate: _Candidate, rules: InteractionRules) -> _Candidate:
    """The candidate, marked when the call it stands for checks something other than who the user is."""
    if candidate.interaction is not Interaction.AUTH_VERIFY:
        return candidate
    called = _callee_interaction(_text(candidate.attributes.get("callee")), None, rules)
    proof = rules.proof_for_callee(called[1]) if called is not None else AuthProof.IDENTITY
    return candidate if proof is AuthProof.IDENTITY else replace(
        candidate, attributes={**candidate.attributes, "proves": proof.value})


def _auth_mitigation(candidate: _Candidate) -> _MitigationCandidate:
    attrs = candidate.attributes
    path = _text(attrs.get("path"))
    component_id = _text(attrs.get("component_id"))
    build_unit_id = _text(attrs.get("build_unit_id"))
    callee = _text(attrs.get("callee")) or "auth_verify"
    symbol = _text(attrs.get("enclosing_symbol")) or callee
    owner = component_id or path or candidate.reference.entity_id
    locator_or_id = candidate.reference.locator or candidate.reference.entity_id
    proof = AuthProof(attrs.get("proves", AuthProof.IDENTITY))
    return _MitigationCandidate(
        native_identity=("code_guard", owner, callee, locator_or_id),
        name=f"auth_verification {path or owner}:{candidate.start_line}",
        reference=candidate.reference,
        attributes={
            "source": "code_analysis",
            "state_hint": MitigationState.EVIDENCE_FOUND.value,
            "mitigation_kind": "auth_verification" if proof is AuthProof.IDENTITY else f"{proof.value}_check",
            "component_id": component_id,
            "build_unit_id": build_unit_id,
            "path": path,
            "symbol": symbol,
            "stride_hints": ((Stride.SPOOFING.value, Stride.ELEVATION_OF_PRIVILEGE.value)
                             if proof is AuthProof.IDENTITY else (Stride.SPOOFING.value,)),
            "summary": _PROOF_SUMMARIES[proof].format(callee=callee, place=f"{path or owner}:{candidate.start_line}"),
        },
    )


def _fact(group: list[_Candidate], limits: Limits) -> Fact:
    """Merge only observations with identical physical spans and ownership."""
    lead = min(group, key=lambda item: item.rank)
    evidence = merge_evidence(tuple(item.reference for item in group), limit=limits.max_evidence_refs_per_element)
    return Fact(FactKind.INTERACTION, lead.identity, f"{lead.interaction.value} {lead.path}:{lead.start_line}",
                strongest(*(item.reference.basis for item in group)), evidence, lead.attributes)


def _repeated_gaps(found: Mapping[tuple[str, str], Sequence[tuple[str, str]]], *,
                   unit_id: str) -> Iterator[Mapping[str, Any]]:
    """One gap per reason that says how many sites it holds for and in which files; a single site is its scope."""
    for (scope, reason), sites in sorted(found.items()):
        files = sorted(Counter(path for path, _ in sites).items())
        listed = ", ".join(f"{path} ({count})" for path, count in files[:MAX_GAP_FILES])
        rest = files[MAX_GAP_FILES:]
        more = f", and {sum(count for _, count in rest)} more in {len(rest)} other files" if rest else ""
        yield producer_gap(
            GapCode.PRODUCER_REPORTED_GAP,
            f"{reason}; sites: {len(sites)}, files: {len(files)}: {listed}{more}", unit_id=unit_id,
            scope_id=sites[0][1] if len(sites) == 1 else f"{scope}.{canonical_sha256(reason)[:8]}")


def _with_build_presence(view: EvidenceView, facts: list[Fact]) -> list[Fact]:
    """The facts with what each captured build's own records say about their lines, where one read the file."""
    lines = [(at["path"], at["start_line"], at["end_line"]) for at in (fact.native_identity for fact in facts)]
    known = view.build_presence(tuple(sorted(set(lines))))
    return [fact if (found := known.get(at)) is None else replace(fact, attributes={
        **fact.attributes, "build_presence": found.attributes()}) for fact, at in zip(facts, lines, strict=True)]


def interactions(
    view: EvidenceView,
    rules: InteractionRules,
    limits: Limits,
    *,
    unit_id: str = "facts.interactions",
    dispositions: SourceDispositions | None = None,
) -> LaneResult:
    """Interaction and code-guard mitigation facts with their gaps and ledger rows."""
    candidates: list[_Candidate] = []
    mitigation_candidates: list[_MitigationCandidate] = []
    receive_paths: list[tuple[_Candidate, EvidenceRecord]] = []
    located_sources: dict[str, _Candidate | None] = {}
    unlocated_sources = 0
    socket_sites: set[tuple[Any, ...]] = set()
    unproven_sockets = unproven_signals = 0
    bounded_guards: dict[tuple[str, str, str], tuple[EvidenceRef, str]] = {}
    gaps: list[Mapping[str, Any]] = []
    not_established: dict[tuple[str, str], list[tuple[str, str]]] = {}  # scope and reason -> (path, record)
    ledger: list[InputLedgerRow] = []
    read_any = False

    def _qualify_graph_payload(record: EvidenceRecord, expected_family: str) -> list[str]:
        payload = record.payload
        reasons = list(ineligibility_reasons({**payload, "cross_check": _mapping(payload, "cross_check")}))
        producer = _mapping(payload, "producer").get("name")
        if producer != Producer.CODEQL_EXPORT.value:
            reasons.append(f"non_semantic_producer:{producer or 'missing'}")
        if _mapping(payload, "admissibility").get("direct_eligible") is not True:
            reasons.append("not_direct_eligible")
        if payload.get("family") != expected_family:
            reasons.append("family_mismatch")
        return reasons

    def _has_normalizer_envelope(payload: Mapping[str, Any]) -> bool:
        return any(key in payload for key in ("family", "admissibility", "cross_check", "producer"))

    def graph(record: EvidenceRecord, kind: str) -> _Candidate | None:
        found = graph_reading(record, kind)
        if kind == "entry_point":
            located_sources[record.entity_id] = found
        return found

    def graph_reading(record: EvidenceRecord, kind: str) -> _Candidate | None:
        nonlocal unlocated_sources
        if _is_non_first_party(record, dispositions):
            return None
        payload = record.payload
        is_enveloped = _has_normalizer_envelope(payload)
        candidate = _graph_candidate(record, kind, rules, dispositions=dispositions)
        if candidate is None and kind in {"dataflow_path", "taint_flow"}:
            source_id = _flow_source_id(record, rules)
            if source_id is not None:
                candidate = located_sources.get(source_id)
                unlocated_sources += source_id not in located_sources
        if kind in {"entry_point", "sink_site"} or is_enveloped:
            if candidate is None and kind in {"entry_point", "sink_site"}:
                # Still inspect qualified sink_site sanitizer metadata if enveloped & eligible.
                if kind == "sink_site" and not _qualify_graph_payload(record, kind):
                    mit = _graph_mitigation(record, kind, Basis.VERIFIED_SEMANTIC, dispositions=dispositions)
                    if mit is not None:
                        mitigation_candidates.append(mit)
                return None
            reasons = _qualify_graph_payload(record, kind)
            if reasons:
                if candidate is not None:
                    producer = _mapping(payload, "producer").get("name")
                    not_established.setdefault(
                        ("graph.not_established", f"graph interaction from {producer or 'unknown producer'} was "
                         f"not established: {', '.join(reasons)}"), []).append((candidate.path, record.entity_id))
                return None
            if (kind == "dataflow_path" and candidate is not None
                    and candidate.interaction is Interaction.NETWORK_RECEIVE):
                receive_paths.append((candidate, record))
            mit = _graph_mitigation(record, kind, Basis.VERIFIED_SEMANTIC, dispositions=dispositions)
            if mit is not None:
                mitigation_candidates.append(mit)
            return candidate
        mit = _graph_mitigation(record, kind, Basis.VERIFIED_SEMANTIC, dispositions=dispositions)
        if mit is not None:
            mitigation_candidates.append(mit)
        return candidate

    def graph_guard_only(record: EvidenceRecord, kind: str) -> None:
        if _is_non_first_party(record, dispositions):
            return
        payload = record.payload
        if _has_normalizer_envelope(payload):
            expected = "guard_fact" if kind == "guard_fact" else str(payload.get("family") or kind)
            if _qualify_graph_payload(record, expected):
                return
            basis = Basis.VERIFIED_SEMANTIC
            if kind == "guard_fact" and record.span:
                result = _mapping(payload, "result")
                sink = _mapping(result, "sink")
                scope = _text(_mapping(payload, "scope").get("scope_id"))
                key = _text(sink.get("sink_site"))
                if scope and key and sink.get("sink_class") == "memory_write":
                    bound = guard_bounds_destination(result)
                    if bound.bounds:
                        bounded_guards[scope, key, record.entity_id] = (cite(record, basis, BOUNDS_RULE), bound.reason)
        else:
            basis = Basis.VERIFIED_SEMANTIC
        mit = _graph_mitigation(record, kind, basis, dispositions=dispositions)
        if mit is not None:
            mitigation_candidates.append(mit)

    def syntax(record: EvidenceRecord, name: str, interaction: Interaction) -> _Candidate | None:
        if _is_non_first_party(record, dispositions):
            return None
        language = _text(record.payload.get("language"))
        if language is None:
            not_established.setdefault(
                ("syntax.call_language", "call language is missing; catalog interaction was not established"),
                []).append((_record_path(record) or "a file that is not recorded", record.entity_id))
            return None
        if not language_matches(language, rules.languages_for_callee(name)):
            return None
        return _syntax_candidate(record, name, interaction, dispositions=dispositions)

    def socket_calls(name: str, records: tuple[EvidenceRecord, ...]) -> tuple[EvidenceRecord, ...]:
        """The calls written like the socket function; the others are counted and not used."""
        nonlocal unproven_sockets
        written = view.call_arguments(records)
        kept = tuple(record for record in records if _is_socket_call(written.get(record.entity_id), name))
        socket_sites.update(_span_key(record) for record in kept)
        unproven_sockets += len(records) - len(kept)
        return kept

    def review_signal(record: EvidenceRecord) -> _Candidate | None:
        nonlocal unproven_signals
        found = _signal_candidate(record, rules, dispositions=dispositions)
        if (found is not None and record.payload.get("rule_id") == _C_FAMILY_SIGNAL_RULE
                and str(_mapping(record.payload, "detail").get("callee")).removeprefix("::") in SOCKET_CALL_ARGUMENTS
                and _span_key(record) not in socket_sites):
            unproven_signals += 1
            return None
        return found

    def rows(source: tuple[str, str], kind: str) -> Iterator[EvidenceRecord]:
        for batch in view.entity_batches(*source, kind, batch=limits.max_query_rows):
            yield from batch

    def take(records: Iterable[EvidenceRecord], reading: Any) -> tuple[int, int]:
        count = unlocated = 0
        for record in records:
            count += 1
            if record.span is None:
                unlocated += 1
                continue
            found = reading(record)
            if found is not None:
                candidates.append(found)
        return count, unlocated

    def close_input(row: InputLedgerRow, read: int, detail: str = "") -> None:
        ledger.append(views.with_count(row, read))
        gaps.extend(views.no_records_gap(ledger[-1], unit_id=unit_id, detail=detail))

    def unlocated_gap(scope: str, count: int) -> None:
        if count:
            gaps.append(producer_gap(
                GapCode.LOCATION_UNRESOLVED,
                f"{scope} returned {count} records without a source span; they were not used",
                unit_id=unit_id, scope_id=scope))

    opened = views.open_input(view, *GRAPH_INPUT, unit_id=unit_id)
    gaps.extend(opened.gaps)
    read = 0
    if opened.readable:
        read_any = True
        for kind in ("entry_point", "sink_site", "dataflow_path", "taint_flow"):
            count, unlocated = take(rows(GRAPH_INPUT, kind), lambda record, kind=kind: graph(record, kind))
            read += count
            unlocated_gap(f"graph.{kind}", unlocated)
        if unlocated_sources:
            gaps.append(producer_gap(
                GapCode.LOCATION_UNRESOLVED,
                f"{unlocated_sources} data flows name an input whose place in the code was not found; "
                "the input was not added",
                unit_id=unit_id, scope_id="graph.flow_source"))
        for kind in ("flow_summary", "guard_fact", "guard", "sanitizer", "validator"):
            for record in rows(GRAPH_INPUT, kind):
                read += 1
                graph_guard_only(record, kind)
    close_input(opened.row, read)

    opened = views.open_input(view, *SYNTAX_INPUT, unit_id=unit_id)
    gaps.extend(opened.gaps)
    read, eligible = 0, ""
    if opened.readable:
        read_any = True
        unlocated = 0
        callee_list = [name for name in sorted(set(rules.callee_names()))
                       if rules.interaction_for_callee(name) is not None]
        eligible = f" for {len(callee_list)} catalogued callee names"
        if len(callee_list) > limits.max_callee_queries:
            gaps.append(views.truncated_gap(CALLEE_QUERY_BOUND, limits.max_callee_queries, unit_id=unit_id,
                                            dropped=len(callee_list) - limits.max_callee_queries))
            callee_list = callee_list[:limits.max_callee_queries]
        for name in callee_list:
            interaction = rules.interaction_for_callee(name)
            assert interaction is not None
            languages = rules.languages_for_callee(name)
            is_socket = name in SOCKET_CALL_ARGUMENTS and set(languages) <= set(_C_FAMILY)
            for written in (name, f"::{name}") if is_socket else (name,):
                page = view.search_calls(written, languages=languages, limit=limits.max_query_rows)
                if page.truncated:
                    gaps.append(views.truncated_gap(f"syntax.call.{written}", limits.max_query_rows, unit_id=unit_id))
                records = socket_calls(name, page.records) if is_socket and page.records else page.records
                read += len(page.records) - len(records)
                count, missing = take(records,
                                      lambda record, name=name, interaction=Interaction(interaction):
                                      syntax(record, name, interaction))
                read += count
                unlocated += missing
        unlocated_gap("syntax.call", unlocated)
        if unproven_sockets:
            gaps.append(producer_gap(
                GapCode.PRODUCER_REPORTED_GAP,
                f"{unproven_sockets} calls share a name with a socket function but are not written like one; "
                "they were not counted as network use",
                unit_id=unit_id, scope_id="syntax.socket_call"))
    close_input(opened.row, read, eligible)

    opened = views.open_input(view, *SIGNAL_INPUT, unit_id=unit_id)
    gaps.extend(opened.gaps)
    read = 0
    if opened.readable:
        read_any = True
        read, unlocated = take(
            rows(SIGNAL_INPUT, "review_signal"),
            review_signal,
        )
        unlocated_gap("signal.review_signal", unlocated)
        if unproven_signals:
            gaps.append(producer_gap(
                GapCode.PRODUCER_REPORTED_GAP,
                f"{unproven_signals} outbound-request signals rest only on the name of a socket function; "
                "they were not counted as network use",
                unit_id=unit_id, scope_id="signal.socket_call"))
    close_input(opened.row, read)

    opened = views.open_input(view, *CLANGD_SYMBOLS_INPUT, unit_id=unit_id)
    gaps.extend(opened.gaps)
    read = 0
    if opened.readable:
        read_any = True
        read, unlocated = take(
            rows(CLANGD_SYMBOLS_INPUT, "symbol"),
            lambda record: _clangd_symbol_candidate(record, rules, dispositions=dispositions),
        )
        unlocated_gap("clangd.symbol", unlocated)
    close_input(opened.row, read)

    opened = views.open_input(view, *SVF_ALIAS_INPUT, unit_id=unit_id)
    gaps.extend(opened.gaps)
    read = 0
    if opened.readable:
        read_any = True
        for svf_kind in ("indirect_call_targets", "points_to_set"):
            unlocated = 0
            for record in rows(SVF_ALIAS_INPUT, svf_kind):
                read += 1
                if record.span is None:
                    unlocated += 1
                    continue
                candidates.extend(_svf_candidates(record, svf_kind, rules, dispositions=dispositions))
            unlocated_gap(f"svf.{svf_kind}", unlocated)
    close_input(opened.row, read)

    opened = views.open_input(view, *BINARY_FUNCTIONS_INPUT, unit_id=unit_id)
    gaps.extend(opened.gaps)
    read = 0
    if opened.readable:
        read_any = True
        for bin_kind in ("binary_call_site", "binary_function"):
            unlocated = 0
            for record in rows(BINARY_FUNCTIONS_INPUT, bin_kind):
                read += 1
                if record.span is None:
                    if bin_kind == "binary_call_site" and record.payload.get("line_match") == "unique":
                        unlocated += 1
                    continue
                found = _binary_candidate(record, bin_kind, rules, dispositions=dispositions)
                if found is not None:
                    candidates.append(found)
            unlocated_gap(f"binary.{bin_kind}", unlocated)
    close_input(opened.row, read)

    opened = views.open_input(view, *DECLARED_ENTRY_INPUT, unit_id=unit_id)
    gaps.extend(opened.gaps)
    read = 0
    if opened.readable:
        read_any = True
        definitions: dict[tuple[str, int], tuple[EvidenceRecord, list[Mapping[str, Any]]]] = {}
        for kind in ("entry_point", "symbol"):  # one function can have several nodes
            for batch in view.entity_batches(*DECLARED_ENTRY_INPUT, kind, batch=limits.max_query_rows,
                                             containing=_DECLARED_ENTRIES):
                for record in batch:
                    listed = _declared_entries(record)
                    if listed:
                        read += 1
                        key = (listed[0]["path"], listed[0]["line"])
                        if key not in definitions or (definitions[key][0].span is None and record.span is not None):
                            definitions[key] = record, listed
        declared = [found for record, listed in definitions.values() if record.span is not None
                    for found in _declared_candidates(record, listed, rules)]
        candidates.extend(declared)
        unlocated_gap("graph.declared_entry", sum(record.span is None for record, _ in definitions.values()))
        possible = sum(found.reference.rule == _DECLARED_POSSIBLE for found in declared)
        if possible:
            gaps.append(producer_gap(
                GapCode.PRODUCER_REPORTED_GAP,
                f"{possible} input functions named by the operator are marked as possible only; "
                "it is not certain that outside data arrives there",
                unit_id=unit_id, scope_id="graph.declared_entry.possible"))
    ledger.append(views.with_count(opened.row, read))
    if opened.readable and not read:
        gaps.append(producer_gap(
            GapCode.EMPTY_RESULT,
            "no function in the code graph is named by the operator as receiving outside data; "
            "handlers called only from a framework or generated code can be missing",
            unit_id=unit_id, scope_id="graph.declared_entry"))

    gaps.extend(_repeated_gaps(not_established, unit_id=unit_id))
    candidates = [_with_proof(item, rules) for item in _join_same_call(candidates)]
    for candidate in candidates:
        if candidate.interaction is Interaction.AUTH_VERIFY:
            mitigation_candidates.append(_auth_mitigation(candidate))

    groups: dict[bytes, list[_Candidate]] = {}
    for item in candidates:
        groups.setdefault(canonical(item.identity), []).append(item)
    interaction_facts = [_fact(group, limits) for group in groups.values()]
    if len(interaction_facts) > limits.max_entry_points:
        interaction_facts.sort(key=lambda fact: (BASIS_PRECEDENCE.index(fact.basis), canonical(fact.native_identity)))
        gaps.append(views.truncated_gap(ENTRY_POINT_BOUND, limits.max_entry_points, unit_id=unit_id,
                                        dropped=len(interaction_facts) - limits.max_entry_points))
        interaction_facts = interaction_facts[:limits.max_entry_points]
    interaction_facts = _with_build_presence(view, interaction_facts)

    mit_groups: dict[bytes, list[_MitigationCandidate]] = {}
    for item in mitigation_candidates:
        mit_groups.setdefault(canonical(list(item.native_identity)), []).append(item)
    mitigation_facts = [_mitigation_fact(group, limits) for group in mit_groups.values()]
    for candidate, path in receive_paths:
        result = _mapping(path.payload, "result")
        sink = _mapping(result, "sink")
        scope = _text(_mapping(path.payload, "scope").get("scope_id"))
        key = _text(sink.get("sink_site"))
        if not scope or not key or sink.get("sink_class") != "memory_write":
            continue
        for guard_id in sorted(_string_items(result.get("guards"))):
            witness = bounded_guards.get((scope, key, guard_id))
            if witness is None:
                continue
            guard, bound = witness
            mitigation_facts.append(Fact(
                FactKind.MITIGATION_HINT, [BOUNDS_RULE, path.entity_id, guard_id],
                "Destination upper bound on one received-data path", Basis.VERIFIED_SEMANTIC,
                (cite(path, Basis.VERIFIED_SEMANTIC, BOUNDS_RULE), guard), {
                    "source": "code_analysis", "mitigation_kind": BOUNDS_RULE,
                    "control_id": "V1.4.1", "failure_mode": "FM-BUFFER-WRITE",
                    "operation_ref": candidate.reference.ref, "path": candidate.path,
                    "summary": f"On the cited received-data path, the dominating check establishes {bound}.",
                }))
            break
    if len(mitigation_facts) > limits.max_declaration_records:
        mitigation_facts.sort(key=lambda fact: (BASIS_PRECEDENCE.index(fact.basis), canonical(fact.native_identity)))
        gaps.append(views.truncated_gap(MITIGATION_BOUND, limits.max_declaration_records, unit_id=unit_id,
                                        dropped=len(mitigation_facts) - limits.max_declaration_records))
        mitigation_facts = mitigation_facts[:limits.max_declaration_records]

    facts = [*interaction_facts, *mitigation_facts]
    facts.sort(key=lambda fact: canonical(fact.native_identity))
    if read_any and not facts:
        gaps.append(views.empty_gap(LANE, unit_id=unit_id))
    return LaneResult(tuple(facts), tuple(gaps), tuple(ledger))


extract_interactions = interactions
