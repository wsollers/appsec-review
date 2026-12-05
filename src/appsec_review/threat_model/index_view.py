"""The real ``EvidenceView``: bounded questions over the attempt's admitted index shards (T-107).

Design: docs/architecture/dfd-and-threat-model-generation.md sections 3, 3.1, 4.1 and 7. This is the
only threat-model module that touches run data. It never reads the target tree, never reads another
job's ``latest.json`` itself and never opens a shard that is not bound in an admitted handoff.

How a read is admitted
    Every handoff comes from ``indexing.store.accepted_handoff``, which is
    ``runtime.consume.accepted_upstream(..., required=False)`` plus ``verify_handoff``. Inside the
    runner's unit scope that resolves the claim's pin for a producer the job's contract declares, and
    an undeclared producer fails there. Every shard is opened with ``indexing.store.open_shard``,
    whose ``runtime.inputs.observe_shard`` records the read receipt and refuses a shard of an
    undeclared output kind, one not bound in the supplied handoff, or one whose bytes changed. The
    view repeats the binding and byte checks itself, so they also hold outside a runner scope (unit
    tests, operator tooling), where ``accepted_upstream`` falls back to the hash-verified pointer and
    ``observe_shard`` records nothing.

Which shards answer for an output kind
    The producer's own shards (``producer.job``) listed by the verified manifests its handoff names,
    owned by the output kind under ``runtime.datasets.shard_owner`` applied to the dataset contract
    pinned in the producing attempt's claim (``runtime.inputs.producer_contract``). No shard is
    matched by name. A shard of the producer that no declaration owns is an error, as it is at
    admission.

Shard layout relied on (``retrieval/index.py``): ``entities(identity, kind, native_id, name, text,
payload_json)`` (:279-282), ``locations(entity_id, path, file_sha256, start_byte, end_byte,
start_line, end_line, ...)`` (:283-292), ``relations(relation_id, kind, source_id, target_id, exact,
confidence, ambiguity, payload_json)`` (:293-297) and ``search_fts(identity UNINDEXED, name, path,
text)`` with the ``unicode61`` tokenizer (:302-304). The tree-sitter producer writes
``text = "<node type> <written name>"`` (``jobs/job_tree_sitter_ast/normalize.py:130-133``).

Records
    ``entity_id`` is ``entities.identity`` exactly as stored; a relation's is its stored
    ``relations.relation_id`` (already derived by the producer from the relation type, source id,
    target id, exactness and ambiguity, ``retrieval/model.py:223-227``). ``payload`` is the decoded
    ``payload_json``: JSON objects, arrays, strings, integers, booleans, ``null`` and finite numbers
    pass through; a non-finite number (``NaN``, ``Infinity``, an overflowing literal) becomes
    ``None``; a payload that is not a JSON object becomes ``{}``. A relation's payload is its stored
    payload with ``source_id`` and ``target_id`` set from the relation's columns (the columns win
    over equally named payload keys). ``span`` is built from the location row when it forms a valid
    ``SourceSpan`` and is otherwise ``None``; a relation has none. ``content_sha256`` is always
    ``None``: the shard schema stores no per-entity content digest.

Entity or relation
    ``entities(..., kind)`` looks ``kind`` up in each selected shard's entity table first; only when
    that shard holds no entity of the kind does it list the shard's relations of that type.

Cost
    Each query re-verifies the digest of every shard it opens. A caller that asks many questions
    (one ``search_calls`` per catalogued callee) should hold
    ``storage.validation.validation_scope(run_root)`` around them, which hashes an unchanged file
    once.

A view caches handoffs and shard ownership for its lifetime. Build one per unit handler; it is not
meant to be shared between threads.
"""
from __future__ import annotations

from contextlib import closing
from dataclasses import dataclass
import json
import math
from pathlib import Path
import re
import sqlite3
from types import MappingProxyType
from typing import Any, Iterable, Mapping

from appsec_review.indexing.inventory import compile_glob
from appsec_review.indexing.store import accepted_handoff, handoff_manifests, open_shard
from appsec_review.runtime.consume import UpstreamIntegrityError
from appsec_review.runtime.datasets import shard_owner
from appsec_review.runtime.inputs import input_file, producer_contract
from appsec_review.runtime.selection import resolved_job_is_enabled
from appsec_review.storage import file_sha256
from appsec_review.storage.shared import safe_path
from appsec_review.storage.validation import observed_digest, validation_scope
from appsec_review.threat_model.contract import EvidenceRecord, EvidenceRef, InputState, Publication, SourceSpan
from appsec_review.threat_model.view import InputStatus, Page

BASE_DECLARED_INPUTS: tuple[tuple[str, str], ...] = (
    ("job_target_catalog", "build_units"),
    ("job_target_catalog", "components"),
    ("job_target_catalog", "source_files"),
    ("job_artifact_indexing", "artifact_catalog"),
    ("job_artifact_indexing", "artifact_relationships"),
    ("job_language_build", "build_actions"),
    ("job_cpp_compiled_analysis", "cpp_build_graph"),
    ("job_code_graph_index", "code_graph_facts"),
    ("job_tree_sitter_ast", "tree_sitter_ast"),
    ("job_review_prioritization", "priority_items"),
    ("job_cpp_symbol_index", "clangd_symbols"),
    ("job_svf_alias_analysis", "svf_alias_sets"),
    ("job_binary_evidence_indexing", "binary_functions"),
)
DECLARATION_INPUTS: tuple[tuple[str, str], ...] = (
    ("job_target_catalog", "declaration_symbols"),
    ("job_target_catalog", "target_documents"),
    ("job_dependency_intelligence", "dependency_context"),
    ("job_dependency_intelligence", "native_spdx"),
    ("job_security_tagging", "tag_assignments"),
    ("job_ci_configuration_analysis", "ci_observations"),
    ("job_ci_configuration_analysis", "ci_findings"),
    ("job_evidence_collection", "static_tool_observations"),
    ("job_codeql_analysis", "codeql_observations"),
    ("job_clang_static_analysis", "clang_static_observations"),
    ("job_cpp_compiled_analysis", "infer_observations"),
    ("job_owasp_control_assessment", "owasp_workbench"),
    ("job_owasp_control_assessment", "owasp_control_gaps"),
)
DECLARED_INPUTS: tuple[tuple[str, str], ...] = BASE_DECLARED_INPUTS + DECLARATION_INPUTS
SYNTAX_INPUT = ("job_tree_sitter_ast", "tree_sitter_ast")
OWASP_INPUT = ("job_owasp_control_assessment", "owasp_workbench")
OWASP_SHARD_SCHEMA = "appsec-review/owasp-index-shard/1"

_SHA256 = re.compile(r"[0-9a-f]{64}")
_ASCII_TOKEN = re.compile(r"[A-Za-z0-9]")
_CONTROL = re.compile(r"[\x00-\x1f]")
_ENTITY_COLUMNS = ("e.identity, e.kind, e.name, e.payload_json, l.path, l.file_sha256, l.start_line, l.end_line, "
                   "l.start_byte, l.end_byte")
_ENTITIES = f"SELECT {_ENTITY_COLUMNS} FROM entities e LEFT JOIN locations l ON l.entity_id = e.identity"
_RELATIONS = "SELECT relation_id, kind, source_id, target_id, payload_json FROM relations"
_CALL = ("e.kind = 'ast_node' AND json_extract(e.payload_json, '$.syntax.category') = 'call_expression' "
         "AND json_extract(e.payload_json, '$.syntax.written_name') = ?")
_CALLS_FTS = (f"SELECT {_ENTITY_COLUMNS} FROM search_fts JOIN entities e ON e.identity = search_fts.identity "
              f"LEFT JOIN locations l ON l.entity_id = e.identity WHERE search_fts MATCH ? AND {_CALL} "
              "ORDER BY e.identity LIMIT ?")
_CALLS_SCAN = f"{_ENTITIES} WHERE {_CALL} ORDER BY e.identity LIMIT ?"


@dataclass(frozen=True, slots=True)
class _Producer:
    """One admitted handoff with the shards and artifacts its pinned dataset contract owns."""
    sha256: str
    coverage_disposition: str
    gap_count: int
    artifacts: Mapping[str, str]
    owned: Mapping[str, tuple[Mapping[str, Any], ...]]
    owned_artifacts: Mapping[str, tuple[Mapping[str, Any], ...]] = MappingProxyType({})


def _matches_owasp_shard(path: str) -> bool:
    if not path.startswith("data/indexes/owasp/") or not path.endswith(".json"):
        return False
    parts = path.split("/")
    return len(parts) >= 5 and parts[3] not in {"manifests", "receipts"} and parts[-1] != "manifest.json"


def _shard_id(shard: Mapping[str, Any]) -> str:
    return str(shard.get("shard_id", "default"))


def _clean(value: Any) -> Any:
    """Decoded JSON restricted to what the contract freezes; a non-finite number becomes ``None``."""
    if isinstance(value, dict):
        return {str(key): _clean(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_clean(item) for item in value]
    if isinstance(value, float) and not math.isfinite(value):
        return None
    return value


def _payload(text: Any) -> dict[str, Any]:
    value = _clean(json.loads(str(text), parse_constant=lambda _name: None))
    return value if isinstance(value, dict) else {}


def _span(row: sqlite3.Row) -> SourceSpan | None:
    if row["path"] is None or row["file_sha256"] is None or row["start_line"] is None or row["end_line"] is None:
        return None
    try:
        return SourceSpan(str(row["path"]), str(row["file_sha256"]), int(row["start_line"]), int(row["end_line"]),
                          None if row["start_byte"] is None else int(row["start_byte"]),
                          None if row["end_byte"] is None else int(row["end_byte"]))
    except ValueError:
        return None  # a location the contract cannot express is not a citable span


def _fts_phrase(name: str) -> str:
    return '{text} : "' + name.replace('"', '""') + '"'


class IndexEvidenceView:
    """``EvidenceView`` over the accepted shards of the declared inputs of one attempt.

    ``upstream_handoffs`` is the claim's admitted ``{producer: handoff sha256}`` mapping
    (``unit.job.upstream_handoffs``). When it is given, a producer it does not name is ``absent``
    without any lookup and a handoff whose digest differs from the pin is refused; when it is
    ``None`` the view takes whatever ``accepted_upstream`` admits (the pins of the active runner
    scope, or the verified pointer outside one). ``inputs`` bounds what may be asked at all.
    """

    def __init__(self, run_root: Path, upstream_handoffs: Mapping[str, str] | None = None, *,
                 inputs: Iterable[tuple[str, str]] = DECLARED_INPUTS,
                 resolved_config_sha256: str | None = None) -> None:
        self.run_root = Path(run_root).resolve()
        self._pins = None if upstream_handoffs is None else dict(upstream_handoffs)
        self._inputs = frozenset((str(producer), str(output_kind)) for producer, output_kind in inputs)
        self._producers: dict[str, _Producer | None] = {}
        self._control_rows_cache: tuple[str, list[Any]] | None = None
        self._disabled_jobs: frozenset[str] | None = None
        self._resolved_config_sha256 = resolved_config_sha256

    # -- admission -------------------------------------------------------------------------------

    def _declared(self, producer: str, output_kind: str) -> None:
        if (producer, output_kind) not in self._inputs:
            raise ValueError(f"undeclared threat-model input: {producer}/{output_kind}")

    def _producer(self, producer: str) -> _Producer | None:
        if producer in self._producers:
            return self._producers[producer]
        found: _Producer | None = None
        accepted = None if self._pins is not None and producer not in self._pins \
            else accepted_handoff(self.run_root, producer)
        if accepted is not None:
            if self._pins is not None and accepted.sha256 != self._pins[producer]:
                raise UpstreamIntegrityError(
                    f"accepted {producer} handoff is not the one this attempt admitted; "
                    "read it inside the attempt's runtime scope")
            handoff = accepted.handoff
            declarations = producer_contract(self.run_root, handoff)
            shards: dict[tuple[str, str, str], Mapping[str, Any]] = {}
            for manifest in handoff_manifests(self.run_root, handoff):
                for shard in manifest["document"]["indexes"]:
                    if shard.get("producer", {}).get("job") == producer:
                        shards[(str(shard["name"]), _shard_id(shard), str(shard["sha256"]))] = shard
            owned: dict[str, list[Mapping[str, Any]]] = {}
            for key in sorted(shards):
                owner = shard_owner(declarations, key[0], key[1])
                owned.setdefault(owner.output_kind, []).append(shards[key])
            dedup_artifacts: list[Mapping[str, Any]] = []
            seen_paths: set[str] = set()
            for item in sorted(handoff["artifacts"], key=lambda raw: str(raw["path"])):
                rel_path = str(item["path"])
                if rel_path not in seen_paths:
                    seen_paths.add(rel_path)
                    dedup_artifacts.append(MappingProxyType({"path": rel_path, "sha256": str(item["sha256"])}))
            owned_artifacts: dict[str, tuple[Mapping[str, Any], ...]] = {}
            for decl in declarations:
                if getattr(decl, "store", None) == "owasp":
                    matched = tuple(item for item in dedup_artifacts if _matches_owasp_shard(str(item["path"])))
                elif decl.artifacts:
                    patterns = tuple(compile_glob(pattern) for pattern in decl.artifacts)
                    matched = tuple(item for item in dedup_artifacts
                                    if any(rx.fullmatch(str(item["path"])) for rx in patterns))
                else:
                    matched = ()
                if matched:
                    owned_artifacts[decl.output_kind] = matched
            coverage = handoff["coverage"]
            found = _Producer(
                accepted.sha256, str(coverage["disposition"]), int(coverage["gap_count"]),
                MappingProxyType({str(item["path"]): str(item["sha256"]) for item in handoff["artifacts"]}),
                MappingProxyType({kind: tuple(items) for kind, items in owned.items()}),
                MappingProxyType(owned_artifacts))
        self._producers[producer] = found
        return found

    def _disabled(self, producer: str) -> bool:
        """Whether the attempt/run's resolved configuration disables ``producer`` (unknown is ``False``)."""
        if self._disabled_jobs is None:
            disabled = set()
            try:
                from appsec_review.graph.settings import _active_config_sha256
                from appsec_review.storage import file_sha256
                target_sha = _active_config_sha256(self.run_root, self._resolved_config_sha256)
                base_resolved = safe_path(self.run_root, "data/configuration/resolved.json")
                if isinstance(target_sha, str) and target_sha and (
                    not base_resolved.is_file() or file_sha256(base_resolved) != target_sha
                ):
                    from appsec_review.runtime.configuration import configuration_snapshot
                    document = configuration_snapshot(self.run_root, target_sha).document
                else:
                    document = json.loads(base_resolved.read_bytes())
                jobs = document["jobs"]
                for name, value in jobs.items():
                    try:
                        if isinstance(value, Mapping) and not resolved_job_is_enabled(str(name), value):
                            disabled.add(str(name))
                    except ValueError:
                        continue
            except (OSError, ValueError, KeyError, TypeError, AttributeError):
                disabled = set()
            self._disabled_jobs = frozenset(disabled)
        return producer in self._disabled_jobs

    def _open(self, found: _Producer, shard: Mapping[str, Any]) -> sqlite3.Connection:
        relative, digest = str(shard["relative_path"]), str(shard["sha256"])
        if found.artifacts.get(relative) != digest:
            raise UpstreamIntegrityError(f"index shard is not bound to its admitted handoff: {relative}")
        with validation_scope(self.run_root):
            path = safe_path(self.run_root, relative)
            if not path.is_file() or path.is_symlink() or observed_digest(self.run_root, path) != digest:
                raise UpstreamIntegrityError(f"index shard bytes changed after acceptance: {relative}")
            database = open_shard(self.run_root, shard)
        database.execute("PRAGMA query_only=ON")
        return database

    def _read_artifact_json(self, found: _Producer, producer: str, output_kind: str,
                            ref: Mapping[str, Any]) -> Any:
        relative, digest = str(ref["path"]), str(ref["sha256"])
        if found.artifacts.get(relative) != digest:
            raise UpstreamIntegrityError(f"artifact is not bound to its admitted handoff: {relative}")
        with validation_scope(self.run_root):
            raw_path = safe_path(self.run_root, relative)
            if not raw_path.is_file() or raw_path.is_symlink() \
                    or observed_digest(self.run_root, raw_path) != digest:
                raise UpstreamIntegrityError(f"artifact bytes changed after acceptance: {relative}")
            opened = input_file(self.run_root, producer, output_kind, ref)
            expected = str(opened.identity["sha256"])
            actual = file_sha256(opened.path) if opened.replaced else observed_digest(self.run_root, opened.path)
            if not opened.path.is_file() or opened.path.is_symlink() or actual != expected:
                raise UpstreamIntegrityError(f"artifact bytes changed after acceptance: {relative}")
            try:
                text = opened.path.read_text(encoding="utf-8")
                return _clean(json.loads(text, parse_constant=lambda _name: None))
            except (OSError, UnicodeError, json.JSONDecodeError) as exc:
                raise UpstreamIntegrityError(f"malformed JSON artifact {relative}: {exc}") from exc

    # -- EvidenceView ----------------------------------------------------------------------------

    def input_status(self, producer: str, output_kind: str) -> InputStatus:
        """State of one declared input.

        ``absent``: the attempt admitted no handoff of the producer. ``disabled``: no handoff, or a
        handoff that published no shard or owned artifact of the output kind, and the run's frozen
        ``data/configuration/resolved.json`` sets the producer's ``settings.enabled`` to false (the
        rule of ``runtime.selection.resolved_job_is_enabled``); when that file is missing or
        unreadable the answer is ``absent``/``empty``, never a guess. ``empty``: handoff admitted,
        no shard or artifact owned by the output kind. ``partial``: the handoff's
        ``coverage.disposition`` is not ``complete`` or its ``coverage.gap_count`` (the count joined
        from its outcomes) is not zero. ``not_registered`` is never returned: a handler cannot tell
        an unregistered producer from an unsupplied one without the job registry.
        """
        self._declared(producer, output_kind)
        found = self._producer(producer)
        if found is None:
            return InputStatus(InputState.DISABLED if self._disabled(producer) else InputState.ABSENT)
        if not (found.owned.get(output_kind) or found.owned_artifacts.get(output_kind)):
            state = InputState.DISABLED if self._disabled(producer) else InputState.EMPTY
        elif found.coverage_disposition != "complete" or found.gap_count:
            state = InputState.PARTIAL
        else:
            state = InputState.READ
        return InputStatus(state, found.sha256, found.coverage_disposition, found.gap_count)

    def entities(self, producer: str, output_kind: str, kind: str, *, limit: int) -> Page:
        """Entities (or, failing those, relations) of ``kind`` in ``(entity_id, shard sha256)`` order."""
        self._declared(producer, output_kind)
        bound = self._limit(limit)
        if not isinstance(kind, str) or not kind:
            return Page()
        found = self._producer(producer)
        records: list[EvidenceRecord] = []
        for shard in () if found is None else found.owned.get(output_kind, ()):
            publication = self._publication(producer, output_kind, shard)
            with closing(self._open(found, shard)) as database:
                rows = database.execute(f"{_ENTITIES} WHERE e.kind = ? ORDER BY e.identity LIMIT ?",
                                        (kind, bound + 1)).fetchall()
                if rows:
                    records.extend(self._entity(row, publication) for row in rows)
                    continue
                records.extend(self._relation(row, publication) for row in database.execute(
                    f"{_RELATIONS} WHERE kind = ? ORDER BY relation_id LIMIT ?", (kind, bound + 1)))
        return self._page(records, bound)

    def search_calls(self, name: str, *, limit: int, languages: tuple[str, ...] | None = None) -> Page:
        """Tree-sitter ``call_expression`` nodes whose ``syntax.written_name`` is exactly ``name``.

        ``name`` is data: it is only ever a bound SQL parameter or a quoted FTS5 phrase. A name with
        an ASCII letter or digit and no control character is found through ``search_fts`` (the
        phrase is a superset filter) and then matched exactly with ``json_extract``; any other name
        is matched by ``json_extract`` alone. Every returned record is checked again on its decoded
        payload, so a non-exact match is never returned. Language exclusions apply before the
        query bound; missing/mistyped languages remain visible for the lane's diagnostic gap.
        """
        bound = self._limit(limit)
        if not isinstance(name, str) or not name:
            return Page()
        found = self._producer(SYNTAX_INPUT[0]) if SYNTAX_INPUT in self._inputs else None
        indexed = bool(_ASCII_TOKEN.search(name)) and not _CONTROL.search(name)
        records: list[EvidenceRecord] = []
        overflow = False
        for shard in () if found is None else found.owned.get(SYNTAX_INPUT[1], ()):
            publication = self._publication(*SYNTAX_INPUT, shard)
            with closing(self._open(found, shard)) as database:
                sql = _CALLS_FTS if indexed else _CALLS_SCAN
                parameters: list[Any] = [_fts_phrase(name), name] if indexed else [name]
                if languages is not None:
                    allowed = tuple(sorted(set(languages)))
                    language_filter = (
                        " AND (coalesce(json_type(e.payload_json, '$.language'), 'null') != 'text'"
                        " OR trim(json_extract(e.payload_json, '$.language')) = ''"
                        " OR json_extract(e.payload_json, '$.language') IN ("
                        + ",".join("?" for _ in allowed) + "))")
                    sql = sql.replace(" ORDER BY", language_filter + " ORDER BY")
                    parameters.extend(allowed)
                rows = database.execute(sql, (*parameters, bound + 1)).fetchall()
            overflow = overflow or len(rows) > bound
            for row in rows:
                record = self._entity(row, publication)
                syntax = record.payload.get("syntax")
                if isinstance(syntax, Mapping) and syntax.get("category") == "call_expression" \
                        and syntax.get("written_name") == name:
                    records.append(record)
        page = self._page(records, bound)
        return Page(page.records, page.truncated or overflow)

    def owasp_records(self, family: str, *, limit: int) -> Page:
        """Records from ``job_owasp_control_assessment/owasp_workbench`` shards of ``family``."""
        self._declared(*OWASP_INPUT)
        bound = self._limit(limit)
        if not isinstance(family, str) or not family:
            return Page()
        found = self._producer(OWASP_INPUT[0])
        if found is None:
            return Page()
        prefix = f"data/indexes/owasp/{family}/"
        refs = [ref for ref in found.owned_artifacts.get(OWASP_INPUT[1], ())
                if str(ref["path"]).startswith(prefix) and str(ref["path"]).endswith(".json")]
        records: list[EvidenceRecord] = []
        for ref in refs:
            doc = self._read_artifact_json(found, *OWASP_INPUT, ref)
            raw_records = doc.get("records") if isinstance(doc, Mapping) else None
            if not isinstance(doc, Mapping) or doc.get("schema") != OWASP_SHARD_SCHEMA \
                    or doc.get("family") != family or (raw_records is not None and not isinstance(raw_records, list)):
                raise UpstreamIntegrityError(
                    f"malformed OWASP index shard {ref['path']}: expected {OWASP_SHARD_SCHEMA} family={family}")
            publication = Publication(OWASP_INPUT[0], OWASP_INPUT[1], "owasp", family, str(ref["sha256"]))
            for idx, item in enumerate(raw_records or ()):
                if not isinstance(item, Mapping):
                    continue
                rec_name = str(
                    item.get("id") or item.get("control_id") or item.get("work_item_id")
                    or item.get("row_id") or item.get("package_id") or item.get("component_id")
                    or item.get("control_identity") or f"{ref['path']}#{idx}"
                )
                records.append(EvidenceRecord(
                    entity_id=str(ref["path"]),
                    entity_kind=f"owasp_{family}",
                    name=rec_name,
                    payload=item,
                    publication=publication,
                    artifact_pointer=f"/records/{idx}",
                ))
        ordered = sorted(records, key=lambda item: (item.entity_id, item.name, item.publication.sha256))
        return Page(tuple(ordered[:bound]), len(ordered) > bound)

    def artifacts(self, producer: str, output_kind: str, *, limit: int) -> Page:
        """Artifact-level JSON records owned by ``(producer, output_kind)`` in ``entity_id`` order."""
        self._declared(producer, output_kind)
        bound = self._limit(limit)
        found = self._producer(producer)
        if found is None:
            return Page()
        records: list[EvidenceRecord] = []
        for ref in found.owned_artifacts.get(output_kind, ()):
            decoded = self._read_artifact_json(found, producer, output_kind, ref)
            if isinstance(decoded, Mapping):
                payload: dict[str, Any] = dict(decoded)
            elif isinstance(decoded, list):
                payload = {"items": decoded}
            else:
                payload = {"value": decoded}
            rel_path = str(ref["path"])
            records.append(EvidenceRecord(
                entity_id=rel_path,
                entity_kind=output_kind,
                name=Path(rel_path).name,
                payload=payload,
                publication=Publication(producer, output_kind, None, None, str(ref["sha256"])),
            ))
        return self._page(records, bound)

    # -- citation resolver -----------------------------------------------------------------------

    def _control_pointer_resolves(self, found: _Producer, ref: EvidenceRef) -> bool:
        if (ref.publication.job, ref.publication.output_kind) != OWASP_INPUT or OWASP_INPUT not in self._inputs:
            return False
        suffix = "obligation/subject" if ref.rule == "owasp.recognized_route" else "final_outcome"
        pointer = re.fullmatch(rf"/records/([0-9]{{1,9}})/obligations/([0-9]{{1,9}})/{suffix}", ref.locator or "")
        if not pointer or ref.entity_kind != "owasp_control-result":
            return False
        if self._control_rows_cache is None or self._control_rows_cache[0] != ref.publication.sha256:
            artifact = next((a for a in found.owned_artifacts.get(OWASP_INPUT[1], ())
                             if a["path"] == ref.entity_id and a["sha256"] == ref.publication.sha256), None)
            if artifact is None:
                return False
            doc = self._read_artifact_json(found, *OWASP_INPUT, artifact)
            if (not isinstance(doc, Mapping) or doc.get("schema") != OWASP_SHARD_SCHEMA
                    or doc.get("family") != "control-result" or not isinstance(doc.get("records"), list)):
                return False
            self._control_rows_cache = ref.publication.sha256, doc["records"]
        rows = self._control_rows_cache[1]
        row_no, item_no = map(int, pointer.groups())
        if row_no >= len(rows) or not isinstance(rows[row_no], Mapping):
            return False
        obligations = rows[row_no].get("obligations")
        if not isinstance(obligations, list) or item_no >= len(obligations):
            return False
        item = obligations[item_no]
        if not isinstance(item, Mapping):
            return False
        if suffix == "final_outcome":
            return item.get("final_outcome") == "satisfied" and item.get("disposition") == "independently_assessed"
        return isinstance(item.get("obligation"), Mapping) and isinstance(item["obligation"].get("subject"), Mapping)

    def resolves(self, ref: EvidenceRef) -> bool:
        """Whether a citation still points at admitted evidence. A bad reference is ``False``.

        ``index_entity``: the publication names a declared input, its shard is one this view admitted
        for that output kind with the same index, shard id and SHA-256, the entity (or relation)
        with that identity exists there with the same kind, the reference's locator (when it has
        one) equals the locator of the entity's location, and the reference carries no content
        digest (the shards store none to compare). ``run_artifact``: ``entity_id`` is a run-relative
        path bound, with ``publication.sha256``, in the admitted handoff of the declared producer
        ``publication.job``. Reviewed HTTP operation citations also resolve their JSON pointer
        inside the hash-verified control-result shard. An integrity failure of admitted
        material (a changed shard or handoff) is not a bad reference and raises.
        """
        if not isinstance(ref, EvidenceRef) or not isinstance(ref.publication, Publication) \
                or not isinstance(ref.entity_id, str) or not isinstance(ref.entity_kind, str):
            return False
        publication = ref.publication
        if not isinstance(publication.sha256, str) or not _SHA256.fullmatch(publication.sha256):
            return False
        if ref.kind == "run_artifact":
            if publication.job not in {producer for producer, _ in self._inputs}:
                return False
            found = self._producer(publication.job)
            if found is None or found.artifacts.get(ref.entity_id) != publication.sha256:
                return False
            if ref.rule in {"owasp.recognized_route", "owasp.reviewed_permission"}:
                return self._control_pointer_resolves(found, ref)
            return True
        if ref.kind != "index_entity" or (publication.job, publication.output_kind) not in self._inputs \
                or ref.content_sha256 is not None or (ref.locator is not None and not isinstance(ref.locator, str)):
            return False
        found = self._producer(publication.job)
        shard = None if found is None else next(
            (item for item in found.owned.get(publication.output_kind, ())
             if str(item["sha256"]) == publication.sha256 and str(item["name"]) == publication.index
             and _shard_id(item) == publication.shard_id), None)
        if found is None or shard is None:
            return False
        with closing(self._open(found, shard)) as database:
            row = database.execute(f"{_ENTITIES} WHERE e.identity = ?", (ref.entity_id,)).fetchone()
            if row is not None:
                span = _span(row)
                return row["kind"] == ref.entity_kind and (
                    ref.locator is None or (span is not None and span.locator == ref.locator))
            relation = database.execute(f"{_RELATIONS} WHERE relation_id = ?", (ref.entity_id,)).fetchone()
        return relation is not None and relation["kind"] == ref.entity_kind and ref.locator is None

    # -- records ---------------------------------------------------------------------------------

    @staticmethod
    def _limit(limit: int) -> int:
        if type(limit) is not int or limit < 1:
            raise ValueError("query limit must be a positive integer")
        return limit

    @staticmethod
    def _publication(producer: str, output_kind: str, shard: Mapping[str, Any]) -> Publication:
        return Publication(producer, output_kind, str(shard["name"]), _shard_id(shard), str(shard["sha256"]))

    @staticmethod
    def _entity(row: sqlite3.Row, publication: Publication) -> EvidenceRecord:
        return EvidenceRecord(str(row["identity"]), str(row["kind"]), str(row["name"]), _payload(row["payload_json"]),
                              publication, _span(row), None)

    @staticmethod
    def _relation(row: sqlite3.Row, publication: Publication) -> EvidenceRecord:
        source, target = str(row["source_id"]), str(row["target_id"])
        return EvidenceRecord(str(row["relation_id"]), str(row["kind"]), f"{source} -> {target}",
                              {**_payload(row["payload_json"]), "source_id": source, "target_id": target},
                              publication, None, None)

    @staticmethod
    def _page(records: list[EvidenceRecord], bound: int) -> Page:
        ordered = sorted(records, key=lambda item: (item.entity_id, item.publication.sha256))
        return Page(tuple(ordered[:bound]), len(ordered) > bound)
