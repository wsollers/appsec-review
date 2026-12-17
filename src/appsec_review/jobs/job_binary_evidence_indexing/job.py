"""Bounded retrieval indices over frozen binary decompilation publications.

The job's evidence is the accepted ``job_review_intake`` handoff, whose ``binary_evidence`` step
froze each configured binary's publication identity and manifest hash. The accepted
``job_target_catalog`` envelope supplies only the retrieval manifest that the binary shards are
composed onto. For every resolved binary it re-verifies the publication chain, detaches each decompiled function's pseudo-C into the run,
and builds one ``binary`` retrieval shard with:

* ``binary_function`` entities, located in ``@binary/<sha256>/<address>.c`` pseudo-C;
* ``binary_call_site`` entities, located only at a unique lexical pseudo-C call expression
  (ambiguous matches retain metadata but no source location);
* ``binary_import`` and ``binary_string`` entities, which are never located and so never cited;
* ``CALLS`` (call neighbourhood, import callers) and ``REFERENCES`` (string uses, thunks) edges.

Every table is bounded by central settings and every truncation, unavailable binary, managed-code
binary and unapplied debug-symbol file is a named coverage gap. Decompiled text, names and strings
are binary-derived data, never instructions.
"""

from __future__ import annotations

from contextlib import closing, nullcontext
from dataclasses import asdict, replace
import hashlib
import json
from pathlib import Path
import re
import sqlite3
from typing import Any, Mapping

from appsec_review.indexing.store import accepted_handoff
from appsec_review.interchange import bounded_gap_messages
from appsec_review.jobs.artifacts import (
    BINARY_EVIDENCE,
    BINARY_EVIDENCE_SUMMARY,
    BINARY_FUNCTIONS,
    BINARY_PSEUDO_C,
    BUILD_UNITS,
    CATALOG_DOCUMENTS,
    COMPONENTS,
    DECLARATION_SYMBOLS,
    REVIEW_INTAKE,
    SOURCE_FILES,
)
from appsec_review.jobs.cpp_index_scopes import artifact, checkpoint_identity
from appsec_review.jobs.job_binary_evidence_indexing.call_locations import (
    call_line as _line_of,
    extract_lexical_calls,
)
from appsec_review.jobs.job_binary_evidence_indexing.cfg import (
    FunctionIntervalIndex,
    build_function_cfg_summary,
    canonical_va,
    parse_pcode_target_va,
)
from appsec_review.retrieval import (
    EntityKind,
    EntityRecord,
    IndexBuilder,
    IndexIdentity,
    LogicalIdentity,
    RelationKind,
    RelationRecord,
    SourceLocation,
    index_fingerprint,
    write_manifest,
)
from appsec_review.retrieval.core import resolve_context_manifest
from appsec_review.retrieval.index import INDEX_SCHEMA, load_verified_manifest
from appsec_review.retrieval.source_resolution import binary_source_path, publish_binary_source
from appsec_review.runtime import Job, TargetAccess, Unit, UnitContext, UnitExecutor
from appsec_review.runtime.artifacts import resolve_artifact_inputs
from appsec_review.storage import file_sha256
from appsec_review.storage.shared import safe_path
from appsec_review.storage.validation import (
    current_validation,
    observed_digest,
    remember_digest,
    validation_scope,
)


JOB_ID = "job_binary_evidence_indexing"
PRODUCES = (
    BINARY_FUNCTIONS,
    BINARY_PSEUDO_C,
    BINARY_EVIDENCE_SUMMARY,
)
CONSUMES = (
    BINARY_EVIDENCE,
    REVIEW_INTAKE,
    CATALOG_DOCUMENTS,
    SOURCE_FILES,
    DECLARATION_SYMBOLS,
    COMPONENTS,
    BUILD_UNITS,
)
SCHEMA = "appsec-review/binary-evidence-index/1"
INTAKE_SCHEMA = "appsec-review/binary-evidence-intake/1"
NORMALIZER = "binary-evidence-normalizer/4"
MAPPING = "ghidra-pseudo-c-lines/3"
LEXICAL_CALL_AMBIGUITY = "lexical pseudo-C fallback without P-code or address call target"
TOPOLOGY = {"load": ("accepted_publications",), "index": ("binaries",), "acceptance": ("publish_handoff",)}
SETTINGS = ("max_functions_per_binary", "max_call_sites_per_binary", "max_imports_per_binary",
            "max_strings_per_binary", "max_string_xrefs", "max_entity_text_bytes", "max_string_chars")
MANAGED_TOOLS = {"CIL": "ILSpy (ilspycmd)", "JVM": "jadx or CFR", "Dalvik": "jadx"}
_ADDRESS = re.compile(r"0x[0-9a-f]{1,16}")
_SHA256 = re.compile(r"[0-9a-f]{64}")


def _run_validation_scope(root: Path):
    resolved = Path(root)
    if not resolved.is_dir() or current_validation(resolved) is not None:
        return nullcontext()
    return validation_scope(resolved)


def _target_snapshot(job: Any, fallback: str | None = None) -> str:
    if job.source_fingerprint and job.source_fingerprint != "none":
        return str(job.source_fingerprint)
    evidence_fp = getattr(job, "evidence_target_snapshot", None)
    if evidence_fp and evidence_fp != "none":
        return str(evidence_fp)
    if fallback and fallback != "none":
        return str(fallback)
    return str(job.source_fingerprint)


def _settings(unit: UnitContext) -> dict[str, int]:
    values = unit.job.config.settings
    limits = {name: values.get(name) for name in SETTINGS}
    if any(type(value) is not int or value < 1 for value in limits.values()):
        raise ValueError("binary evidence index settings must be positive integers")
    return limits


def _read_verified(run_root: Path, identity: Mapping[str, Any]) -> Mapping[str, Any]:
    raw_path = str(identity.get("path", ""))
    try:
        path = safe_path(run_root, raw_path)
    except ValueError as exc:
        raise ValueError("accepted upstream artifact is unavailable or outside the run") from exc
    if not path.is_file() or path.is_symlink():
        raise ValueError("accepted upstream artifact is unavailable or outside the run")
    if file_sha256(path) != identity.get("sha256"):
        raise ValueError("accepted upstream artifact hash changed")
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, Mapping):
        raise ValueError("accepted upstream artifact must be an object")
    return value


def accepted_binary_evidence(run_root: Path) -> tuple[Mapping[str, Any], str]:
    """The binary-evidence document the accepted intake froze, and the intake handoff hash."""
    run_root = Path(run_root)
    accepted = accepted_handoff(run_root, "job_review_intake")
    handoff = accepted.handoff if accepted is not None else None
    handoff_sha = accepted.sha256 if accepted is not None else ""
    for candidate in resolve_artifact_inputs(run_root, replace(BINARY_EVIDENCE, optional=True)):
        doc = candidate.read_json()
        if isinstance(doc, Mapping) and doc.get("schema") == INTAKE_SCHEMA and isinstance(doc.get("binaries"), list):
            return doc, handoff_sha or file_sha256(candidate.path)
    for candidate in resolve_artifact_inputs(run_root, replace(REVIEW_INTAKE, optional=True)):
        doc = candidate.read_json()
        if isinstance(doc, Mapping) and doc.get("schema") == "appsec-review/review-intake/1":
            reference = doc.get("binary_evidence")
            if isinstance(reference, Mapping) and reference.get("schema") == INTAKE_SCHEMA:
                if isinstance(reference.get("binaries"), list):
                    return reference, handoff_sha or file_sha256(candidate.path)
                if isinstance(reference.get("artifact"), Mapping):
                    verified = _read_verified(run_root, reference["artifact"])
                    if verified.get("schema") == INTAKE_SCHEMA and isinstance(verified.get("binaries"), list):
                        return verified, handoff_sha or file_sha256(candidate.path)
    if handoff is None:
        raise ValueError("accepted review intake handoff is unavailable")
    output = handoff.get("outputs", {}).get("publish_intake.publish_handoff", {})
    intake = _read_verified(run_root, output.get("artifact", {}))
    if intake.get("schema") != "appsec-review/review-intake/1":
        raise ValueError("accepted review intake uses an unsupported schema")
    reference = intake.get("binary_evidence")
    if not isinstance(reference, Mapping) or reference.get("schema") != INTAKE_SCHEMA:
        raise ValueError("accepted review intake has no binary-evidence record")
    document = _read_verified(run_root, reference.get("artifact", {}))
    if document.get("schema") != INTAKE_SCHEMA or not isinstance(document.get("binaries"), list):
        raise ValueError("binary-evidence record uses an unsupported schema")
    return document, handoff_sha or file_sha256(safe_path(run_root, str(output["artifact"]["path"])))


def verified_publication(document: Mapping[str, Any], entry: Mapping[str, Any]) -> tuple[Path, Mapping[str, Any]]:
    """Re-verify one frozen publication; it must be byte-identical to what intake recorded."""
    from appsec_review.binary_decompilation import store_root, verify_publication

    store = store_root(Path(str(document["data_dir"]))).resolve()
    relative = str(entry.get("publication", ""))
    root = (store / relative).resolve()
    if store not in root.parents or not root.is_dir() or root.is_symlink():
        raise ValueError(f"binary {entry.get('binary_id')}: publication is outside the store")
    manifest = verify_publication(root)
    if (file_sha256(root / "manifest.json") != entry.get("manifest_sha256")
            or manifest.get("identity") != entry.get("identity")
            or manifest.get("binary", {}).get("sha256") != entry.get("binary_sha256")):
        raise ValueError(f"binary {entry.get('binary_id')}: publication changed after intake froze it")
    return root, manifest


def managed_routing(manifest: Mapping[str, Any]) -> str | None:
    """Managed code is routed to its own decompiler; native pseudo-C of it is never evidence."""
    if not manifest.get("coverage", {}).get("managed_code"):
        return None
    program = manifest.get("program", {})
    language = str(program.get("language", ""))
    family = "CIL" if str(program.get("compiler") or "").lower() == "cli" else language.split(":", 1)[0]
    tool = MANAGED_TOOLS.get(family, "a managed-code decompiler")
    return (f"managed_code: {language or 'managed runtime'} needs {tool}; Ghidra pseudo-C of managed "
            "code is not indexed as evidence")


def _clip(text: str, limit: int) -> str:
    data = text.encode("utf-8")
    return text if len(data) <= limit else data[:limit].decode("utf-8", errors="ignore")


def _short(name: Any) -> str:
    return str(name or "").rsplit("::", 1)[-1]


class _Binary:
    """Builds the shard for one verified binary publication."""

    def __init__(self, unit: UnitContext, entry: Mapping[str, Any], root: Path, manifest: Mapping[str, Any],
                 limits: Mapping[str, int], builder: IndexBuilder):
        from appsec_review.binary_decompilation import load_table

        self.unit, self.entry, self.root, self.manifest, self.limits, self.builder = (
            unit, entry, root, manifest, limits, builder)
        self.snapshot = _target_snapshot(unit.job)
        self.sha = str(entry["binary_sha256"])
        self.tables = {name: load_table(root, name) for name in ("functions", "calls", "imports", "strings", "gaps")}
        self.tables["exports"] = load_table(root, "exports") if (root / "exports.jsonl").is_file() else []
        program_path = root / "program.json"
        self.program: Mapping[str, Any] = (
            json.loads(program_path.read_text(encoding="utf-8")) if program_path.is_file() else {}
        )
        extra_symbols: list[Mapping[str, Any]] = []
        for container in (self.program, self.manifest):
            if isinstance(container, Mapping):
                for key in ("symbol_intervals", "dwarf_functions", "debug_symbols"):
                    seq = container.get(key)
                    if isinstance(seq, list):
                        extra_symbols.extend(item for item in seq if isinstance(item, Mapping))
        self.va_index = FunctionIntervalIndex(
            self.tables["functions"],
            extra_symbol_rows=[*extra_symbols, *self.tables["exports"]],
        )
        self.gaps: list[str] = []
        self.counts = {key: 0 for key in ("functions", "located_functions", "call_sites", "located_call_sites",
                                          "imports", "strings", "relations")}
        self.functions: dict[str, str] = {}
        self.names: dict[str, str] = {}
        self.texts: dict[str, str] = {}
        self.locations: dict[str, SourceLocation] = {}
        self.function_pcode_ops: dict[str, list[Mapping[str, Any]]] = {}
        self.function_callees: dict[str, list[Any]] = {}
        self.function_names: dict[str, set[str]] = {}
        self.internal_thunks: dict[str, str] = {}
        self.imports: dict[tuple[str, str], str] = {}
        self.import_names: dict[str, set[tuple[str, str]]] = {}
        self.thunk_candidates: dict[str, set[tuple[str, str]]] = {}
        self.thunk_imports: dict[str, str] = {}
        self._caller_indirect_sites: dict[str, list[str]] = {}
        for call_row in self.tables["calls"]:
            raw_from = call_row.get("from_function")
            caller_va = self._resolve_caller_address(raw_from)
            site_va = canonical_va(call_row.get("call_site"))
            if caller_va is not None and site_va is not None and call_row.get("computed"):
                self._caller_indirect_sites.setdefault(caller_va, []).append(site_va)
        for fn_row in self.tables["functions"]:
            fn_addr = str(fn_row.get("address") or "")
            if not fn_addr or fn_row.get("is_thunk"):
                continue
            for nm in (fn_row.get("name"), fn_row.get("qualified_name"), _short(fn_row.get("qualified_name"))):
                if isinstance(nm, str) and nm:
                    self.function_names.setdefault(nm, set()).add(fn_addr)

    def _resolve_caller_address(self, raw_caller: Any) -> str | None:
        if isinstance(raw_caller, str):
            exact_fn, ambig = self.va_index.resolve(raw_caller)
            if exact_fn is not None and not ambig:
                return exact_fn
            if _ADDRESS.fullmatch(raw_caller):
                return raw_caller
        return None

    def _identity(self, kind: EntityKind, native: Mapping[str, Any]) -> str:
        return LogicalIdentity.derive(kind, self.snapshot, {"binary_sha256": self.sha, **native}).value

    def _common(self, address: str | None = None) -> dict[str, Any]:
        value = {"binary_id": self.entry["binary_id"], "binary_sha256": self.sha,
                 "publication_identity": self.entry["identity"], "provenance": "binary-derived"}
        if address is not None:
            value["function_address"] = address
        return value

    def _relation(
        self,
        kind: RelationKind,
        source: str,
        target: str,
        *,
        exact: bool = True,
        confidence: float = 1.0,
        ambiguity: str | None = None,
        **payload: Any,
    ) -> None:
        self.builder.add_relation(
            RelationRecord(
                kind, source, target, exact, confidence, ambiguity,
                {"producer": "ghidra", **payload},
            )
        )

    def publish(self) -> str:
        sha, _ = self.builder.build_or_reuse()
        with closing(sqlite3.connect(f"{self.builder.path.resolve().as_uri()}?mode=ro", uri=True)) as db:
            self.counts["relations"] = db.execute("SELECT COUNT(*) FROM relations").fetchone()[0]
        return sha

    def _bounded(self, name: str, rows: list[Mapping[str, Any]], limit: str) -> list[Mapping[str, Any]]:
        if len(rows) > self.limits[limit]:
            self.gaps.append(f"{name}_truncated: indexed {self.limits[limit]} of {len(rows)}")
            return rows[:self.limits[limit]]
        return rows

    def build(self, managed: str | None) -> None:
        if managed is not None:
            self.gaps.append(managed)
        for row in self.tables["gaps"]:
            if row.get("kind") != "managed_code":
                self.gaps.append(f"publication_gap: {row.get('kind')}"
                                 + (f" at {row['address']}" if row.get("address") else ""))
        self.gaps.extend(f"publication_coverage: {name}" for name, flag in (
            ("analysis_timed_out", self.manifest["coverage"].get("analysis_timed_out")),
            ("functions_not_exported", self.manifest["coverage"].get("functions_not_exported")),
            ("strings_not_exported", self.manifest["coverage"].get("strings_not_exported"))) if flag)
        self._imports()
        for row in self._bounded("functions", self.tables["functions"], "max_functions_per_binary"):
            self._function(row, located=managed is None)
        self._calls()
        self._strings()
        self.gaps = list(dict.fromkeys(self.gaps))

    def _imports(self) -> None:
        # Include omitted imports in ambiguity checks: a retained prefix cannot make a
        # bare name unique by hiding the same symbol from another library.
        for row in self.tables["imports"]:
            key = (str(row.get("library", "")), str(row.get("name", "")))
            aliases = {key[1], "::".join(key)}
            orig = row.get("original_name")
            if isinstance(orig, str) and orig:
                aliases.add(orig)
                aliases.add(f"{key[0]}::{orig}")
            for alias in aliases:
                self.import_names.setdefault(alias, set()).add(key)
            stub_addrs = list(row.get("thunks") or ())
            for stub_key in ("plt_address", "iat_address", "stub_address", "thunk"):
                if row.get(stub_key) is not None:
                    stub_addrs.append(row.get(stub_key))
            for thunk in stub_addrs:
                norm_thunk = canonical_va(thunk)
                if norm_thunk is not None:
                    self.thunk_candidates.setdefault(norm_thunk, set()).add(key)
        for fn_row in self.tables["functions"]:
            if not fn_row.get("is_thunk"):
                continue
            fn_addr = canonical_va(fn_row.get("address"))
            if fn_addr is None:
                continue
            if fn_row.get("thunk_target_external") and isinstance(fn_row.get("thunk_target"), str):
                if fn_addr not in self.thunk_candidates:
                    target_sym = str(fn_row["thunk_target"])
                    matched_keys = self.import_names.get(target_sym, set())
                    if matched_keys:
                        self.thunk_candidates[fn_addr] = set(matched_keys)
            elif not fn_row.get("thunk_target_external"):
                t_addr = canonical_va(fn_row.get("thunk_target_address"))
                if t_addr is not None and t_addr != fn_addr:
                    self.internal_thunks[fn_addr] = t_addr
        for row in self._bounded("imports", self.tables["imports"], "max_imports_per_binary"):
            name, library = str(row.get("name", "")), str(row.get("library", ""))
            identity = self._identity(EntityKind.BINARY_IMPORT, {"library": library, "name": name})
            thunks = [
                norm for item in (row.get("thunks") or ())
                if (norm := canonical_va(item)) is not None
            ]
            self.builder.add_entity(EntityRecord(
                LogicalIdentity.parse(identity), f"{self.sha}:{library}::{name}", name, f"{library} {name}",
                {**self._common(), "name": name, "library": library, "kind": row.get("kind"), "thunks": thunks}))
            self.imports[library, name] = identity
            self.counts["imports"] += 1
        for thunk, candidates in self.thunk_candidates.items():
            if len(candidates) == 1 and (identity := self.imports.get(next(iter(candidates)))) is not None:
                self.thunk_imports[thunk] = identity

    def _load_pcode_ops(self, address: str, row: Mapping[str, Any]) -> tuple[list[Mapping[str, Any]] | None, bool]:
        pcode_meta = row.get("pcode") if isinstance(row.get("pcode"), Mapping) else None
        if pcode_meta is not None:
            rel_path = str(pcode_meta.get("path") or "")
            pcode_file = self.root / rel_path
            if pcode_file.is_file():
                raw = pcode_file.read_bytes()
                if pcode_meta.get("sha256") and hashlib.sha256(raw).hexdigest() != pcode_meta.get("sha256"):
                    raise ValueError(f"binary {self.entry['binary_id']}: P-code {address} changed after verification")
                ops = [
                    item
                    for line in raw.decode("utf-8", errors="replace").splitlines()
                    if line.strip()
                    for item in (json.loads(line),)
                    if isinstance(item, Mapping)
                ]
                return ops, bool(pcode_meta.get("truncated"))
        inline_ops = row.get("pcode_ops")
        if isinstance(inline_ops, list):
            return [item for item in inline_ops if isinstance(item, Mapping)], bool(row.get("pcode_truncated"))
        return None, False

    def _function(self, row: Mapping[str, Any], *, located: bool) -> None:
        address = str(row["address"])
        identity = self._identity(EntityKind.BINARY_FUNCTION, {"address": address})
        self.functions[address] = identity
        name = str(row.get("qualified_name") or row.get("name") or address)
        self.names[address] = name
        pseudo_c = row.get("pseudo_c") if isinstance(row.get("pseudo_c"), Mapping) else None
        pcode_meta = row.get("pcode") if isinstance(row.get("pcode"), Mapping) else None
        pcode_ops, pcode_truncated = self._load_pcode_ops(address, row)
        if pcode_ops is not None:
            self.function_pcode_ops[address] = pcode_ops
        if isinstance(row.get("callees"), list):
            self.function_callees[address] = list(row["callees"])
        payload: dict[str, Any] = {
            **self._common(address), "name": name, "signature": row.get("signature"),
            "name_source": row.get("name_source"), "is_thunk": bool(row.get("is_thunk")),
            "thunk_target": row.get("thunk_target"), "is_export": bool(row.get("is_export")),
            "decompile_status": row.get("decompile_status"),
        }
        if isinstance(pcode_meta, Mapping):
            payload["pcode"] = {
                key: pcode_meta.get(key) for key in ("sha256", "bytes", "operations", "truncated")
            }
            if pcode_truncated and f"publication_gap: pcode_truncated at {address}" not in self.gaps:
                self.gaps.append(f"pcode_truncated: {address}")
        cfg_summary = build_function_cfg_summary(
            row,
            pcode_ops,
            pcode_truncated=pcode_truncated,
            extra_indirect_sites=self._caller_indirect_sites.get(address, ()),
        )
        if cfg_summary is not None:
            payload["cfg_summary"] = cfg_summary
        location, text = None, name
        if pseudo_c is not None:
            payload["pseudo_c"] = {key: pseudo_c.get(key) for key in ("sha256", "bytes", "lines", "truncated")}
            if pseudo_c.get("truncated"):
                self.gaps.append(f"pseudo_c_truncated: {address}")
        if pseudo_c is not None and located:
            data = (self.root / str(pseudo_c["path"])).read_bytes()
            if hashlib.sha256(data).hexdigest() != pseudo_c.get("sha256"):
                raise ValueError(f"binary {self.entry['binary_id']}: pseudo-C {address} changed after verification")
            decoded = data.decode("utf-8", errors="replace")
            backing = publish_binary_source(
                self.unit.job.run_root, target_snapshot=self.snapshot, binary_sha256=self.sha, address=address,
                publication_identity=str(self.entry["identity"]),
                manifest_sha256=str(self.entry["manifest_sha256"]), data=data,
                output_dir=_job_output_dir(self.unit.job, BINARY_PSEUDO_C))
            lines = decoded.split("\n")[:-1] or [""]
            location = SourceLocation(
                self.snapshot, binary_source_path(self.sha, address), str(pseudo_c["sha256"]), 0, len(data),
                1, len(lines), 1, len(lines[-1]) + 1, {"source_domain": "binary", "source_backing": backing},
                MAPPING, 1.0)
            self.texts[address] = decoded
            self.locations[address] = location
            text = _clip(f"{name}\n{decoded}", self.limits["max_entity_text_bytes"])
            self.counts["located_functions"] += 1
        self.builder.add_entity(EntityRecord(LogicalIdentity.parse(identity), f"{self.sha}@{address}", name,
                                             text, payload, location))
        self.counts["functions"] += 1
        thunk = self.thunk_imports.get(address)
        if thunk is not None:
            self._relation(RelationKind.REFERENCES, identity, thunk, role="import_thunk")

    def _resolve_callee(self, row: Mapping[str, Any]) -> tuple[str | None, str, bool]:
        raw_target = row.get("to") if row.get("to") is not None else (row.get("target_va") or row.get("callee_address"))
        target = canonical_va(raw_target) if raw_target is not None else None
        if target is None and isinstance(raw_target, str):
            target = raw_target
        known_thunk = isinstance(target, str) and target in self.thunk_candidates
        thunk = self.thunk_imports.get(target) if isinstance(target, str) else None
        if row.get("resolved_external") or row.get("external"):
            name = str(row.get("resolved_name") or row.get("import_symbol") or "")
            if "resolved_library" in row and row.get("resolved_library") is not None:
                lib = str(row["resolved_library"])
                bare = name.removeprefix(f"{lib}::") if name else name
                candidates = {(lib, name), (lib, bare)} & {
                    cand for alias in (name, bare, f"{lib}::{bare}") for cand in self.import_names.get(alias, set())
                }
                if not candidates:
                    candidates = {(lib, bare or name)}
            else:
                candidates = self.import_names.get(name, set())
            if known_thunk:
                if not name and ("resolved_library" not in row or row.get("resolved_library") is None):
                    return (thunk, "import_thunk", True) if thunk is not None else (None, "unresolved", False)
                matched_thunk = (
                    thunk
                    if thunk is not None and any(self.imports.get(key) == thunk for key in candidates)
                    else None
                )
                return (matched_thunk, "import_thunk", True) if matched_thunk is not None else (None, "unresolved", False)
            if len(candidates) == 1:
                resolved_imp = self.imports.get(next(iter(candidates)))
                if resolved_imp is not None:
                    return resolved_imp, "import_thunk", True
            return None, "unresolved", False

        if known_thunk:
            return (thunk, "import_thunk", True) if thunk is not None else (None, "unresolved", False)

        if isinstance(target, str) and target in self.internal_thunks:
            cur = target
            visited = {cur}
            for _ in range(8):
                nxt = self.internal_thunks.get(cur)
                if nxt is None or nxt in visited:
                    break
                visited.add(nxt)
                cur = nxt
            if cur in self.thunk_candidates:
                imp = self.thunk_imports.get(cur)
                return (imp, "import_thunk", True) if imp is not None else (None, "unresolved", False)
            if cur in self.functions:
                return self.functions[cur], "import_thunk", True

        if isinstance(target, str):
            if target in self.functions:
                return self.functions[target], "address", True
            resolved_fn, ambiguous = self.va_index.resolve(target)
            if resolved_fn is not None and not ambiguous:
                fn_id = self.functions.get(resolved_fn)
                if fn_id is not None:
                    return fn_id, "address", True
        return None, "unresolved", False

    def _callee(self, row: Mapping[str, Any]) -> str | None:
        callee, _resolution, _exact = self._resolve_callee(row)
        return callee

    def _merged_address_call_rows(self) -> tuple[list[Mapping[str, Any]], set[str]]:
        """Combine calls.jsonl with P-code CALL/CALLIND operations and inline callees."""
        merged: list[dict[str, Any]] = []
        by_caller_site: dict[tuple[str, str], dict[str, Any]] = {}
        callers_with_address_data: set[str] = set()

        for raw_row in self.tables["calls"]:
            raw_from = raw_row.get("from_function")
            caller = (
                str(raw_from)
                if raw_from in self.functions
                else self._resolve_caller_address(raw_from)
            )
            if caller not in self.functions:
                continue
            callers_with_address_data.add(caller)
            row_copy = {**raw_row, "from_function": caller}
            site = str(row_copy.get("call_site", ""))
            norm_site = canonical_va(site)
            if norm_site is not None:
                row_copy["call_site"] = norm_site
                by_caller_site.setdefault((caller, norm_site), row_copy)
            merged.append(row_copy)

        for caller in sorted(self.functions):
            for op in self.function_pcode_ops.get(caller, ()):
                mnemonic = str(op.get("mnemonic") or "").upper()
                if mnemonic not in {"CALL", "CALLIND"}:
                    continue
                callers_with_address_data.add(caller)
                site = canonical_va(op.get("address"))
                if site is None:
                    continue
                target_va = parse_pcode_target_va(op) if mnemonic == "CALL" else None
                callee_label = op.get("callee") if isinstance(op.get("callee"), str) else None
                existing = by_caller_site.get((caller, site))
                if existing is not None:
                    if (
                        existing.get("to") is None
                        and not existing.get("resolved_external")
                        and target_va is not None
                    ):
                        existing["to"] = target_va
                        existing["computed"] = False
                        existing.pop("unresolved", None)
                        if callee_label and not existing.get("to_name"):
                            existing["to_name"] = callee_label
                            existing["resolved_name"] = callee_label
                    continue
                is_ext = bool(callee_label and callee_label.startswith("<EXTERNAL>::"))
                synth: dict[str, Any] = {
                    "from_function": caller,
                    "call_site": site,
                    "to": target_va,
                    "to_name": callee_label,
                    "resolved_name": callee_label.removeprefix("<EXTERNAL>::") if is_ext and callee_label else callee_label,
                    "resolved_external": is_ext,
                    "kind": "call",
                    "computed": mnemonic == "CALLIND" or (target_va is None and not is_ext),
                }
                if is_ext:
                    synth["resolved_library"] = "<EXTERNAL>"
                by_caller_site[(caller, site)] = synth
                merged.append(synth)

            for idx, raw_callee in enumerate(self.function_callees.get(caller, ()), start=1):
                callers_with_address_data.add(caller)
                if isinstance(raw_callee, str):
                    target_va = canonical_va(raw_callee)
                    if target_va is None:
                        continue
                    caller_va = int(caller, 16) if _ADDRESS.fullmatch(caller) else 0
                    synth_site = f"0x{caller_va + idx:x}"
                    if (caller, synth_site) not in by_caller_site:
                        synth_row = {
                            "from_function": caller,
                            "call_site": synth_site,
                            "to": target_va,
                            "kind": "call",
                            "computed": False,
                        }
                        by_caller_site[(caller, synth_site)] = synth_row
                        merged.append(synth_row)
                elif isinstance(raw_callee, Mapping):
                    site = canonical_va(raw_callee.get("call_site") or raw_callee.get("site_va"))
                    target_va = canonical_va(raw_callee.get("target_va") or raw_callee.get("to") or raw_callee.get("address"))
                    if site is None:
                        caller_va = int(caller, 16) if _ADDRESS.fullmatch(caller) else 0
                        site = f"0x{caller_va + idx:x}"
                    if (caller, site) not in by_caller_site:
                        synth_row = {
                            **raw_callee,
                            "from_function": caller,
                            "call_site": site,
                            "to": target_va,
                            "kind": str(raw_callee.get("kind") or "call"),
                            "computed": bool(raw_callee.get("computed", False)),
                        }
                        by_caller_site[(caller, site)] = synth_row
                        merged.append(synth_row)

        return merged, callers_with_address_data

    def _resolve_lexical_callee(self, short_name: str, qualified_name: str) -> str | None:
        for candidate_name in (qualified_name, short_name):
            fn_addrs = self.function_names.get(candidate_name, set())
            imp_keys = self.import_names.get(candidate_name, set())
            total = len(fn_addrs) + len(imp_keys)
            if total == 1:
                if fn_addrs:
                    return self.functions.get(next(iter(fn_addrs)))
                imp_key = next(iter(imp_keys))
                return self.imports.get(imp_key)
        return None

    def _calls(self) -> None:
        rows, callers_with_address_data = self._merged_address_call_rows()
        bounded_rows = self._bounded("call_sites", rows, "max_call_sites_per_binary")
        for row in bounded_rows:
            caller, site = str(row["from_function"]), str(row.get("call_site", ""))
            if not _ADDRESS.fullmatch(site):
                self.gaps.append(f"call_site_unaddressed: {caller}")
                continue
            callee, resolution, exact = self._resolve_callee(row)
            raw_target = row.get("to") if row.get("to") is not None else row.get("target_va")
            resolved_fn_name = None
            if callee is not None and resolution == "address" and isinstance(raw_target, str):
                fn_entry, _ = self.va_index.resolve(raw_target)
                if fn_entry is not None:
                    resolved_fn_name = self.names.get(fn_entry)
            name = _short(row.get("resolved_name") or row.get("to_name") or resolved_fn_name)
            native: dict[str, Any] = {"call_site": site, "caller": caller, "to": row.get("to")}
            if row.get("resolved_external"):
                native.update(resolved_library=row.get("resolved_library"), resolved_name=row.get("resolved_name"))
            identity = self._identity(EntityKind.BINARY_CALL_SITE, native)
            location, ambiguous = None, False
            text = self.texts.get(caller)
            found = _line_of(text, name) if text is not None else None
            if found is not None:
                number, start, end, columns, ambiguous = found
                if not ambiguous:
                    base = self.locations[caller]
                    location = SourceLocation(self.snapshot, base.path, base.file_sha256, start, end, number, number,
                                              1, columns, base.producer_location, MAPPING, 0.9)
                    self.counts["located_call_sites"] += 1
            payload = {
                **self._common(caller), "call_site": site, "callee_name": name,
                "callee_address": row.get("to"),
                "resolved_library": row.get("resolved_library"), "resolved_name": row.get("resolved_name"),
                "external": bool(row.get("resolved_external")), "computed": bool(row.get("computed")),
                "call_kind": row.get("kind"),
                "resolution": resolution,
                "exact": bool(callee is not None and exact),
                "line_match": "ambiguous" if ambiguous else "unique" if location is not None else "unlocated",
            }
            self.builder.add_entity(EntityRecord(LogicalIdentity.parse(identity), f"{self.sha}@{site}",
                                                 f"{_short(self.names[caller])} -> {name}",
                                                 f"call {name}", payload, location))
            self.counts["call_sites"] += 1
            self._relation(RelationKind.CONTAINS, self.functions[caller], identity)
            if callee is not None:
                self._relation(RelationKind.CALLS, identity, callee, resolution=resolution)
                self._relation(RelationKind.CALLS, self.functions[caller], callee,
                               call_site=site, resolution=resolution)
            elif row.get("to") is None or row.get("computed") or row.get("resolved_external"):
                self.gaps.append(f"unresolved_call: {site}")

        # Stripped / P-code-absent lexical fallback: run ONLY for functions with zero
        # address/P-code call entries so address-resolved evidence is never contaminated.
        remaining_budget = self.limits["max_call_sites_per_binary"] - self.counts["call_sites"]
        if remaining_budget <= 0:
            return
        lexical_candidates: list[tuple[str, Any, str]] = []
        for caller in sorted(self.functions):
            if caller in callers_with_address_data:
                continue
            text = self.texts.get(caller)
            if not text:
                continue
            for lex_site in extract_lexical_calls(text):
                callee_id = self._resolve_lexical_callee(lex_site.callee, lex_site.qualified_callee)
                if callee_id is not None:
                    lexical_candidates.append((caller, lex_site, callee_id))

        if len(lexical_candidates) > remaining_budget:
            total_sites = self.counts["call_sites"] + len(lexical_candidates)
            self.gaps.append(
                f"call_sites_truncated: indexed {self.limits['max_call_sites_per_binary']} of {total_sites}"
            )
            lexical_candidates = lexical_candidates[:remaining_budget]

        for caller, lex_site, callee_id in lexical_candidates:
            synth_ref = f"{caller}:lexical:{lex_site.ordinal}"
            native = {
                "caller": caller,
                "lexical_ordinal": lex_site.ordinal,
                "callee": lex_site.qualified_callee,
            }
            identity = self._identity(EntityKind.BINARY_CALL_SITE, native)
            location = None
            if not lex_site.ambiguous_line and caller in self.locations:
                base = self.locations[caller]
                location = SourceLocation(
                    self.snapshot, base.path, base.file_sha256,
                    lex_site.start_byte, lex_site.end_byte,
                    lex_site.line, lex_site.line, 1, lex_site.end_column,
                    base.producer_location, MAPPING, 0.6,
                )
                self.counts["located_call_sites"] += 1
            payload = {
                **self._common(caller),
                "call_site": synth_ref,
                "callee_name": lex_site.callee,
                "callee_address": None,
                "resolved_library": None,
                "resolved_name": lex_site.qualified_callee,
                "external": callee_id.startswith(f"asr:{EntityKind.BINARY_IMPORT.value}:"),
                "computed": False,
                "call_kind": "lexical_call",
                "resolution": "lexical_fallback",
                "exact": False,
                "line_match": (
                    "ambiguous" if lex_site.ambiguous_line else "unique" if location is not None else "unlocated"
                ),
            }
            self.builder.add_entity(
                EntityRecord(
                    LogicalIdentity.parse(identity),
                    f"{self.sha}@{synth_ref}",
                    f"{_short(self.names[caller])} -> {lex_site.callee}",
                    f"call {lex_site.callee}",
                    payload,
                    location,
                )
            )
            self.counts["call_sites"] += 1
            self._relation(RelationKind.CONTAINS, self.functions[caller], identity)
            self._relation(
                RelationKind.CALLS, identity, callee_id,
                exact=False, confidence=0.6, ambiguity=LEXICAL_CALL_AMBIGUITY,
                resolution="lexical_fallback",
            )
            self._relation(
                RelationKind.CALLS, self.functions[caller], callee_id,
                exact=False, confidence=0.6, ambiguity=LEXICAL_CALL_AMBIGUITY,
                call_site=synth_ref, resolution="lexical_fallback",
            )

    def _strings(self) -> None:
        for row in self._bounded("strings", self.tables["strings"], "max_strings_per_binary"):
            address = str(row.get("address", ""))
            if not _ADDRESS.fullmatch(address):
                continue
            value = str(row.get("value", ""))[:self.limits["max_string_chars"]]
            truncated = bool(row.get("truncated")) or len(str(row.get("value", ""))) > len(value)
            if truncated:
                self.gaps.append(f"string_value_truncated: {address}")
            identity = self._identity(EntityKind.BINARY_STRING, {"address": address})
            xrefs = [item for item in row.get("xrefs") or () if isinstance(item, Mapping)]
            if len(xrefs) > self.limits["max_string_xrefs"] or row.get("xrefs_truncated"):
                self.gaps.append(f"string_xrefs_truncated: {address}")
                xrefs = xrefs[:self.limits["max_string_xrefs"]]
            self.builder.add_entity(EntityRecord(
                LogicalIdentity.parse(identity), f"{self.sha}@{address}", value[:256], value,
                {**self._common(), "address": address, "value": value, "length": row.get("length"),
                 "truncated": truncated,
                 "xrefs": [{"from": item.get("from"), "function": item.get("function")} for item in xrefs]}))
            self.counts["strings"] += 1
            for function in sorted({str(item.get("function")) for item in xrefs if item.get("function") in self.functions}):
                self._relation(RelationKind.REFERENCES, self.functions[function], identity, role="string_use")


def index_binary(unit: UnitContext, document: Mapping[str, Any], entry: Mapping[str, Any],
                 limits: Mapping[str, int]) -> dict[str, Any]:
    root, manifest = verified_publication(document, entry)
    snapshot = _target_snapshot(unit.job)
    shard = f"binary-{entry['binary_id']}"[:128]
    fingerprint = index_fingerprint(
        name="binary", target_snapshot=snapshot,
        producer_artifacts=[{"binary_sha256": entry["binary_sha256"], "publication_identity": entry["identity"],
                             "manifest_sha256": entry["manifest_sha256"]}],
        tool_identity={"tool": "ghidra", **{key: manifest.get("tool", {}).get(key)
                                            for key in ("tool_id", "image_id", "ghidra_version", "export_schema")}},
        parser_identity="binary-decompilation-publication/1", normalizer_identity=NORMALIZER,
        mapping_identity=json.dumps({"mapping": MAPPING, "limits": dict(sorted(limits.items()))}, sort_keys=True))
    path = _job_open_sqlite(
        unit.job,
        BINARY_FUNCTIONS,
        f"{fingerprint}-{hashlib.sha256(shard.encode()).hexdigest()[:16]}.sqlite",
    )
    builder = IndexBuilder(path, name="binary", fingerprint=fingerprint,
                           target_snapshot=snapshot, shard_id=shard)
    binary = _Binary(unit, entry, root, manifest, limits, builder)
    binary.build(managed_routing(manifest))
    status = "partial" if binary.gaps else "complete"
    builder.add_coverage(f"binary:{entry['binary_id']}"[:256], status,
                         "; ".join(bounded_gap_messages(binary.gaps, 10)) or None)
    sha = binary.publish()
    gaps = [f"{entry['binary_id']}: {gap}" for gap in binary.gaps]
    index = IndexIdentity("binary", INDEX_SCHEMA, sha, fingerprint,
                          path.relative_to(unit.job.run_root).as_posix(),
                          {"job": JOB_ID, "unit": unit.unit_id, "binary_id": str(entry["binary_id"])},
                          tuple(gaps), shard)
    return {"scope_id": str(entry["binary_id"]), "binary_id": entry["binary_id"],
            "binary_sha256": entry["binary_sha256"], "publication_identity": entry["identity"],
            "manifest_sha256": entry["manifest_sha256"], "managed_code": bool(manifest["coverage"].get("managed_code")),
            "index_identity": asdict(index), "counts": binary.counts, "gaps": gaps,
            "terminal_status": "COMPLETED_WITH_GAPS" if gaps else "SUCCEEDED"}



def _job_run_id(job_ctx: Any) -> str:
    return str(getattr(job_ctx, "run_id", None) or Path(job_ctx.run_root).name)


def _job_output_dir(job_ctx: Any, artifact_spec: Any, *, instance: str = "default") -> Path:
    if hasattr(job_ctx, "output_dir"):
        return job_ctx.output_dir(artifact_spec, instance=instance)
    inst = instance or "default"
    attempt_root = getattr(job_ctx, "attempt_root", None)
    if inst == "default" and isinstance(attempt_root, Path):
        base = attempt_root
    else:
        attempt_id = str(getattr(job_ctx, "attempt_id", None) or "attempt_0001")
        base = Path(job_ctx.run_root) / "jobs" / artifact_spec.job / inst / attempt_id
    out = base / "out" / artifact_spec.name
    out.mkdir(parents=True, exist_ok=True)
    return out


def _job_output_file(job_ctx: Any, artifact_spec: Any, filename: str, *, instance: str = "default") -> Path:
    if hasattr(job_ctx, "output_file"):
        return job_ctx.output_file(artifact_spec, filename, instance=instance)
    target = _job_output_dir(job_ctx, artifact_spec, instance=instance) / filename
    target.parent.mkdir(parents=True, exist_ok=True)
    return target


def _job_open_sqlite(job_ctx: Any, artifact_spec: Any, filename: str, *, instance: str = "default") -> Path:
    if hasattr(job_ctx, "open_sqlite_output"):
        return job_ctx.open_sqlite_output(artifact_spec, filename, instance=instance)
    return _job_output_file(job_ctx, artifact_spec, filename, instance=instance)


def _job_write_json(job_ctx: Any, artifact_spec: Any, filename: str, payload: Any, *, instance: str = "default") -> Path:
    if hasattr(job_ctx, "write_json"):
        return job_ctx.write_json(artifact_spec, filename, payload, instance=instance)
    from appsec_review.storage import atomic_json

    target = _job_output_file(job_ctx, artifact_spec, filename, instance=instance)
    atomic_json(target, payload)
    return target


def _job_write_bytes(job_ctx: Any, artifact_spec: Any, filename: str, payload: bytes, *, instance: str = "default") -> Path:
    if hasattr(job_ctx, "write_bytes"):
        return job_ctx.write_bytes(artifact_spec, filename, payload, instance=instance)
    from appsec_review.storage import atomic_bytes

    target = _job_output_file(job_ctx, artifact_spec, filename, instance=instance)
    atomic_bytes(target, payload)
    return target


def _job_record_gap(job_ctx: Any, gap: Mapping[str, Any], *, unit_id: str | None = None) -> None:
    if hasattr(job_ctx, "record_gap"):
        job_ctx.record_gap(gap, unit_id=unit_id)


def _publish_binary_indexes(
    unit: UnitContext,
    *,
    results: list[Mapping[str, Any]],
    unavailable: Mapping[str, str],
    gaps: list[str],
    empty_reason: str,
) -> dict[str, Any]:
    snapshot = _target_snapshot(unit.job)
    indexes = [
        IndexIdentity(**{**item["index_identity"], "gaps": tuple(item["index_identity"].get("gaps", ()))})
        for item in results
        if item.get("index_identity")
    ]
    if not indexes or unavailable:
        shard_id = "binary-coverage"
        fingerprint = index_fingerprint(
            name="binary",
            target_snapshot=snapshot,
            producer_artifacts=[{"unavailable": dict(sorted(unavailable.items())), "gaps": sorted(set(gaps))}],
            tool_identity={"job": JOB_ID, "coverage_only": True},
            parser_identity="coverage/1",
            normalizer_identity=NORMALIZER,
            mapping_identity="coverage/1",
        )
        cov_path = _job_open_sqlite(unit.job, BINARY_FUNCTIONS, f"{shard_id}-{fingerprint}.sqlite")
        builder = IndexBuilder(cov_path, name="binary", fingerprint=fingerprint,
                               target_snapshot=snapshot, shard_id=shard_id)
        if unavailable:
            for scope_id, reason in sorted(unavailable.items()):
                builder.add_coverage(f"binary:{scope_id}"[:256], "unavailable", reason)
        else:
            builder.add_coverage("binary", "unavailable", empty_reason)
        sha, _ = builder.build_or_reuse()
        remember_digest(unit.job.run_root, cov_path, sha)
        indexes.append(IndexIdentity(
            "binary", INDEX_SCHEMA, sha, fingerprint,
            cov_path.relative_to(unit.job.run_root).as_posix(),
            {"job": JOB_ID, "unit": unit.unit_id, "coverage_only": True},
            tuple(bounded_gap_messages(gaps, 1000)), shard_id,
        ))
    for item in results:
        idx_ident = item.get("index_identity")
        if isinstance(idx_ident, Mapping) and isinstance(idx_ident.get("relative_path"), str) and isinstance(idx_ident.get("sha256"), str):
            remember_digest(unit.job.run_root, Path(unit.job.run_root) / idx_ident["relative_path"], idx_ident["sha256"])
    manifest_path = _job_output_file(unit.job, BINARY_EVIDENCE_SUMMARY, "index-manifest.json")
    write_manifest(
        manifest_path,
        run_id=_job_run_id(unit.job),
        target_snapshot=snapshot,
        target_root=getattr(unit.job, "target_root", None) or getattr(unit.job, "repository_root", None) or Path(),
        indexes=indexes,
    )
    manifest_sha = observed_digest(unit.job.run_root, manifest_path)
    load_verified_manifest(unit.job.run_root, manifest_path, manifest_sha)
    return {
        "path": manifest_path.resolve().relative_to(Path(unit.job.run_root).resolve()).as_posix(),
        "sha256": manifest_sha,
        "size_bytes": manifest_path.stat().st_size,
    }


def load_accepted_binary_evidence(run_root: Path) -> Mapping[str, Any]:
    run_root = Path(run_root)
    accepted = accepted_handoff(run_root, JOB_ID)
    handoff = accepted.handoff if accepted is not None else None
    handoff_sha = accepted.sha256 if accepted is not None else ""
    for candidate in resolve_artifact_inputs(run_root, replace(BINARY_EVIDENCE_SUMMARY, optional=True)):
        if candidate.path.name == "index-manifest.json":
            continue
        document = candidate.read_json()
        if isinstance(document, Mapping) and document.get("schema") == SCHEMA:
            manifest = document.get("index_manifest")
            if isinstance(manifest, Mapping):
                manifest_path = safe_path(run_root, str(manifest["path"]))
                load_verified_manifest(run_root, manifest_path, str(manifest["sha256"]))
            return {**document, "handoff_sha256": handoff_sha or file_sha256(candidate.path)}
    if handoff is None:
        raise ValueError("binary-evidence index publication is unavailable")
    published = handoff.get("outputs", {}).get("acceptance.publish_handoff", {})
    summary_ref = published.get("artifact")
    manifest_ref = published.get("index_manifest")
    if not isinstance(summary_ref, Mapping) or not isinstance(manifest_ref, Mapping):
        raise ValueError("binary-evidence index publication is unavailable")
    document = _read_verified(run_root, summary_ref)
    if document.get("schema") != SCHEMA:
        raise ValueError("binary-evidence index schema is unsupported")
    manifest_path = safe_path(run_root, str(manifest_ref["path"]))
    load_verified_manifest(run_root, manifest_path, str(manifest_ref["sha256"]))
    return {**document, "index_manifest": manifest_ref, "handoff_sha256": handoff_sha or file_sha256(manifest_path)}


def _validate(context, _result) -> None:
    if tuple(context.config.steps) != tuple(TOPOLOGY):
        raise ValueError("binary evidence index topology does not match central configuration")
    for step, tasks in TOPOLOGY.items():
        if tuple(context.config.step(step).tasks) != tasks:
            raise ValueError(f"binary evidence index task configuration mismatch: {step}")


def build_job() -> Job:
    def load(unit: UnitContext) -> Mapping[str, Any]:
        with _run_validation_scope(unit.job.run_root):
            _settings(unit)
            document, handoff_sha = accepted_binary_evidence(unit.job.run_root)
            resolved = [item for item in document["binaries"] if item.get("status") == "resolved"]
            unavailable = {
                str(item["binary_id"]): f"binary_decompilation_unavailable: {item.get('reason', '')}"[:500]
                for item in document["binaries"]
                if item.get("status") != "resolved"
            }
            if not resolved and not unavailable:
                unit.job.events.write("BINARY_EVIDENCE_PUBLICATIONS_LOADED", resolved=0, unavailable=0)
                return {
                    "upstream": {"intake_handoff_sha256": handoff_sha},
                    "binaries": [],
                    "unavailable": {},
                    "terminal_status": "NOT_APPLICABLE",
                }
            for entry in resolved:
                if (
                    not _SHA256.fullmatch(str(entry.get("manifest_sha256")))
                    or not _SHA256.fullmatch(str(entry.get("identity")))
                ):
                    raise ValueError(f"binary {entry.get('binary_id')}: intake record has no publication identity")
                verified_publication(document, entry)
            unit.job.events.write(
                "BINARY_EVIDENCE_PUBLICATIONS_LOADED",
                resolved=len(resolved),
                unavailable=len(unavailable),
            )
            return {
                "upstream": {"intake_handoff_sha256": handoff_sha},
                "binaries": [
                    {key: entry[key] for key in ("binary_id", "binary_sha256", "identity", "manifest_sha256")}
                    for entry in resolved
                ],
                "unavailable": unavailable,
            }

    def index(unit: UnitContext) -> Mapping[str, Any]:
        with _run_validation_scope(unit.job.run_root):
            limits = _settings(unit)
            document, _ = accepted_binary_evidence(unit.job.run_root)
            planned = unit.output("load.accepted_publications")
            entries = {
                str(item["binary_id"]): item
                for item in document["binaries"]
                if item.get("status") == "resolved"
            }
            if sorted(entries) != sorted(str(item["binary_id"]) for item in planned["binaries"]):
                raise ValueError("frozen binary publications changed between load and index")
            if not entries and not planned["unavailable"]:
                return {"binaries": [], "gaps": [], "terminal_status": "NOT_APPLICABLE"}
            results = [index_binary(unit, document, entries[binary_id], limits) for binary_id in sorted(entries)]
            gaps = [gap for item in results for gap in item["gaps"]]
            gaps.extend(f"{binary_id}: {reason}" for binary_id, reason in sorted(planned["unavailable"].items()))
            status = "COMPLETED_WITH_GAPS" if gaps else "SUCCEEDED"
            return {"binaries": results, "gaps": gaps, "terminal_status": status}

    def publish(unit: UnitContext) -> Mapping[str, Any]:
        with _run_validation_scope(unit.job.run_root):
            loaded, indexed = unit.output("load.accepted_publications"), unit.output("index.binaries")
            manifest = _publish_binary_indexes(
                unit,
                results=indexed["binaries"],
                unavailable=loaded["unavailable"],
                gaps=indexed["gaps"],
                empty_reason="no binaries are configured for review",
            )
            counts = {
                key: sum(int(item["counts"][key]) for item in indexed["binaries"])
                for key in (
                    "functions",
                    "located_functions",
                    "call_sites",
                    "located_call_sites",
                    "imports",
                    "strings",
                    "relations",
                )
            }
            summary_doc = {
                "schema": SCHEMA,
                "upstream": loaded["upstream"],
                "counts": counts,
                "binaries": indexed["binaries"],
                "unavailable": loaded["unavailable"],
                "index_manifest": manifest,
                "gaps": indexed["gaps"],
            }
            summary_path = _job_write_json(
                unit.job, BINARY_EVIDENCE_SUMMARY, "binary-evidence-index-summary.json", summary_doc
            )
            summary_sha = observed_digest(unit.job.run_root, summary_path)
            summary_art = {
                "path": summary_path.resolve().relative_to(Path(unit.job.run_root).resolve()).as_posix(),
                "sha256": summary_sha,
                "size_bytes": summary_path.stat().st_size,
            }
            unit.job.events.write("BINARY_EVIDENCE_INDEX_COMPLETED", **counts, gap_count=len(indexed["gaps"]))
            return {
                "schema": SCHEMA,
                "artifact": summary_art,
                "index_manifest": manifest,
                "item_count": counts["functions"],
                "counts": counts,
                "gaps": indexed["gaps"],
                "terminal_status": indexed["terminal_status"],
            }

    units = (
        Unit("load.accepted_publications", load),
        Unit("index.binaries", index, ("load.accepted_publications",)),
        Unit("acceptance.publish_handoff", publish, ("load.accepted_publications", "index.binaries")),
    )
    executor = UnitExecutor(units)

    def execute(context: Any) -> Mapping[str, Any]:
        with _run_validation_scope(context.run_root):
            return executor.execute(context)

    def transform_result(_context: Any, result: Mapping[str, Any]) -> Mapping[str, Any]:
        pub = (result.get("outputs") or {}).get("acceptance.publish_handoff")
        if (
            isinstance(pub, Mapping)
            and pub.get("terminal_status") == "NOT_APPLICABLE"
            and result.get("status") == "SUCCEEDED"
        ):
            return {**result, "terminal_status": "NOT_APPLICABLE"}
        return result

    return Job(
        JOB_ID,
        "binary_evidence_indexing",
        execute,
        input_validators=(_validate,),
        schema_identity=SCHEMA,
        implementation_identity=None,
        units=units,
        result_transform=transform_result,
        produces=PRODUCES,
        strict_gaps=False,
        consumes=CONSUMES,
        target_access=TargetAccess.NONE,
    )
