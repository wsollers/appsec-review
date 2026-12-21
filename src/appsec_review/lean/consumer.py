"""Deterministic, non-halting downstream join helpers for Lean 4 formalization and finding verification."""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
import re
from types import MappingProxyType
from typing import Any

from appsec_review.jobs.artifacts import (
    LEAN_FINDING_RESULTS,
    LEAN_FINDING_VERIFICATION_SUMMARY,
    LEAN_FINDING_WITNESSES,
    LEAN_FORMALIZATION_SUMMARY,
)
from appsec_review.jobs.bound_artifacts import artifact_ref, read_bound_json, resolve_bound
from appsec_review.lean.contracts import (
    LEAN_COUNTEREXAMPLE_WITNESS_SCHEMA,
    LEAN_FINDING_RESULT_SCHEMA,
    LEAN_FINDING_VERIFICATION_JOB,
    LEAN_FINDING_VERIFICATION_SUMMARY_SCHEMA,
    LEAN_FORMALIZATION_JOB,
    LEAN_FORMALIZATION_SUMMARY_SCHEMA,
)
from appsec_review.runtime.artifacts import (
    completed_instances,
    iter_instance_gaps,
    resolve_artifact_inputs,
)

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_RUN_PATH_RE = re.compile(r"^(?!.*(^|/)[.][.]?(/|$))[A-Za-z0-9_.-]+(/[A-Za-z0-9_.-]+)*$")


def _is_valid_artifact_ref(value: Any) -> bool:
    if not isinstance(value, Mapping):
        return False
    path = value.get("path")
    sha = value.get("sha256")
    return (
        isinstance(path, str)
        and 0 < len(path) <= 512
        and _RUN_PATH_RE.fullmatch(path) is not None
        and isinstance(sha, str)
        and _SHA256_RE.fullmatch(sha) is not None
    )


def _freeze(value: Any) -> Any:
    if isinstance(value, Mapping):
        return MappingProxyType({str(k): _freeze(v) for k, v in value.items()})
    if isinstance(value, list):
        return tuple(_freeze(v) for v in value)
    if isinstance(value, tuple):
        return tuple(_freeze(v) for v in value)
    return value


def _thaw_dict(value: Mapping[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in value.items():
        if isinstance(v, Mapping):
            out[str(k)] = _thaw_dict(v)
        elif isinstance(v, tuple):
            out[str(k)] = [_thaw_dict(item) if isinstance(item, Mapping) else item for item in v]
        else:
            out[str(k)] = v
    return out


@dataclass(frozen=True, slots=True)
class LeanVerifiedItem:
    """One hash-verified Lean finding verification result and optional counterexample witness."""

    claim_id: str
    finding_package_id: str | None
    finding_package_sha256: str | None
    verdict: str
    proof_strength: str
    correspondence_status: str
    result: Mapping[str, Any]
    result_ref: Mapping[str, str]
    witness: Mapping[str, Any] | None = None
    witness_ref: Mapping[str, str] | None = None

    def as_dict(self) -> dict[str, Any]:
        payload = _thaw_dict(self.result)
        payload["result_ref"] = dict(self.result_ref)
        if self.witness is not None:
            payload["witness"] = _thaw_dict(self.witness)
        if self.witness_ref is not None:
            payload["witness_ref"] = dict(self.witness_ref)
        return payload


@dataclass(frozen=True, slots=True)
class LeanVerificationView:
    """Immutable downstream join view over ``job_lean_formalization`` and ``job_lean_finding_verification``."""

    available: bool
    formalization_terminal_status: str | None
    verification_terminal_status: str | None
    formalization_status: str
    verification_status: str
    formalization_summary: Mapping[str, Any] | None
    formalization_summary_ref: Mapping[str, str] | None
    verification_summary: Mapping[str, Any] | None
    verification_summary_ref: Mapping[str, str] | None
    items: tuple[LeanVerifiedItem, ...]
    by_finding_package_id: Mapping[str, LeanVerifiedItem]
    by_claim_id: Mapping[str, LeanVerifiedItem]
    results_by_finding_package_id: Mapping[str, Mapping[str, Any]]
    results_by_claim_id: Mapping[str, Mapping[str, Any]]
    witnesses_by_finding_package_id: Mapping[str, Mapping[str, Any]]
    witnesses_by_claim_id: Mapping[str, Mapping[str, Any]]
    bindings: tuple[dict[str, str], ...]
    gaps: tuple[str, ...]

    def match_finding(
        self,
        *,
        finding_package_id: str | None = None,
        finding_package_sha256: str | None = None,
        claim_id: str | None = None,
    ) -> LeanVerifiedItem | None:
        """Resolve a verified Lean item by ``finding_package_id`` or ``claim_id``, checking ``finding_package_sha256``."""
        pkg_id = str(finding_package_id).strip() if isinstance(finding_package_id, str) and finding_package_id.strip() else None
        pkg_sha = (
            str(finding_package_sha256).strip()
            if isinstance(finding_package_sha256, str) and finding_package_sha256.strip()
            else None
        )
        cid = str(claim_id).strip() if isinstance(claim_id, str) and claim_id.strip() else None

        candidate: LeanVerifiedItem | None = None
        if pkg_id is not None and pkg_id in self.by_finding_package_id:
            candidate = self.by_finding_package_id[pkg_id]
        elif cid is not None and cid in self.by_claim_id:
            candidate = self.by_claim_id[cid]

        if candidate is None:
            return None
        if pkg_id is not None and candidate.finding_package_id is not None and candidate.finding_package_id != pkg_id:
            return None
        if cid is not None and candidate.claim_id != cid:
            return None
        if pkg_sha is not None and candidate.finding_package_sha256 is not None and candidate.finding_package_sha256 != pkg_sha:
            return None
        if candidate.witness is not None:
            wit_sha = candidate.witness.get("finding_package_sha256")
            if pkg_sha is not None and isinstance(wit_sha, str) and wit_sha and wit_sha != pkg_sha:
                return None
        return candidate

    def result_for(
        self,
        *,
        finding_package_id: str | None = None,
        finding_package_sha256: str | None = None,
        claim_id: str | None = None,
    ) -> Mapping[str, Any] | None:
        matched = self.match_finding(
            finding_package_id=finding_package_id,
            finding_package_sha256=finding_package_sha256,
            claim_id=claim_id,
        )
        return None if matched is None else matched.result

    def witness_for(
        self,
        *,
        finding_package_id: str | None = None,
        finding_package_sha256: str | None = None,
        claim_id: str | None = None,
    ) -> Mapping[str, Any] | None:
        matched = self.match_finding(
            finding_package_id=finding_package_id,
            finding_package_sha256=finding_package_sha256,
            claim_id=claim_id,
        )
        return None if matched is None else matched.witness


def _empty_view(
    *,
    formalization_terminal_status: str | None = None,
    verification_terminal_status: str | None = None,
    formalization_status: str = "unavailable",
    verification_status: str = "unavailable",
    gaps: tuple[str, ...] = (),
) -> LeanVerificationView:
    empty_map: Mapping[str, Any] = MappingProxyType({})
    return LeanVerificationView(
        available=False,
        formalization_terminal_status=formalization_terminal_status,
        verification_terminal_status=verification_terminal_status,
        formalization_status=formalization_status,
        verification_status=verification_status,
        formalization_summary=None,
        formalization_summary_ref=None,
        verification_summary=None,
        verification_summary_ref=None,
        items=(),
        by_finding_package_id=empty_map,
        by_claim_id=empty_map,
        results_by_finding_package_id=empty_map,
        results_by_claim_id=empty_map,
        witnesses_by_finding_package_id=empty_map,
        witnesses_by_claim_id=empty_map,
        bindings=(),
        gaps=gaps,
    )


def _append_gap(gaps: list[str], seen: set[str], message: Any) -> None:
    text = " ".join(str(message or "").split())[:360]
    if text and text not in seen:
        seen.add(text)
        gaps.append(text)


def _read_verified_ref(
    root: Path,
    raw_ref: Any,
    *,
    bound_set: set[tuple[str, str]] | None,
    label: str,
    gaps: list[str],
    seen_gaps: set[str],
) -> tuple[dict[str, str], Mapping[str, Any]] | None:
    if not _is_valid_artifact_ref(raw_ref):
        _append_gap(gaps, seen_gaps, f"lean {label} reference is malformed")
        return None
    ref = {"path": str(raw_ref["path"]), "sha256": str(raw_ref["sha256"])}
    if bound_set is not None and (ref["path"], ref["sha256"]) not in bound_set:
        _append_gap(gaps, seen_gaps, f"lean {label} is not in certified gate bindings: {ref['path']}")
        return None
    try:
        doc = read_bound_json(root, ref)
    except (KeyboardInterrupt, SystemExit):
        raise
    except Exception as exc:  # noqa: BLE001
        _append_gap(gaps, seen_gaps, f"lean {label} verification failed ({ref['path']}): {type(exc).__name__}: {exc}")
        return None
    if not isinstance(doc, Mapping):
        _append_gap(gaps, seen_gaps, f"lean {label} is not a JSON object: {ref['path']}")
        return None
    return ref, doc


def load_lean_verification_context(
    run_root: Path,
    *,
    bound_set: set[tuple[str, str]] | None = None,
) -> LeanVerificationView:
    """Resolve completed Lean formalization & forked finding verification outputs without ever raising."""
    gaps: list[str] = []
    seen_gaps: set[str] = set()
    try:
        root = Path(run_root)
        if not root.is_dir():
            return _empty_view()
        run_id = root.name

        formalization_terminal: str | None = None
        verification_terminal: str | None = None
        formalization_status = "unavailable"
        verification_status = "unavailable"
        formalization_summary: Mapping[str, Any] | None = None
        formalization_summary_ref: dict[str, str] | None = None
        verification_summary: Mapping[str, Any] | None = None
        verification_summary_ref: dict[str, str] | None = None

        bindings_map: dict[tuple[str, str], dict[str, str]] = {}
        bound_real_paths: set[Path] = set()

        def _record_binding(ref: Mapping[str, str]) -> None:
            pair = (str(ref["path"]), str(ref["sha256"]))
            if not _is_valid_artifact_ref({"path": pair[0], "sha256": pair[1]}):
                return
            if bound_set is not None and pair not in bound_set:
                return
            try:
                resolved_file = resolve_bound(root, {"path": pair[0], "sha256": pair[1]})
            except (KeyboardInterrupt, SystemExit):
                raise
            except Exception:  # noqa: BLE001
                return
            bindings_map[pair] = {"path": pair[0], "sha256": pair[1]}
            bound_real_paths.add(resolved_file)

        standalone_results: list[tuple[dict[str, str], Mapping[str, Any]]] = []
        standalone_witnesses_by_pair: dict[tuple[str, str], Mapping[str, Any]] = {}

        if bound_set is not None:
            for b_path, b_sha in sorted(bound_set):
                if "lean" not in b_path.lower() or not b_path.endswith(".json"):
                    continue
                loaded = _read_verified_ref(
                    root,
                    {"path": b_path, "sha256": b_sha},
                    bound_set=bound_set,
                    label="bound_artifact",
                    gaps=gaps,
                    seen_gaps=seen_gaps,
                )
                if loaded is None:
                    continue
                ref, doc = loaded
                schema = doc.get("schema")
                if doc.get("run_id") not in (None, run_id):
                    _append_gap(gaps, seen_gaps, f"lean artifact run_id mismatch: {ref['path']}")
                    continue
                if schema == LEAN_FORMALIZATION_SUMMARY_SCHEMA and formalization_summary is None:
                    formalization_summary = doc
                    formalization_summary_ref = ref
                    _record_binding(ref)
                elif schema == LEAN_FINDING_VERIFICATION_SUMMARY_SCHEMA and verification_summary is None:
                    verification_summary = doc
                    verification_summary_ref = ref
                    _record_binding(ref)
                elif schema == LEAN_FINDING_RESULT_SCHEMA:
                    standalone_results.append((ref, doc))
                elif schema == LEAN_COUNTEREXAMPLE_WITNESS_SCHEMA:
                    standalone_witnesses_by_pair[(ref["path"], ref["sha256"])] = doc
        else:
            form_instances = completed_instances(root, LEAN_FORMALIZATION_JOB)
            if form_instances:
                formalization_terminal = str(form_instances[0][2].get("terminal_status") or "")
                for _inst_name, attempt_dir, status_doc in form_instances:
                    if status_doc.get("terminal_status") == "NOT_APPLICABLE" and formalization_status == "unavailable":
                        formalization_status = "not_applicable"
                    elif status_doc.get("terminal_status") == "COMPLETED_WITH_GAPS" and formalization_status == "unavailable":
                        formalization_status = "degraded"
                    if status_doc.get("error"):
                        _append_gap(gaps, seen_gaps, f"{LEAN_FORMALIZATION_JOB}: {status_doc['error']}")
                    for gap_rec in iter_instance_gaps(attempt_dir):
                        _append_gap(gaps, seen_gaps, gap_rec.reason)
                for inp in resolve_artifact_inputs(root, LEAN_FORMALIZATION_SUMMARY):
                    try:
                        ref = artifact_ref(root, inp.path.resolve())
                    except (KeyboardInterrupt, SystemExit):
                        raise
                    except Exception as exc:  # noqa: BLE001
                        _append_gap(gaps, seen_gaps, f"lean formalization summary ref failed: {exc}")
                        continue
                    loaded = _read_verified_ref(
                        root,
                        ref,
                        bound_set=None,
                        label="formalization_summary",
                        gaps=gaps,
                        seen_gaps=seen_gaps,
                    )
                    if loaded is None:
                        continue
                    v_ref, doc = loaded
                    if doc.get("schema") != LEAN_FORMALIZATION_SUMMARY_SCHEMA or doc.get("run_id") != run_id:
                        _append_gap(gaps, seen_gaps, f"lean formalization summary schema/run mismatch: {v_ref['path']}")
                        continue
                    formalization_summary = doc
                    formalization_summary_ref = v_ref
                    _record_binding(v_ref)
                    break

            verif_instances = completed_instances(root, LEAN_FINDING_VERIFICATION_JOB)
            if verif_instances:
                verification_terminal = str(verif_instances[0][2].get("terminal_status") or "")
                for _inst_name, attempt_dir, status_doc in verif_instances:
                    if status_doc.get("terminal_status") == "NOT_APPLICABLE" and verification_status == "unavailable":
                        verification_status = "not_applicable"
                    elif status_doc.get("terminal_status") == "COMPLETED_WITH_GAPS" and verification_status == "unavailable":
                        verification_status = "degraded"
                    if status_doc.get("error"):
                        _append_gap(gaps, seen_gaps, f"{LEAN_FINDING_VERIFICATION_JOB}: {status_doc['error']}")
                    for gap_rec in iter_instance_gaps(attempt_dir):
                        _append_gap(gaps, seen_gaps, gap_rec.reason)
                for inp in resolve_artifact_inputs(root, LEAN_FINDING_VERIFICATION_SUMMARY):
                    try:
                        ref = artifact_ref(root, inp.path.resolve())
                    except (KeyboardInterrupt, SystemExit):
                        raise
                    except Exception as exc:  # noqa: BLE001
                        _append_gap(gaps, seen_gaps, f"lean finding verification summary ref failed: {exc}")
                        continue
                    loaded = _read_verified_ref(
                        root,
                        ref,
                        bound_set=None,
                        label="finding_verification_summary",
                        gaps=gaps,
                        seen_gaps=seen_gaps,
                    )
                    if loaded is None:
                        continue
                    v_ref, doc = loaded
                    if doc.get("schema") != LEAN_FINDING_VERIFICATION_SUMMARY_SCHEMA or doc.get("run_id") != run_id:
                        _append_gap(
                            gaps,
                            seen_gaps,
                            f"lean finding verification summary schema/run mismatch: {v_ref['path']}",
                        )
                        continue
                    verification_summary = doc
                    verification_summary_ref = v_ref
                    _record_binding(v_ref)
                    break

                for inp in resolve_artifact_inputs(root, LEAN_FINDING_RESULTS):
                    try:
                        ref = artifact_ref(root, inp.path.resolve())
                    except (KeyboardInterrupt, SystemExit):
                        raise
                    except Exception as exc:  # noqa: BLE001
                        _append_gap(gaps, seen_gaps, f"lean finding result ref failed: {exc}")
                        continue
                    loaded = _read_verified_ref(
                        root,
                        ref,
                        bound_set=None,
                        label="finding_result",
                        gaps=gaps,
                        seen_gaps=seen_gaps,
                    )
                    if loaded is not None:
                        v_ref, doc = loaded
                        if doc.get("schema") == LEAN_FINDING_RESULT_SCHEMA and doc.get("run_id") == run_id:
                            standalone_results.append((v_ref, doc))

                for inp in resolve_artifact_inputs(root, LEAN_FINDING_WITNESSES):
                    try:
                        ref = artifact_ref(root, inp.path.resolve())
                    except (KeyboardInterrupt, SystemExit):
                        raise
                    except Exception as exc:  # noqa: BLE001
                        _append_gap(gaps, seen_gaps, f"lean witness ref failed: {exc}")
                        continue
                    loaded = _read_verified_ref(
                        root,
                        ref,
                        bound_set=None,
                        label="counterexample_witness",
                        gaps=gaps,
                        seen_gaps=seen_gaps,
                    )
                    if loaded is not None:
                        v_ref, doc = loaded
                        if doc.get("schema") == LEAN_COUNTEREXAMPLE_WITNESS_SCHEMA and doc.get("run_id") == run_id:
                            standalone_witnesses_by_pair[(v_ref["path"], v_ref["sha256"])] = doc

        if formalization_summary is not None:
            raw_f_status = str(formalization_summary.get("status") or "").strip()
            if raw_f_status in {"verified", "not_applicable", "degraded"}:
                formalization_status = raw_f_status
            for g in formalization_summary.get("gaps") or ():
                _append_gap(gaps, seen_gaps, g)

        if verification_summary is not None:
            raw_v_status = str(verification_summary.get("status") or "").strip()
            if raw_v_status in {"completed", "not_applicable", "degraded"}:
                verification_status = raw_v_status
            if formalization_summary is None:
                up_form_status = str(verification_summary.get("formalization_status") or "").strip()
                if up_form_status in {"verified", "not_applicable", "degraded", "unavailable"}:
                    formalization_status = up_form_status
            up_form_ref = verification_summary.get("upstream_formalization_summary")
            if up_form_ref is not None and _is_valid_artifact_ref(up_form_ref):
                _record_binding({"path": str(up_form_ref["path"]), "sha256": str(up_form_ref["sha256"])})
            for g in verification_summary.get("gaps") or ():
                _append_gap(gaps, seen_gaps, g)

        verified_items: list[LeanVerifiedItem] = []
        seen_claims: set[str] = set()

        def _admit_result(
            res_ref: dict[str, str],
            res_doc: Mapping[str, Any],
            *,
            expected_summary_item: Mapping[str, Any] | None = None,
        ) -> None:
            claim_id = str(res_doc.get("claim_id") or "").strip()
            if not claim_id or claim_id in seen_claims:
                return
            pkg_id_raw = res_doc.get("finding_package_id")
            pkg_id = str(pkg_id_raw).strip() if isinstance(pkg_id_raw, str) and pkg_id_raw.strip() else None
            pkg_sha_raw = res_doc.get("finding_package_sha256")
            pkg_sha = (
                str(pkg_sha_raw).strip()
                if isinstance(pkg_sha_raw, str) and _SHA256_RE.fullmatch(pkg_sha_raw.strip())
                else None
            )
            if pkg_id is not None and pkg_sha_raw is not None and pkg_sha is None:
                _append_gap(gaps, seen_gaps, f"lean result {claim_id} has invalid finding_package_sha256")
                return
            verdict = str(res_doc.get("verdict") or "").strip()
            proof_strength = str(res_doc.get("proof_strength") or "NONE").strip()
            correspondence_status = str(res_doc.get("correspondence_status") or "UNMODELED").strip()
            if not verdict:
                _append_gap(gaps, seen_gaps, f"lean result {claim_id} is missing verdict")
                return

            if expected_summary_item is not None:
                if (
                    expected_summary_item.get("claim_id") != claim_id
                    or expected_summary_item.get("finding_package_id") != pkg_id
                    or expected_summary_item.get("finding_package_sha256") != pkg_sha
                    or expected_summary_item.get("verdict") != verdict
                    or expected_summary_item.get("proof_strength") != proof_strength
                    or expected_summary_item.get("correspondence_status") != correspondence_status
                ):
                    _append_gap(
                        gaps,
                        seen_gaps,
                        f"lean result {claim_id} disagrees with verification summary metadata",
                    )
                    return

            raw_w_ref = (
                expected_summary_item.get("witness_ref")
                if expected_summary_item is not None and expected_summary_item.get("witness_ref") is not None
                else res_doc.get("witness_ref")
            )
            if (
                expected_summary_item is not None
                and expected_summary_item.get("witness_ref") is not None
                and res_doc.get("witness_ref") is not None
                and dict(expected_summary_item["witness_ref"]) != dict(res_doc["witness_ref"])
            ):
                _append_gap(gaps, seen_gaps, f"lean witness_ref mismatch between summary and result for {claim_id}")
                return

            witness_doc: Mapping[str, Any] | None = None
            witness_ref: dict[str, str] | None = None
            if raw_w_ref is not None:
                w_loaded = _read_verified_ref(
                    root,
                    raw_w_ref,
                    bound_set=bound_set,
                    label=f"witness:{claim_id}",
                    gaps=gaps,
                    seen_gaps=seen_gaps,
                )
                if w_loaded is not None:
                    w_ref, w_doc = w_loaded
                    if (
                        w_doc.get("schema") != LEAN_COUNTEREXAMPLE_WITNESS_SCHEMA
                        or w_doc.get("run_id") != run_id
                        or w_doc.get("claim_id") != claim_id
                        or w_doc.get("finding_package_id") != pkg_id
                        or w_doc.get("finding_package_sha256") != pkg_sha
                    ):
                        _append_gap(
                            gaps,
                            seen_gaps,
                            f"lean counterexample witness identity mismatch for {claim_id}",
                        )
                    else:
                        witness_doc = _freeze(w_doc)
                        witness_ref = w_ref
                        _record_binding(w_ref)
                if verdict == "corroborated_by_counterexample" and witness_doc is None:
                    # Without a verified counterexample witness, downgrade away from corroborated witness use.
                    return

            for rg in res_doc.get("gaps") or ():
                _append_gap(gaps, seen_gaps, rg)

            _record_binding(res_ref)
            seen_claims.add(claim_id)
            verified_items.append(
                LeanVerifiedItem(
                    claim_id=claim_id,
                    finding_package_id=pkg_id,
                    finding_package_sha256=pkg_sha,
                    verdict=verdict,
                    proof_strength=proof_strength,
                    correspondence_status=correspondence_status,
                    result=_freeze(res_doc),
                    result_ref=MappingProxyType(dict(res_ref)),
                    witness=witness_doc,
                    witness_ref=MappingProxyType(dict(witness_ref)) if witness_ref is not None else None,
                )
            )

        if verification_summary is not None and isinstance(verification_summary.get("items"), list):
            for raw_item in verification_summary["items"]:
                if not isinstance(raw_item, Mapping):
                    continue
                r_loaded = _read_verified_ref(
                    root,
                    raw_item.get("result_ref"),
                    bound_set=bound_set,
                    label=f"result:{raw_item.get('claim_id')}",
                    gaps=gaps,
                    seen_gaps=seen_gaps,
                )
                if r_loaded is None:
                    continue
                r_ref, r_doc = r_loaded
                if r_doc.get("schema") != LEAN_FINDING_RESULT_SCHEMA or r_doc.get("run_id") != run_id:
                    _append_gap(gaps, seen_gaps, f"lean result schema/run mismatch: {r_ref['path']}")
                    continue
                _admit_result(r_ref, r_doc, expected_summary_item=raw_item)
        elif standalone_results:
            # Partial salvage when job_lean_finding_verification degraded without a summary artifact.
            if verification_status == "unavailable":
                verification_status = "degraded"
            _append_gap(
                gaps,
                seen_gaps,
                "lean_finding_verification_summary unavailable; admitted standalone verified result artifacts",
            )
            for r_ref, r_doc in standalone_results:
                _admit_result(r_ref, r_doc, expected_summary_item=None)

        # Ensure any standalone result/witness files not already bound by realpath are also bound for gate custody.
        if bound_set is None:
            for r_ref, _r_doc in standalone_results:
                try:
                    if resolve_bound(root, r_ref) not in bound_real_paths:
                        _record_binding(r_ref)
                except (KeyboardInterrupt, SystemExit):
                    raise
                except Exception:  # noqa: BLE001
                    continue
            for (w_path, w_sha), _w_doc in sorted(standalone_witnesses_by_pair.items()):
                w_cand = {"path": w_path, "sha256": w_sha}
                try:
                    if resolve_bound(root, w_cand) not in bound_real_paths:
                        _record_binding(w_cand)
                except (KeyboardInterrupt, SystemExit):
                    raise
                except Exception:  # noqa: BLE001
                    continue

        verified_items.sort(key=lambda item: (item.claim_id, item.finding_package_id or ""))

        by_pkg: dict[str, LeanVerifiedItem] = {}
        by_claim: dict[str, LeanVerifiedItem] = {}
        res_by_pkg: dict[str, Mapping[str, Any]] = {}
        res_by_claim: dict[str, Mapping[str, Any]] = {}
        wit_by_pkg: dict[str, Mapping[str, Any]] = {}
        wit_by_claim: dict[str, Mapping[str, Any]] = {}

        for item in verified_items:
            by_claim[item.claim_id] = item
            res_by_claim[item.claim_id] = item.result
            if item.witness is not None:
                wit_by_claim[item.claim_id] = item.witness
            if item.finding_package_id:
                by_pkg[item.finding_package_id] = item
                res_by_pkg[item.finding_package_id] = item.result
                if item.witness is not None:
                    wit_by_pkg[item.finding_package_id] = item.witness

        available = bool(
            verified_items
            or formalization_status == "verified"
            or verification_status == "completed"
        )
        ordered_bindings = tuple(bindings_map[pair] for pair in sorted(bindings_map))

        return LeanVerificationView(
            available=available,
            formalization_terminal_status=formalization_terminal,
            verification_terminal_status=verification_terminal,
            formalization_status=formalization_status,
            verification_status=verification_status,
            formalization_summary=_freeze(formalization_summary) if formalization_summary is not None else None,
            formalization_summary_ref=(
                MappingProxyType(dict(formalization_summary_ref))
                if formalization_summary_ref is not None
                else None
            ),
            verification_summary=_freeze(verification_summary) if verification_summary is not None else None,
            verification_summary_ref=(
                MappingProxyType(dict(verification_summary_ref))
                if verification_summary_ref is not None
                else None
            ),
            items=tuple(verified_items),
            by_finding_package_id=MappingProxyType(by_pkg),
            by_claim_id=MappingProxyType(by_claim),
            results_by_finding_package_id=MappingProxyType(res_by_pkg),
            results_by_claim_id=MappingProxyType(res_by_claim),
            witnesses_by_finding_package_id=MappingProxyType(wit_by_pkg),
            witnesses_by_claim_id=MappingProxyType(wit_by_claim),
            bindings=ordered_bindings,
            gaps=tuple(gaps),
        )
    except (KeyboardInterrupt, SystemExit):
        raise
    except Exception as exc:  # noqa: BLE001
        _append_gap(gaps, seen_gaps, f"lean consumer join degraded cleanly: {type(exc).__name__}: {exc}")
        return _empty_view(gaps=tuple(gaps))


__all__ = [
    "LeanVerificationView",
    "LeanVerifiedItem",
    "load_lean_verification_context",
]
