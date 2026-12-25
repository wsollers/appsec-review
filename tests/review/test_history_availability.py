"""History unavailable, no history record and a zero history value stay three states in ranks, metrics and the brief."""
from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

import jsonschema
import pytest

from appsec_review.indexing.history_coverage import HistoryCoverage, history_coverage
from appsec_review.indexing.metrics import build_metric_vectors
from appsec_review.indexing.products_base import AcceptedShards
from appsec_review.review.hunt_plan import build_brief, gather_inputs
from appsec_review.review.hunt_plan_settings import BriefBounds
from appsec_review.review.lead_families import collect_leads
from appsec_review.review.ranking import RankWeights
from appsec_review.review.scope import accept_manifest
from appsec_review.review.units import build_units, rank_units
from tests.fixtures.inference_review.builder import SNAPSHOT, build_accepted_index_set

ROOT = Path(__file__).resolve().parents[2]
NATIVE, SVC = "native/src/parse.c", "svc/api/handler.py"
UNSUPPORTED = "history_backend_unsupported:perforce"


def _scope(base: Path, **options):
    return accept_manifest(build_accepted_index_set(base, publish_v1_packages=False, **options).run_root)


def _sii(scope, path: str) -> tuple[int | None, str | None]:
    unit = next(item for item in build_units(scope, collect_leads(scope), unit_max_files=1) if path in item.paths)
    signal = next(item for item in unit.signals if item.signal == "sii")
    return signal.value, signal.reason


def _metrics(scope) -> tuple[dict[str, dict], list[str]]:
    shards = [*scope.producer("source_history").shards, *scope.producer("review_prioritization").shards]
    product = build_metric_vectors(AcceptedShards(scope.run_root, shards, SNAPSHOT))
    return ({str(fact.subject_path): {item["name"]: item for item in fact.result["metrics"]}
             for fact in product.facts}, list(product.gaps))


def _brief(scope) -> dict:
    leads = collect_leads(scope)
    ranked = rank_units(build_units(scope, leads, unit_max_files=200))
    graph = SimpleNamespace(facts={}, symbols={}, available=True)
    inputs = gather_inputs(scope, leads, ranked, graph, rank_weights=RankWeights())
    return build_brief(inputs, BriefBounds(), agents=2, max_areas=2, hunt_max_units=4).document


@pytest.mark.parametrize("reason", ["no_git_metadata", UNSUPPORTED])
def test_target_without_history_names_the_upstream_reason(tmp_path: Path, reason: str) -> None:
    scope = _scope(tmp_path, history_sources={".": reason})
    expected = f"history_unavailable:{reason}"
    assert _sii(scope, SVC) == _sii(scope, NATIVE) == (None, expected)
    metrics, gaps = _metrics(scope)
    assert {metrics[path][name]["gap_id"] for path in (SVC, NATIVE) for name in ("churn_lines", "sii_score")} == {expected}
    assert any(gap.startswith(expected) for gap in gaps) and not any("history window" in gap for gap in gaps)
    brief = _brief(scope)
    assert brief["history"] == {"state": "unavailable", "reason": reason}
    assert all(row["hotspot_points"] is None and "history_gap" not in row for row in brief["files"])


def test_available_history_keeps_no_record_and_zero_apart(tmp_path: Path) -> None:
    scope = _scope(tmp_path, history_score=0.0, history_change_count=0)
    assert _sii(scope, SVC) == (None, "no_record")
    assert _sii(scope, NATIVE) == (0, None)
    metrics, gaps = _metrics(scope)
    assert metrics[SVC]["revision_count"]["gap_id"] == "history_scope_unmatched"
    assert (metrics[NATIVE]["revision_count"]["value"], metrics[NATIVE]["revision_count"]["status"]) == (0, "available")
    assert not any("history_unavailable" in gap for gap in gaps)
    brief = _brief(scope)
    assert brief["history"] == {"state": "available", "reason": None}
    assert not any("history_gap" in row for row in brief["files"])


def test_files_outside_a_nested_source_are_unavailable_not_unrecorded(tmp_path: Path) -> None:
    scope = _scope(tmp_path, history_sources={".": "history_paths_unowned", "native": None})
    assert _sii(scope, SVC) == (None, "history_unavailable:history_paths_unowned")
    assert _sii(scope, NATIVE) == (900, None)
    assert _sii(scope, "native/src/io.c") == (None, "no_record")
    metrics, _gaps = _metrics(scope)
    assert metrics[SVC]["sii_score"]["gap_id"] == "history_unavailable:history_paths_unowned"
    assert metrics[NATIVE]["sii_score"]["status"] == "available"
    brief = _brief(scope)
    assert brief["history"] == {"state": "partial", "reason": "history_paths_unowned"}
    rows = {row["path"]: row for row in brief["files"]}
    assert rows[SVC]["history_gap"] == "history_paths_unowned" and "history_gap" not in rows[NATIVE]


def test_reason_is_one_word_and_never_the_free_text_of_a_gap() -> None:
    def read(*rows):
        store = SimpleNamespace(coverage=lambda shards: [
            {"area": area, "status": status, "gap": gap} for area, status, gap in rows])
        return history_coverage(store, ({"name": "history", "shard_id": "git-history"},)).summary(("a.c",))

    joined = "src/a.c: history_blame_failed; no_git_metadata"
    assert read(("git-history", "unavailable", joined))["reason"] == "no_git_metadata"
    assert read(("git-history", "unavailable", joined), ("history-hotspots", "unavailable", UNSUPPORTED))[
        "reason"] == UNSUPPORTED
    assert read(("git-history", "unavailable", "server fixture:1666 refused"))["reason"] == "history_reason_not_recorded"
    assert read(("git-history", "partial", "src/a.c: truncated")) == {
        "state": "partial", "reason": "history_coverage_partial"}


def test_path_belongs_to_its_deepest_source() -> None:
    coverage = HistoryCoverage({"lib": ("available", None), "lib/inner": ("unavailable", "no_git_metadata")})
    assert coverage.gap_for("lib/a.c") is None
    assert coverage.gap_for("lib/inner/a.c") == "no_git_metadata"
    assert coverage.gap_for("library/a.c") == "history_paths_unowned"
    # A unit with one covered file has history; the rest of its files then have no record.
    assert coverage.unavailable_reason(("lib/a.c", "library/a.c")) is None


@pytest.mark.parametrize(("reason", "valid"), [
    (f"history_unavailable:{UNSUPPORTED}", True), ("no_record", True), (None, True),
    ("history_unavailable:", False), ("history_unavailable:a path/with text", False)])
def test_review_package_schema_accepts_only_reason_words(reason: str | None, valid: bool) -> None:
    schema = json.loads((ROOT / "docs/schemas/review-packages.schema.json").read_text(encoding="utf-8"))

    def reasons(node):
        if isinstance(node, dict):
            properties = node.get("properties")
            if isinstance(properties, dict) and {"signal", "value", "state", "reason"} <= set(properties):
                yield properties["reason"]
            for value in node.values():
                yield from reasons(value)
        elif isinstance(node, list):
            for value in node:
                yield from reasons(value)

    found = list(reasons(schema))
    assert found and all(jsonschema.Draft202012Validator(item).is_valid(reason) is valid for item in found)
