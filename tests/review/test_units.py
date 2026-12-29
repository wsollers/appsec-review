from __future__ import annotations

from dataclasses import replace
import hashlib
from pathlib import Path
import random

import pytest

from appsec_review.review.lead_families import collect_leads
from appsec_review.review.packages import PackageSettings, assemble_packages, rank_hunt_candidates
from appsec_review.review.ranking import RankWeights
from appsec_review.review.repeated_patterns import RepeatedPattern
from appsec_review.review.scope import accept_manifest
from appsec_review.review.units import (
    CUTOFF_REASON, EPSS_POINTS, KEV_POINTS, RANK_RULE, build_units, rank_units, select_hunts,
)
from appsec_review.storage.atomic import canonical_json
from tests.fixtures.inference_review.builder import build_accepted_index_set


NATIVE = "unit:component:0002:-:native-main:r0000"
SVC = "unit:component:0001:-:py-svc:r0000"


@pytest.fixture(scope="module")
def scope(tmp_path_factory):
    return accept_manifest(build_accepted_index_set(tmp_path_factory.mktemp("units"),
                                                    publish_v1_packages=False).run_root)


def _signals(unit) -> dict:
    return {item.signal: item for item in unit.signals}


def test_units_follow_component_build_unit_and_entity_range(scope) -> None:
    units = build_units(scope, collect_leads(scope), unit_max_files=200)
    assert [unit.key for unit in units] == [
        "unit:component:0001:-:py-svc:r0000", "unit:component:0002:-:native-main:r0000",
        "unit:unassigned:-:-:r0000", "unit:unassigned:-:-:unlocated"]
    native = next(unit for unit in units if unit.key == NATIVE)
    assert native.paths == ("native/src/io.c", "native/src/parse.c")
    assert native.trust_boundary_id is None
    ranged = build_units(scope, collect_leads(scope), unit_max_files=1)
    assert [unit.key for unit in ranged if unit.component_id == "component:0002"] == [
        "unit:component:0002:-:native-main:r0000", "unit:component:0002:-:native-main:r0001"]
    assert sorted(lead for unit in ranged for lead in unit.lead_ids) == sorted(
        lead for unit in units for lead in unit.lead_ids)


def test_rank_is_deterministic_and_records_its_basis(scope) -> None:
    units = build_units(scope, collect_leads(scope), unit_max_files=200)
    ranked = rank_units(units)
    shuffled = list(units)
    random.Random(3).shuffle(shuffled)
    assert rank_units(shuffled) == ranked
    assert [item.unit.key for item in ranked][:2] == [NATIVE, SVC]
    native = _signals(ranked[0].unit)
    assert (native["lps"].value, native["sii"].value, native["hotspot"].value) == (550, 900, 800)
    # review-unit-rank/5 weighs high leads: three non-duplicate critical/high SAST leads in the native unit
    # (sast_critical, sast_suppressed, codeql_high is unknown and unassessed here, sast_duplicate is a duplicate).
    assert native["tag_density"].value == 0 and native["lead_hints"].value == 3 * 250
    svc = _signals(ranked[1].unit)
    # one medium SAST hint, one low SAST and one low advisory hint, plus two high leads (sast_high, dep_high)
    assert svc["lead_hints"].value == 160 + 2 * 250
    assert (svc["sii"].value, svc["sii"].state, svc["sii"].reason) == (None, "unknown", "no_record")
    record = ranked[0].rank_record()
    assert record["position"] == 1 and record["unit_count"] == 4
    assert [item["signal"] for item in record["basis"]] == ["lps", "sii", "hotspot", "tag_density", "facets",
                                                             "lead_hints", "advisory_kev", "advisory_epss"]
    # The native unit has no advisory lead: a true zero. The svc unit's requests advisory is KEV-listed
    # (CVE-2026-0001) with EPSS percentile 0.97.
    assert (native["advisory_kev"].value, native["advisory_epss"].value) == (0, 0)
    assert svc["advisory_kev"].value == KEV_POINTS and svc["advisory_epss"].value == round(0.97 * EPSS_POINTS)


def test_members_of_a_repeated_pattern_add_nothing_to_the_hunt_rank(scope) -> None:
    collection = collect_leads(scope)
    native = next(unit for unit in build_units(scope, collection, unit_max_files=200) if unit.key == NATIVE)
    high = [lead.observation_id for lead in native.leads
            if lead.duplicate_of is None and lead.effective_severity in {"critical", "high"}]
    assert len(high) == 3
    pattern = RepeatedPattern(
        group_id="repeated-pattern-test", scanner="codeql", rule_id="rule", reported_severity="high", message="m",
        shape="s", representatives=(high[0],), members=tuple(high[1:]), origins=(), unrepresented_origins=())
    grouped = replace(collection, repeated_patterns=(pattern,))
    unit = next(unit for unit in build_units(scope, grouped, unit_max_files=200) if unit.key == NATIVE)
    assert _signals(unit)["lead_hints"].value == 250     # the representative alone
    assert unit.leads == native.leads                    # the members stay available to the hunt menu

    ranked = rank_hunt_candidates(scope, PackageSettings(), grouped).ranked
    assert _signals(next(item.unit for item in ranked if item.unit.key == NATIVE))["lead_hints"].value == 250


def test_repeated_members_do_not_break_rank_ties(scope) -> None:
    base = next(unit for unit in build_units(scope, collect_leads(scope), unit_max_files=200) if unit.key == NATIVE)
    many = replace(base, key="unit:z", paths=("z.c",))
    one = replace(base, key="unit:a", paths=("a.c",), leads=base.leads[:1])
    repeated = {lead.observation_id for lead in base.leads[1:]}
    assert [item.unit.key for item in rank_units([many, one])] == ["unit:z", "unit:a"]
    assert [item.unit.key for item in rank_units([many, one], repeated=repeated)] == ["unit:a", "unit:z"]


def test_missing_signal_producers_are_unknown_not_zero(tmp_path: Path) -> None:
    scope = accept_manifest(build_accepted_index_set(tmp_path, omit=("priority", "history", "tags"),
                                                     publish_v1_packages=False).run_root)
    units = build_units(scope, collect_leads(scope), unit_max_files=200)
    for unit in units:
        signals = _signals(unit)
        for name in ("lps", "sii", "hotspot", "tag_density"):
            assert signals[name].value is None and signals[name].state == "unknown"
            assert signals[name].reason == "producer_unavailable"
    ranked = rank_units(units)
    assert ranked[0].rank_record()["basis"][0] == {"signal": "lps", "value": None, "state": "unknown",
                                                   "reason": "producer_unavailable"}
    assert ranked[0].unit.key == SVC  # only lead hints remain known


def test_units_below_cutoff_become_named_gaps(scope) -> None:
    ranked = rank_units(build_units(scope, collect_leads(scope), unit_max_files=200))
    hunted, gaps = select_hunts(ranked, 1)
    assert [item.unit.key for item in hunted] == [NATIVE]
    assert sorted(gap.scope for gap in gaps) == sorted(item.unit.key for item in ranked[1:])
    assert all(gap.state == "skipped" and gap.reason.startswith(CUTOFF_REASON) for gap in gaps)

    assembly = assemble_packages(scope, PackageSettings(hunt_max_units=1))
    hunts = [item for item in assembly.packages if item.kind == "hunt"]
    assert {item.unit_key for item in hunts} == {NATIVE}
    assert assembly.manifest["counts"]["units"] == {"total": 4, "hunted": 1, "below_cutoff": 3}
    assert sum(1 for gap in assembly.manifest["gaps"] if gap["reason"].startswith(CUTOFF_REASON)) == 3
    assert [item["hunted"] for item in assembly.manifest["units"]] == [True, False, False, False]
    document = hunts[0].resolved()                  # the hunt body references its unit context (schema v7)
    assert document["rank"]["position"] == 1 and document["lane"] == "hunt"
    assert {entry["role"] for entry in document["context"]} >= {"priority", "history", "hotspot", "tag",
                                                               "component", "build_unit"}
    # Lane A is unaffected by the hunt cutoff.
    assert assembly.manifest["audit"]["lane_a"]["expected"] == 9


def test_advisory_rank_signals_are_unknown_when_feeds_are_missing_not_zero(tmp_path: Path) -> None:
    missing_feeds = accept_manifest(build_accepted_index_set(tmp_path, omit_feeds=("kev", "epss"),
                                                             publish_v1_packages=False).run_root)
    svc = _signals(next(unit for unit in build_units(missing_feeds, collect_leads(missing_feeds), unit_max_files=200)
                        if unit.key == SVC))
    assert (svc["advisory_kev"].value, svc["advisory_kev"].reason) == (None, "feed_unavailable")
    assert (svc["advisory_epss"].value, svc["advisory_epss"].reason) == (None, "feed_unavailable")


def test_advisory_rank_signals_are_unknown_when_advisory_producer_is_missing(tmp_path: Path) -> None:
    missing_producer = accept_manifest(build_accepted_index_set(tmp_path, omit=("dependency_advisories",),
                                                                publish_v1_packages=False).run_root)
    for unit in build_units(missing_producer, collect_leads(missing_producer), unit_max_files=200):
        signals = _signals(unit)
        assert signals["advisory_kev"].reason == signals["advisory_epss"].reason == "producer_unavailable"


def test_kev_and_epss_signals_raise_a_unit_rank(tmp_path: Path, scope) -> None:
    unlisted = accept_manifest(build_accepted_index_set(tmp_path / "unlisted", kev_cves=("CVE-2026-9999",),
                                                        publish_v1_packages=False).run_root)

    def svc(current_scope):
        return next(item.unit for item in rank_units(build_units(current_scope, collect_leads(current_scope),
                                                                 unit_max_files=200))
                    if item.unit.key == SVC)
    assert _signals(svc(unlisted))["advisory_kev"].value == 0
    assert svc(scope).score - svc(unlisted).score == KEV_POINTS


# ------------------------------------------------------------------------------------------------ rank weights


# sha256 of the canonical rank records (plus unit keys) that review-unit-rank/2 produced for the
# fixture before its weights became configurable (commit 4e7fa2c). Defaults must reproduce them.
SHIPPED_RANK_SHA256 = {1: "8e8f38143c07e9d84a43b0c5ae764f617c964d6839d783c6d4c954c90ee05a76",
                       200: "75502dac91b7a75570e963a2e7d36c33f24ba29ba897e91f003e9f6f17fc71cd"}


def _rank_sha256(scope, unit_max_files: int, weights=None) -> str:
    kwargs = {} if weights is None else {"weights": weights}
    ranked = rank_units(build_units(scope, collect_leads(scope), unit_max_files=unit_max_files, **kwargs))
    return hashlib.sha256(canonical_json([item.rank_record() | {"key": item.unit.key} for item in ranked])).hexdigest()


@pytest.mark.parametrize("unit_max_files", [1, 200])
def test_operation_rank_invalidates_the_old_label_count_rank(scope, unit_max_files) -> None:
    current = _rank_sha256(scope, unit_max_files)
    assert current != SHIPPED_RANK_SHA256[unit_max_files]
    assert _rank_sha256(scope, unit_max_files, RankWeights()) == current
    assert all(_signals(unit)["tag_density"].value in (0, None)
               for unit in build_units(scope, collect_leads(scope), unit_max_files=unit_max_files))
    assert (KEV_POINTS, EPSS_POINTS) == (RankWeights().advisory_kev, RankWeights().advisory_epss) == (250, 250)
    assert RANK_RULE == "appsec-review/review-unit-rank/6"


def test_changed_rank_weights_reorder_units_deterministically(scope) -> None:
    hints_first = RankWeights(lps=0, sii=0, hotspot=0, tag_density=0)
    units = build_units(scope, collect_leads(scope), unit_max_files=200, weights=hints_first)
    ranked = rank_units(units)
    assert ranked[0].unit.key == SVC and [item.unit.key for item in ranked].index(NATIVE) > 0
    shuffled = list(units)
    random.Random(11).shuffle(shuffled)
    assert rank_units(shuffled) == ranked
    native = _signals(next(item.unit for item in ranked if item.unit.key == NATIVE))
    assert (native["lps"].value, native["sii"].value, native["hotspot"].value,
            native["tag_density"].value) == (0, 0, 0, 0)

    def signals(key, weights):
        return _signals(next(item for item in build_units(scope, collect_leads(scope), unit_max_files=200,
                                                          weights=weights) if item.key == key))

    scaled = signals(NATIVE, RankWeights(lps=500, tag_density_full_tags_per_file=2))
    assert scaled["lps"].value == 275 and scaled["tag_density"].value == 0
    svc = signals(SVC, RankWeights(lead_hint_medium=7, lead_hint_low=1, advisory_epss=1000))
    assert svc["lead_hints"].value == 7 + 1 + 1 + 2 * 250 and svc["advisory_epss"].value == 970
    assert signals(SVC, RankWeights(lead_hint_high=3, lead_hint_medium=7, lead_hint_low=1))["lead_hints"].value == 7 + 1 + 1 + 2 * 3
    assert signals(SVC, RankWeights(lead_hints_max=50))["lead_hints"].value == 50


def test_rank_weights_flow_from_package_settings_into_the_hunt_cutoff(scope) -> None:
    default = assemble_packages(scope, PackageSettings(hunt_max_units=1))
    tuned = assemble_packages(scope, PackageSettings(hunt_max_units=1,
                                                     rank_weights=RankWeights(lps=0, sii=0, hotspot=0, tag_density=0)))
    assert {item.unit_key for item in default.packages if item.kind == "hunt"} == {NATIVE}
    assert {item.unit_key for item in tuned.packages if item.kind == "hunt"} == {SVC}
    assert default.manifest["settings"]["rank_weights"] == RankWeights().record()
    assert tuned.manifest["settings"]["rank_weights"]["lps"] == 0
    assert default.manifest["content_sha256"] != tuned.manifest["content_sha256"]
    assert PackageSettings.from_mapping({"rank_weights": {"advisory_kev": 500}}).rank_weights == RankWeights(
        advisory_kev=500)


@pytest.mark.parametrize("value, message", [
    ({"lps": 1001}, "ranking.lps must be an integer between 0 and 1000"),
    ({"advisory_kev": -1}, "advisory_kev must be an integer"),
    ({"lead_hint_low": 1.5}, "lead_hint_low must be an integer"),
    ({"lead_hint_low": True}, "lead_hint_low must be an integer"),
    ({"tag_density_full_tags_per_file": 0}, "tag_density_full_tags_per_file must be an integer between 1"),
    ({"epss": 10}, "ranking has unknown settings: epss"),
])
def test_invalid_rank_weights_are_rejected(value, message) -> None:
    with pytest.raises(ValueError, match=message):
        RankWeights.from_mapping(value)
    with pytest.raises(ValueError):
        PackageSettings.from_mapping({"rank_weights": value})


def test_exposure_and_trust_facets_weight_a_unit_and_their_absence_is_zero_not_unknown(tmp_path, scope) -> None:
    """T-5008: a client-facing, user-tainted unit is hunted first; collation is exhaustive so no facet is 0."""
    from appsec_review.review.ranking import RankWeights
    fixture = build_accepted_index_set(tmp_path, facets=True, publish_v1_packages=False)
    faceted_scope = accept_manifest(fixture.run_root)
    units = {unit.key: unit for unit in build_units(faceted_scope, collect_leads(faceted_scope), unit_max_files=200)}
    by_signal = {key: {signal.signal: signal for signal in unit.signals} for key, unit in units.items()}
    svc = next(value for key, value in by_signal.items() if "component:0001" in key)
    native = next(value for key, value in by_signal.items() if "component:0002" in key)
    assert (svc["facets"].value, svc["facets"].state) == (100, "available")      # exposure + trust
    assert (native["facets"].value, native["facets"].state) == (50, "available")  # trust only
    heavier = build_units(faceted_scope, collect_leads(faceted_scope), unit_max_files=200,
                          weights=RankWeights(facet_exposure=400, facet_trust=600))
    svc_unit = next(unit for unit in heavier if "component:0001" in unit.key)
    assert next(signal for signal in svc_unit.signals if signal.signal == "facets").value == 1000
    for unit in build_units(scope, collect_leads(scope), unit_max_files=200):
        facets = next(signal for signal in unit.signals if signal.signal == "facets")
        assert (facets.value, facets.reason) == (0, None)
    with pytest.raises(ValueError, match="facet_trust"):
        RankWeights(facet_trust=1001)


# -- item 5: lead hints weigh effective severity; ties never fall to the unit key alone --------------------------

def _hint_lead(number: int, reported: str, *, scanner: str = "tool-semgrep", assessed: str | None = None,
               duplicate_of: str | None = None):
    from appsec_review.review.lead_families import AssessedSeverity, Lead
    assessment = None if assessed is None else AssessedSeverity(assessed, "rule_table", "rule_semantics", "why",
                                                                "lead-severity-rules/1#x", "triage-" + "0" * 64)
    return Lead("asr:tool_observation:" + f"{number:064x}", "source_sast", scanner, "r", None, reported, "native-label",
                None, (), "src/request.cpp", 137, True, "observations", "default", "b" * 64, duplicate_of=duplicate_of,
                assessed_severity=assessment, triage_state=None if assessment is None else "assessed")


def test_lead_hints_weigh_effective_severity_so_the_popen_site_outranks_a_constant_printf() -> None:
    """Run 2026-11-16-0005: the popen operation unit (8 leads, 5 high) scored like run_tool's printf("ok %u") because
    only reported medium/low/info leads counted, and the unit key then decided a thirteen-way tie."""
    from appsec_review.review.units import lead_hints
    weights = RankWeights()
    popen = [*(_hint_lead(n, "high") for n in range(2)), _hint_lead(5, "medium"), _hint_lead(6, "unknown", assessed="high"),
             _hint_lead(7, "low", duplicate_of="asr:tool_observation:" + "0" * 64)]
    printf = [_hint_lead(8, "medium")]
    popen_signal, printf_signal = lead_hints(popen, weights), lead_hints(printf, weights)
    assert popen_signal.signal == "lead_hints" and popen_signal.value == 3 * 250 + 100 and printf_signal.value == 100
    assert lead_hints([_hint_lead(n, "high") for n in range(5)], weights).value == weights.lead_hints_max == 1000
    assert lead_hints([_hint_lead(9, "critical")], weights).value == weights.lead_hint_high == 250
    assert lead_hints(popen, RankWeights(lead_hints_max=700)).value == 700
    assert lead_hints(popen, RankWeights(lead_hint_high=0)).value == 100   # the weight is configurable, never implied
    with pytest.raises(ValueError, match="lead_hint_high"):
        RankWeights(lead_hint_high=1001)


def test_equal_scores_break_by_lead_count_scanners_path_and_line_before_the_unit_key() -> None:
    from appsec_review.review.units import ReviewUnit, Signal
    base = dict(component_id="component:0001", trust_boundary_id=None, build_unit_id="b", range_label="op",
                source_ids=("asr:source_file:" + "1" * 64,), context=(), signals=(Signal("lps", 500, None),))

    def unit(key: str, leads, path: str = "src/request.cpp", line: int = 1) -> ReviewUnit:
        operation = {"operation_id": key, "path": path, "start_line": line, "end_line": line}
        return ReviewUnit(key=key, paths=(path,), leads=tuple(leads), operation=operation, **base)
    popen = unit("unit:z-popen", [_hint_lead(n, "unknown", scanner=("tool-semgrep", "tool-opengrep", "codeql")[n % 3])
                                  for n in range(8)], line=137)
    printf = unit("unit:a-printf", [_hint_lead(20, "unknown")], line=89)
    same_count = unit("unit:m-same", [_hint_lead(30 + n, "unknown") for n in range(8)], line=50)
    later_line = unit("unit:b-later", [_hint_lead(40 + n, "unknown", scanner=("tool-semgrep", "tool-opengrep", "codeql")[n % 3])
                                       for n in range(8)], line=161)
    other_path = unit("unit:c-other", [_hint_lead(50 + n, "unknown", scanner=("tool-semgrep", "tool-opengrep", "codeql")[n % 3])
                                       for n in range(8)], path="src/util.c", line=10)
    ranked = rank_units([printf, later_line, other_path, same_count, popen])
    assert all(item.unit.score == 500 for item in ranked)
    assert [item.unit.key for item in ranked] == ["unit:z-popen", "unit:b-later", "unit:c-other", "unit:m-same", "unit:a-printf"]
    assert rank_units(reversed([printf, later_line, other_path, same_count, popen])) == ranked
