"""A small model looks at the areas over the limit and chooses which of them the club reads too."""
from __future__ import annotations

from dataclasses import replace
import json
from pathlib import Path
import threading
from types import SimpleNamespace
from typing import Any

import pytest

from appsec_review.config.independent_club import parse_independent_club_settings
from appsec_review.config.inference_review import ModelProfileSettings
from appsec_review.config.loader import _apply_profile, load_config, profile_override_keys
from appsec_review.config.vetting import VettingSettings
from appsec_review.inference import ModelResult
from appsec_review.inference.errors import ProviderError
from appsec_review.jobs.job_independent_review_club import job as club_job, manager as club_manager
from appsec_review.jobs.job_independent_review_club.dissection_scope import assemble_dissection_board
from appsec_review.jobs.job_independent_review_club.quick_look import LeftOut, load_quick_look_guidance, promoted, quick_look
from appsec_review.jobs.job_inference_security_review.schemas import SchemaSet
from appsec_review.review import lead_first_check
from appsec_review.review.independent_club import AREAS_NOT_CHECKED, ComponentBoardItem, SelectionProvenance
from appsec_review.storage.shared import publication_scope_for_owner
from tests.config_support import toml_document
from tests.unit.job_independent_review_club.test_area_slices import SMALL, _settings, _Target, _target
from tests.unit.job_independent_review_club.test_club_issue_gate import _handler, _unit
from tests.unit.review.test_reach_judgments import shared_artifacts

ROOT = Path(__file__).resolve().parents[3]
PROFILE = ModelProfileSettings("copilot-sdk", "claude-haiku-5.5", "low", 32_000, 4_000, 0, 1, 60)
TABLE = {"provider": "copilot-sdk", "model": "claude-haiku-5.5", "reasoning": "low", "max_input_tokens": 32_000,
         "max_output_tokens": 8_000, "max_queries": 0, "max_turns": 1}


class Scout:
    """Answers with the concern and the score that a file's name has in ``scores``; an exception is raised instead."""

    def __init__(self, scores: dict[str, Any], **concern: Any) -> None:
        self.scores, self.concern, self.requests, self.lock = scores, concern, [], threading.Lock()

    def __call__(self, request: Any, *, timeout_seconds: int) -> ModelResult:
        with self.lock:
            self.requests.append(request)
        finding, = request.task_input["findings"]
        source = request.task_input["sources"]["S1"]
        score = self.scores.get(Path(source["path"]).name, 0)
        if isinstance(score, Exception):
            raise score
        concern = {"function": None, "source": "S1", "first_line": source["first_line"], "last_line": source["first_line"],
                   "what": "A length is not checked.", "ruled_out_by": "A check in the caller.", **self.concern}
        return ModelResult({"schema": "appsec-review/club-quick-look-result/1", "items": [
            {"lead_id": finding["lead_id"], "concerns": [concern] if score else [], "score": score or 20, "reason": "As asked."}]},
            input_tokens=100, output_tokens=10)


def _item(name: str) -> ComponentBoardItem:
    return ComponentBoardItem(
        area_id=f"area:{name}", component_id=name, name=name, ownership="first_party", untagged_first_party=False,
        selection_provenance=SelectionProvenance.BLIND_INVENTORY, behavior_tags=(), available_sources=(), missing_sources=(), shared_boundaries=(),
        pii_metadata=(), entity_ids=(), graph_scopes=(), source_paths=(f"{name}.cpp",))


def _look(tmp_path: Path, model: Any, names: str = "abc", *, lines: int = 20, promote: int = 2, profile: Any = PROFILE,
          shared: Any = None) -> dict[str, Any]:
    source = ["int Read(const char *pData, int Size)", "{", *(f"    Use(pData[{n}]);" for n in range(lines)), "}"]
    left = LeftOut(tmp_path, tuple(map(_item, names)), lambda _path: source,
                   {f"{name}.cpp": {(1, len(source))} for name in names}, input_routes=())
    return quick_look(left, promote=promote, profile=profile, infer=model, guidance=load_quick_look_guidance(ROOT),
                      schemas=SchemaSet(ROOT / "docs/schemas/inference-security-review"), shared=shared, budget=None,
                      slots=lambda _live, _waiting: 1, max_attempts=1, backoff_seconds=(0,))


@pytest.fixture(autouse=True)
def _no_waiting(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(lead_first_check._Check, "_wait", lambda *_: None)


def test_the_highest_scores_are_promoted_and_an_area_without_a_concern_never_is(tmp_path: Path) -> None:
    model = Scout({"a.cpp": 40, "b.cpp": 90, "c.cpp": 40})
    document = _look(tmp_path, model, "abcd", promote=10)
    assert document["promoted"] == ["area:b", "area:a", "area:c"]          # the work order decides between equal scores
    assert document["counts"] == {"areas": 4, "looked_at": 4, "with_a_concern": 3, "not_looked_at": {}, "concerns_not_found": 0}
    assert promoted(document["areas"], 1) == ["area:b"]
    last = document["areas"][-1]
    assert (last["score"], last["concerns"]) == (20, []) and "not clean" in document["meaning"]
    # A request has the area's source and no tools.
    assert len(model.requests) == 4 and all(len(request.task_input["findings"]) == 1 for request in model.requests)


@pytest.mark.parametrize("concern", [
    {"first_line": 500, "last_line": 501}, {"first_line": 9, "last_line": 3}, {"function": "Elsewhere"}, {"source": "S7"},
], ids=["lines", "order", "function", "source"])
def test_a_concern_that_is_not_in_the_shown_source_does_not_count(tmp_path: Path, concern: dict[str, Any]) -> None:
    document = _look(tmp_path, Scout({"a.cpp": 95}, **concern), "a")
    assert document["promoted"] == [] and document["areas"][0]["concerns"] == []
    assert document["counts"]["concerns_not_found"] == 1 and document["counts"]["looked_at"] == 1


def test_a_failed_call_leaves_only_its_own_area_without_an_answer(tmp_path: Path) -> None:
    document = _look(tmp_path, Scout({"a.cpp": 70, "b.cpp": ProviderError("no", retryable=False, code="content_filter"), "c.cpp": 60}))
    assert document["promoted"] == ["area:a", "area:c"]
    failed = document["areas"][1]
    assert "score" not in failed and failed["cause"] and document["counts"]["not_looked_at"] == {failed["cause"]: 1}


def test_an_area_that_does_not_fit_shows_what_does_and_says_how_much_is_missing(tmp_path: Path) -> None:
    model = Scout({"a.cpp": 50})
    document = _look(tmp_path, model, "a", lines=20_000, profile=replace(PROFILE, max_input_tokens=12_000))
    request, = model.requests
    finding, = request.task_input["findings"]
    source = request.task_input["sources"]["S1"]
    shown = source["text"].count("|") if "text" in source else len(source["lines"])
    assert 100 < shown and finding["lines_not_shown"] == 20_003 - shown and document["promoted"] == ["area:a"]


def test_an_answer_is_paid_for_once(tmp_path: Path) -> None:
    shared = shared_artifacts(tmp_path)
    first, again = Scout({"a.cpp": 70}), Scout({"a.cpp": 10})
    with publication_scope_for_owner(shared):
        before = _look(tmp_path, first, shared=shared)
        after = _look(tmp_path, again, shared=shared)
    assert len(first.requests) == 3 and again.requests == [] and after["promoted"] == before["promoted"] == ["area:a"]


# The board ---------------------------------------------------------------------------------------------------------------------


def _capped(target: _Target, look: Any = None) -> Any:
    return assemble_dissection_board(target.run_root, manifest_path=target.scope.manifest_path,
                                     manifest_sha256=target.scope.manifest_sha256, max_areas=1, quick_look=look)


def _answers(left: LeftOut, *chosen: int, failed: tuple[int, ...] = ()) -> dict[str, Any]:
    ids = [item.area_id for item in left.items]
    return {"provider": "p", "model": "m", "reasoning": "low", "counts": {"areas": len(ids)}, "meaning": "",
            "promoted": [ids[at] for at in chosen],
            "areas": [{"area_id": name, "cause": "provider_error"} if at in failed else
                      {"area_id": name, "score": 50 + at, "reason": "Parses.", "concerns": []} for at, name in enumerate(ids)]}


def _reason(scope: Any) -> str:
    return next(gap["reason"] for gap in scope.producer_gaps if gap["reason"].startswith(AREAS_NOT_CHECKED))


def test_promoted_areas_follow_the_others_and_the_rest_says_that_it_had_only_a_quick_look(tmp_path: Path) -> None:
    target = _target(tmp_path, ("client", "server"), ecosystem="native", compile_flags=tuple(
        {"source_inputs": [f"target:{SMALL}"], "command_facts": [{"ordered_tokens": [{"kind": "define", "safe_value": value}]}]}
        for value in ("/DSERVER=1", "/DCLIENT=1")))
    plain = _capped(target)
    offered: list[LeftOut] = []

    def look(left: LeftOut) -> dict[str, Any]:
        offered.append(left)
        return _answers(left, 1, failed=(0,))

    scope = _capped(target, look)
    left, = offered
    # An area whose lines are all in another one is not asked about.
    assert {item.area_id for item in left.items} == {
        row["area_id"] for row in plain.omitted_areas if "same_source_as" not in row}
    chosen = left.items[1].area_id
    assert [item.area_id for item in scope.board_items] == [plain.board_items[0].area_id, chosen] and scope.promoted_areas == 1
    rows = {row["area_id"]: row for row in scope.omitted_areas}
    assert chosen not in rows and len(rows) == len(plain.omitted_areas) - 1
    assert rows[left.items[0].area_id]["status"] == "not checked"
    assert rows[left.items[0].area_id]["quick_look"] == {"cause": "provider_error"}
    assert rows[left.items[2].area_id]["status"] == "quick look only" and rows[left.items[2].area_id]["quick_look"]["score"] == 52
    repeats = {row["status"] for row in rows.values() if row.get("same_source_as") == chosen}
    assert repeats == {"same source lines as an area on the board"}
    only = sum(row["status"] == "quick look only" for row in rows.values())
    failed = sum("cause" in row.get("quick_look", {}) for row in rows.values())
    assert f"{only} of them got only a quick look by a small model, which can't say that an area is clean" in _reason(scope)
    assert f"the quick look at {failed} of them failed" in _reason(scope)
    assert scope.to_dict()["quick_look"]["promoted"] == [chosen]


def test_without_the_setting_nothing_about_a_run_changes(tmp_path: Path) -> None:
    """Stored answers are found by these documents: a new key in one of them would pay for all calls again."""
    club = toml_document(ROOT / "appsec-review.toml")["jobs"]["job_independent_review_club"]["settings"]
    settings = parse_independent_club_settings(club)
    assert settings.quick_look_promoted_areas == 0 and "quick_look" not in json.dumps(settings.to_dict())
    assert b"quick_look" not in load_config(ROOT / "appsec-review.toml").resolved_json
    explicit = parse_independent_club_settings({**club, "coordination": {**club["coordination"], "quick_look_promoted_areas": 0}})
    assert explicit.to_dict() == settings.to_dict()

    target = _target(tmp_path)
    scope = _capped(target)
    assert "quick_look" not in json.dumps(scope.to_dict()) and "quick look" not in json.dumps(scope.to_dict()) and scope.promoted_areas == 0
    assert set(scope.omitted_areas[0]) == {"area_id", "component_id", "name", "status", "source_paths", "source_ranges"}
    assert _reason(scope).startswith(f"{AREAS_NOT_CHECKED}{len(scope.omitted_areas)} of {len(scope.omitted_areas) + 1} areas were left "
                                     "out by max_areas_per_run = 1 and not checked; omitted_areas in the board artifact")


def test_the_club_reads_the_promoted_areas_in_addition_to_its_limit(tmp_path: Path) -> None:
    target = _target(tmp_path)

    def blocks(scope: Any, name: str, limit: Any = 1) -> tuple[Any, int]:
        attempt = tmp_path / name
        attempt.mkdir()
        manager = club_manager.ClubManager(
            run_root=target.run_root, attempt_root=attempt, repository_root=ROOT, run_id=target.run_root.name, attempt_id="attempt_0001",
            settings=replace(_settings(), max_areas_per_run=limit), scope=scope, core=target.core, infer=lambda *_, **__: None)
        return manager._area_limit, sum(map(len, manager._selection_blocks))

    assert blocks(_capped(target), "plain") == (1, 1)
    assert blocks(_capped(target, lambda left: _answers(left, 0, 2)), "promoted") == (3, 3)
    assert blocks(target.scope, "all", "all")[0] == "all"


def test_the_setting_needs_a_model_and_comes_from_a_profile() -> None:
    settings = toml_document(ROOT / "appsec-review.toml")["jobs"]["job_independent_review_club"]["settings"]
    coordination = {**settings["coordination"], "max_areas_per_run": 100, "quick_look_promoted_areas": 5}
    with pytest.raises(ValueError, match=r"models\.quick_look"):
        parse_independent_club_settings({**settings, "coordination": coordination})
    for wrong in (-1, True, "all"):
        with pytest.raises(ValueError, match="quick_look_promoted_areas"):
            parse_independent_club_settings({**settings, "coordination": {**coordination, "quick_look_promoted_areas": wrong},
                                             "models": {**settings["models"], "quick_look": TABLE}})

    profile = {"jobs": {"job_independent_review_club": {"settings": {
        "coordination": {"max_areas_per_run": 100, "quick_look_promoted_areas": 5}, "models": {"quick_look": TABLE}}}}}
    assert "jobs.job_independent_review_club.settings.coordination.quick_look_promoted_areas" in profile_override_keys(profile)
    document = toml_document(ROOT / "appsec-review.toml")
    _apply_profile(document, profile)
    parsed = parse_independent_club_settings(document["jobs"]["job_independent_review_club"]["settings"])
    assert parsed.quick_look_promoted_areas == 5 and parsed.models["quick_look"].model == "claude-haiku-5.5"
    assert parse_independent_club_settings(parsed.to_dict()).to_dict() == parsed.to_dict()


def test_the_job_asks_once_keeps_the_answers_and_gives_the_club_the_same_board(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    target = _target(tmp_path)
    area = SimpleNamespace(run_root=target.run_root, core=target.core, scope=target.scope,
                           attempt_root=target.run_root / "jobs/job_independent_review_club/default/attempt_0001")
    area.attempt_root.mkdir(parents=True)
    (target.run_root / "data/configuration").mkdir(parents=True)
    unit = _unit(area, monkeypatch, vetting=VettingSettings(allow_missing_reachability=True))
    monkeypatch.setattr(club_job, "_assemble_verified_scope", lambda _unit, _settings, look=None: _capped(target, look))
    settings = unit.job.config.typed_settings
    unit.job.config.typed_settings = replace(
        settings, max_areas_per_run=1, quick_look_promoted_areas=1,
        models={**settings.models, "quick_look": replace(settings.models["default"], **TABLE)})
    model = Scout({"long.cpp": 88})

    with publication_scope_for_owner(club_job.SharedArtifacts.for_job(unit.job)):
        result = _handler("board.assemble_board", model)(unit)
    looked = json.loads((target.run_root / result["quick_look"]["path"]).read_text(encoding="utf-8"))
    assert result["item_count"] == 2 and len(model.requests) == looked["counts"]["areas"] == len(looked["areas"])
    board = json.loads((target.run_root / result["artifact"]["path"]).read_text(encoding="utf-8"))
    assert [item["area_id"] for item in board["board_items"]][1:] == looked["promoted"]

    boards = []

    class Manager:
        def __init__(self, *, scope: Any, **_: Any) -> None:
            boards.append(scope)
            raise RuntimeError("far enough")

    monkeypatch.setattr(club_job, "ClubManager", Manager)
    asked = len(model.requests)
    unit.output = lambda _name: result
    with pytest.raises(RuntimeError, match="far enough"):
        _handler("club.run_teams", model)(unit)
    assert boards[0].to_dict() == board and len(model.requests) == asked
