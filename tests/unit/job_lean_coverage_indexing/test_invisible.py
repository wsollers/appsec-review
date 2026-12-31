"""A job that may not read the index gets the same bytes whether or not a run has one."""
from __future__ import annotations

from dataclasses import asdict, replace
import json
from pathlib import Path
import shutil
from typing import Any

import pytest

from appsec_review import private_index
from appsec_review.config import load_config
from appsec_review.guidance import cards
from appsec_review.jobs import artifacts as A
from appsec_review.jobs.job_inference_security_review.job import JOB_ID as REVIEW, build_job as build_review
from appsec_review.jobs.job_review_data_indexing.job import build_job as build_review_data
from appsec_review.mcp.schema import TOOLS
from appsec_review.orchestration.topology import enabled_wave1_dependencies
from appsec_review.retrieval.core import INDEX_NAMES
from appsec_review.runtime.registry import builtin_jobs
from appsec_review.runtime.resume import job_config_sha256
from tests.final_report_support import job_tables
from tests.fixtures.inference_review.acceptance import ROOT, write_config
from tests.fixtures.inference_review.builder import SHARDS, build_accepted_index_set
from tests.fixtures.inference_review.fake_infer import ScriptedInfer
from tests.unit.job_inference_security_review.test_handlers import (
    EARLY_UNITS, _fast_infer, _fast_settings, _make_job_ctx, _run_unit,
)
from tests.unit.job_review_data_indexing.test_handlers import _seed_unit_run, _write_resolved_config
from tests.unit.job_lean_coverage_indexing.run import built, findings, lean, run
from tests.unit.lean_determination.examples import Target, claim

JOBS = builtin_jobs()
INDEX_JOB = private_index.JOB_ID
NAMES = (private_index.TOOL, private_index.INDEX, INDEX_JOB, A.LEAN_COVERAGE_MANIFEST.name)

SNAPSHOT = "validation_snapshot/validation-snapshot.json"
SHARDS_REVIEWED = frozenset({"source", "components", "build", "semgrep"})


@pytest.fixture(scope="module")
def index_folder(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """What the index job publishes in a run that has everything."""
    root, target = tmp_path_factory.mktemp("index"), Target()
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr("os.fsync", lambda _file: None)
        outcome = run(root / "run", [*lean(target), *findings(target, (claim(target),)), *built(root / "built")])
    return outcome.run_root / "jobs" / INDEX_JOB


def _section(enabled: bool) -> str:
    text = job_tables(INDEX_JOB)
    assert text.count("enabled = false") == 1
    return text.replace("enabled = false", f"enabled = {str(enabled).lower()}")


def _review_run(root: Path, index: Path | None) -> tuple[Path, Path, Any]:
    """An accepted review run, with the index in it and its job on, or without and off.

    Both variants use one path, because paths are part of the hashes that a request carries.
    """
    shutil.rmtree(root, ignore_errors=True)
    root.mkdir()
    config = write_config(root, root / "runs", overrides={"backoff_seconds": [0]},
                          extra=job_tables("job_third_party_data_sync") + _section(index is not None))
    fixture = build_accepted_index_set(root, config=config, publish_v1_packages=False, omit=set(SHARDS) - SHARDS_REVIEWED)
    run_root = root / "runs" / fixture.run_id
    if index is not None:
        shutil.copytree(index, run_root / "jobs" / INDEX_JOB, symlinks=True)
    return config, run_root, fixture


@pytest.fixture(autouse=True)
def _no_fsync(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("os.fsync", lambda _file: None)


def _asked(root: Path, index: Path | None) -> list[str]:
    """Everything the review job sends to its models, up to the end of the first review round."""
    config, run_root, fixture = _review_run(root, index)
    answer, sent = _fast_infer(ScriptedInfer({"ids": fixture.ids}), zero_claims=True), []

    def infer(request: Any, *, timeout_seconds: float) -> Any:
        sent.append(json.dumps(asdict(request), sort_keys=True, default=str))
        return answer(request, timeout_seconds=timeout_seconds)

    settings = _fast_settings(load_config(config).job(REVIEW).typed_settings)
    settings = replace(settings, lanes=replace(settings.lanes, hunt_max_units=0),
                       packages=replace(settings.packages, slice_strategies=("lexical_identifiers",)))
    job = build_review(infer=infer, repository_root=ROOT)
    context = _make_job_ctx(run_root, config, fixture.run_id, job, typed_settings=settings)
    outputs: dict[str, Any] = {}
    for unit in EARLY_UNITS[:7]:
        outputs[unit] = _run_unit(job, context, unit, outputs)
    return sorted(sent)


@pytest.mark.usefixtures("lookups_in_process")
def test_a_review_asks_its_models_the_same(tmp_path: Path, index_folder: Path) -> None:
    without = _asked(tmp_path / "review", None)
    with_index = _asked(tmp_path / "review", index_folder)

    assert without and without == with_index
    assert not any(name in text for text in with_index for name in NAMES)


def _review_data(root: Path, index: Path | None) -> dict[str, bytes]:
    """What reviewers can query about a run: its accepted inputs, dataset inventory and coverage."""
    shutil.rmtree(root, ignore_errors=True)
    root.mkdir()
    context, (names, produced, consumed), text_index = _seed_unit_run(root)
    resolved = json.loads((context.run_root / "data/configuration/resolved.json").read_text(encoding="utf-8"))
    resolved["jobs"][INDEX_JOB] = {"settings": {"enabled": index is not None}, "steps": {"index": {}}}
    _write_resolved_config(context.run_root, resolved)
    if index is not None:
        shutil.copytree(index, context.run_root / "jobs" / INDEX_JOB, symlinks=True)
    providers = ((*names, INDEX_JOB), {**produced, INDEX_JOB: JOBS[INDEX_JOB].produces},
                 {**consumed, INDEX_JOB: tuple(sorted(JOBS[INDEX_JOB].consumed_jobs))})
    build_review_data(providers=lambda: providers, executor_factory=lambda _unit: text_index).handler(context)
    output = context.attempt_root / "out"
    files = {path.relative_to(output).as_posix(): path.read_bytes() for path in sorted(output.rglob("*"))
             if path.is_file()}
    files[SNAPSHOT] = _without_run_marks(files[SNAPSHOT])
    return files


def _without_run_marks(snapshot: bytes) -> bytes:
    """File times, and the hash of the whole run's configuration, which every setting of any job changes."""
    document = json.loads(snapshot)
    document.pop("resolved_config_sha256")
    rows = [row for row in document["files"] if not row["path"].startswith("data/configuration/")]
    assert len(document["files"]) - len(rows) == 2
    document["files"] = rows
    for row in (*rows, *document["target_files"]):
        for mark in ("ctime_ns", "mtime_ns", "ino"):
            row.pop(mark)
    return json.dumps(document, sort_keys=True).encode()


def test_the_data_reviewers_query_is_the_same(tmp_path: Path, index_folder: Path) -> None:
    without = _review_data(tmp_path / "data", None)
    with_index = _review_data(tmp_path / "data", index_folder)

    assert {"accepted-inputs.json", "coverage-matrices.json"} <= {Path(name).name for name in without}
    assert {name for name in without if without[name] != with_index.get(name)} == set()
    assert set(without) == set(with_index)
    assert not any(name.encode() in content for content in with_index.values() for name in NAMES)


def test_every_other_job_keeps_its_configuration_identity_and_its_upstreams(tmp_path: Path) -> None:
    text, section = (ROOT / "appsec-review.toml").read_text(encoding="utf-8"), job_tables(INDEX_JOB)
    assert text.count(section) == 1
    configs = {}
    for enabled in (False, True):
        path = tmp_path / f"{enabled}.toml"
        path.write_text(text.replace(section, _section(enabled)), encoding="utf-8")
        configs[enabled] = load_config(path)
    readers = private_index.ALLOWED | {INDEX_JOB}
    others = sorted(set(JOBS) - readers)
    assert len(others) > 50

    assert {job: job_config_sha256(configs[False], job) for job in others} \
        == {job: job_config_sha256(configs[True], job) for job in others}
    without, with_index = (enabled_wave1_dependencies(names, set(JOBS)) for names in (set(JOBS) - {INDEX_JOB}, set(JOBS)))
    assert {job: without.get(job) for job in others} == {job: with_index.get(job) for job in others}
    assert not any(artifact.job == INDEX_JOB for job in others for artifact in JOBS[job].consumes)


def test_no_shared_tool_schema_guidance_or_skill_names_it() -> None:
    texts = {"tools": json.dumps(TOOLS, default=str), "indexes": json.dumps(sorted(INDEX_NAMES)),
             "cards": Path(cards.__file__).read_text(encoding="utf-8")}
    for folder in ("pipeline", "docs/schemas"):
        texts |= {str(path): path.read_text(encoding="utf-8", errors="replace")
                  for path in (ROOT / folder).rglob("*") if path.is_file()}

    assert len(texts) > 100
    assert [place for place, text in texts.items() for name in NAMES if name in text] == []
