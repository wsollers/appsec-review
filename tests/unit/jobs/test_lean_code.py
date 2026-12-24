"""A Lean job repeats on resume when the code that decides its result has changed."""
from __future__ import annotations

import ast
from dataclasses import replace
from functools import lru_cache
import importlib
from importlib.util import resolve_name
from pathlib import Path
import shutil
import sys
from types import FunctionType, ModuleType
from typing import Any

import pytest

from appsec_review.config import load_config
from appsec_review.guidance.workers import SPECIALIZED_WORKERS
from appsec_review.jobs import job_lean_determination, lean_code
from appsec_review.jobs.artifacts import LEAN_DETERMINATION_ROUND_ITEMS
from appsec_review.jobs.lean_code import lean_code as code_of
from appsec_review.runtime import GraphRunner, Job, Unit, UnitExecutor
from appsec_review.runtime.registry import builtin_registry
from appsec_review.runtime.resume import ResumePlanner
from tests.test_job_runtime import write_config

ROOT = Path(__file__).resolve().parents[3]
SOURCES = "src/appsec_review/"
PACKAGE = ROOT / SOURCES
KEYED = ("job_lean_claim_intake", "job_lean_correspondence", "job_lean_coverage_indexing", "job_lean_determination",
         "job_lean_fact_proof", "job_lean_model_generation", "job_lean_proposition_freeze", "job_lean_round_record",
         "job_lean_statement_check")
NOT_KEYED = ("job_lean_finding_verification", "job_lean_formalization", "job_lean_history")
MODEL, DECISION = "job_lean_model_generation", "job_lean_determination"
STATEMENTS = "job_lean_proposition_freeze"
GENERAL = ("__init__.py", "application_paths.py", "config/", "container_runtime/", "guidance/", "inference/",
           "interchange.py", "jobs/__init__.py", "jobs/artifacts.py", "observability/", "runtime/", "signing/",
           "storage/")
"""What a key may leave out. Written down here as well, so that a longer list in the code does not hide a gap."""
LOADERS = {"__import__", "exec", "import_module", "run_module", "run_path", "spec_from_file_location"}
PARTS = 12
DAMAGE = "\n# changed\n"


def test_the_nine_jobs_whose_result_can_dismiss_a_finding_have_the_key() -> None:
    jobs = {job.job_id: job for job in builtin_registry().build_all() if job.job_id.startswith("job_lean_")}
    keyed = [name for name, job in jobs.items()
             if getattr(job.external_input_identity, "__qualname__", "").startswith("lean_code_identity.")]
    assert sorted(jobs) == sorted((*KEYED, *NOT_KEYED)), "decide for a new Lean job whether its code belongs in a key"
    assert sorted(keyed) == sorted(KEYED)


# --- what a key covers


@lru_cache(maxsize=None)
def _tree(name: str) -> ast.Module:
    return ast.parse((PACKAGE / name).read_bytes())


def _imports(name: str) -> set[tuple[str, str | None]]:
    """Each module of the project that this file imports from, with the name it takes, also inside functions."""
    package = ".".join(("appsec_review", *Path(name).parent.parts))
    found: set[tuple[str, str | None]] = set()
    for node in ast.walk(_tree(name)):
        if isinstance(node, ast.Import):
            found |= {(row.name, None) for row in node.names}
        elif isinstance(node, ast.ImportFrom):
            module = resolve_name("." * node.level + (node.module or ""), package) if node.level else node.module or ""
            found |= {(module, row.name) for row in node.names}
    return {row for row in found if row[0].split(".")[0] == "appsec_review"}


def _homes(module: str, name: str | None) -> set[str]:
    """The files that hold an imported name: the module it is taken from and the one that defines it."""
    found = [importlib.import_module(module)]
    if name is not None:
        value = getattr(found[0], name, None) or sys.modules.get(f"{module}.{name}")
        if isinstance(value, ModuleType):
            found.append(value)
        elif isinstance(value, type | FunctionType) and value.__module__.startswith("appsec_review."):
            found.append(sys.modules[value.__module__])
    return {Path(row.__file__).resolve().relative_to(PACKAGE).as_posix() for row in found if row.__file__}


def _uncovered(name: str, keys: dict[str, frozenset[str]]) -> dict[str, set[str]]:
    """For each job whose key has this file, the project files it imports from that the key does not have."""
    homes = {home for row in _imports(name) for home in _homes(*row) if not home.startswith(GENERAL)}
    return {job_id: homes - covered for job_id, covered in keys.items() if name in covered and homes - covered}


def _modules_in_the_key(job_id: str) -> frozenset[str]:
    return frozenset(lean_code._used_modules(job_id, PACKAGE))


@lru_cache(maxsize=None)
def _keys() -> dict[str, frozenset[str]]:
    return {job_id: _modules_in_the_key(job_id) for job_id in KEYED}


@pytest.mark.parametrize("job_id", KEYED)
def test_a_key_has_the_folder_of_its_job_and_all_modules_found_from_there(job_id: str) -> None:
    files = {name.removeprefix(SOURCES) for name in code_of(job_id, ROOT)["files"]}
    own = {path.relative_to(PACKAGE).as_posix() for path in (PACKAGE / "jobs" / job_id).rglob("*.py")}
    assert own and own <= files
    assert _modules_in_the_key(job_id) <= files


@pytest.mark.parametrize("part", range(PARTS))
def test_whatever_a_file_of_a_key_imports_from_the_project_is_in_that_key(part: int) -> None:
    for name in sorted(frozenset().union(*_keys().values()))[part::PARTS]:
        assert _uncovered(name, _keys()) == {}, name


def test_that_check_finds_a_file_that_a_key_leaves_out(monkeypatch: pytest.MonkeyPatch) -> None:
    left_out = "jobs/job_lean_finding_verification/verifier.py"
    monkeypatch.setattr(lean_code, "GENERAL_CODE", (*lean_code.GENERAL_CODE, left_out))
    job_id = "job_lean_proposition_freeze"
    keys = {job_id: _modules_in_the_key(job_id)}
    assert _uncovered(f"jobs/{job_id}/job.py", keys) == {job_id: {left_out}}


def test_the_lean_code_loads_no_module_by_its_name() -> None:
    """An import that only exists while the program runs would be missing in the key."""
    for path in sorted((*(PACKAGE / "lean").rglob("*.py"), *(PACKAGE / "jobs").glob("job_lean_*/**/*.py"),
                        *(PACKAGE / "jobs").glob("lean_*.py"))):
        called = {getattr(node.func, "id", getattr(node.func, "attr", "")) for node in
                  ast.walk(_tree(path.relative_to(PACKAGE).as_posix())) if isinstance(node, ast.Call)}
        assert not called & LOADERS, path


def test_every_other_file_of_the_lean_code_is_in_a_key() -> None:
    keys = {name for job_id in KEYED for name in code_of(job_id, ROOT)["files"]}
    folders = (PACKAGE / "lean", *(PACKAGE / "jobs" / job_id for job_id in KEYED))
    others = {path.relative_to(ROOT).as_posix() for folder in folders for path in folder.rglob("*")
              if path.is_file() and path.suffix not in (".py", ".pyc")}
    assert others and others <= keys


def test_a_key_has_what_the_workers_of_the_job_are_told() -> None:
    asked = {name: worker.job for name, worker in SPECIALIZED_WORKERS.items() if worker.job in KEYED}
    assert asked
    for name, job_id in asked.items():
        assert name in code_of(job_id, ROOT)["workers"]
    assert code_of(MODEL, ROOT)["workers"] == {}


# --- what changes a key


@pytest.fixture
def copy(tmp_path: Path) -> Path:
    """A checkout of its own, so that a test can change its code."""
    folder = tmp_path / "checkout"
    for name in ("src/appsec_review", "pipeline", "docs/schemas", "data/lean/components", "data/lean/libraries",
                 "data/lean/stand_ins"):
        shutil.copytree(ROOT / name, folder / name, ignore=shutil.ignore_patterns("__pycache__"))
    return folder


def _append(path: Path) -> None:
    path.write_bytes(path.read_bytes() + DAMAGE.encode())


@pytest.mark.parametrize("changed", (
    SOURCES + "jobs/job_lean_model_generation/rounds.py",
    SOURCES + "jobs/job_lean_model_generation/in_image/configure.py",
    SOURCES + "lean/extract/harness/native_driver.py",
    SOURCES + "lean/extract/support/CxxModel/Core.lean",
    SOURCES + "lean/determination/rules.py",
    SOURCES + "tool_inputs.py",
    "data/lean/components/smoke-udp.json",
))
def test_a_change_in_the_generator_a_rule_or_a_contract_repeats_the_models_and_the_decisions(
        copy: Path, changed: str) -> None:
    before = [code_of(job_id, copy) for job_id in (MODEL, DECISION)]
    _append(copy / changed)
    after = [code_of(job_id, copy) for job_id in (MODEL, DECISION)]
    for old, new in zip(before, after, strict=True):
        assert {name for name in new["files"] if new["files"][name] != old["files"].get(name)} == {changed}


@pytest.mark.parametrize("changed", (
    SOURCES + "jobs/job_lean_determination/job.py",
    SOURCES + "jobs/job_lean_finding_verification/verifier.py",
    SOURCES + "jobs/lean_sources.py",
    SOURCES + "lean/compare/judge.py",
    SOURCES + "lean/determination/checker.py",
    "docs/schemas/lean/lean-claim-set.schema.json",
    "pipeline/skills/lean-proof-search/SKILL.md",
))
def test_a_change_that_belongs_to_a_later_job_keeps_the_models(copy: Path, changed: str) -> None:
    models, decisions = code_of(MODEL, copy), code_of(DECISION, copy)
    _append(copy / changed)
    assert code_of(MODEL, copy) == models
    assert code_of(DECISION, copy) != decisions


@pytest.mark.parametrize("changed", (
    SOURCES + "jobs/job_lean_determination/job.py",
    SOURCES + "jobs/job_lean_statement_check/questions.py",
    SOURCES + "lean/compare/judge.py",
    SOURCES + "lean/proof_library/CxxProof.lean",
    "pipeline/skills/lean-proof-search/SKILL.md",
))
def test_a_change_after_the_freeze_keeps_the_statements(copy: Path, changed: str) -> None:
    statements, decisions = code_of(STATEMENTS, copy), code_of(DECISION, copy)
    _append(copy / changed)
    assert code_of(STATEMENTS, copy) == statements
    assert code_of(DECISION, copy) != decisions


def test_a_change_in_the_review_or_the_reports_repeats_no_lean_job(copy: Path) -> None:
    before = {job_id: code_of(job_id, copy) for job_id in KEYED}
    for name in ("jobs/accepted_review.py", "jobs/job_inference_security_review/job.py",
                 "jobs/job_dossier_publication/job.py", "jobs/lean_decisions.py", "reporting/linked_page.py"):
        _append(copy / SOURCES / name)
    assert {job_id: code_of(job_id, copy) for job_id in KEYED} == before


def test_a_file_that_is_added_or_removed_changes_the_key(copy: Path) -> None:
    before = code_of(MODEL, copy)
    added = copy / SOURCES / "lean/extract/support/CxxModel/Added.lean"
    added.write_text("theorem added : True := trivial\n", encoding="utf-8")
    assert code_of(MODEL, copy) != before
    added.unlink()
    assert code_of(MODEL, copy) == before


def test_an_answer_is_kept_until_a_file_changes_even_if_its_size_stays(copy: Path) -> None:
    before = code_of(MODEL, copy)
    assert code_of(MODEL, copy) is before
    contract = copy / "data/lean/components/smoke-udp.json"
    contract.write_bytes(contract.read_bytes()[::-1])
    assert code_of(MODEL, copy)["files"] != before["files"]


def test_the_key_also_has_the_other_inputs_of_the_job() -> None:
    said = {"contracts": "one"}
    identity = lean_code.lean_code_identity(MODEL, lambda _target, _run, _repository: said["contracts"])
    before = identity(None, ROOT, ROOT)
    assert identity(None, ROOT, ROOT) == before
    said["contracts"] = "two"
    assert identity(None, ROOT, ROOT) != before


# --- what a resumed run does with it


def _determination(answers: list[str]) -> Job:
    """The real job with its real key. Only its work is replaced: it publishes the next of ``answers``."""
    def decide(unit: Any) -> dict[str, Any]:
        result = answers.pop(0)
        unit.job.write_json(LEAN_DETERMINATION_ROUND_ITEMS, LEAN_DETERMINATION_ROUND_ITEMS.pattern, {"result": result})
        return {"result": result}

    units = (Unit("publish.decisions", decide),)
    return replace(job_lean_determination.build_job(), handler=UnitExecutor(units).execute, units=units, consumes=(),
                   input_validators=(), output_validators=(), result_transform=None)


def test_a_resumed_run_drops_a_decision_that_older_code_made(copy: Path) -> None:
    settings = write_config(copy)
    settings.write_text(settings.read_text(encoding="utf-8")
                        + f'\n[jobs.{DECISION}]\nname = "lean_determination"\nworkers = 1\n', encoding="utf-8")
    config, target, answers = load_config(settings), copy / "target", ["refuted", "undecided"]
    target.mkdir()
    job = _determination(answers)

    def resume(run_id: str | None = None) -> Any:
        return GraphRunner(config, (job,)).run(target_root=target, source_fingerprint="a" * 64, run_id=run_id)

    def published() -> str:
        [path] = root.glob(f"jobs/{DECISION}/*/current/out/{LEAN_DETERMINATION_ROUND_ITEMS.name}/*.json")
        return path.read_text(encoding="utf-8")

    def plan() -> Any:
        [decision] = ResumePlanner(config, root, (job,), "a" * 64, target_root=target).plan(emit_event=False)
        return decision

    run_id = resume()["run_id"]
    root = copy / "runs" / run_id
    assert "refuted" in published()
    assert plan().action == "REUSE"
    resume(run_id)
    assert answers == ["undecided"], "the same code keeps its decision"

    _append(copy / SOURCES / "lean/determination/rules.py")
    assert (plan().action, "input identity changed" in plan().reasons) == ("RUN", True)
    resume(run_id)
    assert answers == [] and "undecided" in published() and "refuted" not in published()
    assert plan().action == "REUSE"
