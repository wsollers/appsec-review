"""Naming a pipeline run, after comparing its contracts with the fixed entry list."""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import replace
import hashlib
import json
from pathlib import Path
import subprocess
from typing import Any

import pytest

from appsec_review.jobs.job_lean_model_generation.project import folder_identity
from appsec_review.lean.determination import vocabulary as V
from appsec_review.lean.determination.component import ComponentContract, ContractFunction
from appsec_review.lean.determination.identity import SnapshotRef
from appsec_review.reporting.formalization_entries import compare_entries, main
from tests.unit.lean_determination.examples import Target

HERE, OTHER = "1" * 40, "2" * 40
ENTRY, INTERNAL = V.FunctionRole.ENTRY, V.FunctionRole.INTERNAL


def function(name: str, role: V.FunctionRole = ENTRY, path: str = "src/a.cpp") -> ContractFunction:
    return replace(Target().contract.functions[0], function_id=name, role=role, qualified_name=f"demo::{name}(int)",
                   linkage_name=f"_Z{name}", source_path=path, preconditions=())


def contract(name: str, commit: str | None, *functions: ContractFunction) -> ComponentContract:
    return replace(Target().contract, contract_id=name, functions=functions, interfaces=(), assumptions=(),
                   snapshot=SnapshotRef("demo", name, "sha256-tree", "0" * 64, commit))


def entry_list(commit: str | None = HERE, *, entries: str = "", internal: str = "", **extra: Any) -> dict[str, Any]:
    names = {"entries": entries.split(), "internal": internal.split()}
    return {**({"git_sha": commit} if commit else {}), **extra, **{role: [
        {"source_path": "src/a.cpp", "linkage_name": f"_Z{name}", "name": name} for name in rows]
        for role, rows in names.items()}}


@pytest.fixture
def source(tmp_path: Path) -> Path:
    (tmp_path / "target/src").mkdir(parents=True)
    (tmp_path / "target/src/a.cpp").write_text("int parse(int); int check(int);\n", encoding="utf-8")
    for row in Target().contract.functions:
        (tmp_path / "target" / row.source_path).touch()
    return tmp_path / "target"


def names(keys: tuple[tuple[str, str], ...]) -> str:
    return " ".join(name.removeprefix("_Z") for _, name in keys)


def test_added_missing_and_changed_functions_are_told_apart(source: Path) -> None:
    found = compare_entries(entry_list(entries="parse", internal="check gone"), (
        contract("one", HERE, function("parse"), function("check")), contract("two", HERE, function("fresh"))), source)
    assert (names(found.added), names(found.missing), names(found.changed)) == ("fresh", "gone", "check")


def test_the_contract_that_answers_in_the_run_decides_the_role(source: Path) -> None:
    listed = entry_list(entries="parse")
    here, other = contract("here", HERE, function("parse")), contract("other", OTHER, function("parse", INTERNAL))
    assert compare_entries(listed, (here, other), source).changed == ()
    second = replace(here, contract_id="second", functions=(function("parse", INTERNAL),))
    found = compare_entries(listed, (here, second), source)
    assert names(found.changed) == names(found.unanswered) == "parse"
    found = compare_entries(entry_list(None, entries="parse"), (here, other), source)
    assert names(found.changed) == "parse"


def test_a_function_only_another_commit_has_does_not_count(source: Path) -> None:
    listed, here = entry_list(entries="parse"), contract("here", HERE, function("parse"))
    other = contract("other", OTHER, function("later"), function("moved", path="src/new.cpp"), function("check"))
    found = compare_entries(listed, (here, other), source)
    assert (names(found.added), found.not_here) == ("check", 2)


def configured(checkout: Path, **settings: str) -> None:
    """The settings of the model job in the checkout's configuration file."""
    rows = {"target": "", "contracts_dir": "contracts", "other_projects_tool_id": "", **settings}
    (checkout / "appsec-review.toml").write_text("\n".join(
        ["[jobs.job_lean_model_generation.settings]", *(f"{key} = {json.dumps(value)}" for key, value in rows.items())]),
        encoding="utf-8")


def pinned(checkout: Path, name: str, digest: str) -> None:
    (checkout / "deploy/dagster").mkdir(parents=True, exist_ok=True)
    (checkout / "deploy/dagster/host-pins.toml").write_text(
        f'schema = "appsec-review/host-pins/1"\npreinstalled_runtimes = []\n[images]\n"{name}" = "sha256:{digest}"\n',
        encoding="utf-8")


@pytest.fixture
def name_run(tmp_path: Path, source: Path) -> Callable[..., int]:
    """Run the command on a small pipeline checkout. ``change`` edits the registry first."""
    checkout, root = tmp_path / "pipeline", tmp_path / "root"
    (checkout / "contracts").mkdir(parents=True)
    (checkout / "data/lean/libraries").mkdir(parents=True)
    (checkout / "contracts/packets.json").write_text(json.dumps(Target().contract.to_dict()), encoding="utf-8")
    configured(checkout)
    for step in (["init", "-q"], ["-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "--allow-empty", "-m", "x"]):
        subprocess.run(["git", "-C", str(checkout), *step], check=True)
    (root / "data/lean/evaluation").mkdir(parents=True)
    rows = Target().contract.functions
    listed = {"contracts": ["packets"], **{key: [
        {"source_path": row.source_path, "linkage_name": row.linkage_name, "name": row.qualified_name}
        for row in rows if row.role is role] for key, role in (("entries", ENTRY), ("internal", INTERNAL))}}

    def run(*extra: str, change: Callable[[dict[str, Any]], Any] = lambda raw: None, copied: bool = True,
            **lists: Any) -> int:
        made = {key: value for key, value in {**listed, **lists}.items() if copied or key != "contracts"}
        (tmp_path / "entries.json").write_text(json.dumps(made), encoding="utf-8")
        digest = hashlib.sha256((tmp_path / "entries.json").read_bytes()).hexdigest()
        path = root / "data/lean/evaluation/registry.json"
        registry = json.loads(path.read_text(encoding="utf-8")) if path.is_file() else {
            "rounds": [{"list_id": "L", "target": Target().contract.snapshot.target}], "required_commits": []}
        registry["entry_lists"] = [{"list_id": "L", "snapshot_id": "v1", "sha256": digest}]
        change(registry)
        path.write_text(json.dumps(registry), encoding="utf-8")
        return main(["L", "run-1", "--snapshot", "v1", "--entries", str(tmp_path / "entries.json"), "--source",
                     str(source), "--pipeline", str(checkout), "--contracts-dir", "contracts", "--root", str(root), *extra])

    return run


def registered(tmp_path: Path) -> dict[str, Any]:
    return json.loads((tmp_path / "root/data/lean/evaluation/registry.json").read_text(encoding="utf-8"))["rounds"][0]


def test_a_run_is_named_once_and_a_repair_adds_its_commit(tmp_path: Path, name_run: Callable[..., int]) -> None:
    with pytest.raises(SystemExit):
        name_run("--repair")
    assert name_run() == 0
    [row] = registered(tmp_path)["runs"]
    folders = tmp_path / "pipeline/contracts", tmp_path / "pipeline/data/lean/libraries"
    assert row["contracts_sha256"] == folder_identity(*folders) and len(row["pipeline_commit"]) == 40
    assert (row["snapshot_id"], row["target"], row["contracts_dir"]) == ("v1", "", "contracts")
    with pytest.raises(SystemExit):
        name_run()
    (folders[1] / "glibc.json").write_text("{}", encoding="utf-8")
    assert name_run("--repair") == 0
    [again] = registered(tmp_path)["runs"]
    assert again["repaired_commits"] == [row["pipeline_commit"]]
    assert again["contracts_sha256"] == folder_identity(*folders) != row["contracts_sha256"]


@pytest.mark.parametrize("lists, change, said", [
    ({"entries": []}, lambda raw: None, "is not on the list"),
    ({}, lambda raw: raw.update(required_commits=[{"commit": OTHER}]), f"the pipeline lacks {OTHER}"),
    ({}, lambda raw: raw.update(required_commits=[{"commit": None, "still_missing": "the build fix"}]), "the build fix"),
], ids=["function", "commit", "fix-to-come"])
def test_a_run_that_does_not_fit_is_not_named(
        tmp_path: Path, name_run: Callable[..., int], capsys: pytest.CaptureFixture[str], lists: dict[str, Any],
        change: Callable[[dict[str, Any]], Any], said: str) -> None:
    assert name_run(change=change, **lists) == 1
    assert said in capsys.readouterr().out and not registered(tmp_path).get("runs")


def test_a_fix_for_continued_runs_is_needed_only_by_a_run_that_continues_another(
        tmp_path: Path, name_run: Callable[..., int], capsys: pytest.CaptureFixture[str]) -> None:
    def later(raw: dict[str, Any]) -> None:
        raw["required_commits"] = [{"commit": None, "continued_only": True, "still_missing": "the round fix"}]

    assert name_run("--continues", "run-0", change=later) == 1 and "the round fix" in capsys.readouterr().out
    assert name_run(change=later) == 0
    assert "continues" not in registered(tmp_path)["runs"][0]


def test_a_fix_for_repaired_runs_is_only_a_reminder(name_run: Callable[..., int],
                                                    capsys: pytest.CaptureFixture[str]) -> None:
    def later(raw: dict[str, Any]) -> None:
        raw["required_commits"] = [{"commit": None, "repaired_only": True, "still_missing": "the resume fix"}]

    assert name_run(change=later) == 0
    assert "the resume fix" not in capsys.readouterr().out
    assert name_run("--repair") == 0
    assert "note: for a repaired run, the pipeline lacks the resume fix" in capsys.readouterr().out


def test_a_run_that_continues_another_is_named_as_such(tmp_path: Path, name_run: Callable[..., int]) -> None:
    assert name_run("--continues", "run-0") == 0
    assert registered(tmp_path)["runs"][0]["continues"] == "run-0"


def test_only_a_list_copied_from_contracts_needs_one_for_each_function(name_run: Callable[..., int]) -> None:
    listed = {key: [{"source_path": row.source_path, "linkage_name": row.linkage_name, "function": row.qualified_name}
                    for row in Target().contract.functions if row.role is role]
              for key, role in (("entries", ENTRY), ("internal", INTERNAL))}
    listed["internal"].append({"source_path": "src/b.cpp", "linkage_name": "_Zb", "function": "b"})
    assert name_run(**listed) == 1
    assert name_run(copied=False, **listed) == 0


def test_other_source_a_replaced_list_and_an_edited_checkout_are_refused(
        tmp_path: Path, name_run: Callable[..., int], capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit):
        name_run(change=lambda raw: raw["entry_lists"][0].update(replaced="It was extended."))
    with pytest.raises(SystemExit):
        name_run("--source", str(tmp_path))
    assert "is not the source of this list" in capsys.readouterr().err
    subprocess.run(["git", "-C", str(tmp_path / "pipeline"), "add", "contracts"], check=True)
    assert name_run() == 1 and "not committed" in capsys.readouterr().out


def test_the_configuration_must_have_the_settings_that_are_registered(
        tmp_path: Path, name_run: Callable[..., int], capsys: pytest.CaptureFixture[str]) -> None:
    checkout = tmp_path / "pipeline"
    configured(checkout, contracts_dir="elsewhere")
    assert name_run() == 1 and "contracts_dir of job_lean_model_generation to 'elsewhere'" in capsys.readouterr().out
    configured(tmp_path)
    assert name_run("--config", str(tmp_path / "appsec-review.toml")) == 0


def test_a_target_with_other_projects_needs_the_image_that_can_build_them(
        tmp_path: Path, name_run: Callable[..., int], capsys: pytest.CaptureFixture[str],
        monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("APPSEC_REVIEW_HOST_PINS", raising=False)
    checkout, image = tmp_path / "pipeline", {"tool_id": "tool-more", "name": "review/more:1", "sha256": "a" * 64}

    def refused(target: str = Target().contract.snapshot.target) -> str:
        code = name_run(change=lambda raw: raw.update(other_projects_image={target: image}))
        said = capsys.readouterr().out
        assert code == ("REFUSED" in said)
        return said if code else ""

    said = refused()
    assert "other_projects_tool_id of job_lean_model_generation to ''" in said and "host pins are missing" in said
    configured(checkout, other_projects_tool_id="tool-more")
    pinned(checkout, "review/other:1", "a" * 64)
    assert "give no image for review/more:1" in refused()
    pinned(checkout, "review/more:1", "b" * 64)
    assert f"give sha256:{'b' * 64} for review/more:1" in refused()
    pinned(checkout, "review/more:1", "a" * 64)
    assert not refused()


def test_an_image_for_another_target_is_not_needed(name_run: Callable[..., int]) -> None:
    assert name_run(change=lambda raw: raw.update(other_projects_image={"another": {}})) == 0
