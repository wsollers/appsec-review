"""What the job writes for the next run starts it, and starts it with everything."""
from __future__ import annotations

import tomllib
from pathlib import Path, PurePosixPath

import pytest

from appsec_review.jobs.job_lean_model_generation.previous import load_previous
from appsec_review.jobs.job_lean_model_generation.settings import ModelGenerationSettings
from appsec_review.jobs.job_lean_round_record.records import next_run_settings, read_saved, round_folder
from appsec_review.lean.determination.bundle import save_bundle
from appsec_review.lean.determination.run_record import save_run

from ..lean_determination.runs import Run
from ..lean_determination.test_run_record import two_contracts


def saved(root: Path) -> tuple[Run, str]:
    """A saved run in the layout of the published artifacts, and its settings for the next run."""
    run = two_contracts()
    ref = save_run(root / "out/lean_run_record", run.saved, run.bundles)
    for row in run.bundles:
        save_bundle(root / "out/lean_round_bundle" / round_folder(row.contract_id), row)
    return run, next_run_settings(run.saved.record, ref.sha256, PurePosixPath("out/lean_run_record"),
                                  PurePosixPath("out/lean_round_bundle"))


def test_the_settings_for_the_next_run_give_it_the_whole_run(tmp_path: Path) -> None:
    run, text = saved(tmp_path)
    settings = ModelGenerationSettings.from_mapping(tomllib.loads(text))
    assert load_previous(settings, lambda path: tmp_path / path) == (run.saved, run.bundles)


@pytest.mark.parametrize("left_out", ["previous_run", "previous_rounds"])
def test_half_of_the_settings_are_refused(tmp_path: Path, left_out: str) -> None:
    _, text = saved(tmp_path)
    raw = tomllib.loads(text)
    if left_out == "previous_run":
        del raw["previous_run"]
    else:
        raw["previous_rounds"].pop()
    with pytest.raises(ValueError, match="only some claims|is missing"):
        load_previous(ModelGenerationSettings.from_mapping(raw), lambda path: tmp_path / path)


def test_a_job_of_the_same_run_reads_the_record_with_its_rounds(tmp_path: Path) -> None:
    run, _ = saved(tmp_path)
    assert read_saved(tmp_path / "out/lean_run_record", tmp_path / "out/lean_round_bundle") == (run.saved, run.bundles)
    with pytest.raises(ValueError, match="were not published"):
        read_saved(tmp_path / "out/lean_run_record", None)


def test_the_shared_inventory_is_one_object_but_every_copy_is_checked(tmp_path: Path) -> None:
    run, _ = saved(tmp_path)
    folders = tmp_path / "out/lean_run_record", tmp_path / "out/lean_round_bundle"
    inventory = run.bundles[0].inventory
    _, rounds = read_saved(*folders)
    assert [row.inventory for row in rounds] == [inventory, inventory]
    assert rounds[0].inventory is rounds[1].inventory
    copies = sorted(folders[1].glob(f"*/documents/{inventory.ref.sha256}.json"))
    assert len(copies) == 2
    for copy in copies:
        payload = copy.read_bytes()
        copy.write_bytes(payload.replace(b"release", b"releasf"))
        with pytest.raises(ValueError, match="was changed"):
            read_saved(*folders)
        copy.write_bytes(payload)
    assert read_saved(*folders) == (run.saved, run.bundles)
