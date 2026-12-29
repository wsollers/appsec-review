"""``import`` takes over a store from another metadata folder only if the run would build the same one."""
from __future__ import annotations

import json
from pathlib import Path
import shutil

import pytest

from appsec_review.reachability.__main__ import main
from appsec_review.reachability.identity import EVIDENCE_FOLDER
from appsec_review.reachability.published import FOLDER, database_lock, published_stores
from appsec_review.runtime.artifacts import unseal_tree

from .support import CLIENT, SERVER, Run


@pytest.fixture
def elsewhere(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """A run, and the store that another host built for its database."""
    run = Run(tmp_path, monkeypatch)
    run.go()
    source = tmp_path / "other" / FOLDER / SERVER
    source.parent.mkdir(parents=True)
    shutil.move(run.store(), source)
    yield run, source
    unseal_tree(tmp_path)


def _import(run: Run, source: Path) -> int:
    return main(["import", "--from", str(source), "--run", str(run.root), "--metadata-root", str(run.metadata)])


def _manifest(source: Path) -> Path:
    (path,) = source.glob("manifest*.json")
    return path


def _change(source: Path, **producer: object) -> None:
    path = _manifest(source)
    document = json.loads(path.read_text())
    document["producer"].update(producer)
    path.write_text(json.dumps(document))


def test_the_store_is_taken_over_and_the_job_uses_it(elsewhere, capsys):
    run, source = elsewhere
    assert published_stores(run.root, run.metadata).paths == ()
    assert _import(run, source) == 0
    assert "it is the store that this run already names" in capsys.readouterr().out
    assert len(published_stores(run.root, run.metadata).paths) == 1
    run.containers.runs.clear()
    (document,) = run.go()["databases"]
    assert document["reused"] is True and document["rows"]["functions"] == 4 and run.containers.runs == []
    assert any("no compile list" in gap for gap in run.gaps()), "its warnings came with it"


@pytest.mark.parametrize("producer, message", [
    ({"pack": "0" * 64}, "another version of the queries"), ({"codeql": "2.1.0 abc"}, "another CodeQL release"),
    ({"builder": "0" * 64}, "another version of the code that builds stores"), ({"format": 0}, "another store format"),
    ({"keys": "k0"}, "another version of the function keys"),
    ({"inputs": "0" * 64}, "another source, declared entry points, accepted empty tables or binary evidence"),
    ({"missing": ["inputs"]}, "queries without a result: inputs"), ({"missing": None}, "queries without a result: unknown")])
def test_a_store_that_this_run_would_not_build_is_refused(elsewhere, capsys, producer, message):
    run, source = elsewhere
    _change(source, **producer)
    assert _import(run, source) != 0
    assert message in capsys.readouterr().err
    assert not run.store().exists()


def test_a_store_that_does_not_say_what_it_was_made_from_is_refused(elsewhere, capsys):
    run, source = elsewhere
    path = _manifest(source)
    path.write_text(json.dumps({key: value for key, value in json.loads(path.read_text()).items() if key != "producer"}))
    assert _import(run, source) != 0
    assert "it doesn't record what it was made from" in capsys.readouterr().err


def test_a_store_of_another_database_or_with_other_content_is_refused(elsewhere, capsys):
    run, source = elsewhere
    path = _manifest(source)
    good = path.read_text()
    path.write_text(good.replace(SERVER, CLIENT))
    assert _import(run, source) != 0
    assert "its manifest is for something else" in capsys.readouterr().err
    other = source.with_name(CLIENT)
    source.rename(other)
    assert _import(run, other) != 0
    assert f"no finished C++ CodeQL database with the identity {CLIENT}" in capsys.readouterr().err
    other.rename(source)
    path.write_text(good)
    (store,) = source.glob("*.sqlite")
    store.chmod(0o644)
    with store.open("ab") as stream:
        stream.write(b"x")
    assert _import(run, source) != 0
    assert "was changed" in capsys.readouterr().err
    assert not run.store().exists()


def test_a_run_whose_job_has_finished_with_another_store_is_told_to_run_the_job_again(tmp_path, monkeypatch, capsys):
    source = Run(tmp_path / "other", monkeypatch)
    source.go()
    run = Run(tmp_path / "mine", monkeypatch)
    run.containers.fail("inputs")
    assert run.go()["databases"][0]["producer"]["missing"] == ["inputs"]
    before = published_stores(run.root, run.metadata).identity()

    assert _import(run, source.store()) == 0
    assert "has already finished without this store" in capsys.readouterr().out
    assert published_stores(run.root, run.metadata).identity() == before, "what the run accepted has not changed"
    run.containers.runs.clear()
    (document,) = run.go()["databases"]
    assert document["reused"] is True and document["rows"]["functions"] == 4 and run.containers.runs == []
    assert published_stores(run.root, run.metadata).identity() == published_stores(source.root, source.metadata).identity()
    unseal_tree(tmp_path)


def test_a_store_with_an_accepted_empty_table_is_taken_only_by_a_run_that_accepts_it_too(tmp_path, monkeypatch, capsys):
    entry = f"{SERVER}:input_parameters"
    source = Run(tmp_path / "other", monkeypatch, accepted_empty_tables=[entry])
    source.go()
    for name, accepted, taken in (("without", [f"{CLIENT}:input_parameters"], False), ("with", [entry], True)):
        run = Run(tmp_path / name, monkeypatch, accepted_empty_tables=accepted)
        run.go()
        shutil.move(run.store(), tmp_path / f"{name}-store")
        capsys.readouterr()
        assert (_import(run, source.store()) == 0) is taken
        assert ("accepted empty tables" in capsys.readouterr().err) is not taken
    unseal_tree(tmp_path)


def test_a_store_is_not_taken_over_while_another_process_makes_one(elsewhere, capsys):
    run, source = elsewhere
    with database_lock(run.metadata, SERVER):
        assert _import(run, source) != 0
    assert "another process is making the store of the database" in capsys.readouterr().err
    assert _import(run, source) == 0


def test_evidence_that_only_this_host_has_makes_the_store_another_one(elsewhere, capsys):
    run, source = elsewhere
    folder = run.metadata / EVIDENCE_FOLDER / SERVER
    folder.mkdir(parents=True)
    (folder / "binaries.txt").write_text("1" * 64 + "\n")
    assert _import(run, source) != 0
    assert "binary evidence" in capsys.readouterr().err