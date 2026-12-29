"""Which program stores belong to a run: by the identity of the C++ databases that its CodeQL job recorded."""
from __future__ import annotations

import json
from pathlib import Path
import sqlite3
import subprocess
import sys

import pytest

from appsec_review.config.vetting import VettingSettings
from appsec_review.jobs.artifacts import CODEQL_PLAN_AND_SUMMARY, TREE_SITTER_AST
from appsec_review.reachability import Builder, Function, Root, StoreError
from appsec_review.reachability.published import FOLDER, MANIFEST, publish_stores, published_stores
from appsec_review.reachability.store import FORMAT
from appsec_review.review.issue_gate import planned_vetting
from appsec_review.runtime.artifacts import Artifact, INSTANCE_STATUS_SCHEMA
from appsec_review.storage.atomic import file_sha256

SERVER, CLIENT = "a" * 64, "b" * 64


def _store(path: Path, origin: str = SERVER, *, build: str = "server", function: str = "main") -> Path:
    with Builder(path, build=build, producer="test", origin=origin) as builder:
        builder.add_functions([Function(function, function, "main.cpp", 1, 9, True, False)])
        builder.add_roots([Root(function, "main")])
        builder.finish()
    return path


def _run(folder: Path, *scopes: tuple[str, str, str | None, str]) -> Path:
    """A run whose CodeQL job recorded these databases: (scope, language, identity, status)."""
    rows = [{"scope_id": scope, "language": language, "database_identity": identity, "terminal_status": status}
            for scope, language, identity, status in scopes for _ in range(2)]  # one row per query profile
    (_completed(folder, CODEQL_PLAN_AND_SUMMARY) / "summary.json").write_text(json.dumps({"scopes": rows}))
    return folder


def _completed(folder: Path, artifact: Artifact) -> Path:
    """The output folder of ``artifact`` in a run whose producer completed."""
    instance = folder / "jobs" / artifact.job / "default"
    attempt = instance / "attempt_0001"
    output = attempt / "out" / artifact.name
    output.mkdir(parents=True)
    (attempt / "status.json").write_text(json.dumps({
        "schema": INSTANCE_STATUS_SCHEMA, "terminal_status": "SUCCEEDED"}))
    (instance / "current").symlink_to("attempt_0001")
    return output


def _cpp(scope: str, identity: str | None, status: str = "SUCCEEDED") -> tuple[str, str, str | None, str]:
    return scope, "cpp", identity, status


def test_a_run_finds_the_stores_of_its_cpp_databases(tmp_path: Path) -> None:
    metadata = tmp_path / "metadata"
    stores = [_store(tmp_path / "s"), _store(tmp_path / "t", build="tools", function="tool")]
    command = [sys.executable, "-m", "appsec_review.reachability", "publish", "--database-identity", SERVER,
               "--metadata-root", str(metadata)]
    for store in stores:
        command += ["--store", str(store)]
    subprocess.run(command, check=True, capture_output=True, text=True)
    publish_stores([_store(tmp_path / "other", CLIENT)], database_identity=CLIENT, metadata_root=metadata)

    run = _run(tmp_path / "run", _cpp("unit-1", SERVER), ("unit-2", "python", CLIENT, "SUCCEEDED"))
    found = published_stores(run, metadata)

    assert [row["build"] for row in found.rows] == ["server", "tools"]
    assert {row["database_identity"] for row in found.rows} == {SERVER}
    assert [path.parent.name for path in found.paths] == [SERVER, SERVER]
    assert found.gaps == ()
    assert found.identity() == published_stores(run, metadata).identity()


def test_new_stores_replace_the_old_ones_and_change_the_identity(tmp_path: Path) -> None:
    metadata, run = tmp_path / "metadata", _run(tmp_path / "run", _cpp("unit-1", SERVER))
    publish_stores([_store(tmp_path / "s")], database_identity=SERVER, metadata_root=metadata)
    before = published_stores(run, metadata)
    publish_stores([_store(tmp_path / "s")], database_identity=SERVER, metadata_root=metadata)
    assert published_stores(run, metadata).identity() == before.identity()

    publish_stores([_store(tmp_path / "s2", function="other")], database_identity=SERVER, metadata_root=metadata)
    after = published_stores(run, metadata)
    assert len(after.paths) == 1
    assert after.identity() != before.identity()
    assert not after.gaps


def test_a_store_with_the_same_content_doesnt_replace_the_file_that_a_run_names(tmp_path: Path) -> None:
    metadata, folder = tmp_path / "metadata", tmp_path / "metadata" / FOLDER / SERVER
    first = publish_stores([_store(tmp_path / "s")], database_identity=SERVER, metadata_root=metadata)
    same = _store(tmp_path / "t")
    with sqlite3.connect(same) as database:
        database.execute("PRAGMA user_version = 7")     # other bytes, same content
    assert publish_stores([same], database_identity=SERVER, metadata_root=metadata) == first
    (stored,) = folder.glob("*.sqlite")
    assert file_sha256(stored) == first["stores"][0]["sha256"] != file_sha256(same)

    stored.chmod(0o600)
    stored.write_bytes(b"damaged")
    again = publish_stores([same], database_identity=SERVER, metadata_root=metadata)
    assert file_sha256(stored) == again["stores"][0]["sha256"] == file_sha256(same)


def test_stores_that_cannot_be_published(tmp_path: Path) -> None:
    metadata = tmp_path / "metadata"
    with pytest.raises(StoreError, match="not from"):
        publish_stores([_store(tmp_path / "s", CLIENT)], database_identity=SERVER, metadata_root=metadata)
    with pytest.raises(StoreError, match="without an identity"):
        publish_stores([_store(tmp_path / "n", "")], database_identity=SERVER, metadata_root=metadata)
    with pytest.raises(StoreError, match="build name 'server'"):
        publish_stores([_store(tmp_path / "a"), _store(tmp_path / "b")], database_identity=SERVER, metadata_root=metadata)
    with pytest.raises(StoreError, match="64 hexadecimal"):
        publish_stores([_store(tmp_path / "x", "../up")], database_identity="../up", metadata_root=metadata)
    with pytest.raises(StoreError, match="no store"):
        publish_stores([], database_identity=SERVER, metadata_root=metadata)
    assert not (metadata / FOLDER / SERVER / MANIFEST).exists()


def test_a_database_without_a_usable_store_is_a_named_gap(tmp_path: Path) -> None:
    metadata = tmp_path / "metadata"
    run = _run(tmp_path / "run", _cpp("unit-1", SERVER), _cpp("unit-2", CLIENT), _cpp("unit-3", None, "FAILED"))
    publish_stores([_store(tmp_path / "s")], database_identity=SERVER, metadata_root=metadata)

    found = published_stores(run, metadata)
    assert len(found.paths) == 1
    assert [gap.split("reachability: ")[1] for gap in found.gaps] == [
        "the C++ database of unit-3 did not finish", f"no program store for the C++ database {CLIENT[:12]} of unit-2"]

    with found.paths[0].open("ab") as stream:
        stream.write(b"x")
    changed = published_stores(run, metadata)
    assert changed.paths == ()
    assert "was changed" in changed.gaps[1]

    found.paths[0].unlink()
    assert "no program store" in published_stores(run, metadata).gaps[1]
    (metadata / FOLDER / SERVER / MANIFEST).write_text("[]")
    assert "no usable program store" in published_stores(run, metadata).gaps[1]


def test_the_same_build_name_in_two_databases_uses_only_one(tmp_path: Path) -> None:
    metadata = tmp_path / "metadata"
    publish_stores([_store(tmp_path / "s")], database_identity=SERVER, metadata_root=metadata)
    publish_stores([_store(tmp_path / "c", CLIENT)], database_identity=CLIENT, metadata_root=metadata)
    found = published_stores(_run(tmp_path / "run", _cpp("unit-1", SERVER), _cpp("unit-2", CLIENT)), metadata)
    assert [row["database_identity"] for row in found.rows] == [SERVER]
    [gap] = found.gaps
    assert "both have a build named server" in gap and "unit-2" in gap


def test_a_run_without_a_codeql_result_says_so(tmp_path: Path) -> None:
    (tmp_path / "run").mkdir()
    found = published_stores(tmp_path / "run", tmp_path / "metadata")
    assert (found.paths, found.rows) == ((), ())
    assert found.gaps == ("reachability: the run has no CodeQL result, so no C++ database",)


NOTHING = "reachability filters nothing, every issue that is severe enough goes on: "
NO_CPP = "reachability can't set any C++ finding aside: "


@pytest.mark.parametrize(("change", "again", "limits"), [
    ("none", (), []),
    ("not-published", (), [f"{NOTHING}no program store for the C++ database {SERVER[:12]} of unit-1"]),
    ("other-format", (), [f"{NOTHING}no usable program store (the store has format old and this version of the code reads "
                          f"{FORMAT}: load the export again with this version, or use the version that made the store) for the "
                          f"C++ database {SERVER[:12]} of unit-1"]),
    ("not-parsed", (), [f"{NO_CPP}the run has no tree-sitter output to check the lines with"]),
    ("not-parsed", (TREE_SITTER_AST.job,), []),
    ("none", (CODEQL_PLAN_AND_SUMMARY.job,), [f"{NOTHING}{CODEQL_PLAN_AND_SUMMARY.job} runs again, and a new C++ database "
                                              "has no program store until one is published for it"]),
], ids=["ready", "not-published", "other-format", "not-parsed", "parsed-again", "database-again"])
def test_the_plan_of_a_run_says_when_reachability_will_filter_nothing(tmp_path, monkeypatch, change, again, limits) -> None:
    metadata, run = tmp_path / "metadata", _run(tmp_path / "run", _cpp("unit-1", SERVER))
    if change != "not-published":
        with monkeypatch.context() as version:
            if change == "other-format":
                version.setattr("appsec_review.reachability.store.FORMAT", "old")
            publish_stores([_store(tmp_path / "s")], database_identity=SERVER, metadata_root=metadata)
    if change != "not-parsed":
        (_completed(run, TREE_SITTER_AST) / "part-0.sqlite").touch()

    planned = planned_vetting(VettingSettings(), run, metadata, again=again)
    assert planned["reachability_limits"] == limits
    assert (planned["severities"], planned["reachable_only"]) == (["critical", "high"], True)
    assert [row["build"] for row in planned["program_stores"]] == ([] if limits and limits[0].startswith(NOTHING) else ["server"])

    severity_only = planned_vetting(VettingSettings(reachable_only=False), run, metadata, again=again)
    assert severity_only["reachability_limits"] == []
