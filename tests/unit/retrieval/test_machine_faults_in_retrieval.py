"""A fault of the machine is raised by the retrieval layer and never answered as "no source" or "no such index"."""
from contextlib import contextmanager
import errno
import json
from pathlib import Path
import sqlite3
from types import SimpleNamespace

import pytest

from appsec_review.retrieval import RetrievalCore, cfg_index, cpg_index, dfd_guidance
from appsec_review.retrieval import core as core_module
from appsec_review.retrieval.cpg_index import GraphLookupUnavailable
from appsec_review.runtime import artifacts
from appsec_review.runtime.registry import builtin_registry
from tests.test_retrieval_code_graph import RUN_ID, build_graph_run

FULL = OSError(errno.EMFILE, "too many open files")
CONTENT = [FileNotFoundError(errno.ENOENT, "no such file"), PermissionError(errno.EACCES, "refused"),
           OSError(errno.ENAMETOOLONG, "name too long"), ValueError("source exceeds excerpt verification bound")]


def raising(error):
    def fails(*_args, **_options):
        raise error
    return fails


@pytest.mark.parametrize("error", [FULL, *CONTENT], ids=repr)
def test_source_that_could_not_be_opened_is_no_missing_source(tmp_path, monkeypatch, error):
    runs, ids = build_graph_run(tmp_path)
    with RetrievalCore(runs, RUN_ID) as core:
        monkeypatch.setattr(core, "_source_data", raising(error))
        if error is FULL:
            for read in (core.read_source_lines, core.read_excerpt):
                with pytest.raises(OSError) as raised:
                    read(identity=ids["file"])
                assert raised.value is error
        else:
            assert core.read_source_lines(identity=ids["file"]) == (None, str(error))
            excerpt = core.read_excerpt(identity=ids["file"])
            assert not excerpt["results"] and str(error) in excerpt["coverage_gaps"]


def manifests(tmp_path, monkeypatch, error):
    """Both ways to find a finished job's manifest, when the file of the manifest gives ``error``."""
    finished = tmp_path / "jobs/job_document_issue_analysis/default/attempt_0001"
    manifest = finished / "out/document_navigation/retrieval-manifest.json"
    manifest.parent.mkdir(parents=True)
    manifest.write_text(json.dumps({"schema": "other"}), encoding="utf-8")
    builtin_registry()  # Its modules are imported before every read fails.
    monkeypatch.setattr(artifacts, "completed_instances", lambda _root, job: [
        ("default", finished, {})] if job == "job_document_issue_analysis" else [])
    monkeypatch.setattr(Path, "read_text", raising(error))
    monkeypatch.setattr(core_module, "read_file_text", raising(error), raising=False)
    monkeypatch.setattr("appsec_review.storage.validation.read_file_text", raising(error), raising=False)
    return (lambda: core_module._resolve_immutable_accepted_manifest(tmp_path),
            lambda: core_module._instance_manifest_roots(tmp_path, ["job_document_issue_analysis"]))


@pytest.mark.parametrize("way", [0, 1], ids=["accepted", "upstream"])
@pytest.mark.parametrize("error", [FULL, *CONTENT], ids=repr)
def test_a_manifest_that_could_not_be_opened_is_not_skipped(tmp_path, monkeypatch, error, way):
    find = manifests(tmp_path, monkeypatch, error)[way]
    if error is FULL:
        with pytest.raises(OSError, match="too many open files"):
            find()
    else:
        assert not find()


@pytest.mark.parametrize("error", [FULL, *CONTENT[:3]], ids=repr)
def test_the_reference_catalog_is_not_left_out_for_the_rest_of_the_process(tmp_path, monkeypatch, error):
    dfd_guidance._catalog.cache_clear()
    monkeypatch.setattr(Path, "open", raising(error))
    if error is FULL:
        with pytest.raises(OSError, match="too many open files"):
            dfd_guidance._catalog(tmp_path, "0" * 64, "1" * 64)
        assert dfd_guidance._catalog.cache_info().currsize == 0
    else:
        assert dfd_guidance._catalog(tmp_path, "0" * 64, "1" * 64) is None
    dfd_guidance._catalog.cache_clear()


DISK = sqlite3.OperationalError("disk I/O error")
GARBLED = sqlite3.DatabaseError("file is not a database")


@pytest.mark.parametrize("error", [DISK, GARBLED], ids=repr)
def test_a_lookup_file_on_a_failing_disk_is_not_called_unreadable(tmp_path, monkeypatch, error):
    file = tmp_path / "lookup.sqlite"
    file.touch()
    monkeypatch.setattr(cpg_index, "lookup_path", lambda *_args: file)
    monkeypatch.setattr(cpg_index, "_connect", raising(error))
    with pytest.raises(sqlite3.OperationalError if error is DISK else GraphLookupUnavailable):
        with cpg_index.open_lookup(SimpleNamespace(run_root=tmp_path), [{"sha256": "a" * 64}], cpg_index.GRAPH_LOOKUP, 0.0):
            pytest.fail("the lookup opened")


@pytest.mark.parametrize("error", [DISK, GARBLED], ids=repr)
def test_functions_on_a_failing_disk_are_not_called_unreadable(monkeypatch, error):
    @contextmanager
    def opened(*_args):
        yield None, {}
    monkeypatch.setattr(cfg_index, "open_lookup", opened)
    monkeypatch.setattr(cfg_index, "read_packed", raising(error))
    with pytest.raises(sqlite3.OperationalError if error is DISK else GraphLookupUnavailable):
        cfg_index.find_functions(None, {}, 0.0, [], [], 1)
