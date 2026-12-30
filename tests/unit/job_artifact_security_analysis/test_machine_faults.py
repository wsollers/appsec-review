"""A fault of the machine is no property of an artifact: not a corrupt archive, not a scanner that is unavailable."""
from collections.abc import Callable
import errno
import gzip
import io
import tarfile
from typing import Any
import zipfile

import pytest

from appsec_review.jobs import archives
from appsec_review.jobs.job_artifact_security_analysis import formats, job
from appsec_review.jobs.job_artifact_security_analysis import scanners as scanners_module
from appsec_review.jobs.job_artifact_security_analysis.scanners import ContainerScannerRunner
from appsec_review.machine_faults import MachineFault
from appsec_review.storage.shared import SharedArtifacts, publication_scope_for_owner

from .test_job_graph import ROOT, _seed_artifact, _unit_context

FULL = OSError(errno.EMFILE, "too many open files")
GARBLED = gzip.BadGzipFile("not a gzip file")


def raising(error: Exception) -> Callable[..., Any]:
    def fails(*_args: Any, **_options: Any) -> Any:
        raise error
    return fails


def probed(files, _monkeypatch, error):
    return formats._classify_compressed_stream(files / "a.gz", "gzip", raising(error), effective_name="a.gz", declared="",
                                               producer_family="")["corrupt"]


def observed(files, monkeypatch, error):
    monkeypatch.setattr(formats.gzip, "open", raising(error))
    return formats._read_observation_payload(files / "a.gz", {"compression": "gzip"}, max_bytes=64, check_truncation=False)[2]


@pytest.mark.parametrize("read", [probed, observed], ids=lambda read: read.__name__)
def test_a_compressed_stream_that_could_not_be_opened_is_not_corrupt(tmp_path, monkeypatch, read):
    with pytest.raises(OSError) as raised:
        read(tmp_path, monkeypatch, FULL)
    assert raised.value is FULL
    assert read(tmp_path, monkeypatch, GARBLED)


def runner(run_root):
    run_root.mkdir()
    return ContainerScannerRunner(ROOT, run_root, run_root / "scratch")


def test_a_fault_while_the_image_is_looked_up_is_no_missing_scanner(tmp_path, monkeypatch):
    scanner = runner(tmp_path / "run")
    refused = RuntimeError("the image could not be inspected")
    monkeypatch.setattr(scanner.executor, "resolve_image", raising(refused))
    refused.__cause__ = FULL
    with pytest.raises(MachineFault, match="too many open files"):
        scanner.identity("syft", {})
    assert not scanner._identities
    refused.__cause__ = None
    assert "pinned scanner image unavailable" in scanner.identity("syft", {})["unavailable"]


def test_a_fault_while_a_feed_is_verified_is_no_missing_database(tmp_path, monkeypatch):
    scanner = runner(tmp_path / "run")
    monkeypatch.setattr(scanner.executor, "resolve_image", lambda *_args: "sha256:" + "a" * 64)
    monkeypatch.setattr(scanners_module.grype_feed, "consumer_settings", raising(FULL))
    with pytest.raises(OSError, match="too many open files"):
        scanner.identity("grype", {})
    assert not scanner._identities
    monkeypatch.setattr(scanners_module.grype_feed, "consumer_settings", raising(FileNotFoundError(errno.ENOENT, "no feed")))
    assert "database unavailable: FileNotFoundError" in scanner.identity("grype", {})["unavailable"]


def test_a_scan_that_the_machine_ended_is_not_a_finished_scan(tmp_path):
    unit, _ = _unit_context(tmp_path / "run", unit_id="analyze.syft")
    artifact = _seed_artifact(unit.job.run_root)
    with publication_scope_for_owner(SharedArtifacts.for_job(unit.job)):
        with pytest.raises(OSError, match="too many open files"):
            job._scan_one(unit, artifact, "syft", raising(FULL))
        scan = job._scan_one(unit, artifact, "syft", raising(ValueError("odd report")))
    assert any("scanner parse or execution failure: ValueError" in gap for gap in scan["gaps"])


def packed(folder, kind):
    place = folder / f"package.{kind}"
    if kind == "zip":
        with zipfile.ZipFile(place, "w") as archive:
            archive.writestr("app/readme.txt", "text")
    else:
        with tarfile.open(place, "w:gz") as archive:
            member = tarfile.TarInfo("app/readme.txt")
            member.size = 4
            archive.addfile(member, io.BytesIO(b"text"))
    return place


def risks(place):
    return formats._packaged_archive_risks(place, formats.ArchiveLimits())


@pytest.mark.parametrize("read", [formats.inspect_archive, risks], ids=["members", "risks"])
@pytest.mark.parametrize("kind", ["zip", "tgz"])
@pytest.mark.parametrize("fault", [FULL, OSError(errno.EIO, "disk")], ids=["open", "read"])
def test_one_fault_while_the_format_is_looked_up_is_no_corrupt_archive(tmp_path, monkeypatch, read, kind, fault):
    place = packed(tmp_path, kind)
    expected = read(place)
    faults, file = [fault], io.FileIO

    class Fails(file):
        def __init__(self, path):
            if faults and fault is FULL:
                raise faults.pop()
            super().__init__(path)

        def readinto(self, buffer):
            if faults:
                raise faults.pop()
            return super().readinto(buffer)

        def readall(self):
            if faults:
                raise faults.pop()
            return super().readall()

    monkeypatch.setattr(archives.io, "FileIO", Fails)
    with pytest.raises(OSError) as raised:
        read(place)
    assert raised.value is fault and not faults
    assert read(place) == expected
    place.write_bytes(b"no archive" * 100)
    assert "corrupt" in repr(read(place)) or "inspection incomplete" in repr(read(place))
