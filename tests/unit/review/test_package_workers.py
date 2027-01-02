"""Building review packages in several processes gives what one process gives."""

from __future__ import annotations

import json
import os
import signal
from pathlib import Path

import pytest

from appsec_review.review.models import IntegrityError
from appsec_review.review.package_workers import SplitBuild, split_work
from appsec_review.review.packages import (
    PackageSettings,
    assemble_packages,
    publish_packages,
    verify_package_manifest,
)
from appsec_review.review.scope import accept_manifest
from tests.fixtures.inference_review.builder import build_accepted_index_set


def _three(live: int, waiting: int, size: int) -> int:
    return 3


def _scope(base: Path):
    return accept_manifest(build_accepted_index_set(base, publish_v1_packages=False).run_root)


def _files(folder: Path) -> dict[str, bytes]:
    return {path.relative_to(folder).as_posix(): path.read_bytes() for path in folder.rglob("*") if path.is_file()}


def test_results_come_back_in_order_from_more_than_one_process() -> None:
    results = split_work(600, lambda item: (item, os.getpid()), what="numbers", allowed=_three)
    assert [item for item, _ in results] == list(range(600))
    assert os.getpid() not in {pid for _, pid in results}


def test_the_number_of_processes_follows_what_is_allowed(monkeypatch) -> None:
    monkeypatch.setattr("appsec_review.review.package_workers._ADD_SECONDS", 0.01)
    asked = []

    def first_three_then_one(live: int, waiting: int, size: int) -> int:
        asked.append(live)
        return 3 if len(asked) < 3 else 1

    assert split_work(2000, lambda item: sum(range(20_000)) and item, what="numbers",
                      allowed=first_three_then_one) == list(range(2000))
    assert max(asked) > 1 and asked[-1] == 1


def test_the_error_of_one_item_is_raised_by_the_caller() -> None:
    def work(item: int) -> int:
        if item == 70:
            raise IntegrityError("item 70 is broken")
        return item

    with pytest.raises(IntegrityError, match="item 70 is broken"):
        split_work(100, work, what="numbers", allowed=_three)


def test_a_process_that_dies_is_named_and_nothing_is_returned() -> None:
    def work(item: int) -> int:
        if item == 30:
            os.kill(os.getpid(), signal.SIGKILL)
        return item

    with pytest.raises(ChildProcessError, match="numbers.*SIGKILL"):
        split_work(100, work, what="numbers", allowed=_three)


@pytest.mark.parametrize("scanner_blind", [False, True])
def test_a_split_build_is_the_build_of_one_process(tmp_path: Path, scanner_blind: bool) -> None:
    scope = _scope(tmp_path / "run")
    settings = PackageSettings()
    options = {"document_navigation": True, "scanner_blind": scanner_blind}
    one = assemble_packages(scope, settings, **options)
    assert one.packages
    publish_packages(one, tmp_path / "one")

    split = SplitBuild(tmp_path / "split", allowed=_three, min_items=1)
    several = assemble_packages(scope, settings, split=split, **options)
    manifest = publish_packages(several, tmp_path / "split", allowed=_three)

    assert _files(tmp_path / "split") == _files(tmp_path / "one")
    assert several.manifest == one.manifest
    assert [package.package_id for package in several.packages] == [package.package_id for package in one.packages]
    assert verify_package_manifest(manifest) == json.loads(manifest.read_bytes())


def test_several_processes_find_a_changed_package(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr("appsec_review.review.packages.MIN_ITEMS", 1)
    assembly = assemble_packages(_scope(tmp_path / "run"), PackageSettings())
    manifest = publish_packages(assembly, tmp_path / "out", allowed=_three)
    changed = tmp_path / "out" / "packages" / f"{assembly.packages[-1].package_id}.json"
    changed.chmod(0o644)
    changed.write_bytes(changed.read_bytes() + b" ")
    with pytest.raises(IntegrityError):
        verify_package_manifest(manifest, allowed=_three)