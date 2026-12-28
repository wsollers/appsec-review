"""Libraries that prebuilt Java archives in the target name themselves."""

from __future__ import annotations

import io
import json
from pathlib import Path
import sqlite3
import zipfile

import pytest

from appsec_review.jobs.job_dependency_intelligence import archives as module
from appsec_review.jobs.job_dependency_intelligence import job as job_module
from appsec_review.jobs.job_dependency_intelligence.native_advisories import LookupBounds, lookup, select_components
from appsec_review.jobs.job_dependency_intelligence.reachability import (
    _resolve_osv_source, evaluate_sca_reachability,
)
from appsec_review.jobs.job_dependency_intelligence.resolution import normalize_dependencies
from appsec_review.storage import atomic_bytes, atomic_json, file_sha256
from tests.unit.job_dependency_intelligence.test_native_advisories import snapshot  # noqa: F401
from tests.unit.job_dependency_intelligence.test_publication_contract import _context, _owner_scope, _unit
from tests.unit.job_dependency_intelligence.test_sca_reachability import _build_osv_sqlite, _pin

SOURCE = "a" * 64
DRIVER = ("Manifest-Version: 1.0\r\nImplementation-Title: Example Driver/J\r\nImplementation-Version: 8.0.\r\n 12\r\n"
          "Implementation-Vendor-Id: com.exampledb\r\nImplementation-Vendor: Bigcorp\r\n"
          "Specification-Title: JDBC\r\nSpecification-Version: 4.2\r\n\r\nName: other\r\nImplementation-Title: no\r\n")


def _jar(entries: dict[str, str | bytes]) -> bytes:
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w", zipfile.ZIP_DEFLATED) as target:
        for name, value in entries.items():
            target.writestr(name, value)
    return stream.getvalue()


def _pom(group: str, artifact: str, version: str) -> dict[str, str]:
    return {f"META-INF/maven/{group}/{artifact}/pom.properties":
            f"#made by a build\r\nversion={version}\r\ngroupId={group}\r\nartifactId={artifact}\r\n"}


def _advisory(name: str, fixed: str, identity: str, **extra) -> dict:
    return {"id": identity, "affected": [{
        "package": {"ecosystem": "Maven", "name": name},
        "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": fixed}]}]}], **extra}


def _read(run_root: Path, files: dict[str, bytes], published=None, uncatalogued=()):
    rows = []
    for index, (path, data) in enumerate(files.items()):
        atomic_bytes(run_root / f"objects/{index}", data)
        rows.append({"path": f"objects/{index}", "target_relative_path": path, "delivery_status": "unknown",
                     "sha256": file_sha256(run_root / f"objects/{index}"), "domain": "target",
                     "root_id": "target", "evidence_source": {
                         "artifact": {"path": "inventory.json", "sha256": SOURCE, "size_bytes": 1},
                         "json_pointer": f"/{index}"}})
    return module.read_archives(run_root, rows, published=published, uncatalogued=uncatalogued), rows


def _normalized(inventory):
    return normalize_dependencies((), inventory.packages, (), supported_hosts=("github.com",), max_dependencies=50)[0]


def _kinds(inventory) -> dict[str, list[str]]:
    found: dict[str, list[str]] = {}
    for gap in inventory.gaps:
        found.setdefault(gap["kind"], []).append(gap["detail"])
    return found


def test_shaded_archive_yields_one_component_per_stated_coordinate(tmp_path):
    inventory, rows = _read(tmp_path, {r"tools\agent.jar": _jar(
        {**_pom("org.example", "codec", "1.6"), **_pom("org.example.net", "wire", "2.0.1"),
         "org/example/A.class": b"x"})})
    values = {item["purl"]: item for item in _normalized(inventory)}
    assert sorted(values) == ["pkg:maven/org.example.net/wire@2.0.1", "pkg:maven/org.example/codec@1.6"]
    evidence = values["pkg:maven/org.example/codec@1.6"]["observations"][0]["archive_evidence"]
    assert evidence["archive_path"] == r"tools\agent.jar" and evidence["archive_sha256"] == rows[0]["sha256"]
    assert evidence["member"] == "META-INF/maven/org.example/codec/pom.properties"
    assert (evidence["identity"], evidence["role"], evidence["delivery_status"]) == ("coordinate", "bundled", "unknown")
    # The archive's own code stays unnamed, and that is said.
    assert "names 2 bundled libraries but not itself" in _kinds(inventory)["archive_identity_incomplete"][0]


def test_file_name_alone_never_identifies_and_every_loss_is_named(tmp_path):
    empty = _jar({"META-INF/MANIFEST.MF": "Main-Class: app.Main\n", "app/Main.class": b"x"})
    inventory, _ = _read(tmp_path, {
        "lib/widget-3.1.jar": empty, "lib/broken-1.0.jar": b"not a zip\0",
        "lib/codec-1.6-sources.jar": _jar({**_pom("org.example", "codec", "1.6"), "A.java": "class A {}"}),
        "lib/codec-1.6-javadoc.jar": _jar({"index.html": "x"}),
        "lib/unset-1.0.jar": _jar(_pom("org.example", "unset", "${project.version}")),
    }, uncatalogued=[{"path": "lib/huge.war", "reason": "file_too_large"}, {"path": "a.txt", "reason": "x"}])
    kinds = _kinds(inventory)
    assert [(item["name"], item["version"]) for item in inventory.packages] == [("org.example:unset", None)]
    assert "lib/widget-3.1.jar" in kinds["archive_unidentified"][0]
    assert "Unconfirmed file-name candidate: widget 3.1" in kinds["archive_unidentified"][0]
    assert sorted(item.split()[1] for item in kinds["archive_unreadable"]) == ["lib/broken-1.0.jar", "lib/huge.war"]
    assert len(kinds["archive_companion_skipped"]) == 1
    assert "2 source or documentation" in kinds["archive_companion_skipped"][0]
    assert "codec-1.6-sources.jar" in kinds["archive_companion_skipped"][0]
    assert "without a usable version" in kinds["archive_identity_incomplete"][0]
    assert len(inventory.document(SOURCE)["archives"]) == 6


def test_nested_archives_are_read_to_a_named_depth(tmp_path):
    data = _jar(_pom("org.example", "deep", "9"))
    for level in range(module.MAX_DEPTH + 1):
        data = _jar({**_pom("org.example", f"level{level}", "1"), f"WEB-INF/lib/inner{level}.jar": data})
    inventory, _ = _read(tmp_path, {"dist/app.ear": data})
    names = sorted(item["name"] for item in inventory.packages)
    assert names == [f"org.example:level{level}" for level in range(module.MAX_DEPTH + 1)]
    assert any("app.ear!/WEB-INF/lib/inner3.jar!/" in item["path"] for item in inventory.packages)
    assert "deeper than 3 levels" in _kinds(inventory)["archive_unreadable"][0]


@pytest.mark.parametrize("published,identity,name", [
    (["exampledb:driver-java"], "candidate", "exampledb:driver-java"),
    (["org.unrelated:driver-java"], "manifest", "Example Driver/J"),
    (["exampledb:driver-java", "com.exampledb:driver-java"], "manifest", "Example Driver/J"),
    ([], "manifest", "Example Driver/J"),
])
def test_manifest_identity_is_weaker_and_labelled(tmp_path, published, identity, name):
    inventory, _ = _read(tmp_path, {"lib/driver-java-8.0.12.jar": _jar({"META-INF/MANIFEST.MF": DRIVER})},
                         published=lambda artifact: published if artifact == "driver-java" else [])
    [dependency] = _normalized(inventory)
    assert (dependency["name"], dependency["version"], dependency["purl"]) == (name, "8.0.12", None)
    assert dependency["observations"][0]["archive_evidence"]["identity"] == identity
    assert module.identity_is_candidate(dependency) is (identity == "candidate")
    assert ("archive_coordinate_unresolved" in _kinds(inventory)) is (identity == "manifest")


def test_changed_archive_is_rejected(tmp_path):
    _, rows = _read(tmp_path, {"lib/a.jar": _jar({})})
    atomic_bytes(tmp_path / "objects/0", b"changed")
    with pytest.raises(ValueError, match="differs from its accepted hash"):
        module.read_archives(tmp_path, rows)


def test_archive_components_match_osv_and_nvd_once_with_their_label(tmp_path, snapshot):  # noqa: F811
    database = tmp_path / "osv.sqlite"
    _build_osv_sqlite(database, [
        _advisory("org.example:codec", "1.7", "GHSA-aaaa-aaaa-aaaa", aliases=["CVE-2020-0001"]),
        _advisory("org.example:codec", "1.5", "GHSA-bbbb-bbbb-bbbb"),
        _advisory("exampledb:driver-java", "8.0.13", "GHSA-cccc-cccc-cccc"),
        _advisory("com.upstream:wire", "3", "GHSA-dddd-dddd-dddd"),
    ])
    pin = _pin(tmp_path / "feed", database)
    inventory, _ = _read(tmp_path, {
        "lib/codec-1.6.jar": _jar({**_pom("org.example", "codec", "1.6"), **_pom("org.fork.wire", "wire", "2.0")}),
        "lib/driver-java-8.0.12.jar": _jar({"META-INF/MANIFEST.MF": DRIVER}),
    }, published=module.published_names(database))
    dependencies = _normalized(inventory)
    path = Path(snapshot["directory"]) / "cve.db"
    with sqlite3.connect(path) as connection:
        connection.executemany("INSERT INTO cve_range VALUES (?, ?, ?, '*', '', '', '', ?, 'NVD')", [
            ("CVE-2020-0001", "example", "codec", "1.7"), ("CVE-2020-0002", "unrelated", "codec", "9"),
            ("CVE-2020-0003", "bigcorp", r"example_driver\/j", "8.0.14"), ("CVE-2020-0004", "wire", "wire", "2.1")])
        connection.row_factory = sqlite3.Row
        components, _, _ = select_components(dependencies, LookupBounds(64, 64, 256))
        native = lookup(connection, components, LookupBounds(64, 64, 256))
    document = evaluate_sca_reachability(
        source_fingerprint=SOURCE, repository_root=tmp_path, run_root=tmp_path, target_root=tmp_path,
        dependencies=dependencies, scanner_advisories=(), native_advisory_matches=native["matches"],
        partition_files=(), partition_gaps=(), osv_snapshot=pin)
    found = {row["advisory_id"]: row for row in document["advisories"]}
    assert sorted(found) == ["CVE-2020-0003", "CVE-2020-0004", "GHSA-aaaa-aaaa-aaaa", "GHSA-cccc-cccc-cccc"]
    assert found["GHSA-aaaa-aaaa-aaaa"]["match_sources"] == ["native-advisory-lookup", "osv-index"]
    assert found["GHSA-aaaa-aaaa-aaaa"]["purl"] == "pkg:maven/org.example/codec@1.6"
    assert found["GHSA-cccc-cccc-cccc"]["match_sources"] == [module.MATCH_CANDIDATE]
    assert found["GHSA-cccc-cccc-cccc"]["purl"] is None
    assert {row["ecosystem"] for row in found.values()} == {"Maven"}
    assert all(row["dependency_ids"] for row in found.values())
    assert any(gap.startswith("vendor_unrelated: org.example:codec@1.6: 1 CVE") for gap in native["gaps"])
    # A fork's own coordinate is kept; the other group's advisories are named, not applied.
    assert "com.upstream:wire" in _kinds(inventory)["archive_coordinate_unpublished"][0]


def test_run_recorded_osv_snapshot_wins_over_the_current_pointer(tmp_path):
    root = tmp_path / "data/feeds/osv"
    run_root = tmp_path / "run"
    pins = []
    for index in range(2):
        database = tmp_path / f"build{index}.sqlite"
        _build_osv_sqlite(database, [_advisory("org.example:codec", "2", f"GHSA-000{index}-0000-0000")])
        pins.append(_pin(root, database))
    assert _resolve_osv_source(tmp_path, run_root, None)[2] == "osv_snapshot_not_admitted"
    resolved = run_root / "data/configuration/resolved.json"
    atomic_json(resolved, {"jobs": {"job_third_party_data_sync": {"steps": {
        "osv_sync": {"settings": {"feed_root": "data/feeds/osv"}}}}}})
    atomic_json(resolved.parent / "manifest.json", {"resolved_sha256": file_sha256(resolved)})
    current = {key: pins[1][key] for key in ("feed_id", "snapshot_id", "manifest_sha256")}
    atomic_json(root / "current.json", current)
    assert _resolve_osv_source(tmp_path, run_root, None)[1]["snapshot_id"] == pins[1]["snapshot_id"]
    atomic_json(run_root / "data/shared/requests/feed-snapshot/one.json", {"computation": {
        key: pins[0][key] for key in ("feed_id", "snapshot_id", "manifest_sha256")}})
    path, identity, gap = _resolve_osv_source(tmp_path, run_root, None)
    assert identity["snapshot_id"] == pins[0]["snapshot_id"] and gap is None
    path.chmod(0o644)
    path.write_bytes(b"tampered")
    with pytest.raises(ValueError, match="hash mismatch"):
        _resolve_osv_source(tmp_path, run_root, None)


def test_job_carries_archives_from_the_accepted_inventory_to_dependencies(tmp_path, monkeypatch):
    ctx = _context(tmp_path)
    _, rows = _read(ctx.run_root, {
        "lib/codec-1.6.jar": _jar(_pom("org.example", "codec", "1.6")), "lib/plain.jar": _jar({"A.class": b"x"})})
    collect = job_module.collect_inputs
    monkeypatch.setattr(job_module, "collect_inputs", lambda unit, receipts: {
        **(found := collect(unit, receipts)), "native_artifacts": [*found["native_artifacts"], *rows]})
    job = job_module.build_job()
    with _owner_scope(ctx):
        loaded = job.units[0].handler(_unit(ctx, "inputs.load_accepted", {}))
        detected = job.units[1].handler(_unit(
            ctx, "resolution.detect_dependencies", {"inputs.load_accepted": loaded}))
    assert "pkg:maven/org.example/codec@1.6" in {item["purl"] for item in detected["dependencies"]}
    named = [gap for gap in detected["gaps"] if isinstance(gap, dict) and gap["kind"] == "archive_unidentified"]
    assert len(named) == 1 and "lib/plain.jar" in named[0]["detail"]
    [inventory] = ctx.run_root.rglob("archive-inventory.json")
    assert json.loads(inventory.read_text())["outcomes"] == {"coordinate": 1, "unidentified": 1}
