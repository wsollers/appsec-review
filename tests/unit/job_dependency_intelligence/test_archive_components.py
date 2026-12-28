"""Libraries that prebuilt Java archives in the target name themselves."""

from __future__ import annotations

import io
import json
from pathlib import Path
import random
import sqlite3
import struct
import tracemalloc
import zipfile
import zlib

import pytest

from appsec_review.jobs.job_dependency_intelligence import archives as module
from appsec_review.jobs.job_dependency_intelligence import job as job_module
from appsec_review.jobs.job_dependency_intelligence.native_advisories import LookupBounds, lookup, select_components
from appsec_review.jobs.job_dependency_intelligence.reachability import (
    _resolve_osv_source, evaluate_sca_reachability,
)
from appsec_review.jobs.job_openvex_export.cve_reachability import construct_purl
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


def _zip(entries: dict[str, bytes], method: int) -> bytes:
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w", method) as target:
        for name, value in entries.items():
            target.writestr(name, value)
    return stream.getvalue()


def _corrupt(data: bytes, name: str) -> bytes:
    """Damage the stored bytes of one entry and leave the entry list intact."""
    with zipfile.ZipFile(io.BytesIO(data)) as source:
        entry = source.getinfo(name)
    start = entry.header_offset + 30 + len(name)
    end = start + entry.compress_size
    # The first nine bytes of an LZMA entry are its settings; the damage must reach the decoder.
    start += 9 if entry.compress_type == zipfile.ZIP_LZMA else 0
    return data[:start] + b"\xff" * (end - start) + data[end:]


@pytest.mark.parametrize("method", [
    zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED, zipfile.ZIP_BZIP2, zipfile.ZIP_LZMA], ids=["store", "deflate", "bz2", "lzma"])
@pytest.mark.parametrize("name,kind", [
    ("META-INF/MANIFEST.MF", "archive_metadata_unread"),
    ("META-INF/maven/org.example/codec/pom.properties", "archive_metadata_unread"),
    ("lib/inner.jar", "archive_unreadable"),
])
def test_corrupt_entry_is_a_named_gap_for_every_compression_method(tmp_path, method, name, kind):
    data = _corrupt(_zip({name: b"content " * 40, "A.class": b"x"}, method), name)
    inventory, _ = _read(tmp_path, {"lib/a.jar": data})
    assert name in _kinds(inventory)[kind][0]
    # The archive itself is still accounted for.
    assert "lib/a.jar" in _kinds(inventory)["archive_unidentified"][0]


@pytest.mark.parametrize("method", [zipfile.ZIP_BZIP2, zipfile.ZIP_LZMA], ids=["bz2", "lzma"])
def test_methods_a_jar_cannot_have_are_not_decompressed(tmp_path, method):
    """One small bzip2 block can expand to gigabytes before any size check, and Java reads neither method."""
    inventory, _ = _read(tmp_path, {"lib/a.jar": _zip(_pom("org.example", "codec", "1.6"), method)})
    assert inventory.packages == []
    assert f"compression method {method} is not part of the JAR format" in _kinds(inventory)["archive_metadata_unread"][0]


def _stating(data: bytes, stated: int, visible: bytes) -> bytes:
    """The archive with another size stated for every entry, and the checksum of what a reader then sees."""
    changed = bytearray(data)
    for signature, offset in ((b"PK\x03\x04", 14), (b"PK\x01\x02", 16)):
        start = changed.find(signature)
        while start >= 0:
            changed[start + offset:start + offset + 4] = zlib.crc32(visible).to_bytes(4, "little")
            changed[start + offset + 8:start + offset + 12] = stated.to_bytes(4, "little")
            start = changed.find(signature, start + 4)
    return bytes(changed)


def test_understated_entries_are_neither_expanded_nor_taken_for_their_first_bytes(tmp_path):
    """The archive states one byte for each entry; every nested archive really expands to 32 MB."""
    expanded = 32 * 1024 * 1024
    bomb = _stating(_jar({f"lib/n{index}.jar": b"\0" * expanded for index in range(4)}), 1, b"\0")
    pom = next(iter(_pom("org.example", "codec", "1.6").values())).encode()
    [name] = _pom("org.example", "codec", "1.6")
    cut = _stating(_jar({name: pom + b"#" * 200_000}), len(pom), pom)
    tracemalloc.start()
    try:
        inventory, _ = _read(tmp_path, {"lib/app.jar": _jar({"lib/bomb.jar": bomb, "lib/cut.jar": cut})})
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert peak < expanded / 4
    gaps = _kinds(inventory)
    for index in range(4):
        assert any(f"lib/n{index}.jar was not read" in gap and "states 1 bytes but" in gap
                   for gap in gaps["archive_unreadable"])
    # The coordinate is complete in the visible part, but the entry is not what the archive says it is.
    assert inventory.packages == []
    assert any(name in gap and f"states {len(pom)} bytes but holds more" in gap
               for gap in gaps["archive_metadata_unread"])


def test_overstated_entry_is_a_named_gap(tmp_path):
    [(name, text)] = _pom("org.example", "codec", "1.6").items()
    data = _stating(_jar({name: text}), len(text) + 5, text.encode())
    inventory, _ = _read(tmp_path, {"lib/a.jar": data})
    assert inventory.packages == []
    assert f"states {len(text) + 5} bytes but holds {len(text)}" in _kinds(inventory)["archive_metadata_unread"][0]


def test_budget_is_charged_with_what_is_expanded_not_with_what_is_stated(tmp_path, monkeypatch):
    monkeypatch.setattr(module, "MAX_WORK_BYTES", 1_000_000)
    # Few enough compressed bytes to pass for an entry of one byte.
    bomb = _stating(_jar({f"lib/n{index:02}.jar": b"\0" * 900_000 for index in range(40)}), 1, b"\0")
    inventory, _ = _read(tmp_path, {"lib/bomb.jar": bomb})
    outcomes = [str(item.get("reason")) for item in inventory.archives if "!/" in item["path"]]
    refused = [reason for reason in outcomes if "but holds more" in reason]
    assert 10 <= len(refused) <= 20
    assert len(refused) + sum("budget" in reason for reason in outcomes) == len(outcomes) == 40


def _of_empty_blocks(names: list[str], *, size: int, stated: int, shared: bool) -> bytes:
    """An archive of deflated entries that expand to nothing, however many compressed bytes they have."""
    content = b"\0\0\0\xff\xff" * (size // 5) + b"\1\0\0\xff\xff"
    body, listing = b"", b""
    for name in names:
        fields = struct.pack("<HHHHHIIIHH", 20, 0, zipfile.ZIP_DEFLATED, 0, 0, 0, len(content), stated, len(name), 0)
        offset = 0 if shared else len(body)
        if not body or not shared:
            body += b"PK\3\4" + fields + name.encode() + content
        listing += b"PK\1\2" + struct.pack("<H", 20) + fields + struct.pack("<HHHII", 0, 0, 0, 0, offset)
        listing += name.encode()
    return body + listing + b"PK\5\6" + struct.pack("<HHHHIIH", 0, 0, len(names), len(names), len(listing),
                                                    len(body), 0)


def test_entries_that_expand_to_nothing_cost_the_budget_their_compressed_bytes(tmp_path, monkeypatch):
    monkeypatch.setattr(module, "MAX_WORK_BYTES", 2_000_000)
    names = [f"lib/n{index:02}.jar" for index in range(20)]
    inventory, _ = _read(tmp_path, {"lib/a.jar": _of_empty_blocks(names, size=300_000, stated=200_000, shared=False)})
    outcomes = [str(item.get("reason")) for item in inventory.archives if "!/" in item["path"]]
    assert sum("holds 0" in reason for reason in outcomes) == 3
    assert sum("budget" in reason for reason in outcomes) == 17


def test_a_small_file_has_a_small_budget(tmp_path, monkeypatch):
    monkeypatch.setattr(module, "BASE_WORK_BYTES", 100_000)
    files = {"lib/in.jar": _zip({"pad": b"\0" * 500_000}, zipfile.ZIP_STORED)}
    small = _jar(files)
    large = _jar({**files, "data.bin": random.Random(7).randbytes(100_000)})
    assert len(small) < 5_000
    inventory, _ = _read(tmp_path, {"lib/a.jar": small, "lib/b.jar": large})
    assert {item["path"] for item in inventory.archives if "budget" in str(item.get("reason"))} == {
        "lib/a.jar!/lib/in.jar"}
    [gap] = [item for item in _kinds(inventory)["archive_unreadable"] if "its budget" in item]
    assert f"({100_000 + 8 * len(small)} bytes" in gap


@pytest.mark.parametrize("nested", [False, True])
def test_entries_that_share_their_bytes_make_an_archive_unreadable(tmp_path, monkeypatch, nested):
    monkeypatch.setattr(module, "read_entry", lambda source, item, *rest: source.read(item) if nested and
                        item.filename == "lib/in.jar" else pytest.fail("an entry was read"))
    # ``zipfile`` finds these in order: they have one place and one name.
    data = _of_empty_blocks(["lib/n.jar"] * 5, size=1_000, stated=1_000, shared=True)
    inventory, _ = _read(tmp_path, {"lib/a.jar": _jar({"lib/in.jar": data}) if nested else data})
    [gap] = _kinds(inventory)["archive_unreadable"]
    assert "shares its bytes with another: lib/n.jar" in gap


def test_metadata_has_a_smaller_share_of_the_budget(tmp_path, monkeypatch):
    monkeypatch.setattr(module, "MAX_METADATA_WORK_BYTES", 1_000)
    poms = {}
    for index in range(20):
        poms.update(_pom("org.example", f"part{index:02}", "1"))
    inventory, _ = _read(tmp_path, {"lib/a.jar": _jar({**poms, "lib/in.jar": b"x" * 5_000})})
    assert 0 < len(inventory.packages) < 10
    text = " ".join(_kinds(inventory)["archive_unreadable"])
    assert "metadata file(s) unread" in text and "nested archive(s) unread" not in text


def test_encrypted_entry_is_a_named_gap(tmp_path):
    data = bytearray(_jar(_pom("org.example", "codec", "1.6")))
    for signature, offset in ((b"PK\x03\x04", 6), (b"PK\x01\x02", 8)):
        data[data.index(signature) + offset] |= 1
    inventory, _ = _read(tmp_path, {"lib/a.jar": bytes(data)})
    assert "RuntimeError" in _kinds(inventory)["archive_metadata_unread"][0]


def test_decompression_has_one_budget_per_catalogued_archive(tmp_path, monkeypatch):
    monkeypatch.setattr(module, "MAX_WORK_BYTES", 1_000_000)
    filler = _jar({"filler.bin": b"\0" * 100})
    padded = _zip({"pad": b"\0" * 300_000}, zipfile.ZIP_STORED)
    bomb = _jar({**{f"lib/n{index:02}.jar": padded for index in range(20)},
                 "lib/small.jar": filler, **_pom("org.example", "bomb", "1")})
    reads = []
    original = module.read_entry
    monkeypatch.setattr(module, "read_entry", lambda source, item, limit, spend: original(
        source, item, limit, lambda count: (reads.append(count), spend(count))))
    inventory, _ = _read(tmp_path, {"lib/bomb.jar": bomb, "lib/next.jar": _jar(_pom("org.example", "next", "1"))})
    assert sum(reads) < 1_100_000
    [detail] = [item for item in _kinds(inventory)["archive_unreadable"] if "its budget" in item]
    assert "lib/bomb.jar" in detail and "17 nested archive(s)" in detail and "lib/n03.jar" in detail
    skipped = [item for item in inventory.archives if "budget" in str(item.get("reason"))]
    assert len(skipped) == 17
    # The next catalogued archive starts with its own budget.
    assert {item["name"] for item in inventory.packages} == {"org.example:bomb", "org.example:next"}


def test_metadata_reads_and_nested_entry_lists_count_against_the_budget(tmp_path, monkeypatch):
    monkeypatch.setattr(module, "MAX_METADATA_READS", 2)
    monkeypatch.setattr(module, "MAX_NESTED_ENTRIES", 50)
    poms = {}
    for index in range(5):
        poms.update(_pom("org.example", f"part{index}", "1"))
    many = _jar({f"{index}.txt": b"" for index in range(60)})
    inventory, _ = _read(tmp_path, {"lib/app.jar": _jar({**poms, "lib/many.jar": many})})
    assert len(inventory.packages) == 2
    text = " ".join(_kinds(inventory)["archive_unreadable"])
    assert "3 metadata file(s)" in text and "1 nested archive(s)" in text and "part2" in text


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
    assert sorted(found) == ["CVE-2020-0001", "CVE-2020-0003", "CVE-2020-0004", "GHSA-cccc-cccc-cccc"]
    assert found["CVE-2020-0001"]["aliases"] == ["GHSA-aaaa-aaaa-aaaa"]
    assert found["CVE-2020-0001"]["match_sources"] == ["native-advisory-lookup", "osv-index"]
    assert found["CVE-2020-0001"]["purl"] == "pkg:maven/org.example/codec@1.6"
    assert found["GHSA-cccc-cccc-cccc"]["match_sources"] == [module.MATCH_CANDIDATE]
    assert found["GHSA-cccc-cccc-cccc"]["purl"] is None
    assert {row["ecosystem"] for row in found.values()} == {"Maven"}
    assert all(row["dependency_ids"] for row in found.values())
    assert any(gap.startswith("vendor_unrelated: org.example:codec@1.6: 1 CVE") for gap in native["gaps"])
    # A fork's own coordinate is kept; the other group's advisories are named, not applied.
    assert "com.upstream:wire" in _kinds(inventory)["archive_coordinate_unpublished"][0]


def test_manifest_only_library_keeps_its_dependency_and_is_not_native(tmp_path, snapshot):  # noqa: F811
    inventory, _ = _read(tmp_path, {"lib/driver-java-8.0.12.jar": _jar({"META-INF/MANIFEST.MF": DRIVER})})
    dependencies = _normalized(inventory)
    with sqlite3.connect(Path(snapshot["directory"]) / "cve.db") as connection:
        connection.execute("INSERT INTO cve_range VALUES "
                           "('CVE-2020-0003', 'bigcorp', 'example_driver\\/j', '*', '', '', '', '8.0.14', 'NVD')")
        connection.row_factory = sqlite3.Row
        components, _, _ = select_components(dependencies, LookupBounds(64, 64, 256))
        native = lookup(connection, components, LookupBounds(64, 64, 256))["matches"]
    arguments = dict(source_fingerprint=SOURCE, repository_root=tmp_path, run_root=tmp_path, target_root=tmp_path,
                     dependencies=dependencies, scanner_advisories=(), partition_files=(), partition_gaps=())
    document = evaluate_sca_reachability(**arguments, native_advisory_matches=native)
    [row] = document["advisories"]
    assert row["dependency_ids"] == [dependencies[0]["dependency_id"]]
    assert (row["advisory_id"], row["ecosystem"], row["purl"]) == ("CVE-2020-0003", None, None)
    assert construct_purl(row) is None
    assert not any("binding" in gap for gap in document["gaps"])
    # An id the run does not know binds nothing, and the library still is not called native.
    [unknown] = evaluate_sca_reachability(**arguments, native_advisory_matches=[
        {**native[0], "dependency_ids": ["dep-gone"]}])["advisories"]
    assert (unknown["dependency_ids"], unknown["ecosystem"]) == ([], None)


def _osv_run(tmp_path, count: int) -> list[dict]:
    """``count`` OSV snapshots below the feed root that the run at ``tmp_path / "run"`` is configured to read."""
    pins = []
    for index in range(count):
        database = tmp_path / f"build{index}.sqlite"
        _build_osv_sqlite(database, [_advisory("org.example:codec", "2", f"GHSA-000{index}-0000-0000")])
        pins.append(_pin(tmp_path / "data/feeds/osv", database))
    resolved = tmp_path / "run/data/configuration/resolved.json"
    atomic_json(resolved, {"jobs": {"job_third_party_data_sync": {"steps": {
        "osv_sync": {"settings": {"feed_root": "data/feeds/osv"}}}}}})
    atomic_json(resolved.parent / "manifest.json", {"resolved_sha256": file_sha256(resolved)})
    return pins


def _receipt(tmp_path, name: str, pin: dict, **changed) -> None:
    atomic_json(tmp_path / f"run/data/shared/requests/feed-snapshot/{name}.json", {"computation": {
        **{key: pin[key] for key in ("feed_id", "snapshot_id", "manifest_sha256")}, **changed}})


def test_run_recorded_osv_snapshot_wins_over_the_current_pointer(tmp_path):
    root, run_root = tmp_path / "data/feeds/osv", tmp_path / "run"
    assert _resolve_osv_source(tmp_path, run_root, None)[2] == "osv_snapshot_not_admitted"
    pins = _osv_run(tmp_path, 2)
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


@pytest.mark.parametrize("second", ["snapshot", "manifest"])
def test_receipts_for_different_osv_snapshots_never_fall_back_to_the_current_one(tmp_path, second):
    pins = _osv_run(tmp_path, 3)
    atomic_json(tmp_path / "data/feeds/osv/current.json", {
        key: pins[2][key] for key in ("feed_id", "snapshot_id", "manifest_sha256")})
    _receipt(tmp_path, "one", pins[0])
    _receipt(tmp_path, "two", pins[1] if second == "snapshot" else {**pins[0], "manifest_sha256": "0" * 64})
    assert _resolve_osv_source(tmp_path, tmp_path / "run", None) == (
        None, None, "osv_snapshot_unavailable:conflicting_run_receipts")


def test_unreadable_osv_selection_is_a_named_gap(tmp_path):
    pins = _osv_run(tmp_path, 2)
    run_root, pointer = tmp_path / "run", tmp_path / "data/feeds/osv/current.json"
    for text in ("{", "[]", '{"feed_id": "osv", "snapshot_id": "latest"}'):
        pointer.write_text(text, encoding="utf-8")
        assert _resolve_osv_source(tmp_path, run_root, None) == (
            None, None, "osv_snapshot_unavailable:unreadable_current_pointer")
    atomic_json(pointer, {key: pins[1][key] for key in ("feed_id", "snapshot_id", "manifest_sha256")})
    # Another feed's receipt says nothing about OSV; an OSV receipt that names no snapshot does.
    _receipt(tmp_path, "nvd", pins[0], feed_id="nvd")
    assert _resolve_osv_source(tmp_path, run_root, None)[1]["snapshot_id"] == pins[1]["snapshot_id"]
    _receipt(tmp_path, "osv", pins[0], snapshot_id="")
    assert _resolve_osv_source(tmp_path, run_root, None)[2] == "osv_snapshot_unavailable:unreadable_run_receipt"
    (run_root / "data/shared/requests/feed-snapshot/osv.json").write_text("{", encoding="utf-8")
    assert _resolve_osv_source(tmp_path, run_root, None)[2] == "osv_snapshot_unavailable:unreadable_run_receipt"


def test_pruned_osv_snapshot_is_a_named_gap_in_the_document(tmp_path):
    [pin] = _osv_run(tmp_path, 1)
    _receipt(tmp_path, "one", pin)
    directory = Path(pin["directory"])

    def document():
        return evaluate_sca_reachability(
            source_fingerprint=SOURCE, repository_root=tmp_path, run_root=tmp_path / "run", target_root=tmp_path,
            dependencies=(), scanner_advisories=(), native_advisory_matches=(), partition_files=(), partition_gaps=())

    assert document()["osv_matching_mode"] == "index"
    (directory / "index/osv.sqlite").unlink()
    assert "osv_snapshot_unavailable:snapshot_file_missing" in document()["gaps"]
    (directory / "manifest.json").unlink()
    result = document()
    assert result["osv_fallback_reason"] == "osv_snapshot_unavailable:snapshot_missing"
    assert result["osv_fallback_reason"] in result["gaps"]


def test_malformed_osv_manifest_is_a_named_gap_and_changed_bytes_stay_an_error(tmp_path):
    [pin] = _osv_run(tmp_path, 1)
    manifest = Path(pin["directory"]) / "manifest.json"
    manifest.chmod(0o644)
    for text in ("{", "[]", '{"feed_id": "osv", "files": {"index/osv.sqlite": {}}}'):
        manifest.write_text(text, encoding="utf-8")
        with pytest.raises(ValueError, match="manifest hash mismatch"):
            _resolve_osv_source(tmp_path, tmp_path / "run", pin)
        assert _resolve_osv_source(tmp_path, tmp_path / "run", {**pin, "manifest_sha256": file_sha256(manifest)})[2] \
            == "osv_snapshot_unavailable:manifest_malformed"


def test_archive_left_out_by_a_configured_exclusion_is_named(tmp_path: Path) -> None:
    from appsec_review.jobs.job_dependency_intelligence.integration import uncatalogued_archives

    inventory, _ = _read(tmp_path, {}, uncatalogued=uncatalogued_archives({
        "gaps": [{"path": "lib/huge.war", "reason": "file_too_large"}],
        "configured_exclusions": [{"path": "lib/old.jar", "pattern": "old.jar", "scope": "global"},
                                  {"path": "vendor/", "pattern": "vendor/", "scope": "global"},
                                  {"path": "notes.md", "pattern": "*.md", "scope": "global"}],
        "files": [{"path": "lib/pointer.jar"}, {"path": "src/App.java"}]}))
    assert [(row["path"], row["outcome"]) for row in inventory.archives] == [
        ("lib/huge.war", "unreadable"), ("lib/old.jar", "unreadable"), ("lib/pointer.jar", "unreadable")]
    [excluded] = [gap for gap in inventory.gaps if "lib/old.jar" in gap["detail"]]
    assert "configured exclusion old.jar" in excluded["detail"]
