"""A bytecode finding names a class, not a source file: whose code it is follows from the class and its archive."""
from __future__ import annotations

from collections import Counter
import io
from pathlib import Path
import sqlite3
from types import SimpleNamespace
import zipfile
import zlib

import pytest

from appsec_review.indexing import products
from appsec_review.indexing.bytecode_origin import NativeOrigins, project_sources, read_archive
from appsec_review.indexing.products_base import Row
from appsec_review.indexing.sast import build_scanner_correlation
from appsec_review.jobs.job_evidence_collection.adapters import adapter_registry
from appsec_review.jobs.job_review_package_assembly.job import _filter_non_first_party_package_gaps
from appsec_review.provenance import common_metadata, retain_native_output, select_native
from appsec_review.review.dispositions import SourceDispositions
from appsec_review.review.lead_families import Lead, LeadFilters, scope_leads
from appsec_review.storage import file_sha256
from tests.test_native_result_provenance import make_owner
from tests.test_scanner_normalization import _Shards, _obs

DISPOSITIONS = SourceDispositions(vendored=("thirdparty/**",))
SOURCES = {
    "app/src/org/orchard/picker/Basket.java": "org.orchard.picker",
    "app/src/org/orchard/picker/Ladder.java": "org.orchard.picker",
    "kotlin/net/Courier.kt": None,                          # its package org.orchard.net is not in the folder name
    "app/src/Launcher.java": None,
}
ARCHIVES = {
    # The project's own archive carries a Maven coordinate too, as every Maven build does.
    "out/picker-1.0.jar": (["org/orchard/picker/Basket", "org/orchard/picker/Basket$Row"],
                           [("org.orchard", "picker")], ""),
    "lib/quince-driver-8.1.jar": (["io/quince/Driver", "io/quince/sql/Row", "helper/Shade"],
                                  [("io.quince", "quince-driver")], ""),
    "lib/medlar-core-2.jar": (["zz/medlar/Core", "zz/medlar/Basket"], [("medlar", "medlar-core")], ""),
    # Names itself like a library, but nothing outside the archive knows it.
    "lib/sloe-2.jar": (["com/sloe/Gin"], [("com.sloe", "sloe")], "Bundle-SymbolicName: com.sloe\r\n"),
    "tools/everything.jar": (["dev/plum/json/Reader", "Launcher", "odd/Thing", "org/orchard/net/Courier",
                              "com/damson/Jam"],
                             [("dev.plum", "json"), ("logkit", "logkit"), ("org.orchard", "net"),
                              ("com.damson", "jam")], ""),
    "thirdparty/blob.jar": (["odd/Blob"], [], ""),
}
PUBLISHED = {"io.quince:quince-driver": "GHSA-1", "medlar:medlar-core": "GHSA-2", "dev.plum:json": "GHSA-3",
             "org.orchard:net": "GHSA-4", "com.damson:jam": "MAL-5"}
CLASSES = {                                  # class, source file -> disposition, basis
    ("org.orchard.picker.Basket$Row", "Basket.java"): ("first_party", "class_source"),
    ("org.orchard.picker.Generated", None): ("first_party", "project_package"),
    ("io.quince.sql.Row", "Row.java"): ("vendored", "archive_identity"),
    ("helper.Shade", "Shade.java"): ("vendored", "archive_identity"),
    ("zz.medlar.Core", "Core.java"): ("vendored", "archive_identity"),
    ("zz.medlar.Basket", "Basket.java"): ("undecided", "source_name_only"),
    ("com.sloe.Gin", "Gin.java"): ("undecided", "no_decisive_evidence"),
    ("com.damson.Jam", "Jam.java"): ("undecided", "no_decisive_evidence"),
    ("dev.plum.json.Reader", "Reader.java"): ("vendored", "bundled_coordinates"),
    ("odd.Blob", "Blob.java"): ("vendored", "archive_path"),
    ("org.orchard.net.Courier", "Courier.kt"): ("undecided", "source_name_only"),
    ("Launcher", "Launcher.java"): ("undecided", "source_name_only"),
    ("odd.Thing", "Thing.java"): ("undecided", "no_decisive_evidence"),
    ("nowhere.Known", "Known.java"): ("undecided", "class_not_located"),
}


def _published(monkeypatch: pytest.MonkeyPatch, packages: dict[str, str]):
    database = sqlite3.connect(":memory:")
    database.execute("CREATE TABLE package(advisory_id TEXT, ecosystem TEXT, name TEXT)")
    database.executemany("INSERT INTO package VALUES(?, 'Maven', ?)", [(key, name) for name, key in packages.items()])
    database.execute("INSERT INTO package VALUES('GHSA-9', 'npm', 'com.sloe:sloe')")
    monkeypatch.setattr(products, "_feed_database", lambda context, feed, logical: (database, None))
    lookup, problem = products.published_maven_packages(SimpleNamespace(feeds={"osv": {"snapshot_id": "snap-1"}}))
    assert problem is None
    return lookup


def _correlate(root: Path, monkeypatch: pytest.MonkeyPatch, archives=ARCHIVES, *, listed: bool = True,
               sources=SOURCES, classes=CLASSES, packages: dict[str, str] | None = PUBLISHED):
    from appsec_review.storage import shared

    owner = make_owner(root)
    monkeypatch.setattr(shared, "current", lambda: owner)
    inputs = []
    for path, content in archives.items():
        file = root / "objects" / path.replace("/", "_")
        file.parent.mkdir(exist_ok=True)
        inputs.append({"path": file.relative_to(root).as_posix(), "target_relative_path": path})
        if isinstance(content, bytes):
            file.write_bytes(content)
            continue
        entries, coordinates, manifest = content
        with zipfile.ZipFile(file, "w") as jar:
            jar.writestr("META-INF/MANIFEST.MF", "Manifest-Version: 1.0\r\n" + manifest)
            for name in entries:
                jar.writestr(f"{name}.class", b"")
            for group, artifact in coordinates:
                jar.writestr(f"META-INF/maven/{group}/{artifact}/pom.properties",
                             f"#made\nversion=1\ngroupId={group}\nartifactId={artifact}\n")
    for item in inputs:
        item["sha256"] = file_sha256(root / item["path"])
    bugs = "".join(f'<BugInstance type="T" priority="1" category="SECURITY"><Class classname="{name}"><SourceLine '
                   f'{f"""sourcefile="{source}" """ if source else ""}/></Class></BugInstance>'
                   for name, source in classes)
    report = root / "spotbugs.xml"
    report.write_text('<BugCollection xmlns="urn:bugs"><Project>' + "".join(
        f"<Jar>/target/{path}</Jar>" for path in archives) + f"</Project>{bugs}</BugCollection>")
    records = adapter_registry()["tool-spotbugs"].parse(report.read_bytes())
    native = retain_native_output(root, report, parser_identity="p/1", complete=True, native_result_count=len(records))
    rows = []
    for number, record in enumerate(records):
        payload = {"tool_id": "tool-spotbugs",
                   **{key: value for key, value in record.items() if not key.startswith("_")}}
        payload["common"] = common_metadata(payload, payload_schema="s/1", evidence_refs=[
            select_native(native, record["_native_selector"]).as_dict()])
        rows.append(Row("observations", "s", "c" * 64, f"asr:tool_observation:{number:064d}", "tool_observation",
                        str(number), "T", payload, None))
    rows.append(Row("observations", "s", "c" * 64, f"asr:tool_observation:{99:064d}", "tool_observation", "99", "w",
                    {"tool_id": "tool-mobsfscan", "category": "source_sast", "severity": "INFO"}, None))
    rows.append(_obs(100, "tool-semgrep", "source_sast", "r", 3))
    syntax = {"files": {path: {"declarations": {"package": package}} for path, package in sources.items()}}
    native_origins = NativeOrigins(root, project_sources([SimpleNamespace(native_id=path) for path in sources],
                                                         syntax, DISPOSITIONS), DISPOSITIONS,
                                   {"target_artifacts": inputs} if listed else None,
                                   _published(monkeypatch, packages) if packages is not None else None)
    product = build_scanner_correlation(_Shards(rows), syntax, [], {"menu_partition_size": 50},
                                        source_dispositions=DISPOSITIONS, origins=native_origins.origins)
    leads = [fact.result for fact in product.facts if fact.fact_type == "lead"]
    return product, leads, native_origins.gaps


def test_each_bytecode_finding_gets_the_origin_its_evidence_shows(tmp_path, monkeypatch) -> None:
    product, leads, gaps = _correlate(tmp_path, monkeypatch)
    found = {lead["origin"]["class_name"]: (lead["source_disposition"], lead["origin"]["basis"])
             for lead in leads if "origin" in lead and lead["origin"]["class_name"]}
    assert found == {name: expected for (name, _source), expected in CLASSES.items()}
    assert gaps == ()
    assert next(lead for lead in leads if lead["scanner"] == "tool-mobsfscan")["source_disposition"] == "undecided"
    assert "origin" not in next(lead for lead in leads if lead["scanner"] == "tool-semgrep")
    driver = next(lead for lead in leads if lead.get("origin", {}).get("class_name") == "helper.Shade")
    assert driver["origin"]["archives"] == ["lib/quince-driver-8.1.jar"]
    assert "io.quince:quince-driver, listed as a published package by GHSA-1 in OSV snapshot snap-1" in \
        driver["origin"]["detail"]
    bundled = next(lead for lead in leads if lead.get("origin", {}).get("class_name") == "dev.plum.json.Reader")
    assert "dev.plum:json, listed as a published package by GHSA-3" in bundled["origin"]["detail"]

    # Undecided leads are counted on their own, stay in review and stay in the menu.
    expected = Counter(disposition for disposition, _basis in CLASSES.values())
    assert product.counts["first_party_lead_facts"] == expected["first_party"] + 1
    assert product.counts["undecided_lead_facts"] == expected["undecided"] + 1
    assert product.counts["undecided_high_critical"] == expected["undecided"]
    assert [gap for gap in product.gaps if gap.startswith("origin undecided: 8 ")]
    assert not [gap for gap in product.gaps if gap.startswith("unassigned component: 8")]
    assert all(lead["in_review_scope"] is (lead["source_disposition"] != "vendored") for lead in leads)
    menus = [fact.result for fact in product.facts if fact.fact_type == "menu" and fact.result["in_review_scope"]]
    assert sum(menu["undecided_member_count"] for menu in menus) == expected["undecided"]


def test_missing_archives_leave_a_finding_undecided_and_named(tmp_path, monkeypatch) -> None:
    _product, leads, gaps = _correlate(tmp_path, monkeypatch, listed=False)
    kinds = {lead["origin"]["class_name"]: lead["source_disposition"] for lead in leads if "origin" in lead}
    assert kinds["io.quince.sql.Row"] == "undecided" and kinds["org.orchard.picker.Basket$Row"] == "first_party"
    assert gaps == ("bytecode origin: the catalog's list of target archives is unavailable",)


@pytest.mark.parametrize("stated", [60, 500])
def test_an_archive_that_misstates_the_size_of_its_identity_keeps_only_its_classes(tmp_path, stated) -> None:
    """The visible part has a matching checksum and names another library than the whole."""
    name = "META-INF/maven/g/a/pom.properties"
    text = b"groupId=io.quince\nartifactId=quince-driver" + b" " * 18 + b"-fork" * 8
    file = tmp_path / "a.jar"
    with zipfile.ZipFile(file, "w", zipfile.ZIP_DEFLATED) as jar:
        jar.writestr(name, text)
        jar.writestr("io/quince/Driver.class", b"")
    data = bytearray(file.read_bytes())
    entry = data.index(b"PK\x01\x02")
    checksum, size = zlib.crc32(text[:stated]).to_bytes(4, "little"), stated.to_bytes(4, "little")
    data[14:26] = data[entry + 16:entry + 28] = checksum + data[entry + 20:entry + 24] + size
    file.write_bytes(data)
    with zipfile.ZipFile(file) as jar:
        assert jar.read(name) == text[:stated]                  # what the standard reader makes of it
    archive = read_archive(file, "lib/a.jar")
    assert archive.classes == {"io.quince.Driver"} and archive.coordinates == ()
    assert name in archive.problem and "EntrySizeError" in archive.problem


def _with_oversized_pom(classes: list[str]) -> bytes:
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w", zipfile.ZIP_DEFLATED) as jar:
        for name in classes:
            jar.writestr(f"{name}.class", b"")
        for artifact, padding in (("app", 0), ("big", 300_000)):
            jar.writestr(f"META-INF/maven/dev.plum/{artifact}/pom.properties",
                         f"groupId=dev.plum\nartifactId={artifact}\n" + "#" * padding)
    return stream.getvalue()


@pytest.mark.parametrize("other,blob,quince,gap", [
    # Another archive holds the class as well: its class list must survive an unreadable coordinate.
    (("dist/app.jar", _with_oversized_pom(["odd/Blob"])), ("undecided", "no_decisive_evidence"),
     ("vendored", "archive_identity"), "names are unknown: META-INF/maven/dev.plum/big/pom.properties"),
    # Nobody knows what this one holds, and it is not in a place recorded as vendored.
    (("dist/app.jar", b"damaged"), ("undecided", "unread_archive"), ("undecided", "unread_archive"),
     "archive dist/app.jar is unreadable"),
    (("thirdparty/app.jar", b"damaged"), ("vendored", "archive_path"), ("vendored", "archive_identity"),
     "archive thirdparty/app.jar is unreadable"),
], ids=["oversized-pom", "unread", "unread-vendored"])
def test_a_class_that_another_archive_may_hold_is_not_vendored(tmp_path, monkeypatch, other, blob, quince, gap) -> None:
    archives = {name: ARCHIVES[name] for name in ("thirdparty/blob.jar", "lib/quince-driver-8.1.jar")}
    classes = [("odd.Blob", "Blob.java"), ("io.quince.Driver", "Driver.java"),
               ("org.orchard.picker.Basket", "Basket.java")]
    _product, leads, gaps = _correlate(tmp_path, monkeypatch, {**archives, other[0]: other[1]}, classes=classes)
    assert _kinds(leads) == {"odd.Blob": blob, "io.quince.Driver": quince,
                             "org.orchard.picker.Basket": ("first_party", "class_source")}
    [named] = gaps
    assert gap in named


def _kinds(leads) -> dict[str, tuple[str, str]]:
    return {lead["origin"]["class_name"]: (lead["source_disposition"], lead["origin"]["basis"])
            for lead in leads if lead.get("origin", {}).get("class_name")}


@pytest.mark.parametrize("sources", [{}, {"tools/run.kt": None}], ids=["no-jvm-source", "unrelated-kotlin"])
def test_a_prebuilt_library_nobody_published_stays_in_review(tmp_path, monkeypatch, sources) -> None:
    archives = {"tools/license-server-1.0.jar": (["com/acme/license/Server"], [("com.acme", "license-server")],
                                                 "Bundle-SymbolicName: com.acme.license\r\n"),
                "tools/all.jar": (["com/acme/audit/Log", "x/Y"], [("com.acme", "audit"), ("q", "q")], ""),
                "lib/quince-driver-8.1.jar": ARCHIVES["lib/quince-driver-8.1.jar"]}
    classes = [("com.acme.license.Server", "Server.java"), ("com.acme.audit.Log", "Log.java"),
               ("io.quince.Driver", "Driver.java")]
    _product, leads, gaps = _correlate(tmp_path, monkeypatch, archives, sources=sources, classes=classes)
    assert _kinds(leads) == {"com.acme.license.Server": ("undecided", "no_decisive_evidence"),
                             "com.acme.audit.Log": ("undecided", "no_decisive_evidence"),
                             "io.quince.Driver": ("vendored", "archive_identity")}
    assert gaps == ()


@pytest.mark.parametrize("packages", [{}, {"org.pomelo:billing": "GHSA-7", "org.pomelo.tax:tax": "GHSA-8"}],
                         ids=["unpublished", "the-project-publishes-it"])
def test_kotlin_sources_without_their_root_package_are_not_a_library(tmp_path, monkeypatch, packages) -> None:
    sources = {"app/src/main/kotlin/ledger/Invoice.kt": None, "app/src/main/kotlin/tax/Rates.kt": None}
    archives = {"app/build/libs/billing-1.0.jar": (
                    ["org/pomelo/ledger/Invoice", "org/pomelo/ledger/Total", "org/pomelo/Clock", "org/pomelo/Shop"],
                    [("org.pomelo", "billing")], ""),
                "app/build/libs/all.jar": (["org/pomelo/tax/RatesKt", "org/pomelo/tax/Band", "x/Y"],
                                           [("org.pomelo.tax", "tax"), ("q", "q")], "")}
    classes = [("org.pomelo.ledger.Invoice", "Invoice.kt"), ("org.pomelo.ledger.Total", "Invoice.kt"),
               ("org.pomelo.Shop", None), ("org.pomelo.tax.Band", None)]
    _product, leads, _gaps = _correlate(tmp_path, monkeypatch, archives, sources=sources, classes=classes,
                                        packages=packages)
    assert _kinds(leads) == {"org.pomelo.ledger.Invoice": ("undecided", "source_name_only"),
                             "org.pomelo.ledger.Total": ("undecided", "source_name_only"),
                             "org.pomelo.Shop": ("undecided", "no_decisive_evidence"),
                             "org.pomelo.tax.Band": ("undecided", "no_decisive_evidence")}


def test_without_package_evidence_no_library_is_recognised_and_that_is_a_gap(tmp_path, monkeypatch) -> None:
    _product, leads, gaps = _correlate(tmp_path, monkeypatch, packages=None)
    assert {basis for kind, basis in _kinds(leads).values() if kind == "vendored"} == {"archive_path"}
    assert len(gaps) == 1 and "no published-package evidence" in gaps[0]


def test_a_library_of_the_projects_own_organisation_is_not_called_third_party(tmp_path, monkeypatch) -> None:
    own = {"lib/tools-3.jar": (["org/orchard/tools/Saw", "odd/Thing"], [("org.orchard.tools", "tools")], "")}
    _product, leads, _gaps = _correlate(tmp_path, monkeypatch, own, packages={"org.orchard.tools:tools": "GHSA-6"})
    kinds = {lead["origin"]["class_name"]: lead["source_disposition"] for lead in leads if "origin" in lead}
    assert kinds["odd.Thing"] == "undecided"


def _lead(name: str, disposition: str | None) -> Lead:
    return Lead(observation_id=name, family="source_sast", scanner="tool-spotbugs", rule_id="T", native_severity="1",
                reported_severity="high", severity_basis="b", message="m", rule_cwe=(), path=None, start_line=None,
                location_exact=False, shard_name="observations", shard_id="s", shard_sha256="0" * 64,
                unlocated_disposition=disposition, unlocated_detail="archive lib/x.jar is a library: Maven x:x")


def test_review_leaves_out_a_library_finding_and_keeps_an_undecided_one() -> None:
    scope = SimpleNamespace(disposition_for=DISPOSITIONS.classify, dispositions=DISPOSITIONS)
    kept, excluded = scope_leads(scope, [_lead("a", "vendored"), _lead("b", "undecided"), _lead("c", None)],
                                 LeadFilters())
    assert [item.observation_id for item in kept] == ["b", "c"]
    assert [(item.lead.observation_id, item.reason) for item in excluded] == [("a", "vendored")]
    assert "lib/x.jar" in excluded[0].detail


@pytest.mark.parametrize("disposition, gaps_left", [("undecided", 1), ("vendored", 0)])
def test_package_gaps_of_an_undecided_lead_are_kept(disposition: str, gaps_left: int) -> None:
    package = {"kind": "finding_lead", "package_id": "p",
               "lead_menu": [{"observation_id": "o", "source_disposition": disposition}],
               "coverage_gaps": [{"gap_id": "g", "producer": "x", "scope": "s", "state": "partial", "reason": "r"}]}
    packages, _manifest = _filter_non_first_party_package_gaps([package], {"packages": [], "coverage_gaps": []},
                                                               DISPOSITIONS)
    assert len(packages[0]["coverage_gaps"]) == gaps_left
