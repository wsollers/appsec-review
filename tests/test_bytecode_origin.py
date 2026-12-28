"""A bytecode finding names a class, not a source file: whose code it is follows from the class and its archive."""
from __future__ import annotations

from collections import Counter
from pathlib import Path
from types import SimpleNamespace
import zipfile

import pytest

from appsec_review.indexing.bytecode_origin import NativeOrigins, project_sources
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
    "lib/quince-driver-8.1.jar": (["io/quince/Driver", "io/quince/sql/Row", "helper/Shade"], [],
                                  "Bundle-SymbolicName: io.quince;singleton:=tr\r\n ue\r\n"),
    "lib/medlar-core-2.jar": (["zz/medlar/Core", "zz/medlar/Basket"], [("medlar", "medlar-core")], ""),
    "tools/everything.jar": (["dev/plum/json/Reader", "Launcher", "odd/Thing", "org/orchard/net/Courier"],
                             [("dev.plum", "json"), ("logkit", "logkit"), ("org.orchard", "net")], ""),
    "thirdparty/blob.jar": (["odd/Blob"], [], ""),
}
CLASSES = {                                  # class, source file -> disposition, basis
    ("org.orchard.picker.Basket$Row", "Basket.java"): ("first_party", "class_source"),
    ("org.orchard.picker.Generated", None): ("first_party", "project_package"),
    ("io.quince.sql.Row", "Row.java"): ("vendored", "archive_identity"),
    ("helper.Shade", "Shade.java"): ("vendored", "archive_identity"),
    ("zz.medlar.Basket", "Basket.java"): ("vendored", "archive_identity"),
    ("dev.plum.json.Reader", "Reader.java"): ("vendored", "bundled_coordinates"),
    ("odd.Blob", "Blob.java"): ("vendored", "archive_path"),
    ("org.orchard.net.Courier", "Courier.kt"): ("undecided", "source_name_only"),
    ("Launcher", "Launcher.java"): ("undecided", "source_name_only"),
    ("odd.Thing", "Thing.java"): ("undecided", "no_decisive_evidence"),
    ("nowhere.Known", "Known.java"): ("undecided", "class_not_located"),
}


def _correlate(root: Path, monkeypatch: pytest.MonkeyPatch, archives=ARCHIVES, *, listed: bool = True):
    from appsec_review.storage import shared

    owner = make_owner(root)
    monkeypatch.setattr(shared, "current", lambda: owner)
    inputs = []
    for path, (classes, coordinates, manifest) in archives.items():
        file = root / "objects" / path.replace("/", "_")
        file.parent.mkdir(exist_ok=True)
        with zipfile.ZipFile(file, "w") as jar:
            jar.writestr("META-INF/MANIFEST.MF", "Manifest-Version: 1.0\r\n" + manifest)
            for name in classes:
                jar.writestr(f"{name}.class", b"")
            for group, artifact in coordinates:
                jar.writestr(f"META-INF/maven/{group}/{artifact}/pom.properties",
                             f"#made\nversion=1\ngroupId={group}\nartifactId={artifact}\n")
        inputs.append({"path": file.relative_to(root).as_posix(), "sha256": file_sha256(file),
                       "target_relative_path": path})
    bugs = "".join(f'<BugInstance type="T" priority="1" category="SECURITY"><Class classname="{name}"><SourceLine '
                   f'{f"""sourcefile="{source}" """ if source else ""}/></Class></BugInstance>'
                   for name, source in CLASSES)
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
    syntax = {"files": {path: {"declarations": {"package": package}} for path, package in SOURCES.items()}}
    native_origins = NativeOrigins(root, project_sources([SimpleNamespace(native_id=path) for path in SOURCES],
                                                         syntax, DISPOSITIONS), DISPOSITIONS,
                                   {"target_artifacts": inputs} if listed else None)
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
    assert driver["origin"]["archives"] == ["lib/quince-driver-8.1.jar"] and "io.quince" in driver["origin"]["detail"]

    # Undecided leads are counted on their own, stay in review and stay in the menu.
    expected = Counter(disposition for disposition, _basis in CLASSES.values())
    assert product.counts["first_party_lead_facts"] == expected["first_party"] + 1
    assert product.counts["undecided_lead_facts"] == expected["undecided"] + 1
    assert product.counts["undecided_high_critical"] == expected["undecided"]
    assert [gap for gap in product.gaps if gap.startswith("origin undecided: 5 ")]
    assert not [gap for gap in product.gaps if gap.startswith("unassigned component: 5")]
    assert all(lead["in_review_scope"] is (lead["source_disposition"] != "vendored") for lead in leads)
    menus = [fact.result for fact in product.facts if fact.fact_type == "menu" and fact.result["in_review_scope"]]
    assert sum(menu["undecided_member_count"] for menu in menus) == expected["undecided"]


def test_missing_archives_leave_a_finding_undecided_and_named(tmp_path, monkeypatch) -> None:
    _product, leads, gaps = _correlate(tmp_path, monkeypatch, listed=False)
    kinds = {lead["origin"]["class_name"]: lead["source_disposition"] for lead in leads if "origin" in lead}
    assert kinds["io.quince.sql.Row"] == "undecided" and kinds["org.orchard.picker.Basket$Row"] == "first_party"
    assert gaps == ("bytecode origin: the catalog's list of target archives is unavailable",)


def test_a_library_of_the_projects_own_organisation_is_not_called_third_party(tmp_path, monkeypatch) -> None:
    own = {"lib/tools-3.jar": (["org/orchard/tools/Saw", "odd/Thing"], [("org.orchard.tools", "tools")],
                               "Automatic-Module-Name: org.orchard.tools\n")}
    _product, leads, _gaps = _correlate(tmp_path, monkeypatch, own)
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
