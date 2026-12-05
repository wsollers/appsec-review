from pathlib import Path
import shutil
import tomllib

import pytest

from appsec_review.owasp_workbench import crosswalk as cw


def _paths(identifier, direction):
    offset = 0
    while True:
        page = cw.lookup_crosswalk(identifier, direction=direction, offset=offset, limit=2)
        for result in page["results"]:
            edges = result["edges"]
            yield (edges[0]["from"], *(edge["to"] for edge in edges))
        offset = page["next_offset"]
        if offset is None:
            break


def test_authorization_logging_and_paged_reverse_paths():
    assert {row[1:] for row in _paths("V8.2.1", "forward") if len(row) == 3} == {
        ("FM-AUTHZ-ABSENT", "CWE-862"), ("FM-AUTHZ-DECISION", "CWE-863"),
    }
    for mode, weakness in (("FM-AUDIT-EVENT", "CWE-778"), ("FM-AUDIT-DISCLOSURE", "CWE-532")):
        path = ("V16.3.2", mode, weakness)
        assert path in _paths("V16.3.2", "forward")
        assert path in _paths(weakness, "reverse")
    assert ("V16.3.2", "FM-AUDIT-INJECTION", "CWE-117") not in _paths("V16.3.2", "forward")
    path = ("V16.4.1", "FM-AUDIT-INJECTION", "CWE-117", "CAPEC-268", "T1070")
    for i, node in enumerate(path):
        assert path in _paths(node, "reverse" if i else "forward")
    assert ("V16.4.2", "FM-AUDIT-TAMPERING", "CWE-732") in _paths("V16.4.2", "forward")
    result = next(r for r in cw.lookup_crosswalk("CAPEC-268", direction="reverse")["results"]
                  if r["edges"][-1]["to"] == "T1070" and r["edges"][0]["from"] == "V16.4.1")
    assert [edge["basis"] for edge in result["edges"]] == ["project_judgment"] * 2 + ["upstream"] * 2
    assert result["edges"][-1]["from"] == "CAPEC-268"
    assert result["edges"][-1]["source_refs"] == ["CAPEC-268.external_references[ATTACK:T1070]"]


def _copy_release(tmp_path: Path) -> Path:
    directory = tmp_path / cw.DIRECTORY
    shutil.copytree(cw.ROOT / cw.DIRECTORY, directory)
    asvs = tomllib.loads((directory / "release.toml").read_text())["asvs"]["catalog_path"]
    (tmp_path / asvs).parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(cw.ROOT / asvs, tmp_path / asvs)
    return directory


def test_unavailable_pending_and_reviewed_are_distinct(tmp_path, monkeypatch):
    directory = _copy_release(tmp_path)
    monkeypatch.setattr(cw, "_installed_release", lambda: cw.load_crosswalk(tmp_path))
    manifest = directory / "release.toml"
    text = manifest.read_text().replace('"V3.3.5",', "")
    manifest.write_text(text.replace("not_yet_reviewed = []", 'not_yet_reviewed = ["V3.3.5"]'))
    for control, expected in (("V4.2.5", cw.NO_MAPPING), ("V3.3.5", cw.NOT_REVIEWED)):
        page = cw.lookup_crosswalk(control, direction="forward")
        assert (page["disposition"], page["catalog_gaps"], page["results"]) == (expected, [], [])
        assert page["records"][control]["record"] == control
    manifest.write_text(text.replace("required_catalog_unavailable = {}",
                                     'required_catalog_unavailable = { "V3.3.5" = "cwe" }'))
    page = cw.lookup_crosswalk("V3.3.5", direction="forward")
    assert (page["disposition"], page["catalog_gaps"], page["results"]) == (cw.UNAVAILABLE, ["cwe"], [])
    (directory / "mitre.json").unlink()
    page = cw.lookup_crosswalk("V8.2.1", direction="forward")
    assert (page["disposition"], page["catalog_gaps"], page["results"]) == (cw.UNAVAILABLE, ["mitre_projection"], [])


def test_release_rejects_inventory_omission_and_changed_projection(tmp_path):
    directory = _copy_release(tmp_path)
    manifest = directory / "release.toml"
    text = manifest.read_text()
    manifest.write_text(text.replace('"V3.3.5",', ""))
    with pytest.raises(ValueError, match=r"inventory mismatch.*V3\.3\.5"):
        cw.load_crosswalk(tmp_path)
    manifest.write_text(text)
    (directory / "mitre.json").write_text("{}")
    with pytest.raises(ValueError, match="mitre_projection crosswalk pin mismatch"):
        cw.load_crosswalk(tmp_path)
