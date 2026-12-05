#!/usr/bin/env python3
"""Reproduce the ID-only MITRE projection from an explicitly selected feed snapshot."""

import argparse
from collections import Counter, defaultdict
import hashlib
import json
from pathlib import Path
import re
import tomllib
import xml.etree.ElementTree as ET

from appsec_review.jobs.job_third_party_data_sync.steps.mitre_sync.feed import _xml_bytes
from appsec_review.owasp_workbench.crosswalk import DIRECTORY, ROOT, load_crosswalk, read_modes
from appsec_review.storage import atomic_bytes, canonical_json, file_sha256


def patterns(path, namespace, id_pattern):
    bundle = json.loads(path.read_bytes())
    if bundle["type"] != "bundle":
        raise ValueError(f"{namespace}: expected a STIX bundle")
    result = {}
    for obj in bundle["objects"]:
        if (obj["type"] != "attack-pattern" or obj.get("revoked") or obj.get("x_mitre_deprecated")
                or obj.get("x_capec_status", "").lower() in {"deprecated", "obsolete"}):
            continue
        refs = [r["external_id"] for r in obj.get("external_references", [])
                if r.get("source_name") == namespace and re.fullmatch(id_pattern, r.get("external_id", ""))]
        if not refs:
            continue
        if len(refs) != 1 or refs[0] in result:
            raise ValueError(f"Ambiguous {namespace} ID: {refs}")
        result[refs[0]] = obj
    return result


def project(snapshot, release, wanted):
    manifest = json.loads((snapshot / "manifest.json").read_bytes())
    if manifest["feed_id"] != "mitre":
        raise ValueError("Expected an ingested MITRE snapshot")
    files = {}
    for name, filename in (("capec", "capec.json"), ("cwe", "cwe.zip"), ("enterprise_attack", "enterprise_attack.json")):
        pin = release["catalogs"][name]
        source = manifest["sources"][name]
        path = snapshot / "sources" / filename
        if not path.is_file():
            raise FileNotFoundError(f"required_catalog_unavailable: {name}")
        if any(source[k] != pin[k] for k in ("url", "version", "sha256")) or file_sha256(path) != pin["sha256"]:
            raise ValueError(f"Source does not match crosswalk release: {name}")
        files[name] = path

    xml = ET.fromstring(_xml_bytes(files["cwe"], 512 * 1024 * 1024))
    ns = {"c": "http://cwe.mitre.org/cwe-7"}
    if xml.tag != "{http://cwe.mitre.org/cwe-7}Weakness_Catalog" or xml.attrib["Version"] != release["catalogs"]["cwe"]["version"]:
        raise ValueError("Unexpected CWE document")
    capec = patterns(files["capec"], "capec", r"CAPEC-[1-9][0-9]*")
    attack = patterns(files["enterprise_attack"], "mitre-attack", r"T[0-9]{4}(?:\.[0-9]{3})?")
    weaknesses = {}
    related = set()
    for weakness in xml.findall("c:Weaknesses/c:Weakness", ns):
        key = "CWE-" + weakness.attrib["ID"]
        if key not in wanted or weakness.attrib.get("Status") == "Deprecated":
            continue
        ids = {"CAPEC-" + ref.attrib["CAPEC_ID"] for ref in
               weakness.findall("c:Related_Attack_Patterns/c:Related_Attack_Pattern", ns)}
        weaknesses[key] = sorted(ids.intersection(capec))
        related.update(weaknesses[key])
    if wanted != set(weaknesses):
        raise ValueError(f"Unresolved authored weaknesses: {sorted(wanted - weaknesses.keys())}")

    kept_patterns, techniques = {}, {}
    for key, obj in capec.items():
        refs = obj["external_references"]
        cwes = sorted({r["external_id"] for r in refs if r["source_name"] == "cwe" and r.get("external_id") in wanted})
        if not cwes and key not in related:
            continue
        techs = sorted({r["external_id"] for r in refs if r["source_name"] == "ATTACK" and r.get("external_id") in attack})
        kept_patterns[key] = {"stix_id": obj["id"], "cwe": cwes, "attack": techs}
        techniques.update({t: attack[t]["id"] for t in techs})
    return {"schema": "appsec-review/control-crosswalk-mitre/1", "catalogs": release["catalogs"],
            "weaknesses": weaknesses, "patterns": kept_patterns, "techniques": techniques}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mitre-snapshot", type=Path, required=True, help="ingested snapshot directory, not current.json")
    parser.add_argument("--write-projection", action="store_true", help="write generated mitre.json; never edits release pins")
    args = parser.parse_args()
    directory = ROOT / DIRECTORY
    release = tomllib.loads((directory / "release.toml").read_text())
    modes = read_modes((directory / "modes.tsv").read_bytes())
    payload = canonical_json(project(args.mitre_snapshot, release, {m.cwe for m in modes.values()}))
    path = directory / "mitre.json"
    if args.write_projection:
        atomic_bytes(path, payload)
        path.chmod(0o644)
        print(f"modes_sha256 = \"{file_sha256(directory / 'modes.tsv')}\"")
        print(f"projection_sha256 = \"{hashlib.sha256(payload).hexdigest()}\"")
        return
    if path.read_bytes() != payload:
        raise ValueError("Published projection differs from pinned MITRE sources")
    book = load_crosswalk(ROOT)
    reverse = defaultdict(list)
    for control in book.dispositions:
        for row in book.paths.get(control, []):
            for node in row[1:]:
                reverse[node].append(row)
    if any(sorted(reverse[key]) != sorted(book.paths.get(key, []))
           for key in book.records.keys() - book.dispositions.keys()):
        raise ValueError("Forward/reverse crosswalk mismatch")
    print(f"{release['release']}: {len(book.dispositions)} requirements; "
          f"{dict(sorted(Counter(book.dispositions.values()).items()))}; "
          f"{len(book.modes)} failure modes; {len(book.witnesses)} upstream edges")


if __name__ == "__main__":
    main()
