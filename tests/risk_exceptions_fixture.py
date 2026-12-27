"""Synthetic scanner results about built files, for the tests of the operator's suppression list."""
from __future__ import annotations

import json
from typing import Any

from appsec_review.retrieval import (
    EntityKind, EntityRecord, IndexBuilder, IndexIdentity, LogicalIdentity, RelationKind, RelationRecord,
    write_manifest,
)
from appsec_review.retrieval.core import resolve_accepted_manifest
from appsec_review.review.scope import AcceptedScope, accept_manifest
from appsec_review.storage import atomic_bytes, atomic_json, file_sha256
from tests.fixtures.inference_review.builder import SNAPSHOT, FixtureRun

BLINT, BUILD_RULES = "tool-blint", "deterministic-build-security-rules"
BUNDLED = "CHECK_DLL_CHARACTERISTICS"
# Blint's title is this fixed list for every file, whatever the file really lacks.
BUNDLED_TITLE = ("Missing dll Security Characteristics "
                 "(HIGH_ENTROPY_VA, NX_COMPAT, GUARD_CF, FORCE_INTEGRITY, DYNAMIC_BASE)")
FLAGS = {"high_entropy_va": 0x20, "dynamic_base": 0x40, "nx_compat": 0x100, "guard_cf": 0x4000}
ALL_FLAGS = sum(FLAGS.values())
WDM_DRIVER = 0x2000

# name: (path, digest, DLL characteristics or None when the run holds no inspection record, bits)
BINARIES: dict[str, tuple[str, str, int | None, int]] = {
    "cfg": ("bin/cfg.exe", "1" * 64, ALL_FLAGS - FLAGS["guard_cf"], 64),
    "cfg_nx": ("bin/cfg-nx.exe", "2" * 64, ALL_FLAGS - FLAGS["guard_cf"] - FLAGS["nx_compat"], 64),
    "unknown": ("bin/unknown.exe", "3" * 64, None, 64),
    "twin": ("prebuilt/cfg.exe", "4" * 64, None, 64),
    "complete": ("bin/complete.exe", "5" * 64, ALL_FLAGS, 64),
    "cfg_32": ("bin/cfg-32.exe", "6" * 64, FLAGS["dynamic_base"] | FLAGS["nx_compat"], 32),
    "driver": ("bin/driver.sys", "7" * 64, ALL_FLAGS - FLAGS["guard_cf"] | WDM_DRIVER, 64),
}


def publish_binaries(fixture: FixtureRun) -> tuple[AcceptedScope, dict[str, str]]:
    """Add a Blint shard and a post-build inspection shard to an accepted index set.

    Returns the accepted scope and the identity of each result: ``blint:<name>``, ``pe.<flag>:<name>``
    and ``elf``.
    """
    root = fixture.run_root
    pointer_path = root / "data/indices/accepted.json"
    pointer = json.loads(pointer_path.read_text(encoding="utf-8"))
    manifest = json.loads((root / pointer["manifest_path"]).read_text(encoding="utf-8"))
    identities = [IndexIdentity(**{**raw, "gaps": tuple(raw.get("gaps", ()))}) for raw in manifest["indexes"]]
    ids: dict[str, str] = {}

    def identity(kind: EntityKind, key: str) -> LogicalIdentity:
        return LogicalIdentity.derive(kind, SNAPSHOT, {"suppression fixture": key})

    def shard(name: str, shard_id: str, job: str, rows: list[tuple[str, str, str, dict[str, Any], dict[str, Any]]]):
        path = root / f"data/indices/{shard_id}.sqlite"
        builder = IndexBuilder(path, name=name, fingerprint="b" * 64, target_snapshot=SNAPSHOT, shard_id=shard_id)
        files = set()
        for key, rule, file, artifact, payload in rows:
            subject, result = identity(EntityKind.EXECUTABLE, file), identity(EntityKind.TOOL_OBSERVATION, key)
            ids[key] = result.value
            if file not in files:
                files.add(file)
                builder.add_entity(EntityRecord(subject, file, file, file, artifact))
            builder.add_entity(EntityRecord(result, key, rule, "", payload))
            builder.add_relation(RelationRecord(RelationKind.OBSERVED_AT, result.value, subject.value, True, 1.0))
        builder.add_coverage("fixture", "complete", None)
        identities.append(IndexIdentity(name, "appsec-review/retrieval-index/2", builder.build(), "b" * 64,
                                        path.relative_to(root).as_posix(), {"job": job}, (), shard_id))

    def scanned(key: str, rule: str, file: str, digest: str, message: str):
        artifact = {"path": file, "sha256": digest}
        return key, rule, file, artifact, {
            "record_kind": "finding", "tool_id": BLINT, "category": "binary_hardening", "native_rule_id": rule,
            "native_severity": "high", "severity": "high", "message": message, "artifact": artifact,
            "subject_artifact": identity(EntityKind.EXECUTABLE, file).value, "gaps": [], "exit_code": 0,
            "timed_out": False}

    def inspected(flag: str, name: str):
        file, digest, characteristics, bits = BINARIES[name]
        hardening = {item: bool(characteristics & bit) for item, bit in FLAGS.items()}
        record = {"path": file, "sha256": digest, "format": "PE/COFF", "bits": bits, "hardening": hardening,
                  "headers": {"dll_characteristics": characteristics}}
        return f"pe.{flag}:{name}", f"pe.{flag}", file, record, {
            "producer": BUILD_RULES, "check_id": f"pe.{flag}", "scope": file, "severity": "medium",
            "status": "PASS" if hardening[flag] else "FAIL", "rationale": f"{flag} is {hardening[flag]}"}

    shard("observations", "suppression-blint", "job_artifact_security_analysis", [
        *(scanned(f"blint:{name}", BUNDLED, file, digest, BUNDLED_TITLE)
          for name, (file, digest, _, _) in BINARIES.items()),
        scanned("elf", "CHECK_NX", "lib/example.so", "8" * 64, "Executable stack")])
    shard("build_security", "suppression-inspection", "job_post_build_security_assessment", [
        inspected(flag, name) for name, (_, _, characteristics, _) in BINARIES.items() if characteristics is not None
        for flag in FLAGS])
    path = root / "data/indices/manifests/suppression.json"
    write_manifest(path, run_id=fixture.run_id, target_snapshot=SNAPSHOT, target_root=fixture.target,
                   indexes=identities, upstream_manifests=manifest.get("upstream_manifests", ()))
    digest = file_sha256(path)
    published = resolve_accepted_manifest(root)[0]
    published.parent.chmod(0o755)
    atomic_bytes(published, path.read_bytes())
    atomic_json(pointer_path, {**pointer, "manifest_path": path.relative_to(root).as_posix(),
                               "manifest_sha256": digest})
    return accept_manifest(root, manifest_path=path, manifest_sha256=digest), ids
