"""Unit regressions for guidance stat-caching, ValidationContext digest reuse, and binary staging dedup."""
from __future__ import annotations

import errno
import hashlib
import json
import os
from pathlib import Path
import shutil
from typing import Any

import pytest

from appsec_review.container_runtime.executor import CommandOutcome, ContainerExecutor
from appsec_review.guidance import GuidanceError, load_registry, load_runtime_skill
import appsec_review.guidance.compose as compose_mod
import appsec_review.guidance.skills as skills_mod
import appsec_review.jobs.bound_artifacts as bound_mod
from appsec_review.jobs.bound_artifacts import artifact_ref, read_bound_json, resolve_bound
from appsec_review.jobs.completion_contracts import DOSSIER_SCHEMA
from appsec_review.jobs.job_detailed_finding_report.job import (
    _harvest_exe_viewer_graphs,
    _stage_readonly_input as report_stage_readonly_input,
)
from appsec_review.jobs.job_detailed_finding_report.settings import DetailedFindingReportSettings
import appsec_review.jobs.job_post_build_security_assessment.peelf_dissection as peelf_mod
from appsec_review.jobs.job_post_build_security_assessment.peelf_dissection import (
    PEELF_DISSECTION_SCHEMA,
    _stage_readonly_input as peelf_stage_readonly_input,
    harvest_peelf_binary_dissection,
)
from appsec_review.review.models import IntegrityError
import appsec_review.storage.validation as validation_mod
from appsec_review.storage.validation import validation_scope

ROOT = Path(__file__).resolve().parents[3]


def _copy_guidance_repo(dst: Path) -> Path:
    shutil.copytree(ROOT / "pipeline", dst / "pipeline")
    (dst / "docs" / "schemas").mkdir(parents=True, exist_ok=True)
    shutil.copy(
        ROOT / "docs" / "schemas" / "retrieval-mcp-tools.json",
        dst / "docs" / "schemas" / "retrieval-mcp-tools.json",
    )
    return dst


def test_guidance_registry_and_skill_cache_defensive_copy_auth_and_invalidation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = _copy_guidance_repo(tmp_path / "repo")

    validate_calls = 0
    real_validate = compose_mod.validate_registry

    def counting_validate(registry):
        nonlocal validate_calls
        validate_calls += 1
        return real_validate(registry)

    front_matter_calls = 0
    real_front_matter = skills_mod.front_matter

    def counting_front_matter(text: str) -> dict[str, str]:
        nonlocal front_matter_calls
        front_matter_calls += 1
        return real_front_matter(text)

    monkeypatch.setattr(compose_mod, "validate_registry", counting_validate)
    monkeypatch.setattr(skills_mod, "front_matter", counting_front_matter)

    first_reg = load_registry(repo)
    for _ in range(8):
        assert load_registry(repo) == first_reg
    assert validate_calls == 1

    # Defensive copy: mutating returned registry dict must never poison cached state.
    first_reg["roles"].pop("hypothesis_hunter")
    first_reg["runtime_skills"]["generative-investigation"]["jobs"].clear()
    fresh_reg = load_registry(repo)
    assert "hypothesis_hunter" in fresh_reg["roles"]
    assert "job_inference_security_review" in fresh_reg["runtime_skills"]["generative-investigation"]["jobs"]
    assert validate_calls == 1

    # RuntimeSkill cache hit avoids repeated front_matter parsing while enforcing job_id per call.
    skill = load_runtime_skill(
        repo,
        "generative-investigation",
        job_id="job_inference_security_review",
        fallback_to_package=False,
    )
    for _ in range(8):
        again = load_runtime_skill(
            repo,
            "generative-investigation",
            job_id="job_inference_security_review",
            fallback_to_package=False,
        )
        assert again == skill
    assert front_matter_calls == 1
    assert validate_calls == 1

    with pytest.raises(GuidanceError, match="not allowed for job_project_build"):
        load_runtime_skill(
            repo,
            "generative-investigation",
            job_id="job_project_build",
            fallback_to_package=False,
        )

    # Symlink rejection still runs before consulting the cache.
    skill_file = repo / "pipeline" / "skills" / "generative-investigation" / "SKILL.md"
    orig_is_symlink = Path.is_symlink
    monkeypatch.setattr(Path, "is_symlink", lambda self: self == skill_file or orig_is_symlink(self))
    with pytest.raises(GuidanceError, match="symbolic link"):
        load_runtime_skill(
            repo,
            "generative-investigation",
            job_id="job_inference_security_review",
            fallback_to_package=False,
        )
    monkeypatch.setattr(Path, "is_symlink", orig_is_symlink)

    # Editing SKILL.md on disk (even with identical byte length in-place) invalidates immediately.
    orig_text = skill_file.read_text(encoding="utf-8")
    body_start = orig_text.index("\n---\n") + len("\n---\n")
    target_char = orig_text[body_start]
    replacement_char = "X" if target_char != "X" else "Y"
    same_len_edit = orig_text[:body_start] + replacement_char + orig_text[body_start + 1 :]
    assert len(same_len_edit.encode("utf-8")) == len(orig_text.encode("utf-8"))
    skill_file.write_text(same_len_edit, encoding="utf-8")

    updated_skill = load_runtime_skill(
        repo,
        "generative-investigation",
        job_id="job_inference_security_review",
        fallback_to_package=False,
    )
    assert front_matter_calls == 2
    assert updated_skill.text == same_len_edit
    assert updated_skill.sha256 != skill.sha256

    # Editing registry.json on disk invalidates immediately and enforces updated job permissions.
    reg_file = repo / "pipeline" / "guidance" / "registry.json"
    edited_reg = json.loads(reg_file.read_text(encoding="utf-8"))
    edited_reg["runtime_skills"]["generative-investigation"]["jobs"] = ["job_poc_generation"]
    reg_file.write_text(json.dumps(edited_reg), encoding="utf-8")

    with pytest.raises(GuidanceError, match="not allowed for job_inference_security_review"):
        load_runtime_skill(
            repo,
            "generative-investigation",
            job_id="job_inference_security_review",
            fallback_to_package=False,
        )
    assert validate_calls == 2


def test_bound_artifacts_validation_scope_hashes_once_and_detects_tamper(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    run_root = tmp_path / "runs" / "2026-12-15-0001"
    attempt_dir = run_root / "jobs" / "job_review" / "default" / "attempt_0001"
    out_dir = attempt_dir / "out" / "packages"
    out_dir.mkdir(parents=True, exist_ok=True)
    (run_root / "jobs" / "job_review" / "default" / "current").symlink_to("attempt_0001")

    payload_file = out_dir / "pkg-01.json"
    payload_file.write_bytes(b'{"package_id":"pkg-01","status":"confirmed"}\n')
    canonical_rel = run_root / "jobs" / "job_review" / "default" / "current" / "out" / "packages" / "pkg-01.json"

    hash_calls = 0
    real_sha = validation_mod.file_sha256

    def counting_sha(path: Path) -> str:
        nonlocal hash_calls
        hash_calls += 1
        return real_sha(path)

    monkeypatch.setattr(validation_mod, "file_sha256", counting_sha)
    monkeypatch.setattr(bound_mod, "file_sha256", counting_sha)

    with validation_scope(run_root):
        ref = artifact_ref(run_root, canonical_rel)
        assert ref["path"] == "jobs/job_review/default/current/out/packages/pkg-01.json"
        for _ in range(10):
            resolved = resolve_bound(run_root, ref)
            assert resolved == payload_file.resolve()
            doc = read_bound_json(run_root, ref)
            assert doc["package_id"] == "pkg-01"
        assert hash_calls == 1

        # Tampering inside the active validation_scope still raises IntegrityError.
        payload_file.write_bytes(b'{"package_id":"pkg-01","status":"tampered_after_acceptance"}\n')
        with pytest.raises(IntegrityError, match="run-owned artifact changed after acceptance"):
            read_bound_json(run_root, ref)

    # Tampering is also rejected in a fresh validation_scope.
    with validation_scope(run_root):
        with pytest.raises(IntegrityError, match="run-owned artifact changed after acceptance"):
            resolve_bound(run_root, ref)


@pytest.mark.parametrize(
    "stage_fn",
    [peelf_stage_readonly_input, report_stage_readonly_input],
    ids=["peelf_dissection", "detailed_finding_report"],
)
def test_stage_readonly_input_hardlinks_and_falls_back_on_exdev(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, stage_fn
) -> None:
    src = tmp_path / "binary.elf"
    src.write_bytes(b"\x7fELF" + b"\x02\x01\x01\x00" + b"payload" * 16)

    linked_dst = tmp_path / "staged_link" / "binary.elf"
    linked_dst.parent.mkdir(parents=True, exist_ok=True)
    stage_fn(src, linked_dst)
    assert linked_dst.stat().st_ino == src.stat().st_ino
    assert linked_dst.read_bytes() == src.read_bytes()

    def raise_exdev(_src: os.PathLike[str] | str, _dst: os.PathLike[str] | str) -> None:
        raise OSError(errno.EXDEV, "Invalid cross-device link")

    monkeypatch.setattr(os, "link", raise_exdev)
    copied_dst = tmp_path / "staged_copy" / "binary.elf"
    copied_dst.parent.mkdir(parents=True, exist_ok=True)
    stage_fn(src, copied_dst)
    assert copied_dst.is_file()
    assert copied_dst.stat().st_ino != src.stat().st_ino
    assert copied_dst.read_bytes() == src.read_bytes()


def test_peelf_dissection_memoizes_duplicate_binaries_with_defensive_copy(tmp_path: Path) -> None:
    run_root = tmp_path / "runs" / "2026-12-15-0002"
    elf_bytes = b"\x7fELF" + b"\x02\x01\x01\x00" + bytes(56)
    elf_sha = hashlib.sha256(elf_bytes).hexdigest()

    bin_a = run_root / "data" / "build" / "stage" / "svc"
    bin_b = run_root / "data" / "build" / "install" / "svc"
    bin_a.parent.mkdir(parents=True, exist_ok=True)
    bin_b.parent.mkdir(parents=True, exist_ok=True)
    bin_a.write_bytes(elf_bytes)
    bin_b.write_bytes(elf_bytes)

    seen_runs: list[tuple[str, ...]] = []
    staged_inodes: list[int] = []

    class FakeExec(ContainerExecutor):
        def _docker_bind_source(self, path: Path) -> Path:
            return path

    def fake_factory(catalog, root):
        img_id = "sha256:" + "ab" * 32

        def runner(argv, timeout):
            if argv[1:3] == ("image", "inspect"):
                return CommandOutcome(0, img_id.encode("utf-8"), b"")
            if "run" in argv:
                seen_runs.append(tuple(argv))
                mounts = [argv[i + 1] for i, v in enumerate(argv) if v == "--mount"]
                tgt_spec = next(m for m in mounts if "dst=/target" in m)
                tgt_dir = Path(tgt_spec.split("src=", 1)[1].split(",dst=")[0])
                staged_inodes.append((tgt_dir / "target_svc").stat().st_ino)

                scr_spec = next(m for m in mounts if "dst=/scratch" in m)
                scratch = Path(scr_spec.split("src=", 1)[1].split(",dst=")[0])
                out_name = Path(argv[argv.index("--output") + 1]).name
                if "--dissect" in argv:
                    doc: dict[str, Any] = {
                        "schema": PEELF_DISSECTION_SCHEMA,
                        "architecture": "x86-64",
                        "functions": [{"symbol": "main", "virtual_address": "0x1000", "size": 32}],
                        "errors": [],
                    }
                else:
                    doc = {
                        "schema_version": 1,
                        "binary": {"architecture": "x86-64"},
                        "imports": [],
                        "symbols": [{"name": "main", "virtual_address": 0x1000, "size": 32, "type": 2}],
                        "clr": {"present": False},
                        "rtti": {"present": False},
                    }
                (scratch / out_name).write_text(json.dumps(doc), encoding="utf-8")
                return CommandOutcome(0, b"", b"")
            return CommandOutcome(0, b"", b"")

        return FakeExec(catalog, root, runner=runner)

    cache: dict[Any, dict[str, Any]] = {}
    rec_a = {"format": "ELF", "kind": "executable", "sha256": elf_sha, "artifact_id": "art-a"}
    rec_b = {"format": "ELF", "kind": "executable", "sha256": elf_sha, "artifact_id": "art-b"}

    res_a = harvest_peelf_binary_dissection(
        bin_a,
        record=rec_a,
        run_root=run_root,
        repository_root=ROOT,
        scratch_parent=run_root / "scratch",
        executor_factory=fake_factory,
        dissection_cache=cache,
    )
    assert res_a is not None
    assert staged_inodes and staged_inodes[0] == bin_a.stat().st_ino
    runs_after_first = len(seen_runs)
    assert runs_after_first == 2  # audit + dissect (no dangerous imports)

    # Mutate first result; second duplicate binary must hit cache and return an uncorrupted copy.
    res_a["functions"].clear()
    res_b = harvest_peelf_binary_dissection(
        bin_b,
        record=rec_b,
        run_root=run_root,
        repository_root=ROOT,
        scratch_parent=run_root / "scratch",
        executor_factory=fake_factory,
        dissection_cache=cache,
    )
    assert len(seen_runs) == runs_after_first
    assert res_b is not None and len(res_b["functions"]) == 1
    assert res_b["functions"][0]["symbol"] == "main"
    assert isinstance(peelf_mod._DISSECTION_CACHE, dict)


def test_detailed_finding_report_deduplicates_binary_and_function_exe_viewer_lookups(
    tmp_path: Path,
) -> None:
    run_root = tmp_path / "runs" / "2026-12-15-0003"
    bin_dir_0 = run_root / "data" / "build" / "u0"
    bin_dir_1 = run_root / "data" / "build" / "u1"
    bin_dir_0.mkdir(parents=True, exist_ok=True)
    bin_dir_1.mkdir(parents=True, exist_ok=True)

    elf_bytes = b"\x7fELF" + b"\x02\x01\x01\x00" + bytes(56)
    dbg_bytes = b"\x7fELF" + b"\x02\x01\x01\x00" + b"dwarf" + bytes(51)
    elf_0, dbg_0 = bin_dir_0 / "smoke_server", bin_dir_0 / "smoke_server.debug"
    elf_1, dbg_1 = bin_dir_1 / "smoke_server", bin_dir_1 / "smoke_server.debug"
    elf_0.write_bytes(elf_bytes)
    dbg_0.write_bytes(dbg_bytes)
    elf_1.write_bytes(elf_bytes)
    dbg_1.write_bytes(dbg_bytes)

    build_binaries = [
        {"binary": artifact_ref(run_root, elf_0), "debug_files": [artifact_ref(run_root, dbg_0)]},
        {"binary": artifact_ref(run_root, elf_1), "debug_files": [artifact_ref(run_root, dbg_1)]},
    ]

    pkg_ids = [f"pkg-{idx:02d}" for idx in range(10)]
    gate = {
        "packages": [{"finding_package_id": pid, "bucket": "publishable"} for pid in pkg_ids],
        "buckets": {"publishable": pkg_ids, "verification_backlog": []},
    }
    bound_dossiers = {
        pid: (
            {
                "schema": DOSSIER_SCHEMA,
                "finding": {"finding_package_id": pid},
                "sources": [
                    {
                        "path": "src/request.cpp",
                        "start_line": 145,
                        "end_line": 155,
                        "excerpt": "int parse_frame(const char *buf, size_t n) {\n  memcpy(dst, buf, n);\n}\n",
                    }
                ],
            },
            {"path": f"data/dossiers/{pid}.json", "sha256": "0" * 64},
        )
        for pid in pkg_ids
    }

    batch_payload = {
        "schema": "peelf_graph_batch/1",
        "binary": "/target/smoke_server",
        "architecture": "x86-64",
        "graphs": [
            {
                "kind": "fanout",
                "root": "parse_frame",
                "nodes": [{"id": "root", "label": "parse_frame", "kind": "function", "symbol": "parse_frame"}],
                "edges": [],
            },
            {
                "kind": "cfg",
                "root": "parse_frame",
                "nodes": [{"id": "bb_0", "label": "entry", "kind": "basic_block", "instructions": []}],
                "edges": [],
            },
        ],
        "errors": [],
    }

    exec_calls: list[list[str]] = []
    staged_bin_inodes: list[int] = []

    class FakeExeViewerExecutor(ContainerExecutor):
        def _docker_bind_source(self, path: Path) -> Path:
            return path

    def make_factory(response_doc: dict[str, Any]):
        def factory(catalog, root):
            def runner_fn(argv, timeout):
                if argv[1:3] == ("image", "inspect"):
                    return CommandOutcome(0, ("sha256:" + "ef" * 32).encode("utf-8"), b"")
                if "run" in argv:
                    mounts = [argv[i + 1] for i, v in enumerate(argv) if v == "--mount"]
                    tgt_spec = next(m for m in mounts if "dst=/target" in m)
                    tgt_dir = Path(tgt_spec.split("src=", 1)[1].split(",dst=")[0])
                    staged_files = sorted(tgt_dir.glob("target_*"))
                    assert len(staged_files) == 1
                    staged_bin_inodes.append(staged_files[0].stat().st_ino)

                    scr_spec = next(m for m in mounts if "dst=/scratch" in m)
                    scratch = Path(scr_spec.split("src=", 1)[1].split(",dst=")[0])
                    syms = (scratch / "symbols.txt").read_text(encoding="utf-8").splitlines()
                    exec_calls.append(syms)
                    (scratch / "graphs.json").write_text(json.dumps(response_doc), encoding="utf-8")
                    return CommandOutcome(0, b"", b"")
                return CommandOutcome(0, b"", b"")

            return FakeExeViewerExecutor(catalog, root, runner=runner_fn)

        return factory

    unit_root = run_root / "unit-work"
    unit_root.mkdir(parents=True, exist_ok=True)
    harvested = _harvest_exe_viewer_graphs(
        run_root,
        ROOT,
        unit_root,
        gate=gate,
        bound_dossiers=bound_dossiers,
        build_binaries=build_binaries,
        cpg_nodes_path=None,
        cpg_edges_path=None,
        settings=DetailedFindingReportSettings.defaults(),
        resolved_config_sha256=None,
        executor_factory=make_factory(batch_payload),
    )

    # 10 findings in parse_frame + 2 duplicate binaries -> 1 container run, hard-linked input inode.
    assert exec_calls == [["parse_frame"]]
    assert staged_bin_inodes == [elf_0.stat().st_ino]
    assert set(harvested) == set(pkg_ids)
    for pid in pkg_ids:
        assert set(harvested[pid]) == {"fanout", "cfg"}
    harvested["pkg-00"]["fanout"]["nodes"].clear()
    assert len(harvested["pkg-01"]["fanout"]["nodes"]) == 1

    # Even when symbol is absent from the binary, duplicate (binary_sha256, debug_sha256s) runs only once.
    exec_calls.clear()
    empty_batch = {**batch_payload, "graphs": []}
    harvested_empty = _harvest_exe_viewer_graphs(
        run_root,
        ROOT,
        unit_root,
        gate=gate,
        bound_dossiers=bound_dossiers,
        build_binaries=build_binaries,
        cpg_nodes_path=None,
        cpg_edges_path=None,
        settings=DetailedFindingReportSettings.defaults(),
        resolved_config_sha256=None,
        executor_factory=make_factory(empty_batch),
    )
    assert harvested_empty == {}
    assert exec_calls == [["parse_frame"]]
