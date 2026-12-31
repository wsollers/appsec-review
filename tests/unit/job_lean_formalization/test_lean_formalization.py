"""Focused unit tests for ``job_lean_formalization`` excerpts, coverage parser, and ``JobRunner`` execution."""
from __future__ import annotations

from collections.abc import Iterator, Mapping, Sequence
import hashlib
import json
import os
from pathlib import Path
import stat
from typing import Any

import pytest

from appsec_review.config import load_config
from appsec_review.container_runtime.executor import ContainerExecutor, ExecutionRequest, ImageUnavailableError
from appsec_review.jobs.artifacts import (
    LEAN_BUILD_CACHE,
    LEAN_FORMALIZATION_COVERAGE,
    LEAN_FORMALIZATION_SUMMARY,
    LEAN_FORMALIZATION_TOOL_IO,
)
from appsec_review.jobs.job_lean_formalization import (
    CONSUMES,
    JOB_ID,
    PRODUCES,
    TOPOLOGY,
    build_job,
)
from appsec_review.jobs.job_lean_formalization.coverage_parser import parse_formalization_coverage
from appsec_review.jobs.job_lean_formalization.excerpts import (
    extract_sed_excerpt_bytes,
    parse_sed_spec,
    verify_source_excerpts,
)
from appsec_review.lean.contracts import validate_lean_document
from appsec_review.lean.fleet import LEAN_FLEET_ENV
from appsec_review.lean.runner import LeanCommandOutcome
from appsec_review.runtime import JobRunner
from appsec_review.runtime.artifacts import (
    current_link_path,
    iter_instance_gaps,
    read_instance_status,
    unseal_tree,
)
from appsec_review.runtime.registry import JobRegistry
from tests.capture_fakes import build_capture_toml

REPO_ROOT = Path(__file__).resolve().parents[3]
SMOKE_CPP_TARGET = Path("/home/wsollers/projects/appsec-review/targets/appsec-review-smoke-cpp")


@pytest.fixture(autouse=True)
def _fast_fsync_and_unseal(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setattr(os, "fsync", lambda _fd: None)
    yield
    unseal_tree(tmp_path)


def _write_test_config(root: Path, settings_toml: str = "") -> Path:
    root.mkdir(parents=True, exist_ok=True)
    lines = [
        "[runtime]",
        'runs_dir = "runs"',
        'data_dir = "data"',
        "",
        f"[jobs.{JOB_ID}]",
        f'name = "{JOB_ID}"',
        "workers = 2",
        "",
        f"[jobs.{JOB_ID}.settings]",
        settings_toml or "enabled = true",
        "",
    ]
    cfg_path = root / "appsec-review.toml"
    cfg_path.write_text("\n".join(lines) + "\n" + build_capture_toml(), encoding="utf-8")
    return cfg_path


def _create_formalization_target(target_root: Path, *, use_forbidden_tactic: bool = False) -> Path:
    src_dir = target_root / "app" / "src"
    src_dir.mkdir(parents=True, exist_ok=True)
    api_lines = [f"// header line {idx}\n" for idx in range(1, 19)]
    api_lines.extend(
        [
            "void apply_timeouts() {\n",
            "  int connect = 2;\n",
            "  int read = 10;\n",
            "  int write = 10;\n",
            "}\n",
        ]
    )
    api_lines.extend([f"// body line {idx}\n" for idx in range(24, 49)])
    api_lines.append("std::string strip_api(std::string p) { return p; }\n")
    api_lines.append("// line 50\n")
    api_lines.append("int upload_a = 1;\n")
    api_lines.append("int upload_b = 2;\n")
    api_cpp = src_dir / "api.cpp"
    api_bytes = "".join(api_lines).encode("utf-8")
    api_cpp.write_bytes(api_bytes)

    proj_cpp = src_dir / "worker.cpp"
    proj_cpp.write_text("int sample_pid_rss(int rc, int n) {\n  return rc == 0 ? n : -1;\n}\n", encoding="utf-8")

    excl_cpp = src_dir / "auth.cpp"
    excl_cpp.write_text("// excluded auth unit\n", encoding="utf-8")

    unsup_hdr = src_dir / "worker.h"
    unsup_hdr.write_text("int sample_pid_rss(int rc, int n);\n", encoding="utf-8")

    api_spec = "19,23p;49p;51,52p"
    api_excerpt = extract_sed_excerpt_bytes(api_bytes, parse_sed_spec(api_spec))
    api_sha = hashlib.sha256(api_excerpt).hexdigest()

    proj_bytes = proj_cpp.read_bytes()
    proj_spec = "1,2p"
    proj_sha = hashlib.sha256(extract_sed_excerpt_bytes(proj_bytes, parse_sed_spec(proj_spec))).hexdigest()

    form_dir = target_root / "formalization"
    lean_dir = form_dir / "LEAN"
    ce_dir = form_dir / "counterexamples"
    lean_dir.mkdir(parents=True, exist_ok=True)
    ce_dir.mkdir(parents=True, exist_ok=True)

    (form_dir / "check-sources.sh").write_text(
        "#!/usr/bin/env bash\n"
        "set -euo pipefail\n"
        "check() {\n"
        '  sed -n "$2" "$1" | sha256sum --check <(printf "%s  -\\n" "$3")\n'
        "}\n"
        f"check app/src/api.cpp '{api_spec}' {api_sha}\n"
        f'check app/src/worker.cpp "{proj_spec}" {proj_sha}\n',
        encoding="utf-8",
    )

    (form_dir / "components.md").write_text(
        "# Component laws\n\n"
        "| ID | Observable law | Basis and domain |\n"
        "| --- | --- | --- |\n"
        "| A | Timeouts preserve host and port. | `app/src/api.cpp:19-23` |\n"
        "| D | Successful replies preserve status. | Public responses. |\n"
        "| E | Empty query leaves base unchanged. | Query law. |\n"
        "| F | Big-endian 32-bit words round-trip. | Positional base-256. |\n"
        "| H | Exit status reflects service return sign. | Process convention. |\n",
        encoding="utf-8",
    )

    (form_dir / "coverage.md").write_text(
        "# Coverage\n\n"
        "## What the proofs say\n\n"
        "| Law | Evidence and interpretation |\n"
        "| --- | --- |\n"
        "| A | [Photo](LEAN/Photo.lean): `presentation` proves timeout preservation. |\n"
        "| D | [Services](LEAN/Services.lean): `statusAndContent` checks reply status. |\n"
        "| E | `Services.emptyQuery` covers query formatting. |\n"
        "| F | [Photo](LEAN/Photo.lean): `roundTrip` proves word recovery. |\n"
        "| H | `Smoke.exitStatus` in [Photo](LEAN/Photo.lean) characterizes process return. |\n\n"
        "## Function-level boundaries\n\n"
        "| Whole value model | Checked behavior and assumptions |\n"
        "| --- | --- |\n"
        "| `apply_timeouts`, `strip_api` | A plus [Photo](LEAN/Photo.lean): complete value transformation. |\n\n"
        "| Projection | What is established and what remains outside the model |\n"
        "| --- | --- |\n"
        "| `sample_pid_rss` | H plus [Photo](LEAN/Photo.lean): post-read expression only; no OS calls. |\n\n"
        "## Per-file map\n\n"
        "| File | Status | Observation or reason |\n"
        "| --- | --- | --- |\n"
        "| `app/src/api.cpp` | Partial | A, D-F: 19-23 timeout, 49-52 path; no network I/O. |\n"
        "| `app/src/worker.cpp` | Partial | H: 1-2 post-read count expression only. |\n"
        "| `app/src/auth.cpp` | Excluded | C helper interface and authentication excluded. |\n"
        "| `app/src/worker.h` | Unsupported | Worker header declaration only. |\n",
        encoding="utf-8",
    )

    (lean_dir / "lean-toolchain").write_text("leanprover/lean4:v4.37.1\n", encoding="utf-8")
    (lean_dir / "lakefile.toml").write_text(
        'name = "photo"\n'
        'defaultTargets = ["Photo"]\n'
        "leanOptions = { warningAsError = true }\n\n"
        "[[lean_lib]]\n"
        'name = "Photo"\n'
        'roots = ["Photo", "Services"]\n',
        encoding="utf-8",
    )

    proof_body = "by native_decide" if use_forbidden_tactic else "rfl"
    (lean_dir / "Photo.lean").write_text(
        "namespace Photo\n\n"
        f"theorem presentation (n : Nat) : n = n := {proof_body}\n\n"
        "end Photo\n\n"
        "namespace Smoke\n\n"
        "theorem exitStatus (n : Nat) : n = n := rfl\n\n"
        "end Smoke\n",
        encoding="utf-8",
    )
    (lean_dir / "Services.lean").write_text(
        "namespace Services\n\n"
        "theorem statusAndContent (n : Nat) : n = n := rfl\n\n"
        "end Services\n",
        encoding="utf-8",
    )
    (ce_dir / "AxisSwap.lean").write_text(
        "import Photo\n\n"
        "namespace Photo\n"
        "theorem swapRejected : (1 : Nat) ≠ 2 := by decide\n"
        "#print axioms presentation\n"
        "#print axioms swapRejected\n"
        "end Photo\n",
        encoding="utf-8",
    )
    return target_root


class _FakeLeanRunner:
    def __init__(self, *, axiom_reported: str = "propext") -> None:
        self.axiom_reported = axiom_reported
        self.calls: list[tuple[tuple[str, ...], str]] = []

    def lean_flags(self) -> tuple[str, ...]:
        return ("-DwarningAsError=true", "-M", "3072", "-T", "200000")

    def execute(
        self,
        argv: Sequence[str],
        *,
        target_mount_dir: Path,
        scratch_dir: Path,
        working_directory: str = "/scratch",
        extra_mounts: Sequence[Any] = (),
        environment: Mapping[str, str] | None = None,
    ) -> LeanCommandOutcome:
        del target_mount_dir, extra_mounts, environment
        cmd = tuple(str(x) for x in argv)
        self.calls.append((cmd, working_directory))

        if cmd[:2] == ("/opt/lean/bin/lake", "build"):
            build_lib = scratch_dir / "workspace" / "formalization" / "LEAN" / ".lake" / "build" / "lib" / "lean"
            build_lib.mkdir(parents=True, exist_ok=True)
            (build_lib / "Photo.olean").write_bytes(b"FAKE_OLEAN_PHOTO")
            (build_lib / "Photo.ilean").write_text('{"module":"Photo"}', encoding="utf-8")
            (build_lib / "Services.olean").write_bytes(b"FAKE_OLEAN_SERVICES")
            return LeanCommandOutcome(
                ok=True,
                status="succeeded",
                exit_code=0,
                stdout="Build completed successfully.\n",
                stderr="",
                receipt_path=None,
            )

        if len(cmd) >= 3 and cmd[2].endswith("leanchecker"):
            return LeanCommandOutcome(
                ok=True,
                status="succeeded",
                exit_code=0,
                stdout="leanchecker: replayed 2 modules\n",
                stderr="",
                receipt_path=None,
            )

        if cmd[-1] == "_AppsecAxiomAudit.lean":
            audit_path = scratch_dir / "workspace" / "formalization" / "LEAN" / "_AppsecAxiomAudit.lean"
            assert audit_path.is_file()
            audit_text = audit_path.read_text(encoding="utf-8")
            assert "import Photo" in audit_text
            assert "import Services" in audit_text
            assert "#print axioms Photo.presentation" in audit_text
            assert "#print axioms Smoke.exitStatus" in audit_text
            assert "#print axioms Services.statusAndContent" in audit_text
            stdout = (
                f"'Photo.presentation' depends on axioms: [{self.axiom_reported}]\n"
                "'Smoke.exitStatus' does not depend on any axioms\n"
                "'Services.statusAndContent' depends on axioms: [propext]\n"
            )
            return LeanCommandOutcome(
                ok=True,
                status="succeeded",
                exit_code=0,
                stdout=stdout,
                stderr="",
                receipt_path=None,
            )

        if cmd[-1].endswith("AxisSwap.lean"):
            assert cmd[-1] == "../counterexamples/AxisSwap.lean"
            stdout = (
                "'Photo.presentation' depends on axioms: [propext]\n"
                "'Photo.swapRejected' does not depend on any axioms\n"
            )
            return LeanCommandOutcome(
                ok=True,
                status="succeeded",
                exit_code=0,
                stdout=stdout,
                stderr="",
                receipt_path=None,
            )

        raise AssertionError(f"unexpected fake Lean argv: {cmd!r}")


def test_excerpts_parser_and_verifier_handles_multirange_mismatch_missing_and_symlinks(
    tmp_path: Path,
) -> None:
    assert parse_sed_spec("19,23p;49p;51,52p") == ((19, 23), (49, 49), (51, 52))
    with pytest.raises(ValueError, match="reversed"):
        parse_sed_spec("10,5p")
    with pytest.raises(ValueError, match="unsupported"):
        parse_sed_spec("1,5d")

    target = tmp_path / "target"
    (target / "src").mkdir(parents=True)
    lines_bytes = b"".join(f"line-{idx}\n".encode("utf-8") for idx in range(1, 60))
    (target / "src" / "good.cpp").write_bytes(lines_bytes)
    (target / "src" / "bad.cpp").write_bytes(lines_bytes)

    outside = tmp_path / "outside_secret.txt"
    outside.write_text("secret\n", encoding="utf-8")
    os.symlink(outside, target / "src" / "link.cpp")

    spec = "19,23p;49p;51,52p"
    expected_good = hashlib.sha256(
        b"".join(
            f"line-{idx}\n".encode("utf-8")
            for idx in (*range(19, 24), 49, 51, 52)
        )
    ).hexdigest()
    wrong_sha = "0" * 64

    form = target / "formalization"
    form.mkdir()
    script = form / "check-sources.sh"
    script.write_text(
        "#!/usr/bin/env bash\n"
        f"check src/good.cpp '{spec}' {expected_good}\n"
        f"check src/bad.cpp '{spec}' {wrong_sha}\n"
        f"check src/missing.cpp '1,3p' {wrong_sha}\n"
        f"check src/link.cpp '1p' {wrong_sha}\n"
        f"check ../outside_secret.txt '1p' {wrong_sha}\n",
        encoding="utf-8",
    )

    summary = verify_source_excerpts(target, script)
    assert summary.script_present is True
    assert summary.total == 5
    assert summary.matched == 1
    assert summary.missing_files == 1
    assert summary.mismatched == 3

    assert summary.by_path["src/good.cpp"].matched is True
    assert summary.by_path["src/good.cpp"].observed_sha256 == expected_good
    assert summary.by_path["src/bad.cpp"].matched is False
    assert summary.by_path["src/bad.cpp"].error == "excerpt_digest_mismatch"
    assert summary.by_path["src/missing.cpp"].missing_file is True
    assert summary.by_path["src/link.cpp"].rejected_path is True
    assert "symlink_rejected" in (summary.by_path["src/link.cpp"].error or "")
    assert summary.by_path["../outside_secret.txt"].rejected_path is True
    assert "path_traversal_rejected" in (summary.by_path["../outside_secret.txt"].error or "")


def test_smoke_cpp_check_sources_and_coverage_match_100_percent() -> None:
    if not (SMOKE_CPP_TARGET / "formalization" / "check-sources.sh").is_file():
        pytest.skip(
            f"local smoke-cpp target checkout unavailable at {SMOKE_CPP_TARGET}"
        )

    excerpts = verify_source_excerpts(
        SMOKE_CPP_TARGET,
        SMOKE_CPP_TARGET / "formalization" / "check-sources.sh",
    )
    assert excerpts.script_present is True
    assert excerpts.parse_errors == ()
    assert excerpts.total == 15
    assert excerpts.matched == 15
    assert excerpts.mismatched == 0
    assert excerpts.missing_files == 0

    cov_md = (SMOKE_CPP_TARGET / "formalization" / "coverage.md").read_text(encoding="utf-8")
    comp_md = (SMOKE_CPP_TARGET / "formalization" / "components.md").read_text(encoding="utf-8")
    cov_doc = parse_formalization_coverage(
        run_id="smoke-cpp-readonly-test",
        coverage_markdown=cov_md,
        components_markdown=comp_md,
        excerpts=excerpts,
        target_root=SMOKE_CPP_TARGET,
        lake_dir=SMOKE_CPP_TARGET / "formalization" / "LEAN",
    )
    assert validate_lean_document("lean-formalization-coverage.schema.json", cov_doc, REPO_ROOT) == []
    assert [law["law_id"] for law in cov_doc["laws"]] == ["A", "B", "C", "D", "E", "F", "G", "H"]
    assert len(cov_doc["whole_value_models"]) == 7
    assert len(cov_doc["projections"]) == 7

    by_path = {entry["path"]: entry for entry in cov_doc["files"]}
    assert by_path["gameserver/src/udp_protocol.hpp"]["model_fidelity"] == "whole_value_model"
    assert by_path["gameserver/src/udp_protocol.hpp"]["excerpt_verified"] is True
    assert by_path["src/main.cpp"]["model_fidelity"] == "projection"
    assert by_path["app/src/save_crash.cpp"]["laws"] == ["D", "E", "F"]
    assert by_path["src/util.h"]["coverage_status"] == "Excluded"
    assert by_path["src/util.h"]["laws"] == []
    assert by_path["src/util.h"]["model_fidelity"] == "unmodeled"
    assert by_path["src/worker.h"]["coverage_status"] == "Unsupported"
    assert by_path["src/worker.h"]["model_fidelity"] == "unmodeled"


def test_coverage_parser_distinguishes_fidelity_laws_and_validates_schema(tmp_path: Path) -> None:
    target = _create_formalization_target(tmp_path / "target")
    excerpts = verify_source_excerpts(target, target / "formalization" / "check-sources.sh")
    cov_doc = parse_formalization_coverage(
        run_id="unit-cov-test",
        coverage_markdown=(target / "formalization" / "coverage.md").read_text(encoding="utf-8"),
        components_markdown=(target / "formalization" / "components.md").read_text(encoding="utf-8"),
        excerpts=excerpts,
        target_root=target,
        lake_dir=target / "formalization" / "LEAN",
        roots=("Photo", "Services"),
    )
    assert validate_lean_document("lean-formalization-coverage.schema.json", cov_doc, REPO_ROOT) == []

    files_by_path = {f["path"]: f for f in cov_doc["files"]}
    api_entry = files_by_path["app/src/api.cpp"]
    assert api_entry["coverage_status"] == "Partial"
    assert api_entry["model_fidelity"] == "whole_value_model"
    assert api_entry["excerpt_verified"] is True
    assert api_entry["laws"] == ["A", "D", "E", "F"]
    assert api_entry["modeled_line_ranges"] == [[19, 23], [49, 49], [51, 52]]
    assert "Photo" in api_entry["lean_modules"]
    assert "Services" in api_entry["lean_modules"]

    worker_entry = files_by_path["app/src/worker.cpp"]
    assert worker_entry["coverage_status"] == "Partial"
    assert worker_entry["model_fidelity"] == "projection"
    assert worker_entry["laws"] == ["H"]

    auth_entry = files_by_path["app/src/auth.cpp"]
    assert auth_entry["coverage_status"] == "Excluded"
    assert auth_entry["model_fidelity"] == "unmodeled"
    assert auth_entry["laws"] == []

    hdr_entry = files_by_path["app/src/worker.h"]
    assert hdr_entry["coverage_status"] == "Unsupported"
    assert hdr_entry["model_fidelity"] == "unmodeled"


def test_job_contract_and_not_applicable_when_target_lacks_formalization(tmp_path: Path) -> None:
    calls: list[Any] = []

    def _unexpected_runner() -> Any:
        calls.append("called")
        raise AssertionError("container runner must not be invoked when formalization/ is absent")

    job = build_job(runner_factory=_unexpected_runner, repository_root=REPO_ROOT)
    assert job.job_id == JOB_ID
    assert job.produces == PRODUCES
    assert job.consumes == CONSUMES
    assert job.strict_gaps is False
    assert job.input_validators == ()
    assert job.output_validators == ()
    assert tuple(u.unit_id for u in job.units) == (
        "discover.formalization_package",
        "verify.source_excerpts",
        "build.replay_and_audit",
        "acceptance.publish_handoff",
    )
    assert tuple(TOPOLOGY) == ("discover", "verify", "build", "acceptance")

    local_reg = JobRegistry()
    local_reg.register(JOB_ID, lambda: job)
    assert local_reg.build(JOB_ID).job_id == JOB_ID

    plain_target = tmp_path / "plain-target"
    plain_target.mkdir()
    (plain_target / "main.cpp").write_text("int main() { return 0; }\n", encoding="utf-8")

    cfg = load_config(_write_test_config(tmp_path / "ws"))
    runner = JobRunner(cfg)
    outcome = runner.run(job, target_root=plain_target, source_fingerprint="a" * 64)

    assert calls == []
    assert outcome["status"]["terminal_status"] == "NOT_APPLICABLE"
    assert outcome["status"]["gap_count"] == 0

    run_root = cfg.runtime.runs_dir / outcome["run_id"]
    cur_link = current_link_path(run_root, JOB_ID)
    assert cur_link.is_symlink()
    assert os.readlink(cur_link) == "attempt_0001"

    status_doc = read_instance_status(run_root, JOB_ID)
    assert status_doc is not None
    assert status_doc["terminal_status"] == "NOT_APPLICABLE"

    summary_path = cur_link / "out" / LEAN_FORMALIZATION_SUMMARY.name / "lean-formalization-summary.json"
    cov_path = cur_link / "out" / LEAN_FORMALIZATION_COVERAGE.name / "lean-formalization-coverage.json"
    summary_doc = json.loads(summary_path.read_text(encoding="utf-8"))
    cov_doc = json.loads(cov_path.read_text(encoding="utf-8"))

    assert validate_lean_document("lean-formalization-summary.schema.json", summary_doc, REPO_ROOT) == []
    assert validate_lean_document("lean-formalization-coverage.schema.json", cov_doc, REPO_ROOT) == []
    assert summary_doc["status"] == "not_applicable"
    assert summary_doc["formalization_present"] is False
    assert summary_doc["cache_published"] is False
    assert cov_doc["status"] == "not_applicable"


def test_job_runner_verified_formalization_publishes_olean_cache_and_valid_schemas(
    tmp_path: Path,
) -> None:
    target = _create_formalization_target(tmp_path / "target")
    fake_runner = _FakeLeanRunner(axiom_reported="propext")
    job = build_job(runner_factory=lambda: fake_runner, repository_root=REPO_ROOT)

    cfg = load_config(_write_test_config(tmp_path / "ws"))
    outcome = JobRunner(cfg).run(
        job,
        target_root=target,
        source_fingerprint="b" * 64,
    )

    assert outcome["status"]["terminal_status"] == "SUCCEEDED"
    assert outcome["status"]["gap_count"] == 0
    assert len(fake_runner.calls) == 4

    run_root = cfg.runtime.runs_dir / outcome["run_id"]
    cur_link = current_link_path(run_root, JOB_ID)
    assert cur_link.is_symlink()
    assert os.readlink(cur_link) == "attempt_0001"

    summary_file = cur_link / "out" / LEAN_FORMALIZATION_SUMMARY.name / "lean-formalization-summary.json"
    cov_file = cur_link / "out" / LEAN_FORMALIZATION_COVERAGE.name / "lean-formalization-coverage.json"
    cache_dir = cur_link / "out" / LEAN_BUILD_CACHE.name
    tool_io_dir = cur_link / "out" / LEAN_FORMALIZATION_TOOL_IO.name

    assert stat.S_IMODE(summary_file.stat().st_mode) & 0o222 == 0
    assert (cache_dir / "lakefile.toml").is_file()
    assert (cache_dir / ".lake" / "build" / "lib" / "lean" / "Photo.olean").is_file()
    assert not (cache_dir / "_AppsecAxiomAudit.lean").exists()
    assert (tool_io_dir / "01_lake_build" / "receipt.json").is_file()

    summary_doc = json.loads(summary_file.read_text(encoding="utf-8"))
    cov_doc = json.loads(cov_file.read_text(encoding="utf-8"))
    assert validate_lean_document("lean-formalization-summary.schema.json", summary_doc, REPO_ROOT) == []
    assert validate_lean_document("lean-formalization-coverage.schema.json", cov_doc, REPO_ROOT) == []

    assert summary_doc["status"] == "verified"
    assert summary_doc["formalization_present"] is True
    assert summary_doc["toolchain"] == "leanprover/lean4:v4.37.1"
    assert summary_doc["package_name"] == "photo"
    assert summary_doc["roots"] == ["Photo", "Services"]
    assert summary_doc["build_verified"] is True
    assert summary_doc["leanchecker_verified"] is True
    assert summary_doc["axiom_audit"] == {
        "checked": True,
        "passed": True,
        "forbidden_axioms_found": [],
        "declarations_audited": 3,
    }
    assert summary_doc["negative_controls"] == [
        {
            "path": "formalization/counterexamples/AxisSwap.lean",
            "passed": True,
            "forbidden_axioms": [],
        }
    ]
    assert summary_doc["cache_published"] is True
    assert summary_doc["counts"] == {
        "modeled_files_count": 2,
        "excluded_files_count": 1,
        "unsupported_files_count": 1,
        "laws_count": 5,
        "gaps_count": 0,
    }


class _LostAfterBuildRunner(_FakeLeanRunner):
    """The build answers; then the servers stop answering."""

    def execute(self, argv: Sequence[str], **options: Any) -> LeanCommandOutcome:
        if self.calls:
            self.calls.append((tuple(argv), options["working_directory"]))
            return LeanCommandOutcome(ok=False, status="execution_error", exit_code=None, stdout="", stderr="",
                                      receipt_path=None, error_detail="LeanFleetError: no server")
        return super().execute(argv, **options)


def test_a_fleet_lost_after_the_build_publishes_no_verified_cache(tmp_path: Path) -> None:
    target = _create_formalization_target(tmp_path / "target")
    job = build_job(runner_factory=_LostAfterBuildRunner, repository_root=REPO_ROOT)
    cfg = load_config(_write_test_config(tmp_path / "ws"))

    outcome = JobRunner(cfg).run(job, target_root=target, source_fingerprint="b" * 64)

    assert outcome["status"]["terminal_status"] == "COMPLETED_WITH_GAPS"
    current = current_link_path(cfg.runtime.runs_dir / outcome["run_id"], JOB_ID)
    summary = json.loads(
        (current / "out" / LEAN_FORMALIZATION_SUMMARY.name / "lean-formalization-summary.json").read_text("utf-8"))
    assert summary["build_verified"] is True and summary["leanchecker_verified"] is False
    assert summary["axiom_audit"]["passed"] is False and summary["cache_published"] is False
    assert not [control for control in summary["negative_controls"] if control["passed"]]
    assert len(summary["gaps"]) >= 3


def test_without_a_fleet_the_build_uses_the_plain_local_container(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    used: list[type] = []

    def execute(self: ContainerExecutor, request: ExecutionRequest) -> Any:
        used.append(type(self))
        raise ImageUnavailableError(request.tool_id)

    monkeypatch.delenv(LEAN_FLEET_ENV, raising=False)
    monkeypatch.setattr(ContainerExecutor, "execute", execute)
    cfg = load_config(_write_test_config(tmp_path / "ws"))

    JobRunner(cfg).run(build_job(repository_root=REPO_ROOT), source_fingerprint="b" * 64,
                       target_root=_create_formalization_target(tmp_path / "target"))

    assert set(used) == {ContainerExecutor}


@pytest.mark.parametrize("bad_axiom", ["sorryAx", "Lean.ofReduceBool"])
def test_job_runner_flags_forbidden_axioms_and_withholds_cache(
    tmp_path: Path,
    bad_axiom: str,
) -> None:
    target = _create_formalization_target(tmp_path / "target")
    fake_runner = _FakeLeanRunner(axiom_reported=bad_axiom)
    job = build_job(runner_factory=lambda: fake_runner, repository_root=REPO_ROOT)

    cfg = load_config(_write_test_config(tmp_path / "ws"))
    outcome = JobRunner(cfg).run(
        job,
        target_root=target,
        source_fingerprint="c" * 64,
    )

    assert outcome["status"]["terminal_status"] == "COMPLETED_WITH_GAPS"
    assert outcome["status"]["gap_count"] >= 1

    run_root = cfg.runtime.runs_dir / outcome["run_id"]
    cur_link = current_link_path(run_root, JOB_ID)
    assert cur_link.is_symlink()

    summary_doc = json.loads(
        (cur_link / "out" / LEAN_FORMALIZATION_SUMMARY.name / "lean-formalization-summary.json").read_text(
            encoding="utf-8"
        )
    )
    cov_doc = json.loads(
        (cur_link / "out" / LEAN_FORMALIZATION_COVERAGE.name / "lean-formalization-coverage.json").read_text(
            encoding="utf-8"
        )
    )
    assert validate_lean_document("lean-formalization-summary.schema.json", summary_doc, REPO_ROOT) == []
    assert validate_lean_document("lean-formalization-coverage.schema.json", cov_doc, REPO_ROOT) == []

    assert summary_doc["status"] == "degraded"
    assert summary_doc["axiom_audit"]["checked"] is True
    assert summary_doc["axiom_audit"]["passed"] is False
    assert bad_axiom in summary_doc["axiom_audit"]["forbidden_axioms_found"]
    assert summary_doc["cache_published"] is False
    assert not (cur_link / "out" / LEAN_BUILD_CACHE.name / "lakefile.toml").exists()
    assert len(list(iter_instance_gaps(cur_link))) >= 1


def test_job_runner_flags_forbidden_native_decide_tactic_in_source(tmp_path: Path) -> None:
    target = _create_formalization_target(tmp_path / "target", use_forbidden_tactic=True)
    fake_runner = _FakeLeanRunner(axiom_reported="propext")
    job = build_job(runner_factory=lambda: fake_runner, repository_root=REPO_ROOT)

    cfg = load_config(_write_test_config(tmp_path / "ws"))
    outcome = JobRunner(cfg).run(
        job,
        target_root=target,
        source_fingerprint="d" * 64,
    )

    assert outcome["status"]["terminal_status"] == "COMPLETED_WITH_GAPS"
    run_root = cfg.runtime.runs_dir / outcome["run_id"]
    cur_link = current_link_path(run_root, JOB_ID)
    summary_doc = json.loads(
        (cur_link / "out" / LEAN_FORMALIZATION_SUMMARY.name / "lean-formalization-summary.json").read_text(
            encoding="utf-8"
        )
    )
    assert validate_lean_document("lean-formalization-summary.schema.json", summary_doc, REPO_ROOT) == []
    assert summary_doc["axiom_audit"]["passed"] is False
    assert "native_decide" in summary_doc["axiom_audit"]["forbidden_axioms_found"]
    assert summary_doc["cache_published"] is False


def test_discover_supports_root_lakefile_lean_and_rejects_counterexample_symlinks(
    tmp_path: Path,
) -> None:
    target = tmp_path / "target-lean-dsl"
    form = target / "formalization"
    ce_dir = form / "counterexamples"
    ce_dir.mkdir(parents=True)

    (form / "lean-toolchain").write_text("leanprover/lean4:v4.37.1\n", encoding="utf-8")
    (form / "lakefile.lean").write_text(
        "import Lake\nopen Lake DSL\npackage demo\n@[default_target]\nlean_lib Demo\n",
        encoding="utf-8",
    )
    (form / "Demo.lean").write_text("namespace Demo\ntheorem ok : True := trivial\nend Demo\n", encoding="utf-8")

    outside = tmp_path / "Evil.lean"
    outside.write_text("#eval IO.println \"hi\"\n", encoding="utf-8")
    os.symlink(outside, ce_dir / "Evil.lean")

    class _RootRunner:
        def lean_flags(self) -> tuple[str, ...]:
            return ("-DwarningAsError=true", "-M", "3072", "-T", "200000")

        def execute(self, argv: Sequence[str], *, working_directory: str = "/scratch", **_kw: Any) -> LeanCommandOutcome:
            assert working_directory == "/scratch/workspace/formalization"
            cmd = tuple(str(x) for x in argv)
            out = "'Demo.ok' does not depend on any axioms\n" if cmd[-1] == "_AppsecAxiomAudit.lean" else ""
            return LeanCommandOutcome(ok=True, status="succeeded", exit_code=0, stdout=out, stderr="", receipt_path=None)

    job = build_job(runner_factory=lambda: _RootRunner(), repository_root=REPO_ROOT)
    cfg = load_config(_write_test_config(tmp_path / "ws"))
    outcome = JobRunner(cfg).run(job, target_root=target, source_fingerprint="e" * 64)

    assert outcome["status"]["terminal_status"] == "COMPLETED_WITH_GAPS"
    run_root = cfg.runtime.runs_dir / outcome["run_id"]
    cur_link = current_link_path(run_root, JOB_ID)
    summary_doc = json.loads(
        (cur_link / "out" / LEAN_FORMALIZATION_SUMMARY.name / "lean-formalization-summary.json").read_text(
            encoding="utf-8"
        )
    )
    assert summary_doc["lake_package_dir"] == "formalization"
    assert summary_doc["package_name"] == "demo"
    assert summary_doc["roots"] == ["Demo"]
    assert summary_doc["negative_controls"] == []
    assert any("Evil.lean" in g for g in summary_doc["gaps"])
