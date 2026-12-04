"""Unit regressions for producer-shard line-offset caching and scanner-input staging hashes."""

from __future__ import annotations

from collections import Counter
import dataclasses
import hashlib
import inspect
from pathlib import Path
import shutil
import sqlite3
from types import MappingProxyType
from typing import Any

import pytest

from appsec_review.jobs.job_evidence_collection import job as ec_job
from appsec_review.jobs.job_evidence_collection.adapters import ADAPTERS, Applicability
from appsec_review.runtime import UnitContext
from appsec_review.storage import canonical_json, file_sha256
from tests.unit.job_evidence_collection.support import FakeExecutor, ROOT, attempt_scope, make_unit_context


def _collect_retained_bytes(value: Any, seen: set[int] | None = None) -> list[bytes]:
    if seen is None:
        seen = set()
    obj_id = id(value)
    if obj_id in seen:
        return []
    seen.add(obj_id)
    if isinstance(value, (bytes, bytearray, memoryview)):
        return [bytes(value)]
    if isinstance(value, dict):
        found: list[bytes] = []
        for k, v in value.items():
            found.extend(_collect_retained_bytes(k, seen))
            found.extend(_collect_retained_bytes(v, seen))
        return found
    if isinstance(value, (list, tuple, set, frozenset)):
        found = []
        for item in value:
            found.extend(_collect_retained_bytes(item, seen))
        return found
    if dataclasses.is_dataclass(value) and not isinstance(value, type):
        found = []
        for field in dataclasses.fields(value):
            found.extend(_collect_retained_bytes(getattr(value, field.name), seen))
        return found
    return []


def _write_normalized_output(
    unit: Any,
    norm_rel: str,
    *,
    tool_id: str,
    records: list[dict[str, Any]],
) -> UnitContext:
    evidence_doc = {
        "schema": "appsec-review/static-tool-evidence/2",
        "terminal_status": "SUCCEEDED",
        "tool_id": tool_id,
        "records": records,
    }
    norm_path = unit.job.run_root / norm_rel
    norm_path.parent.mkdir(parents=True, exist_ok=True)
    norm_path.write_bytes(canonical_json(evidence_doc))
    norm_sha = file_sha256(norm_path)
    artifact_ref = {"path": norm_rel, "sha256": norm_sha, "size_bytes": norm_path.stat().st_size}
    normalize_out = {
        "terminal_status": "SUCCEEDED",
        "tool_id": tool_id,
        "record_count": len(records),
        "artifact": artifact_ref,
        "normalized_artifact": artifact_ref,
        "not_applicable_inputs": [],
        "gaps": [],
    }
    return UnitContext(
        unit.job,
        unit.unit_id,
        unit.step_id,
        unit.task_id,
        unit.unit_root,
        MappingProxyType({"source_sast.semgrep_normalize": normalize_out}),
    )


def test_producer_shard_builds_one_newline_table_per_file_and_releases_source_bytes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    file_a_bytes = (
        b"first = 1\r\n"
        + "caf\u00e9 = '\U0001f680'\r\n".encode("utf-8")
        + b"bare\rcr_same_line\n"
        + b"tail = 0\r\n"
    )
    file_b_bytes = (
        b"int alpha = 1;\n"
        + "/* \u03bb-note */\n".encode("utf-8")
        + b"return alpha;"
    )
    file_empty_bytes = b""

    target_files = {
        "src/crlf_utf8.py": file_a_bytes,
        "src/no_trailing_lf.c": file_b_bytes,
        "src/empty.txt": file_empty_bytes,
        "src/unreferenced.py": b"unused = True\n",
    }
    unit, _, _ = make_unit_context(
        tmp_path,
        unit_id="source_sast.semgrep_index",
        target_files=target_files,
    )
    sha_a = hashlib.sha256(file_a_bytes).hexdigest()
    sha_b = hashlib.sha256(file_b_bytes).hexdigest()
    sha_empty = hashlib.sha256(file_empty_bytes).hexdigest()

    # Interleave 12 located records across 3 distinct files (plus 1 unlocated record),
    # including a repeated location on src/crlf_utf8.py line 2.
    located_specs = [
        ("ev-01", "src/crlf_utf8.py", sha_a, 1, 1, 0, 11),
        ("ev-02", "src/no_trailing_lf.c", sha_b, 1, 1, 0, 15),
        ("ev-03", "src/crlf_utf8.py", sha_a, 2, 2, 11, 27),
        ("ev-04", "src/no_trailing_lf.c", sha_b, 3, 3, 29, 42),
        ("ev-05", "src/empty.txt", sha_empty, 1, 1, 0, 0),
        ("ev-06", "src/crlf_utf8.py", sha_a, 2, 2, 11, 27),  # exact repeated location
        ("ev-07", "src/crlf_utf8.py", sha_a, 3, 3, 27, 45),  # lone CR stays on same LF line
        ("ev-08", "src/no_trailing_lf.c", sha_b, 2, 3, 15, 42),
        ("ev-09", "src/crlf_utf8.py", sha_a, 2, 4, 11, 55),
        ("ev-10", "src/crlf_utf8.py", sha_a, 10, 15, 55, 55),  # beyond EOF with trailing CRLF
        ("ev-11", "src/no_trailing_lf.c", sha_b, 10, 12, 29, 42),  # beyond EOF without trailing LF
        ("ev-12", "src/empty.txt", sha_empty, 3, 5, 0, 0),  # beyond EOF on empty input
    ]
    records: list[dict[str, Any]] = [
        {
            "evidence_id": ev_id,
            "native_rule_id": f"rule-{ev_id}",
            "message": f"msg {ev_id}",
            "severity": "MEDIUM",
            "location": {
                "path": rel_path,
                "source_sha256": sha,
                "start_line": start_line,
                "end_line": end_line,
            },
        }
        for ev_id, rel_path, sha, start_line, end_line, _, _ in located_specs
    ]
    records.insert(
        4,
        {
            "evidence_id": "ev-unlocated",
            "native_rule_id": "rule-unlocated",
            "message": "package note",
            "severity": "LOW",
        },
    )

    norm_rel = "data/jobs/job_evidence_collection/attempts/attempt_0001/steps/source_sast/tasks/semgrep_scan/evidence.json"
    ctx = _write_normalized_output(unit, norm_rel, tool_id="tool-semgrep", records=records)

    newline_scans: list[int] = []
    real_re = ec_job.re

    class _ReSpy:
        def __getattr__(self, name: str) -> Any:
            return getattr(real_re, name)

        def finditer(self, pattern: Any, string: Any, flags: int = 0) -> Any:
            if pattern == b"\n":
                newline_scans.append(len(string))
            return real_re.finditer(pattern, string, flags)

    retained_source_bytes: list[bytes] = []
    real_index_builder = ec_job.IndexBuilder

    class _InspectingIndexBuilder(real_index_builder):  # type: ignore[misc, valid-type]
        def build(self) -> str:
            frame = inspect.currentframe()
            try:
                caller = frame.f_back if frame is not None else None
                if caller is not None:
                    scoped = {
                        key: val
                        for key, val in caller.f_locals.items()
                        if key not in {"unit", "builder"}
                    }
                    # Deduplicate identical bytes object ids across local references.
                    seen_payload_ids: set[int] = set()
                    for raw in _collect_retained_bytes(scoped):
                        if id(raw) not in seen_payload_ids:
                            seen_payload_ids.add(id(raw))
                            retained_source_bytes.append(raw)
            finally:
                del frame
            return super().build()

    monkeypatch.setattr(ec_job, "re", _ReSpy())
    monkeypatch.setattr(ec_job, "IndexBuilder", _InspectingIndexBuilder)

    shard_out = ec_job._build_producer_shard(ctx, "source_sast.semgrep_normalize")
    shard_file = unit.job.run_root / shard_out["index_identity"]["relative_path"]

    with sqlite3.connect(shard_file) as db:
        rows = db.execute(
            """
            SELECT e.native_id, l.path, l.file_sha256, l.start_byte, l.end_byte, l.start_line, l.end_line
            FROM entities e
            LEFT JOIN locations l ON l.entity_id = e.identity
            WHERE e.kind = 'tool_observation'
            ORDER BY e.native_id
            """
        ).fetchall()

    by_id = {row[0]: row[1:] for row in rows}
    assert len(by_id) == 13
    assert by_id["ev-unlocated"] == (None, None, None, None, None, None)

    expected_slices = {
        "ev-01": b"first = 1\r\n",
        "ev-02": b"int alpha = 1;\n",
        "ev-03": "caf\u00e9 = '\U0001f680'\r\n".encode("utf-8"),
        "ev-04": b"return alpha;",
        "ev-05": b"",
        "ev-06": "caf\u00e9 = '\U0001f680'\r\n".encode("utf-8"),
        "ev-07": b"bare\rcr_same_line\n",
        "ev-08": "/* \u03bb-note */\n".encode("utf-8") + b"return alpha;",
        "ev-09": "caf\u00e9 = '\U0001f680'\r\n".encode("utf-8") + b"bare\rcr_same_line\n" + b"tail = 0\r\n",
        "ev-10": b"",
        "ev-11": b"return alpha;",
        "ev-12": b"",
    }
    for ev_id, rel_path, sha, start_line, end_line, exp_start, exp_end in located_specs:
        assert by_id[ev_id] == (rel_path, sha, exp_start, exp_end, start_line, end_line)
        assert target_files[rel_path][exp_start:exp_end] == expected_slices[ev_id]

    assert (len(newline_scans), len(retained_source_bytes)) == (3, 0)
    assert sorted(newline_scans) == sorted([len(file_a_bytes), len(file_b_bytes), len(file_empty_bytes)])


def test_producer_shard_rejects_digest_mismatch_and_invalid_line_spans(tmp_path: Path) -> None:
    content = b"line1\nline2\n"
    sha = hashlib.sha256(content).hexdigest()
    norm_rel = "data/jobs/job_evidence_collection/attempts/attempt_0001/steps/source_sast/tasks/semgrep_scan/evidence.json"

    # 1. Digest mismatch on initial load of a located file.
    unit_bad_first, _, _ = make_unit_context(
        tmp_path / "bad_first",
        unit_id="source_sast.semgrep_index",
        target_files={"src/a.py": content},
    )
    ctx_bad_first = _write_normalized_output(
        unit_bad_first,
        norm_rel,
        tool_id="tool-semgrep",
        records=[{
            "evidence_id": "e1",
            "location": {"path": "src/a.py", "source_sha256": "0" * 64, "start_line": 1, "end_line": 1},
        }],
    )
    with pytest.raises(ValueError, match="static evidence source hash differs from accepted catalog"):
        ec_job._build_producer_shard(ctx_bad_first, "source_sast.semgrep_normalize")

    # 2. Digest mismatch on a later record referencing an already-verified file.
    unit_bad_second, _, _ = make_unit_context(
        tmp_path / "bad_second",
        unit_id="source_sast.semgrep_index",
        target_files={"src/a.py": content},
    )
    ctx_bad_second = _write_normalized_output(
        unit_bad_second,
        norm_rel,
        tool_id="tool-semgrep",
        records=[
            {
                "evidence_id": "e1",
                "location": {"path": "src/a.py", "source_sha256": sha, "start_line": 1, "end_line": 1},
            },
            {
                "evidence_id": "e2",
                "location": {"path": "src/a.py", "source_sha256": "b" * 64, "start_line": 2, "end_line": 2},
            },
        ],
    )
    with pytest.raises(ValueError, match="static evidence source hash differs from accepted catalog"):
        ec_job._build_producer_shard(ctx_bad_second, "source_sast.semgrep_normalize")

    # 3. Zero/negative start_line continues to fail closed in SourceLocation validation.
    for bad_start, bad_end in ((0, 1), (-1, 1)):
        unit_bad_line, _, _ = make_unit_context(
            tmp_path / f"bad_line_{bad_start}",
            unit_id="source_sast.semgrep_index",
            target_files={"src/a.py": content},
        )
        ctx_bad_line = _write_normalized_output(
            unit_bad_line,
            norm_rel,
            tool_id="tool-semgrep",
            records=[{
                "evidence_id": "e1",
                "location": {
                    "path": "src/a.py",
                    "source_sha256": sha,
                    "start_line": bad_start,
                    "end_line": bad_end,
                },
            }],
        )
        with pytest.raises(ValueError, match="invalid (byte|line) span"):
            ec_job._build_producer_shard(ctx_bad_line, "source_sast.semgrep_normalize")


def test_selected_file_staging_hashes_reused_destinations_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    unit, catalog, _ = make_unit_context(
        tmp_path,
        unit_id="software_inventory.syft_scan",
        target_files={
            "a.txt": "alpha\n",
            "nested/b.txt": "bravo\n",
            "unselected.txt": "excluded\n",
        },
        declared_releases=False,
    )
    selection = Applicability(True, "selected subset", ("a.txt", "nested/b.txt"), "directory")
    staged_roots: list[Path] = []

    class _CapturingExecutor(FakeExecutor):
        def execute(self, request: Any) -> Any:
            staged_roots.append(request.target_root.resolve())
            return super().execute(request)

    hash_counts: Counter[Path] = Counter()
    real_file_sha256 = ec_job.file_sha256

    def _counting_sha256(path: Path) -> str:
        hash_counts[path.resolve()] += 1
        return real_file_sha256(path)

    monkeypatch.setattr(ec_job, "file_sha256", _counting_sha256)

    with attempt_scope(unit):
        first = ec_job._execute_tool(
            unit,
            ADAPTERS["tool-syft"],
            catalog,
            lambda u: _CapturingExecutor(ROOT, u.job.run_root, []),
            None,
            selection,
        )
    assert first["terminal_status"] == "SUCCEEDED"
    assert len(staged_roots) == 1
    staged_root = staged_roots[0]
    target_root = unit.job.target_root.resolve()
    assert sorted(
        p.relative_to(staged_root).as_posix() for p in staged_root.rglob("*") if p.is_file()
    ) == ["a.txt", "nested/b.txt"]

    # Pass 1 copied fresh files: 1 source hash + 1 post-copy destination hash per selected file.
    for rel in ("a.txt", "nested/b.txt"):
        assert hash_counts[(target_root / rel).resolve()] == 1
        assert hash_counts[(staged_root / rel).resolve()] == 1
    assert hash_counts[(target_root / "unselected.txt").resolve()] == 0

    # Pass 2 reuses existing unchanged destinations: 1 source hash + 1 destination hash (NOT 2).
    hash_counts.clear()
    with attempt_scope(unit):
        second = ec_job._execute_tool(
            unit,
            ADAPTERS["tool-syft"],
            catalog,
            lambda u: _CapturingExecutor(ROOT, u.job.run_root, []),
            None,
            selection,
        )
    assert second["terminal_status"] == "SUCCEEDED"
    assert staged_roots[1] == staged_root
    for rel in ("a.txt", "nested/b.txt"):
        assert hash_counts[(target_root / rel).resolve()] == 1
        assert hash_counts[(staged_root / rel).resolve()] == 1


def test_selected_file_staging_preserves_integrity_and_boundary_failures(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    selection = Applicability(True, "selected subset", ("a.txt", "nested/b.txt"), "directory")

    def _make_case(name: str) -> tuple[Any, Any, list[Path]]:
        unit, catalog, _ = make_unit_context(
            tmp_path / name,
            unit_id="software_inventory.syft_scan",
            target_files={"a.txt": "alpha\n", "nested/b.txt": "bravo\n"},
            declared_releases=False,
        )
        roots: list[Path] = []

        class _Exec(FakeExecutor):
            def execute(self, request: Any) -> Any:
                roots.append(request.target_root.resolve())
                return super().execute(request)

        with attempt_scope(unit):
            out = ec_job._execute_tool(
                unit, ADAPTERS["tool-syft"], catalog, lambda u: _Exec(ROOT, u.job.run_root, []), None, selection
            )
        assert out["terminal_status"] == "SUCCEEDED" and len(roots) == 1
        return unit, catalog, roots

    class _NeverExecute(FakeExecutor):
        def execute(self, request: Any) -> Any:
            pytest.fail("invalid staged input must not reach container execution")

    # 1. Changed source file is rejected.
    unit_src, cat_src, _ = _make_case("changed_source")
    (unit_src.job.target_root / "a.txt").write_text("tampered-source\n", encoding="utf-8")
    with attempt_scope(unit_src), pytest.raises(
        ValueError, match="accepted scanner input changed or escapes the target: a.txt"
    ):
        ec_job._execute_tool(
            unit_src, ADAPTERS["tool-syft"], cat_src, lambda u: _NeverExecute(ROOT, u.job.run_root, []), None, selection
        )

    # 2. Changed/corrupted pre-existing staged destination is rejected.
    unit_dst, cat_dst, roots_dst = _make_case("changed_dest")
    (roots_dst[0] / "a.txt").write_text("corrupted-staged\n", encoding="utf-8")
    with attempt_scope(unit_dst), pytest.raises(
        ValueError, match="staged scanner input identity changed: a.txt"
    ):
        ec_job._execute_tool(
            unit_dst, ADAPTERS["tool-syft"], cat_dst, lambda u: _NeverExecute(ROOT, u.job.run_root, []), None, selection
        )

    # 3. Symlink inside staged inputs is rejected.
    unit_sym, cat_sym, roots_sym = _make_case("symlink_staged")
    (roots_sym[0] / "link.txt").symlink_to(unit_sym.job.target_root / "a.txt")
    with attempt_scope(unit_sym), pytest.raises(
        ValueError, match="staged scanner inputs contain a symlink"
    ):
        ec_job._execute_tool(
            unit_sym, ADAPTERS["tool-syft"], cat_sym, lambda u: _NeverExecute(ROOT, u.job.run_root, []), None, selection
        )

    # 4. Extra unrequested file inside staged inputs is rejected.
    unit_extra, cat_extra, roots_extra = _make_case("extra_staged")
    (roots_extra[0] / "extra.txt").write_text("unexpected\n", encoding="utf-8")
    with attempt_scope(unit_extra), pytest.raises(
        ValueError, match="staged scanner inputs differ from the accepted selection"
    ):
        ec_job._execute_tool(
            unit_extra,
            ADAPTERS["tool-syft"],
            cat_extra,
            lambda u: _NeverExecute(ROOT, u.job.run_root, []),
            None,
            selection,
        )

    # 5. Fresh copy still verifies destination bytes post-copy.
    unit_copy, cat_copy, _ = make_unit_context(
        tmp_path / "corrupt_copy",
        unit_id="software_inventory.syft_scan",
        target_files={"a.txt": "alpha\n", "nested/b.txt": "bravo\n"},
        declared_releases=False,
    )
    real_copyfile = shutil.copyfile

    def _corrupting_copyfile(src: Any, dst: Any, *args: Any, **kwargs: Any) -> Any:
        result = real_copyfile(src, dst, *args, **kwargs)
        Path(dst).write_bytes(b"corrupted-during-copy\n")
        return result

    monkeypatch.setattr(ec_job.shutil, "copyfile", _corrupting_copyfile)
    with attempt_scope(unit_copy), pytest.raises(
        ValueError, match="staged scanner input identity changed: a.txt"
    ):
        ec_job._execute_tool(
            unit_copy,
            ADAPTERS["tool-syft"],
            cat_copy,
            lambda u: _NeverExecute(ROOT, u.job.run_root, []),
            None,
            selection,
        )
