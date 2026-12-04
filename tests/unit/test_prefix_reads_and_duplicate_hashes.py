"""Algorithmic regressions for bounded magic-byte reads and duplicate SHA-256 passes."""

from __future__ import annotations

from collections import Counter
from contextlib import contextmanager
import hashlib
import json
from pathlib import Path
import shutil
from types import SimpleNamespace
from typing import Any

import pytest

from appsec_review.config.assurance import ComponentReleases, ReviewPolicy
from appsec_review.jobs.job_cpp_compiled_analysis import job as cpp_job
from appsec_review.jobs.job_language_build import wasm as wasm_mod
from appsec_review.jobs.job_profile_data import (
    ProfileBounds,
    ProfileIntegrityError,
    ingest_profile_artifacts,
    job as profile_job,
)
from appsec_review.jobs.job_review_package_assembly import job as pkg_job
from appsec_review.storage import atomic_json, file_sha256
from tests.unit.job_review_package_assembly.test_handlers import (
    _make_job_context,
    _make_unit_context,
    _seed_zero_gap_run,
)


DIGEST = "sha256:" + "a" * 64


class _EventSink:
    def __init__(self) -> None:
        self.records: list[tuple[str, dict[str, Any]]] = []

    def write(self, event_type: str, **fields: Any) -> None:
        self.records.append((event_type, fields))


def _leaf_key(path: Path) -> Path:
    return path.parent.resolve() / path.name if path.name else path.resolve()


class _GuardedBinaryReader:
    """Real file wrapper enforcing bounded reads and recording bytes read."""

    def __init__(
        self,
        raw_stream: Any,
        resolved: Path,
        *,
        max_read_bytes: int | None,
        bytes_read: Counter[Path],
    ) -> None:
        self._stream = raw_stream
        self._resolved = resolved
        self._max_read_bytes = max_read_bytes
        self._bytes_read = bytes_read

    def read(self, size: int | None = -1) -> bytes:
        if self._max_read_bytes is not None and (
            size is None or size < 0 or size > self._max_read_bytes
        ):
            raise AssertionError(
                f"read-size guard violated on {self._resolved.name}: "
                f"read({size}) > {self._max_read_bytes}"
            )
        chunk = self._stream.read() if size is None or size < 0 else self._stream.read(size)
        self._bytes_read[self._resolved] += len(chunk)
        return chunk

    def __getattr__(self, name: str) -> Any:
        return getattr(self._stream, name)

    def __enter__(self) -> _GuardedBinaryReader:
        self._stream.__enter__()
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> Any:
        return self._stream.__exit__(exc_type, exc, tb)


@contextmanager
def _instrument_io_and_hashes(
    monkeypatch: pytest.MonkeyPatch,
    target_module: Any,
    watched_root: Path,
    *,
    max_non_hash_read_bytes: int | None = 4,
):
    """Guard binary reads outside file_sha256 under watched_root and count file_sha256 per path."""
    resolved_root = _leaf_key(watched_root)
    hash_counts: Counter[Path] = Counter()
    non_hash_bytes_read: Counter[Path] = Counter()
    in_file_sha256 = 0
    orig_sha256 = target_module.file_sha256
    orig_open = Path.open

    def counted_sha256(path: Path) -> str:
        nonlocal in_file_sha256
        resolved = _leaf_key(Path(path))
        hash_counts[resolved] += 1
        in_file_sha256 += 1
        try:
            return orig_sha256(path)
        finally:
            in_file_sha256 -= 1

    def guarded_open(self: Path, mode: str = "r", *args: Any, **kwargs: Any) -> Any:
        stream = orig_open(self, mode, *args, **kwargs)
        if "b" in mode and "r" in mode and in_file_sha256 == 0:
            resolved = _leaf_key(self)
            if resolved == resolved_root or resolved.is_relative_to(resolved_root):
                return _GuardedBinaryReader(
                    stream,
                    resolved,
                    max_read_bytes=max_non_hash_read_bytes,
                    bytes_read=non_hash_bytes_read,
                )
        return stream

    monkeypatch.setattr(target_module, "file_sha256", counted_sha256)
    monkeypatch.setattr(Path, "open", guarded_open)
    yield hash_counts, non_hash_bytes_read


def _make_cpp_unit(tmp_path: Path, unit_id: str) -> Any:
    run_root = tmp_path / "run-cpp"
    target_root = tmp_path / "target"
    run_root.mkdir(parents=True, exist_ok=True)
    target_root.mkdir(parents=True, exist_ok=True)
    unit_root = run_root / "units" / unit_id.replace(".", "-")
    unit_root.mkdir(parents=True, exist_ok=True)
    store: dict[str, Any] = {}
    job_ctx = SimpleNamespace(
        job_id="job_cpp_compiled_analysis",
        run_id="run-cpp",
        attempt_id="attempt-001",
        run_root=run_root,
        target_root=target_root,
        repository_root=tmp_path / "empty-repo",
        source_fingerprint="f" * 64,
        config=SimpleNamespace(settings={"seeded": {"mode": "whole_program"}}),
        review_policy=ReviewPolicy(
            releases=ComponentReleases(
                {
                    "platform": "rel/1",
                    "validation": "rel/1",
                    "tool-native-cpp": "rel/1",
                    "tool-infer": "rel/1",
                }
            )
        ),
        events=_EventSink(),
        consumable_handoffs={},
        upstream_handoffs={},
    )
    return SimpleNamespace(
        job=job_ctx,
        unit_id=unit_id,
        unit_root=unit_root,
        output=lambda name: store[name],
        _store=store,
    )


def _stage_cpp_prepare_action(unit: Any) -> tuple[dict[str, Any], Path, Path]:
    target_app = unit.job.target_root / "app"
    (target_app / "src").mkdir(parents=True, exist_ok=True)
    src_main = target_app / "src" / "main.cpp"
    src_hdr = target_app / "src" / "main.hpp"
    src_main.write_text('#include "main.hpp"\nint main() { return VALUE; }\n', encoding="utf-8")
    src_hdr.write_text("#define VALUE 7\n", encoding="utf-8")

    workspace = unit.job.run_root / "data" / "build" / "native" / "ws"
    (workspace / "build").mkdir(parents=True, exist_ok=True)
    obj = workspace / "build" / "main.o"
    obj.write_bytes(b"\x7fELFobject-bytes")
    cdb = workspace / "build" / "compile_commands.json"
    cdb.write_text(
        json.dumps(
            [
                {
                    "directory": "/scratch/source",
                    "file": "/scratch/source/src/main.cpp",
                    "arguments": [
                        "clang++",
                        "-c",
                        "/scratch/source/src/main.cpp",
                        "-o",
                        "/scratch/build/main.o",
                    ],
                }
            ]
        ),
        encoding="utf-8",
    )

    ws_files = {
        p.relative_to(workspace).as_posix(): file_sha256(p)
        for p in sorted(workspace.rglob("*"))
        if p.is_file()
    }
    ws_manifest = unit.job.run_root / "data" / "build" / "native" / "workspace-manifest.json"
    atomic_json(ws_manifest, {"schema": "appsec-review/build-workspace-manifest/1", "files": ws_files})

    action = {
        "project_key": "proj-app",
        "project_id": "cpp:app",
        "root": "app",
        "build_system": "cmake",
        "family": "native",
        "native_components": [],
        "compile_database_origin": "build-system",
        "language_build_handoff_sha256": "b" * 64,
        "receipt": {
            "terminal_status": "SUCCEEDED",
            "fingerprint": "1" * 64,
            "workspace": workspace.relative_to(unit.job.run_root).as_posix(),
            "workspace_manifest": {
                "path": ws_manifest.relative_to(unit.job.run_root).as_posix(),
                "sha256": file_sha256(ws_manifest),
            },
            "artifacts": [
                {
                    "path": obj.relative_to(unit.job.run_root).as_posix(),
                    "sha256": file_sha256(obj),
                }
            ],
            "recipe": {"build_dir": "build"},
            "image": {"image_id": DIGEST},
            "gaps": [],
        },
    }
    return action, target_app, workspace


def test_cpp_catalog_uses_bounded_magic_reads_across_short_and_large_files(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    unit = _make_cpp_unit(tmp_path, "catalog.projects")
    action, _, _ = _stage_cpp_prepare_action(unit)
    handlers = {u.unit_id: u.handler for u in cpp_job.build_job().units}
    unit._store["plan.accepted_cpp_plan"] = {"plan": {"actions": [action]}}
    unit._store["prepare.projects"] = handlers["prepare.projects"](unit)

    case_root = cpp_job._case_root(unit, "proj-app")
    build_dir = case_root / "build"
    empty_file = build_dir / "empty_bin"
    two_byte = build_dir / "two_byte"
    three_byte = build_dir / "three_byte"
    large_non_elf = build_dir / "large_assets.bin"
    large_elf = build_dir / "app_server"
    static_lib = build_dir / "libcore.a"
    shared_lib = build_dir / "libplug.so"
    symlink_elf = build_dir / "linked_server"

    empty_file.write_bytes(b"")
    two_byte.write_bytes(b"\x7fE")
    three_byte.write_bytes(b"\x7fEL")
    large_non_elf.write_bytes(b"DATA" + (b"\xaa" * (2 * 1024 * 1024)))
    large_elf.write_bytes(b"\x7fELF" + (b"\x02" * (2 * 1024 * 1024)))
    static_lib.write_bytes(b"!<arch>\n")
    shared_lib.write_bytes(b"\x7fELFshared")
    symlink_elf.symlink_to(large_elf)

    expected_elf_sha = file_sha256(large_elf)
    expected_obj_sha = file_sha256(build_dir / "main.o")
    expected_static_sha = file_sha256(static_lib)
    expected_shared_sha = file_sha256(shared_lib)

    with _instrument_io_and_hashes(monkeypatch, cpp_job, build_dir, max_non_hash_read_bytes=4) as (
        hash_counts,
        magic_bytes_read,
    ):
        catalog_out = handlers["catalog.projects"](unit)["projects"]["proj-app"]

    assert catalog_out["terminal_status"] == "SUCCEEDED"
    by_path = {row["path"]: row for row in catalog_out["outputs"]}
    assert set(by_path) == {"build/app_server", "build/libcore.a", "build/libplug.so", "build/main.o"}
    assert by_path["build/app_server"] == {
        "path": "build/app_server",
        "kind": "executable",
        "sha256": expected_elf_sha,
        "size_bytes": large_elf.stat().st_size,
    }
    assert by_path["build/libcore.a"]["kind"] == "library"
    assert by_path["build/libcore.a"]["sha256"] == expected_static_sha
    assert by_path["build/libplug.so"]["kind"] == "library"
    assert by_path["build/libplug.so"]["sha256"] == expected_shared_sha
    assert by_path["build/main.o"]["kind"] == "object"
    assert by_path["build/main.o"]["sha256"] == expected_obj_sha

    assert magic_bytes_read[_leaf_key(empty_file)] == 0
    assert magic_bytes_read[_leaf_key(two_byte)] == 2
    assert magic_bytes_read[_leaf_key(three_byte)] == 3
    assert magic_bytes_read[_leaf_key(large_non_elf)] == 4
    assert magic_bytes_read[_leaf_key(large_elf)] == 4

    for rejected in (empty_file, two_byte, three_byte, large_non_elf, symlink_elf):
        assert hash_counts[_leaf_key(rejected)] == 0
    for retained in (large_elf, static_lib, shared_lib, build_dir / "main.o"):
        assert hash_counts[_leaf_key(retained)] == 1


def test_cpp_prepare_reuses_verified_staged_digest_and_preserves_custody_failures(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    unit = _make_cpp_unit(tmp_path / "clean", "prepare.projects")
    action, target_app, _ = _stage_cpp_prepare_action(unit)
    handlers = {u.unit_id: u.handler for u in cpp_job.build_job().units}
    unit._store["plan.accepted_cpp_plan"] = {"plan": {"actions": [action]}}

    with _instrument_io_and_hashes(
        monkeypatch, cpp_job, tmp_path / "clean", max_non_hash_read_bytes=None
    ) as (hash_counts, _):
        prepared = handlers["prepare.projects"](unit)["projects"]["proj-app"]

    case_root = cpp_job._case_root(unit, "proj-app")
    src_main = _leaf_key((target_app / "src" / "main.cpp"))
    staged_main = _leaf_key((case_root / "source" / "src" / "main.cpp"))
    src_hdr = _leaf_key((target_app / "src" / "main.hpp"))
    staged_hdr = _leaf_key((case_root / "source" / "src" / "main.hpp"))

    assert hash_counts[src_main] == 1
    assert hash_counts[staged_main] == 1
    assert hash_counts[src_hdr] == 1
    assert hash_counts[staged_hdr] == 1

    mapped = {row["target_path"]: row for row in prepared["mapping"]["files"]}
    assert mapped["app/src/main.cpp"]["sha256"] == file_sha256(src_main)
    assert mapped["app/src/main.hpp"]["sha256"] == file_sha256(src_hdr)

    orig_copytree = shutil.copytree

    def mutate_source_after_copy(src: Any, dst: Any, *args: Any, **kwargs: Any) -> Any:
        res = orig_copytree(src, dst, *args, **kwargs)
        if Path(dst).name == "source":
            (Path(src) / "src" / "main.cpp").write_text("int main() { return 99; }\n", encoding="utf-8")
        return res

    u_src = _make_cpp_unit(tmp_path / "changed_src", "prepare.projects")
    act_src, _, _ = _stage_cpp_prepare_action(u_src)
    u_src._store["plan.accepted_cpp_plan"] = {"plan": {"actions": [act_src]}}
    monkeypatch.setattr(cpp_job.shutil, "copytree", mutate_source_after_copy)
    with pytest.raises(ValueError, match="accepted native source mapping changed"):
        handlers["prepare.projects"](u_src)

    def mutate_dest_after_copy(src: Any, dst: Any, *args: Any, **kwargs: Any) -> Any:
        res = orig_copytree(src, dst, *args, **kwargs)
        if Path(dst).name == "source":
            (Path(dst) / "src" / "main.cpp").write_text("int main() { return -1; }\n", encoding="utf-8")
        return res

    u_dst = _make_cpp_unit(tmp_path / "changed_dst", "prepare.projects")
    act_dst, _, _ = _stage_cpp_prepare_action(u_dst)
    u_dst._store["plan.accepted_cpp_plan"] = {"plan": {"actions": [act_dst]}}
    monkeypatch.setattr(cpp_job.shutil, "copytree", mutate_dest_after_copy)
    with pytest.raises(ValueError, match="accepted native source mapping changed"):
        handlers["prepare.projects"](u_dst)

    def symlink_source_after_copy(src: Any, dst: Any, *args: Any, **kwargs: Any) -> Any:
        res = orig_copytree(src, dst, *args, **kwargs)
        if Path(dst).name == "source":
            victim = Path(src) / "src" / "main.cpp"
            outside = tmp_path / "outside.cpp"
            outside.write_bytes(victim.read_bytes())
            victim.unlink()
            victim.symlink_to(outside)
        return res

    u_sym = _make_cpp_unit(tmp_path / "symlink_src", "prepare.projects")
    act_sym, _, _ = _stage_cpp_prepare_action(u_sym)
    u_sym._store["plan.accepted_cpp_plan"] = {"plan": {"actions": [act_sym]}}
    monkeypatch.setattr(cpp_job.shutil, "copytree", symlink_source_after_copy)
    with pytest.raises(ValueError, match="accepted native source mapping changed"):
        handlers["prepare.projects"](u_sym)

    monkeypatch.setattr(cpp_job.shutil, "copytree", orig_copytree)
    u_set = _make_cpp_unit(tmp_path / "fileset_err", "prepare.projects")
    act_set, _, ws_set = _stage_cpp_prepare_action(u_set)
    (ws_set / "unexpected.txt").write_text("extra\n", encoding="utf-8")
    u_set._store["plan.accepted_cpp_plan"] = {"plan": {"actions": [act_set]}}
    with pytest.raises(ValueError, match="workspace file set changed"):
        handlers["prepare.projects"](u_set)


def test_wasm_kind_and_catalog_bound_magic_reads_and_skip_hashing_unrecognized_files(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    run_root = tmp_path / "run"
    workspace = run_root / "data" / "build" / "wasm" / "ws"
    workspace.mkdir(parents=True)

    empty_bin = workspace / "empty.bin"
    short_wasm = workspace / "short.wasm"
    tiny_wat = workspace / "tiny.wat"
    huge_unrecognized = workspace / "huge_asset.bin"
    large_wasm = workspace / "module.wasm"
    component_wasm = workspace / "service.component.wasm"
    unchanged_js = workspace / "unchanged.js"
    mutated_js = workspace / "mutated.js"
    symlink_wasm = workspace / "alias.wasm"

    empty_bin.write_bytes(b"")
    short_wasm.write_bytes(b"\x00as")
    tiny_wat.write_bytes(b"(m)")
    huge_unrecognized.write_bytes(b"DATA" + (b"\xef" * (2 * 1024 * 1024)))
    large_wasm.write_bytes(b"\x00asm\x01\x00\x00\x00" + (b"\x00" * (2 * 1024 * 1024)))
    component_wasm.write_bytes(b"\x00asm\x0d\x00\x01\x00")
    unchanged_js.write_bytes(b"export const stable = 1;\n")
    mutated_js.write_bytes(b"export const version = 1;\n")
    symlink_wasm.symlink_to(large_wasm)

    before = {
        "unchanged.js": file_sha256(unchanged_js),
        "mutated.js": file_sha256(mutated_js),
    }
    mutated_js.write_bytes(b"export const version = 2;\n")

    expected_digests = {
        "module.wasm": file_sha256(large_wasm),
        "mutated.js": file_sha256(mutated_js),
        "service.component.wasm": file_sha256(component_wasm),
        "tiny.wat": file_sha256(tiny_wat),
    }

    with _instrument_io_and_hashes(monkeypatch, wasm_mod, workspace, max_non_hash_read_bytes=4) as (
        hash_counts,
        magic_bytes_read,
    ):
        artifacts, gaps = wasm_mod._catalog(run_root, workspace, before, limit=50, build_unit_id="wasm-u1")

    assert gaps == []
    by_ws_path = {row["workspace_path"]: row for row in artifacts}
    assert set(by_ws_path) == {"module.wasm", "mutated.js", "service.component.wasm", "tiny.wat"}
    assert by_ws_path["module.wasm"]["kind"] == "wasm-module"
    assert by_ws_path["service.component.wasm"]["kind"] == "wasm-component"
    assert by_ws_path["tiny.wat"]["kind"] == "wasm-text"
    assert by_ws_path["mutated.js"]["kind"] == "binding"
    for rel_path, expected_sha in expected_digests.items():
        assert by_ws_path[rel_path]["sha256"] == expected_sha

    assert magic_bytes_read[_leaf_key(empty_bin)] == 0
    assert magic_bytes_read[_leaf_key(short_wasm)] == 3
    assert magic_bytes_read[_leaf_key(tiny_wat)] == 3
    assert magic_bytes_read[_leaf_key(huge_unrecognized)] == 4
    assert magic_bytes_read[_leaf_key(large_wasm)] == 4
    assert magic_bytes_read[_leaf_key(component_wasm)] == 4

    for unrecognized in (empty_bin, short_wasm, huge_unrecognized, symlink_wasm):
        assert hash_counts[_leaf_key(unrecognized)] == 0
    for recognized in (large_wasm, component_wasm, tiny_wat, unchanged_js, mutated_js):
        assert hash_counts[_leaf_key(recognized)] == 1


def test_profile_ingestion_rejects_oversize_before_hashing_and_hashes_parsed_buffer_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    run_root = tmp_path / "run"
    profile_dir = run_root / "data" / "build" / "u1" / "profiles"
    profile_dir.mkdir(parents=True)

    oversize_path = profile_dir / "oversize.folded"
    oversize_bytes = b"main;loop 1\n" * (200 * 1024)
    oversize_path.write_bytes(oversize_bytes)
    oversize_sha = hashlib.sha256(oversize_bytes).hexdigest()

    valid_path = profile_dir / "valid.folded"
    valid_bytes = b"main;hot 25\nmain;cold 5\n"
    valid_path.write_bytes(valid_bytes)
    valid_sha = hashlib.sha256(valid_bytes).hexdigest()

    file_hash_counts: Counter[Path] = Counter()
    buffer_hash_calls = 0
    bytes_read: Counter[Path] = Counter()
    orig_file_sha256 = profile_job.file_sha256
    orig_hashlib_sha256 = hashlib.sha256
    orig_open = Path.open

    def counted_file_sha256(path: Path) -> str:
        file_hash_counts[_leaf_key(Path(path))] += 1
        return orig_file_sha256(path)

    def counted_buffer_sha256(data: bytes = b"") -> Any:
        nonlocal buffer_hash_calls
        if data in (valid_bytes, oversize_bytes):
            buffer_hash_calls += 1
        return orig_hashlib_sha256(data)

    def counting_open(self: Path, mode: str = "r", *args: Any, **kwargs: Any) -> Any:
        stream = orig_open(self, mode, *args, **kwargs)
        if "b" in mode and "r" in mode:
            resolved = _leaf_key(self)
            if resolved.is_relative_to(_leaf_key(profile_dir)):
                return _GuardedBinaryReader(
                    stream,
                    resolved,
                    max_read_bytes=1025,
                    bytes_read=bytes_read,
                )
        return stream

    monkeypatch.setattr(profile_job, "file_sha256", counted_file_sha256)
    monkeypatch.setattr(profile_job.hashlib, "sha256", counted_buffer_sha256)
    monkeypatch.setattr(Path, "open", counting_open)

    output = ingest_profile_artifacts(
        run_root,
        [
            {
                "build_unit_id": "u1",
                "family": "native",
                "artifacts": [
                    {
                        "path": oversize_path.relative_to(run_root).as_posix(),
                        "workspace_path": "oversize.folded",
                        "sha256": oversize_sha,
                        "kind": "execution-profile",
                    },
                    {
                        "path": valid_path.relative_to(run_root).as_posix(),
                        "workspace_path": "valid.folded",
                        "sha256": valid_sha,
                        "kind": "execution-profile",
                    },
                ],
            }
        ],
        bounds=ProfileBounds(max_artifact_bytes=1024),
    )

    assert file_hash_counts[_leaf_key(oversize_path)] == 0
    assert bytes_read[_leaf_key(oversize_path)] == 0
    assert file_hash_counts[_leaf_key(valid_path)] == 0
    assert buffer_hash_calls == 1
    assert bytes_read[_leaf_key(valid_path)] == len(valid_bytes)

    unit_out = output["units"][0]
    assert any("artifact_byte_bound: oversize.folded exceeds 1024 bytes" in g for g in unit_out["gaps"])
    ranked = sorted(unit_out["rows"], key=lambda row: row["hotness_rank"])
    assert [(row["symbol"], row["count"]) for row in ranked] == [("main", 30), ("hot", 25), ("cold", 5)]

    monkeypatch.setattr(Path, "open", orig_open)
    symlink_profile = profile_dir / "link.folded"
    symlink_profile.symlink_to(valid_path)
    with pytest.raises(ProfileIntegrityError, match="symlink"):
        ingest_profile_artifacts(
            run_root,
            [{"build_unit_id": "u1", "artifacts": [{"path": symlink_profile.relative_to(run_root).as_posix(), "sha256": valid_sha, "kind": "execution-profile"}]}],
        )

    outside_profile = tmp_path / "outside.folded"
    outside_profile.write_bytes(valid_bytes)
    with pytest.raises(ProfileIntegrityError, match="outside the run"):
        ingest_profile_artifacts(
            run_root,
            [{"build_unit_id": "u1", "artifacts": [{"path": "../outside.folded", "sha256": valid_sha, "kind": "execution-profile"}]}],
        )

    with pytest.raises(ProfileIntegrityError, match="identity changed"):
        ingest_profile_artifacts(
            run_root,
            [{"build_unit_id": "u1", "artifacts": [{"path": valid_path.relative_to(run_root).as_posix(), "sha256": "0" * 64, "kind": "execution-profile"}]}],
        )

    class _MutatedReadStream:
        def __init__(self, raw: Any) -> None:
            self._raw = raw

        def read(self, size: int = -1) -> bytes:
            _ = self._raw.read(size)
            return b"main;tampered 999\n"

        def fileno(self) -> int:
            return self._raw.fileno()

        def __enter__(self) -> _MutatedReadStream:
            self._raw.__enter__()
            return self

        def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> Any:
            return self._raw.__exit__(exc_type, exc, tb)

    def tampered_open(self: Path, mode: str = "r", *args: Any, **kwargs: Any) -> Any:
        stream = orig_open(self, mode, *args, **kwargs)
        if _leaf_key(self) == _leaf_key(valid_path) and "b" in mode:
            return _MutatedReadStream(stream)
        return stream

    monkeypatch.setattr(Path, "open", tampered_open)
    with pytest.raises(ProfileIntegrityError, match="identity changed"):
        ingest_profile_artifacts(
            run_root,
            [{"build_unit_id": "u1", "artifacts": [{"path": valid_path.relative_to(run_root).as_posix(), "sha256": valid_sha, "kind": "execution-profile"}]}],
        )


def test_review_package_assembly_hashes_published_manifest_once_in_handler(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    run_root, target, snapshot, manifest_path, manifest_sha, _ = _seed_zero_gap_run(tmp_path)
    ctx = _make_job_context(
        run_root,
        target,
        source_fingerprint=snapshot,
        manifest_path=manifest_path,
        manifest_sha=manifest_sha,
    )
    unit_ctx = _make_unit_context(ctx)
    publish_unit = pkg_job.build_job().units[0]

    with _instrument_io_and_hashes(
        monkeypatch, pkg_job, ctx.run_root, max_non_hash_read_bytes=None
    ) as (hash_counts, _):
        pub = publish_unit.handler(unit_ctx)

    pkg_dir = _leaf_key((ctx.run_root / pub["package_directory"]))
    published_manifest = _leaf_key((pkg_dir / "manifest.json"))
    real_manifest_sha = file_sha256(published_manifest)

    assert hash_counts[published_manifest] == 1
    for json_file in sorted(pkg_dir.glob("*.json")):
        assert hash_counts[_leaf_key(json_file)] == 1

    assert pub["manifest_sha256"] == real_manifest_sha
    manifest_artifact = next(
        item
        for item in pub["artifacts"]
        if item["path"] == published_manifest.relative_to(ctx.run_root).as_posix()
    )
    assert manifest_artifact["sha256"] == real_manifest_sha

    events = [
        json.loads(line)
        for line in (ctx.attempt_root / "logs" / "events.jsonl").read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    published_event = next(ev for ev in events if ev["event"] == "REVIEW_PACKAGES_PUBLISHED")
    assert published_event["package_manifest_sha256"] == real_manifest_sha

    pkg_job._validate_output(unit_ctx, pub)

    published_manifest.chmod(0o644)
    published_manifest.write_text(published_manifest.read_text(encoding="utf-8") + "\n", encoding="utf-8")
    with pytest.raises(ValueError):
        pkg_job._validate_output(unit_ctx, pub)
