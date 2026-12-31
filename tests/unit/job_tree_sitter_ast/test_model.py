"""Unit tests for scope routing, first-party ordering, bounds, grammar locks and fingerprinting."""

from __future__ import annotations

from dataclasses import replace
import json
from pathlib import Path

import pytest

from appsec_review.jobs.job_tree_sitter_ast import (
    GrammarLock,
    Scope,
    partition_scopes,
    plan_scopes,
    scope_fingerprint,
)
from appsec_review.jobs.job_tree_sitter_ast.model import SUPPORTED_LANGUAGES, _slug
from appsec_review.jobs.job_tree_sitter_ast.normalize import NORMALIZER_SCHEMA, node_identity
from appsec_review.review.dispositions import SourceDispositions

ROOT = Path(__file__).resolve().parents[3]


def _lock(language: str = "Python", grammar: str = "python") -> GrammarLock:
    return GrammarLock(
        language, grammar, f"https://example.invalid/tree-sitter-{grammar}",
        "a" * 40, "MIT", f"libtree_sitter_{grammar}.so", "b" * 64,
    )


def _scope(language: str = "Python", digest: str = "c" * 64) -> Scope:
    return Scope(
        "scope-python", "component:0001", "python", "source:component:0001",
        "python", language,
        ({"path": "python/app.py", "sha256": digest, "size_bytes": 10, "language": language},),
    )


def _node(*, ordinal=(), kind="module", error=False, missing=False, end=10):
    return {
        "ordinal_path": list(ordinal), "field": None, "type": kind, "named": True,
        "error": error, "missing": missing, "extra": False, "has_error": error or missing,
        "start_byte": 0, "end_byte": end, "start_point": [0, 0], "end_point": [0, end],
    }


def test_scope_routing_is_project_translation_and_language_specific() -> None:
    files = [
        {"path": "native/main.c", "sha256": "1" * 64, "language": "C", "generated": False},
        {"path": "python/app.py", "sha256": "2" * 64, "language": "Python", "generated": False},
        {"path": "web/src/index.ts", "sha256": "3" * 64, "language": "TypeScript", "generated": False},
        {"path": "web/src/view.tsx", "sha256": "4" * 64, "language": "TypeScript", "generated": False},
    ]
    catalog = {
        "files": files,
        "components": [
            {"component_id": "native", "root": "native"},
            {"component_id": "python", "root": "python"},
            {"component_id": "web", "root": "web"},
        ],
        "build_units": [
            {"build_unit_id": "native-build", "root": "native"},
            {"build_unit_id": "web-build", "root": "web"},
        ],
        "gaps": [{"path": "web/vendor", "reason": "excluded_directory"}],
    }
    scopes = plan_scopes(catalog)
    assert {(value.project_id, value.translation_scope_id, value.language) for value in scopes} == {
        ("native", "native-build", "C"),
        ("python", "source:python", "Python"),
        ("web", "web-build", "TypeScript"),
        ("web", "web-build", "TSX"),
    }
    assert next(value for value in scopes if value.language == "TypeScript").exclusions[0]["path"] == "web/vendor"


def test_scope_routing_handles_default_component_generated_sources_and_invalid_entries() -> None:
    assert _slug("///") == "root"
    with pytest.raises(ValueError, match="scope chunk bounds must be positive"):
        plan_scopes({}, max_files_per_scope=0)
    with pytest.raises(ValueError, match="scope chunk bounds must be positive"):
        plan_scopes({}, max_source_bytes_per_scope=0)

    catalog = {
        "files": [
            {"path": "", "sha256": "1" * 64, "language": "Python"},
            {"path": "docs/readme.md", "sha256": "2" * 64, "language": None},
            {"path": "platform/skip.py", "sha256": "3" * 64, "language": "Python", "scope_role": "supplied_platform"},
            {"path": "api/plain.py", "sha256": "4" * 64, "language": "Python", "size_bytes": 12},
            {
                "path": "@generated/abc/gen_pb2.py",
                "workspace_path": "api/proto/gen_pb2.py",
                "sha256": "5" * 64,
                "language": "Python",
                "size_bytes": 20,
                "build_unit_id": "bu-proto",
                "build_root": "api",
                "source_backing": {
                    "path": f"data/treesitter/sources/{'5' * 64}.json",
                    "sha256": "5" * 64,
                    "size_bytes": 20,
                },
            },
        ],
    }
    scopes = plan_scopes(catalog)
    assert [(s.project_id, s.translation_scope_id, [f["path"] for f in s.files]) for s in scopes] == [
        ("component:0001", "generated:bu-proto", ["@generated/abc/gen_pb2.py"]),
        ("component:0001", "source:component:0001", ["api/plain.py"]),
    ]


def test_scope_routing_chunks_large_partitions_deterministically_by_count_and_bytes() -> None:
    files = [
        {"path": f"python/{index}.py", "sha256": f"{index:064x}", "language": "Python",
         "generated": False, "size_bytes": 10}
        for index in range(5)
    ]
    catalog = {"files": files, "components": [{"component_id": "python", "root": "python"}]}
    first = plan_scopes(catalog, max_files_per_scope=2, max_source_bytes_per_scope=100)
    assert [len(scope.files) for scope in first] == [2, 2, 1]
    assert first == plan_scopes(catalog, max_files_per_scope=2, max_source_bytes_per_scope=100)
    assert len({scope.scope_id for scope in first}) == 3

    by_bytes = plan_scopes(catalog, max_files_per_scope=10, max_source_bytes_per_scope=25)
    assert [len(scope.files) for scope in by_bytes] == [2, 2, 1]


@pytest.mark.parametrize("generated", [False, True], ids=["target", "generated"])
@pytest.mark.parametrize("keep_small", [False, True], ids=["all-excluded", "partial"])
def test_scope_byte_bound_excludes_an_oversized_single_file_with_a_named_gap(generated, keep_small):
    files = [
        {"path": "python/large.py", "sha256": "a" * 64, "language": "Python", "size_bytes": 32},
        *([{"path": "python/small.py", "sha256": "b" * 64, "language": "Python", "size_bytes": 8}]
          if keep_small else []),
    ]
    if generated:
        files = [{**item, "source_backing": {"path": f"data/treesitter/sources/{'c' * 64}.json",
                                            "sha256": "c" * 64, "size_bytes": 100}, "build_unit_id": "bu",
                  "workspace_path": item["path"], "build_root": "."} for item in files]
    scopes = plan_scopes({"files": files}, max_source_bytes_per_scope=8)
    assert scopes == plan_scopes({"files": list(reversed(files))}, max_source_bytes_per_scope=8)
    assert all(sum(item["size_bytes"] for item in scope.files) <= 8 for scope in scopes)
    assert [item["path"] for scope in scopes for item in scope.files] == (
        ["python/small.py"] if keep_small else [])
    assert any(item["path"] == "python/large.py" and item["reason"] == "scope_source_byte_limit"
               for scope in scopes for item in scope.exclusions)
    runnable, gaps = partition_scopes(scopes, {"Python": _lock()})
    if keep_small:
        assert runnable == scopes and not gaps
    else:
        assert not runnable and len(gaps) == 1
        assert gaps[0]["terminal_status"] == "UNAVAILABLE"
        assert any("python/large.py: scope_source_byte_limit" in gap for gap in gaps[0]["gaps"])


@pytest.mark.parametrize("keep_plain", [False, True], ids=["all-excluded", "partial"])
def test_a_utf_16_file_is_left_out_with_a_named_gap(keep_plain):
    files = [
        {"path": "python/wide.py", "sha256": "a" * 64, "language": "Python", "size_bytes": 32, "encoding": "utf-16"},
        *([{"path": "python/plain.py", "sha256": "b" * 64, "language": "Python", "size_bytes": 8}]
          if keep_plain else []),
    ]
    scopes = plan_scopes({"files": files})
    assert [item["path"] for scope in scopes for item in scope.files] == (["python/plain.py"] if keep_plain else [])
    assert [(item["path"], item["reason"]) for scope in scopes for item in scope.exclusions] == [
        ("python/wide.py", "utf_16_source_not_parsed")]
    runnable, gaps = partition_scopes(scopes, {"Python": _lock()})
    if keep_plain:
        assert runnable == scopes and not gaps
    else:
        assert not runnable and [gap["terminal_status"] for gap in gaps] == ["UNAVAILABLE"]
        assert any("python/wide.py: utf_16_source_not_parsed" in gap for gap in gaps[0]["gaps"])


def test_a_source_file_that_is_binary_is_an_exclusion_of_its_scope():
    [scope] = plan_scopes({
        "files": [{"path": "python/a.py", "sha256": "a" * 64, "language": "Python", "size_bytes": 8}],
        "gaps": [{"path": "python/blob.py", "reason": "binary_source_file"}]})
    assert [dict(item) for item in scope.exclusions] == [{"path": "python/blob.py", "reason": "binary_source_file"}]


def test_scope_files_are_ordered_first_party_first_and_chunked_in_that_order() -> None:
    files = [
        {"path": f"native/{name}", "sha256": f"{index:064x}", "language": "C", "generated": False, "size_bytes": 10}
        for index, name in enumerate(["third_party/bzip2/a.c", "third_party/bzip2/b.c", "util.c", "zz.c"])
    ]
    catalog = {"files": files, "components": [{"component_id": "native", "root": "native"}]}
    dispositions = SourceDispositions(vendored=("**/third_party/**",))
    scopes = plan_scopes(catalog, max_files_per_scope=2, dispositions=dispositions)
    assert [[item["path"] for item in scope.files] for scope in scopes] == [
        ["native/util.c", "native/zz.c"],
        ["native/third_party/bzip2/a.c", "native/third_party/bzip2/b.c"],
    ]
    assert {item["disposition"] for item in scopes[0].files} == {"first_party"}
    assert {item["disposition"] for item in scopes[1].files} == {"vendored"}

    plain = plan_scopes(catalog, max_files_per_scope=2)
    assert [item["path"] for scope in plain for item in scope.files] == sorted(item["path"] for item in files)
    assert {item["disposition"] for scope in plain for item in scope.files} == {"first_party"}


def test_unavailable_grammar_is_an_explicit_gap_with_exclusions() -> None:
    swift_scope = replace(_scope("Swift"), exclusions=({"path": "ios/Pods", "reason": "excluded_directory"},))
    runnable, gaps = partition_scopes((swift_scope,), {"Python": _lock()})
    assert runnable == ()
    assert gaps == ({
        "scope_id": "scope-python",
        "language": "Swift",
        "terminal_status": "UNAVAILABLE",
        "reason": "grammar unavailable",
        "gaps": ["ios/Pods: excluded_directory"],
    },)


def test_supported_languages_have_locked_offline_grammars_and_partition_cleanly() -> None:
    lock = json.loads((ROOT / "containers" / "tools" / "tree-sitter" / "assets.lock.json").read_text(encoding="utf-8"))
    locked = {item["language"] for item in lock["grammars"]} | {"C/C++"}
    assert locked == SUPPORTED_LANGUAGES
    expected = {
        "Kotlin": (
            "kotlin",
            "c8ac3d2627240160b999a2c100de3babbdb8f419",
            "4ba2c2f1b00fb74350a335aadc287e4bcd82f8cbec2848f644cc95279ad44a1c",
        ),
        "PowerShell": (
            "powershell",
            "d398441825243b00e317e87e1829b9d6a3e54ce0",
            "610c910b6fb4b265894cf8af035d597d87abef2838206bccaa204629034c09c8",
        ),
        "Shell": (
            "bash",
            "a06c2e4415e9bc0346c6b86d401879ffb44058f7",
            "0a3c99ddb5ba49f35fb890d893af8483049bf9d8d7b1261730acc2488e3d3379",
        ),
        "Ruby": (
            "ruby",
            "ad907a69da0c8a4f7a943a7fe012712208da6dee",
            "c1c22f6a62595422e154fabedae9218ee92bf1a307c42965b7272b2531503bf8",
        ),
    }
    identities = {item["language"]: item for item in lock["grammars"]}
    for language, (grammar, revision, digest) in expected.items():
        assert (identities[language]["grammar"], identities[language]["revision"], identities[language]["sha256"]) == (
            grammar,
            revision,
            digest,
        )
        assert identities[language]["license"] == "MIT"

    languages = ("Kotlin", "PowerShell", "Ruby", "Shell")
    scopes = tuple(replace(_scope(language), scope_id=f"scope-{language.lower()}") for language in languages)
    locks = {
        language: _lock(language, {"Kotlin": "kotlin", "PowerShell": "powershell", "Ruby": "ruby", "Shell": "bash"}[language])
        for language in languages
    }
    runnable, gaps = partition_scopes((*scopes, _scope("Swift")), locks)
    assert [scope.language for scope in runnable] == list(languages)
    assert len(gaps) == 1 and gaps[0]["language"] == "Swift"


def test_canonical_node_identity_and_scope_fingerprint_are_deterministic_and_partition_local() -> None:
    scope = _scope()
    grammar = _lock()
    node = _node(ordinal=(0, 1), kind="identifier", end=4)
    assert node_identity("snapshot", scope, grammar, "python/app.py", "c" * 64, node) == node_identity(
        "snapshot", scope, grammar, "python/app.py", "c" * 64, dict(reversed(list(node.items())))
    )
    first = scope_fingerprint(
        target_snapshot="snapshot",
        scope=scope,
        grammar=grammar,
        image_id="sha256:" + "d" * 64,
        normalizer_schema=NORMALIZER_SCHEMA,
        limits={"max_nodes": 10, "max_file_bytes": 100},
    )
    assert first == scope_fingerprint(
        target_snapshot="snapshot",
        scope=scope,
        grammar=grammar,
        image_id="sha256:" + "d" * 64,
        normalizer_schema=NORMALIZER_SCHEMA,
        limits={"max_file_bytes": 100, "max_nodes": 10},
    )
    changed = replace(scope, files=({**scope.files[0], "sha256": "e" * 64},))
    assert first != scope_fingerprint(
        target_snapshot="snapshot",
        scope=changed,
        grammar=grammar,
        image_id="sha256:" + "d" * 64,
        normalizer_schema=NORMALIZER_SCHEMA,
        limits={"max_file_bytes": 100, "max_nodes": 10},
    )


@pytest.mark.parametrize("change", ["legacy", "algorithm", "bound"])
def test_scope_fingerprint_binds_cfg_builder_semantics_and_actual_bound(monkeypatch, change):
    from appsec_review.jobs.job_tree_sitter_ast import cfg

    def fingerprint():
        return scope_fingerprint(
            target_snapshot="snapshot", scope=_scope(), grammar=_lock(),
            image_id="sha256:" + "d" * 64, normalizer_schema=NORMALIZER_SCHEMA,
            limits={"max_nodes": 10, "max_file_bytes": 100},
        )

    first = fingerprint()
    if change == "legacy":
        # Recorded from the same inputs before the CFG identity entered the key.
        assert first != "2670daac2dfa7ef464438807b0f8e6b37dbd82a66ed9a14d9e8bdc695b5c9aae"
    else:
        if change == "algorithm":
            monkeypatch.setattr(cfg, "CFG_BUILDER_IDENTITY", "test-cfg-builder/next", raising=False)
        else:
            monkeypatch.setattr(cfg, "MAX_CFG_NODES_PER_FUNCTION", cfg.MAX_CFG_NODES_PER_FUNCTION - 1)
        assert fingerprint() != first


def _wrap_counting_mappings(items, tracked_key: str, stats: dict[str, int], stat_name: str):
    from collections.abc import Mapping

    class _TrackedMap(Mapping):
        def __init__(self, raw: Mapping[str, object]) -> None:
            self._raw = dict(raw)

        def __getitem__(self, key: str) -> object:
            if key == tracked_key:
                stats[stat_name] = stats.get(stat_name, 0) + 1
            return self._raw[key]

        def get(self, key: str, default: object = None) -> object:
            if key == tracked_key:
                stats[stat_name] = stats.get(stat_name, 0) + 1
            return self._raw.get(key, default)

        def __iter__(self):
            return iter(self._raw)

        def __len__(self) -> int:
            return len(self._raw)

    return [_TrackedMap(item) for item in items]


def _reference_plan_scopes(
    catalog,
    *,
    max_files_per_scope: int = 128,
    max_source_bytes_per_scope: int = 16 * 1024 * 1024,
    dispositions: SourceDispositions | None = None,
) -> tuple[Scope, ...]:
    import hashlib
    from pathlib import PurePosixPath
    from appsec_review.jobs.delivery_scope import POLICY_IDENTITY, scope_fields, source_in_scope
    from appsec_review.retrieval.model import canonical_json
    from appsec_review.retrieval.source_resolution import IDENTITY as SOURCE_IDENTITY, source_native
    from appsec_review.review.dispositions import FIRST_PARTY

    def ref_under(path: str, root: str) -> bool:
        return root in {"", "."} or path == root or path.startswith(root.rstrip("/") + "/")

    classify = (dispositions or SourceDispositions()).classify
    files = tuple(item for item in catalog.get("files", ()) if isinstance(item, dict))
    components = tuple(item for item in catalog.get("components", ()) if isinstance(item, dict)) or (
        {"component_id": "component:0001", "root": "."},
    )
    translations = tuple(item for item in catalog.get("build_units", ()) if isinstance(item, dict))
    buckets: dict[tuple[str, str, str], list[dict[str, object]]] = {}
    metadata: dict[tuple[str, str, str], tuple[str, str]] = {}
    for item in sorted(files, key=lambda value: str(value.get("path", ""))):
        path = str(item.get("path", ""))
        language = item.get("language")
        if not path or language is None or not source_in_scope(item):
            continue
        ownership_path = str(item.get("workspace_path", path)) if item.get("source_backing") else path
        owners = [c for c in components if ref_under(ownership_path, str(c.get("root", ".")))]
        owner = max(owners, key=lambda v: len(PurePosixPath(str(v.get("root", "."))).parts), default=components[0])
        project_id = str(owner.get("component_id", "component:0001"))
        project_root = str(owner.get("root", "."))
        candidates = [
            u for u in translations
            if ref_under(path, str(u.get("root", "."))) and ref_under(str(u.get("root", ".")), project_root)
        ]
        translation = max(
            candidates, key=lambda v: len(PurePosixPath(str(v.get("root", "."))).parts), default=None
        )
        translation_id = str(translation.get("build_unit_id")) if translation else f"source:{project_id}"
        translation_root = str(translation.get("root", project_root)) if translation else project_root
        if item.get("source_backing"):
            translation_id = "generated:" + str(item["build_unit_id"])
            translation_root = str(item.get("build_root", project_root))
        routed_language = "TSX" if path.lower().endswith(".tsx") else str(language)
        key = (project_id, translation_id, routed_language)
        buckets.setdefault(key, []).append({**item, **scope_fields(item), "disposition": classify(ownership_path)})
        metadata[key] = (project_root, translation_root)
    exclusions = tuple(
        dict(item) for item in catalog.get("gaps", ())
        if isinstance(item, dict) and item.get("reason") in {"excluded_directory", "generated_file_excluded", "file_too_large",
                                                         "binary_source_file"}
    )
    scopes: list[Scope] = []
    for key in sorted(buckets):
        project_id, translation_id, language = key
        project_root, translation_root = metadata[key]
        relevant = tuple(item for item in exclusions if ref_under(str(item.get("path", "")), translation_root))
        chunks: list[list[dict[str, object]]] = []
        current: list[dict[str, object]] = []
        current_bytes = 0
        oversized = []
        ordered = sorted(buckets[key], key=lambda item: (item["disposition"] != FIRST_PARTY, str(item["path"])))
        for item in ordered:
            size = int(item.get("size_bytes", 0))
            if size > max_source_bytes_per_scope:
                oversized.append({"path": item["path"], "sha256": item["sha256"], "size_bytes": size,
                                  "reason": "scope_source_byte_limit", "limit_bytes": max_source_bytes_per_scope})
                continue
            if current and (len(current) >= max_files_per_scope or current_bytes + size > max_source_bytes_per_scope):
                chunks.append(current)
                current, current_bytes = [], 0
            current.append(item)
            current_bytes += size
        if current:
            chunks.append(current)
        if oversized:
            relevant = (*relevant, *oversized)
            if not chunks:
                chunks.append([])
        for chunk_index, chunk in enumerate(chunks):
            native = {
                "policy": POLICY_IDENTITY, "source_resolution": SOURCE_IDENTITY,
                "project": project_id, "translation": translation_id, "language": language,
                "root": translation_root, "chunk": chunk_index,
                "files": [{"path": item["path"], "sha256": item["sha256"],
                           **scope_fields(item), **source_native(item)} for item in chunk],
            }
            digest = hashlib.sha256(canonical_json(native)).hexdigest()[:20]
            scopes.append(Scope(
                f"{_slug(project_id)}-{_slug(translation_id)}-{_slug(language)}-{digest}",
                project_id, project_root, translation_id, translation_root, language,
                tuple(chunk), relevant,
            ))
    return tuple(scopes)


def test_monorepo_scope_routing_indexes_roots_once_and_matches_reference(monkeypatch: pytest.MonkeyPatch) -> None:
    from appsec_review.jobs.job_tree_sitter_ast import model

    components = [
        {"component_id": "comp:root-empty", "root": ""},
        {"component_id": "comp:root-dot", "root": "."},
        *[
            entry
            for idx in range(25)
            for entry in (
                {"component_id": f"comp:svc-{idx:02d}", "root": f"services/svc_{idx:02d}"},
                {"component_id": f"comp:svc-{idx:02d}-core", "root": f"services/svc_{idx:02d}/core"},
            )
        ],
        {"component_id": "comp:svc-03-tie", "root": "services/svc_03"},
        {"component_id": "comp:trailing", "root": "trailing/pkg/"},
        *[{"component_id": f"comp:unused-{k:02d}", "root": f"unused/comp_{k:02d}"} for k in range(10)],
    ]
    build_units = [
        {"build_unit_id": "bu:root-dot", "root": "."},
        {"build_unit_id": "bu:root-empty", "root": ""},
        {"build_unit_id": "bu:implicit-root"},
        *[
            entry
            for idx in range(20)
            for entry in (
                {"build_unit_id": f"bu:svc-{idx:02d}", "root": f"services/svc_{idx:02d}"},
                {"build_unit_id": f"bu:svc-{idx:02d}-engine", "root": f"services/svc_{idx:02d}/core/engine"},
            )
        ],
        {"build_unit_id": "bu:svc-02-tie", "root": "services/svc_02"},
        {"build_unit_id": "bu:trailing", "root": "trailing/pkg/sub/"},
        *[{"build_unit_id": f"bu:unused-{k:02d}", "root": f"unused_bu/unit_{k:02d}"} for k in range(20)],
    ]
    gaps = [
        {"path": "services/svc_01", "reason": "excluded_directory"},
        {"path": "top_vendor/blob.bin", "reason": "file_too_large"},
        {"path": "trailing/pkg/sub/cache", "reason": "excluded_directory"},
        *[
            {"path": f"services/svc_{idx:02d}/vendor/dep_{idx % 3}", "reason": "excluded_directory"}
            for idx in range(25)
        ],
        *[
            {"path": f"services/svc_{idx:02d}/core/engine/gen_{idx}.c", "reason": "generated_file_excluded"}
            for idx in range(10)
        ],
        *[{"path": f"unrelated_excl/dir_{k:02d}/big.dat", "reason": "file_too_large"} for k in range(50)],
        {"path": "services/svc_00/ignored.bin", "reason": "binary_file"},
    ]
    files: list[dict[str, object]] = [
        {"path": "", "sha256": "0" * 64, "language": "Python", "size_bytes": 10},
        {"path": "docs/notes.md", "sha256": "1" * 64, "language": None, "size_bytes": 10},
        {"path": "services/svc_00/platform.c", "sha256": "2" * 64, "language": "C",
         "scope_role": "supplied_platform", "size_bytes": 10},
        {"path": "top/main.py", "sha256": "3" * 64, "language": "Python", "size_bytes": 16},
        {"path": "services/svc_04", "sha256": "4" * 64, "language": "Python", "size_bytes": 16},
        {"path": "trailing/pkg/app.py", "sha256": "5" * 64, "language": "Python", "size_bytes": 16},
        {"path": "trailing/pkg/sub/mod.py", "sha256": "6" * 64, "language": "Python", "size_bytes": 16},
        {"path": "services/svc_01/huge.c", "sha256": "7" * 64, "language": "C", "size_bytes": 500},
        {
            "path": "@generated/proto/svc05_pb2.py",
            "workspace_path": "services/svc_05/core/svc05_pb2.py",
            "sha256": "8" * 64,
            "language": "Python",
            "size_bytes": 24,
            "build_unit_id": "bu-proto-05",
            "build_root": "services/svc_05/core/engine",
            "source_backing": {"path": f"data/treesitter/sources/{'8' * 64}.json", "sha256": "8" * 64, "size_bytes": 24},
        },
        {
            "path": "@generated/proto/svc22_pb2.py",
            "workspace_path": "services/svc_22/core/svc22_pb2.py",
            "sha256": "9" * 64,
            "language": "Python",
            "size_bytes": 24,
            "build_unit_id": "bu-proto-22",
            "source_backing": {"path": f"data/treesitter/sources/{'9' * 64}.json", "sha256": "9" * 64, "size_bytes": 24},
        },
    ]
    serial = 10
    for idx in range(25):
        for rel, lang in (
            ("api.py", "Python"),
            ("third_party/vend.py", "Python"),
            ("core/handler.ts", "TypeScript"),
            ("core/view.tsx", "TypeScript"),
            ("core/engine/worker.c", "C"),
            ("core/engine/helper.c", "C"),
            ("core/engine/sub/deep.c", "C"),
            ("extra/util.py", "Python"),
        ):
            serial += 1
            files.append({
                "path": f"services/svc_{idx:02d}/{rel}",
                "sha256": f"{serial:064x}",
                "language": lang,
                "size_bytes": 20,
            })

    dispositions = SourceDispositions(vendored=("**/third_party/**",))
    plain_catalog = {"files": files, "components": components, "build_units": build_units, "gaps": gaps}
    expected = _reference_plan_scopes(
        plain_catalog, max_files_per_scope=4, max_source_bytes_per_scope=120, dispositions=dispositions
    )

    stats: dict[str, int] = {}
    real_under = model._under
    under_calls = 0

    def counting_under(path: str, root: str) -> bool:
        nonlocal under_calls
        under_calls += 1
        return real_under(path, root)

    monkeypatch.setattr(model, "_under", counting_under)
    tracked_catalog = {
        "files": files,
        "components": _wrap_counting_mappings(components, "root", stats, "component_root"),
        "build_units": _wrap_counting_mappings(build_units, "root", stats, "unit_root"),
        "gaps": _wrap_counting_mappings(gaps, "path", stats, "gap_path"),
    }
    actual = plan_scopes(
        tracked_catalog, max_files_per_scope=4, max_source_bytes_per_scope=120, dispositions=dispositions
    )
    routing_stats = dict(stats)
    monorepo_under_calls = under_calls
    normalized_actual = tuple(
        replace(scope, exclusions=tuple(dict(item) for item in scope.exclusions)) for scope in actual
    )
    assert normalized_actual == expected

    no_root_catalog = {
        "files": [
            {"path": "orphan/outside.py", "sha256": "a" * 64, "language": "Python", "size_bytes": 10},
            {"path": "owned/inside.py", "sha256": "b" * 64, "language": "Python", "size_bytes": 10},
        ],
        "components": [{"component_id": "comp:owned", "root": "owned"}],
        "build_units": [{"build_unit_id": "bu:owned", "root": "owned"}, {"build_unit_id": "bu:root", "root": "."}],
        "gaps": [{"path": "owned/skip", "reason": "excluded_directory"}],
    }
    assert plan_scopes(no_root_catalog) == _reference_plan_scopes(no_root_catalog)

    assert routing_stats.get("component_root", 0) <= len(components)
    assert routing_stats.get("unit_root", 0) <= len(build_units)
    assert routing_stats.get("gap_path", 0) <= len(gaps)
    assert monorepo_under_calls <= len(files) * 6
