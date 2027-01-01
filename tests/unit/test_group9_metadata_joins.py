"""Audit Group 9 metadata-join regressions: reference oracle parity and work bounds."""

from __future__ import annotations

from collections import Counter
from copy import deepcopy
import hashlib
import json
from pathlib import Path, PurePosixPath
from types import SimpleNamespace
from typing import Any, Callable, Iterator, Mapping, Sequence

from appsec_review.config import load_config
from appsec_review.config.collation import CollationSettings
from appsec_review.jobs import build_discovery
from appsec_review.jobs.job_owasp_control_assessment import job as owasp_job
from appsec_review.jobs.job_project_build import job as project_build_job
from appsec_review.jobs.job_security_tagging.collation import _Collector
from appsec_review.jobs.job_security_tagging.producers import Row
from appsec_review.jobs.job_source_history_analysis import job as history_job
from appsec_review.jobs.job_source_history_analysis.sources import GitSource
from appsec_review.retrieval import EntityKind, LogicalIdentity
from appsec_review.review.dispositions import SourceDispositions
from appsec_review.config.assurance import ComponentReleases
from appsec_review.observability.events import EventLog
from appsec_review.runtime.job import JobContext
from appsec_review.runtime.units import UnitContext
from tests.unit.job_security_tagging.helpers import (
    SNAPSHOT as ST_SNAPSHOT,
    CannedIndexes,
    scope as st_scope,
    shard as st_shard,
    taxonomy as st_taxonomy,
)

ROOT = Path(__file__).resolve().parents[2]
SNAPSHOT = "target-sha256:" + "9" * 64


class CountingDict(dict):
    def __init__(self, data: Mapping[str, Any] = (), counter: Counter[str] | None = None) -> None:
        super().__init__(data)
        self._counter = counter if counter is not None else Counter()

    def __getitem__(self, key: str) -> Any:
        self._counter[key] += 1
        return super().__getitem__(key)

    def get(self, key: str, default: Any = None) -> Any:
        self._counter[key] += 1
        return super().get(key, default)


class CountingIds(tuple):
    counter: Counter[str]

    def __new__(cls, items: Sequence[str], counter: Counter[str]) -> CountingIds:
        obj = super().__new__(cls, items)
        obj.counter = counter
        return obj

    def __contains__(self, item: object) -> bool:
        self.counter["contains"] += 1
        return super().__contains__(item)

    def __iter__(self):
        self.counter["iter"] += 1
        return super().__iter__()


def _under(path: str, root: str) -> bool:
    return root == "." or path == root or path.startswith(root + "/")


def _ref_bind_headers(
    units: list[dict[str, Any]],
    paths: Sequence[str],
    build_trees: Sequence[str],
    trees: Sequence[Mapping[str, Any]],
    read_text: Callable[[str], str | None] | None,
) -> list[dict[str, Any]]:
    cloned = deepcopy(units)
    claimed = {
        p
        for u in cloned
        for pt in u.get("build_points", ())
        for p in (*pt.get("sources", ()), *pt.get("headers", ()))
    }
    roots = [str(u["root"]) for u in cloned]
    inv_set = set(paths)
    dcache: dict[str, tuple[str, ...]] = {}
    closures: dict[int, set[str]] = {}
    for path in paths:
        if (
            PurePosixPath(path).suffix.lower() not in build_discovery.C_FAMILY_HEADER_SUFFIXES
            or path in claimed
            or build_discovery._under_generated_dir(path)
            or build_discovery._under_build_tree(path, build_trees)
            or build_discovery._under_installed_tree(path, trees) is not None
        ):
            continue
        directory = PurePosixPath(path).parent.as_posix()
        containing = sorted(
            (u for u in cloned if _under(path, str(u["root"]))),
            key=lambda u: (-len(PurePosixPath(str(u["root"])).parts), str(u["root"]), str(u["build_system"])),
        )
        for u in containing:
            ur = str(u["root"])
            if any(o != ur and _under(path, o) and _under(o, ur) for o in roots):
                continue
            cands = [
                pt
                for pt in u.get("build_points", ())
                if any(PurePosixPath(s).parent.as_posix() == directory for s in pt.get("sources", ()))
            ]
            if not cands:
                continue
            sel = [cands[0]]
            if len(cands) > 1 and read_text is not None:
                inc = []
                for c in cands:
                    cl = closures.setdefault(
                        id(c), build_discovery._point_included_headers(c, inv_set, read_text, dcache)
                    )
                    if path in cl:
                        inc.append(c)
                if inc:
                    sel = inc
            for pt in sel:
                pt["headers"] = sorted({*pt.get("headers", ()), path})
            claimed.add(path)
            break
    return cloned


def test_build_discovery_header_ownership_oracle_and_work_bound() -> None:
    raw_units: list[dict[str, Any]] = [
        {
            "build_unit_id": "u_root",
            "root": ".",
            "family": "native",
            "build_system": "cmake",
            "build_points": [{"name": "app", "sources": ["main.c", "nested/no_bp/p.c"], "headers": []}],
        },
        {
            "build_unit_id": "u_nested",
            "root": "nested",
            "family": "native",
            "build_system": "cmake",
            "build_points": [{"name": "nlib", "sources": ["nested/lib.c"], "headers": ["nested/claimed.h"]}],
        },
        {
            "build_unit_id": "u_nobp",
            "root": "nested/no_bp",
            "family": "native",
            "build_system": "make",
            "build_points": [{"name": "sub", "sources": ["nested/no_bp/sub/x.c"], "headers": []}],
        },
        {
            "build_unit_id": "u_tie_c",
            "root": "tied",
            "family": "native",
            "build_system": "cmake",
            "build_points": [{"name": "ca", "sources": ["tied/a/a.c"], "headers": []}],
        },
        {
            "build_unit_id": "u_tie_m",
            "root": "tied",
            "family": "native",
            "build_system": "make",
            "build_points": [{"name": "mb", "sources": ["tied/b/b.c"], "headers": []}],
        },
        {
            "build_unit_id": "u_empty",
            "root": "",
            "family": "native",
            "build_system": "make",
            "build_points": [{"name": "abs", "sources": ["/abs/a.c"], "headers": []}],
        },
        {
            "build_unit_id": "u_multi",
            "root": "multi",
            "family": "native",
            "build_system": "cmake",
            "build_points": [
                {"name": "first", "sources": ["multi/sh/f.c"], "headers": []},
                {"name": "inc", "sources": ["multi/sh/s.c"], "include_dirs": ["multi/sh"], "headers": []},
                *[
                    {"name": f"bp_{i:02d}", "sources": [f"multi/m_{i:02d}/s.c"], "headers": []}
                    for i in range(25)
                ],
            ],
        },
        *[
            {
                "build_unit_id": f"u_{i:03d}",
                "root": f"unrel/p_{i:03d}",
                "family": "native",
                "build_system": "cmake",
                "build_points": [{"name": "l", "sources": [f"unrel/p_{i:03d}/a.c"], "headers": []}],
            }
            for i in range(115)
        ],
    ]
    texts = {"multi/sh/s.c": '#include "bridge.h"\n', "multi/sh/bridge.h": '#include "picked.h"\n'}
    paths = [
        "main.c",
        "util.h",
        "nested/lib.c",
        "nested/claimed.h",
        "nested/unclaimed.h",
        "nested/no_bp/p.c",
        "nested/no_bp/blocked.h",
        "nested/no_bp/sub/x.c",
        "nested/no_bp/sub/ok.h",
        "tied/a/a.c",
        "tied/b/b.c",
        "tied/b/win.h",
        "/abs/a.c",
        "/abs/a.h",
        "multi/sh/f.c",
        "multi/sh/s.c",
        "multi/sh/bridge.h",
        "multi/sh/picked.h",
        "multi/sh/fallback.h",
        "out/build/gen.h",
        "vendor/v.h",
        "dist/g.h",
        *[f"multi/m_{i % 25:02d}/h_{i:03d}.h" for i in range(80)],
        *[f"unrel/p_{i % 10:03d}/h_{i:03d}.h" for i in range(50)],
        *[f"miss/h_{i:02d}.h" for i in range(20)],
    ]
    expected = _ref_bind_headers(
        raw_units, paths, ["out/build"], [{"path": "vendor", "kind": "vendor"}], texts.get
    )
    cnt: Counter[str] = Counter()
    counted = [
        CountingDict({**u, "build_points": [CountingDict(p, cnt) for p in u["build_points"]]}, cnt)
        for u in deepcopy(raw_units)
    ]
    build_discovery._bind_unnamed_headers(
        counted, paths, ["out/build"], [{"path": "vendor", "kind": "vendor"}], texts.get
    )
    actual = json.loads(json.dumps(counted))
    assert actual == expected
    by_id = {u["build_unit_id"]: u for u in actual}
    assert "nested/no_bp/blocked.h" not in by_id["u_root"]["build_points"][0]["headers"]
    assert by_id["u_tie_m"]["build_points"][0]["headers"] == ["tied/b/win.h"]
    assert by_id["u_empty"]["build_points"][0]["headers"] == ["/abs/a.h"]
    assert by_id["u_multi"]["build_points"][1]["headers"] == ["multi/sh/bridge.h", "multi/sh/picked.h"]

    inv_files = [
        {"path": "CMakeLists.txt", "sha256": "1" * 64, "size_bytes": 40},
        {"path": "src/used.c", "sha256": "2" * 64, "size_bytes": 20},
        {"path": "src/used.h", "sha256": "3" * 64, "size_bytes": 20},
        {"path": "src/orphan.c", "sha256": "4" * 64, "size_bytes": 20},
        {"path": "web/package.json", "sha256": "5" * 64, "size_bytes": 20},
        {"path": "web/foreign.c", "sha256": "6" * 64, "size_bytes": 20},
    ]
    disc = build_discovery.discover_build_inventory(
        inv_files,
        read_text={"CMakeLists.txt": "add_executable(a src/used.c)\n", "web/package.json": "{}"}.get,
    )
    assert [o["path"] for o in disc["orphaned_sources"]] == ["src/orphan.c", "web/foreign.c"]
    assert cnt["root"] + cnt["sources"] <= 600


def _ref_static(lane: str, actions: Sequence[Mapping[str, Any]], sels: Sequence[Mapping[str, Any]]):
    roots = [str(a["root"]) for a in actions]
    if lane == "global":
        out = []
        for s in sels:
            sc = [dict(it) for it in s["scope"] if not any(_under(str(it["path"]), r) for r in roots)]
            if sc:
                out.append(
                    {
                        "workflow": "global_jobflow_static",
                        "tool_id": s["scanner_id"],
                        "scope": sc,
                        "reason": s["reason"],
                    }
                )
        return out
    out = []
    for a in (v for v in actions if v.get("family") == lane):
        r, tools = str(a["root"]), []
        for s in sels:
            sc = [dict(it) for it in s["scope"] if _under(str(it["path"]), r)]
            if sc:
                tools.append({"tool_id": s["scanner_id"], "scope": sc, "reason": s["reason"]})
        out.append(
            {
                "workflow": "lang_jobflow_static",
                "family": lane,
                "build_unit_id": a["build_unit_id"],
                "root": r,
                "tools": tools,
            }
        )
    return out


def test_project_build_static_dispatch_oracle_and_work_bound(tmp_path: Path) -> None:
    handlers = {u.unit_id: u.handler for u in project_build_job.build_job().units}
    job_cfg = load_config(ROOT / "appsec-review.toml").job("job_project_build")

    def mk_unit(uid: str, planned: Mapping[str, Any]) -> SimpleNamespace:
        outs = {"plan.load_recipes": planned}
        return SimpleNamespace(
            unit_id=uid,
            unit_root=tmp_path / uid,
            output=outs.__getitem__,
            job=SimpleNamespace(
                config=job_cfg,
                run_root=tmp_path,
                attempt_id="a1",
                review_policy=SimpleNamespace(
                    releases=ComponentReleases({"platform": "p", "build_toolchain": "b", "validation": "v"})
                ),
                events=SimpleNamespace(write=lambda *_a, **_k: None),
            ),
        )

    actions = [
        {"build_unit_id": "svc", "family": "python", "root": "svc"},
        {"build_unit_id": "auth", "family": "python", "root": "svc/auth"},
        {"build_unit_id": "sh1", "family": "python", "root": "shared"},
        {"build_unit_id": "sh2", "family": "python", "root": "shared"},
        {"build_unit_id": "emp_r", "family": "python", "root": ""},
        {"build_unit_id": "no_f", "family": "python", "root": "empty_pkg"},
        *[{"build_unit_id": f"py_{i:03d}", "family": "python", "root": f"pkgs/p_{i:03d}"} for i in range(90)],
        *[{"build_unit_id": f"na_{i:03d}", "family": "native", "root": f"nat/n_{i:03d}"} for i in range(24)],
    ]
    scope = [
        {"path": "svc/m.py"},
        {"path": "svc/auth/l.py"},
        {"path": "shared"},
        {"path": "shared/x.py"},
        {"path": "/abs.py"},
        {"path": "nat/n_001/c.c"},
        {"path": "ops/d.yaml"},
        *[{"path": f"pkgs/p_{i % 12:03d}/s/f_{i:03d}.py"} for i in range(110)],
        *[{"path": f"free/d_{i:03d}/k.json"} for i in range(43)],
    ]
    sels = [{"scanner_id": f"sc_{i}", "reason": f"r_{i}", "scope": deepcopy(scope)} for i in range(4)]

    pyc, glc = Counter(), Counter()
    py_out = handlers["static_dispatch.python"](
        mk_unit(
            "static_dispatch.python",
            {
                "actions": [CountingDict(a, pyc) for a in deepcopy(actions)],
                "scanner_selections": [
                    {**s, "scope": [CountingDict(it, pyc) for it in deepcopy(s["scope"])]} for s in sels
                ],
            },
        )
    )
    gl_out = handlers["static_dispatch.global"](
        mk_unit(
            "static_dispatch.global",
            {
                "actions": [CountingDict(a, glc) for a in deepcopy(actions)],
                "scanner_selections": [
                    {**s, "scope": [CountingDict(it, glc) for it in deepcopy(s["scope"])]} for s in sels
                ],
            },
        )
    )
    assert json.loads(json.dumps(py_out["dispatches"])) == _ref_static("python", actions, sels)
    assert json.loads(json.dumps(gl_out["dispatches"])) == _ref_static("global", actions, sels)

    dot = {
        "actions": [{"build_unit_id": "d", "family": "python", "root": "."}],
        "scanner_selections": deepcopy(sels[:1]),
    }
    assert (
        handlers["static_dispatch.global"](mk_unit("static_dispatch.global", dot))["terminal_status"]
        == "NOT_APPLICABLE"
    )
    assert pyc["path"] + pyc["root"] <= 2000
    assert glc["path"] + glc["root"] <= 2000


def test_source_history_multi_source_inventory_oracle_and_work_bound(tmp_path: Path, monkeypatch) -> None:
    resolve_h = next(
        u.handler
        for u in history_job.build_job().units
        if u.unit_id == "resolve_sources.resolve_history_source"
    )
    ok = GitSource("SUCCEEDED", "resolved", ".git", snapshot_commit="a" * 40, head_commit="a" * 40).as_dict()
    gap = GitSource("GAP", "corrupt_git_dir").as_dict()
    descs = [
        {"source_id": "root", "root": ".", "git": ok},
        {"source_id": "web", "root": "apps/web", "git": ok},
        {"source_id": "adm", "root": "apps/web/admin", "git": ok},
        {"source_id": "sh1", "root": "libs/sh", "git": ok},
        {"source_id": "sh2", "root": "libs/sh", "git": ok},
        {"source_id": "emp", "root": "", "git": ok},
        {"source_id": "brk", "root": "broken", "git": gap},
        *[{"source_id": f"m_{i:03d}", "root": f"mods/m_{i:03d}", "git": ok} for i in range(75)],
    ]
    files = [
        {"path": "README.md", "language": "Markdown"},
        {"path": "apps/web/a.py", "language": "Python"},
        {"path": "apps/web/admin/p.py", "language": "Python"},
        {"path": "libs/sh/c.py", "language": "Python"},
        {"path": "/abs/x.py", "language": "Python"},
        {"path": "broken/f.py", "language": "Python"},
        {"path": "mods/m_000", "language": "Text"},
        *[{"path": f"mods/m_{i % 10:03d}/p/f_{i:03d}.py", "language": "Python"} for i in range(130)],
        *[{"path": f"top/u_{i:03d}.py", "language": "Python"} for i in range(63)],
    ]

    def ref_owned(ds, fs):
        return {
            d["source_id"]: [
                dict(it)
                for it in fs
                if (d["root"] == "." or it["path"].startswith(d["root"] + "/"))
                and not any(
                    o["root"] != d["root"]
                    and o["root"].startswith("" if d["root"] == "." else d["root"] + "/")
                    and it["path"].startswith(o["root"] + "/")
                    for o in ds
                )
            ]
            for d in ds
        }

    def mk_ctx(sub: str) -> UnitContext:
        cfg = load_config(ROOT / "appsec-review.toml").job("job_source_history_analysis")
        b = tmp_path / sub
        (b / "target").mkdir(parents=True, exist_ok=True)
        run = b / "run"
        att = run / "data/jobs/job_source_history_analysis/attempts/attempt_0001"
        ctx = JobContext(
            run_id="f",
            attempt_id="attempt_0001",
            trigger="unit",
            repository_root=ROOT,
            run_root=run,
            attempt_root=att,
            metadata_root=run / "meta",
            orchestration={},
            config=cfg,
            events=EventLog(run / "events.jsonl"),
            target_root=b / "target",
            source_fingerprint="fp",
        )
        return UnitContext(
            ctx,
            "resolve_sources.resolve_history_source",
            "resolve_sources",
            "resolve_history_source",
            att / "u",
            {},
        )

    cnt: Counter[str] = Counter()
    monkeypatch.setattr(
        history_job,
        "_load_inputs",
        lambda _r: {
            "files": [CountingDict(f, cnt) for f in deepcopy(files)],
            "components": [{"component_id": "c", "root": "."}],
            "acquisition": {},
            "source_fingerprint": "fp",
        },
    )
    monkeypatch.setattr(
        history_job, "discover_sources", lambda **_k: [CountingDict(d, cnt) for d in deepcopy(descs)]
    )
    out = resolve_h(mk_ctx("with_dot"))
    actual = {sid: json.loads(json.dumps(v["inputs"]["files"])) for sid, v in out["by_source"].items()}
    assert actual == ref_owned(descs, files)
    assert out["gaps"] == ["brk:corrupt_git_dir"] and out["terminal_status"] == "PARTIAL"

    no_dot = [d for d in deepcopy(descs[:7]) if d["root"] != "."]
    monkeypatch.setattr(
        history_job,
        "_load_inputs",
        lambda _r: {
            "files": deepcopy(files[:10]),
            "components": [{"component_id": "c", "root": "."}],
            "acquisition": {},
            "source_fingerprint": "fp",
        },
    )
    monkeypatch.setattr(history_job, "discover_sources", lambda **_k: deepcopy(no_dot))
    out2 = resolve_h(mk_ctx("no_dot"))
    # Files outside every nested repository are kept under "." and counted as a gap.
    owned = ref_owned(no_dot, files[:10])
    outside = [f for f in files[:10] if not any(f in rows for rows in owned.values())]
    assert outside
    assert {sid: v["inputs"]["files"] for sid, v in out2["by_source"].items()} == {**owned, ".": outside}
    assert ".:history_paths_unowned" in out2["gaps"]
    assert (out2["coverage"]["unowned_file_count"], out2["coverage"]["inventoried_file_count"]) == (
        len(outside), 10)
    assert cnt["root"] + cnt["path"] <= 2500


def test_owasp_publish_indexes_component_partition_oracle_and_work_bound(tmp_path: Path) -> None:
    cfg = deepcopy(
        dict(load_config(ROOT / "appsec-review.toml").job("job_owasp_control_assessment").settings)
    )
    run_root = tmp_path / "owasp"
    cdir = run_root / "data/configuration"
    cdir.mkdir(parents=True, exist_ok=True)
    rb = b'{"profile":"unit"}\n'
    rsha = hashlib.sha256(rb).hexdigest()
    (cdir / "resolved.json").write_bytes(rb)
    (cdir / "manifest.json").write_text(json.dumps({"resolved_sha256": rsha}), encoding="utf-8")

    classes = [
        {
            "component_id": f"c_{i:03d}",
            "classification_fingerprint": f"cfp_{i}",
            "gaps": ["cg"] if i == 2 else [],
        }
        for i in range(75)
    ]
    rows = [
        {
            "row_id": f"r_{i:04d}",
            "component_id": f"c_{i % 70:03d}",
            "applicability_fingerprint": f"af_{i}",
            "gaps": [f"rg_{i}"] if i % 53 == 0 else [],
        }
        for i in range(260)
    ] + [
        {
            "row_id": f"ur_{i}",
            "component_id": f"un_{i}",
            "applicability_fingerprint": f"uf_{i}",
            "gaps": ["ug"],
        }
        for i in range(40)
    ]
    results = [
        {
            "row_id": f"r_{i:04d}",
            "component_id": f"c_{i % 70:03d}",
            "status": "satisfied",
            "gaps": [f"zg_{i}"] if i % 61 == 0 else [],
        }
        for i in range(260)
    ] + [
        {"row_id": f"ur_{i}", "component_id": f"un_{i}", "status": "not_applicable", "gaps": ["uz"]}
        for i in range(40)
    ]

    rc, zc = Counter(), Counter()
    outs = {
        "standards_selection.ingest_catalogs": {
            "manifest": {"sources": [{"id": "ASVS"}], "fingerprint": "sf", "gaps": []}
        },
        "standards_selection.select_profiles": {"selection": {"selection_fingerprint": "pf"}},
        "characterization.load_inputs": {"retrieval_manifest": {"path": "rm.json", "sha256": "a" * 64}},
        "characterization.classify_components": {"classifications": classes},
        "applicability.build_matrix": {"rows": [CountingDict(r, rc) for r in deepcopy(rows)]},
        "batching.partition_work": {
            "work": {"batches": [{"batch_id": "b1", "fingerprint": "bf", "component_ids": ["c_000"]}]}
        },
        "batching.build_packages": {
            "packages": {
                "b1": [{"package_id": "p1", "retrieval_manifest": {"path": "rm.json", "sha256": "a" * 64}}]
            }
        },
        "join.deterministic_join": {"joined": {"results": [CountingDict(r, zc) for r in deepcopy(results)]}},
        "verification.independent_review": {"batch_results": []},
    }
    attempt_root = run_root / "jobs" / "job_owasp_control_assessment" / "default" / "attempt_0001"

    def _output_dir(art):
        d = attempt_root / "out" / art.name
        d.mkdir(parents=True, exist_ok=True)
        return d

    def _output_file(art, rel=""):
        base = attempt_root / "out" / art.name
        out_p = (base / rel) if rel else base
        out_p.parent.mkdir(parents=True, exist_ok=True)
        return out_p

    unit = SimpleNamespace(
        unit_id="publication.publish_indexes",
        output=outs.__getitem__,
        job=SimpleNamespace(
            config=SimpleNamespace(settings=cfg),
            repository_root=ROOT,
            run_root=run_root,
            attempt_root=attempt_root,
            output_dir=_output_dir,
            output_file=_output_file,
            run_id="r1",
            attempt_id="attempt_0001",
            events=SimpleNamespace(write=lambda *_a, **_k: None),
        ),
    )
    pub = next(u.handler for u in owasp_job.build_job().units if u.unit_id == "publication.publish_indexes")
    out = pub(unit)
    mdoc = json.loads((run_root / out["manifest"]["path"]).read_text(encoding="utf-8"))
    by_key = {(s["family"], s["shard_id"]): s for s in mdoc["shards"]}
    for c in classes:
        cid = c["component_id"]
        er = [r for r in rows if r["component_id"] == cid]
        ez = [r for r in results if r["component_id"] == cid]
        adoc = json.loads((run_root / by_key[("applicability", cid)]["path"]).read_text(encoding="utf-8"))
        zdoc = json.loads((run_root / by_key[("control-result", cid)]["path"]).read_text(encoding="utf-8"))
        assert adoc["records"] == er and adoc["gaps"] == [g for r in er for g in r["gaps"]]
        assert zdoc["records"] == ez and zdoc["gaps"] == [g for r in ez for g in r["gaps"]]
    assert rc["component_id"] - len(classes) * len(rows) <= 600
    assert zc["component_id"] <= 600


class _MinIdx:
    def __init__(self, sources: Mapping[str, bytes]) -> None:
        self._s = sources

    def shards(self, _f: str):
        return []

    def rows(self, _id, _k, _l):
        return [], False

    def source_bytes(self, loc):
        return self._s[str(loc["path"])]


def test_security_tagging_collation_component_partition_oracle_and_work_bound() -> None:
    vocab, rules, _ = st_taxonomy()
    base_scope = st_scope()
    base_subj = base_scope.component_subject(base_scope.components[0]["component_id"])
    assert base_subj is not None
    project_id = base_subj["project_id"]

    class TrackedIds(tuple):  # type: ignore[type-arg]
        def __new__(cls, items: tuple[str, ...], counter: Counter[str]) -> TrackedIds:
            obj = super().__new__(cls, items)
            obj._counter = counter  # type: ignore[attr-defined]
            return obj

        def __contains__(self, item: object) -> bool:
            self._counter["contains"] += 1  # type: ignore[attr-defined]
            return super().__contains__(item)

        def __iter__(self) -> Iterator[str]:
            self._counter["iter"] += 1  # type: ignore[attr-defined]
            return super().__iter__()

    comp_specs = [
        ("comp:auth", "svc/auth"),
        ("comp:svc", "svc"),
        ("comp:tied_a", "shared"),
        ("comp:tied_b", "shared"),
        ("comp:empty", "empty"),
        ("comp:nosubj", "nosubj"),
        ("comp:root", "."),
        *((f"comp:u{i:02d}", f"u{i:02d}") for i in range(70)),
    ]
    comp_lids = {
        cid: LogicalIdentity.derive(EntityKind.COMPONENT, ST_SNAPSHOT, {"id": cid}).value
        for cid, _ in comp_specs
    }

    def owners_for(path: str) -> tuple[str, ...]:
        if path.startswith("svc/auth/"):
            return ("comp:auth",)
        if path.startswith("svc/"):
            return ("comp:svc",)
        if path.startswith("shared/"):
            return ("comp:tied_a", "comp:tied_b")
        if path.startswith("u") and "/" in path:
            seg = path.split("/", 1)[0]
            return (f"comp:{seg}",)
        return ("comp:root",)

    class StubScope:
        target_snapshot = ST_SNAPSHOT
        components = [
            {
                "component_id": cid,
                "logical_id": comp_lids[cid],
                "root": root,
                "manifest": None,
                "ecosystem": "python",
            }
            for cid, root in comp_specs
        ]

        def component_subject(self, cid: str) -> dict[str, Any] | None:
            if cid == "comp:nosubj":
                return None
            return {
                "kind": "component",
                "logical_id": comp_lids[cid],
                "component_id": cid,
                "project_id": project_id,
                "component_ownership": "owned",
                "component_ownership_basis": "component-subject",
            }

        def subjects(self, kind: str, identity: str, path: str) -> list[dict[str, Any]]:
            tmpl = dict(base_scope.subjects(kind, identity, path)[0])
            return [
                {**tmpl, "component_id": cid, "component_logical_id": comp_lids[cid]}
                for cid in owners_for(path)
            ]

        def ownership(self, path: str) -> Any:
            raw = owners_for(path)
            return SimpleNamespace(status="owned", basis="deepest-root", component_ids=raw, candidates=raw)

        def __getattr__(self, name: str) -> Any:
            return getattr(base_scope, name)

    http_src = (
        "from flask import Flask, request, session\napp = Flask(__name__)\n"
        "@app.route('/login', methods=['POST'])\ndef login():\n"
        "    session['u'] = request.get_json()['u']\n    return '', 204\n"
    )
    cli_src = (
        "#include <stdlib.h>\nint main(int argc, char **argv) { return argc > 1 ? atoi(argv[1]) : 0; }\n"
    )
    raw_files: list[tuple[str, str, str | None]] = [
        ("svc/auth/login.py", http_src, "Python"),
        ("svc/helper.py", "def parse_json(body):\n    return body\n", "Python"),
        ("shared/main.c", cli_src, "C"),
        ("top.py", "import argparse\nparser = argparse.ArgumentParser()\n", "Python"),
        *((f"u{i % 30:02d}/mod_{i:03d}.py", http_src, "Python") for i in range(132)),
    ]
    rows: list[Row] = []
    data: dict[str, bytes] = {}
    for path, content, lang in raw_files:
        raw = content.encode("utf-8")
        sha = hashlib.sha256(raw).hexdigest()
        ident = LogicalIdentity.derive(
            EntityKind.SOURCE_FILE, ST_SNAPSHOT, {"path": path, "sha256": sha}
        ).value
        loc = {
            "path": path,
            "file_sha256": sha,
            "start_byte": 0,
            "end_byte": len(raw),
            "start_line": 1,
            "end_line": max(1, content.count("\n")),
            "start_column": 1,
            "end_column": 1,
            "target_snapshot": ST_SNAPSHOT,
            "mapping_method": "fixture-exact",
            "confidence": 1.0,
        }
        rows.append(
            Row(
                ident,
                "source_file",
                path,
                PurePosixPath(path).name,
                {"language": lang, "size_bytes": len(raw), "path": path},
                loc,
            )
        )
        data[path] = raw
    indexes = CannedIndexes(groups=[(st_shard("source", "default"), rows)], data=data)
    coll_settings = CollationSettings(source_dispositions=SourceDispositions())

    coll = _Collector(indexes, StubScope(), vocab, rules, coll_settings, 500)  # type: ignore[arg-type]
    coll.resolve_files()
    coll.lexical_facts()
    assert len(coll.files) == len(raw_files)

    expected_counts = {
        cid: len([f for f in coll.files.values() if cid in f.component_ids])
        for cid, _ in comp_specs
        if cid != "comp:nosubj"
    }

    icnt: Counter[str] = Counter()
    for fobj in coll.files.values():
        cids = (
            (*fobj.component_ids, fobj.component_ids[0])
            if len(fobj.component_ids) > 1
            else fobj.component_ids
        )
        fobj.component_ids = TrackedIds(cids, icnt)

    summaries = coll.derive_components()
    by_cid = {c["component_id"]: c for c in summaries}

    assert "comp:nosubj" not in by_cid
    assert {c["component_id"]: c["file_count"] for c in summaries} == expected_counts
    assert {"exposure:client-facing", "mechanism:http", "role:session"} <= set(by_cid["comp:auth"]["facets"])
    assert by_cid["comp:auth"]["target_classes"] == ["target:web-api"]
    assert by_cid["comp:tied_a"]["facets"] == by_cid["comp:tied_b"]["facets"]
    assert by_cid["comp:tied_a"]["file_count"] == 1
    assert by_cid["comp:empty"]["file_count"] == 0
    assert any(g.startswith("collation:no_first_party_files:comp:empty:") for g in coll.gaps)
    assert any(g.startswith("collation:no_first_party_files:comp:u55:") for g in coll.gaps)
    assert icnt["contains"] + icnt["iter"] <= 500, f"expected linear component partition, got {icnt}"
