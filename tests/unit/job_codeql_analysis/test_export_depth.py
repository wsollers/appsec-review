"""Large seeded graph exports: reduced depth, kept measurements and the shared second pass."""
from __future__ import annotations

import csv
import json
from pathlib import Path
import shutil
import subprocess

import pytest

from appsec_review.codeql.execution_metrics import export_query_metrics
from appsec_review.jobs.job_codeql_analysis import batch_export

ROOT = Path(__file__).parents[3]
PACK_ROOT = ROOT / "rules" / "codeql-graph-export"
QUERIES = json.loads((PACK_ROOT / "columns.json").read_text(encoding="utf-8"))["languages"]["cpp"]["queries"]
FILES = list(dict.fromkeys(query["query_file"] for query in QUERIES))
REPORTS = ["Neighborhood.ql", "Seeds.ql"]


class FakeCodeQL:
    """Runs queries instantly at the depth of the scope file it is given.

    ``slow[file]`` is how many calls that query leaves unfinished; such a call times out.
    """

    def __init__(self, by_depth: dict[int, int], slow: dict[str, int] | None = None) -> None:
        self.by_depth = by_depth
        self.slow = dict(slow or {})
        self.runs: list[tuple[int, list[str]]] = []
        self.timeouts: list[float | None] = []

    def rows(self, query: dict, depth: int) -> list[list]:
        if query["query_id"] != "neighborhood":
            return [[depth if column["type"] == "int" else column["name"] for column in query["columns"]]]
        return [[f"f{level}_{index}", "a.cpp", index + 1, 1, level]
                for level, count in self.by_depth.items() if level <= depth for index in range(count)]

    def run(self, argv, *, cwd, environment, timeout_seconds=None) -> None:
        if argv[1:3] == ["bqrs", "decode"]:
            depth = int(Path(argv[-1]).read_text())
            query = next(item for item in QUERIES if item["result_set"] == argv[argv.index("--result-set") + 1])
            rows = self.rows(query, depth)[:int(argv[argv.index("--rows") + 1])]
            Path(argv[argv.index("--output") + 1]).write_text(json.dumps({query["result_set"]: {"tuples": rows}}))
            return
        scope = next(value for value in argv if value.startswith("--external=exportScope=")).split("=", 2)[2]
        with open(scope, newline="", encoding="utf-8") as stream:
            depth = int(next(csv.reader(stream))[1])
        separator = argv.index("--")
        files = [Path(value).name for value in argv[separator + 2:]]
        self.runs.append((depth, files))
        self.timeouts.append(timeout_seconds)
        results = Path(argv[separator + 1]) / "results" / "appsec-review" / "graph-export-cpp"
        results.mkdir(parents=True, exist_ok=True)
        unfinished = [file for file in files if self.slow.get(file, 0) > 0]
        for file in files:
            if file in unfinished:
                self.slow[file] -= 1
            else:
                (results / file).with_suffix(".bqrs").write_text(str(depth))
        if unfinished:
            raise subprocess.TimeoutExpired("codeql", timeout_seconds or 0)

    def capture(self, argv, *, cwd, environment) -> bytes:
        path = Path(argv[-1])
        depth = int(path.read_text())
        return json.dumps({"result-sets": [
            {"name": query["result_set"], "rows": len(self.rows(query, depth)), "columns": query["columns"]}
            for query in QUERIES if Path(query["query_file"]).stem == path.stem]}).encode()


def _export(tmp_path: Path, fake: FakeCodeQL, *, max_functions: int | None = 100,
            row_limit: int = 1000, seeds: str = "a.cpp,1,1\n") -> tuple[dict, Path]:
    scratch = tmp_path / "scratch"
    (scratch / "database").mkdir(parents=True)
    shutil.copytree(PACK_ROOT / "cpp", scratch / "pack")
    shutil.copyfile(PACK_ROOT / "columns.json", scratch / "columns.json")
    shutil.copyfile(ROOT / "containers" / "tools" / "codeql" / "assets.lock.json", scratch / "lock.json")
    (scratch / "scope.csv").write_text("seeded,3\n", encoding="utf-8")
    (scratch / "seeds.csv").write_text(seeds, encoding="utf-8")
    argv = ["--database", "database", "--pack", "pack", "--columns", "columns.json", "--asset-lock", "lock.json",
            "--language", "cpp", "--output-dir", "exports", "--scope-file", "scope.csv", "--seeds-file", "seeds.csv",
            "--row-limit", str(row_limit), "--max-bytes", str(1 << 24), "--threads", "2", "--ram", "2048",
            "--batch-timeout-seconds", "900", "--export-timeout-seconds", "1000"]
    if max_functions is not None:
        argv += ["--max-functions", str(max_functions)]
    manifest = batch_export.run_batch_export(
        argv, scratch=scratch, precompiled=True, codeql_bin="codeql", run_fn=fake.run,
        capture_fn=fake.capture, env_fn=lambda: {})
    return manifest, scratch / "exports"


def _neighborhood_depths(exports: Path) -> set[int]:
    return {row[-1] for row in json.loads((exports / "neighborhood.json").read_text(encoding="utf-8"))["rows"]}


def test_every_query_runs_at_the_largest_depth_that_fits(tmp_path: Path) -> None:
    fake = FakeCodeQL({0: 5, 1: 40, 2: 50, 3: 900})
    manifest, exports = _export(tmp_path, fake, row_limit=60)

    assert [(depth, sorted(files)) for depth, files in fake.runs] == [(3, REPORTS), (2, sorted(FILES))]
    assert _neighborhood_depths(exports) <= {0, 1, 2}
    assert manifest["scope"]["depth"] == 3
    reduced = manifest["reduced_depth"]
    assert (reduced["used"], reduced["functions_left_out"]) == (2, 900)
    assert reduced["functions_by_depth"] == {"0": 5, "1": 40, "2": 50, "3": 900}
    assert manifest["gaps"] == [reduced["gap"]] and reduced["gap"].startswith("seed_depth_reduced: ")
    assert sorted(path.name for path in exports.iterdir()) == sorted(
        ["export-manifest.json", *(f"{query['query_id']}.json" for query in QUERIES)])


def test_a_neighborhood_within_the_limit_keeps_its_depth_and_measured_results(tmp_path: Path) -> None:
    fake = FakeCodeQL({0: 5, 1: 10, 2: 10, 3: 10})
    manifest, exports = _export(tmp_path, fake)

    assert [sorted(files) for _, files in fake.runs] == [REPORTS, sorted(set(FILES) - set(REPORTS))]
    assert {depth for depth, _ in fake.runs} == {3} and _neighborhood_depths(exports) == {0, 1, 2, 3}
    assert "reduced_depth" not in manifest and "gaps" not in manifest
    assert len(manifest["exports"]) == len(QUERIES)


@pytest.mark.parametrize(("by_depth", "slow"), [
    ({0: 5, 1: 400, 2: 1}, {}),
    ({0: 5, 1: 10}, {"Neighborhood.ql": 1}),
], ids=["one-step-over-limit", "measuring-timed-out"])
def test_one_call_step_is_the_smallest_depth(tmp_path: Path, by_depth: dict, slow: dict) -> None:
    fake = FakeCodeQL(by_depth, slow)
    manifest, _ = _export(tmp_path, fake)

    assert [depth for depth, _ in fake.runs] == [3, 1]
    assert manifest["reduced_depth"]["used"] == 1
    assert len(manifest["exports"]) == len(QUERIES)


def test_queries_left_by_a_timed_out_batch_share_one_second_pass(tmp_path: Path) -> None:
    fake = FakeCodeQL({0: 1}, {"Paths.ql": 1, "Guards.ql": 2, "Ranges.ql": 1})
    manifest, _ = _export(tmp_path, fake, max_functions=None)

    assert [sorted(files) for _, files in fake.runs] == [sorted(FILES), ["Guards.ql", "Paths.ql", "Ranges.ql"]]
    assert fake.timeouts[0] == 900 and fake.timeouts[1] == pytest.approx(940, abs=15)
    assert [item["query_file"] for item in manifest["failed_queries"]] == ["Guards.ql"]
    assert len(manifest["gaps"]) == 1 and "Guards.ql" in manifest["gaps"][0] and "timed out" in manifest["gaps"][0]
    metrics = export_query_metrics(manifest)
    assert [row["query"] for row in metrics["queries"] if row["status"] == "TIMED_OUT"] == [
        query["query_id"] for query in QUERIES if query["query_file"] == "Guards.ql"]
    assert metrics["expected_query_count"] == len(QUERIES)


class TemplateSeeds(FakeCodeQL):
    """``List.h:7`` matches ``instances`` functions; every other seed line matches one."""

    def __init__(self, by_depth: dict[int, int], instances: int) -> None:
        super().__init__(by_depth)
        self.instances = instances
        self.seeds: list[list[list[str]]] = []

    def rows(self, query: dict, depth: int) -> list[list]:
        if query["query_id"] != "seed_functions":
            return super().rows(query, depth)
        rows = []
        for path, line, _ in self.seeds[-1]:
            for index in range(self.instances if path == "List.h" else 1):
                values = {"seed_path": path, "seed_start_line": int(line), "seed_end_line": int(line)}
                rows.append([values.get(column["name"], index if column["type"] == "int" else f"f{index}")
                             for column in query["columns"]])
        return rows

    def run(self, argv, **kwargs) -> None:
        seeds = [value for value in argv if value.startswith("--external=exportSeed=")]
        if seeds:
            with open(seeds[0].split("=", 2)[2], newline="", encoding="utf-8") as stream:
                self.seeds.append(list(csv.reader(stream)))
        super().run(argv, **kwargs)


@pytest.mark.parametrize(("by_depth", "instances", "used"), [
    ({0: 200, 1: 400}, 200, ["a.cpp"]),
    ({0: 200, 1: 400}, 100, ["a.cpp", "List.h"]),
    ({0: 5, 1: 10, 2: 400}, 200, ["a.cpp", "List.h"]),
], ids=["too-large", "narrow-seeds", "fits-after-depth"])
def test_template_seed_lines_are_left_out_only_when_one_step_is_too_large(
        tmp_path: Path, by_depth: dict, instances: int, used: list) -> None:
    fake = TemplateSeeds(by_depth, instances)
    manifest, exports = _export(tmp_path, fake, seeds="a.cpp,1,1\nList.h,7,7\n")

    assert [row[0] for row in fake.seeds[0]] == ["a.cpp", "List.h"]
    assert [row[0] for row in fake.seeds[-1]] == used
    broad = [gap for gap in manifest["gaps"] if gap.startswith("broad_seeds_left_out: 1 seed lines")]
    assert bool(broad) == (used == ["a.cpp"])
    assert manifest["scope"]["seed_count"] == 2
    assert not [path for path in exports.iterdir() if path.name.startswith(".")]
