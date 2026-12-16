from __future__ import annotations

import ast
from pathlib import Path
import re
import tomllib

import yaml

from tools.quality.config import load_config, unit_selector


ROOT = Path(__file__).resolve().parents[2]


def test_ci_is_unprivileged_and_runs_only_the_offline_gate() -> None:
    # BaseLoader preserves YAML 1.2's "on" key instead of coercing it to a YAML 1.1 Boolean.
    workflow = yaml.load((ROOT / ".github/workflows/quality.yml").read_text(), Loader=yaml.BaseLoader)
    assert set(workflow["on"]) == {"pull_request", "push"}
    assert workflow["on"]["push"]["branches"] == ["main"]
    assert workflow["permissions"] == {"contents": "read"}
    for job in workflow["jobs"].values():
        assert job["runs-on"] == "ubuntu-24.04"
        for step in job["steps"]:
            if "uses" in step:
                assert re.fullmatch(r"actions/[\w-]+@[0-9a-f]{40}", step["uses"])
            command = step.get("run", "")
            assert not any(value in command for value in ("tests/integration", "tests/acceptance", "tests/live",
                                                          "docker ", "dagster ", "pytest "))
            assert "secrets." not in str(step)
    checkout = workflow["jobs"]["quality"]["steps"][0]["with"]
    assert checkout == {"fetch-depth": "0", "persist-credentials": "false"}
    execution = workflow["jobs"]["quality"]["steps"][-1]
    assert execution["env"]["QUALITY_BASE"]
    assert "python -m tools.quality check" in execution["run"]


def test_repository_config_keeps_enforced_scope_and_explicit_safe_selectors() -> None:
    config = load_config(ROOT)
    document = tomllib.loads((ROOT / "pyproject.toml").read_text())
    selected_ruff = set(document["tool"]["ruff"]["lint"]["select"])
    assert {
        "E9", "F403", "F405", "F5", "F6", "F7", "F811", "F821", "F822", "F823", "F901",
        "S301", "S307", "S506", "S602", "B006", "B033", "B039", "UP034", "UP041",
    } <= selected_ruff
    assert len(selected_ruff) == len(document["tool"]["ruff"]["lint"]["select"])
    assert not document["tool"]["ruff"]["lint"].get("ignore")
    assert not document["tool"]["ruff"]["lint"].get("per-file-ignores")
    assert document["tool"]["mypy"]["strict"] is True
    assert document["tool"]["mypy"]["follow_imports"] == "silent"
    assert not document["tool"]["mypy"].get("ignore_missing_imports")
    overrides = document["tool"]["mypy"].get("overrides", [])
    assert overrides
    for override in overrides:
        assert set(override) <= {
            "module", "check_untyped_defs", "disallow_incomplete_defs",
            "no_implicit_optional", "warn_unused_ignores",
        }
        for flag in ("check_untyped_defs", "disallow_incomplete_defs",
                     "no_implicit_optional", "warn_unused_ignores"):
            assert override.get(flag) is True
    assert not document["tool"]["mypy"].get("exclude")
    assert not document["tool"]["mypy"].get("ignore_errors")
    assert not document["tool"]["mypy"].get("disable_error_code")
    assert set(config.sast_rules) == {"B102", "B301", "B307", "B506", "B602"}
    assert set(config.type_files) >= {
        "src/appsec_review/runtime/job.py",
        "src/appsec_review/runtime/plan.py",
        "src/appsec_review/runtime/graph.py",
        "src/appsec_review/storage/atomic.py",
        "src/appsec_review/storage/validation.py",
        "src/appsec_review/inference/request.py",
        "src/appsec_review/inference/untrusted_boundary.py",
        "src/appsec_review/binary_decompilation/prestage.py",
        "src/appsec_review/jobs/job_binary_evidence_indexing/cfg.py",
        "src/appsec_review/jobs/job_poc_generation/sandbox.py",
        "src/appsec_review/observability/funnel.py",
        "src/appsec_review/reporting/github_export.py",
        "src/appsec_review/review/independence.py",
        "tools/quality",
    }
    for selector in config.unit_tests + config.contract_tests:
        assert unit_selector(selector) == selector
        tree = ast.parse((ROOT / selector).read_text())
        assert any(isinstance(node, ast.FunctionDef) and node.name.startswith("test_") for node in tree.body)
    assert not any(path.startswith(("tests/integration", "tests/acceptance", "tests/live"))
                   for path in config.unit_tests + config.contract_tests)


def test_pinned_tools_and_transitive_hash_lock_are_checked_in() -> None:
    project = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]
    pins = project["optional-dependencies"]["quality"]
    assert all(re.fullmatch(r"[\w-]+==[\d.]+", pin) for pin in pins)
    lock = (ROOT / "requirements/quality.lock").read_text()
    for pin in pins:
        assert pin in lock
    assert "--hash=sha256:" in lock
    assert all(re.match(r"^[a-zA-Z0-9_.-]+==", line)
               for line in lock.splitlines() if line and not line[0].isspace() and not line.startswith("#"))


def test_baseline_ratchets_out_yaml_load_and_ruff_debt() -> None:
    from tools.quality.baseline import decode_baseline

    config = load_config(ROOT)
    entries = decode_baseline((ROOT / config.baseline).read_text(encoding="utf-8"))
    assert not any(item.rule == "bandit:B506" or item.rule.startswith(("ruff:", "mypy:")) for item in entries)
    for prefix in config.source_roots:
        for py_file in sorted((ROOT / prefix).rglob("*.py")):
            tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
            for node in ast.walk(tree):
                if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "load":
                    assert not (isinstance(node.func.value, ast.Name) and node.func.value.id == "yaml"), (
                        f"unsafe or custom yaml.load in {py_file.relative_to(ROOT).as_posix()}:{node.lineno}"
                    )
