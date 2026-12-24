"""Name a pipeline run before it starts, if its contracts fit the entry list fixed for its source.

The evaluation plan fixes which functions are entries before any result exists, and contracts can change after
that. So the contracts that a run will read are compared with the list, and their digest goes into the registry.
The scorer refuses a run that read others.
"""
from __future__ import annotations

import argparse
from collections import defaultdict
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import re
import subprocess
import tomllib
from typing import Any

from appsec_review.config.host_pins import load_host_pins
from appsec_review.jobs.job_lean_model_generation.project import folder_identity, select_contracts
from appsec_review.lean.determination.answering import choose_contracts
from appsec_review.lean.determination.component import ComponentContract, ContractFunction
from appsec_review.lean.determination.vocabulary import FunctionRole

from .formalization_attempts import MODEL_JOB, OTHER_PROJECTS_IMAGE
from .formalization_score import REGISTRY_PATH

LIBRARIES_DIR = Path("data/lean/libraries")
_LISTS = {FunctionRole.ENTRY: "entries", FunctionRole.INTERNAL: "internal"}
_Key = tuple[str, str]


@dataclass(frozen=True, slots=True)
class Comparison:
    """How the contracts differ from the list. ``not_here`` are functions that this source does not have."""

    added: tuple[_Key, ...]
    missing: tuple[_Key, ...]
    changed: tuple[_Key, ...]
    unanswered: tuple[_Key, ...]
    not_here: int


def compare_entries(listed: Mapping[str, Any], contracts: Sequence[ComponentContract], source: Path) -> Comparison:
    """Compare as the run chooses: if several contracts list a function, the one for the list's commit answers.

    If none answers, all of them must agree with the list. A contract for another commit may name a function
    that this source does not have. It is left out if the source file does not contain its name.
    """
    commit = listed.get("git_sha")
    fixed: dict[_Key, set[FunctionRole]] = defaultdict(set)
    for role, name in _LISTS.items():
        for row in listed[name]:
            fixed[row["source_path"], row["linkage_name"] or row.get("name") or row["function"]].add(role)
    answers = {(row.source_path, row.linkage_name or row.qualified_name): row.answered_by
               for row in choose_contracts(contracts, commit).shared_functions}
    found: dict[_Key, set[FunctionRole]] = defaultdict(set)
    not_here = set()
    for contract in contracts:
        for function in contract.functions:
            key = function.source_path, function.linkage_name or function.qualified_name
            if answers.get(key) not in (None, contract.contract_id):
                continue
            if key in fixed or contract.snapshot.git_sha == commit or _may_have(source, function):
                found[key].add(function.role)
            else:
                not_here.add(key)
    return Comparison(
        tuple(sorted(found.keys() - fixed.keys())), tuple(sorted(fixed.keys() - found.keys())),
        tuple(sorted(key for key in fixed.keys() & found.keys() if fixed[key] != found[key])),
        tuple(sorted(key for key in found if key in answers and answers[key] is None)), len(not_here))


def _may_have(source: Path, function: ContractFunction) -> bool:
    path, name = source / function.source_path, function.qualified_name
    while name != (name := re.sub(r"<[^<>]*>|\([^()]*\)", "", name)):
        pass
    words = re.findall(r"[^\W\d]\w*", name)
    return path.is_file() and (not words or bool(re.search(
        rf"\b{re.escape(words[-1])}\b", path.read_text(encoding="utf-8", errors="replace"))))


def _git(checkout: Path, *arguments: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(["git", "-C", str(checkout), *arguments], capture_output=True, text=True, check=False)


def _missing_commits(required: Sequence[Mapping[str, Any]], target: str, checkout: Path, continues: bool) -> list[str]:
    """The fixes that this pipeline lacks. A fix that is still to come has no commit yet."""
    return [row["commit"] or row["still_missing"] for row in required
            if row.get("target", target) == target and (continues or not row.get("continued_only")) and (
                row["commit"] is None or _git(checkout, "merge-base", "--is-ancestor", row["commit"], "HEAD").returncode)]


def _by_repair(required: Sequence[Mapping[str, Any]], only: bool) -> list[Mapping[str, Any]]:
    """The fixes that only a repaired run needs, or the others. A restart avoids the former, so they refuse no run."""
    return [row for row in required if bool(row.get("repaired_only")) is only]


def _wrong_settings(config: Path, wanted: Mapping[str, str]) -> list[str]:
    """What this configuration file sets otherwise than the run needs. A profile cannot change these settings."""
    job = tomllib.loads(config.read_text(encoding="utf-8")).get("jobs", {}).get(MODEL_JOB, {})
    settings = job.get("settings", {})
    return [f"{config} sets {name} of {MODEL_JOB} to {settings.get(name)!r}, and the run needs {value!r}"
            for name, value in wanted.items() if settings.get(name) != value]


def _wrong_pin(image: Mapping[str, str], checkout: Path) -> list[str]:
    """Why the host pins of this checkout do not name the registered image."""
    try:
        pinned = load_host_pins(checkout).document["images"].get(image["name"])
    except ValueError as error:
        return [str(error)]
    return [] if pinned == f"sha256:{image['sha256']}" else [
        f"the host pins give {pinned or 'no image'} for {image['name']}, and sha256:{image['sha256']} is registered"]


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Name a pipeline run in the registry, before the run starts.")
    parser.add_argument("list_id")
    parser.add_argument("run_id")
    parser.add_argument("--snapshot", help="version of the source, if the list has several")
    parser.add_argument("--entries", type=Path, required=True, help="the entry list of this version")
    parser.add_argument("--source", type=Path, required=True, help="the source that the run reviews")
    parser.add_argument("--pipeline", type=Path, required=True, help="the checkout that the run uses")
    parser.add_argument("--target", default="", help="the target setting of the run")
    parser.add_argument("--contracts-dir", default="data/lean/components", help="the contracts_dir setting of the run")
    parser.add_argument("--config", type=Path, help="the configuration file of the run, if not that of the checkout")
    parser.add_argument("--continues", metavar="RUN_ID", help="the earlier run whose saved round this one continues")
    parser.add_argument("--repair", action="store_true", help="the run is named already and continues with a new commit")
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[3], help=argparse.SUPPRESS)
    args = parser.parse_args(argv)

    registry = json.loads((args.root / REGISTRY_PATH).read_bytes())
    [known] = [row for row in registry["rounds"] if row["list_id"] == args.list_id]
    snapshot, digest = args.snapshot or args.list_id, hashlib.sha256(args.entries.read_bytes()).hexdigest()
    if not any((row["list_id"], row["snapshot_id"], row["sha256"]) == (args.list_id, snapshot, digest)
               for row in registry["entry_lists"] if "replaced" not in row):
        parser.error(f"{args.entries} is not the entry list registered for {snapshot}")
    named = [row for row in known.setdefault("runs", []) if row["run_id"] == args.run_id]
    if len(named) != args.repair:
        parser.error(f"{args.run_id} is {'not named yet' if args.repair else 'named already'}")
    if args.repair and (named[0]["target"], named[0]["contracts_dir"]) != (args.target, args.contracts_dir):
        parser.error(f"{args.run_id} was named with other settings")

    listed = json.loads(args.entries.read_bytes())
    absent = sorted({row["source_path"] for row in listed["entries"] if not (args.source / row["source_path"]).is_file()})
    if absent:
        parser.error(f"{args.source} is not the source of this list: it has no {absent[0]}")
    folders = args.pipeline / args.contracts_dir, args.pipeline / LIBRARIES_DIR
    selection = select_contracts(folders[0], (args.target or known["target"],), folders[1], listed.get("git_sha"))
    for problem in selection.problems:
        print(f"note: {problem}")
    if not selection.readable:
        parser.error(f"{folders[0]} has no contract for {args.target or known['target']}")
    found = compare_entries(listed, selection.readable, args.source)
    refused = [f"the pipeline lacks {row}" for row in _missing_commits(
        _by_repair(registry["required_commits"], False), known["target"], args.pipeline,
        bool(named[0].get("continues") if args.repair else args.continues))]
    image = registry.get(OTHER_PROJECTS_IMAGE, {}).get(known["target"])
    refused += _wrong_settings(args.config or args.pipeline / "appsec-review.toml", {
        "target": args.target, "contracts_dir": args.contracts_dir,
        **({"other_projects_tool_id": image["tool_id"]} if image else {})})
    refused += _wrong_pin(image, args.pipeline) if image else []
    if _git(args.pipeline, "status", "--porcelain", "--untracked-files=no").stdout:
        refused.append(f"{args.pipeline} has changes that are not committed")
    refused += [f"{name} in {path} is not on the list" for path, name in found.added]
    refused += [f"{name} in {path} has another role in the contracts" for path, name in found.changed]
    if "contracts" in listed:  # Only a list that was copied from contracts has one for each function.
        refused += [f"{name} in {path} has no contract" for path, name in found.missing]
    else:
        print(f"note: {len(found.missing)} functions on the list have no contract")
    for path, name in found.unanswered:
        print(f"note: {name} in {path} is in several contracts and none answers for it")
    print(f"note: {found.not_here} functions of contracts for other commits are not in this source")
    if args.repair:
        for row in _missing_commits(_by_repair(registry["required_commits"], True), known["target"], args.pipeline, True):
            print(f"note: for a repaired run, the pipeline lacks {row}")
    if refused:
        print("\n".join(["REFUSED", *refused]))
        return 1

    commit = _git(args.pipeline, "rev-parse", "HEAD").stdout.strip()
    if args.repair:
        named[0].setdefault("repaired_commits", []).append(commit)
    else:
        named = [{"run_id": args.run_id, "snapshot_id": snapshot, "pipeline_commit": commit, "target": args.target,
                  "contracts_dir": args.contracts_dir, **({"continues": args.continues} if args.continues else {})}]
        known["runs"].extend(named)
    named[0].update(contracts_sha256=folder_identity(*folders), entries_sha256=digest)
    (args.root / REGISTRY_PATH).write_text(json.dumps(registry, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"named {args.run_id} for {snapshot} at {commit}")
    return 0
