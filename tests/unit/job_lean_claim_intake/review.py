"""A made-up target on disk, and reviews of it from which the claim intake job makes a claim set."""
from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field, replace
from hashlib import sha256
import json
from pathlib import Path
import re
import tomllib
from typing import Any

from appsec_review.config import VettingSettings, load_config
from appsec_review.jobs.artifacts import (
    CLAIM_LEDGER,
    HISTORY_DOCUMENTS,
    ISSUE_GATE,
    LEAN_CLAIM_INTAKE,
    LEAN_CLAIM_SET,
    LEAN_GENERATED_SOURCES,
    LEAN_SNAPSHOT_INVENTORY,
    REVIEW_INDEX_MANIFEST,
    REVIEW_INTAKE,
    SCORES_AND_FINDINGS,
)
from appsec_review.jobs.cataloging import source_fingerprint
from appsec_review.jobs.job_lean_claim_intake import JOB_ID, build_job
from appsec_review.lean.determination import vocabulary as V
from appsec_review.lean.determination.acceptance import undecided
from appsec_review.lean.determination.bundle import INDEX_NAME, RoundBundle, save_bundle
from appsec_review.lean.determination.claims import Claim, ClaimSet
from appsec_review.lean.determination.identity import SnapshotRef, lines_sha256
from appsec_review.lean.determination.inventory import FunctionFingerprint
from appsec_review.lean.determination.run_record import save_run
from appsec_review.review.issue_stream import IssueGateWriter, IssueRecord, merge_records
from appsec_review.runtime import Artifact, Job, JobContext, JobRunner, TargetAccess
from appsec_review.runtime.artifacts import current_link_path
from appsec_review.runtime.resume import ResumePlanner
from tests.capture_fakes import build_capture_toml
from tests.issue_stream_support import review_documents
from tests.unit.lean_determination.examples import PATH, Target, finished, function
from tests.unit.lean_determination.runs import Run

COMMIT = "c" * 40
REPOSITORY = Path(__file__).resolve().parents[3]


def code(name: str, *statements: str) -> str:
    """A function of ten lines, whose statements start on its third."""
    lines = [f"int {name}(const unsigned char *p, int n)", "{", *(f"    {row}" for row in statements)]
    return "\n".join([*lines, *["    n++;"] * (9 - len(lines)), "}"]) + "\n"


READ, PARSE, SERVE = (code("read_u16", "return p[0] | p[1] << 8;"), code("parse", "return read_u16(p, n);"),
                      code("serve", "return parse(p, n);"))
SOURCE = READ + PARSE + SERVE


def compiled(text: str) -> tuple[FunctionFingerprint, ...]:
    """What a compiler would see: every function outside ``#if 0``."""
    rows, skipped, lines = [], False, text.splitlines()
    for number, line in enumerate(lines, 1):
        skipped = line == "#if 0" or (skipped and line != "#endif")
        opened = re.match(r"int (\w+)\(", line)
        if opened and not skipped:
            end = number + lines[number - 1:].index("}")
            body = "\n".join(lines[number - 1:end])
            digest = lines_sha256(text.encode(), number, end)
            rows.append(function(opened[1], number, body, tuple(sorted(set(re.findall(r"(\w+)\(p, n\)", body)))),
                                 end_line=end, source_text_sha256=digest))
    return tuple(rows)


@dataclass(frozen=True)
class Checkout(Target):
    """One state of the target. Its identity is measured from its files, as a review does."""

    root: Path = Path()
    commit: str | None = COMMIT

    @property
    def snapshot(self) -> SnapshotRef:
        digest = source_fingerprint(self.root)
        return SnapshotRef("demo", f"tree-{digest[:16]}", "sha256-bounded-tree-v1", digest, self.commit)


def acquired(target: Checkout) -> dict[str, Any]:
    return {"schema": "appsec-review/target-acquisition/1", "tree_matches": True,
            "identity": {"kind": "git", "commit": target.commit}}


def toml(value: object) -> str:
    if isinstance(value, Mapping):
        return "{ " + ", ".join(f"{json.dumps(name)} = {toml(row)}" for name, row in value.items()) + " }"
    if isinstance(value, list | tuple):
        return "[" + ", ".join(toml(row) for row in value) + "]"
    return json.dumps(value)


@dataclass(frozen=True)
class Intake:
    run_id: str
    status: Mapping[str, Any]
    claims: ClaimSet
    document: Mapping[str, Any]
    published: str
    gaps: tuple[str, ...]

    @property
    def origins(self) -> dict[str, str]:
        return {row["claim_id"]: row["origin"] for row in self.document["claims"]}

    def row(self, claim_id: str) -> Mapping[str, Any]:
        return next(row for row in self.document["claims"] if row["claim_id"] == claim_id)

    def claim(self, claim_id: str) -> Claim:
        return next(row for row in self.claims.claims if row.claim_id == claim_id)


@dataclass
class Review:
    """A repository that holds the supplied files and rounds, and the runs made in it."""

    root: Path
    count: int = 0
    history: list[dict[str, Any]] = field(default_factory=list)

    def checkout(self, text: str = SOURCE, *, commit: str | None = COMMIT, others: Mapping[str, str] = {},
                 **changes: Any) -> Checkout:
        self.count += 1
        root = self.root / f"targets/state-{self.count}/demo"
        for path, content in {PATH: text, **others}.items():
            (root / path).parent.mkdir(parents=True, exist_ok=True)
            (root / path).write_text(content, encoding="utf-8", newline="\n")
        return Checkout(f"state-{self.count}", compiled(text), root=root, commit=commit, **changes)

    def supply(self, name: str, content: object) -> dict[str, str]:
        """A file in the repository, as the settings name it."""
        raw = content if isinstance(content, bytes) else json.dumps(content).encode()
        (self.root / name).write_bytes(raw)
        return {"path": name, "sha256": sha256(raw).hexdigest()}

    def save(self, bundle: RoundBundle) -> dict[str, str]:
        folder = self.root / f"rounds/{bundle.record.round_id}"
        folder.parent.mkdir(exist_ok=True)
        save_bundle(folder, bundle)
        return {"contract_id": bundle.contract.contract_id, "path": str(folder.relative_to(self.root)),
                "sha256": sha256((folder / INDEX_NAME).read_bytes()).hexdigest()}

    def save_run(self, run: Run) -> tuple[list[dict[str, str]], dict[str, str]]:
        """Save a run with its rounds, and return the settings with which the next run continues from it."""
        folder = self.root / f"rounds/{run.saved.record.run_id}"
        folder.parent.mkdir(exist_ok=True)
        ref = save_run(folder, run.saved, run.bundles)
        return [self.save(row) for row in run.bundles], {
            "path": str(folder.relative_to(self.root)), "sha256": ref.sha256}

    def republish(self, found: Intake, artifact: Artifact, name: str, content: bytes) -> None:
        """Publish an input of the job once more in the same run, after its claims were made."""
        JobRunner(load_config(self.root / "appsec-review.toml")).run(
            producer(artifact.job, [(artifact, name, content)]), run_id=found.run_id)

    def out_of_date(self, found: Intake, target: Checkout) -> tuple[str, ...]:
        """Why the run would make its claims again instead of reusing them."""
        config = load_config(self.root / "appsec-review.toml")
        planner = ResumePlanner(config, config.runtime.runs_dir / found.run_id, [build_job()],
                                source_fingerprint=target.snapshot.content_sha256 or "", target_root=target.root)
        return planner.accepted(build_job())[0]

    def decide(self, target: Checkout, claims: Sequence[Claim]) -> dict[str, str]:
        """Save a round in which none of the claims could be decided."""
        return self.save(undecided_round(target, claims))

    def run(self, target: Checkout, *, inventories: Sequence[Mapping[str, Any]] | None = None,
            record: Mapping[str, Any] | None = None, ledger: Sequence[Mapping[str, Any]] = (),
            rounds: Sequence[Mapping[str, str]] = (), before: Any = None,
            previous_run: Mapping[str, str] | None = None, review_index: bool = True,
            build_wrote: Mapping[str, str] = {}, gate: Sequence[IssueRecord] = (), **settings: Any) -> Intake:
        """``build_wrote`` has the published text of generated files, ``gate`` the ledger's rows in the issue gate."""
        intake = {"schema": REVIEW_INTAKE.schema, "fingerprint": {
            "algorithm": target.snapshot.content_algorithm, "sha256": target.snapshot.content_sha256,
            "acquisition": acquired(target) if record is None else record}}
        inputs: list[tuple[Artifact, str, bytes]] = [
            *([(REVIEW_INDEX_MANIFEST, "retrieval-manifest.json", b"{}")] if review_index else []),
            (REVIEW_INTAKE, "review-intake.json", json.dumps(intake).encode())]
        for index, row in enumerate([published(target)] if inventories is None else inventories):
            inputs.append((LEAN_SNAPSHOT_INVENTORY, f"part-{index}/snapshot-inventory.json", json.dumps(row).encode()))
        inputs += [(LEAN_GENERATED_SOURCES, f"part-0/{path}", text.encode()) for path, text in build_wrote.items()]
        for index, row in enumerate(self.history):
            inputs.append((HISTORY_DOCUMENTS, f"binding-{index}.json", json.dumps(row).encode()))
        if ledger:
            inputs.append((CLAIM_LEDGER, "claim-ledger.jsonl", b"".join(json.dumps(row).encode() + b"\n"
                                                                       for row in ledger)))
            for path, document in review_documents(ledger).items():
                artifact = CLAIM_LEDGER if path.startswith(CLAIM_LEDGER.name) else SCORES_AND_FINDINGS
                inputs.append((artifact, Path(path).name, json.dumps(document).encode()))
        if gate:
            for record in gate:
                IssueGateWriter(self.root / "gate", record.lane).add(record)
            merge_records(self.root / "gate", self.root / "gate/out", vetting=VettingSettings())
            inputs += [(ISSUE_GATE, path.name, path.read_bytes()) for path in sorted((self.root / "gate/out").iterdir())]
        by_job: dict[str, list[tuple[Artifact, str, bytes]]] = {}
        for row in inputs:
            by_job.setdefault(row[0].job, []).append(row)
        own = {"enabled": True, "run_findings": bool(ledger), "run_states": [], "lists": [], "sarif": [], **settings}
        shared = {"enabled": True, "target": "demo", "previous_rounds": list(rounds),
                  **({"previous_run": previous_run} if previous_run else {})}
        settings_of = {JOB_ID: own, "job_lean_model_generation": shared}
        if ledger:
            settings_of[CLAIM_LEDGER.job] = tomllib.loads((REPOSITORY / "appsec-review.toml").read_text("utf-8"))[
                "jobs"][CLAIM_LEDGER.job]["settings"]
        lines = ["[runtime]", 'runs_dir = "runs"', 'data_dir = "data"']
        for job_id in sorted({*by_job, REVIEW_INDEX_MANIFEST.job, JOB_ID, "job_lean_model_generation"}):
            values = settings_of.get(job_id, {"enabled": True})
            lines += [f"[jobs.{job_id}]", f'name = "{job_id.removeprefix("job_")}"', f"[jobs.{job_id}.settings]",
                      *(f"{name} = {toml(value)}" for name, value in values.items())]
        lines += [f"[jobs.{JOB_ID}.steps.collect]", "workers = 1", f"[jobs.{JOB_ID}.steps.collect.tasks.claims]", ""]
        config = self.root / "appsec-review.toml"
        config.write_text("\n".join(lines) + build_capture_toml(), encoding="utf-8")
        loaded = load_config(config)
        runner, run_id = JobRunner(loaded), None
        for job_id, rows in by_job.items():
            run_id = runner.run(producer(job_id, rows), run_id=run_id)["run_id"]
        if before is not None:
            before()
        outcome = runner.run(build_job(), run_id=run_id, target_root=target.root,
                             source_fingerprint=target.snapshot.content_sha256 or "")
        current = current_link_path(loaded.runtime.runs_dir / outcome["run_id"], JOB_ID)
        files = {row.name: (current / "out" / row.name / row.pattern).read_text("utf-8")
                 for row in (LEAN_CLAIM_SET, LEAN_CLAIM_INTAKE)}
        gaps = current / "gaps.jsonl"
        return Intake(outcome["run_id"], outcome["status"], ClaimSet.from_mapping(json.loads(files[LEAN_CLAIM_SET.name])),
                      json.loads(files[LEAN_CLAIM_INTAKE.name]), "".join(files.values()),
                      tuple(json.loads(row)["reason"] for row in gaps.read_text("utf-8").splitlines())
                      if gaps.exists() else ())


def producer(job_id: str, rows: Sequence[tuple[Artifact, str, bytes]]) -> Job:
    """A job that publishes the given files."""
    def publish(context: JobContext) -> dict[str, Any]:
        for artifact, name, content in rows:
            context.write_bytes(artifact, name, content)
        return {"terminal_status": "SUCCEEDED"}

    return Job(job_id, job_id.removeprefix("job_"), publish, target_access=TargetAccess.NONE,
               produces=tuple(dict.fromkeys(row[0] for row in rows)))


def undecided_round(target: Checkout, claims: Sequence[Claim]) -> RoundBundle:
    results = tuple(undecided(row, V.UndecidedReason.TOOL_FAILURE, "The prover stopped.") for row in claims)
    return finished(target, tuple(claims), (), results)


def published(target: Checkout, **changes: Any) -> dict[str, Any]:
    """The inventory as the model job writes it: it names the commit and no digest of the tree."""
    inventory = target.graph.inventory
    named = replace(inventory.snapshot, snapshot_id=target.commit or "no-commit", content_algorithm=None,
                    content_sha256=None) if target.commit else inventory.snapshot
    return replace(inventory, snapshot=named, **changes).to_dict()


def finding(finding_id: str = "V-1", line: int = 13, function_name: str = "parse", **changes: Any) -> dict[str, Any]:
    """An entry of a vulnerability list, about the third line of ``parse`` unless it says otherwise."""
    return {"finding_id": finding_id, "snapshot_id": "reviewed", "title": "Read past the end of the packet",
            "statement": "parse reads two bytes of a one-byte packet.", "cwe": "CWE-125", "property_class": None,
            "locations": [{"path": PATH, "start_line": line, "end_line": None, "start_column": None,
                           "function": function_name, "line_sha256": None}],
            "history": None, **changes}


def listed(*findings: Mapping[str, Any], commit: str = COMMIT, **changes: Any) -> dict[str, Any]:
    return {"schema": "appsec-review/lean-vulnerability-list/1", "list_id": "supplied",
            "source_kind": "vulnerability_list", "target": "demo",
            "snapshots": [{"target": "demo", "snapshot_id": "reviewed", "content_algorithm": None,
                           "content_sha256": None, "git_sha": commit}],
            "findings": list(findings), **changes}


def scan(*lines: int, commit: str | None = COMMIT) -> dict[str, Any]:
    """A SARIF file with an alert on each line."""
    return {"version": "2.1.0", "runs": [{
        "tool": {"driver": {"name": "CodeQL", "rules": [{"id": "cpp/overrun-write"}]}},
        **({"versionControlProvenance": [{"repositoryUri": "https://example.test/demo", "revisionId": commit}]}
           if commit else {}),
        "results": [{"ruleId": "cpp/overrun-write", "message": {"text": f"Line {line} may overrun."},
                     "locations": [{"physicalLocation": {"artifactLocation": {"uri": PATH},
                                                         "region": {"startLine": line}}}]} for line in lines]}]}
