"""Operator-side reads for the smoke benchmark. No target access or worker inputs."""
from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
from itertools import islice
import json
from pathlib import Path
import re
from typing import Any

from appsec_review.jobs.job_source_history_analysis.discovery import github_repository
from appsec_review.reporting.smoke_score import KEY_SCHEMA
from appsec_review.storage import canonical_json


class BenchmarkGap(ValueError):
    """The evidence cannot support this measurement."""


def require(condition: bool, reason: str) -> None:
    if not condition:
        raise BenchmarkGap(reason)


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def is_digest(value: Any) -> bool:
    return isinstance(value, str) and bool(re.fullmatch(r"[a-f0-9]{64}", value))


@dataclass
class Evidence:
    root: Path
    sources: dict[str, str] = field(default_factory=dict)
    target_snapshot: str | None = None

    def read(self, rel: str, *, pin: str | None = None, limit: int = 64 << 20) -> bytes:
        require(isinstance(rel, str) and "\\" not in rel
                and all(part not in ("", ".", "..") for part in rel.split("/")), "unsafe evidence path")
        path = self.root / rel
        require(path.resolve() == self.root.resolve() / rel and path.is_file(), f"missing or unsafe: {rel}")
        with path.open("rb") as stream:
            data = stream.read(limit + 1)
        require(len(data) <= limit, f"oversized: {rel}")
        digest = sha256(data)
        require(pin is None or pin == digest, f"hash mismatch: {rel}")
        self.sources[rel] = digest
        return data

    def doc(self, rel: str, **kwargs: Any) -> dict:
        value = json.loads(self.read(rel, **kwargs))
        require(isinstance(value, dict), f"not a JSON object: {rel}")
        return value

    def run_doc(self, rel: str, schema: str) -> dict:
        doc = self.doc(rel)
        require(doc.get("schema") == schema and doc.get("run_id") == self.root.name,
                f"foreign run or schema: {rel}")
        return doc


class Attempt:
    """Only records listed by the run's accepted, hash-pinned handoff or immutable instance may be read."""

    def __init__(self, evidence: Evidence, job: str):
        from appsec_review.jobs.artifacts import ARTIFACTS_BY_JOB
        from appsec_review.runtime.artifacts import completed_instances
        from appsec_review.storage import file_sha256

        self.evidence = evidence
        self.job = job
        self._immutable = False
        instances = completed_instances(evidence.root, job)
        if instances:
            self._immutable = True
            primary_inst, primary_dir, _ = next(
                ((i, d, s) for i, d, s in instances if i == "default"),
                instances[0],
            )
            root_resolved = evidence.root.resolve()
            primary_resolved = primary_dir.resolve()
            self.prefix = primary_resolved.relative_to(root_resolved).as_posix() + "/"
            dir_artifact_names = {
                a.name for a in ARTIFACTS_BY_JOB.get(job, ()) if a.kind == "dir"
            }
            self.pins = {}
            target: Any = None
            for _inst, inst_dir, _ in instances:
                inst_resolved = inst_dir.resolve()
                status_rel = (inst_resolved / "status.json").relative_to(root_resolved).as_posix()
                st = evidence.doc(status_rel)
                require(
                    st.get("schema") == "appsec-review/instance-status/1"
                    and st.get("job_id") == job
                    and st.get("run_id", evidence.root.name) == evidence.root.name
                    and str(st.get("terminal_status") or "").upper()
                    in ("SUCCEEDED", "COMPLETED_WITH_GAPS", "SKIPPED_NOT_APPLICABLE"),
                    "instance status identity or acceptance mismatch",
                )
                if is_digest(st.get("source_fingerprint")):
                    target = st["source_fingerprint"]
                for sub in sorted(inst_resolved.rglob("*")):
                    if not sub.is_file() or sub.is_symlink():
                        continue
                    rel_to_inst = sub.relative_to(inst_resolved).parts
                    if len(rel_to_inst) >= 2 and rel_to_inst[0] == "out" and rel_to_inst[1] in dir_artifact_names:
                        continue
                    rel = sub.relative_to(root_resolved).as_posix()
                    self.pins[rel] = file_sha256(sub)
            if not is_digest(target) and (evidence.root / "run.json").is_file():
                run_meta = evidence.doc("run.json")
                if run_meta.get("run_id", evidence.root.name) == evidence.root.name:
                    target = run_meta.get("source_fingerprint")
            require(is_digest(target) and evidence.target_snapshot in (None, target), "foreign handoff target snapshot")
            evidence.target_snapshot = target
            _ = primary_inst
            return

        base = f"data/jobs/{job}"
        latest = evidence.doc(f"{base}/latest.json")
        attempt = latest.get("attempt_id")
        require(isinstance(attempt, str) and bool(re.fullmatch(r"attempt_\d{4}", attempt)), "invalid attempt")
        self.prefix = f"{base}/attempts/{attempt}/"
        require(latest.get("handoff_path") == self.prefix + "handoff.json"
                and is_digest(latest.get("handoff_sha256")), "invalid accepted pointer")
        h = evidence.doc(latest["handoff_path"], pin=latest["handoff_sha256"])
        require((h.get("run_id"), h.get("job_id"), h.get("attempt_id"), h.get("status"))
                == (evidence.root.name, job, attempt, "ACCEPTED"), "handoff identity or acceptance mismatch")
        target = h.get("target_snapshot")
        require(is_digest(target) and evidence.target_snapshot in (None, target), "foreign handoff target snapshot")
        evidence.target_snapshot = target
        self.pins = {a["path"]: a["sha256"] for a in h["artifacts"]}
        require(len(self.pins) == len(h["artifacts"]), "duplicate artifact path")

    def _resolve_rel(self, name: str) -> str:
        rel = self.prefix + name
        if rel in self.pins or not self._immutable:
            return rel
        task_first = re.sub(r"^steps/([^/]+)/tasks/([^/]+)/", r"\2/\1/", name)
        if self.prefix + task_first in self.pins:
            return self.prefix + task_first
        step_first = re.sub(r"^steps/([^/]+)/tasks/([^/]+)/", r"\1/\2/", name)
        if self.prefix + step_first in self.pins:
            return self.prefix + step_first
        candidates = {name.lstrip("/"), task_first.lstrip("/"), step_first.lstrip("/")}
        suffix_matches = [
            p for p in sorted(self.pins)
            if any(p.endswith("/" + cand) for cand in candidates)
        ]
        if len(suffix_matches) == 1:
            return suffix_matches[0]
        base = Path(name).name
        base_matches = [p for p in sorted(self.pins) if p.endswith("/" + base)]
        if len(base_matches) == 1:
            return base_matches[0]
        return rel

    def read(self, name: str, pin: str | None = None) -> bytes:
        rel = self._resolve_rel(name)
        expected = self.pins.get(rel)
        require(is_digest(expected) and (pin is None or pin == expected), f"unbound artifact: {name}")
        return self.evidence.read(rel, pin=expected)

    def doc(self, name: str, pin: str | None = None) -> dict:
        value = json.loads(self.read(name, pin))
        require(isinstance(value, dict), f"invalid artifact: {name}")
        return value


def repository(raw: Any) -> str | None:
    if not isinstance(raw, str):
        return None
    url = f"https://github.com/{raw}" if re.fullmatch(r"[\w.-]+/[\w.-]+", raw, re.ASCII) else raw
    slug = github_repository(url, "https://api.github.com")
    return slug.lower() if slug else None


def binding(evidence: Evidence) -> tuple[str, str]:
    attempt = Attempt(evidence, "job_source_history_analysis")
    names = [p.removeprefix(attempt.prefix) for p in attempt.pins if p.endswith("/binding.json")]
    require(len(names) == 1, "no unique source history binding")
    doc = attempt.doc(names[0])
    source = doc.get("source")
    require(isinstance(source, dict), "missing bound source descriptor")
    repo, commit = repository(source.get("github_repository")), doc.get("snapshot_commit")
    require(doc.get("schema") == "appsec-review/source-history-binding/1" and doc.get("binding") == "exact"
            and source.get("source_count") == 1 and source.get("root") == "." and bool(repo)
            and isinstance(commit, str) and bool(re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", commit)),
            "no exact single-repository source identity")
    assert repo is not None
    return repo, commit


@dataclass(frozen=True)
class Admission:
    repository: str
    revision: str
    target_snapshot: str
    key_path: Path
    key_sha256: str
    canonical_key_sha256: str
    sources: dict[str, str]


def guide_keys(guide: Path):
    """Enumerate operator-owned keys. Only identities and digests leave the scorer/host."""
    keys = Evidence(guide)
    paths = list(islice(guide.glob("*/answer-key.json"), 65))
    require(len(paths) <= 64, "operator smoke guide exceeds key search bound")
    for path in sorted([guide / "answer-key.json", *paths]):
        if not path.exists():
            continue
        rel = path.relative_to(guide).as_posix()
        doc = keys.doc(rel)
        repo, revision = repository(doc.get("repository")), doc.get("commit")
        if (doc.get("schema") == KEY_SCHEMA and isinstance(doc.get("planted"), list) and repo
                and isinstance(revision, str) and re.fullmatch(r"[a-f0-9]{40}|[a-f0-9]{64}", revision)):
            # smoke-score hashes compact JSON without a newline; effectiveness hashes the file bytes.
            yield repo, revision, path, keys.sources[rel], sha256(canonical_json(doc).removesuffix(b"\n"))


def admit(run: Path, guide: Path) -> Admission:
    require(guide.is_dir(), "operator smoke guide unavailable")
    evidence = Evidence(run)
    repo, revision = binding(evidence)
    Attempt(evidence, "job_final_publication_gate")
    matches = [(p, raw, canon) for r, rev, p, raw, canon in guide_keys(guide) if (r, rev) == (repo, revision)]
    require(len(matches) == 1, "no unique operator key matching full repository and revision")
    assert evidence.target_snapshot is not None
    return Admission(repo, revision, evidence.target_snapshot, *matches[0], evidence.sources)


def case_claims(items: list[dict], klass: str) -> list[set[str]]:
    return [{claim["claim_id"] for claim in item["claims"]} for item in items if item["class"] == klass]


def proposal_counts(items: list[dict], merge: dict, packages: dict) -> dict:
    lanes = {p["package_id"]: p["lane"] for p in packages["packages"]}
    origins = {cid: {lanes[p] for p in pids} for cid, pids in merge["proposal_packages"].items()}
    for cid, counts in merge["duplicate_proposals"].items():
        origins[cid].update(lane for lane, count in counts.items() if count)
    result = {}
    for klass, label in (("true_positive_code", "code"), ("false_positive", "traps")):
        cases = case_claims(items, klass)
        require(all(origins.get(c) and origins[c] <= {"hunt", "lead"} for case in cases for c in case),
                "missing original proposal lane")
        for lane in ("hunt", "lead"):
            result[f"{lane}_{label}"] = [sum(any(lane in origins[c] for c in case) for case in cases), len(cases)]
    return result


def blue_counts(items: list[dict], attempt: Attempt) -> dict:
    cells, relations = {}, {}
    for lane in ("hunt", "lead"):
        for line in attempt.read(f"steps/{lane}_review/tasks/teams/ledger.jsonl").splitlines():
            event = json.loads(line)
            if event["kind"] == "cell_terminal":
                cell = event["body"]["cell"]
                cells[cell["cell_id"]] = cell
            elif event["kind"] == "relation_added":
                rel = event["body"]["relation"]
                relations[rel["relation_id"]] = rel
    decisions = {d["claim_id"]: d for d in
                 attempt.doc("steps/adjudicate/tasks/apply_policy/adjudications.json")["adjudications"]}
    positives = set().union(*case_claims(items, "true_positive_code"))
    traps = set().union(*case_claims(items, "false_positive"))
    ambiguous = positives & traps
    result: dict[str, Any] = {"ambiguous_claims_excluded": len(ambiguous)}
    for group, claims in (("false", traps - ambiguous), ("true", positives - ambiguous)):
        exposed, challenged, decisive, incomplete = set(), set(), set(), set()
        for c in cells.values():
            cid = c["claim_id"]
            if c["role"] != "blue_team_refuter" or cid not in claims:
                continue
            exposed.add(cid)
            if group == "false":
                if c["status"] != "succeeded":
                    incomplete.add(cid)
                    continue
                receipt = attempt.doc(f"cells/{c['cell_id']}/attempt-{c['attempts']}.json", c["receipt_sha256"])
                require(receipt["cell_id"] == c["cell_id"] and receipt["status"] == "succeeded"
                        and is_digest(c["receipt_sha256"]), "blue receipt identity mismatch")
                if receipt["result"]["disposition"] == "contradicts":
                    challenged.add(cid)
        for cid in exposed:
            d = decisions[cid]
            if d["state"] == "refuted":
                counted = set(d["counted_relation_ids"])
                contradicting = {r for p in d["predicates"] if p["required"] for r in p["contradicting"]}
                producers = (cells[relations[r]["producing_cell_id"]] for r in counted & contradicting)
                if any(cell["role"] == "blue_team_refuter" and cell["claim_id"] == cid for cell in producers):
                    decisive.add(cid)
        result[f"{group}_refuted"] = [len(decisive), len(exposed)]
        if group == "false":
            result["false_challenged"] = None if incomplete - challenged else [len(challenged), len(exposed)]
    return result
