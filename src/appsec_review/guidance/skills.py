"""Runtime skills: bounded guidance that configured jobs send to model workers.

Runtime skills live only under ``pipeline/skills/<name>/SKILL.md``, are registered in
``pipeline/guidance/registry.json`` under ``runtime_skills`` with the jobs allowed to load them, and
declare ``audience: runtime-worker``. Repository-development skills live under ``.claude/skills/``
with ``audience: repository-agent`` and are never readable through this module, so development
procedures cannot reach a job's prompt. ``.agents/skills/`` holds only one pointer skill that sends
other coding agents to ``.claude/skills/``.
"""
from __future__ import annotations

from collections import OrderedDict
from dataclasses import dataclass
import hashlib
import os
from pathlib import Path, PurePosixPath
import re
import threading
import time
from typing import Any, Mapping

from appsec_review.application_paths import application_root

from .fragments import GuidanceError

RUNTIME_SKILLS_DIRECTORY = "pipeline/skills"
DEVELOPMENT_SKILLS_DIRECTORY = ".claude/skills"  # canonical development skills
# Entry point read by Codex, Gemini CLI, Copilot and Cursor; it only redirects to the canonical set.
DEVELOPMENT_POINTER_DIRECTORY = ".agents/skills"
DEVELOPMENT_POINTER_SKILL = "repository-development-skills"
RUNTIME_AUDIENCE = "runtime-worker"
DEVELOPMENT_AUDIENCE = "repository-agent"
_NAME = re.compile(r"^[a-z][a-z0-9-]{0,63}$")
_FRONT_MATTER = re.compile(r"\A---\n(?P<body>.*?)\n---\n", re.S)
_PACKAGE_REPOSITORY = application_root("pipeline/guidance/registry.json")


@dataclass(frozen=True, slots=True)
class RuntimeSkill:
    name: str
    text: str
    sha256: str
    path: str  # repository-relative POSIX path, always under pipeline/skills

    @property
    def body(self) -> str:
        return self.text.split("---\n", 2)[-1]


def front_matter(text: str) -> dict[str, str]:
    """Closed Agent Skills front matter: ``name``, ``description`` and ``metadata.audience``.

    ``audience`` sits under the standard ``metadata`` map so tools that implement the shared Agent
    Skills format (Claude Code, Codex, Gemini CLI, Copilot) accept the file unchanged.
    """
    match = _FRONT_MATTER.match(text)
    if match is None:
        raise GuidanceError("skill front matter is missing")
    values: dict[str, str] = {}
    lines = match.group("body").splitlines()
    index = 0
    while index < len(lines):
        line = lines[index]
        key, separator, value = line.partition(":")
        if line.startswith(" ") or not separator or not key.strip() or key in values:
            raise GuidanceError(f"skill front matter line is invalid: {line[:80]!r}")
        if key == "metadata" and not value.strip():
            nested = []
            while index + 1 < len(lines) and lines[index + 1].startswith("  "):
                index += 1
                nested.append(lines[index])
            if len(nested) != 1 or not nested[0].startswith("  audience:"):
                raise GuidanceError("skill metadata must contain exactly audience")
            values["audience"] = nested[0].partition(":")[2].strip()
            values["metadata"] = ""
        else:
            values[key] = value.strip()
        index += 1
    values.pop("metadata", None)
    if set(values) != {"name", "description", "audience"} or not all(values.values()):
        raise GuidanceError("skill front matter must contain exactly name, description, and metadata.audience")
    return values


def runtime_skill_records(registry: Mapping[str, Any]) -> dict[str, dict[str, Any]]:
    records = registry.get("runtime_skills")
    if not isinstance(records, Mapping):
        raise GuidanceError("guidance registry has no runtime_skills table")
    result: dict[str, dict[str, Any]] = {}
    for name, record in records.items():
        if not _NAME.match(str(name)) or not isinstance(record, Mapping) or set(record) != {"path", "jobs"}:
            raise GuidanceError(f"runtime skill record is invalid: {name}")
        path = PurePosixPath(str(record["path"]))
        if path != PurePosixPath(RUNTIME_SKILLS_DIRECTORY, str(name), "SKILL.md"):
            raise GuidanceError(f"runtime skill {name} must live at {RUNTIME_SKILLS_DIRECTORY}/{name}/SKILL.md")
        jobs = record["jobs"]
        if not isinstance(jobs, list) or not jobs or not all(isinstance(job, str) for job in jobs):
            raise GuidanceError(f"runtime skill {name} must name the jobs allowed to load it")
        result[str(name)] = {"path": path.as_posix(), "jobs": tuple(jobs)}
    return result


REVIEW_QUERY_SKILL = "evidence-and-graph-querying"
REVIEW_QUERY_DATASETS = frozenset({"alternate_cpg", "cfg", "code_graph", "codeql_databases",
                                   "codeql_observations", "syntax"})
_QUERY_REVIEWERS = frozenset({"adjudication_judge", "blue_team_refuter", "independent_verifier"})


def review_query_policy(registry: Mapping[str, Any]) -> Mapping[str, Any]:
    """Closed selection policy for the existing review attachment, not another skill/job allowlist."""
    table = registry.get("review_procedure_selection")
    if not isinstance(table, Mapping) or set(table) != {REVIEW_QUERY_SKILL}:
        raise GuidanceError("invalid review_procedure_selection: expected the existing querying procedure")
    rule = table[REVIEW_QUERY_SKILL]
    if not isinstance(rule, Mapping) or set(rule) != {"roles", "any_dataset"}:
        raise GuidanceError("invalid review procedure selection fields")
    for key, allowed in (("roles", _QUERY_REVIEWERS), ("any_dataset", REVIEW_QUERY_DATASETS)):
        values = rule[key]
        if (not isinstance(values, list) or not values or not all(isinstance(v, str) and v in allowed for v in values)
                or len(set(values)) != len(values)):
            raise GuidanceError(f"invalid review procedure selection {key}")
    record = runtime_skill_records(registry).get(REVIEW_QUERY_SKILL)
    if record is None:
        raise GuidanceError(f"runtime skill is not registered: {REVIEW_QUERY_SKILL}")
    if "job_inference_security_review" not in record["jobs"]:
        raise GuidanceError(f"runtime skill {REVIEW_QUERY_SKILL} is not allowed for job_inference_security_review")
    return rule


def select_querying_attachment(registry: Mapping[str, Any], role: str, sources: tuple[str, ...]) -> dict[str, list[str]]:
    rule = review_query_policy(registry)
    matched = sorted(set(sources).intersection(rule["any_dataset"]))
    return {REVIEW_QUERY_SKILL: matched} if matched and role in rule["roles"] else {}


def _resolve(root: Path, relative: str) -> Path | None:
    base = (root / RUNTIME_SKILLS_DIRECTORY).resolve()
    candidate = root / relative
    if not candidate.is_file():
        return None
    if candidate.is_symlink() or any(parent.is_symlink() for parent in candidate.parents if base in parent.parents
                                     or parent == base):
        raise GuidanceError(f"runtime skill path must not be a symbolic link: {relative}")
    resolved = candidate.resolve()
    if base not in resolved.parents:
        raise GuidanceError(f"runtime skill escapes {RUNTIME_SKILLS_DIRECTORY}: {relative}")
    return resolved


_SKILL_CACHE_MAX_ENTRIES = 256
_SKILL_RACY_WINDOW_NS = 100_000_000
_SKILL_CACHE_LOCK = threading.RLock()
_SkillStamp = tuple[str, int, int, int, int, int]


@dataclass(slots=True)
class _CachedRuntimeSkill:
    content_sha256: str
    racy: bool
    skill: RuntimeSkill


_SKILL_CACHE: OrderedDict[tuple[_SkillStamp, str, str], _CachedRuntimeSkill] = OrderedDict()


def _skill_stat_stamp(path: Path) -> _SkillStamp:
    st = path.stat()
    return (os.path.realpath(path), st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)


def _load_validated_skill(path: Path, name: str, rel_path: str) -> RuntimeSkill:
    stamp = _skill_stat_stamp(path)
    cache_key = (stamp, name, rel_path)
    with _SKILL_CACHE_LOCK:
        entry = _SKILL_CACHE.get(cache_key)
        if entry is not None and not entry.racy:
            _SKILL_CACHE.move_to_end(cache_key)
            return entry.skill

    text = path.read_text(encoding="utf-8")
    digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
    stamp_after = _skill_stat_stamp(path)
    is_racy = (time.time_ns() - max(stamp_after[4], stamp_after[5])) < _SKILL_RACY_WINDOW_NS
    cache_key_after = (stamp_after, name, rel_path)

    with _SKILL_CACHE_LOCK:
        entry = _SKILL_CACHE.get(cache_key_after)
        if entry is not None and entry.content_sha256 == digest:
            if not is_racy:
                entry.racy = False
            _SKILL_CACHE.move_to_end(cache_key_after)
            return entry.skill

    values = front_matter(text)
    if values["name"] != name or values["audience"] != RUNTIME_AUDIENCE:
        raise GuidanceError(f"runtime skill {name} must declare name {name} and audience {RUNTIME_AUDIENCE}")
    skill = RuntimeSkill(name, text, digest, rel_path)
    if stamp_after == stamp:
        with _SKILL_CACHE_LOCK:
            _SKILL_CACHE[cache_key_after] = _CachedRuntimeSkill(digest, is_racy, skill)
            _SKILL_CACHE.move_to_end(cache_key_after)
            while len(_SKILL_CACHE) > _SKILL_CACHE_MAX_ENTRIES:
                _SKILL_CACHE.popitem(last=False)
    return skill


def load_runtime_skill(repository_root: Path, name: str, *, job_id: str,
                       fallback_to_package: bool = True) -> RuntimeSkill:
    """Load one registered runtime skill for ``job_id``; development skills are unreachable."""
    from .compose import load_registry

    roots = [Path(repository_root)]
    if fallback_to_package and Path(repository_root).resolve() != _PACKAGE_REPOSITORY:
        roots.append(_PACKAGE_REPOSITORY)
    for root in roots:
        if not (root / "pipeline" / "guidance" / "registry.json").is_file():
            continue
        records = runtime_skill_records(load_registry(root))
        record = records.get(name)
        if record is None:
            raise GuidanceError(f"runtime skill is not registered: {name}")
        if job_id not in record["jobs"]:
            raise GuidanceError(f"runtime skill {name} is not allowed for {job_id}")
        path = _resolve(root, record["path"])
        if path is None:
            continue
        return _load_validated_skill(path, name, record["path"])
    raise GuidanceError(f"runtime skill file is unavailable: {name}")


def select_review_procedures(*, role: str, task: str, binary_evidence: bool = False,
                             persona: str | None = None, input_routes: bool = False) -> tuple[str, ...]:
    """Select bounded procedures from trusted dispatch IDs, never from target text.

    ``binary_evidence`` comes from the accepted retrieval manifest (a ``binary`` shard holds a
    configured binary), never from the model, and adds the binary-derived evidence procedure.
    ``input_routes`` says that the cell is granted the lookup for routes of outside input.
    """
    evidence = (("binary-evidence",) if binary_evidence else ()) + (("outside-input-routes",) if input_routes else ())
    if role in {"club_team_lead", "club_outside_in_reviewer", "club_inside_out_reviewer"}:
        return ("independent-club-workflow",) + evidence
    if role == "club_blue_challenger":
        return ("independent-club-workflow", "effective-control-verification") + evidence
    stateful = ("stateful-invariant-analysis",) if (
        persona in {"business_logic_abuse", "authentication_session", "filesystem_resources"}
        and (role, task) in {
            ("hypothesis_hunter", "entry_down"), ("hypothesis_hunter", "control_gap"),
            ("red_team_analyst", "lead_red_preconditions"),
            ("blue_team_refuter", "blue_control"), ("independent_verifier", "blind_verifier"),
        }
    ) else ()
    selected = stateful + evidence
    if role in {"hypothesis_hunter", "red_team_analyst"}:
        return (("generative-investigation", "effective-control-verification") if task == "control_gap"
                else ("generative-investigation",)) + selected
    return {
        "blue_team_refuter": ("effective-control-verification",),
        "independent_verifier": ("predicate-verification",),
        "adjudication_judge": ("conflict-resolution",),
    }.get(role, ()) + selected
