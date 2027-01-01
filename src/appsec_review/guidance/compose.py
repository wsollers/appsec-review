"""Shared guidance registry, hash-pinned bundle assembly, and run pinning.

Assembly order (design "Guidance assembly"): governing rules, one role record, one persona record
(role-selected sections plus generated coverage), one stack profile, one task prompt, selected
runtime procedures, and a generated capability/budget receipt carried as structured metadata. Every section is hash-pinned
and the canonical bundle hash names its run directory. Conflicts fail assembly; ordering never
resolves authority.
"""

from __future__ import annotations

from collections import OrderedDict
import copy
from dataclasses import dataclass, replace
import hashlib
import json
import os
import re
import threading
import time
from collections.abc import Callable, Mapping
from pathlib import Path, PurePosixPath
from typing import Any, TypeVar

from appsec_review.jobs.job_security_tagging.crosswalk import Crosswalk
from appsec_review.jobs.job_security_tagging.taxonomy import Vocabulary
from appsec_review.review.models import ClaimState, IntegrityError, RelationKind, Role
from appsec_review.storage import atomic_bytes, atomic_json, canonical_json

from .coverage import expand_coverage
from .fragments import (
    TOOL_CATALOG, Fragment, GuidanceError, TaskPrompt, load_tool_names, parse_fragment, parse_role_text,
    parse_task, policy_keys, text_sha256, validate_procedure_text,
)
from .routing import GENERALIST, STACK_IDS
from .skills import load_runtime_skill, review_query_policy, select_review_procedures


REGISTRY_SCHEMA = "appsec-review/guidance-registry/1"
BUNDLE_SCHEMA = "appsec-review/guidance-bundle/3"
LEGACY_BUNDLE_SCHEMA = "appsec-review/guidance-bundle/2"
SELECTED_BUNDLE_SCHEMA = "appsec-review/guidance-bundle/4"
WORKBENCH_BUNDLE_SCHEMA = "appsec-review/guidance-bundle/1"
TRIAGE_BUNDLE_SCHEMA = "appsec-review/guidance-bundle-triage/1"
REGISTRY_PATH = Path("pipeline") / "guidance" / "registry.json"
GOVERNING_PATH = Path("pipeline") / "prompt-fragments" / "governing-rules.md"
REVIEW_JOB = "inference-security-review"
LEGACY_SECTION_ORDER = ("governing_rules", "role", "persona", "stack", "task", "receipt")
SECTION_ORDER = ("governing_rules", "role", "persona", "stack", "task", "procedures", "receipt")
LENSES = ("generative", "skeptical")
PERSONA_VIEWS = {
    "generative": ("Viewpoint", "Coverage", "Likely failure modes", "Evidence by predicate", "Hand-offs"),
    "skeptical": ("Viewpoint", "Effective controls", "False positives", "Evidence by predicate", "Hand-offs"),
}
LEGACY_ROLE_KEYS = frozenset({"responsibility"})
INFERENCE_ROLE_KEYS = frozenset({"responsibility", "path", "lens", "output_schema", "outputs",
                                 "prohibited", "tools"})
ROLE_POLICY_KEYS = ("lens", "output_schema", "outputs", "prohibited", "tools")
ROLE_OUTPUTS = frozenset({*(state.value for state in ClaimState), *(kind.value for kind in RelationKind),
                          "score", "poc_plan", "poc_result", "attack_chain"})
PROHIBITED_DECISIONS = frozenset({
    "assign_severity", "set_claim_state", "accept_claim", "propose_claim", "refute_claim",
    "see_other_cell_output", "see_red_reasoning", "widen_scope", "request_unlisted_tool",
    "read_target_guidance", "execute_code", "change_configuration", "override_score",
})
REGISTRY_KEYS = frozenset({"schema", "version", "roles", "personas", "stacks", "tasks", "assignment",
                           "persona_migrations", "runtime_skills", "review_procedure_selection"})
TASK_INPUT_FORBIDDEN = frozenset({"readable_roots", "tools", "granted_tools", "authority", "role", "persona",
                                  "stack", "model", "model_profile", "budget", "permissions"})
_KEY = re.compile(r"^[a-z][a-z0-9_]*$")


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise GuidanceError(message)


def section_sha256(section: Mapping[str, Any]) -> str:
    return hashlib.sha256(canonical_json({k: v for k, v in section.items() if k != "sha256"})).hexdigest()


def bundle_sha256(bundle: Mapping[str, Any]) -> str:
    return hashlib.sha256(canonical_json({k: v for k, v in bundle.items() if k != "sha256"})).hexdigest()


# ---------------------------------------------------------------------------------------------
# Registry

def _fragment_path(value: object, *, owner: str, directory: str) -> str:
    _require(isinstance(value, str), f"{owner} path must be a string")
    path = PurePosixPath(str(value))
    _require(not path.is_absolute() and ".." not in path.parts and path.suffix == ".md"
             and path.parent.as_posix() == directory, f"{owner} path must be {directory}/<id>.md")
    _require(path.stem == owner.split(" ", 1)[1], f"{owner} file name must equal its id")
    return path.as_posix()


def validate_registry(registry: Mapping[str, Any]) -> dict[str, Any]:
    """Validate the whole registry: legacy OWASP/build records and closed inference records."""
    _require(registry.get("schema") == REGISTRY_SCHEMA, "unsupported guidance registry")
    _require(set(registry) <= REGISTRY_KEYS, "guidance registry has unknown top-level keys")
    _require(isinstance(registry.get("version"), str) and bool(registry["version"]), "registry version is required")
    roles = registry.get("roles", {})
    for name, value in roles.items():
        _require(isinstance(value, Mapping) and str(value.get("responsibility", "")).strip() != "",
                 f"role {name} has no responsibility")
        keys = set(value)
        if keys == LEGACY_ROLE_KEYS:
            continue
        _require(keys == INFERENCE_ROLE_KEYS and name in {member.value for member in Role},
                 f"role {name} repeats or widens shared authority")
        _fragment_path(value["path"], owner=f"role {name}", directory="pipeline/prompt-fragments/roles")
        _require(value["lens"] in LENSES, f"role {name} lens is invalid")
        _require(isinstance(value["output_schema"], str) and bool(value["output_schema"]),
                 f"role {name} output_schema is required")
        for key, closed in (("outputs", ROLE_OUTPUTS), ("prohibited", PROHIBITED_DECISIONS)):
            items = value[key]
            _require(isinstance(items, list) and len(items) == len(set(items)) and set(items) <= closed,
                     f"role {name} {key} uses an unknown value")
        _require(isinstance(value["tools"], list) and len(value["tools"]) == len(set(value["tools"]))
                 and value["tools"] == sorted(value["tools"]), f"role {name} tools must be a sorted unique list")
    comparison = Role.BOUNDED_COMPARATOR.value
    has_comparison_task = "compare_approved_question" in registry.get("tasks", {}).get(REVIEW_JOB, {})
    _require((comparison in roles) == has_comparison_task, "bounded comparison needs both its role and its task")
    missing_roles = sorted(member.value for member in Role
                           if member.value != comparison or has_comparison_task
                           if set(roles.get(member.value, {})) != INFERENCE_ROLE_KEYS)
    _require(not missing_roles, f"inference roles are missing or incomplete: {', '.join(missing_roles)}")
    personas = registry.get("personas", {})
    for name, value in personas.items():
        _require(isinstance(value, Mapping) and bool(value) and set(value) <= {"viewpoint", "path"},
                 f"persona {name} repeats or widens shared authority")
        if "viewpoint" in value:
            _require(str(value["viewpoint"]).strip() != "", f"persona {name} viewpoint is empty")
        if "path" in value:
            _fragment_path(value["path"], owner=f"persona {name}", directory="pipeline/prompt-fragments/personas")
    _require("path" in personas.get(GENERALIST, {}), "the generalist persona is required")
    stacks = registry.get("stacks", {})
    _require(set(stacks) == set(STACK_IDS), "stack registry must list exactly the stack-routing/1 profiles")
    for name, value in stacks.items():
        _require(isinstance(value, Mapping) and set(value) == {"path"}, f"stack {name} record is not closed")
        _fragment_path(value["path"], owner=f"stack {name}", directory="pipeline/prompt-fragments/stacks")
    for job, tasks in registry.get("tasks", {}).items():
        _require(isinstance(tasks, Mapping) and bool(tasks), f"task group {job} is empty")
        for name, value in tasks.items():
            _require(isinstance(value, Mapping) and set(value) == {"path"}, f"task {name} record is not closed")
            _fragment_path(value["path"], owner=f"task {name}", directory=f"pipeline/guidance/tasks/{job}")
    for old, new in registry.get("persona_migrations", {}).items():
        _require("viewpoint" in personas.get(old, {}), f"persona migration source is unknown: {old}")
        _require("path" in personas.get(new, {}), f"persona migration target is unknown: {new}")
    if "review_procedure_selection" in registry:
        review_query_policy(registry)
    return dict(registry)


_CACHE_MAX_ENTRIES = 256
_RACY_WINDOW_NS = 100_000_000
_CACHE_LOCK = threading.RLock()
_T = TypeVar("_T")
_StatStamp = tuple[str, int, int, int, int, int]


@dataclass(slots=True)
class _StatCachedEntry:
    content_sha256: str
    racy: bool
    value: Any


_REGISTRY_CACHE: OrderedDict[_StatStamp, _StatCachedEntry] = OrderedDict()
_TEXT_CACHE: OrderedDict[tuple[_StatStamp, str | None], _StatCachedEntry] = OrderedDict()
_TOOL_NAMES_CACHE: OrderedDict[_StatStamp, _StatCachedEntry] = OrderedDict()
_FRAGMENT_CACHE: OrderedDict[tuple[str, str, str, frozenset[str]], Fragment] = OrderedDict()
_TASK_CACHE: OrderedDict[tuple[str, str, frozenset[str]], TaskPrompt] = OrderedDict()
_ROLE_TEXT_CACHE: OrderedDict[tuple[str, str, tuple[str, ...]], dict[str, str]] = OrderedDict()
_PROC_VALID_CACHE: OrderedDict[tuple[str, str, frozenset[str]], bool] = OrderedDict()


def _reject_symlinks(repository_root: Path, path: Path, relative: str, owner: str) -> None:
    root = Path(repository_root)
    _require(
        not path.is_symlink()
        and not any(
            parent.is_symlink()
            for parent in path.parents
            if parent != root and root in parent.parents
        ),
        f"{owner} file must not be a symbolic link: {relative}",
    )


def _stat_stamp(path: Path) -> _StatStamp:
    st = path.stat()
    return (os.path.realpath(path), st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)


def _lru_put(cache: OrderedDict[Any, Any], key: Any, value: Any) -> None:
    cache[key] = value
    cache.move_to_end(key)
    while len(cache) > _CACHE_MAX_ENTRIES:
        cache.popitem(last=False)


def _stat_cached_load(
    path: Path,
    cache: OrderedDict[Any, _StatCachedEntry],
    builder: Callable[[str], _T],
    *,
    newline: str | None = None,
    extra_key: Any = None,
) -> _T:
    stamp = _stat_stamp(path)
    cache_key = stamp if extra_key is None else (stamp, extra_key)
    with _CACHE_LOCK:
        entry = cache.get(cache_key)
        if entry is not None and not entry.racy:
            cache.move_to_end(cache_key)
            return entry.value

    with path.open(encoding="utf-8", newline=newline) as stream:
        raw_text = stream.read()
    digest = hashlib.sha256(raw_text.encode("utf-8")).hexdigest()
    stamp_after = _stat_stamp(path)
    now_ns = time.time_ns()
    is_racy = (now_ns - max(stamp_after[4], stamp_after[5])) < _RACY_WINDOW_NS
    cache_key_after = stamp_after if extra_key is None else (stamp_after, extra_key)

    with _CACHE_LOCK:
        entry = cache.get(cache_key_after)
        if entry is not None and entry.content_sha256 == digest:
            if not is_racy:
                entry.racy = False
            cache.move_to_end(cache_key_after)
            return entry.value

    built = builder(raw_text)
    if stamp_after == stamp:
        with _CACHE_LOCK:
            _lru_put(cache, cache_key_after, _StatCachedEntry(digest, is_racy, built))
    return built


def _cached_tool_names(repository_root: Path) -> frozenset[str]:
    root = Path(repository_root)
    path = root / TOOL_CATALOG
    _require(path.is_file(), f"retrieval tool catalog is unavailable: {TOOL_CATALOG.as_posix()}")
    _reject_symlinks(root, path, TOOL_CATALOG.as_posix(), "retrieval tool catalog")
    return _stat_cached_load(path, _TOOL_NAMES_CACHE, lambda _raw: load_tool_names(root))


def load_registry(repository_root: Path) -> dict[str, Any]:
    root = Path(repository_root)
    path = root / REGISTRY_PATH
    _reject_symlinks(root, path, REGISTRY_PATH.as_posix(), "guidance registry")
    validated = _stat_cached_load(
        path,
        _REGISTRY_CACHE,
        lambda raw: validate_registry(json.loads(raw)),
    )
    return copy.deepcopy(validated)


def governing_rules(repository_root: Path) -> str:
    root = Path(repository_root)
    path = root / GOVERNING_PATH
    _reject_symlinks(root, path, GOVERNING_PATH.as_posix(), "governing rules")
    return _stat_cached_load(path, _TEXT_CACHE, lambda raw: raw, extra_key=None)


def _read(repository_root: Path, relative: str, owner: str) -> str:
    root = Path(repository_root)
    path = root / relative
    _require(path.is_file(), f"{owner} file is unavailable: {relative}")
    _reject_symlinks(root, path, relative, owner)
    return _stat_cached_load(path, _TEXT_CACHE, lambda raw: raw, newline="", extra_key="")


def load_fragment(repository_root: Path, registry: Mapping[str, Any], *, kind: str, fragment_id: str,
                  tools: frozenset[str] | None = None) -> Fragment:
    table = registry["personas"] if kind == "persona" else registry["stacks"] if kind == "stack" else None
    _require(table is not None, f"unknown fragment kind: {kind}")
    record = table.get(fragment_id)
    _require(record is not None and "path" in record, f"unknown {kind} id: {fragment_id}")
    tool_set = _cached_tool_names(repository_root) if tools is None else frozenset(tools)
    text = _read(repository_root, record["path"], f"{kind} {fragment_id}")
    frag_key = (text_sha256(text), kind, fragment_id, tool_set)
    with _CACHE_LOCK:
        cached = _FRAGMENT_CACHE.get(frag_key)
        if cached is not None:
            _FRAGMENT_CACHE.move_to_end(frag_key)
            return replace(cached, sections=dict(cached.sections))
    parsed = parse_fragment(text, kind=kind, tools=tool_set, expected_id=fragment_id)
    with _CACHE_LOCK:
        _lru_put(_FRAGMENT_CACHE, frag_key, replace(parsed, sections=dict(parsed.sections)))
    return replace(parsed, sections=dict(parsed.sections))


def load_task(repository_root: Path, registry: Mapping[str, Any], *, task_id: str, job: str = REVIEW_JOB,
              tools: frozenset[str] | None = None) -> TaskPrompt:
    record = registry.get("tasks", {}).get(job, {}).get(task_id)
    _require(record is not None, f"unknown task id: {job}/{task_id}")
    tool_set = _cached_tool_names(repository_root) if tools is None else frozenset(tools)
    text = _read(repository_root, record["path"], f"task {task_id}")
    task_key = (text_sha256(text), task_id, tool_set)
    with _CACHE_LOCK:
        cached = _TASK_CACHE.get(task_key)
        if cached is not None:
            _TASK_CACHE.move_to_end(task_key)
            return cached
    parsed = parse_task(text, tools=tool_set, expected_id=task_id)
    with _CACHE_LOCK:
        _lru_put(_TASK_CACHE, task_key, parsed)
    return parsed


def load_persona_covers(repository_root: Path, registry: Mapping[str, Any] | None = None) -> dict[str, tuple[str, ...]]:
    """Parse every inference persona file and return ``{persona_id: covers}`` for routing."""
    registry = load_registry(repository_root) if registry is None else registry
    tools = _cached_tool_names(repository_root)
    return {name: load_fragment(repository_root, registry, kind="persona", fragment_id=name, tools=tools).covers
            for name, value in sorted(registry["personas"].items()) if "path" in value}


def _validate_role_cached(role_text: str, *, role_id: str, tools: tuple[str, ...]) -> None:
    role_key = (text_sha256(role_text), role_id, tools)
    with _CACHE_LOCK:
        if role_key in _ROLE_TEXT_CACHE:
            _ROLE_TEXT_CACHE.move_to_end(role_key)
            return
    sections = parse_role_text(role_text, role_id=role_id, tools=tools)
    with _CACHE_LOCK:
        _lru_put(_ROLE_TEXT_CACHE, role_key, sections)


def _validate_procedure_cached(procedure: Any, tools: frozenset[str]) -> None:
    proc_key = (procedure.name, procedure.sha256, tools)
    with _CACHE_LOCK:
        if proc_key in _PROC_VALID_CACHE:
            _PROC_VALID_CACHE.move_to_end(proc_key)
            return
    validate_procedure_text(f"procedure {procedure.name}", procedure.body, tools)
    with _CACHE_LOCK:
        _lru_put(_PROC_VALID_CACHE, proc_key, True)


# ---------------------------------------------------------------------------------------------
# Assembly

def _sealed(section: dict[str, Any]) -> dict[str, Any]:
    section["sha256"] = section_sha256(section)
    return section


def _json_value(value: Any, owner: str) -> Any:
    try:
        return json.loads(canonical_json(value))
    except (TypeError, ValueError) as exc:
        raise GuidanceError(f"{owner} must be canonical JSON") from exc


def compose_bundle(repository_root: Path, *, role: str, persona: str, stack: str, task: str,
                   task_input: Mapping[str, Any], capability: Mapping[str, Any], vocabulary: Vocabulary,
                   crosswalk: Crosswalk, job: str = REVIEW_JOB, binary_evidence: bool = False) -> dict[str, Any]:
    """Assemble one hash-pinned inference guidance bundle, or fail before dispatch."""
    root = Path(repository_root)
    registry = load_registry(root)
    tools = _cached_tool_names(root)
    _require(role in {member.value for member in Role}, f"unknown inference role id: {role}")
    role_record = registry["roles"][role]
    _require(set(role_record["tools"]) <= tools, f"role {role} allowlist names a tool outside the catalog")
    role_text = _read(root, role_record["path"], f"role {role}")
    _validate_role_cached(role_text, role_id=role, tools=tuple(role_record["tools"]))
    persona_fragment = load_fragment(root, registry, kind="persona", fragment_id=persona, tools=tools)
    stack_fragment = load_fragment(root, registry, kind="stack", fragment_id=stack, tools=tools)
    task_prompt = load_task(root, registry, task_id=task, job=job, tools=tools)

    _require(role in task_prompt.roles, f"task {task} is not assigned to role {role}")
    unlisted = sorted(set(task_prompt.requests_tools) - set(role_record["tools"]))
    _require(not unlisted, f"task {task} requests a tool absent from role {role}: {', '.join(unlisted)}")
    _require(isinstance(task_input, Mapping) and all(_KEY.fullmatch(str(key)) for key in task_input),
             "task input keys must be lower_snake_case")
    widened = sorted(set(task_input) & TASK_INPUT_FORBIDDEN)
    _require(not widened, f"task input attempts to widen capability or scope: {', '.join(widened)}")
    task_input = _json_value(dict(task_input), "task input")

    _require(isinstance(capability, Mapping) and all(_KEY.fullmatch(str(key)) for key in capability),
             "capability receipt keys must be lower_snake_case")
    granted = capability.get("granted_tools")
    _require(isinstance(granted, (list, tuple)), "capability receipt must list granted_tools")
    if not set(granted) <= set(role_record["tools"]):
        raise IntegrityError(f"capability grants tools outside role {role}: "
                             f"{', '.join(sorted(set(granted) - set(role_record['tools'])))}")
    capability = _json_value({**capability, "granted_tools": sorted(granted)}, "capability receipt")

    procedures = [
        load_runtime_skill(root, name, job_id=f"job_{job.replace('-', '_')}", fallback_to_package=False)
        for name in select_review_procedures(role=role, task=task, binary_evidence=binary_evidence,
                                            persona=persona,
                                            input_routes="query_input_routes" in granted)
    ]
    for procedure in procedures:
        _validate_procedure_cached(procedure, tools)

    lens = role_record["lens"]
    coverage = expand_coverage(persona_fragment.covers, persona_fragment.standards, vocabulary, crosswalk)
    persona_sections = [{"heading": heading,
                         "text": coverage["text"] if heading == "Coverage" else persona_fragment.sections[heading]}
                        for heading in PERSONA_VIEWS[lens]
                        if role != "adjudication_judge" or heading != "Hand-offs"]
    governing = governing_rules(root)

    defined: dict[str, list[str]] = {}
    for name, keys in (
        ("governing_rules", policy_keys(governing)),
        ("role", set(ROLE_POLICY_KEYS) | policy_keys(role_text)),
        ("persona", policy_keys("\n".join(persona_fragment.sections.values()))),
        ("stack", policy_keys("\n".join(stack_fragment.sections.values()))),
        ("task", {"roles", "requests_tools"} | policy_keys(task_prompt.text) | set(task_input)),
        ("receipt", set(capability)),
    ):
        for key in keys:
            defined.setdefault(key, []).append(name)
    duplicated = {key: names for key, names in sorted(defined.items()) if len(names) > 1}
    _require(not duplicated, "policy key is defined by more than one section: "
             + "; ".join(f"{key} in {', '.join(names)}" for key, names in duplicated.items()))

    sections = [
        _sealed({"name": "governing_rules", "id": "governing-rules", "text": governing}),
        _sealed({"name": "role", "id": role, "text": role_text,
                 "record": {key: role_record[key] for key in ROLE_POLICY_KEYS}}),
        _sealed({"name": "persona", "id": persona, "version": persona_fragment.version, "lens": lens,
                 "sections": persona_sections, "coverage_sha256": coverage["sha256"],
                 "source_sha256": persona_fragment.sha256}),
        _sealed({"name": "stack", "id": stack, "version": stack_fragment.version,
                 "sections": [{"heading": heading, "text": text} for heading, text in stack_fragment.sections.items()],
                 "source_sha256": stack_fragment.sha256}),
        _sealed({"name": "task", "id": task, "job": job, "version": task_prompt.version, "text": task_prompt.text,
                 "requests_tools": list(task_prompt.requests_tools), "input": task_input,
                 "source_sha256": task_prompt.sha256}),
        _sealed({"name": "procedures", "items": [
            {"id": procedure.name, "path": procedure.path, "text": procedure.text,
             "source_sha256": procedure.sha256} for procedure in procedures]}),
        _sealed({"name": "receipt", "capability": capability}),
    ]
    bundle: dict[str, Any] = {
        "schema": BUNDLE_SCHEMA, "registry_version": registry["version"], "job": job,
        "sections": sections, "section_sha256": {section["name"]: section["sha256"] for section in sections},
    }
    bundle["sha256"] = bundle_sha256(bundle)
    return bundle


def compose_selected_bundle(repository_root: Path, *, job: str, role: str,
                            sections: list[dict[str, Any]],
                            identity: Mapping[str, Any] | None = None) -> dict[str, Any]:
    """Seal explicitly job-selected sections under the common governing/publishing contract.

    Callers select repository-owned fragments and registered skills, never target-owned guidance.
    This format does not migrate or rewrite older immutable bundles.
    """
    registry = load_registry(repository_root)
    _require(role in registry["roles"], f"worker role is not registered: {role}")
    names = [item.get("name") for item in sections]
    expected = [name for name in SECTION_ORDER if name != "governing_rules" and name in names]
    _require(names == expected and {"role", "task"} <= set(names),
             "selected worker sections must contain role/task in assembly order")
    _require(next(item for item in sections if item["name"] == "role").get("id") == role,
             "selected role does not match the worker")
    selected = [_sealed({"name": "governing_rules", "id": "governing-rules",
                         "text": _read(repository_root, GOVERNING_PATH.as_posix(), "governing rules")})]
    selected.extend(_sealed(_json_value(item, "selected section")) for item in sections)
    bundle: dict[str, Any] = {
        "schema": SELECTED_BUNDLE_SCHEMA, "registry_version": registry["version"], "job": job,
        "role_id": role, "identity": _json_value(dict(identity or {}), "worker identity"),
        "selected_sections": [item["name"] for item in selected], "sections": selected,
        "section_sha256": {item["name"]: item["sha256"] for item in selected},
    }
    bundle["sha256"] = bundle_sha256(bundle)
    verify_bundle(bundle)
    _require(len(render_prompt(bundle).encode("utf-8")) <= 48 * 1024,
             "selected worker prompt exceeds its 48 KiB assembly bound")
    return bundle


def compose_comparison_bundle(repository_root: Path) -> dict[str, Any]:
    """The fixed comparison gets no persona, stack, procedures or general review protocol."""
    role, task_id = Role.BOUNDED_COMPARATOR.value, "compare_approved_question"
    registry = load_registry(repository_root)
    record = registry["roles"].get(role)
    _require(record is not None, "bounded comparison is not registered")
    _require(record["tools"] == [] and record["outputs"] == [] and record["output_schema"] == "bounded-comparison-answer",
             "bounded comparison role contract changed")
    role_text = _read(repository_root, record["path"], role)
    _validate_role_cached(role_text, role_id=role, tools=())
    task = load_task(repository_root, registry, task_id=task_id, job=REVIEW_JOB,
                     tools=_cached_tool_names(repository_root))
    task_text = _read(repository_root, registry["tasks"][REVIEW_JOB][task_id]["path"], task_id)
    _require(task.roles == (role,) and not task.requests_tools, "bounded comparison task must be final-only")
    return compose_selected_bundle(repository_root, job="job_inference_security_review", role=role, sections=[
        {"name": "role", "id": role, "text": role_text, "record": record, "source_sha256": text_sha256(role_text)},
        {"name": "task", "id": task_id, "text": task_text, "source_sha256": task.sha256,
         "response_schema": "appsec-review/bounded-comparison-answer/1", "citation_contract": "comparison_span"},
        {"name": "receipt", "capability": {"granted_tools": [], "max_queries": 0, "max_turns": 1}},
    ])


def verify_bundle(bundle: Mapping[str, Any]) -> str:
    """Recompute section and bundle hashes; any mismatch is a framework-integrity failure."""
    identity = str(bundle.get("sha256", ""))
    _require(bool(re.fullmatch(r"[0-9a-f]{64}", identity)), "guidance bundle identity is invalid")
    schema = bundle.get("schema")
    _require(schema in {BUNDLE_SCHEMA, LEGACY_BUNDLE_SCHEMA, SELECTED_BUNDLE_SCHEMA,
                        WORKBENCH_BUNDLE_SCHEMA, TRIAGE_BUNDLE_SCHEMA},
             "unsupported guidance bundle schema")
    if schema != WORKBENCH_BUNDLE_SCHEMA:
        sections = bundle["sections"]
        order = (SECTION_ORDER if schema == BUNDLE_SCHEMA else
                 LEGACY_SECTION_ORDER if schema == LEGACY_BUNDLE_SCHEMA else
                 ("governing_rules", "role", "task") if schema == TRIAGE_BUNDLE_SCHEMA else
                 tuple(bundle["selected_sections"]))
        if schema == SELECTED_BUNDLE_SCHEMA:
            if (order != tuple(name for name in SECTION_ORDER if name in order)
                    or not {"governing_rules", "role", "task"} <= set(order)):
                raise IntegrityError("selected guidance sections are not a governed worker contract")
            role = next(item for item in sections if item["name"] == "role")
            if role["id"] != bundle["role_id"]:
                raise IntegrityError("selected guidance role identity mismatch")
        if [section["name"] for section in sections] != list(order):
            raise IntegrityError("guidance bundle sections are not in assembly order")
        if set(bundle["section_sha256"]) != set(order):
            raise IntegrityError("guidance section hash inventory mismatch")
        for section in sections:
            recorded = bundle["section_sha256"].get(section["name"])
            if section_sha256(section) != section["sha256"] or recorded != section["sha256"]:
                raise IntegrityError(f"guidance section hash mismatch: {section['name']}")
            if section["name"] == "procedures":
                for procedure in section["items"]:
                    if text_sha256(procedure["text"]) != procedure["source_sha256"]:
                        raise IntegrityError(f"guidance procedure source hash mismatch: {procedure['id']}")
            if schema == SELECTED_BUNDLE_SCHEMA and "source_sha256" in section:
                if text_sha256(section["text"]) != section["source_sha256"]:
                    raise IntegrityError(f"guidance source hash mismatch: {section['name']}")
    for procedure in bundle.get("procedures", ()):
        if text_sha256(procedure["text"]) != procedure["source_sha256"]:
            raise IntegrityError(f"guidance procedure source hash mismatch: {procedure['id']}")
    if bundle_sha256(bundle) != identity:
        raise IntegrityError("guidance bundle hash mismatch")
    return identity


def _said_in(given: str, section: Mapping[str, Any]) -> bool:
    texts = [row.get("text", "").strip() for row in section.get("items", [section])]
    return section["name"] != "task" and all(text and text in given for text in texts)


def render_prompt(bundle: Mapping[str, Any], *, given: str = "") -> str:
    """Render an inference bundle as delimited sections; the receipt stays structured JSON.

    ``given`` is what the same request says elsewhere. A section that it contains word for word is left
    out, but never the task.
    """
    verify_bundle(bundle)
    _require(bundle.get("schema") in {BUNDLE_SCHEMA, LEGACY_BUNDLE_SCHEMA, SELECTED_BUNDLE_SCHEMA,
                                    TRIAGE_BUNDLE_SCHEMA},
             "only inference guidance bundles render")
    parts: list[str] = []
    for section in bundle["sections"]:
        if given and _said_in(given, section):
            continue
        if section["name"] in {"persona", "stack"} and "sections" in section:
            body = "\n\n".join(f"## {item['heading']}\n{item['text']}" for item in section["sections"])
        elif section["name"] == "task" and "input" in section:
            task_input = canonical_json(section["input"]).decode().strip()
            body = section["text"] + "\n\nTask input (structured):\n" + task_input
        elif section["name"] == "receipt":
            receipt = canonical_json(section["capability"]).decode().strip()
            body = "Capability receipt (trusted structured metadata):\n" + receipt
        elif section["name"] == "procedures":
            body = "\n\n".join(item["text"] for item in section["items"])
        else:
            body = section["text"].strip()
        if bundle["schema"] == SELECTED_BUNDLE_SCHEMA and section["name"] == "task":
            body += "\n\nOutput contract (application-selected):\n" + canonical_json({
                key: section[key] for key in ("response_schema", "citation_contract") if key in section
            }).decode().strip()
        label = section.get("id", section["name"])
        parts.append(f"<<<{section['name']} id={label} sha256={section['sha256']}>>>\n{body.strip()}\n"
                     f"<<<end {section['name']}>>>")
    return "\n\n".join(parts) + "\n"


def pin_bundle(run_root: Path, bundle: Mapping[str, Any], *,
               files: Mapping[str, str] | None = None) -> dict[str, str]:
    """Store a verified bundle once under ``runs/<run>/data/guidance/<bundle-sha256>/``."""
    identity = verify_bundle(bundle)
    root = Path(run_root) / "data" / "guidance" / identity
    from appsec_review.storage.shared import publish_named
    publish_named(Path(run_root), root / "bundle.json", canonical_json(dict(bundle)),
                  namespace="guidance", computation={"bundle_sha256": identity})
    extra = dict(files or {})
    if bundle.get("schema") in {BUNDLE_SCHEMA, LEGACY_BUNDLE_SCHEMA, SELECTED_BUNDLE_SCHEMA,
                               TRIAGE_BUNDLE_SCHEMA}:
        extra.setdefault("prompt.md", render_prompt(bundle))
    for name, text in sorted(extra.items()):
        _require(bool(re.fullmatch(r"[a-z0-9][a-z0-9.\-]*\.md", name)), f"pinned guidance file name is invalid: {name}")
        publish_named(Path(run_root), root / name, text.encode("utf-8"),
                      namespace="guidance", computation={"bundle_sha256": identity})
    return {"bundle_sha256": identity, "path": (Path("data") / "guidance" / identity / "bundle.json").as_posix()}


def load_pinned_prompt(run_root: Path, identity: str) -> str:
    """Read/authenticate a common or legacy specialized publication without rewriting its bytes."""
    from appsec_review.storage.shared import consume_named, safe_path
    _require(bool(re.fullmatch(r"[0-9a-f]{64}", identity)), "invalid pinned guidance identity")
    directory = Path(run_root) / "data" / "guidance" / identity

    def read(name: str) -> bytes:
        _require(bool(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*\.(md|json)", name)),
                 "invalid pinned guidance file name")
        path = safe_path(Path(run_root), (directory / name).relative_to(run_root).as_posix())
        consume_named(Path(run_root), path, namespace="guidance")
        _require(path.stat().st_size <= 256 * 1024, "pinned guidance file exceeds its byte bound")
        return path.read_bytes()

    if (directory / "bundle.json").is_file():
        raw = read("bundle.json")
        bundle = json.loads(raw)
        if bundle.get("schema") in {BUNDLE_SCHEMA, LEGACY_BUNDLE_SCHEMA, SELECTED_BUNDLE_SCHEMA,
                                    WORKBENCH_BUNDLE_SCHEMA, TRIAGE_BUNDLE_SCHEMA}:
            if verify_bundle(bundle) != identity:
                raise IntegrityError("pinned guidance directory identity mismatch")
            if bundle["schema"] == WORKBENCH_BUNDLE_SCHEMA:
                return canonical_json(bundle).decode("utf-8")
            prompt = render_prompt(bundle)
            if (directory / "prompt.md").is_file() and read("prompt.md") != prompt.encode("utf-8"):
                raise IntegrityError("pinned guidance prompt differs from its bundle")
            return prompt
        native = bundle.get("schema") == "appsec-review/native-inference-guidance/1"
        remediation = set(bundle) == {"job_id", "role", "registry_version", "responsibility", "files"}
        _require(native or remediation, "unsupported legacy guidance publication")
        if hashlib.sha256(raw).hexdigest() != identity:
            raise IntegrityError("legacy guidance manifest identity mismatch")
        files = {}
        for name, ref in bundle["files"].items():
            payload = read(name)
            expected = ref["sha256"] if native else ref
            if hashlib.sha256(payload).hexdigest() != expected or native and len(payload) != ref["size_bytes"]:
                raise IntegrityError("legacy guidance source identity mismatch")
            files[name] = payload.decode("utf-8")
        order = (("governing-rules.md", "role.md", "persona.md", "task.md", "skill.md") if native else
                 ("governing-rules.md", f"{bundle['role']}.md"))
        return "\n\n".join(files[name] for name in order)

    metadata = json.loads(read("model-identity.json"))
    _require(metadata.get("guidance_sha256") == identity, "legacy model identity differs from directory")
    model = {key: value for key, value in metadata.items() if key != "guidance_sha256"}
    if model.get("role") == "native_dependency_resolver":
        names = ("persona.md", "role.md", "task.md", "skill.md")
        files = {name: read(name) for name in names}
        original = b"\0".join([*(files[name] for name in sorted(files)), canonical_json(model)])
    elif model.get("role") == "poc_writer":
        names = ("governing-rules.md", "role.md", "skill.md")
        files = {name: read(name) for name in names}
        original = b"\0".join([*(files[name] for name in sorted(files)), canonical_json(model)])
    elif str(model.get("role", "")).startswith("build_engineer_"):
        names = ("persona.md", "role.md", "task.md")
        files = {name: read(name) for name in names}
        original = b"\0".join([*(files[name] for name in names), canonical_json(model)])
    elif set(model) == {"provider", "model", "reasoning"}:
        names = ("SKILL.md",)
        files = {name: read(name) for name in names}
        original = files["SKILL.md"] + b"\0" + canonical_json(model)
    else:
        raise GuidanceError("unsupported legacy worker publication")
    if hashlib.sha256(original).hexdigest() != identity:
        raise IntegrityError("legacy guidance content identity mismatch")
    return "\n\n".join(files[name].decode("utf-8") for name in names)


__all__ = [
    "BUNDLE_SCHEMA", "PERSONA_VIEWS", "SECTION_ORDER", "bundle_sha256", "compose_bundle", "governing_rules",
    "load_fragment", "load_persona_covers", "load_registry", "load_task", "pin_bundle", "render_prompt",
    "section_sha256", "text_sha256", "validate_registry", "verify_bundle", "load_pinned_prompt",
    "SELECTED_BUNDLE_SCHEMA", "compose_selected_bundle",
]
