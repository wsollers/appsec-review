"""Seeded LLVM IR and Clang AST: replay only the translation units that hold finding locations.

Seeded mode runs from the findings outward (``docs/architecture/seeded-neighborhoods.md``):

* the seed plan comes from accepted observation shards (``appsec_review.seeding``);
* ``select_units`` names the translation units whose source can contain a seed; only those are
  replayed. There is no whole-program fallback: a seed no unit contains is a named gap;
* IR gives each replayed unit's functions, calls and flow graph; ``expand`` bounds the call-graph
  neighborhood of the seed functions; only that neighborhood is published;
* the same units are replayed once more for Clang's source-level CFG (``debug.DumpCFG``), attached to the
  IR function of the same name as ``source_cfg``; a failed or ambiguous match is a named gap, never a guess;
* AST is replayed for the units that define neighborhood functions, using name filters for the
  compiler and linkage identities for admission, so it depends on the IR result.

Every unresolved seed keeps the reason it stayed unresolved; neither a failed replay nor a missing
unit ever raises coverage. Callers in translation units that were not replayed are not visible; that
is the standing ``frontier`` gap, not evidence that no such caller exists.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
import hashlib
import json
from pathlib import Path
import re
import shutil
from typing import Any

from appsec_review import seeding
from appsec_review.config.seeding import SeededSettings
from appsec_review.jobs.cpp_index_scopes import project_prefix
from appsec_review.retrieval import (
    EntityKind, EntityRecord, LogicalIdentity, RelationKind, RelationRecord,
)
from appsec_review.runtime import UnitContext
from appsec_review.seeding import neighborhood as walk
from appsec_review.seeding import record, units as unit_selection
from appsec_review.storage import canonical_json, tool_input_json

from .clang_cfg import NO_BLOCK_LINES_GAP, SourceCfg, parse_cfgs
from .llvm_ir import IrFunction
from .reader_process import ReaderStopped, read_within_limit

SEEDED_IMPL = "cpp-seeded-compiled/7"
MAX_IR_BYTES = 64 * 1024 * 1024
MAX_CFG_BYTES = 16 * 1024 * 1024
REPLAY = {"ir": "replay-ir.json", "ast": "replay-ast.json", "cfg": "replay-cfg.json"}
AREA = {"ir": "llvm-ir", "ast": "clang-ast"}
STANDING_FRONTIER = (
    "frontier: callers of external-linkage neighborhood functions are visible only from the {units} "
    "replayed translation unit(s); callers in other translation units are absent, not nonexistent")


def _base():
    from . import job
    return job


def source_linkage(name: str, linkage: str) -> str:
    """The mangled name Clang's AST gives the function that LLVM IR defines as ``linkage``.

    One constructor or destructor is emitted as up to three functions (``C1``/``C2``, ``D0``/``D1``/``D2``)
    and the IR often defines only the base one (``C2``/``D2``), while the AST always names the complete one
    (``C1``/``D1``). Every other function has one spelling. ``name`` is the unqualified source name, so a
    ``C2`` that is part of an identifier is never rewritten.
    """
    base = name.split("<", 1)[0].rsplit("::", 1)[-1].strip()
    is_destructor = base.startswith("~")
    base = base.lstrip("~")
    if not base:
        return linkage
    kinds = "D[02]" if is_destructor else "C[23]"
    pattern = rf"(?<![0-9])({len(base.encode())}{re.escape(base)}(?:I.*?E)?){kinds}"
    return re.sub(pattern, r"\g<1>" + ("D1" if is_destructor else "C1"), linkage, count=1)


def settings_of(unit: UnitContext) -> SeededSettings:
    return SeededSettings.from_job_settings(unit.job.config.settings)


def plan_for(unit: UnitContext, catalogs: Mapping[str, Mapping[str, Any]],
             settings: SeededSettings) -> seeding.SeedPlan:
    """Seeds of every buildable project in one pass over the accepted observation shards."""
    scopes = [
        seeding.project_scope(
            case_id,
            value["mapping"],
            compiled_sources={str(cmd["target_path"]) for cmd in value.get("compile_commands", ())},
        )
        for case_id, value in sorted(catalogs.items())
    ]
    return seeding.seed_plan(unit.job, scopes, settings)


def identity_values(settings: SeededSettings, scope_seeds: seeding.ScopeSeeds, **extra: Any) -> dict[str, Any]:
    """Bind bounds, mode, seed locations and priorities that can change bounded TU selection."""
    return {"seeded": {**settings.identity(), "seeds": [list(row) for row in sorted(scope_seeds.rows)],
                       "seed_priorities": sorted([*seed.key, seed.rank] for seed in scope_seeds.seeds),
                       "impl": SEEDED_IMPL, **extra}}


def _select(unit: UnitContext, case_id: str, commands: Sequence[Mapping[str, Any]],
            settings: SeededSettings, scope_seeds: seeding.ScopeSeeds) -> unit_selection.UnitSelection:
    reader = seeding.source_reader(_base()._case_root(unit, case_id) / "source")
    return unit_selection.select_units(commands, scope_seeds.seeds, unit_limit=settings.unit_limit,
                                       include_scan_files=settings.include_scan_files, read_text=reader)


def clear_replay(unit: UnitContext, case_id: str, mode: str) -> None:
    root = _base()._case_root(unit, case_id)
    for name in (mode, "cfg") if mode == "ir" else (mode,):
        (root / REPLAY[name]).unlink(missing_ok=True)
        shutil.rmtree(root / "analysis" / name, ignore_errors=True)


def _write_replay(unit: UnitContext, case_id: str, mode: str, rows: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    root = _base()._case_root(unit, case_id)
    # Renumbered from zero: the tool's receipt and ``tu-NNNN`` outputs index this subset only.
    tool_input_json(root / REPLAY[mode], [dict(row) for row in rows])
    return _base()._artifact(unit.job.run_root, root / REPLAY[mode])


def _publish(unit: UnitContext, case_id: str, mode: str, cataloged: Mapping[str, Any], *, builder, path,
             fingerprint: str, shard: str, gaps: list[str], section: Mapping[str, Any], coverage: str,
             skipped: bool = False, extras: Mapping[str, Any] | None = None,
             checkpointable: bool = True) -> dict[str, Any]:
    """Write the ledger artifact, qualify the coverage and finish the shard."""
    base = _base()
    gaps = [*base.lost_context_gaps(cataloged["compile_commands"]), *gaps]
    document = {"schema": record.RECORD_SCHEMA, "branch": mode, "project": case_id, "seeded": section}
    ledger = base._json_artifact(unit, base._case_root(unit, case_id) / f"seeded-{mode}-ledger.json",
                                document, immutable=True)
    compact = seeding.compact_record({**section, "gaps": list(dict.fromkeys([*gaps, *section.get("gaps", ())]))},
                                     ledger=ledger, skipped=skipped)
    sample = seeding.coverage_gap(section)
    text = "; ".join([sample, *gaps][:10])
    builder.add_coverage(AREA[mode], "unavailable" if coverage == "unavailable" else "partial", text)
    result = dict(base._finish_index(unit, builder, path, fingerprint, shard, "analysis", mode, gaps,
                                     seeded=compact))
    result.update(extras or {})
    result.update(seeded=compact, ledger=ledger, checkpointable=checkpointable)
    return result


def _skipped(unit: UnitContext, case_id: str, mode: str, cataloged: Mapping[str, Any],
             settings: SeededSettings, plan: seeding.SeedPlan, scope_seeds: seeding.ScopeSeeds) -> dict[str, Any]:
    """Zero seeds: no replay, a named gap, a partial (never complete) shard."""
    base = _base()
    section = seeding.ledger.skipped_section(depth=settings.depth, seed_limit=settings.seed_limit,
                                              scope_seeds=scope_seeds, plan=plan)
    gaps = list(section["gaps"])
    builder, path, fingerprint, shard = base._new_builder(
        unit, "analysis", case_id, mode, [cataloged["compile_database"]], gaps,
        {"tool": AREA[mode], "status": "skipped-no-seeds", **identity_values(settings, scope_seeds)},
        cataloged["mapping"]["case_snapshot"])
    return _publish(unit, case_id, mode, cataloged, builder=builder, path=path, fingerprint=fingerprint,
                    shard=shard, gaps=gaps, section=section, coverage="partial", skipped=True,
                    extras={"entity_count": 0})


def _function_path(root: str, function: IrFunction) -> str | None:
    """Target-relative path of a function defined in the project, else ``None`` (system header)."""
    if not function.path or function.path.startswith("/") or ".." in function.path.split("/"):
        return None
    return project_prefix(root) + function.path


def _seed_function(functions: Sequence[IrFunction], seed: seeding.Seed) -> IrFunction | None:
    """The innermost function whose body overlaps the seed's line range in the seed's file."""
    inside = [fn for fn in functions if fn.path == seed.path and 0 < fn.start_line <= seed.end_line and
              seed.start_line <= max(fn.end_line, fn.start_line)]
    if not inside:
        return None
    width = min(fn.end_line - fn.start_line for fn in inside)
    closest = [fn for fn in inside if fn.end_line - fn.start_line == width]
    return closest[0] if len(closest) == 1 else None


def _function_key(command: Mapping[str, Any], linkage: str) -> str:
    """Opaque walk/handoff key: display names are not overload or translation-unit identities."""
    return f"{command['compile_unit_id']}:{linkage}"


def _tail(name: str) -> str:
    return name.rsplit("::", 1)[-1]


def _is_build_relative(path: str) -> bool:
    return bool(path) and (path == "build" or path.startswith("build/"))


def _source_cfgs(unit: UnitContext, case_id: str, root: Path, subset: Sequence[Mapping[str, Any]],
                 settings: SeededSettings, executor_factory: Any, gaps: list[str]
                 ) -> tuple[dict[int, list[SourceCfg]], Mapping[str, Any] | None, Mapping[str, Any] | None]:
    """Replay the selected units for ``debug.DumpCFG`` text: (cfgs per unit position, replay and run artifacts).

    Any failure is a named gap; completed translation units are salvaged on timeout/OOM when available.
    """
    base = _base()
    shutil.rmtree(root / "analysis" / "cfg", ignore_errors=True)
    cataloged = {"mapping": {"files": (), "build_files": ()}}
    try:
        cataloged = unit.output("catalog.projects")["projects"].get(case_id, cataloged)
    except Exception:
        pass
    replay, execution = base._run_replay_with_dedup(
        unit, case_id, cataloged, subset, "cfg", executor_factory,
        write_subset_file=True, label="cfg",
    )
    found: dict[int, list[SourceCfg]] = {}
    if execution["timed_out"] or execution["oom_killed"]:
        reason_word = "timed out" if execution["timed_out"] else "ran out of memory"
        salvaged = base.replay_failures(root, "cfg", subset, allow_partial=True, interruption_reason=reason_word)
        if salvaged is not None and len(salvaged) < len(subset):
            completed = len(subset) - len(salvaged)
            gaps.append(
                f"source_cfg_unavailable: {case_id} cfg replay {reason_word} after completing "
                f"{completed} of {len(subset)} translation unit(s)"
            )
            failures: dict[int, str] | None = salvaged
        else:
            gaps.append(f"source_cfg_unavailable: {case_id} cfg replay {reason_word}")
            return found, replay, execution
    else:
        failures = base.replay_failures(root, "cfg", subset)
        if failures is None:
            gaps.append(f"source_cfg_unavailable: {case_id} cfg replay receipt unusable (exit {execution['exit_code']})")
            return found, replay, execution
        if execution["exit_code"] not in (0, 2) or (execution["exit_code"] != 0 and not failures):
            gaps.append(f"source_cfg_unavailable: {case_id} cfg replay failed with exit {execution['exit_code']}")
            return found, replay, execution
    for position, command in enumerate(subset):
        if position in failures:
            gaps.append("source_cfg_unavailable: " + failures[position])
            continue
        path = root / "analysis" / "cfg" / f"tu-{position:04d}.cfg.txt"
        if not path.is_file() or path.is_symlink() or path.stat().st_size > MAX_CFG_BYTES:
            gaps.append(f"source_cfg_unavailable: {command['target_path']}: CFG text unavailable or over bound")
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            gaps.append(f"source_cfg_unparsed: {command['target_path']}: CFG text is unreadable")
            continue
        try:
            module = read_within_limit(parse_cfgs, text, block_limit=settings.block_limit)
        except ReaderStopped as exc:
            gaps.append(f"source_cfg_unparsed: {command['target_path']}: {exc}")
            continue
        if not module.functions and text.strip():
            gaps.append(f"source_cfg_unparsed: {command['target_path']}: CFG text has no readable functions")
        found[position] = list(module.functions)
        gaps.extend(f"{command['target_path']}: {gap}" for gap in module.gaps)
    return found, replay, execution


def _match_cfgs(local: Sequence[tuple[int, IrFunction]], members: set[tuple[int, str]],
                cfgs: Mapping[int, Sequence[SourceCfg]]) -> tuple[dict[tuple[int, str], SourceCfg], list[str], list[str]]:
    """(cfg per (unit position, IR linkage name), ambiguous names, names without a CFG) for neighborhood functions."""
    matched: dict[tuple[int, str], SourceCfg] = {}
    ambiguous: set[str] = set()
    missing: set[str] = set()
    ir_counts: dict[tuple[int, str], int] = {}
    for pos, fn in local:
        key = (pos, _tail(fn.name))
        ir_counts[key] = ir_counts.get(key, 0) + 1
    cfg_by_pos_name: dict[tuple[int, str], list[SourceCfg]] = {}
    for pos, rows in cfgs.items():
        for cfg in rows:
            cfg_by_pos_name.setdefault((pos, cfg.name), []).append(cfg)
    for pos, fn in local:
        if (pos, fn.linkage_name) not in members:
            continue
        if pos not in cfgs:
            missing.add(fn.name)
            continue
        wanted = _tail(fn.name)
        same_ir_count = ir_counts.get((pos, wanted), 0)
        same_cfg = cfg_by_pos_name.get((pos, wanted), ())
        if same_ir_count == 1 and len(same_cfg) == 1:
            matched[(pos, fn.linkage_name)] = same_cfg[0]
        elif same_ir_count > 1 or len(same_cfg) > 1:
            ambiguous.add(fn.name)
        else:
            missing.add(fn.name)
    return matched, sorted(ambiguous), sorted(missing)


def ir_result(unit: UnitContext, case_id: str, cataloged: Mapping[str, Any], settings: SeededSettings,
              plan: seeding.SeedPlan, executor_factory: Any) -> dict[str, Any]:
    base = _base()
    root = base._case_root(unit, case_id)
    scope_seeds = plan.for_scope(case_id)
    commands = cataloged["compile_commands"]
    mapping = cataloged["mapping"]
    clear_replay(unit, case_id, "ir")
    if not scope_seeds.seeds:
        return _skipped(unit, case_id, "ir", cataloged, settings, plan, scope_seeds)
    selection = _select(unit, case_id, commands, settings, scope_seeds)
    reasons = {key: record.REASON_NO_UNIT for key in selection.uncovered}
    gaps: list[str] = list(selection.gaps)
    identity = identity_values(settings, scope_seeds)

    def finish(section: Mapping[str, Any], *, builder, path, fingerprint, shard, coverage="partial", **more):
        return _publish(unit, case_id, "ir", cataloged, builder=builder, path=path, fingerprint=fingerprint,
                        shard=shard, gaps=gaps, section=section, coverage=coverage, **more)

    if not selection.selected:
        section = record.with_reasons(seeding.ledger.seeded_section(
            depth=settings.depth, seed_limit=settings.seed_limit, scope_seeds=scope_seeds, plan=plan), reasons)
        gaps.extend(gap for gap in section["gaps"] if gap not in gaps)
        builder, path, fingerprint, shard = base._new_builder(
            unit, "analysis", case_id, "ir", [cataloged["compile_database"]], gaps,
            {"tool": AREA["ir"], "status": "no-translation-unit", **identity}, mapping["case_snapshot"])
        return finish(section, builder=builder, path=path, fingerprint=fingerprint, shard=shard,
                      extras={"entity_count": 0})
    subset = [commands[index] for index in selection.selected]
    replay, execution = base._run_replay_with_dedup(
        unit, case_id, cataloged, subset, "ir", executor_factory,
        write_subset_file=True,
    )
    from appsec_review.runtime import execution_safety as safety
    safety.failed_result(execution["timed_out"] or execution["oom_killed"] or execution["exit_code"] != 0,
                         "seeded IR execution failed", action="cpp.ir")
    tool_gap = None if execution["exit_code"] == 0 else f"{case_id} ir failed with exit {execution['exit_code']}"
    failures: dict[int, str] | None = None
    partial_timeout = False
    if not execution["timed_out"] and not execution["oom_killed"]:
        failures = base.replay_failures(root, "ir", subset)
        if execution["exit_code"] == 2 and failures:
            tool_gap = None
        elif tool_gap and failures:
            tool_gap += "; " + "; ".join(list(failures.values())[:5])
    else:
        reason_word = "timed out" if execution["timed_out"] else "ran out of memory"
        tool_gap = f"{case_id} ir {reason_word}"
        salvaged = base.replay_failures(root, "ir", subset, allow_partial=True, interruption_reason=reason_word)
        if salvaged is not None and len(salvaged) < len(subset):
            failures = salvaged
            partial_timeout = True
            tool_gap = None
            gaps.append(
                f"{case_id} ir {reason_word} after completing "
                f"{len(subset) - len(salvaged)} of {len(subset)} translation unit(s)"
            )
    if failures is None and tool_gap is None:
        safety.fail("seeded IR omitted its replay outcomes", action="cpp.ir")
        tool_gap = f"{case_id} ir replay receipt unusable"
    tool_identity = {"tool": "clang-18-llvm-ir", "image": execution["image_id"], **identity}
    artifacts = [execution["execution"], cataloged["compile_database"], replay]
    if tool_gap:
        gaps.append(tool_gap)
        reasons.update({key: record.REASON_RUN_FAILED for key in selection.by_seed})
        section = record.with_reasons(seeding.ledger.seeded_section(
            depth=settings.depth, seed_limit=settings.seed_limit, scope_seeds=scope_seeds, plan=plan), reasons)
        gaps.extend(gap for gap in section["gaps"] if gap not in gaps)
        builder, path, fingerprint, shard = base._new_builder(
            unit, "analysis", case_id, "ir", artifacts, gaps, tool_identity, mapping["case_snapshot"])
        return finish(section, builder=builder, path=path, fingerprint=fingerprint, shard=shard,
                      coverage="unavailable", extras={"entity_count": 0}, checkpointable=False)
    failures = failures or {}
    parsed: list[tuple[int, IrFunction]] = []
    for position, command in enumerate(subset):
        if position in failures:
            gaps.append(failures[position])
            continue
        ir_path = root / "analysis" / "ir" / f"tu-{position:04d}.ll"
        if not ir_path.is_file() or ir_path.is_symlink() or ir_path.stat().st_size > MAX_IR_BYTES:
            gaps.append(f"{command['target_path']}: LLVM IR output unavailable or over bound")
            failures[position] = gaps[-1]
            continue
        module = base._read_ir_module(ir_path, block_limit=settings.block_limit)
        for function in module.functions:
            parsed.append((position, function))
        if module.unparsed:
            failures[position] = (f"{command['target_path']}: LLVM IR could not be fully parsed: "
                                  + "; ".join(module.unparsed[:10]))
            gaps.append(failures[position])
    local, locations = [], {}
    shared_source_cache: dict[str, Any] = {}
    shared_line_cache: dict[str, Any] = {}
    shared_lookup = base._AstLocations.build_file_lookup(mapping)
    resolvers_by_pos: dict[int, Any] = {}
    for pos, fn in parsed:
        resolver = resolvers_by_pos.get(pos)
        if resolver is None:
            resolver = base._AstLocations(
                unit, mapping, subset[pos],
                cache=shared_source_cache,
                line_index_cache=shared_line_cache,
                file_lookup=shared_lookup,
            )
            resolvers_by_pos[pos] = resolver
        admitted, location, gap = base._ir_source(unit, mapping, subset[pos], fn, resolver=resolver)
        if gap:
            gaps.append(gap)
        if admitted:
            local.append((pos, fn))
            locations[(pos, fn.linkage_name)] = location
    defs = {_function_key(subset[pos], fn.linkage_name): (pos, fn) for pos, fn in local}
    external_defs: dict[str, list[str]] = {}
    for key, (_, fn) in defs.items():
        if not fn.internal:
            external_defs.setdefault(fn.linkage_name, []).append(key)
    unresolved: dict[str, tuple[int, str, str]] = {}
    ambiguous: dict[str, str] = {}

    def call_target(pos: int, linkage: str, display: str) -> str:
        key = _function_key(subset[pos], linkage)
        if key in defs:
            return key
        candidates = external_defs.get(linkage, ())
        if len(candidates) == 1:
            return candidates[0]
        if candidates:
            ambiguous[key] = linkage
        unresolved[key] = (pos, linkage, display)
        return key

    callees: dict[str, set[str]] = {}
    callers: dict[str, set[str]] = {}
    for pos, fn in local:
        caller = _function_key(subset[pos], fn.linkage_name)
        for call in fn.calls:
            callee = call_target(pos, call.callee_linkage, call.callee)
            callees.setdefault(caller, set()).add(callee)
            callers.setdefault(callee, set()).add(caller)
    functions_by_pos_path: dict[tuple[int, str], list[IrFunction]] = {}
    for fn_pos, fn in local:
        functions_by_pos_path.setdefault((fn_pos, fn.path), []).append(fn)
    seed_functions: dict[tuple[str, int, int], list[str]] = {}
    for seed in scope_seeds.seeds:
        for pos in range(len(subset)):
            functions = functions_by_pos_path.get((pos, seed.path))
            if not functions:
                continue
            found = _seed_function(functions, seed)
            if found is not None:
                seed_functions.setdefault(seed.key, []).append(_function_key(subset[pos], found.linkage_name))
            elif any(fn.start_line <= seed.end_line and seed.start_line <= fn.end_line for fn in functions):
                gaps.append(f"seed_function_ambiguous: {seed.path}:{seed.start_line} in "
                            f"{subset[pos]['compile_unit_id']} has no unique innermost definition")
    for key, indexes in selection.by_seed.items():
        positions = {selection.selected.index(index) for index in indexes}
        if key not in seed_functions and positions <= set(failures):
            reasons[key] = record.REASON_RUN_FAILED
    walked = walk.expand({key for keys in seed_functions.values() for key in keys}, callers, callees,
                         depth=settings.depth, function_limit=settings.function_limit, observed=defs)
    members = walked.distance
    gaps.extend(gap for gap in walked.gaps if gap not in gaps)
    selected_defs = {key: defs[key] for key in walked.functions if key in defs}
    cfg_positions = sorted({pos for pos, _ in selected_defs.values()})
    cfg_gaps: list[str] = []
    if cfg_positions:
        cfg_subset = [subset[pos] for pos in cfg_positions]
        raw_cfgs, cfg_replay, cfg_execution = _source_cfgs(
            unit, case_id, root, cfg_subset, settings, executor_factory, cfg_gaps
        )
        cfgs = {cfg_positions[idx]: rows for idx, rows in raw_cfgs.items()}
    else:
        cfgs, cfg_replay, cfg_execution = {}, None, None
    source_cfg, cfg_ambiguous, cfg_missing = _match_cfgs(
        local, {(pos, fn.linkage_name) for pos, fn in selected_defs.values()}, cfgs)
    if cfg_execution is not None:
        artifacts.extend(item for item in (cfg_execution["execution"], cfg_replay) if item is not None)
    external = sorted({fn.name for _, fn in selected_defs.values() if not fn.internal})
    if external:
        gaps.append(STANDING_FRONTIER.format(units=len(subset)))
    gaps.extend(cfg_gaps)
    if source_cfg:
        gaps.append(NO_BLOCK_LINES_GAP)
    if cfg_ambiguous:
        gaps.append("source_cfg_ambiguous: overloaded definitions were not given a CFG: " + ", ".join(cfg_ambiguous[:20]))
    if cfg_missing and cfgs:
        gaps.append("source_cfg_unmatched: no CFG matched the neighborhood function(s): " + ", ".join(cfg_missing[:20]))
    for pos, fn in selected_defs.values():
        if fn.truncated:
            gaps.append(f"{walk.EXPORT_TRUNCATED}: {fn.name} flow was cut at {', '.join(fn.truncated)}")
    document = {"columns": ["seed_path", "seed_start_line", "seed_end_line", "function_name", "function_path",
                            "function_start_line", "function_start_column"],
                "rows": [[*seed_key, key, defs[key][1].path, defs[key][1].start_line, 1]
                         for seed_key, keys in sorted(seed_functions.items()) for key in sorted(keys)]}
    hood = {"columns": ["function_name", "function_path", "function_start_line", "function_start_column", "depth"],
            "rows": [[name, defs[name][1].path if name in defs else "",
                      defs[name][1].start_line if name in defs else 0, 1, members[name]]
                     for name in walked.functions]}
    section = record.with_reasons(seeding.ledger.seeded_section(
        depth=settings.depth, seed_limit=settings.seed_limit, scope_seeds=scope_seeds, plan=plan,
        seed_functions=document, neighborhood=hood), reasons)
    gaps.extend(gap for gap in section["gaps"] if gap not in gaps)
    gaps[:] = list(dict.fromkeys(gaps))
    builder, path, fingerprint, shard = base._new_builder(
        unit, "analysis", case_id, "ir", artifacts, gaps, tool_identity, mapping["case_snapshot"])
    snapshot = unit.job.source_fingerprint
    target = unit.job.target_root or Path()
    entity_ids: dict[str, str] = {}
    for name, (pos, fn) in selected_defs.items():
        target_path = _function_path(mapping["root"], fn)
        location = locations[(pos, fn.linkage_name)]
        if _is_build_relative(fn.path) and location is None:
            pass
        elif target_path is None or not (target / target_path).is_file():
            continue
        compile_unit = subset[pos]["compile_unit_id"]
        identity_value = LogicalIdentity.derive(EntityKind.IR_ENTITY, mapping["case_snapshot"],
            {"compile_unit_id": compile_unit, "function": fn.linkage_name,
             "definition_line": fn.start_line})
        builder.add_entity(EntityRecord(identity_value, f"{pos}:{fn.linkage_name}", fn.name,
            f"define {fn.linkage_name}",
            {"kind": "function", "linkage_name": fn.linkage_name, "internal": fn.internal,
             "distance": members[name], "flow": fn.flow(), "seeded": True,
             **({"source_cfg": source_cfg[(pos, fn.linkage_name)].to_payload()}
                if (pos, fn.linkage_name) in source_cfg else {}),
             "project_id": mapping["project_id"], "compile_unit_id": compile_unit, "shard_id": shard},
            location))
        entity_ids[name] = identity_value.value
    declarations: dict[str, str] = {}
    for name in walked.functions:
        if name in defs:
            continue
        pos, linkage, display = unresolved[name]
        site = min(((_function_path(mapping["root"], fn), call.line or 1, fn.linkage_name)
                    for caller in callers.get(name, ()) if caller in members
                    for fn in (defs[caller][1],) for call in fn.calls if call.callee_linkage == linkage
                    if _function_path(mapping["root"], fn) is not None), default=None)
        if site is None or not (target / site[0]).is_file():
            continue
        identity_value = LogicalIdentity.derive(EntityKind.IR_ENTITY, mapping["case_snapshot"],
            {"project_id": mapping["project_id"], "declared": name, "site": [site[0], site[1]]})
        builder.add_entity(EntityRecord(identity_value, f"declared:{name}", display, f"declare {linkage}",
            {"kind": "declaration", "linkage_name": linkage, "compile_unit_id": subset[pos]["compile_unit_id"],
             "distance": members[name], "seeded": True,
             "project_id": mapping["project_id"], "shard_id": shard},
            base._location(snapshot, target, site[0], site[1], 1, ambiguous=True, method="ir-call-site")))
        declarations[name] = identity_value.value
    edges = 0
    seen: set[tuple[str, str]] = set()
    for name, (pos, fn) in selected_defs.items():
        source = entity_ids.get(name)
        if source is None:
            continue
        for call in fn.calls:
            callee = call_target(pos, call.callee_linkage, call.callee)
            if callee not in members:
                continue
            target_id = entity_ids.get(callee) or declarations.get(callee)
            if target_id is None or (source, target_id) in seen:
                continue
            seen.add((source, target_id))
            builder.add_relation(RelationRecord(RelationKind.CALLS, source, target_id, True, 1.0,
                                                payload={"mapping": "ir-direct-call", "line": call.line,
                                                         "callee_linkage": call.callee_linkage}))
            edges += 1
    ambiguous_members = sorted({linkage for key, linkage in ambiguous.items() if key in members})
    if ambiguous_members:
        gaps.append("ambiguous cross-translation-unit IR callees were not related: " +
                    ", ".join(ambiguous_members[:20]))
    blocks = sum(len(fn.blocks) for _, fn in selected_defs.values())
    handoff = {"neighborhood": {name: members[name] for name in walked.functions},
               "functions": {key: {"name": fn.name, "linkage_name": fn.linkage_name,
                                   "compile_unit_id": subset[pos]["compile_unit_id"]}
                             for key, (pos, fn) in selected_defs.items()},
               "function_units": {key: [selection.selected[pos]] for key, (pos, _) in selected_defs.items()},
               "seed_functions": [row[:4] for row in document["rows"]],
               # project-relative [path, first line, last line] of each neighborhood function: lets a
               # line-located producer (Clang-Tidy, the Static Analyzer) label what is inside it.
               "ranges": {key: [fn.path, fn.start_line, max(fn.end_line, fn.start_line)]
                          for key, (_, fn) in selected_defs.items()
                          if fn.start_line > 0 and not _is_build_relative(fn.path)}}
    return finish(section, builder=builder, path=path, fingerprint=fingerprint, shard=shard,
                  checkpointable=not failures and not cfg_gaps and not cfg_missing and not partial_timeout,
                  extras={"entity_count": len(builder.entities), "basic_block_count": blocks,
                          "call_edge_count": edges, "source_cfg_count": len(source_cfg), "handoff": handoff,
                          "handoff_sha256": hashlib.sha256(canonical_json(handoff)).hexdigest()})


def ast_result(unit: UnitContext, case_id: str, cataloged: Mapping[str, Any], settings: SeededSettings,
               plan: seeding.SeedPlan, ir_output: Mapping[str, Any] | None, executor_factory: Any) -> dict[str, Any]:
    base = _base()
    root = base._case_root(unit, case_id)
    scope_seeds = plan.for_scope(case_id)
    commands = cataloged["compile_commands"]
    mapping = cataloged["mapping"]
    clear_replay(unit, case_id, "ast")
    if not scope_seeds.seeds:
        return _skipped(unit, case_id, "ast", cataloged, settings, plan, scope_seeds)
    handoff = (ir_output or {}).get("handoff")
    identity = identity_values(settings, scope_seeds, ir=(ir_output or {}).get("handoff_sha256"))
    gaps: list[str] = []
    reasons: dict[tuple[str, int, int], str] = {}
    if not isinstance(handoff, Mapping) or not handoff.get("function_units"):
        # The AST is anchored to the IR neighborhood: without it nothing is replayed.
        gaps.append("ast_without_neighborhood: the seeded LLVM IR neighborhood is unavailable or empty, so "
                    "no Clang AST was replayed; this is a gap, not a clean result")
        reasons.update({seed.key: record.REASON_NOT_RUN for seed in scope_seeds.seeds})
        section = record.with_reasons(seeding.ledger.seeded_section(
            depth=settings.depth, seed_limit=settings.seed_limit, scope_seeds=scope_seeds, plan=plan), reasons)
        gaps.extend(gap for gap in section["gaps"] if gap not in gaps)
        builder, path, fingerprint, shard = base._new_builder(
            unit, "analysis", case_id, "ast", [cataloged["compile_database"]], gaps,
            {"tool": AREA["ast"], "status": "no-neighborhood", **identity}, mapping["case_snapshot"])
        return _publish(unit, case_id, "ast", cataloged, builder=builder, path=path, fingerprint=fingerprint,
                        shard=shard, gaps=gaps, section=section, coverage="partial",
                        extras={"entity_count": 0}, checkpointable=False)
    names_by_row: dict[int, list[str]] = {}
    linkages_by_row: dict[int, list[str]] = {}
    for name, rows in handoff["function_units"].items():
        function = handoff.get("functions", {}).get(name, {})
        for index in rows:
            names_by_row.setdefault(int(index), []).append(function.get("name", name))
            if function.get("linkage_name"):
                linkages_by_row.setdefault(int(index), []).extend(
                    (function["linkage_name"],
                     source_linkage(function.get("name", name), function["linkage_name"])))
    selected = sorted(names_by_row)[:settings.unit_limit]
    if len(names_by_row) > len(selected):
        gaps.append(f"{unit_selection.UNIT_LIMIT_REACHED}: unit_limit {settings.unit_limit} reached; "
                    f"{len(names_by_row) - len(selected)} translation unit(s) were not replayed for the AST")
    subset = [{**commands[index], "ast_filters": sorted(set(names_by_row[index])),
               "ast_linkages": sorted(set(linkages_by_row.get(index, ())))} for index in selected]
    replay, execution = base._run_replay_with_dedup(
        unit, case_id, cataloged, subset, "ast", executor_factory,
        write_subset_file=True,
    )
    from appsec_review.runtime import execution_safety as safety
    safety.failed_result(execution["timed_out"] or execution["oom_killed"] or execution["exit_code"] != 0,
                         "seeded AST execution failed", action="cpp.ast")
    tool_gap = None if execution["exit_code"] == 0 else f"{case_id} ast failed with exit {execution['exit_code']}"
    failures: dict[int, str] | None = None
    partial_timeout = False
    if not execution["timed_out"] and not execution["oom_killed"]:
        failures = base.replay_failures(root, "ast", subset)
        if execution["exit_code"] == 2 and failures:
            tool_gap = None
        elif tool_gap and failures:
            tool_gap += "; " + "; ".join(list(failures.values())[:5])
    else:
        reason_word = "timed out" if execution["timed_out"] else "ran out of memory"
        tool_gap = f"{case_id} ast {reason_word}"
        salvaged = base.replay_failures(root, "ast", subset, allow_partial=True, interruption_reason=reason_word)
        if salvaged is not None and len(salvaged) < len(subset):
            failures = salvaged
            partial_timeout = True
            tool_gap = None
            gaps.append(
                f"{case_id} ast {reason_word} after completing "
                f"{len(subset) - len(salvaged)} of {len(subset)} translation unit(s)"
            )
    if failures is None and tool_gap is None:
        safety.fail("seeded AST omitted its replay outcomes", action="cpp.ast")
        tool_gap = f"{case_id} ast replay receipt unusable"
    tool_identity = {"tool": "clang-18", "image": execution["image_id"], "callee_decl": 1,
                     "source_linkage": 1, **identity}
    artifacts = [execution["execution"], cataloged["compile_database"], replay]
    failures = dict(failures or {})
    builder, path, fingerprint, shard = base._new_builder(
        unit, "analysis", case_id, "ast", artifacts, gaps, tool_identity, mapping["case_snapshot"])
    parsed_units: dict[int, set[str]] = {}
    bounded_units: set[int] = set()
    count = 0 if tool_gap else base._add_ast_entities(
        unit, case_id, {**cataloged, "compile_commands": subset}, failures, builder, shard, gaps,
        parsed_units, bounded_units)
    failed_rows = {selected[pos] for pos in failures}
    bounded_rows = {selected[pos] for pos in bounded_units}
    resolved_rows = set(selected) if not tool_gap else set()
    # A seed is resolved for the AST when its function was dumped by a unit that replayed cleanly.
    functions: dict[tuple[str, int, int], list[str]] = {}
    for row in handoff["seed_functions"]:
        functions.setdefault(tuple(row[:3]), []).append(row[3])
    document = {"columns": ["seed_path", "seed_start_line", "seed_end_line", "function_name"],
                "rows": []}

    rows_by_linkage: dict[str, set[int]] = {}
    for pos, linkages in parsed_units.items():
        row_idx = selected[pos]
        for linkage in linkages:
            rows_by_linkage.setdefault(linkage, set()).add(row_idx)

    def dumped_rows(name):
        function = handoff.get("functions", {}).get(name, {})
        linkage = function.get("linkage_name")
        if not isinstance(linkage, str) or not linkage:
            return set()
        return (rows_by_linkage.get(linkage, set())
                | rows_by_linkage.get(source_linkage(function.get("name", name), linkage), set()))

    for seed in scope_seeds.seeds:
        for name in functions.get(seed.key, ()):
            rows = set(handoff["function_units"].get(name, ()))
            if rows & resolved_rows & dumped_rows(name) - failed_rows:
                document["rows"].append([*seed.key, name])
            elif rows & resolved_rows & bounded_rows - failed_rows:
                # A later bound cannot erase a missing requested linkage for the same seed.
                reasons.setdefault(seed.key, "ast_detail_limit")
                gaps.append(f"ast_function_bounded: {name} was not observed before the AST node-detail limit")
            else:
                reasons[seed.key] = record.REASON_RUN_FAILED
                if rows & resolved_rows - failed_rows:
                    gaps.append(f"ast_function_unavailable: {name} was not present in the parsed AST")
    hood = {"columns": ["function_name", "function_path", "function_start_line", "function_start_column", "depth"],
            "rows": [[name, "", 0, 1, depth] for name, depth in sorted(handoff["neighborhood"].items(),
                                                                       key=lambda item: (item[1], item[0]))
                     if set(handoff["function_units"].get(name, ())) & resolved_rows & dumped_rows(name) - failed_rows]}
    section = record.with_reasons(seeding.ledger.seeded_section(
        depth=settings.depth, seed_limit=settings.seed_limit, scope_seeds=scope_seeds, plan=plan,
        seed_functions=document, neighborhood=hood), reasons)
    for gap in (ir_output or {}).get("seeded", {}).get("gaps", ()):
        if gap.startswith((walk.LIMIT_REACHED, walk.DEPTH_REACHED, walk.FRONTIER)) and gap not in gaps:
            gaps.append(gap)
    if tool_gap:
        gaps.append(tool_gap)
    gaps.extend(gap for gap in section["gaps"] if gap not in gaps)
    if tool_gap:
        return _publish(unit, case_id, "ast", cataloged, builder=builder, path=path, fingerprint=fingerprint,
                        shard=shard, gaps=gaps, section=section, coverage="unavailable",
                        extras={"entity_count": 0}, checkpointable=False)
    gaps[:] = list(dict.fromkeys(gaps))
    return _publish(unit, case_id, "ast", cataloged, builder=builder, path=path, fingerprint=fingerprint,
                    shard=shard, gaps=gaps, section=section, coverage="partial",
                    extras={"entity_count": count},
                    checkpointable=not failures and not partial_timeout and record.REASON_RUN_FAILED not in reasons.values())
