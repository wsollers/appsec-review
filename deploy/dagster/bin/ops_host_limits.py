"""``ops.py host-limits``: the memory limits and CodeQL settings that fit this machine, next to its current ones.

It prints and changes nothing. From ``.env`` it takes the named, non-secret keys below and no others.
"""
from __future__ import annotations

from collections.abc import Iterable, Mapping
from pathlib import Path
import tomllib
from typing import Any

from ops_readiness import CAPACITY_SETTINGS

EXCLUSIONS = "APPSEC_REVIEW_EXCLUSIONS_FILE"
OVERLAY = "APPSEC_REVIEW_CONFIG_OVERLAY"
KEYS = (*(item.variable for item in CAPACITY_SETTINGS), EXCLUSIONS, OVERLAY)


def named_values(path: Path, names: Iterable[str]) -> dict[str, str]:
    """The values of ``names`` in an env file. Other lines are neither kept nor shown."""
    wanted, found = frozenset(names), {}
    if path.is_file():
        with path.open(encoding="utf-8") as lines:
            for line in lines:
                name, separator, value = line.partition("=")
                if separator and name in wanted:
                    found[name] = value.strip()
    return found


def _table(path: Path, *keys: str) -> Mapping[str, Any]:
    try:
        value: Any = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    for key in keys:
        value = value.get(key, {}) if isinstance(value, Mapping) else {}
    return value if isinstance(value, Mapping) else {}


def report(root: Path, *, cpus: int, memory_bytes: int, physical_bytes: int | None = None) -> str:
    from appsec_review.runtime.host_sizing import GIB, host_limits

    limits = host_limits(cpus=cpus, memory_bytes=memory_bytes, physical_bytes=physical_bytes)
    env = named_values(root / "deploy" / "dagster" / ".env", KEYS)
    settings = ("jobs", "job_codeql_analysis", "settings")
    layers = [root / "appsec-review.toml"]
    if (overlay := env.get(OVERLAY)) and overlay != "none":
        layers.append(root / "test" / "acceptance" / overlay)
    if local := env.get(EXCLUSIONS):
        layers.append(root / local)
    codeql: dict[str, Any] = {}
    budget: dict[str, Any] = {}
    for layer in layers:
        codeql.update(_table(layer, *settings))
        budget.update(_table(layer, "review_policy", "resources"))
    windows = codeql.get("windows_analysis")
    windows = windows if isinstance(windows, Mapping) and windows.get("enabled") is True else None

    wanted = {"code_location_memory": (f"{limits.code_location_gib}g", "code_location"),
              "slice_memory": (f"{limits.slice_gib}G", "slice"),
              "services_slice_memory": (f"{limits.services_gib}G", "services"),
              "actions_slice_memory": (f"{limits.actions_gib}G", "actions")}
    rows = [(item.variable, wanted[item.key][0], env.get(item.variable) or f"{item.default} (default)",
             limits.reasons[wanted[item.key][1]]) for item in CAPACITY_SETTINGS]
    rows += [("review_policy.resources.cpu", limits.budget_cpu, budget.get("cpu"), limits.reasons["budget"]),
             ("review_policy.resources.memory_mb", limits.budget_mb, budget.get("memory_mb"), limits.reasons["budget"])]
    if windows is None:
        chosen, prefix, current = (limits.codeql_threads, limits.codeql_ram_mb, limits.codeql_concurrency), "", codeql
        why = limits.reasons["codeql"]
    else:
        chosen = (limits.windows_threads, limits.windows_ram_mb, limits.windows_concurrency)
        prefix, current, why = "windows_analysis.", windows, limits.reasons["windows"]
    rows += [("CodeQL threads", chosen[0], codeql.get("threads"), why),
             ("CodeQL ram_mb", chosen[1], codeql.get("ram_mb"), why),
             (f"CodeQL {prefix}concurrency", chosen[2], current.get("concurrency", 1), why)]

    lines = [f"This machine: {cpus} processors, {memory_bytes / GIB:.1f} GiB seen by Linux"
             + (f", {physical_bytes / GIB:.0f} GiB in the computer" if physical_bytes else ""), ""]
    shown = [("setting", "recommended", "now", "why"),
             *((name, str(new), "not set" if now is None else str(now), why) for name, new, now, why in rows)]
    widths = [max(len(row[column]) for row in shown) for column in range(3)]
    lines += ["  ".join([*(row[column].ljust(widths[column]) for column in range(3)), row[3]]) for row in shown]
    lines += ["", *(f"warning: {item}" for item in limits.warnings)]
    if limits.budget_mb < (budget.get("memory_mb") or 0):
        lines.append("warning: review_policy.resources is larger than this machine; a capacity overlay can lower it, "
                     "and every tool's own reservation must fit in the lower number")
    if windows is not None and physical_bytes is None:
        lines.append("warning: the computer's whole memory is not known here, so the Windows containers are sized "
                     "too small; give it with --physical-memory-gb, or run the PowerShell twin on Windows")
    lines.append("Nothing was changed. The memory limits belong in deploy/dagster/.env; apply them with "
                 "scripts/configure-wsl-slices.sh and a stack restart while no review runs.")
    return "\n".join(lines)
