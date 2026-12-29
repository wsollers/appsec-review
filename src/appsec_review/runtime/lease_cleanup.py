"""Release resource leases left behind by finished reviews, after removing their containers.

``review-start`` and ``review-stop`` run this inside the code-location container, where the lease
owners' process ids are meaningful and every configured Docker engine is reachable. A lease is
released only when its owner process is gone and each container it recorded is confirmed absent
from the engine that ran it.
"""
from __future__ import annotations

import json
import subprocess
import sys
from collections.abc import Callable, Iterable
from pathlib import Path

from .resources import ResourceAdmission, _scan_lease_dir, process_identity

SCHEMA = "appsec-review/lease-cleanup/1"
Owner = tuple[int, str, str | None]


def recorded_leases(metadata_root: Path) -> dict[str, dict]:
    root = metadata_root.resolve() / "resource-admission"
    path = root / "leases.json"
    state = json.loads(path.read_text(encoding="utf-8")) if path.is_file() else {}
    return {**state.get("leases", {}), **_scan_lease_dir(root / "leases")}


def owner(entry: dict) -> Owner | None:
    """The lease's owner, or ``None`` when the entry must be kept."""
    if "persistent" in entry or entry.get("builds") or not entry.get("process_identity"):
        return None
    return int(entry["pid"]), entry["process_identity"], entry.get("dispatch")


def finished(entry: dict) -> bool:
    return (bool(entry.get("owner_finished"))
            or process_identity(int(entry["pid"])) != entry["process_identity"])


def _run(argv: list[str]) -> subprocess.CompletedProcess:
    try:
        return subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True, text=True,
                              errors="replace", timeout=300, check=False)
    except (OSError, subprocess.TimeoutExpired) as error:
        return subprocess.CompletedProcess(argv, 1, "", type(error).__name__)


def remove_container(name: str, run: Callable[[list[str]], subprocess.CompletedProcess] = _run) -> bool:
    """Remove one recorded container; true only when its own engine reports it absent.

    Windows executors record ``<docker context>:<name>``. A name recorded against a bare engine
    address has no context to query, so it stays unconfirmed.
    """
    context, _, container = name.rpartition(":")
    if "/" in context or context == "windows":
        return False
    docker = ["docker", *(("--context", context) if context else ())]
    run([*docker, "rm", "--force", "--volumes", container])
    inspected = run([*docker, "container", "inspect", "--format", "{{.Id}}", container])
    return inspected.returncode != 0 and "No such" in inspected.stderr


def release(metadata_root: Path, owners: Iterable[Owner], *, dry_run: bool = False,
            remove: Callable[[str], bool] = remove_container) -> dict:
    """Release the named owners' leases that are finished; report what was kept and why."""
    wanted = {tuple(item) for item in owners}
    dead = {lease_id: entry for lease_id, entry in recorded_leases(metadata_root).items()
            if owner(entry) in wanted and finished(entry)}
    result = {"schema": SCHEMA, "dry_run": dry_run, "released": sorted(dead), "unconfirmed": []}
    if dry_run or not dead:
        return result
    # Containers are removed before the ledger lock is taken, so running reviews are not held up.
    names = sorted({name for entry in dead.values() for name in entry.get("containers", ())})
    absent = {name for name in names if remove(name)}
    confirmed = {owner(entry) for entry in dead.values()}
    released = ResourceAdmission(metadata_root, None).reconcile(  # type: ignore[arg-type]
        lambda name: name in absent, confirmed_removed=lambda name: name in absent,
        confirmed_cleanup=lambda entry: all(name in absent for name in entry.get("containers", ())),
        lease_filter=lambda entry: owner(entry) in confirmed)
    result["released"] = sorted(released)
    result["unconfirmed"] = sorted(set(names) - absent)
    return result


def main(argv: list[str]) -> int:
    request = json.loads(argv[0])
    print(json.dumps(release(Path(request["metadata_root"]), request["owners"], dry_run=bool(request["dry_run"])),
                     sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
