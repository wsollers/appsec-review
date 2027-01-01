#!/usr/bin/env python3
"""Archive finished review runs in the private GitHub repository, then free their space.

    run-upkeep.py archive                 show what would be archived and deleted (changes nothing)
    run-upkeep.py archive --apply         archive, compare the uploaded copy, delete the originals
    run-upkeep.py tests [--apply]         old output of tests in test/tmp
    run-upkeep.py images [--apply]        temporary Docker images nothing refers to
    run-upkeep.py idle                    exit 3 with the reasons while the machine is in use
    run-upkeep.py stop | start            stop the Dagster stack, or start it if it is not up and check the host
    run-upkeep.py restore RUN [--into DIR]

On Windows, ``run-upkeep.ps1`` runs all of it and also compacts the WSL disk. This part needs only
Linux, Python 3.10 and ``GH_TOKEN``, so a workflow could call it unchanged.
See docs/operations/run-archive-and-disk-upkeep.md.
"""
from __future__ import annotations

import argparse
import base64
from collections.abc import Callable, Iterable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timezone
import fcntl
from functools import cache
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import shutil
import socket
import stat
import struct
import subprocess
import sys
import time
from typing import Any
import urllib.error
import urllib.parse
import urllib.request
import zipfile

OK, FAILED, REFUSED = 0, 1, 3
ALLOWED_OWNER = "william-sollers_xbox"      # game data may be uploaded to this account only
DEFAULT_REPOSITORY = f"{ALLOWED_OWNER}/appsec-review-run-data"
API = "https://api.github.com"
PART_BYTES = 2_000_000_000                  # GitHub accepts release files below 2 GiB
OWN_CHECKOUT = Path(__file__).resolve().parents[1]
CHUNK = 1 << 20
RETRY_SECONDS = (5, 30, 120)
IDLE_CHECK_SECONDS = 10
QUIET_MINUTES = 15                          # nothing is deleted before the machine was unused for this long
TEST_HOURS = 24                             # test output goes when nothing in it changed for this long
MARKER_SCHEMA = "appsec-review/run-archive/1"
MARKER, KEEP = "ARCHIVED.json", "KEEP"
SUMS, MANIFEST = "SHA256SUMS.txt", "manifest.json"
RUN_ID = re.compile(r"\d{4}-\d{2}-\d{2}-\d{4}")
PLACE = re.compile(r"[/\\]|runs|path", re.IGNORECASE)     # in front of a run ID: it names the run's folder
RESERVED = {"metadata", "run-readiness"}
FINISHED = {"SUCCEEDED", "COMPLETED_WITH_GAPS"}
REPORT_JOB = "job_final_report_publication"
FEED_JOB = "job_third_party_data_sync"
STATE = Path("~/.config/appsec-review/upkeep").expanduser()
PRODUCTS = "products"                       # in STATE: what may be uploaded, one name per line
REFERENCE_FOLDERS = "reference-folders"     # in STATE: other folders that use runs or test output, one path per line
DOCKER_SOCKET = "/var/run/docker.sock"

# What stays on this machine after a run was archived: its reports, verdicts and job records. Later
# comparisons and the finding history read exactly these (reporting/suite, model_comparison_report).
KEPT_DATA = {"configuration", "provenance", "orchestration", "recovery", "telemetry", "efficacy", "verification"}
KEPT_RECORDS = {"status.json", "claim.json", "gaps.jsonl"}
KEPT_OUTPUT = {
    "job_inference_security_review", "job_independent_review_club", REPORT_JOB, "job_final_publication_gate",
    "job_poc_generation", "job_remediation_planning", "job_remediation_validation", "job_lean_formalization",
    "job_lean_finding_verification", "job_target_catalog",
}


class UpkeepError(Exception):
    """A failure the operator should read about."""


class Refused(UpkeepError):
    """Something is in use or not allowed; nothing was changed."""


class SecretFound(UpkeepError):
    pass


class NotChosen(UpkeepError):
    """The run has to stay after all; that is no failure."""


def say(text: str = "") -> None:
    print(text, flush=True)


def gib(size: int) -> str:
    return f"{size / 2**30:.2f} GiB"


def now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def load(path: Path) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return value if isinstance(value, dict) else {}


def write_atomic(path: Path, text: str) -> None:
    temporary = path.with_name(path.name + ".new")
    with temporary.open("w", encoding="utf-8") as stream:
        stream.write(text)
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(temporary, path)


def lines_of(path: Path) -> list[str]:
    """The entries of a list, one per line; '#' starts a comment."""
    return [item for line in path.read_text(encoding="utf-8-sig").splitlines() if (item := line.partition("#")[0].strip())]


def host_list(name: str) -> list[str]:
    """A list the operator keeps on this machine."""
    path = STATE / name
    return lines_of(path) if path.is_file() else []


NOT_APPROVED = "it could go, but the file of --only doesn't name it"


def approved(args: argparse.Namespace) -> set[str] | None:
    """What --only allows to go, or None without that option. An empty file allows nothing."""
    return None if args.only is None else {os.path.expanduser(name) for name in lines_of(Path(args.only).expanduser())}


def say_unused(only: set[str] | None, found: Iterable[str]) -> None:
    for name in sorted((only or set()) - set(found)):
        say(f"Named by the file of --only, but there is nothing to delete: {name}")


def file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        while chunk := stream.read(CHUNK):
            digest.update(chunk)
    return digest.hexdigest()


# -- runs -------------------------------------------------------------------------------------------
@dataclass(frozen=True)
class Run:
    checkout: Path
    path: Path

    @property
    def run_id(self) -> str:
        return self.path.name

    @property
    def label(self) -> str:
        return f"{self.checkout.name}/{self.path.relative_to(self.checkout / 'runs').as_posix()}"

    @property
    def source(self) -> str:
        return f"{socket.gethostname()}:{self.path}"

    @property
    def product(self) -> str:
        if self.path.parent.name != "runs":
            name = self.path.parent.name
        else:
            name = Path(str(load(self.path / "run.json").get("target_root") or "feed-sync")).name
        return re.sub(r"[^A-Za-z0-9._-]+", "-", name) or "unknown"

    @property
    def products(self) -> list[str]:
        """What the run reviewed: its product folder and the name of its target."""
        folder = self.path.parent.name if self.path.parent.name != "runs" else ""
        target = Path(str(load(self.path / "run.json").get("target_root") or "")).name
        return [name for name in dict.fromkeys((folder, target)) if name]


@dataclass(frozen=True)
class Entry:
    rel: str
    kind: str               # file, dir or link
    size: int
    mtime_ns: int
    mode: int
    target: str = ""
    inode: int = 0


@dataclass
class Choice:
    run: Run
    note: str
    review: bool = True     # false for a run that only fetched feed data
    size: int = 0
    stays: int = 0


def copies_at_home() -> Iterator[Path]:
    """The clones and copies of this repository anywhere in the home folder.

    It looks only at folder names, because reading files would fill WSL's memory, and not into run folders, which hold
    most of the folders. One that this user can't open is passed over: no run of this user can use what is in it.
    """
    for place, folders, _ in os.walk(Path.home()):
        if "src" in folders and os.path.isdir(f"{place}/src/appsec_review"):
            folders.clear()
            yield Path(place)
        else:
            folders[:] = [name for name in folders if not RUN_ID.fullmatch(name)]


def all_checkouts(projects: Path) -> list[Path]:
    """Every checkout that may refer to a run or an image: in the projects or home folder, or a Git worktree of those."""
    found = {folder for folder in projects.iterdir()
             if folder.is_dir() and (folder.name.startswith("appsec-review") or (folder / "containers/catalog.toml").is_file())}
    found |= set(copies_at_home())
    listed: set[Path] = set()
    for folder in sorted(found):
        if folder in listed or not (folder / ".git").exists():
            continue
        result = subprocess.run(["git", "-C", str(folder), "worktree", "list", "--porcelain"], text=True,
                                capture_output=True, check=False)
        if result.returncode != 0:
            raise UpkeepError(f"the worktrees of {folder} can't be listed: {result.stderr.strip()}")
        listed |= {Path(line[9:]) for line in result.stdout.splitlines() if line.startswith("worktree ")}
    return sorted(found | {folder for folder in listed if folder.is_dir()})


def find_runs(projects: Path) -> list[Run]:
    """The runs this step may archive: those of the checkouts named appsec-review*."""
    return runs_of(projects.glob("appsec-review*"))


def runs_of(checkouts: Iterable[Path]) -> list[Run]:
    """All runs of these checkouts. A folder that can't be looked into may hide a run that is needed."""
    folders = sorted(checkouts)
    own = {folder for folder in folders if not folder.is_symlink()}
    runs: list[Run] = []
    for checkout in folders:
        root = checkout / "runs"
        if checkout.is_symlink():
            if checkout.is_dir() and checkout.resolve() not in own and root.is_dir():
                raise UpkeepError(f"{checkout} is a link to a folder with runs outside the projects folder")
            continue
        for folder in run_folders(root):
            if RUN_ID.fullmatch(folder.name):
                runs.append(Run(checkout, folder))
            else:
                runs += [Run(checkout, child) for child in run_folders(folder) if RUN_ID.fullmatch(child.name)]
    return runs


def run_folders(root: Path) -> list[Path]:
    if root.is_symlink():
        raise UpkeepError(f"{root} is a link; its runs can't be checked")
    if not root.exists():
        return []
    found = []
    for entry in sorted(root.iterdir()):
        if entry.name in RESERVED or entry.name.startswith(".") or not entry.is_dir():
            continue
        if entry.is_symlink():
            raise UpkeepError(f"{entry} is a link; its runs can't be checked")
        found.append(entry)
    return found


def scan(root: Path) -> list[Entry]:
    entries: list[Entry] = []
    folders = [root]
    while folders:
        for item in os.scandir(folders.pop()):
            info = item.stat(follow_symlinks=False)
            rel = os.path.relpath(item.path, root)
            if rel == MARKER:
                continue
            if stat.S_ISLNK(info.st_mode):
                entries.append(Entry(rel, "link", 0, info.st_mtime_ns, info.st_mode, os.readlink(item.path)))
            elif stat.S_ISDIR(info.st_mode):
                entries.append(Entry(rel, "dir", 0, 0, info.st_mode))
                folders.append(Path(item.path))
            elif stat.S_ISREG(info.st_mode):
                entries.append(Entry(rel, "file", info.st_size, info.st_mtime_ns, info.st_mode, "", info.st_ino))
            else:
                raise UpkeepError(f"{item.path} is neither a file, a folder nor a link")
    return sorted(entries, key=lambda entry: entry.rel)


def fingerprint(entries: Iterable[Entry]) -> str:
    digest = hashlib.sha256()
    for entry in entries:
        digest.update(json.dumps([entry.rel, entry.kind, entry.size, entry.mtime_ns, entry.mode, entry.target]).encode())
    return digest.hexdigest()


def stays_here(rel: str, has_summary: bool) -> bool:
    parts = rel.split("/")
    if len(parts) == 1:
        return True
    if parts[0] == "data":
        if parts[1] == "logs" and len(parts) > 2:
            return parts[2] == "cyber-filter-rejections" or (parts[2] == "pipeline.jsonl" and not has_summary)
        return parts[1] in KEPT_DATA
    if parts[0] == "jobs" and len(parts) > 3:
        if parts[3] == "current" or (len(parts) == 5 and parts[4] in KEPT_RECORDS):
            return True
        if len(parts) > 5 and parts[1] in KEPT_OUTPUT:
            return parts[4] == "out" or (parts[4] == "cells" and parts[1] == "job_inference_security_review")
    return False


def last_event(log: Path, names: set[str]) -> dict[str, Any] | None:
    """The last of the named events; the log can be gigabytes, so it is read from the end."""
    needles = [name.encode() for name in names]
    try:
        stream = log.open("rb")
    except OSError:
        return None
    with stream:
        end = stream.seek(0, os.SEEK_END)
        rest = b""
        while end > 0:
            start = max(0, end - CHUNK)
            stream.seek(start)
            data = stream.read(end - start) + rest
            end = start
            cut = data.find(b"\n") + 1 if start else 0
            if start and not cut:
                rest = data
                continue
            hit = any(needle in data for needle in needles)
            for line in reversed(data[cut:].splitlines()) if hit else ():
                if any(needle in line for needle in needles):
                    try:
                        event = json.loads(line)
                    except ValueError:
                        continue
                    if event.get("event_type") in names:
                        return event
            rest = data[:cut]
    return None


def completion(run: Run) -> tuple[bool, str, bool]:
    """Whether the run is really over, the text to show, and whether it did more than fetch feed data."""
    jobs = {folder.name for folder in (run.path / "jobs").glob("*")}
    for plan in (run.path / "data/configuration/graphs").glob("*.json"):
        jobs |= set(load(plan).get("jobs") or {"unknown"})
    review = jobs != {FEED_JOB}
    event = last_event(run.path / "data/logs/pipeline.jsonl",
                       {"RUN_COMPLETED", "RUN_STARTED", "GRAPH_STARTED", "RUN_GRAPH_SNAPSHOT"})
    if event is None or event["event_type"] != "RUN_COMPLETED":
        return False, "not finished", review
    status = str((event.get("details") or {}).get("completion_status"))
    if status not in FINISHED:
        return False, f"not finished: ended as {status}", review
    if REPORT_JOB in jobs:
        report = load(run.path / "jobs" / REPORT_JOB / "default/current/status.json").get("terminal_status")
        if report not in FINISHED:
            return False, f"not finished: no published final report ({report or 'none'})", review
    elif review:
        return False, "partial run without a final report", review
    return True, f"{status} on {str(event.get('timestamp'))[:10]}", review


def named_in_settings(checkout: Path) -> Iterator[tuple[str, str]]:
    """Runs a settings file names as a source of earlier databases (review_policy.predecessor_databases)."""
    skipped = {".git", ".venv", "runs", "old", "data", "test", "tests", "node_modules"}
    for folder, folders, files in os.walk(checkout):
        folders[:] = [name for name in folders if name not in skipped]
        for name in files:
            if name.endswith(".toml"):
                path = Path(folder, name)
                try:
                    text = path.read_text(encoding="utf-8", errors="replace")
                except FileNotFoundError:       # tests and other sessions delete their copies at any time
                    continue
                if "predecessor_databases" in text:
                    yield from ((found, f"{path} names it in predecessor_databases") for found in RUN_ID.findall(text))


@cache
def run_ids_in(path: Path, size: int, mtime_ns: int) -> frozenset[str]:
    """The run IDs in a file; size and time are only there to read a changed file again."""
    found: set[bytes] = set()
    tail = b""
    with path.open("rb") as stream:
        while chunk := stream.read(CHUNK):
            window = tail + chunk
            found |= set(re.findall(RUN_ID.pattern.encode(), window))
            tail = window[-14:]
        os.posix_fadvise(stream.fileno(), 0, 0, os.POSIX_FADV_DONTNEED)     # see pack()
    return frozenset(item.decode() for item in found)


def everything_below(root: Path) -> Iterator[Path]:
    """Everything below a folder. A part that can't be read may name something that is still needed."""
    folders = [root]
    while folders:
        folder = folders.pop()
        try:
            items = sorted(folder.iterdir())
        except FileNotFoundError:
            continue
        except PermissionError as error:
            # The kernel keeps this empty folder of an overlay mount closed.
            if folder.name == folder.parent.name == "work" and stat.S_IMODE(folder.lstat().st_mode) == 0:
                continue
            raise UpkeepError(f"{folder} can't be read, so it is unknown what it refers to") from error
        for item in items:
            if item.is_dir() and not item.is_symlink():
                folders.append(item)
            yield item


@cache
def copied_sources(folder: Path) -> Path | None:
    """The top of the copy of this repository that a folder belongs to."""
    if (folder / "src/appsec_review").is_dir():
        return folder
    return copied_sources(folder.parent) if folder != folder.parent else None


@cache
def lines_in(path: Path) -> frozenset[str] | None:
    """The lines of a file of this checkout; read once, because reading it takes long if it is on a Windows disk."""
    return frozenset(path.read_text(encoding="utf-8", errors="replace").splitlines()) if path.is_file() else None


def own_version(path: Path) -> frozenset[str] | None:
    """This checkout's version of a file from the docs, sources or tests of a copy of this repository."""
    top = copied_sources(path.parent)
    if top is None or path.suffix == ".toml":
        return None
    rel = path.relative_to(top)
    return lines_in(OWN_CHECKOUT / rel) if rel.parts[0] in {"docs", "src", "tests"} else None


def without_examples(path: Path, known: frozenset[str]) -> Iterator[str]:
    """The run IDs in a file, except the examples this repository itself has in it.

    An ID is an example only if its whole line stands in this checkout's version too and nothing in front of it
    looks like the place of a run. Anything else may be a run that somebody uses.
    """
    before = ""
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        for match in RUN_ID.finditer(line):
            ahead = line[:match.start()]
            if not ahead.strip(" \t\"'"):
                ahead = before              # an argument on a line of its own
            if line not in known or PLACE.search(ahead):
                yield match[0]
        before = line if line.strip() else before


def run_ids_below(root: Path) -> Iterator[tuple[str, Path]]:
    """Run IDs in the names, contents and link targets below a folder, each with its place."""
    for path in everything_below(root):
        text = path.name
        try:
            if path.is_symlink():
                text += f" {os.readlink(path)} {os.path.realpath(path)}"
            elif path.is_file() and (own := own_version(path)) is not None:
                text += " ".join(["", *without_examples(path, own)])
            elif path.is_file():
                info = path.stat()
                yield from ((found, path) for found in run_ids_in(path, info.st_size, info.st_mtime_ns))
        except FileNotFoundError:
            continue
        except PermissionError as error:
            raise UpkeepError(f"{path} can't be read, so it is unknown what it refers to") from error
        yield from ((found, path) for found in RUN_ID.findall(text))


def reference_folders() -> list[Path]:
    folders = []
    for name in host_list(REFERENCE_FOLDERS):
        folder = Path(name).expanduser()
        if not folder.is_dir():
            raise UpkeepError(f"{STATE / REFERENCE_FOLDERS} lists {name}, which is no folder")
        folders.append(folder.resolve())
    return folders


def used_runs(projects: Path) -> dict[str, str]:
    """Run IDs that something on this machine still refers to, each with the reason."""
    used: dict[str, str] = {}
    checkouts = all_checkouts(projects)
    for checkout in checkouts:
        for run_id, reason in named_in_settings(checkout):
            used.setdefault(run_id, reason)
    for run in runs_of(checkouts):
        if load(run.path / MARKER):
            continue
        for run_id, _ in run_ids_below(run.path / "data/configuration"):
            if run_id != run.run_id:
                used.setdefault(run_id, f"the configuration of {run.label} names it")
    for folder in reference_folders():
        for run_id, place in run_ids_below(folder):
            used.setdefault(run_id, f"{place} refers to it")
    return used


def missing_reference_folders() -> str | None:
    """Why nothing may be deleted yet: an unknown user of a run or an image would go unnoticed."""
    path = STATE / REFERENCE_FOLDERS
    if path.is_file():
        return None
    return (f"{path} does not exist. It lists the folders outside the appsec-review checkouts whose files use runs, "
            "images or test output, one path per line, so that those stay. Create it, empty if there is no such folder.")


def not_allowed(run: Run, review: bool, allowed: Iterable[str]) -> str | None:
    """Why the run may not leave this machine: it holds copies of the source code it reviewed."""
    if review and not run.products:
        return "it does not record what it reviewed, so it can't be uploaded"
    missing = [name for name in run.products if name not in allowed]
    return f"not allowed to be uploaded: {', '.join(missing)} is not listed in {STATE / PRODUCTS}" if missing else None


def named_runs(runs: list[Run], option: str, names: Iterable[str]) -> set[Run]:
    """The runs an option names; a mistyped name must not go unnoticed."""
    named: set[Run] = set()
    for name in names:
        found = [run for run in runs if name in (run.run_id, run.label)]
        if len(found) != 1:
            shown = ", ".join(run.label for run in found) or "none"
            raise UpkeepError(f"{option} {name} must name exactly one run; found: {shown}")
        named.add(found[0])
    return named


def choose(projects: Path, also: Iterable[str], spared: Iterable[str] = (),
           only: set[str] | None = None) -> tuple[list[Choice], list[Choice]]:
    """Runs to archive and runs that stay, each with the reason."""
    runs = find_runs(projects)
    wanted, restarted = named_runs(runs, "--also", also), named_runs(runs, "--except", spared)
    allowed = host_list(PRODUCTS)
    todo: list[Choice] = []
    kept: list[Choice] = []
    used: dict[str, str] | None = None
    for run in runs:
        marker = load(run.path / MARKER)
        if marker.get("complete"):
            continue
        cut_off = "; archived, but its deletion was interrupted" if marker else ""
        keep = run.path / KEEP
        if keep.exists():
            reason = " ".join(keep.read_text(encoding="utf-8", errors="replace").split())
            kept.append(Choice(run, f"{KEEP}: {reason or 'no reason given'}{cut_off}"))
            continue
        if run in restarted:
            kept.append(Choice(run, f"it is about to be restarted{cut_off}"))
            continue
        if marker:
            finished, note, review = True, "archived; its deletion was interrupted", bool(marker.get("review"))
        elif (run.path / MARKER).exists():
            finished, note, review = False, f"its {MARKER} can't be read", True
        else:
            finished, note, review = completion(run)
        if not finished and (run not in wanted or (run.path / MARKER).exists()):
            kept.append(Choice(run, note, review))
            continue
        if refusal := not_allowed(run, review, allowed):
            kept.append(Choice(run, f"{refusal}{cut_off}", review))
            continue
        if used is None:
            used = used_runs(projects)
        if run.run_id in used:
            kept.append(Choice(run, f"{used[run.run_id]}{cut_off}", review))
            continue
        if only is not None and run.label not in only:
            kept.append(Choice(run, f"{NOT_APPROVED}{cut_off}", review))
            continue
        todo.append(Choice(run, note if finished else f"{note}; named with --also", review))
    return todo, kept


def require_chosen(args: argparse.Namespace, run: Run) -> None:
    """Uploading takes hours; a run that somebody needs by now stays."""
    if missing := missing_reference_folders():
        raise Refused(missing)
    todo, kept = choose(Path(args.projects).expanduser(), args.also, args.spared, approved(args))
    if not any(choice.run == run for choice in todo):
        raise NotChosen(next((choice.note for choice in kept if choice.run == run), "it is no longer there"))


def measure(choice: Choice) -> None:
    summary = (choice.run.path / "data/telemetry/summary.json").is_file()
    try:
        files = [entry for entry in scan(choice.run.path) if entry.kind == "file"]
    except (UpkeepError, OSError) as error:
        choice.note += f"; can't be read: {error}"
        return
    # Several names of one file (hard links) take its space once.
    choice.size = sum({entry.inode: entry.size for entry in files}.values())
    choice.stays = sum({entry.inode: entry.size for entry in files if stays_here(entry.rel, summary)}.values())


# -- is the machine in use --------------------------------------------------------------------------
IDLE_PROGRAMS = {"systemd", "(sd-pam)", "sshd", "sshd-session", "login", "sleep", "dbus-daemon", "ssh-agent", "gpg-agent",
                 "copilotd", "copilot"}
SHELLS = {"bash", "sh", "zsh", "dash", "fish"}
WSL_PROGRAMS = {"init", "plan9"}            # WSL's own, run by root
IN_CONTAINER = re.compile(r"docker-[0-9a-f]{64}|/docker/[0-9a-f]{64}")
SYSTEM_SERVICE = re.compile(r":/(system\.slice|init\.scope)(/|$)", re.MULTILINE)


def holds() -> list[str]:
    folder = STATE / "holds"
    found = sorted(folder.iterdir()) if folder.is_dir() else []
    return [f"hold by {path.name}: {' '.join(path.read_text(encoding='utf-8', errors='replace').split()) or 'no reason given'}"
            for path in found if path.is_file()]


def program(arguments: list[str], comm: str) -> str | None:
    """The name to show for a process, or None when it only waits."""
    first = arguments[0] if arguments else comm
    name = os.path.basename(first.split(" ")[0].rstrip(":").lstrip("-")) or comm
    if name in IDLE_PROGRAMS or (name in SHELLS and len(arguments) < 2):
        return None
    script = next((item for item in arguments[1:] if not item.startswith("-") and " " not in item), "")
    return f"{name} {os.path.basename(script)}".strip()


def working_processes(proc: Path = Path("/proc")) -> list[str]:
    """Programs outside containers and system services, other than this one and those that only wait.

    Only this process and the ones that started it are left out; what can't be checked counts as working.
    """
    own = {os.getpid()}
    parent = os.getppid()
    while parent > 1:
        own.add(parent)
        try:
            parent = int((proc / str(parent) / "stat").read_text().rpartition(")")[2].split()[1])
        except (OSError, ValueError, IndexError):
            break
    found: list[str] = []
    if not (proc / "1").is_dir():
        found.append("the processes of other users are hidden here")
    for folder in sorted((item for item in proc.iterdir() if item.name.isdigit()), key=lambda item: int(item.name)):
        if int(folder.name) in own:
            continue
        try:
            state = (folder / "stat").read_text().rpartition(")")[2].split()[0]
            group = (folder / "cgroup").read_text()
            arguments = [part.decode(errors="replace") for part in (folder / "cmdline").read_bytes().split(b"\0") if part]
            comm = (folder / "comm").read_text().strip()
            ordinary = folder.stat().st_uid >= 1000
        except (FileNotFoundError, ProcessLookupError):
            continue                            # it ended meanwhile
        except (OSError, IndexError) as error:
            found.append(f"process {folder.name} can't be checked: {error}")
            continue
        if state == "Z" or IN_CONTAINER.search(group):
            continue
        if not ordinary and (not arguments or SYSTEM_SERVICE.search(group)):
            continue                            # the kernel or a service of the system
        name = program(arguments, comm)
        if name and (ordinary or name.split()[0] not in WSL_PROGRAMS):
            found.append(f"process {folder.name}: {name}")
    return found


def docker_is_on() -> bool:
    """Whether a Docker engine answers here; asked last, because asking could start Docker through its socket."""
    for comm in Path("/proc").glob("[0-9]*/comm"):
        try:
            if comm.read_text().strip() == "dockerd":
                return True
        except OSError:
            continue
    if Path("/run/systemd/system").is_dir():
        answer = subprocess.run(["systemctl", "is-active", "docker.service", "docker.socket"], text=True,
                                capture_output=True, check=False)
        off = {"inactive", "failed", "unknown"}
        states = answer.stdout.split()
        if len(states) != 2 or not set(states) <= off | {"active", "reloading", "activating", "deactivating"}:
            raise UpkeepError(f"it is unknown whether Docker is running: {answer.stderr.strip() or answer.stdout.strip()}")
        if states[0] not in off:
            return True
        if states[1] not in off:
            return False
    try:
        with socket.socket(socket.AF_UNIX) as probe:
            probe.settimeout(30)
            probe.connect(DOCKER_SOCKET)
        return True
    except (FileNotFoundError, ConnectionRefusedError):
        return False
    except OSError as error:
        raise UpkeepError(f"it is unknown whether Docker is running: {error}") from error


def docker_environment() -> dict[str, str]:
    """For Docker's client: this machine's own engine, whatever context somebody selected."""
    chosen = {"DOCKER_HOST", "DOCKER_CONTEXT", "DOCKER_TLS", "DOCKER_TLS_VERIFY", "DOCKER_CERT_PATH"}
    kept = {name: value for name, value in os.environ.items() if name not in chosen}
    return {**kept, "DOCKER_HOST": f"unix://{DOCKER_SOCKET}"}


def ask_docker(*arguments: str) -> str:
    result = subprocess.run(["docker", "--host", f"unix://{DOCKER_SOCKET}", *arguments], text=True, capture_output=True,
                            env=docker_environment(), check=False)
    if result.returncode != 0:
        raise UpkeepError(f"docker {arguments[0]} failed: {result.stderr.strip()}")
    return result.stdout


@cache
def require_own_engine() -> None:
    engine = json.loads(ask_docker("info", "--format", "{{json .}}"))
    if (engine.get("OSType"), engine.get("Name")) != ("linux", socket.gethostname()):
        raise Refused(f"{DOCKER_SOCKET} leads to another Docker engine ({engine.get('Name')}, {engine.get('OSType')})")


def docker(*arguments: str) -> str:
    require_own_engine()
    return ask_docker(*arguments)


def containers(everything: bool) -> list[dict[str, str]]:
    fields = {"name": "{{.Names}}", "project": '{{.Label "com.docker.compose.project"}}',
              "files": '{{.Label "com.docker.compose.project.config_files"}}'}
    listed = docker("ps", *(["-a"] if everything else []), "--format", "\t".join(fields.values()))
    return [dict(zip(fields, line.split("\t"))) for line in listed.splitlines() if line]


def is_stack(container: dict[str, str]) -> bool:
    return container["project"].startswith("appsec-review-dagster")


def checkout_of(container: dict[str, str]) -> Path:
    return Path(container["files"].split(",")[0]).parents[2]


def stack_checkout(everything: bool) -> Path | None:
    return next((checkout_of(item) for item in containers(everything) if is_stack(item) and item["files"]), None)


def stack_script(checkout: Path, *command: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(["bash", str(checkout / "scripts" / command[0]), *command[1:]], cwd=checkout, text=True,
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=docker_environment(), check=False)


def last_line(text: str) -> str:
    return next((line.strip() for line in reversed(text.splitlines()) if line.strip()), "no output")


def active_review(running: list[dict[str, str]]) -> list[str]:
    """Why the stack may not be touched. Its own guard refuses for an active run and when it can't tell."""
    stack = [item for item in running if is_stack(item)]
    reasons = [f"Dagster: container {item['name']} doesn't say which checkout it belongs to" for item in stack if not item["files"]]
    for checkout in sorted({checkout_of(item) for item in stack if item["files"]}):
        guard = stack_script(checkout, "stack-stop.sh", "--dry-run")
        if guard.returncode != 0:
            reasons.append(f"Dagster: {last_line(guard.stdout)}")
    return reasons


def require_no_review() -> None:
    """Before anything is started. The reasons stay on one line, because run-upkeep.ps1 shows only the last one."""
    try:
        reasons = active_review(containers(False)) if docker_is_on() else []
    except (UpkeepError, OSError, ValueError) as error:
        reasons = [f"it can't be determined whether a review is active: {' '.join(str(error).split())}"]
    if reasons:
        raise Refused(f"nothing was started: {'; '.join(reasons)}")


def busy_reasons() -> list[str]:
    reasons = holds() + working_processes()
    try:
        if docker_is_on():
            running = containers(False)
            reasons += [f"container {item['name']} is running" for item in running if not is_stack(item)]
            reasons += active_review(running)
    except (UpkeepError, OSError, ValueError) as error:
        reasons.append(f"Docker can't be checked: {error}")
    return reasons


def refuse_for(reasons: list[str]) -> None:
    if reasons:
        raise Refused("in use:\n" + "\n".join(f"  - {reason}" for reason in reasons))


def require_idle() -> None:
    refuse_for(busy_reasons())


def stay_idle(minutes: float) -> None:
    until = time.monotonic() + minutes * 60
    require_idle()
    if minutes:
        say(f"  waiting until nothing was running here for {minutes:g} minutes")
    while time.monotonic() < until:
        time.sleep(min(IDLE_CHECK_SECONDS, max(0.0, until - time.monotonic())))
        require_idle()


@contextmanager
def one_at_a_time() -> Iterator[None]:
    STATE.mkdir(parents=True, exist_ok=True)
    with (STATE / "lock").open("w") as handle:
        try:
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as error:
            raise Refused("another upkeep pass is running") from error
        yield


# -- secrets ----------------------------------------------------------------------------------------
TOKEN_STARTS = (b"ghp_", b"gho_", b"ghu_", b"ghs_", b"ghr_", b"github_pat_")
TOKEN = re.compile(rb"gh[opusr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{60}")


def dotenv(checkout: Path) -> dict[str, str]:
    path = checkout / "deploy/dagster/.env"
    lines = path.read_text(encoding="utf-8", errors="replace").splitlines() if path.is_file() else []
    pairs = (line.partition("=") for line in lines if "=" in line and not line.lstrip().startswith("#"))
    return {name.removeprefix("export ").strip(): value.strip("\"' ") for name, _, value in pairs}


def own_secrets(projects: Path) -> list[bytes]:
    """The secret values stored on this machine; they are searched for, never shown."""
    values = {os.environ.get("GH_TOKEN", "")}
    for checkout in all_checkouts(projects):
        for name, value in dotenv(checkout).items():
            if re.search(r"PASSWORD|TOKEN|SECRET|KEY", name) and not value.startswith(("/", "~")):
                values.add(value)
    hosts = Path("~/.config/gh/hosts.yml").expanduser()
    if hosts.is_file():
        values |= set(re.findall(r"oauth_token:\s*(\S+)", hosts.read_text(encoding="utf-8", errors="replace")))
    login = Path("~/.config/appsec-review/copilot/config.json").expanduser()
    if login.is_file():
        values |= set(re.findall(r'"[^"]*(?:token|secret|password)[^"]*"\s*:\s*"([^"]+)"',
                                 login.read_text(encoding="utf-8", errors="replace"), re.IGNORECASE))
    for key in Path("~/.config/appsec-review/signing/private").expanduser().glob("*.pem"):
        body = [line for line in key.read_text(encoding="utf-8", errors="replace").splitlines() if "-----" not in line]
        values.add(max(body, key=len, default=""))
    return sorted(value.encode() for value in values if len(value) >= 12)


class SecretSearch:
    def __init__(self, secrets: list[bytes], rel: str) -> None:
        self.secrets, self.rel, self.tail = secrets, rel, b""
        self.overlap = max([100, *map(len, secrets)])

    def feed(self, chunk: bytes) -> None:
        window = self.tail + chunk
        if any(secret in window for secret in self.secrets):
            raise SecretFound(f"{self.rel} contains a password or token of this machine")
        if any(start in window for start in TOKEN_STARTS) and TOKEN.search(window):
            raise SecretFound(f"{self.rel} contains a GitHub token")
        self.tail = window[-self.overlap:]


# -- zip files --------------------------------------------------------------------------------------
@dataclass
class Part:
    path: Path
    members: dict[str, str] = field(default_factory=dict)   # name in the zip -> SHA-256 of its content
    size: int = 0
    sha256: str = ""


class PartWriter:
    def __init__(self, path: Path) -> None:
        self.part = Part(path)
        self.stream = path.open("wb")
        self.zip = zipfile.ZipFile(self.stream, "w", zipfile.ZIP_DEFLATED)
        self.directory = 0

    @property
    def size(self) -> int:
        return self.stream.tell() + self.directory

    def header(self, entry: Entry, name: str) -> zipfile.ZipInfo:
        seconds = entry.mtime_ns // 10**9
        info = zipfile.ZipInfo(name, max(time.localtime(seconds)[:6], (1980, 1, 1, 0, 0, 0)))
        info.create_system = 3
        info.external_attr = (entry.mode & 0xFFFF) << 16
        info.extra = struct.pack("<HHBi", 0x5455, 5, 1, seconds)
        info.compress_type = zipfile.ZIP_DEFLATED if entry.kind == "file" else zipfile.ZIP_STORED
        self.directory += 100 + len(name.encode())
        return info

    def small(self, entry: Entry) -> None:
        content = entry.target.encode() if entry.kind == "link" else b""
        name = entry.rel + ("/" if entry.kind == "dir" else "")
        self.zip.writestr(self.header(entry, name), content)
        self.part.members[name] = hashlib.sha256(content).hexdigest()

    def close(self) -> Part:
        self.zip.close()
        self.stream.close()
        self.part.size = self.part.path.stat().st_size
        self.part.sha256 = file_sha256(self.part.path)
        return self.part


def group_of(entry: Entry) -> str:
    """One zip per job, per folder in data and per other folder, so that each can be fetched alone."""
    parts = entry.rel.split("/")
    depth = 2 if parts[0] in {"jobs", "data"} else 1
    if len(parts) < depth or (len(parts) == depth and entry.kind != "dir"):
        return "run"
    # GitHub renames release files with other characters or a dot in front.
    return re.sub(r"[^A-Za-z0-9._-]+", "-", ".".join(parts[:depth])).strip(".-") or "run"


def grouped(entries: list[Entry]) -> dict[str, list[Entry]]:
    groups: dict[str, list[Entry]] = {}
    for entry in entries:
        groups.setdefault(group_of(entry), []).append(entry)
    return groups


def pack(root: Path, group: str, entries: list[Entry], work: Path, secrets: list[bytes],
         sums: dict[str, str]) -> Iterator[Part]:
    """Zip files of one group; a file that is too big for one zip goes on in the next as NAME.continued-2."""
    count = 0

    def new_part() -> PartWriter:
        nonlocal count
        count += 1
        return PartWriter(work / (f"{group}.zip" if count == 1 else f"{group}.part-{count}.zip"))

    writer = new_part()
    try:
        for entry in entries:
            if writer.part.members and writer.size + entry.size > PART_BYTES:
                yield writer.close()
                writer = new_part()
            if entry.kind != "file":
                writer.small(entry)
                continue
            whole, search, piece = hashlib.sha256(), SecretSearch(secrets, entry.rel), 1
            with (root / entry.rel).open("rb") as source:
                more = True
                while more:
                    name = entry.rel if piece == 1 else f"{entry.rel}.continued-{piece}"
                    digest = hashlib.sha256()
                    with writer.zip.open(writer.header(entry, name), "w", force_zip64=entry.size > 2**30) as target:
                        while True:
                            chunk = source.read(CHUNK)
                            if not chunk:
                                more = False
                                break
                            search.feed(chunk)
                            whole.update(chunk)
                            digest.update(chunk)
                            target.write(chunk)
                            # A file cache full of run data makes WSL refuse new connections for minutes.
                            os.posix_fadvise(source.fileno(), 0, source.tell(), os.POSIX_FADV_DONTNEED)
                            if writer.size + 2 * CHUNK > PART_BYTES:
                                break
                    writer.part.members[name] = digest.hexdigest()
                    if more:
                        yield writer.close()
                        writer = new_part()
                        piece += 1
                after = os.fstat(source.fileno())
            if (after.st_size, after.st_mtime_ns) != (entry.size, entry.mtime_ns):
                raise UpkeepError(f"{entry.rel} changed while it was read")
            sums[entry.rel] = whole.hexdigest()
        yield writer.close()
    finally:
        writer.zip.close()
        writer.stream.close()


def compare(path: Path, part: Part) -> None:
    """The downloaded zip against the hashes taken from the original files."""
    if file_sha256(path) != part.sha256:
        raise UpkeepError(f"{part.path.name}: the downloaded file differs from the uploaded one")
    with zipfile.ZipFile(path) as archive:
        if archive.namelist() != list(part.members):
            raise UpkeepError(f"{part.path.name}: the downloaded file has other members than the original")
        for name, expected in part.members.items():
            digest = hashlib.sha256()
            with archive.open(name) as stream:
                while chunk := stream.read(CHUNK):
                    digest.update(chunk)
            if digest.hexdigest() != expected:
                raise UpkeepError(f"{part.path.name}: {name} differs from the original")


# -- GitHub -----------------------------------------------------------------------------------------
class GitHub:
    def __init__(self, repository: str, token: str) -> None:
        self.repository, self.token = repository, token

    def request(self, method: str, url: str, body: Any = None, *, accept: str = "application/vnd.github+json",
                content_type: str = "application/json", length: int | None = None) -> Any:
        full = url if url.startswith("http") else f"{API}{url}"
        data = json.dumps(body).encode() if isinstance(body, (dict, list)) else body
        request = urllib.request.Request(full, data=data, method=method)
        request.add_header("Accept", accept)
        request.add_header("X-GitHub-Api-Version", "2022-11-28")
        if data is not None:
            request.add_header("Content-Type", content_type)
        if length is not None:
            request.add_header("Content-Length", str(length))
        # Not sent on to the storage host that a download is redirected to.
        request.add_unredirected_header("Authorization", f"Bearer {self.token}")
        return urllib.request.urlopen(request, timeout=300)

    def retried(self, action: Callable[[], Any]) -> Any:
        for wait in (*RETRY_SECONDS, None):
            try:
                return action()
            except urllib.error.HTTPError as error:
                detail = error.read().decode(errors="replace")[:300]
                if wait is None or error.code not in {403, 409, 429, 500, 502, 503, 504}:
                    raise UpkeepError(f"GitHub answered {error.code} for {error.url}: {detail}") from error
            except (OSError, http.client.HTTPException) as error:
                if wait is None:
                    raise UpkeepError(f"GitHub can't be reached: {error}") from error
            time.sleep(wait)
        raise AssertionError("unreachable")

    def call(self, method: str, url: str, body: Any = None) -> Any:
        def action() -> Any:
            with self.request(method, url, body) as answer:
                text = answer.read()
            return json.loads(text) if text else None
        return self.retried(action)

    def pages(self, url: str) -> list[dict[str, Any]]:
        found: list[dict[str, Any]] = []
        page = 1
        while batch := self.call("GET", f"{url}?per_page=100&page={page}"):
            found += batch
            page += 1
        return found

    def require_private(self) -> None:
        """Called immediately before everything that leaves this machine."""
        repo = self.call("GET", f"/repos/{self.repository}")
        owner = str(repo.get("owner", {}).get("login"))
        if (owner != ALLOWED_OWNER or repo.get("full_name") != self.repository
                or repo.get("private") is not True or repo.get("visibility") != "private"):
            raise Refused(f"nothing was uploaded: {self.repository} must be a private repository of {ALLOWED_OWNER} "
                          f"(GitHub says owner {owner}, visibility {repo.get('visibility')})")

    def releases(self) -> list[dict[str, Any]]:
        return self.pages(f"/repos/{self.repository}/releases")

    def assets(self, release: dict[str, Any]) -> dict[str, dict[str, Any]]:
        return {item["name"]: item for item in self.pages(f"/repos/{self.repository}/releases/{release['id']}/assets")}

    def delete_release(self, release: dict[str, Any]) -> None:
        self.call("DELETE", f"/repos/{self.repository}/releases/{release['id']}")

    def upload(self, release: dict[str, Any], path: Path) -> dict[str, Any]:
        address = f"{release['upload_url'].split('{')[0]}?name={urllib.parse.quote(path.name)}"

        def action() -> dict[str, Any]:
            leftover = self.assets(release).get(path.name)      # a broken upload leaves an unusable file behind
            if leftover:
                self.call("DELETE", f"/repos/{self.repository}/releases/assets/{leftover['id']}")
            self.require_private()
            with path.open("rb") as stream, self.request("POST", address, stream, content_type="application/octet-stream",
                                                         length=path.stat().st_size) as answer:
                asset = json.loads(answer.read())
            if (asset["name"], asset["size"]) != (path.name, path.stat().st_size):
                raise UpkeepError(f"GitHub stored {path.name} as {asset['name']} with {asset['size']} bytes")
            return asset
        return self.retried(action)

    def download(self, asset: dict[str, Any], path: Path) -> None:
        def action() -> None:
            url = f"/repos/{self.repository}/releases/assets/{asset['id']}"
            with self.request("GET", url, accept="application/octet-stream") as answer, path.open("wb") as target:
                shutil.copyfileobj(answer, target, CHUNK)
            if path.stat().st_size != asset["size"]:
                raise ConnectionError(f"{asset['name']} arrived incomplete")
        self.retried(action)

    def edit(self, path: str, change: Callable[[str], str], message: str) -> None:
        url = f"/repos/{self.repository}/contents/{urllib.parse.quote(path)}"

        def action() -> None:
            self.require_private()
            old, body = "", {"message": message}
            try:
                with self.request("GET", url) as answer:
                    current = json.loads(answer.read())
                old, body["sha"] = base64.b64decode(current["content"]).decode(), current["sha"]
            except urllib.error.HTTPError as error:
                if error.code != 404:
                    raise
            new = change(old)
            if new != old:
                body["content"] = base64.b64encode(new.encode()).decode()
                with self.request("PUT", url, body) as answer:
                    answer.read()
        self.retried(action)


def github_for(repository: str) -> GitHub:
    token = os.environ.get("GH_TOKEN", "")
    if not token:
        raise UpkeepError(f"no sign-in for GitHub: run 'gh auth login --hostname github.com' on Windows as {ALLOWED_OWNER}, "
                          "or set GH_TOKEN")
    if repository.split("/")[0] != ALLOWED_OWNER:
        raise Refused(f"run data may only go to {ALLOWED_OWNER}, not to {repository}")
    return GitHub(repository, token)


# -- analysis page ----------------------------------------------------------------------------------
SEVERITIES = ("critical", "high", "medium", "low", "unrated")


def cell(value: Any) -> str:
    return " ".join(str(value if value not in (None, "") else "-").split()).replace("|", "\\|").replace("<", "&lt;")


def table(head: list[str], rows: Iterable[Iterable[Any]]) -> list[str]:
    return ["| " + " | ".join(head) + " |", "|" + "---|" * len(head),
            *("| " + " | ".join(cell(value) for value in row) + " |" for row in rows), ""]


def number(value: Any) -> int:
    return value if isinstance(value, int) else 0


def model_rows(summary: dict[str, Any]) -> list[list[Any]]:
    models: dict[str, list[int]] = {}
    for call in summary.get("model_invocations") or []:
        counts = models.setdefault(str(call.get("served_model") or call.get("model")), [0] * 5)
        counts[0] += 1
        for index, name in enumerate(("input_tokens", "output_tokens", "cache_tokens", "cache_write_tokens"), 1):
            counts[index] += number(call.get(name))
    return [[name, *(f"{count:,}" for count in counts)] for name, counts in sorted(models.items())]


def known_cost(run: Path) -> str:
    report = load(run / "data/efficacy/model-comparison-report.json")
    for item in report.get("per_run_telemetry") or []:
        cost = (item.get("efficiency") or {}).get("known_cost_usd")
        if item.get("run_id") == run.name and cost:
            return f"${cost:,.2f}"
    return "not recorded by the provider; see the tokens below"


def confirmed_findings(run: Path, report: dict[str, Any], folder: Path) -> list[list[Any]]:
    tracker = load(folder / "hunt-and-blind-vulns-tracker.json").get("vulnerabilities") or []
    located = {item.get(key): item for item in tracker for key in ("claim_id", "finding_package_id") if item.get(key)}
    for item in load(folder / "critical-sast-tracker.json").get("findings") or []:
        for claim in item.get("claim_ids") or []:
            located.setdefault(claim, item)
    roadmap = {item.get("finding_package_id") or item.get("claim_id"): item
               for item in report.get("remediation_roadmap") or []}
    rows = []
    for finding in report.get("findings") or []:
        package, claim = finding.get("finding_package_id"), finding.get("claim_id")
        plan = roadmap.get(package) or roadmap.get(claim) or {}
        detail = located.get(package) or located.get(claim) or {}
        places = detail.get("affected_locations") or [detail.get("location") or ""]
        severity = str(plan.get("technical_severity") or detail.get("severity") or "unrated").lower()
        rows.append([severity, finding.get("title"), "; ".join(map(str, places)), detail.get("summary"), package or claim])
    order = {name: index for index, name in enumerate(SEVERITIES)}
    return sorted(rows, key=lambda row: (order.get(row[0], len(order)), str(row[1]), str(row[2])))


def facts(run: Run) -> dict[str, Any]:
    metadata = load(run.path / "run.json")
    folder = run.path / "jobs" / REPORT_JOB / "default/current/out/final_report_publications"
    report = load(folder / "final-report.json")
    event = last_event(run.path / "data/logs/pipeline.jsonl", {"RUN_COMPLETED"}) or {}
    severity = (report.get("executive_posture") or {}).get("confirmed_by_severity") or {}
    return {
        "metadata": metadata, "report": report, "folder": folder,
        "started": str(metadata.get("created_at") or "-")[:19], "finished": str(event.get("timestamp") or "-")[:19],
        "status": (event.get("details") or {}).get("completion_status") or "not finished",
        "severity": [number(severity.get(name)) for name in SEVERITIES],
        "target": Path(str(metadata.get("target_root") or "feed data only")).name,
    }


def analysis(run: Run, archive: dict[str, Any]) -> str:
    """The page kept in the archive repository; built from the run's own reports, without a model."""
    known = facts(run)
    metadata, report = known["metadata"], known["report"]
    summary = load(run.path / "data/telemetry/summary.json")
    commit = metadata.get("target_git_sha")
    lines = [f"# {known['target']}: run {run.run_id}", "", "## What was reviewed", ""]
    lines += table(["", ""], [
        ["Target", known["target"]],
        ["Commit", commit if commit not in (None, "", "none") else "not recorded (the target was not a Git checkout)"],
        ["Source fingerprint", metadata.get("target_sha") or metadata.get("source_fingerprint")],
        ["Profile", metadata.get("profile")],
        ["Started (UTC)", known["started"]], ["Finished (UTC)", known["finished"]],
        ["Result", known["status"]], ["Cost", known_cost(run.path)], ["Came from", run.source],
    ])
    models = model_rows(summary)
    if models:
        lines += ["## Models", ""]
        lines += table(["Model", "Calls", "Input tokens", "Output tokens", "Cache read", "Cache write"], models)
    if report:
        posture = report.get("executive_posture") or {}
        accounting = (report.get("summary") or {}).get("accounting") or {}
        states = [f"{state} {count}" for state, count in sorted((accounting.get("claims_by_state") or {}).items()) if count]
        lines += ["## Result counts", "", f"Confirmed findings by severity, {len(report.get('findings') or [])} in all:", ""]
        lines += table([name.capitalize() for name in SEVERITIES], [known["severity"]])
        lines += [f"- Claims, which the report counts separately from findings: {', '.join(states) or 'not recorded'}",
                  f"- Findings that block a release: {number(posture.get('ship_blocking_count'))}",
                  f"- Findings that are worse in combination: {number(posture.get('chain_elevated_findings_count'))}",
                  f"- Release readiness: {cell(posture.get('release_readiness'))}", ""]
        findings = confirmed_findings(run.path, report, known["folder"])
        lines += ["## Confirmed findings", ""]
        if any(not row[2] for row in findings):
            lines += ["Without a place here: search for the ID in the full report.", ""]
        lines += table(["Severity", "Finding", "Where", "Summary", "ID"], findings) if findings else ["None.", ""]
        lines += ["## Known limits", ""]
        lines += [f"- {cell(item.get('statement'))}" for item in report.get("limitations") or []] or ["None recorded."]
        lines += [""]
    else:
        lines += ["This run has no final report.", ""]
    base = f"https://github.com/{archive['repository']}/releases/download/{urllib.parse.quote(archive['tag'])}"
    lines += ["## Run data", "",
              f"{archive['files']:,} files, {gib(archive['bytes'])} unpacked, in [release {archive['tag']}]({archive['url']}). "
              "Each zip opens on its own and holds the part of the run in its name.", ""]
    if any(part["name"].startswith(f"jobs.{REPORT_JOB}") for part in archive["parts"]):
        lines += [f"The full report (HTML, PDF, Markdown) is in `jobs.{REPORT_JOB}.zip`.", ""]
    lines += ["| File | Size | SHA-256 |", "|---|---|---|",
              *(f"| [{part['name']}]({base}/{part['name']}) | {part['size'] / 2**20:,.1f} MiB | `{part['sha256']}` |"
                for part in archive["parts"]), "",
              f"The SHA-256 of every single file is in [{SUMS}]({base}/{SUMS}).", "",
              "## Restore", "", "With the project (in WSL, with `GH_TOKEN` set):", "",
              "```bash", f"python3 scripts/run-upkeep.py restore {archive['tag']} --into /path/to/{run.run_id}", "```", "",
              "By hand:", "", "```bash", f"mkdir {run.run_id} && cd {run.run_id}",
              f"gh release download {archive['tag']} -R {archive['repository']} -D ../zips",
              "for zip in ../zips/*.zip; do unzip -q \"$zip\"; chmod -R u+w .; done"]
    for name, pieces in archive["continued"].items():
        rest = " ".join(f"'{name}.continued-{piece}'" for piece in range(2, pieces + 1))
        lines += [f"cat {rest} >> '{name}' && rm {rest}"]
    lines += [f"sha256sum -c --quiet ../zips/{SUMS}", "```", ""]
    return "\n".join(lines)


INDEX_HEAD = ["Run", "Target", "Started", "Result", "Critical", "High", "Medium", "Low", "Unpacked"]


def index_page(old: str, folder: str, run: Run, archive: dict[str, Any]) -> str:
    """The list of all runs in the top-level README; other text in that file is left alone."""
    start, end = "<!-- runs:start -->", "<!-- runs:end -->"
    before, found, rest = old.partition(start)
    listed, _, after = rest.partition(end)
    if not found:
        before = (old.rstrip() or "# Archived review runs") + "\n\n"
    known = facts(run)
    link = f"[{run.run_id}]({folder}/README.md)"
    rows = [line for line in listed.splitlines() if line.startswith("| [") and not line.startswith(f"| {link} |")]
    counts = known["severity"][:4] if known["report"] else ["-"] * 4
    rows += table([], [[link, known["target"], known["started"][:10], known["status"], *counts, gib(archive["bytes"])]])[2:3]
    head = table(INDEX_HEAD, [])[:2]
    return before + "\n".join([start, *head, *sorted(rows, reverse=True), end]) + (after or "\n")


# -- archive one run --------------------------------------------------------------------------------
def work_folder(chosen: str | None) -> Path:
    """The Windows drive with the most free space, because the WSL disk is what runs short."""
    if chosen:
        folder = Path(chosen)
    else:
        drives = [drive for drive in Path("/mnt").glob("[a-z]") if os.path.ismount(drive) and os.access(drive, os.W_OK)]
        largest = max(drives, key=lambda drive: shutil.disk_usage(drive).free, default=None)
        folder = largest / "AppSecReview-upkeep" if largest else Path("~/.cache/appsec-review/upkeep").expanduser()
    folder.mkdir(parents=True, exist_ok=True)
    return folder


class Progress:
    """Finished groups of an upload, so that an interrupted pass goes on where it stopped."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self.head: dict[str, Any] = {}
        self.groups: dict[str, dict[str, Any]] = {}
        if path.is_file():
            for line in path.read_text(encoding="utf-8").splitlines():
                try:
                    item = json.loads(line)
                except ValueError:
                    break                       # the last line was cut off
                if "group" in item:
                    self.groups[item["group"]] = item
                else:
                    self.head = item

    def start(self, head: dict[str, Any]) -> None:
        self.head, self.groups = head, {}
        self.path.write_text(json.dumps(head) + "\n", encoding="utf-8")

    def add(self, item: dict[str, Any]) -> None:
        self.groups[item["group"]] = item
        with self.path.open("a", encoding="utf-8") as stream:
            stream.write(json.dumps(item) + "\n")


def new_release(github: GitHub, run: Run, mark: str, progress: Progress) -> dict[str, Any]:
    """The release for this run: the one an interrupted pass began, or a new draft."""
    releases = github.releases()
    note = f"<!-- source: {run.source} -->"
    own = [item for item in releases if note in (item.get("body") or "")]
    if progress.head.get("fingerprint") == mark:
        for item in own:
            if item["id"] == progress.head.get("release"):
                return item
    for item in own:
        if item["draft"]:
            github.delete_release(item)
    taken = {item["tag_name"] for item in releases}
    names = [f"{run.product}-{run.run_id}", f"{run.product}-{run.run_id}-{run.checkout.name}"]
    tag = next((name for name in names if name not in taken), None)
    serial = 2
    while tag is None:
        tag = f"{names[1]}-{serial}" if f"{names[1]}-{serial}" not in taken else None
        serial += 1
    github.require_private()
    release = github.call("POST", f"/repos/{github.repository}/releases", {
        "tag_name": tag, "name": tag, "draft": True, "body": f"{note}\nData of review run {run.run_id}."})
    progress.start({"fingerprint": mark, "release": release["id"]})
    return release


def archive_lists(github: GitHub, release: dict[str, Any], work: Path) -> tuple[dict[str, Any], dict[str, str]] | None:
    """The manifest and the checksums of a release, if all of its zips are still there."""
    assets = github.assets(release)
    if MANIFEST not in assets or SUMS not in assets:
        return None
    for name in (MANIFEST, SUMS):
        github.download(assets[name], work / name)
    manifest = load(work / MANIFEST)
    if any(assets.get(part["name"], {}).get("size") != part["size"] for part in manifest["parts"]):
        return None
    return manifest, read_sums(work / SUMS)


def stored_before(github: GitHub, run: Run, entries: list[Entry], work: Path) -> dict[str, Any] | None:
    """The archive of a restored run, if every local file is still the archived one."""
    note = f"<!-- source: {run.source} -->"
    links = {entry.rel: entry.target for entry in entries if entry.kind == "link"}
    local: dict[str, str] | None = None
    for release in github.releases():
        if release["draft"] or note not in (release.get("body") or ""):
            continue
        lists = archive_lists(github, release, work)
        if lists is None or lists[0].get("links", links) != links:
            continue
        local = local or {entry.rel: file_sha256(run.path / entry.rel) for entry in entries if entry.kind == "file"}
        if lists[1] == local:
            return lists[0]
    return None


def read_sums(path: Path) -> dict[str, str]:
    lines = path.read_text(encoding="utf-8").splitlines()
    return {line[66:]: line[:64] for line in lines if line}


def upload_checked(github: GitHub, release: dict[str, Any], part: Part) -> dict[str, Any]:
    """Uploads one zip, then downloads it again and compares it with the original files."""
    asset = github.upload(release, part.path)
    part.path.unlink()
    copy = part.path.with_name(part.path.name + ".downloaded")
    github.download(asset, copy)
    compare(copy, part)
    copy.unlink()
    return {"name": part.path.name, "size": part.size, "sha256": part.sha256}


def store(github: GitHub, run: Run, entries: list[Entry], work: Path, secrets: list[bytes],
          progress: Progress) -> dict[str, Any]:
    """Uploads and compares the run, publishes the release and its page; returns the manifest."""
    mark = fingerprint(entries)
    if progress.head.get("fingerprint") != mark:
        earlier = stored_before(github, run, entries, work)
        if earlier:
            say("  unchanged since it was restored; the existing archive is used")
            return earlier
    release = new_release(github, run, mark, progress)
    groups = grouped(entries)
    try:
        for index, (group, members) in enumerate(groups.items(), 1):
            if group in progress.groups:
                continue
            say(f"  {index}/{len(groups)} {group} ({gib(sum(entry.size for entry in members))})")
            sums: dict[str, str] = {}
            parts, continued = [], {}
            for part in pack(run.path, group, members, work, secrets, sums):
                for name in part.members:
                    match = re.fullmatch(r"(.+)\.continued-(\d+)", name)
                    if match and match[1] in {entry.rel for entry in members}:
                        continued[match[1]] = int(match[2])
                parts.append(upload_checked(github, release, part))
            progress.add({"group": group, "parts": parts, "sums": sums, "continued": continued})
    except SecretFound:
        github.delete_release(release)
        progress.path.unlink()
        raise
    done = [progress.groups[group] for group in groups]
    sums = {name: digest for item in done for name, digest in item["sums"].items()}
    folder = f"runs/{run.product}/{release['tag_name'].removeprefix(run.product + '-')}"
    archive = {
        "schema": MARKER_SCHEMA, "run_id": run.run_id, "source": run.source, "repository": github.repository,
        "tag": release["tag_name"], "url": f"https://github.com/{github.repository}/releases/tag/{release['tag_name']}",
        "page": f"https://github.com/{github.repository}/blob/HEAD/{folder}/README.md", "archived_at": now(),
        "files": len(sums), "bytes": sum(entry.size for entry in entries),
        "parts": [part for item in done for part in item["parts"]],
        "continued": {name: pieces for item in done for name, pieces in item["continued"].items()},
        "links": {entry.rel: entry.target for entry in entries if entry.kind == "link"},
    }
    (work / SUMS).write_text("".join(f"{digest}  {name}\n" for name, digest in sorted(sums.items())), encoding="utf-8")
    (work / MANIFEST).write_text(json.dumps(archive, indent=1) + "\n", encoding="utf-8")
    for name in (SUMS, MANIFEST):
        expected = file_sha256(work / name)
        github.download(github.upload(release, work / name), work / name)
        if file_sha256(work / name) != expected:
            raise UpkeepError(f"{name}: the downloaded file differs from the uploaded one")
    present = github.assets(release)
    missing = [part["name"] for part in archive["parts"] if present.get(part["name"], {}).get("size") != part["size"]]
    if missing:
        progress.path.unlink()
        raise UpkeepError(f"GitHub no longer has {', '.join(missing)}; the next pass starts this run again")
    page = analysis(run, archive)
    github.edit(f"{folder}/README.md", lambda old: page, f"Archive run {run.run_id}")
    github.require_private()
    github.call("PATCH", f"/repos/{github.repository}/releases/{release['id']}", {"draft": False})
    github.edit("README.md", lambda old: index_page(old, folder, run, archive), f"List run {run.run_id}")
    return archive


def is_archived(path: Path, entry: Entry | None) -> bool:
    """Whether this is still what was read when the run was archived."""
    info = path.lstat()
    if entry is None:
        return False
    if stat.S_ISLNK(info.st_mode):
        return entry.kind == "link" and os.readlink(path) == entry.target
    return (stat.S_ISREG(info.st_mode) and entry.kind == "file"
            and (info.st_size, info.st_mtime_ns) == (entry.size, entry.mtime_ns))


def is_in_archive(path: Path, digest: str | None, target: str | None) -> bool:
    """The same after an interruption, with nothing left to compare with but the lists in the archive."""
    if path.is_symlink():
        return os.readlink(path) == target
    return digest is not None and stat.S_ISREG(path.lstat().st_mode) and file_sha256(path) == digest


def delete_original(run: Path, archived: Callable[[Path, str], bool]) -> tuple[int, list[str]]:
    """Removes what the archive holds, except the part that stays; safe to repeat after an interruption.

    Returns the freed bytes and the files that were kept because the archive doesn't have them like this.
    """
    def unreadable(error: OSError) -> None:
        raise error

    summary = (run / "data/telemetry/summary.json").is_file()
    freed, others = 0, []
    for folder, folders, files in os.walk(run, topdown=False, onerror=unreadable):
        here = Path(folder)
        for path in [here / name for name in files] + [here / name for name in folders if (here / name).is_symlink()]:
            rel = os.path.relpath(path, run)
            if stays_here(rel, summary):
                continue
            if not archived(path, rel):
                others.append(rel)
                continue
            if not os.access(here, os.W_OK):
                here.chmod(here.stat().st_mode | stat.S_IWUSR)
            info = path.lstat()
            freed += info.st_size if info.st_nlink == 1 else 0
            path.unlink()
        if here != run and not any(os.scandir(here)):
            if not os.access(here.parent, os.W_OK):
                here.parent.chmod(here.parent.stat().st_mode | stat.S_IWUSR)
            here.rmdir()
    return freed, sorted(others)


def archive_run(choice: Choice, github: GitHub, work: Path, secrets: list[bytes],
                still_chosen: Callable[[Run], None], quiet_minutes: float) -> dict[str, Any]:
    run = choice.run
    still_chosen(run)
    marker = run.path / MARKER
    note = load(marker)
    interrupted = bool(note)
    slug = re.sub(r"[^A-Za-z0-9._-]+", "-", run.label)
    folder, progress = work / slug, Progress(STATE / f"{slug}.progress.jsonl")
    entries = [] if interrupted else scan(run.path)
    foreign = [entry.rel for entry in entries if entry.kind == "dir" and (run.path / entry.rel).stat().st_uid != os.geteuid()]
    if foreign:
        raise UpkeepError(f"{foreign[0]} belongs to another user, so it could not be deleted afterwards")
    archived: Callable[[Path, str], bool]
    shutil.rmtree(folder, ignore_errors=True)
    folder.mkdir()
    try:
        if interrupted:
            release = next((item for item in github.releases() if item["tag_name"] == note["tag"] and not item["draft"]), None)
            lists = archive_lists(github, release, folder) if release else None
            if lists is None:
                raise UpkeepError(f"{github.repository} no longer has all of {note['tag']}; nothing more was deleted")
            sums, links = lists[1], lists[0].get("links", {})
            archived = lambda path, rel: is_in_archive(path, sums.get(rel), links.get(rel))
        else:
            note = store(github, run, entries, folder, secrets, progress)
            known = {entry.rel: entry for entry in entries}
            archived = lambda path, rel: is_archived(path, known.get(rel))
    except SecretFound as error:
        (run.path / KEEP).write_text(f"Not archived: {error}. Delete this file after checking.\n", encoding="utf-8")
        raise
    finally:
        shutil.rmtree(folder, ignore_errors=True)
    stay_idle(quiet_minutes)
    still_chosen(run)
    if not interrupted:
        if fingerprint(scan(run.path)) != fingerprint(entries):
            raise UpkeepError("the run changed after it was archived; it was not deleted")
        note = {**note, "review": choice.review, "complete": False}
        write_atomic(marker, json.dumps(note, indent=1) + "\n")
    if choice.review:
        (STATE / "compaction-due").touch()
    freed, others = delete_original(run.path, archived)
    write_atomic(marker, json.dumps({**note, "not_archived": others, "complete": True}, indent=1) + "\n")
    progress.path.unlink(missing_ok=True)
    say(f"  archived and compared: {note['page']}")
    say(f"  deleted {gib(freed)}; reports and job records stay in {run.path}")
    if others:
        say(f"  also kept, because the archive does not have them like this: {len(others)} files")
        for name in others:
            say(f"    {name}")
    return {"run": run.label, "archive": note["url"], "page": note["page"], "bytes": note["bytes"], "deleted_bytes": freed,
            "not_archived": others}


# -- test output ------------------------------------------------------------------------------------
TEST_PATH = re.compile(r"test[/\\]+tmp[/\\]+([\w.-]+)")
TEST_WORKER = re.compile(r"popen-gw\d+")
WORKER_FILE = re.compile(rf"{TEST_WORKER.pattern}\.(host-pins\.toml|timings\.sqlite(-shm|-wal)?)")
# What fixtures of this repository share between the tests of a session. A name that is missing here only keeps the folder.
SHARED_BY_TESTS = re.compile(r"(team-handler|isr-unit-(index|packages|early)|dedup-pkg-assembly)-template(\.lock)?"
                             r"|_index_tpl(_v?\d+)?(\.lock|\.pkl)?|shared_remediation_chain(\.lock)?|_locks|\.copilot-slots")


@dataclass
class Leftover:
    path: Path              # <checkout>/test/tmp/<name>
    size: int = 0
    changed: float = 0.0
    stays: str = ""         # why it is not deleted

    @property
    def label(self) -> str:
        return f"{self.path.parents[2].name}/test/tmp/{self.path.name}"

    def record(self) -> dict[str, Any]:
        changed = datetime.fromtimestamp(self.changed, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") if self.changed else ""
        return {"folder": str(self.path), "bytes": self.size, "changed": changed, "stays": self.stays}


def test_folders(projects: Path) -> list[Path]:
    """The folders in test/tmp of every checkout."""
    found = []
    for checkout in sorted({folder.resolve() for folder in all_checkouts(projects)}):
        root = checkout / "test/tmp"
        if (checkout / "src/appsec_review").is_dir() and root.is_dir() and root.resolve() == root:
            found += [item for item in sorted(root.iterdir())
                      if item.is_dir() and not item.is_symlink() and not item.name.startswith(".")]
    return found


def named_test_folders(projects: Path) -> dict[str, str]:
    """The names of test folders that a script, note or run on this machine uses, each with the reason.

    A name counts in every checkout, because most scripts say only test/tmp/<name>.
    """
    named: dict[str, str] = {}
    configurations = [run.path / "data/configuration" for run in runs_of(all_checkouts(projects)) if not load(run.path / MARKER)]
    for place in [*reference_folders(), *configurations]:
        for path in [place, *everything_below(place)]:
            if path.is_symlink():
                texts: Iterable[str] = [os.readlink(path), os.path.realpath(path)]
            else:
                texts = file_text(path) if path.is_file() else [str(path)]
            for name in (name for text in texts for name in TEST_PATH.findall(text)):
                named.setdefault(name.rstrip("."), f"{path} names it")
    return named


def look_through(folder: Path) -> tuple[int, list[str]]:
    """How many tests left something directly in this folder, and the names of everything that no test session made.

    Pytest gives each test a folder with a number and links the newest one of a name as <name>current.
    """
    items = {item.name: item for item in os.scandir(folder)}
    links = {name for name, item in items.items() if item.is_symlink()}
    tests, others = 0, []
    for name, item in sorted(items.items()):
        if name in links:
            known = name.endswith("current")
        elif not item.is_dir():
            known = bool(WORKER_FILE.fullmatch(name) or SHARED_BY_TESTS.fullmatch(name))
        elif TEST_WORKER.fullmatch(name):
            more, inside = look_through(folder / name)
            tests += more
            others += [f"{name}/{other}" for other in inside]
            known = True
        else:
            numbered = any(name[end:].isdigit() and (name.startswith("test_") or f"{name[:end]}current" in links)
                           for end in range(1, len(name)))
            tests += numbered
            known = numbered or bool(SHARED_BY_TESTS.fullmatch(name))
        others += [] if known else [name]
    return tests, others


def used_paths(proc: Path = Path("/proc")) -> dict[str, str]:
    """What the processes here work in, have open or name in their command, and where disks are mounted."""
    used: dict[str, str] = {}
    for folder in (item for item in proc.iterdir() if item.name.isdigit()):
        reason = f"process {folder.name} uses it"
        try:
            links = [folder / "cwd", folder / "root", folder / "exe", *(folder / "fd").iterdir()]
            mapped = [line.split(maxsplit=5) for line in (folder / "maps").read_text(errors="replace").splitlines()]
            command = (folder / "cmdline").read_text(errors="replace")
        except OSError:
            continue                            # it ended, or belongs to the system: see require_idle
        used.update({fields[5]: reason for fields in mapped if len(fields) == 6})
        used.update({f"test/tmp/{name}": reason for name in TEST_PATH.findall(command)})
        for link in links:
            try:
                used[os.readlink(link)] = reason
            except OSError:
                continue
    for line in (proc / "self/mounts").read_text(errors="replace").splitlines():
        used[line.split()[1].replace("\\040", " ")] = "a disk is mounted in it"
    return used


def size_and_change(folder: Path, limit: float) -> tuple[int, float]:
    """The space a folder would free and when something in it last changed; ends early at a change after ``limit``.

    The change time counts, because a test can set the modification time to anything.
    """
    size, changed, places = 0, 0.0, [str(folder)]
    links: dict[int, list[int]] = {}            # files with several names free nothing before the last one is gone
    while places and changed <= limit:
        place = places.pop()
        info = os.lstat(place)
        if info.st_uid != os.geteuid():
            raise UpkeepError(f"{place} belongs to another user")
        size, changed = size + info.st_blocks * 512, max(changed, info.st_ctime)
        with os.scandir(place) as items:
            for item in items:
                if item.is_dir(follow_symlinks=False):
                    places.append(item.path)
                    continue
                info = item.stat(follow_symlinks=False)
                changed = max(changed, info.st_ctime)
                if info.st_nlink == 1:
                    size += info.st_blocks * 512
                else:
                    links.setdefault(info.st_ino, [info.st_blocks * 512, info.st_nlink])[1] -= 1
    return size + sum(blocks for blocks, elsewhere in links.values() if not elsewhere), changed


def reason_to_stay(folder: Path, named: dict[str, str]) -> str:
    """Why a folder stays, as far as its name and its direct content say."""
    tests, others = look_through(folder)
    if others:
        more = f" and {len(others) - 3} more" if len(others) > 3 else ""
        return f"holds more than test output: {', '.join(others[:3])}{more}"
    if not tests or not re.fullmatch(r"[\w.-]+", folder.name):
        return "not recognized as test output"
    if folder.name in named:
        return named[folder.name]
    ignored = subprocess.run(["git", "-C", str(folder.parents[2]), "check-ignore", "-q", f"test/tmp/{folder.name}"],
                             text=True, capture_output=True, check=False)
    return "" if ignored.returncode == 0 else f"Git does not ignore it{f': {last_line(ignored.stderr)}' if ignored.stderr else ''}"


def judge(folder: Path, named: dict[str, str], everything: bool, only: set[str] | None) -> Leftover:
    """Whether a folder may go. Its size is measured also when it stays, but only if ``everything`` is wanted."""
    found, oldest = Leftover(folder), time.time() - TEST_HOURS * 3600
    try:
        found.stays = reason_to_stay(folder, named)
        if everything or not found.stays:
            found.size, found.changed = size_and_change(folder, float("inf") if everything else oldest)
    except (OSError, UpkeepError) as error:
        found.stays = found.stays or f"can't be checked: {error}"
    if not found.stays and found.changed > oldest:
        found.stays = f"changed in the last {TEST_HOURS} hours"
    if not found.stays:
        used = used_paths()
        inside = (reason for path, reason in used.items() if path == str(folder) or path.startswith(f"{folder}/"))
        found.stays = used.get(f"test/tmp/{folder.name}") or next(inside, "")
    if not found.stays and only is not None and str(folder) not in only:
        found.stays = NOT_APPROVED
    return found


def delete_test_folder(folder: Path) -> None:
    for place, _, _ in os.walk(folder):         # it doesn't follow links
        if not os.access(place, os.W_OK):
            os.chmod(place, stat.S_IMODE(os.stat(place).st_mode) | stat.S_IWUSR)
    shutil.rmtree(folder)


# -- commands ---------------------------------------------------------------------------------------
def disk() -> dict[str, Any]:
    usage = shutil.disk_usage("/")
    return {"used_bytes": usage.used, "compaction_due": (STATE / "compaction-due").exists()}


def write_result(args: argparse.Namespace, result: dict[str, Any]) -> None:
    if args.result:
        Path(args.result).write_text(json.dumps({**result, **disk()}, indent=1) + "\n", encoding="utf-8")


def command_archive(args: argparse.Namespace) -> int:
    projects = Path(args.projects).expanduser()
    missing, only = missing_reference_folders(), approved(args)
    if not args.apply:
        todo, kept = choose(projects, args.also, args.spared, only)
        for choice in todo + kept:
            measure(choice)
        freed = sum(choice.size - choice.stays for choice in todo)
        if missing:
            say(f"WARNING: nothing is archived or deleted yet, because {missing}")
        say(f"Would be archived in {args.repository} and then deleted: {len(todo)} runs, frees {gib(freed)}")
        for choice in todo:
            say(f"  {choice.run.label:<58} {gib(choice.size):>11}  {gib(choice.stays)} stays  {choice.note}")
        say(f"Kept: {len(kept)} runs, {gib(sum(choice.size for choice in kept))}")
        for choice in kept:
            say(f"  {choice.run.label:<58} {gib(choice.size):>11}  {choice.note}")
        say_unused(only, (choice.run.label for choice in todo + kept))
        write_result(args, {"outstanding": len(todo), "archived": [], "failed": []})
        return OK
    if missing:
        raise Refused(missing)
    archived: list[dict[str, Any]] = []
    failed: list[dict[str, str]] = []
    with one_at_a_time():
        require_idle()          # before the search, which reads so much that it would slow down a running review
        todo, kept = choose(projects, args.also, args.spared, only)
        for choice in kept:
            if {choice.run.run_id, choice.run.label} & {*args.also, *(only or ())}:
                say(f"{choice.run.label} stays: {choice.note}")
        say_unused(only, (choice.run.label for choice in todo + kept))
        if todo:
            require_idle()
            github = github_for(args.repository)
            github.require_private()
            work, secrets = work_folder(args.work_dir), own_secrets(projects)
        for choice in todo:
            say(f"{choice.run.label}: {choice.note}")
            try:
                archived.append(archive_run(choice, github, work, secrets, lambda run: require_chosen(args, run),
                                            args.quiet_minutes))
            except NotChosen as reason:
                say(f"  kept: {reason}")
            except Refused as error:
                write_result(args, {"outstanding": len(todo) - len(archived), "archived": archived, "failed": failed})
                raise
            except (UpkeepError, OSError, ValueError, zipfile.BadZipFile) as error:
                say(f"  FAILED: {error}")
                failed.append({"run": choice.run.label, "error": str(error)})
    if not todo:
        say("No finished run is waiting to be archived.")
    write_result(args, {"outstanding": len(failed), "archived": archived, "failed": failed})
    return FAILED if failed else OK


def list_test_folders(projects: Path, only: set[str] | None) -> tuple[list[Leftover], list[Leftover]]:
    named = named_test_folders(projects)
    found = sorted((judge(folder, named, True, only) for folder in test_folders(projects)), key=lambda item: -item.size)
    todo, kept = [item for item in found if not item.stays], [item for item in found if item.stays]
    if missing := missing_reference_folders():
        say(f"WARNING: no test folder is deleted yet, because {missing}")
    for title, items in (("Test folders that would be deleted", todo), ("Test folders that stay", kept)):
        say(f"{title}: {len(items)}, {gib(sum(item.size for item in items))}")
        for item in items:
            changed = f"  last change {datetime.fromtimestamp(item.changed):%Y-%m-%d}" if item.changed else ""
            say(f"  {item.label:<58} {gib(item.size):>11}{changed}  {item.stays}".rstrip())
    say_unused(only, (str(item.path) for item in found))
    return todo, kept


def command_tests(args: argparse.Namespace) -> int:
    projects, only = Path(args.projects).expanduser(), approved(args)
    if not args.apply:
        todo, kept = list_test_folders(projects, only)
        lists = {"test_folders": todo, "kept": kept}
        write_result(args, {**{name: [item.record() for item in items] for name, items in lists.items()}, "failed": []})
        return OK
    if missing := missing_reference_folders():
        raise Refused(missing)
    result: dict[str, list[dict[str, Any]]] = {"test_folders": [], "failed": []}
    with one_at_a_time():
        require_idle()          # before the search, as in command_archive
        named = named_test_folders(projects)
        found = [judge(folder, named, False, only) for folder in test_folders(projects)]
        for item in found:
            if item.stays and str(item.path) in (only or ()):
                say(f"  {item.label} stays: {item.stays}")
        say_unused(only, (str(item.path) for item in found))
        todo = [item.path for item in found if not item.stays]
        if todo:
            stay_idle(args.quiet_minutes)
            named = named_test_folders(projects)
        for folder in todo:
            item = judge(folder, named, False, only)
            try:
                refuse_for(holds() + working_processes())
                if item.stays:
                    say(f"  {item.label} stays: {item.stays}")
                    continue
                delete_test_folder(folder)
            except Refused:
                write_result(args, result)
                raise
            except OSError as error:
                say(f"  {item.label} FAILED: {error}")
                result["failed"].append({"folder": str(folder), "error": str(error)})
                continue
            say(f"  {item.label} deleted, {gib(item.size)}")
            result["test_folders"].append(item.record())
    say(f"Test folders deleted: {len(result['test_folders'])}, {gib(sum(item['bytes'] for item in result['test_folders']))}")
    write_result(args, result)
    return FAILED if result["failed"] else OK


REPLACED_IMAGE = re.compile(r"(.+)-replaced-[0-9a-f]{12}")
TEMPORARY_IMAGE = re.compile(rf"<none>:<none>|{REPLACED_IMAGE.pattern}|appsec-review-project-[^:]+:[^<]+")
IMAGE_JOBS = ("job_image_pin_verification", "job_project_build", "job_language_build", "job_codeql_analysis")
IMAGE_SETTINGS = ("APPSEC_REVIEW_HOST_PINS", "APPSEC_REVIEW_EXCLUSIONS_FILE")


def file_text(path: Path) -> Iterator[str]:
    """A file in pieces, because it may be large. They overlap, so that no name is cut in two."""
    tail = b""
    try:
        with path.open("rb") as stream:
            while chunk := stream.read(CHUNK):
                yield (tail + chunk).decode("utf-8", errors="replace")
                tail = chunk[-512:]
    except FileNotFoundError:
        return
    except PermissionError as error:
        raise UpkeepError(f"{path} can't be read, so it is unknown what it refers to") from error


def lines_with(names: list[str], checkout: Path) -> str:
    """The lines of a checkout that contain one of the names, in all files that Git doesn't ignore."""
    kind = "--untracked" if (checkout / ".git").exists() else "--no-index"
    result = subprocess.run(["git", "-C", str(checkout), "grep", kind, "--no-color", "-h", "-a", "-F",
                             *(part for name in names for part in ("-e", name)), "--", ".", ":(exclude)runs"],
                            capture_output=True, check=False)
    # Git skips a file it can't read, says so and still reports success.
    if result.returncode not in (0, 1) or result.stderr:
        problem = last_line(result.stderr.decode("utf-8", errors="replace"))
        raise UpkeepError(f"{checkout} can't be searched, so it is unknown which images it names: {problem}")
    return result.stdout.decode("utf-8", errors="replace")


def ignored_settings(checkout: Path) -> Iterator[Path]:
    """The files of this machine that may name an image and that Git ignores."""
    if (checkout / "data").is_dir():
        yield from (path for path in sorted((checkout / "data").iterdir()) if path.is_file())
    for folder in ("data/development", "deploy/dagster", "docs/tasks", "docs/walks", "test/acceptance"):
        yield from (path for path in everything_below(checkout / folder) if path.is_file())


def named_settings(checkouts: list[Path]) -> Iterator[Path]:
    """The settings files that an environment names, wherever they are."""
    sources = [(str(checkout), dotenv(checkout), [checkout]) for checkout in checkouts]
    for owner, values, places in [*sources, ("this environment", dict(os.environ), checkouts)]:
        for name in IMAGE_SETTINGS:
            if value := values.get(name):
                found = {folder / value for place in places for folder in (place, place / "deploy/dagster")
                         if (folder / value).is_file()}
                if not found:
                    raise UpkeepError(f"{name} of {owner} names {value}, which was not found")
                yield from sorted(found)


def image_references(projects: Path, gone: set[Path], names: list[str]) -> Iterator[str]:
    """Every text that may contain one of the names of an image which is still needed."""
    checkouts = all_checkouts(projects)
    for checkout in checkouts:
        yield lines_with(names, checkout)
    for path in [*(path for checkout in checkouts for path in ignored_settings(checkout)), *named_settings(checkouts),
                 *(path for folder in reference_folders() for path in everything_below(folder) if path.is_file())]:
        yield from file_text(path)
    for run in runs_of(checkouts):
        if run.path in gone or load(run.path / MARKER):
            continue
        places = [run.path / "data/configuration", run.path / "data/orchestration",
                  *(run.path / "jobs" / job for job in IMAGE_JOBS)]
        for path in (run.path / "run.json", *(path for place in places for path in everything_below(place))):
            if path.suffix in {".json", ".toml"} and path.is_file():
                yield from file_text(path)
    listed = docker("ps", "-aq", "--no-trunc").split()
    if listed:
        yield docker("inspect", "--format", "{{.Image}} {{.Config.Image}}", *listed)


def rollback_copies(names: dict[str, list[str]]) -> set[str]:
    """The newest replaced copy of each image, which containers/README.md promises for going back."""
    copies: dict[str, set[str]] = {}
    for image, tags in names.items():
        for match in filter(None, map(REPLACED_IMAGE.fullmatch, tags)):
            copies.setdefault(match[1], set()).add(image)
    replaced = sorted(set().union(*copies.values()))
    if not replaced:
        return set()
    listed = docker("image", "inspect", "--format", "{{.Id}} {{.Created}}", *replaced).splitlines()
    created = {image: time_text[:19] for image, _, time_text in (line.partition(" ") for line in listed)}
    return {image for images in copies.values() for image in images
            if created[image] == max(created[other] for other in images)}


def listed_images() -> dict[tuple[str, str], str]:
    """The size of each image by ID and name. Since Docker 29 the plain list leaves out images without a name."""
    listed: dict[tuple[str, str], str] = {}
    for only in ([], ["--filter", "dangling=true"]):
        for line in docker("image", "ls", "--no-trunc", "--format", "{{json .}}", *only).splitlines():
            item = json.loads(line)
            listed[item["ID"], f"{item['Repository']}:{item['Tag']}"] = item["Size"]
    return listed


def unneeded_images(projects: Path, gone: set[Path]) -> list[dict[str, str]]:
    listed = listed_images()
    names: dict[str, list[str]] = {}
    for image, name in listed:
        names.setdefault(image, []).append(name)
    # An image that also has a lasting name would free nothing.
    images = {image: tags for image, tags in names.items() if all(TEMPORARY_IMAGE.fullmatch(tag) for tag in tags)}
    for image in rollback_copies(names) & set(images):
        del images[image]
    # Docker shows and accepts the first 12 digits of an ID, and every longer form begins with them.
    known_as = {image: [image.removeprefix("sha256:")[:12], *(tag for tag in tags if tag != "<none>:<none>")]
                for image, tags in images.items()}
    for text in image_references(projects, gone, sum(known_as.values(), [])) if images else ():
        for image in list(images):
            if any(name in text for name in known_as[image]):
                del images[image]
    sizes = {image: size for (image, _), size in listed.items()}
    return [{"id": image, "names": ", ".join(tags), "size": sizes[image]} for image, tags in sorted(images.items())]


def command_images(args: argparse.Namespace) -> int:
    if args.apply and (missing := missing_reference_folders()):
        raise Refused(missing)
    if not docker_is_on():
        say("Docker is off, so its images were not checked.")
        write_result(args, {"images": [], "checked": False})
        return OK
    projects, only = Path(args.projects).expanduser(), approved(args)
    gone = set() if args.apply else {choice.run.path for choice in choose(projects, args.also, args.spared)[0]}
    with one_at_a_time():
        if args.apply:
            require_idle()
        free = unneeded_images(projects, gone)
        images = [image for image in free if only is None or image["id"] in only]
        say(f"Temporary Docker images nothing refers to: {len(images)}")
        for image in free:
            if image not in images:
                say(f"  {image['names']}  {image['id']}  {image['size']}  stays: {NOT_APPROVED}")
        say_unused(only, (image["id"] for image in free))
        code = OK
        for image in images:
            say(f"  {image['names']}  {image['id']}  {image['size']}")
            if args.apply:
                tags = [name for name in image["names"].split(", ") if name != "<none>:<none>"]
                try:
                    docker("image", "rm", "--no-prune", *(tags or [image["id"]]))
                    (STATE / "compaction-due").touch()
                except UpkeepError as error:
                    say(f"    FAILED: {error}")
                    image["error"], code = str(error), FAILED
    write_result(args, {"images": images, "checked": True})
    return code


def command_idle(args: argparse.Namespace) -> int:
    stay_idle(args.minutes)
    docker_on = docker_is_on()
    write_result(args, {"running": {"docker": docker_on, "stack": docker_on and stack_checkout(False) is not None}})
    say("Nothing is running here.")
    return OK


def command_stop(args: argparse.Namespace) -> int:
    require_idle()
    checkout = stack_checkout(False) if docker_is_on() else None
    if checkout is None:
        say("The Dagster stack is not running.")
        return OK
    result = stack_script(checkout, "stack-stop.sh")
    say(result.stdout.rstrip())
    if result.returncode != 0:
        problem = f"the Dagster stack was not stopped: {last_line(result.stdout)}"
        if result.returncode == REFUSED:
            raise Refused(problem)
        # Half stopped, its guard could no longer tell whether a review is active, and nothing would start it again.
        try:
            start_stack(checkout)
        except UpkeepError as error:
            raise UpkeepError(f"{problem}; then {error}") from error
        raise UpkeepError(problem)
    return OK


def start_stack(checkout: Path) -> None:
    """Starts the stack unless it is up; starting it once more could replace the containers of a review."""
    if stack_script(checkout, "stack-status.sh").returncode == 0:
        say("The Dagster stack is already running.")
        return
    # The model probe costs a paid request; review-start does it again before each review.
    started = stack_script(checkout, "stack-start.sh", "--no-probe")
    say(started.stdout.rstrip())
    if started.returncode != 0:
        raise UpkeepError(f"the Dagster stack did not start: {last_line(started.stdout)}")


def command_start(args: argparse.Namespace) -> int:
    require_no_review()
    if args.check:
        return OK
    checkout = stack_checkout(True)
    if checkout is None:
        say("No Dagster stack exists here; only Docker was started.")
        checkout = Path(args.projects).expanduser() / "appsec-review"
    else:
        start_stack(checkout)
    write_result(args, {"up": True})        # before the readiness check, whose failure is another problem
    if not (checkout / "scripts/run-readiness.sh").is_file():
        return OK
    ready = stack_script(checkout, "run-readiness.sh", "--only", "host")
    say(ready.stdout.rstrip())
    if ready.returncode != 0:
        raise UpkeepError(f"a review could not start: {last_line(ready.stdout)}")
    say("A review could start.")
    return OK


def unpack(path: Path, into: Path, waiting: dict[str, int], restored: set[str], modes: dict[str, int]) -> None:
    """Extracts what is missing; a file continued in later zips is put together under a temporary name."""
    with zipfile.ZipFile(path) as archive:
        for info in archive.infolist():
            match = re.fullmatch(r"(.+)\.continued-(\d+)", info.filename)
            name = match[1] if match and match[1] in waiting else info.filename
            target = into / name
            if name.startswith("/") or ".." in Path(name).parts:
                raise UpkeepError(f"{path.name} contains the unsafe path {name}")
            mode = info.external_attr >> 16
            if name.endswith("/"):
                target.mkdir(parents=True, exist_ok=True)
                modes[name] = stat.S_IMODE(mode)
                target.chmod(modes[name] | stat.S_IRWXU)
                continue
            if os.path.lexists(target):
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            if stat.S_ISLNK(mode):
                target.symlink_to(archive.read(info).decode())
                continue
            piece = int(match[2]) if match and name != info.filename else 1
            partial = target.with_name(target.name + ".restoring")
            with archive.open(info) as source, partial.open("wb" if piece == 1 else "ab") as output:
                shutil.copyfileobj(source, output, CHUNK)
            if piece < waiting.get(name, 1):
                continue
            partial.chmod(stat.S_IMODE(mode))
            seconds = struct.unpack("<i", info.extra[-4:])[0]
            os.utime(partial, (seconds, seconds))
            partial.rename(target)
            restored.add(name)


def command_restore(args: argparse.Namespace) -> int:
    projects = Path(args.projects).expanduser()
    local = [run for run in find_runs(projects)
             if args.run in (run.run_id, run.label, load(run.path / MARKER).get("tag")) and load(run.path / MARKER)]
    if args.into:
        into = Path(args.into).expanduser()
        tag = load(local[0].path / MARKER)["tag"] if len(local) == 1 else args.run
    elif len(local) == 1:
        into, tag = local[0].path, load(local[0].path / MARKER)["tag"]
    else:
        raise UpkeepError(f"{args.run} must name exactly one archived run here; found: "
                          f"{', '.join(run.label for run in local) or 'none'}. With --into it can be a release name.")
    github = github_for(args.repository)
    release = next((item for item in github.releases() if item["tag_name"] == tag and not item["draft"]), None)
    if release is None:
        raise UpkeepError(f"{args.repository} has no release {tag}")
    with one_at_a_time():
        work = work_folder(args.work_dir) / f"restore-{tag}"
        shutil.rmtree(work, ignore_errors=True)
        work.mkdir()
        try:
            into.mkdir(parents=True, exist_ok=True)
            assets = github.assets(release)
            for name in (MANIFEST, SUMS):
                github.download(assets[name], work / name)
            manifest = load(work / MANIFEST)
            restored: set[str] = set()
            modes: dict[str, int] = {}
            for index, part in enumerate(manifest["parts"], 1):
                say(f"  {index}/{len(manifest['parts'])} {part['name']}")
                github.download(assets[part["name"]], work / part["name"])
                if file_sha256(work / part["name"]) != part["sha256"]:
                    raise UpkeepError(f"{part['name']} is damaged")
                unpack(work / part["name"], into, manifest["continued"], restored, modes)
                (work / part["name"]).unlink()
            for name in sorted(modes, reverse=True):
                (into / name).chmod(modes[name])
            wrong = [name for name, digest in read_sums(work / SUMS).items()
                     if not (into / name).is_file() or file_sha256(into / name) != digest]
            if restored & set(wrong):
                raise UpkeepError(f"restored files differ from the archive: {', '.join(sorted(restored & set(wrong))[:5])}")
            for name in wrong:
                say(f"  left as it is, because it was changed here after archiving: {name}")
        finally:
            shutil.rmtree(work, ignore_errors=True)
        if RUN_ID.fullmatch(into.name):
            (into / KEEP).write_text(f"Restored from the archive on {now()[:10]}. Delete this file when the run is no "
                                     "longer needed here.\n", encoding="utf-8")
        (into / MARKER).unlink(missing_ok=True)
    say(f"Restored {len(restored)} files to {into}")
    return OK


def parser() -> argparse.ArgumentParser:
    top = argparse.ArgumentParser(prog="run-upkeep.py", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = top.add_subparsers(dest="command", required=True)
    actions: dict[str, tuple[Callable[[argparse.Namespace], int], str]] = {
        "archive": (command_archive, "archive finished runs and delete the originals"),
        "tests": (command_tests, "delete old output of tests in test/tmp"),
        "images": (command_images, "remove temporary Docker images nothing refers to"),
        "idle": (command_idle, "check that nothing is running and nobody placed a hold"),
        "stop": (command_stop, "stop the Dagster stack"),
        "start": (command_start, "start the Dagster stack and check that a review could start"),
        "restore": (command_restore, "bring an archived run back"),
    }
    for name, (action, text) in actions.items():
        command = commands.add_parser(name, help=text)
        command.set_defaults(action=action)
        command.add_argument("--projects", default="~/projects", help="folder that holds the appsec-review checkouts")
        command.add_argument("--result", help=argparse.SUPPRESS)
        if name in {"archive", "tests", "images"}:
            command.add_argument("--apply", action="store_true", help="really do it; without this only the list is shown")
            command.add_argument("--only", metavar="FILE", help="let nothing go that this file doesn't name, one per line: "
                                 "CHECKOUT/RUN, the full path of a test folder or the full ID of an image")
        if name in {"archive", "images"}:
            command.add_argument("--also", action="append", default=[], metavar="RUN",
                                 help="archive this unfinished run too (run ID or CHECKOUT/RUN)")
            command.add_argument("--except", action="append", default=[], metavar="RUN", dest="spared",
                                 help="leave this run alone, because it is about to be restarted")
        if name in {"archive", "restore"}:
            command.add_argument("--repository", default=DEFAULT_REPOSITORY, help="archive repository")
            command.add_argument("--work-dir", help="folder for the zip in transit (default: the roomiest Windows drive)")
        if name in {"archive", "tests"}:
            command.add_argument("--quiet-minutes", type=float, default=QUIET_MINUTES,
                                 help="delete something only after nothing was running for this long (default: %(default)s)")
        if name == "idle":
            command.add_argument("--minutes", type=float, default=0, help="keep looking for this long")
        if name == "start":
            command.add_argument("--check", action="store_true", help="start nothing; exit 3 if a review may be active")
        if name == "restore":
            command.add_argument("run", help="run ID, CHECKOUT/RUN or release name")
            command.add_argument("--into", metavar="DIR", help="restore to this folder instead of the run's own place")
    return top


def main(argv: list[str] | None = None) -> int:
    args = parser().parse_args(argv)
    try:
        return args.action(args)
    except Refused as error:
        print(f"refused: {error}", file=sys.stderr, flush=True)
        return REFUSED
    except (UpkeepError, OSError) as error:
        print(f"error: {error}", file=sys.stderr, flush=True)
        return FAILED


if __name__ == "__main__":
    sys.exit(main())
