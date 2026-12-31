"""Submit, inspect, or wait for a wave1 review through the live Dagster instance."""

from __future__ import annotations

import argparse
from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import time
from urllib.request import Request, urlopen
from uuid import UUID, uuid4

from appsec_review.storage import atomic_json, bounded_file_lock
from appsec_review.config.collection import COLLECTION_GRAPH


ROOT = Path(__file__).resolve().parents[3]
QUERY = """query ReviewRun($runId: ID!) {
  runOrError(runId: $runId) {
    __typename
    ... on Run {
      runId status pipelineName tags { key value }
      stepStats { stepKey status }
    }
    ... on RunNotFoundError { message }
    ... on PythonError { message }
  }
}"""
TERMINAL = {"SUCCESS", "FAILURE", "CANCELED"}
SUBMISSION_SCHEMA = "appsec-review/dagster-submission/1"


def submission_directory(root: Path) -> Path:
    return root / "runs" / "metadata" / "dagster-submission"


@contextmanager
def submission_lock(root: Path):
    with bounded_file_lock(submission_directory(root) / "submission.lock", 5):
        yield


def read_submission(root: Path) -> dict | None:
    path = submission_directory(root) / "active.json"
    if not path.exists():
        return None
    if path.stat().st_size > 1024 * 1024:
        raise ValueError("submission intent exceeds its size bound")
    record = json.loads(path.read_text(encoding="utf-8"))
    if (not isinstance(record, dict) or record.get("schema") != SUBMISSION_SCHEMA
            or record.get("state") not in {"UNCERTAIN", "SUBMITTED", "RECONCILED"}
            or not isinstance(record.get("identity"), dict)
            or not isinstance(record.get("dagster_run_id"), str)
            or str(UUID(record["dagster_run_id"])) != record["dagster_run_id"]
            or record.get("identity_sha256") != submission_identity_sha256(record["identity"])):
        raise ValueError("invalid submission intent; explicit inspection is required")
    return record


def submission_identity_sha256(identity: dict) -> str:
    return hashlib.sha256(json.dumps(identity, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def write_submission(root: Path, record: dict) -> None:
    directory = submission_directory(root)
    atomic_json(directory / "active.json", record)
    if os.name != "nt":
        # Persist both the replacement and any newly created journal directories before launch.
        for path in (directory, directory.parent, directory.parent.parent, root):
            descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(descriptor)
            finally:
                os.close(descriptor)


def submission_identity(root: Path, *, target: str, profile: str, overlay: str,
                        recording: str, image_id: str, project: str, url: str,
                        application_run_id: str | None, compiler_target: str = "clang",
                        collection_only: bool = False, no_build: bool = False,
                        cbmc: bool | None = None, esbmc: bool | None = None) -> dict:
    if compiler_target not in ("clang", "msvc"):
        raise ValueError("compiler_target must be clang or msvc")
    def git_identity(path: Path, *, target_checkout: bool = False) -> str:
        ceiling_env = {**os.environ, "GIT_CEILING_DIRECTORIES": str(path.resolve().parent)}

        def git(*arguments: str) -> str:
            result = subprocess.run(
                ["git", "-C", str(path), *arguments], capture_output=True, text=True,
                env=ceiling_env, timeout=30, check=False)
            if result.returncode:
                raise ValueError(f"cannot establish Git identity for {path}")
            return result.stdout.strip()

        if Path(git("rev-parse", "--show-toplevel")).resolve() != path.resolve():
            raise ValueError(f"submission requires a distinct Git checkout at {path}")
        head = git("rev-parse", "HEAD")
        if len(head) not in {40, 64} or any(char not in "0123456789abcdef" for char in head):
            raise ValueError(f"invalid Git commit identity for {path}")
        if git("status", "--porcelain", "--untracked-files=all" if target_checkout else "--untracked-files=no"):
            raise ValueError(f"submission requires unchanged tracked source and a clean target: {path}")
        return head

    def target_tree_sha256(path: Path) -> str:
        """Deterministic content digest for a non-Git target export (for example Perforce); never invokes Git."""
        import stat as _stat

        resolved = path.resolve(strict=True)
        if path.is_symlink() or not resolved.is_dir():
            raise ValueError(f"submission target must be a real directory: {path}")
        full_hash_ceiling = 64 * 1024 * 1024
        edge_window = 4 * 1024 * 1024
        tree = hashlib.sha256(b"appsec-review/gitless-target-tree/1\0")
        file_count = 0

        def link(entry: Path) -> None:
            # Bound by its target text and never followed, as in the target catalog snapshot.
            tree.update(f"S\0{entry.relative_to(resolved).as_posix()}\0{os.readlink(entry)}\n"
                        .encode("utf-8", "surrogateescape"))

        for root_str, dirnames, filenames in os.walk(resolved, topdown=True, followlinks=False):
            dirnames.sort()
            filenames.sort()
            cur_dir = Path(root_str)
            for dname in dirnames:
                if (cur_dir / dname).is_symlink():
                    link(cur_dir / dname)
            for fname in filenames:
                fpath = cur_dir / fname
                st = fpath.lstat()
                if _stat.S_ISLNK(st.st_mode):
                    link(fpath)
                    continue
                if not _stat.S_ISREG(st.st_mode):
                    raise ValueError(f"submission target contains a non-regular entry: {fpath}")
                rel = fpath.relative_to(resolved).as_posix()
                size = int(st.st_size)
                file_count += 1
                with fpath.open("rb") as stream:
                    if size <= full_hash_ceiling:
                        fhash = hashlib.file_digest(stream, "sha256").hexdigest()
                        tree.update(f"F\0{rel}\0{size}\0{fhash}\n".encode("utf-8"))
                    else:
                        head_sha = hashlib.sha256(stream.read(edge_window)).hexdigest()
                        stream.seek(max(0, size - edge_window))
                        tail_sha = hashlib.sha256(stream.read(edge_window)).hexdigest()
                        tree.update(f"L\0{rel}\0{size}\0{head_sha}\0{tail_sha}\n".encode("utf-8"))
        if file_count == 0:
            raise ValueError(f"submission target directory is empty: {path}")
        return tree.hexdigest()

    def mounted_path(value: str, prefix: str, local: Path) -> Path:
        if not value.startswith(prefix + "/"):
            raise ValueError(f"submission cannot bind an unmapped container path: {value}")
        path = (local / value[len(prefix) + 1:]).resolve(strict=True)
        if not path.is_relative_to(local.resolve()) or path == local.resolve():
            raise ValueError(f"submission path escapes its checkout mount: {value}")
        return path

    def digest(path: Path) -> str:
        return hashlib.sha256(path.read_bytes()).hexdigest()

    target_path = mounted_path(target, "/opt/app/targets", root / "targets")
    profile_path = root / "profiles" / f"{profile}.toml"
    overlay_path = mounted_path(overlay, "/opt/app/test/acceptance", root / "test" / "acceptance") if overlay else None
    if not image_id.startswith("sha256:") or len(image_id) != 71:
        raise ValueError("running code-location immutable image identity is unavailable")
    dot_git = target_path / ".git"
    if dot_git.is_symlink():
        raise ValueError(f"submission target .git symlink is not permitted: {target_path}")
    has_target_git = dot_git.exists()
    target_commit = git_identity(target_path, target_checkout=True) if has_target_git else None
    target_snapshot = None if has_target_git else target_tree_sha256(target_path)
    return {
        "repository_root": str(root.resolve()), "source_commit": git_identity(root),
        "target_root": str(target_path), "target_commit": target_commit,
        **({"target_snapshot_sha256": target_snapshot} if target_snapshot is not None else {}),
        "target": target, "project": project, "url": url, "code_location_image_id": image_id,
        "application_run_id": application_run_id,
        "configuration": {
            "base_sha256": digest(root / "appsec-review.toml"), "profile": profile,
            "host_pins_sha256": host_pins_identity(root),
            "profile_sha256": digest(profile_path) if profile != "dev" else None,
            "overlay_sha256": digest(overlay_path) if overlay_path else None,
            "overlay": overlay, "recording": recording, "compiler_target": compiler_target,
            **({"collection_only": True} if collection_only else {}),
            **({"no_build": True} if no_build else {}),
            **({"cbmc": cbmc} if cbmc is not None else {}),
            **({"esbmc": esbmc} if esbmc is not None else {}),
        },
    }


def check_submission(root: Path, identity: dict, run_id: str) -> None:
    if str(UUID(run_id)) != run_id:
        raise ValueError("submission requires a canonical Dagster UUID")
    record = read_submission(root)
    if record and record["state"] != "RECONCILED":
        changed = "identity mismatch; " if record["identity"] != identity else ""
        raise ValueError(
            f"{changed}submission {record['dagster_run_id']} remains {record['state']}; "
            "no resubmission is allowed. Inspect that exact run and use review_run.py reconcile "
            "--run-id <uuid> --url <original-url> only after confirmed terminal state")
    if ((record and record["dagster_run_id"] == run_id)
            or (submission_directory(root) / f"{run_id}.json").exists()):
        raise ValueError(f"submission UUID {run_id} has already been used")


def begin_submission(root: Path, identity: dict, run_id: str) -> dict:
    check_submission(root, identity, run_id)
    previous = read_submission(root)
    if previous:
        atomic_json(submission_directory(root) / f"{previous['dagster_run_id']}.json", previous)
    record = {
        "schema": SUBMISSION_SCHEMA, "dagster_run_id": run_id, "identity": identity,
        "identity_sha256": submission_identity_sha256(identity),
        "state": "UNCERTAIN", "created_at": datetime.now(timezone.utc).isoformat(),
    }
    write_submission(root, record)
    return record


def reconcile_submission(run_id: str, url: str) -> None:
    with submission_lock(ROOT):
        record = read_submission(ROOT)
        if (record is None or record["dagster_run_id"] != run_id
                or record["identity"]["url"] != url):
            raise ValueError("reconciliation requires the occupied submission's exact UUID and endpoint")
        run = get_run(url, run_id)
        tags = {item["key"]: item["value"] for item in run.get("tags", [])}
        expected_job = COLLECTION_GRAPH if record["identity"]["configuration"].get("collection_only") else "wave1_review"
        if (run.get("runId") != run_id or run.get("pipelineName") != expected_job
                or run.get("status") not in TERMINAL
                or tags.get("appsec/submission_identity") != record["identity_sha256"]):
            raise ValueError("submission is not a confirmed terminal run with matching identity; intent retained")
        record.update(state="RECONCILED", terminal_status=run["status"],
                      reconciled_at=datetime.now(timezone.utc).isoformat())
        write_submission(ROOT, record)
        print(f"reconciled_dagster_run_id={run_id}; no review submitted", flush=True)


def host_pins_identity(root: Path) -> str:
    from appsec_review.config.host_pins import load_host_pins
    return load_host_pins(root).sha256


def effective_configuration(path: Path, *, profile: str | None = None, no_build: bool = False,
                            cbmc: bool | None = None, esbmc: bool | None = None) -> dict:
    from appsec_review.config.host_pins import apply_host_pins, load_host_pins
    import tomllib
    document = tomllib.loads(path.read_text(encoding="utf-8"))
    if profile and profile != "dev":
        profile_path = path.parent / "profiles" / f"{profile}.toml"
        if profile_path.is_file():
            prof_doc = tomllib.loads(profile_path.read_text(encoding="utf-8"))
            if isinstance(prof_doc.get("build_capture"), dict) and "mode" in prof_doc["build_capture"]:
                document.setdefault("build_capture", {})["mode"] = prof_doc["build_capture"]["mode"]
            for job_id in ("job_cbmc_analysis", "job_esbmc_analysis"):
                chosen = prof_doc.get("jobs", {}).get(job_id, {}).get("settings", {})
                if isinstance(chosen, dict) and isinstance(chosen.get("enabled"), bool):
                    if job_id in document.get("jobs", {}):
                        document["jobs"][job_id].setdefault("settings", {})["enabled"] = chosen["enabled"]
    if no_build:
        document.setdefault("build_capture", {})["mode"] = "disabled"
    for job_id, choice in (("job_cbmc_analysis", cbmc), ("job_esbmc_analysis", esbmc)):
        if choice is not None and job_id in document.get("jobs", {}):
            document["jobs"][job_id].setdefault("settings", {})["enabled"] = bool(choice)
    apply_host_pins(document, load_host_pins(path.parent))
    return document


def verify_build_profile_images(document: dict, *, runner=subprocess.run) -> None:
    if any(name.startswith("APPSEC_NATIVE_") for name in os.environ):
        raise RuntimeError("Compose cannot execute native configuration; ambient engine fallback is prohibited")
    profiles = document["jobs"]["job_project_build"]["settings"]["profiles"]
    mismatches = []
    for name, profile in sorted(profiles.items()):
        inspected = runner(
            ["docker", "image", "inspect", profile["tag"], "--format", "{{.Id}}"],
            cwd=ROOT, capture_output=True, text=True, timeout=60, check=False)
        actual = inspected.stdout.strip() if inspected.returncode == 0 else "unavailable"
        if actual != profile["image_id"]:
            mismatches.append(f"{name}: expected {profile['image_id']}, resolved {actual}")
    if mismatches:
        raise RuntimeError("project build image preflight failed; " + "; ".join(mismatches))


# Build profiles whose language CodeQL analyses in build mode (planning.py language_modes defaults).
CODEQL_BUILD_PROFILES = ("native", "java", "go", "dotnet")


def verify_codeql_runtimes(document: dict, *, runner=subprocess.run, no_build: bool = False) -> list[str]:
    """Refuse a review whose CodeQL inventory cannot run; return warnings for undeclared build environments.

    With no ``[review_policy.image_builder]`` the derive path (``preinstalled_undeclared = "derive"``) is
    unavailable and every CodeQL environment needs an exact ``preinstalled_runtimes`` declaration in
    ``deploy/dagster/host-pins.toml`` for the effective application user. The source (inventory)
    image without one leaves CodeQL entirely dead (``pinned runtime did not report the required
    extractor`` on every language), so that is refused before submission; a compiled build profile
    without one is reported, because only the target decides whether that profile is used.
    smoke-cpp runs 2026-11-13-0001 to 2026-11-14-0003 recorded exactly this gap for three hours each.
    """
    from appsec_review.container_runtime.identity import application_runtime_user
    codeql = document["jobs"].get("job_codeql_analysis", {}).get("settings", {})
    if not codeql.get("enabled") or document.get("review_policy", {}).get("image_builder") is not None:
        return []
    user = application_runtime_user(str(codeql["runtime_user"]))
    declarations = [item for item in codeql.get("preinstalled_runtimes", ()) if item.get("runtime_user") == user]

    def declared(image_id: str) -> str | None:
        matches = [item for item in declarations if item.get("build_image_id") == image_id]
        if len(matches) != 1:
            return f"no preinstalled runtime declaration for {image_id} and user {user}"
        runtime_id = matches[0]["runtime_image_id"]
        inspected = runner(["docker", "image", "inspect", runtime_id, "--format", "{{.Id}}"],
                           cwd=ROOT, capture_output=True, text=True, timeout=60, check=False)
        actual = inspected.stdout.strip() if inspected.returncode == 0 else "unavailable"
        return None if actual == runtime_id else f"declared runtime image {runtime_id} resolved {actual}"

    remedy = ("; no bounded image builder is configured, so declare the runtime in deploy/dagster/host-pins.toml "
              "(docs/operations/codeql-analysis.md, Explicit preinstalled runtimes)")
    problem = declared(str(codeql["source_image_id"]))
    if problem is not None:
        raise RuntimeError(f"CodeQL runtime preflight failed for the inventory image {codeql['source_image_tag']}: "
                           f"{problem}{remedy}")
    if no_build or document.get("build_capture", {}).get("mode") == "disabled":
        return []
    warnings = []
    profiles = document["jobs"].get("job_project_build", {}).get("settings", {}).get("profiles", {})
    for name in CODEQL_BUILD_PROFILES:
        profile = profiles.get(name)
        if not profile:
            continue
        problem = declared(str(profile["image_id"]))
        if problem is not None:
            warnings.append(f"CodeQL will record TOOLCHAIN_UNAVAILABLE for the {name} build profile "
                            f"{profile['tag']}: {problem}{remedy}")
    return warnings


def get_run(url: str, run_id: str) -> dict:
    request = Request(url, data=json.dumps({"query": QUERY, "variables": {"runId": run_id}}).encode(),
                      headers={"Content-Type": "application/json"})
    with urlopen(request, timeout=15) as response:
        payload = json.load(response)
    if payload.get("errors"):
        raise RuntimeError(str(payload["errors"]))
    run = payload.get("data", {}).get("runOrError", {})
    if run.get("__typename") != "Run":
        raise RuntimeError(run.get("message") or f"Dagster run query failed: {run}")
    return run


def show_run(run: dict) -> None:
    tags = {item["key"]: item["value"] for item in run.get("tags", [])}
    active = [item["stepKey"] for item in run.get("stepStats", [])
              if item.get("status") in {"IN_PROGRESS", "STARTING"}]
    print(f"dagster_run_id={run['runId']} application_run_id="
          f"{tags.get('appsec/application_run_id', 'unallocated')} "
          f"status={run['status']} active_steps={','.join(active[:5]) or '-'}", flush=True)
    if run.get("pipelineName") == COLLECTION_GRAPH:
        print("Collection only; review not performed.", flush=True)
    if run["status"] in {"FAILURE", "CANCELED"}:
        path = ROOT / "runs" / "metadata" / "dagster-error-state" / f"{run['runId']}.log"
        if path.is_file():
            print("\n".join(path.read_text(encoding="utf-8").splitlines()[-6:]), flush=True)
        else:
            failed = [item["stepKey"] for item in run.get("stepStats", [])
                      if item.get("status") == "FAILURE"]
            print(f"error_state_file=pending failed_steps={','.join(failed[-5:]) or '-'}", flush=True)


def submit(run_id: str, url: str, *,
           stop_on_first_error: bool = False, no_probe: bool = False,
           collection_only: bool = False, no_build: bool = False,
           cbmc: bool | None = None, esbmc: bool | None = None) -> None:
    import ops

    args = ops.build_parser().parse_args(["review-start", "--url", url, "--id-wait", "0"])
    args.dagster_run_id = run_id
    args.collection_only = collection_only
    args.no_build = no_build
    args.cbmc = cbmc
    args.esbmc = esbmc
    args.stop_on_first_error = stop_on_first_error
    args.no_probe = no_probe  # default: the same model login probe review-start runs before the intent
    ops.cmd_review_start(args)
    print(f"submitted_dagster_run_id={run_id}", flush=True)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("submit", "status", "watch", "reconcile"))
    parser.add_argument("--run-id", help="Dagster UUID; generated for submit")
    parser.add_argument("--url", help="Dagster GraphQL endpoint (default http://127.0.0.1:"
                        "<APPSEC_DAGSTER_WEB_PORT, default 3000>/graphql)")
    parser.add_argument("--interval-seconds", type=int, default=30)
    parser.add_argument("--stop-on-first-error", action="store_true")
    parser.add_argument("--collection-only", action="store_true", help="submit only through catalog publication")
    parser.add_argument("--no-build", action="store_true",
                        help="submit a source-only review without executing target builds")
    for name in ("cbmc", "esbmc"):
        group = parser.add_mutually_exclusive_group()
        group.add_argument(f"--{name}", dest=name, action="store_true", default=None,
                           help=f"enable job_{name}_analysis for this review")
        group.add_argument(f"--no-{name}", dest=name, action="store_false", default=None,
                           help=f"disable job_{name}_analysis for this review")
    parser.add_argument("--no-probe", action="store_true",
                        help="submit only: skip the model login probe that runs before the submission is recorded")
    args = parser.parse_args()
    from host import url_or_default

    args.url = url_or_default(parser, args.url, "/graphql")
    if args.action != "submit" and not args.run_id:
        parser.error("--run-id is required for status and watch")
    if args.interval_seconds < 1:
        parser.error("--interval-seconds must be positive")
    run_id = args.run_id or str(uuid4())
    if args.action in {"submit", "reconcile"}:
        import ops

        try:
            if args.action == "reconcile":
                reconcile_submission(run_id, args.url)
                return 0
            submit(run_id, args.url, stop_on_first_error=args.stop_on_first_error, no_probe=args.no_probe,
                   collection_only=args.collection_only, no_build=args.no_build, cbmc=args.cbmc,
                   esbmc=args.esbmc)
        except ops.OpsError as error:
            print(f"error: {error}", file=sys.stderr, flush=True)
            return error.code
        except (OSError, ValueError, RuntimeError) as error:
            print(f"error: {error}; submission intent retained if present", file=sys.stderr, flush=True)
            return 1
    while True:
        run = get_run(args.url, run_id)
        if run["pipelineName"] not in {"wave1_review", COLLECTION_GRAPH}:
            raise RuntimeError(f"run {run_id} is not a review or collection graph")
        show_run(run)
        if args.action != "watch" or run["status"] in TERMINAL:
            return 0 if run["status"] not in {"FAILURE", "CANCELED"} else 1
        time.sleep(args.interval_seconds)


if __name__ == "__main__":
    raise SystemExit(main())
