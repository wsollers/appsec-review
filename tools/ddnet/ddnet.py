"""Check out, build and scan pinned DDNet snapshots without the live Dagster stack.

    python tools/ddnet/ddnet.py checkout 20.2.1 [--from targets/ddnet]
    python tools/ddnet/ddnet.py image 20.2.1
    python tools/ddnet/ddnet.py config 20.2.1 [--codeql-source sha256:...]
    python tools/ddnet/ddnet.py facts 20.2.1 --check     # drop --check to start the run
    python tools/ddnet/ddnet.py history 2026-03-05 --check
    python tools/ddnet/ddnet.py job 20.2.1 job_cpp_compiled_analysis --check
    python tools/ddnet/ddnet.py lean 20.2.1 --check
    python tools/ddnet/ddnet.py github-scan 20.2.1 [--build-only | --keep-database]

Snapshots and limits come from snapshots.toml. Run it with the repository's Python environment.
"""
from __future__ import annotations

import argparse
from collections.abc import Mapping, Sequence
from datetime import datetime
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tomllib
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
HERE = Path(__file__).resolve().parent
STATE = ROOT / "test/tmp/ddnet"
PROC = Path("/proc")
BASE_ID, BASE_USER = "sha256:5b881e8dd310cf364afef96f1e3d0b165fcb552684b5925e7ba36c410976eb41", "10001:10001"
BASE = "audit-buildenv-cpp:local"
CODEQL_SOURCE = "audit-codeql:custom-2.27.0"
MODEL_JOBS = ("job_target_analysis_plan", "job_project_build", "job_dependency_intelligence",
              "job_owasp_control_assessment")
# The review itself. No run here reaches these jobs, but the connectivity job of a run that is not
# collection-only asks for the model of every job that is on.
REVIEW_JOBS = ("job_independent_review_club", "job_poc_generation", "job_lean_finding_verification",
               "job_remediation_planning", "job_remediation_validation", "job_source_only_judgment")
REVIEW_MODELS = r"(?m)^\[jobs\.job_inference_security_review\.settings\.models\.\w+\]$"
HISTORY_JOB = "job_source_history_analysis"
LEAN_JOB = "job_lean_model_generation"
ESBMC_JOB = "job_esbmc_analysis"
PUBLICATION_JOB = "job_review_data_indexing"


def snapshots() -> dict[str, Any]:
    document = tomllib.loads((HERE / "snapshots.toml").read_text(encoding="utf-8"))
    if document["schema"] != "appsec-review/ddnet-snapshots/1":
        raise SystemExit("unsupported snapshots.toml")
    return document


def run(*argv: str | Path, cwd: Path | None = None, env: Mapping[str, str] | None = None,
        data: str | None = None) -> str:
    done = subprocess.run([str(item) for item in argv], cwd=cwd, env=env, input=data, text=True,
                          stdout=subprocess.PIPE, check=False)
    if done.returncode:
        raise SystemExit(f"exit {done.returncode}: {' '.join(str(item) for item in argv)}")
    return done.stdout.strip()


def checkout_path(name: str) -> Path:
    return ROOT / "targets" / f"ddnet-{name}"


def image_tag(name: str) -> str:
    return f"appsec-review/buildenv-ddnet-native:{name}"


# ---------------------------------------------------------------------------------------- checkout


def active_reviews() -> list[str]:
    """Reviews and DDNet scans already using this host. Fails when the running stack cannot be asked."""
    sys.path[:0] = [str(ROOT / "src"), str(ROOT / "deploy/dagster/bin")]
    import ops

    active: list[str] = []
    try:
        ops.guard_active_runs(ops.default_url(), ops.stack_containers(ops.deployment_project()), False, "start")
    except ops.OpsError as error:
        active.append(str(error))
    own = {os.getpid(), os.getppid()}
    for entry in PROC.iterdir():
        if entry.name.isdigit() and int(entry.name) not in own:
            try:
                argv = (entry / "cmdline").read_bytes().decode(errors="replace").split("\0")
            except OSError:  # the process ended
                continue
            if starts_work(argv):
                active.append(f"process {entry.name}: {' '.join(argv).strip()[:200]}")
    return active


def starts_work(argv: Sequence[str]) -> bool:
    """Whether a command line is a review run outside Dagster, or this tool's own run or scan.

    A shell only names the command it will start, for example while it queues; the command has its own process.
    """
    if argv and Path(argv[0]).name in ("bash", "sh", "dash"):
        return False
    for index, item in enumerate(argv):
        rest = argv[index + 1:]
        if Path(item).name == "appsec-review" or item in ("appsec_review", "appsec_review.cli"):
            return bool({"run", "start", "quick-review", "resume"} & set(rest))
        if Path(item).name == "ddnet.py":
            return ("--check" not in rest and bool({"facts", "history", "job", "lean"} & set(rest))) or (
                "github-scan" in rest and "--build-only" not in rest)
    return False


def verify_checkout(path: Path, entry: Mapping[str, Any]) -> dict[str, Any]:
    """Prove that the repository holds the pinned commit, its ancestors and nothing else."""
    def git(*args: str) -> str:
        return run("git", *args, cwd=path)

    commit = entry["commit"]
    if git("rev-parse", "HEAD") != commit:
        raise SystemExit(f"{path} is not at {commit}")
    tree = git("rev-parse", "HEAD^{tree}")
    if entry.get("tree", tree) != tree:
        raise SystemExit(f"{path} has tree {tree}, expected {entry['tree']}")
    refs = git("for-each-ref", "--format=%(refname)").splitlines()
    problems = [label for label, found in (
        ("uncommitted changes", git("status", "--porcelain")),
        ("remotes", git("remote")),
        ("refs other than its branch", refs != ["refs/heads/snapshot"]),
        ("shared object storage", (path / ".git/objects/info/alternates").exists()),
        ("shallow history", git("rev-parse", "--is-shallow-repository") == "true"),
    ) if found]
    reachable = {line.split(" ", 1)[0] for line in git("rev-list", "--objects", commit).splitlines()}
    stored = set(git("cat-file", "--batch-all-objects", "--batch-check=%(objectname)").splitlines())
    if stored - reachable:
        problems.append(f"{len(stored - reachable)} objects not reachable from the snapshot")
    if problems:
        raise SystemExit(f"{path} has " + "; ".join(problems))
    return {"commit": commit, "tree": tree, "commits": int(git("rev-list", "--count", commit)),
            "objects": len(stored)}


def checkout(name: str, document: Mapping[str, Any], source: str | None) -> None:
    entry, path = document["snapshots"][name], checkout_path(name)
    if not path.exists():
        url = str(Path(source).resolve()) if source else entry.get("repository_url", document["repository_url"])
        exempt = STATE / "fsck-exempt"
        exempt.parent.mkdir(parents=True, exist_ok=True)
        exempt.write_text("\n".join(document["fsck_exempt"]) + "\n", encoding="utf-8")
        run("git", "init", "-q", "-b", "snapshot", path)
        for key, value in (("core.symlinks", "false"), ("core.autocrlf", "false"), ("gc.auto", "0"),
                           ("core.logAllRefUpdates", "false")):
            run("git", "config", key, value, cwd=path)
        # The URL is not stored: a history run must not be able to fetch anything later.
        run("git", "-c", "fetch.fsckObjects=true", "-c", f"fetch.fsck.skipList={exempt}", "fetch", "-q",
            "--no-tags", "--no-recurse-submodules", "--no-write-fetch-head", url, entry["commit"], cwd=path)
        run("git", "-c", "advice.detachedHead=false", "reset", "-q", "--hard", entry["commit"], cwd=path)
    print(json.dumps({"snapshot": name, "path": str(path.relative_to(ROOT)), **verify_checkout(path, entry)}))


# ------------------------------------------------------------------------------------------- image


def base_tag() -> str:
    """The tag that holds the pinned base. The usual one can point to a snapshot image during a live review."""
    for tag in (BASE, f"audit-buildenv-cpp:base-{BASE_ID[7:19]}"):
        if present(tag) and image_id(tag) == BASE_ID:
            return tag
    raise SystemExit(f"no audit-buildenv-cpp tag holds the pinned base {BASE_ID}")


def image(name: str) -> None:
    """Build the build image; its context holds Cargo manifests only, so no DDNet source enters it."""
    source, context = checkout_path(name), STATE / name / "image-context"
    shutil.rmtree(context, ignore_errors=True)
    tracked = run("git", "ls-files", "--", "Cargo.toml", "Cargo.lock", "src/**/Cargo.toml", "src/**/build.rs",
                  cwd=source).splitlines()
    for item in tracked:
        if item.startswith(("src/mastersrv/", "src/masterping/")):
            continue
        (context / "manifests" / item).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source / item, context / "manifests" / item)
    # Host networking: the WSL interface has a smaller MTU than Docker's bridge, which stalls downloads.
    run("docker", "build", "-q", "--network", "host", "-f", HERE / "deps.Dockerfile", "--build-arg",
        f"BASE={base_tag()}", "--build-arg", f"BASE_USER={BASE_USER}", "-t", image_tag(name), context)
    print(image_tag(name), image_id(image_tag(name)))


def image_id(tag: str) -> str:
    return run("docker", "image", "inspect", "--format", "{{.Id}}", tag)


# ------------------------------------------------------------------------------------- facts run


def config_path(name: str) -> Path:
    return ROOT / f"ddnet-{name}.local.toml"


def pins_path(name: str) -> Path:
    return STATE / name / "host-pins.toml"


def overrides(name: str, facts: Mapping[str, Any]) -> dict[tuple[str, str], Any]:
    codeql = "jobs.job_codeql_analysis.settings"
    values: dict[tuple[str, str], Any] = {(f"jobs.{job}.settings.model", "enabled"): False for job in MODEL_JOBS}
    values.update({(f"jobs.{job}.settings", "enabled"): False for job in REVIEW_JOBS})
    values.update({
        (f"jobs.{LEAN_JOB}.settings", "enabled"): True,
        (f"jobs.{LEAN_JOB}.settings", "target"): "ddnet",
        ("jobs.job_owasp_control_assessment.settings", "enabled"): False,
        ("jobs.job_source_history_analysis.settings.github", "enabled"): False,
        ("jobs.job_project_build.settings.profiles.native", "tag"): image_tag(name),
        ("jobs.job_project_build.settings", "command_timeout_seconds"): facts["project_build_timeout_seconds"],
        (codeql, "database_timeout_seconds"): facts["codeql_database_timeout_seconds"],
        (codeql, "query_timeout_seconds"): facts["codeql_query_timeout_seconds"],
        (codeql, "threads"): facts["codeql_threads"],
        (codeql, "ram_mb"): facts["codeql_ram_mb"],
    })
    return values


def replace_values(text: str, values: Mapping[tuple[str, str], Any]) -> str:
    """Change existing keys in place, so an option that no longer exists stops the run."""
    for (table, key), value in values.items():
        header = re.search(rf"(?m)^\[{re.escape(table)}\][^\n]*\n", text)
        if header is None:
            raise SystemExit(f"appsec-review.toml has no [{table}]")
        following = re.search(r"(?m)^\[", text[header.end():])
        end = header.end() + following.start() if following else len(text)
        body, count = re.subn(rf"(?m)^{re.escape(key)}[ \t]*=.*$", lambda _: f"{key} = {json.dumps(value)}",
                              text[header.end():end])
        if count != 1:
            raise SystemExit(f"[{table}] has {count} values named {key}")
        text = text[:header.end()] + body + text[end:]
    return text


def config_text(name: str, document: Mapping[str, Any]) -> str:
    text = (ROOT / "appsec-review.toml").read_text(encoding="utf-8")
    text, count = re.subn(REVIEW_MODELS, r"\g<0>\nenabled = false", text)
    if not count:
        raise SystemExit("appsec-review.toml has no models of job_inference_security_review")
    return replace_values(text, overrides(name, document["facts"]))


def write_config(name: str, document: Mapping[str, Any], codeql_source: str | None) -> None:
    """Write this snapshot's configuration and image pins; the repository's own files stay unchanged."""
    config_path(name).write_text(config_text(name, document), encoding="utf-8")
    pins = tomllib.loads((ROOT / "deploy/dagster/host-pins.toml").read_text(encoding="utf-8"))
    bound = pins["images"]
    bound[image_tag(name)] = image_id(image_tag(name))
    if codeql_source:
        bound[CODEQL_SOURCE] = codeql_source
    # A live review of a snapshot points the shared C++ tag to that snapshot's image. No job here uses the tag,
    # but the image gate checks it, so accept exactly the snapshot images besides the repository's pin.
    own = {image_id(image_tag(item)) for item in document["snapshots"] if present(image_tag(item))}
    if present(BASE) and image_id(BASE) in own:
        bound[BASE] = image_id(BASE)
    # A declared CodeQL runtime must match the source image and exist; without one, a runtime is derived.
    declared = [item for item in pins["preinstalled_runtimes"]
                if item["source_image_id"] == bound[CODEQL_SOURCE] and present(item["runtime_image_id"])]
    lines = [f"schema = {json.dumps(pins['schema'])}", *([] if declared else ["preinstalled_runtimes = []"]),
             "", "[images]", *(f"{json.dumps(tag)} = {json.dumps(value)}" for tag, value in sorted(bound.items()))]
    for item in declared:
        lines += ["", "[[preinstalled_runtimes]]", *(f"{key} = {json.dumps(value)}" for key, value in item.items())]
    pins_path(name).parent.mkdir(parents=True, exist_ok=True)
    pins_path(name).write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(config_path(name).relative_to(ROOT), pins_path(name).relative_to(ROOT),
          f"declared CodeQL runtimes: {len(declared)}")


def present(image: str) -> bool:
    return subprocess.run(["docker", "image", "inspect", image], stdout=subprocess.DEVNULL,
                          stderr=subprocess.DEVNULL, check=False).returncode == 0


def load(name: str, *, lean: bool = False) -> Any:
    """Load the snapshot's configuration with this checkout's code."""
    os.environ.update({"PYTHONDONTWRITEBYTECODE": "1", "PYTHONPATH": str(ROOT / "src"),
                       "APPSEC_REVIEW_HOST_PINS": str(pins_path(name))})
    sys.dont_write_bytecode = True
    sys.path.insert(0, str(ROOT / "src"))
    import appsec_review
    from appsec_review.config import load_config

    imported = Path(appsec_review.__file__ or "").resolve()
    if not imported.is_relative_to(ROOT / "src"):
        raise SystemExit(f"appsec_review was imported from {imported}")
    if not lean:
        return load_config(config_path(name), profile="dev", collection_only=True)
    # A collection-only run admits neither Lean models nor ESBMC. This one starts its jobs one by one instead.
    config = load_config(config_path(name), profile="dev", cbmc=False, esbmc=True)
    from appsec_review.jobs.job_review_intake.job import required_models

    if needed := required_models(json.loads(config.resolved_json))[0]:
        raise SystemExit(f"these jobs would still use a model: {sorted({item['job_id'] for item in needed})}")
    return config


def unavailable_images(resolved: Mapping[str, Any]) -> list[str]:
    """Apply the run's own image gate, which covers every enabled catalog image, before starting."""
    from appsec_review.config.host_pins import bound_catalog_images
    from appsec_review.jobs.job_image_pin_verification.pins import CATALOG, configured_pins

    catalog = tomllib.loads((ROOT / CATALOG).read_text(encoding="utf-8"))["images"]
    pins = configured_pins(bound_catalog_images(catalog, resolved), resolved)
    return sorted({f"{pin['tag'] or pin['image_id']} is not {pin['image_id']}" for pin in pins
                   if not present(pin["tag"] or pin["image_id"])
                   or pin["image_id"] not in (None, image_id(pin["tag"] or pin["image_id"]))})


def job_graph(config: Any) -> Mapping[str, Sequence[str]]:
    """The jobs of a facts run, or of a run that also generates Lean models and runs ESBMC."""
    if config.collection_only:
        return dict(config.collection_graph)
    from appsec_review.orchestration.topology import upstream_closure, wave1_dependencies
    from appsec_review.runtime import job_is_enabled

    enabled = wave1_dependencies({job_id for job_id in config.jobs if job_is_enabled(config, job_id)}) or {}
    wanted = {LEAN_JOB, PUBLICATION_JOB}
    return {job_id: enabled[job_id]
            for job_id in wanted.union(*(upstream_closure(job_id, enabled, set(enabled)) for job_id in wanted))}


def job_order(config: Any, lasts: Sequence[str]) -> list[str]:
    """These jobs, each after only the jobs it needs."""
    from appsec_review.orchestration.topology import upstream_closure

    graph, order = job_graph(config), []
    for last in lasts:
        pending = {last, *upstream_closure(last, graph, set(graph))} - set(order)
        while pending:
            order.append(min(item for item in pending if not pending & set(graph[item])))
            pending.remove(order[-1])
    return order


def run_jobs(config: Any, target: Path, lasts: Sequence[str]) -> int:
    """Start these jobs and the jobs they need one by one, all in one run."""
    from appsec_review.runtime.launch import launch, launch_inputs
    from appsec_review.runtime.registry import builtin_registry
    from appsec_review.runtime.runner import JobRunner

    registry, run_id = builtin_registry(), None
    for job_id in job_order(config, lasts):
        job = registry.build(job_id)
        outcome = launch(JobRunner(config), job, launch_inputs(job, target=target), run_id=run_id)
        run_id = outcome["run_id"]
        print(json.dumps({"run_id": run_id, "job": job_id, "status": outcome["status"]["status"]}), flush=True)
    return 0


def facts(name: str, document: Mapping[str, Any], check: bool, only: str | None = None) -> int:
    if config_path(name).read_text(encoding="utf-8") != config_text(name, document):
        raise SystemExit(f"{config_path(name).name} is out of date; run `ddnet.py config {name}` again")
    config = load(name, lean=only == LEAN_JOB)
    if only and only not in job_graph(config):
        raise SystemExit(f"{only} is not a job of a facts run")
    # The models come first, so a failure in a job they don't need can't cost them.
    lasts = (LEAN_JOB, PUBLICATION_JOB) if only == LEAN_JOB else (only,)
    from appsec_review import cli
    from appsec_review.container_runtime.derived_images import cleanup_run_derived_images
    from appsec_review.storage.runs import RunStore

    first, created = int(document["facts"]["first_run_serial"]), []
    original = RunStore.create

    def create(self: RunStore, instant: datetime) -> tuple[str, Path]:
        day = instant.date().isoformat()
        for serial in range(first, 10_000):
            run_id = f"{day}-{serial:04d}"
            path = self.root / run_id
            if path.exists():
                continue
            for part in ("jobs", "data/configuration", "data/logs"):
                (path / part).mkdir(parents=True)
            created.append(path)
            return run_id, path
        raise RuntimeError(f"no DDNet run ID left for {day}")

    identity = verify_checkout(checkout_path(name), document["snapshots"][name])
    missing, active = unavailable_images(json.loads(config.resolved_json)), active_reviews()
    argv = ["--config", str(config_path(name)), "--profile", "dev", "start", "--target",
            str(checkout_path(name)), "--collection-only"]
    print(json.dumps({"snapshot": name, **identity, "runs_dir": str(config.runtime.runs_dir), "first_run_serial": first,
                      **({"jobs_in_order": job_order(config, lasts)} if only else
                         {"jobs": len(job_graph(config)), "command": ["appsec-review", *argv]}),
                      "unavailable_images": missing, "active_reviews": active}, indent=1))
    if check or missing or active:
        return 1 if missing or active else 0
    RunStore.create = create  # type: ignore[method-assign]
    try:
        return run_jobs(config, checkout_path(name), lasts) if only else int(cli.main(argv) or 0)
    finally:
        RunStore.create = original  # type: ignore[method-assign]
        for path in created:
            print(json.dumps({"run_id": path.name, "removed_images": cleanup_run_derived_images(path)}))


# ----------------------------------------------------------------------------------- GitHub's scan


def codeql_image(name: str) -> str:
    """Put the pinned CodeQL onto this snapshot's build image, the way the review's CodeQL job does."""
    config = load(name)
    from appsec_review.codeql.runtime import CodeQLImageResolver

    work, tag = STATE / name / "github-scan", image_tag(name)
    resolver = CodeQLImageResolver(
        repository_root=ROOT, metadata_root=work / "image", run_root=work / "image-run",
        settings=config.jobs["job_codeql_analysis"].typed_settings, releases=config.review_policy.releases)
    resolved, _, _ = resolver.resolve(build_image_tag=tag, build_image_id=image_id(tag), runtime_user="1000:1000")
    return str(resolved.image_id)


def kept_database_version(database: Path, commit: str) -> str:
    """The CodeQL release that made this database, once it is known to be complete and of this commit."""
    description = database / "codeql-database.yml"
    text = description.read_text(encoding="utf-8") if description.is_file() else ""
    found = {key: match[1] for key in ("sha", "cliVersion", "finalised")
             if (match := re.search(rf"^\s*{key}: (\S+)$", text, re.MULTILINE))}
    if found.get("sha") != commit or found.get("finalised") != "true" or "cliVersion" not in found:
        raise SystemExit(f"{database} is not a complete database of {commit}; scan without --keep-database")
    return found["cliVersion"]


def github_scan(name: str, document: Mapping[str, Any], build_only: bool, suite: str | None = None,
                keep_database: bool = False) -> None:
    """GitHub's default suite, then its extended suite, or only one, over the build in DDNet's own workflow."""
    entry, scan, work = document["snapshots"][name], document["github_scan"], STATE / name / "github-scan"
    source = work / "source"
    if not build_only and (active := active_reviews()):
        raise SystemExit("another run is active: " + "; ".join(active))
    if not source.exists():
        run("git", "clone", "-q", "--no-checkout", checkout_path(name), source)
        run("git", "checkout", "-q", "--detach", entry["commit"], cwd=source)
        run("git", "submodule", "update", "--init", "--recursive", "--depth", "1", cwd=source)
    for path, commit in ((source, entry["commit"]), (source / "ddnet-libs", entry["libs_commit"])):
        if run("git", "rev-parse", "HEAD", cwd=path) != commit or run("git", "status", "--porcelain", cwd=path):
            raise SystemExit(f"{path} is not a clean checkout of {commit}")
    made_by = kept_database_version(work / "database", entry["commit"]) if keep_database else None
    # CodeQL only sees what is compiled while it watches, so every new database starts from an empty build folder.
    (work / "build.sh").write_text("\n".join([
        "#!/bin/bash", "set -eu", "rm -rf /work/source/release", "mkdir /work/source/release",
        "cd /work/source/release",
        " ".join(["cmake", "-G", "Ninja", *scan["cmake"], ".."]),
        f"cmake --build . --config RelWithDebInfo --target {scan['target']} --parallel {scan['cpus']}"]) + "\n",
        encoding="utf-8")
    limits = [f"--threads={scan['cpus']}", f"--ram={scan['ram_mb']}"]
    steps = ["bash /work/build.sh > /work/build.log 2>&1"] if build_only else [
        "codeql version --format=terse > /work/codeql-version",
        "codeql resolve packs --format=json > /work/codeql-packs.json",
        f'test "$(codeql version --format=terse)" = {made_by}' if made_by else
        " ".join(["codeql database create /work/database --overwrite --language=cpp --source-root=/work/source",
                  *limits, "--command='bash /work/build.sh'"]),
        # CodeQL does not name the scanned commit in its results. The snippets let a reader compare them with a source.
        *(" ".join(["codeql database analyze /work/database", f"codeql/cpp-queries:codeql-suites/{query_suite}", *limits,
                    f"--format=sarif-latest --sarif-add-snippets --output=/work/{label}.sarif --rerun"])
          for label, query_suite in scan["suites"].items() if suite in (None, label))]
    # The fixed container name stops a second scan of this snapshot before it touches the build folder.
    run("docker", "run", "--rm", "--name", f"ddnet-github-scan-{name}", "--network", "none",
        "--user", "1000:1000", "--cpus", str(scan["cpus"]), "--memory", f"{scan['memory_gb']}g",
        "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
        "-e", "CC=gcc", "-e", "CXX=g++", "-v", f"{work}:/work", "-w", "/work", "--entrypoint", "bash",
        image_tag(name) if build_only else codeql_image(name), "-euc", "\n".join(steps))
    print(work.relative_to(ROOT))


def main() -> int:
    document = snapshots()
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    for command in ("checkout", "image", "config", "facts", "history", "job", "lean", "github-scan"):
        sub = commands.add_parser(command)
        sub.add_argument("snapshot", choices=sorted(document["snapshots"]))
        if command == "checkout":
            sub.add_argument("--from", dest="source", help="local clone to copy from instead of the URL")
        elif command == "config":
            sub.add_argument("--codeql-source", metavar="IMAGE_ID", help="ID of a rebuilt CodeQL source image")
        elif command in ("facts", "history", "job", "lean"):
            if command == "job":
                sub.add_argument("job", help="the last job to run")
            sub.add_argument("--check", action="store_true", help="validate everything without starting the run")
        elif command == "github-scan":
            build = sub.add_mutually_exclusive_group()
            build.add_argument("--build-only", action="store_true", help="test the build without CodeQL")
            build.add_argument("--keep-database", action="store_true",
                               help="query the database of the last scan instead of building again")
            sub.add_argument("--suite", choices=sorted(document["github_scan"]["suites"]), help="run only this suite")
    args = parser.parse_args()
    if args.command == "checkout":
        checkout(args.snapshot, document, args.source)
    elif args.command == "image":
        image(args.snapshot)
    elif args.command == "config":
        write_config(args.snapshot, document, args.codeql_source)
    elif args.command in ("facts", "history", "job", "lean"):
        only = {"history": HISTORY_JOB, "lean": LEAN_JOB}.get(args.command, getattr(args, "job", None))
        return facts(args.snapshot, document, args.check, only)
    else:
        github_scan(args.snapshot, document, args.build_only, args.suite, args.keep_database)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
