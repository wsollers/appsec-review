"""One-shot scoring process for a blind Compose deployment. Only aggregates cross its boundary."""
from __future__ import annotations

import os
from pathlib import Path
import re
import socket
import subprocess
import sys
import tempfile
import uuid

from appsec_review.container_runtime.identity import application_runtime_user, grant_runtime_user
from appsec_review.reporting.benchmark_evidence import Evidence, admit, is_digest, require, sha256
from appsec_review.reporting.benchmark_job import ROR, delivery, measure_current
from appsec_review.signing.container_self_check import IMAGE_VARIABLE, MOUNTINFO, inspect_container, own_container_id
from appsec_review.signing.policy import default_image_verifier
from appsec_review.storage import atomic_json, canonical_json

RUNS = Path("/opt/app/runs")
GUIDE = Path("/operator-guide")
OUTPUT = Path("/benchmark-output")
RESULT = "measurement.json"
PLATFORM_MOUNTS = ("/opt/app/src", "/opt/app/docs/schemas", "/opt/appsec-review/signing",
                   "/etc/appsec-review/signing/trusted-keys")


def scorer_command(container: dict, image: str, host_relative_guide: str, work: Path, args: list[str],
                   *, name: str, user: str, module_policy: str) -> list[str]:
    require(bool(re.fullmatch(r"sha256:[a-f0-9]{64}", image)) and container["Image"] == image,
            "scorer image differs from the host-verified code location")
    require(module_policy in ("0", "1"), "unknown source signing policy")
    mounts = {m["Destination"]: m for m in container["Mounts"] if m["Type"] == "bind"}

    def source(dest: str, *, readonly: bool = True) -> Path:
        m = mounts[dest]
        require(not readonly or m.get("RW") is False, f"writable scorer platform mount: {dest}")
        return Path(m["Source"])

    src = source("/opt/app/src")
    require(src.name == "src", "daemon must expose the checkout's source bind in its host path namespace")
    repo = src.parent
    require(bool(host_relative_guide) and not Path(host_relative_guide).is_absolute(), "invalid guide location")
    # These are daemon-host paths. Do not resolve them against the code-location filesystem.
    guide = Path(os.path.normpath(repo / host_relative_guide))
    require(guide not in (*repo.parents, repo) and repo not in guide.parents, "guide must be separate from checkout")
    runs = source(str(RUNS), readonly=False)
    entries = [(source(dest), dest, True) for dest in PLATFORM_MOUNTS]
    entries.extend(((runs, str(RUNS), True), (guide, str(GUIDE), True),
                    (runs / work.relative_to(RUNS), str(OUTPUT), False)))
    cmd = ["docker", "run", "--rm", "--pull=never", "--name", name, "--network", "none", "--log-driver", "none",
           "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
           "--user", user, "--cpus", "2", "--memory", "2g", "--pids-limit", "128",
           "--tmpfs", "/tmp:rw,noexec,nosuid,nodev,size=64m", "--ulimit", "fsize=8388608:8388608",
           "--env", f"APPSEC_REVIEW_REQUIRE_SIGNED_MODULES={module_policy}"]
    for path, dest, ro in entries:
        require(path.is_absolute() and not any(c in str(path) for c in ',\r\n"\x00'), "unsafe daemon bind source")
        cmd += ["--mount", f"type=bind,src={path},dst={dest}" + (",readonly" if ro else "")]
    return [*cmd, "--entrypoint", "/usr/local/bin/python", image, "-m", __name__, *args]


def launch(run: Path, runs: Path, history: Path, catalog: dict, context: dict, ror: dict, timeout: int) -> dict:
    from appsec_review.config.native_dagster import native_execution_requested
    require(not native_execution_requested() and runs.resolve() == RUNS and run.parent == RUNS,
            "isolated scoring requires the Compose run mount")
    history_rel = history.resolve().relative_to(RUNS)
    require(history_rel.parts and not any(p in (".", "..") for p in history_rel.parts), "invalid history path")
    container_id = own_container_id(MOUNTINFO.read_text())
    container = inspect_container(container_id)
    require(container["Id"] == container_id and container["Config"]["Hostname"] == socket.gethostname(),
            "cannot identify the running reporting code location")
    image = os.environ[IMAGE_VARIABLE]
    require(container["Image"] == image, "unverified scoring image")
    default_image_verifier().verify(image, reference="benchmark scoring job")
    user = application_runtime_user("10001:10001")
    with tempfile.TemporaryDirectory(prefix=".scoring-", dir=run / "data/efficacy") as tmp:
        work = Path(tmp)
        grant_runtime_user(work, user)
        name = f"appsec-benchmark-{uuid.uuid4().hex}"
        cmd = scorer_command(container, image, catalog["guide_relative"], work,
                             [run.name, history_rel.as_posix(), context["answer_key_sha256"],
                              sha256(canonical_json(context)), sha256(canonical_json(ror))],
                             name=name, user=user, module_policy=os.environ["APPSEC_REVIEW_REQUIRE_SIGNED_MODULES"])
        try:
            result = subprocess.run(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                    stderr=subprocess.DEVNULL, check=False, timeout=timeout)
        except (subprocess.TimeoutExpired, KeyboardInterrupt) as exc:
            subprocess.run(["docker", "rm", "--force", name], capture_output=True, timeout=30, check=False)
            if isinstance(exc, KeyboardInterrupt):
                raise
            raise RuntimeError("benchmark scoring job timed out") from exc
        if result.returncode:
            raise RuntimeError(f"benchmark scoring job failed (exit {result.returncode}); check read access, pins and limits")
        measured = Evidence(work).doc(RESULT, limit=8 << 20)
        measured["scoring"].update(image_id=image, signed_modules=os.environ["APPSEC_REVIEW_REQUIRE_SIGNED_MODULES"] == "1")
        return measured


def main(args: list[str]) -> int:
    if len(args) != 5:
        return 2
    rid, history_rel, key, context_pin, ror_pin = args
    require(bool(re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}", rid)) and all(map(is_digest, args[2:])),
            "invalid scoring request")
    run, history = RUNS / rid, RUNS / history_rel
    require(history.resolve().is_relative_to(RUNS) and run.resolve() == run, "foreign scoring paths")
    admission = admit(run, GUIDE)
    require(admission.key_sha256 == key and sha256(canonical_json(delivery(run, key))) == context_pin,
            "stale key or delivery")
    ror = Evidence(run).doc(ROR, pin=ror_pin)
    measured = measure_current(run, admission, RUNS, history, GUIDE, ror)
    atomic_json(OUTPUT / RESULT, measured)
    return 0


if __name__ == "__main__":
    # Never emit key data or untrusted artifact contents into shared Docker logs.
    try:
        sys.exit(main(sys.argv[1:]))
    except (OSError, ValueError, RuntimeError, TypeError, KeyError) as error:
        sys.stderr.write(f"benchmark scoring refused: {type(error).__name__}\n")
        sys.exit(1)
