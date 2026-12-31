"""Run the bounded lifecycle commands for the local Dagster Compose project.

``build`` builds the tooling-only final image stage, signs and verifies its ID, then records it in
``.env``. ``start`` and ``reload`` verify the selected image on the host and sign the mounted sources
before touching Compose. The shell's explicit image ID takes precedence over the recorded ID; the
build tag is used only before an ID has been selected. Successful launches record the verified ID. ``reload``
recreates every service in ``IMAGE_SERVICES`` and leaves PostgreSQL running. Only ``start`` and ``reload``
create containers, so only they carry ``GITHUB_TOKEN`` from this shell's ``gh`` login
(``host.compose_environment``).
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import tomllib
from typing import Mapping

from host import (EFFECTIVE_MEMORY_MAX_VARIABLE, IMAGE_SERVICES, IMAGE_VARIABLE, actual_platform, compose_environment,
                  deployment_profile, image_tag, image_target, non_launching_environment, provider_overlay,
                  read_environment, reject_native_environment, reject_other_deployments,
                  resolve_effective_memory_max_bytes, validate_deployment)
from image_signing import IMAGE_ID, Runner, SigningError, SigningSettings, sign_image, sign_modules, verify_image
from ops_readiness import (CGROUP_ROOT, CODE_LOCATION_MEMORY_VARIABLE, CgroupSliceReadiness, ReadinessError,
                           capacity_budget_mb, capacity_refusal, check_cgroup_slice_memory_envelopes,
                           check_host_capacity, required_capacities)


deployment = Path(__file__).resolve().parents[1]
repository = deployment.parents[1]
environment_file = deployment / ".env"
OK, FAILED, REFUSED = 0, 1, 3
commands = {
    "config": ["config"],
    "build": [],
    "start": ["up", "-d", "--wait"],
    # Recreates every service that runs the image, so none keeps an older one; PostgreSQL is untouched.
    "reload": ["up", "-d", "--no-deps", "--force-recreate", "--wait", *IMAGE_SERVICES],
    "status": ["ps"],
    "logs": ["logs", "--tail", "100"],
    "stop": ["stop"],
}
LAUNCHING = {"start", "reload"}


def check_host_slice_readiness(
    platform: str,
    *,
    cgroup_root: Path | None = None,
) -> CgroupSliceReadiness:
    if platform == "windows":
        return CgroupSliceReadiness(ok=True, checks=(), errors=())
    root = CGROUP_ROOT if cgroup_root is None else cgroup_root
    return check_cgroup_slice_memory_envelopes(cgroup_root=root)


def check_host_capacity_readiness(platform: str, environ: Mapping[str, str]) -> tuple[tuple[str, ...], str | None]:
    """Names of the host capacities the overlay or ``.env`` requires, and why the host does not meet them."""
    values = read_environment(environment_file) if environment_file.is_file() else {}
    overlay = {**values, **environ}.get("APPSEC_REVIEW_CONFIG_OVERLAY", "")
    # Compose lets the shell override the container limit; the slice values are only ever read from the file.
    if CODE_LOCATION_MEMORY_VARIABLE in environ:
        values[CODE_LOCATION_MEMORY_VARIABLE] = environ[CODE_LOCATION_MEMORY_VARIABLE]
    names = []
    try:
        for capacity in required_capacities(repository, values, overlay=overlay):
            errors = check_host_capacity(capacity, values, platform=platform, cgroup_root=CGROUP_ROOT,
                                         budget_mb=capacity_budget_mb(repository, capacity.name))
            if errors:
                return (), capacity_refusal(capacity.name, errors)
            names.append(capacity.name)
    except ReadinessError as error:
        return (), str(error)
    return tuple(names), None


def benchmark_catalog(root: Path) -> str:
    """Public eligibility only. The guide itself is never a Compose service mount."""
    from appsec_review.config.efficacy_report import parse_efficacy_report
    from appsec_review.reporting.benchmark_evidence import guide_keys
    with (root / "appsec-review.toml").open("rb") as stream:
        settings = parse_efficacy_report(tomllib.load(stream).get("reporting", {}).get("efficacy_report"))
    guide = (root / settings.smoke_guide_dir).resolve()
    keys: dict[str, str | None] = {}
    if guide.is_dir() and settings.enabled and settings.auto_smoke_score:
        if guide in (*root.parents, root) or root in guide.parents:
            raise ValueError("the operator smoke guide must be separate from the shared checkout")
        for repo, rev, _, digest, _ in guide_keys(guide):
            slot = f"{repo}@{rev}"
            keys[slot] = None if slot in keys else digest
    return json.dumps({"keys": keys, "guide_setting": settings.smoke_guide_dir,
                       "guide_relative": Path(os.path.relpath(guide, root)).as_posix()},
                      sort_keys=True, separators=(",", ":"))


def compose_base(platform: str, profile: str) -> list[str]:
    return ["docker", "compose", "--env-file", str(environment_file), "-f", str(deployment / "compose.yaml"),
            "-f", str(deployment / provider_overlay(platform, profile))]


def signing_settings(environ: Mapping[str, str]) -> SigningSettings:
    recorded = read_environment(environment_file) if environment_file.is_file() else {}
    return SigningSettings.load({**recorded, **environ})


# Development hosts may launch with signed-module enforcement off (deploy/dagster/.env or the shell).
# The image is still verified and launched by exact ID; only the mounted sources go unverified.
UNSIGNED_VARIABLE = "APPSEC_UNSIGNED_MODULES"
# The directory Compose mounts read-only at /opt/appsec-review/signing; it holds the module envelope
# signed at launch, and it must exist even for an unsigned development launch.
ENVELOPE_DIRECTORY = deployment / "signing"


def build(platform: str, profile: str, environ: Mapping[str, str], *, runner: Runner = subprocess.run) -> str:
    """Build the tooling-only final stage, sign the image and verify it; return the verified ID.

    The image contains no application sources, so nothing is signed into it here: the module
    envelope over the mounted checkout is produced by ``start``/``reload`` instead.
    """
    settings = signing_settings(environ)
    tag, target = image_tag(platform, profile), image_target(platform, profile)
    command = ["docker", "build", "--file", str(deployment / "Dockerfile"), "--target", target,
               "--tag", tag, str(repository)]
    if runner(command, cwd=repository, env={**environ, "DOCKER_BUILDKIT": "1"}, check=False).returncode != 0:
        raise SigningError(f"docker build of {target} failed")
    signed = sign_image(settings, repository, tag, runner=runner)
    verified = verify_image(settings, repository, signed, runner=runner)
    print(f"built, signed and verified {tag} as {verified}", flush=True)
    return verified


def verified_image(platform: str, profile: str, environ: Mapping[str, str], *,
                   runner: Runner = subprocess.run) -> str:
    """Verify the explicit or recorded exact ID; use the build tag only for an unpinned first launch."""
    recorded = read_environment(environment_file) if environment_file.is_file() else {}
    if IMAGE_VARIABLE in environ or IMAGE_VARIABLE in recorded:
        reference = environ[IMAGE_VARIABLE] if IMAGE_VARIABLE in environ else recorded[IMAGE_VARIABLE]
        if not IMAGE_ID.fullmatch(reference):
            raise SigningError(f"{IMAGE_VARIABLE} must be an exact sha256 image ID; "
                               "use lifecycle.py build to select a newly signed image")
    else:
        reference = image_tag(platform, profile)
    return verify_image(signing_settings(environ), repository, reference, runner=runner)


def unsigned_modules_requested(environ: Mapping[str, str]) -> bool:
    recorded = read_environment(environment_file) if environment_file.is_file() else {}
    value = {**recorded, **environ}.get(UNSIGNED_VARIABLE, "")
    if value not in {"", "0", "1"}:
        raise SigningError(f"{UNSIGNED_VARIABLE} must be 0 or 1, not {value!r}")
    return value == "1"


def module_environment(settings: SigningSettings, environ: Mapping[str, str], *,
                       runner: Runner = subprocess.run) -> dict[str, str]:
    """Sign the mounted checkout for this launch, or switch enforcement off for a development host.

    Returns the Compose variables that set ``APPSEC_REVIEW_REQUIRE_SIGNED_MODULES`` and
    ``APPSEC_REVIEW_MODULE_SIGNATURE`` inside the services. The envelope directory always exists so
    the read-only mount succeeds either way.
    """
    ENVELOPE_DIRECTORY.mkdir(parents=True, exist_ok=True)
    if unsigned_modules_requested(environ):
        print(f"WARNING: {UNSIGNED_VARIABLE}=1: launching with signed-module enforcement OFF; the mounted "
              "sources are not verified. Development hosts only.", file=sys.stderr, flush=True)
        return {"APPSEC_SIGNED_MODULES": "0", "APPSEC_MODULE_SIGNATURE": ""}
    envelope = sign_modules(settings, repository, runner=runner)
    print(f"signed and verified the module envelope {envelope}", flush=True)
    return {"APPSEC_SIGNED_MODULES": "1",
            "APPSEC_MODULE_SIGNATURE": "/opt/appsec-review/signing/" + envelope.name}


def record_image(path: Path, image_id: str) -> None:
    """Atomically set the verified image ID in ``.env``, preserving every other line."""
    lines = path.read_text(encoding="utf-8").splitlines() if path.exists() else []
    kept = [line for line in lines if line.split("=", 1)[0].strip() != IMAGE_VARIABLE]
    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent, prefix=".env-",
                                     delete=False) as stream:
        temporary = Path(stream.name)
        stream.write("\n".join(kept + [f"{IMAGE_VARIABLE}={image_id}"]) + "\n")
    try:
        temporary.chmod(0o600)
        temporary.replace(path)
    finally:
        temporary.unlink(missing_ok=True)


def run_action(action: str, platform: str, profile: str, environ: Mapping[str, str] | None = None, *,
               runner: Runner = subprocess.run) -> int:
    environ = dict(os.environ if environ is None else environ)
    if action == "build":
        try:
            image_id = build(platform, profile, environ, runner=runner)
        except SigningError as error:
            print(f"lifecycle build failed: {error}", file=sys.stderr, flush=True)
            return FAILED
        record_image(environment_file, image_id)
        return OK
    if action in LAUNCHING:
        try:
            settings = signing_settings(environ)
            image_id = verified_image(platform, profile, environ, runner=runner)
        except SigningError as error:
            print(f"refusing to {action}: the image signature did not verify on this host: {error}",
                  file=sys.stderr, flush=True)
            return REFUSED
        print(f"verified {image_id}; Compose launches exactly this image", flush=True)
        try:
            modules = module_environment(settings, environ, runner=runner)
        except SigningError as error:
            print(f"refusing to {action}: the mounted sources could not be signed: {error}",
                  file=sys.stderr, flush=True)
            return REFUSED
        recorded_env = read_environment(environment_file) if environment_file.is_file() else {}
        exclusions_raw = ({**recorded_env, **environ}.get("APPSEC_REVIEW_EXCLUSIONS_FILE") or "").strip()
        if exclusions_raw:
            exc_cand = Path(exclusions_raw)
            exc_host = exc_cand.resolve() if exc_cand.is_absolute() else (repository / exc_cand).resolve()
            data_root = (repository / "data").resolve()
            if not exc_host.is_file():
                print(f"refusing to {action}: APPSEC_REVIEW_EXCLUSIONS_FILE does not exist: {exc_host}",
                      file=sys.stderr, flush=True)
                return REFUSED
            if not exc_host.is_relative_to(data_root):
                print(
                    f"refusing to {action}: APPSEC_REVIEW_EXCLUSIONS_FILE must live under {data_root} "
                    f"(for example data/local-exclusions.toml) so Dagster containers mount it: {exclusions_raw!r}",
                    file=sys.stderr, flush=True,
                )
                return REFUSED
        slice_readiness = check_host_slice_readiness(platform)
        if not slice_readiness.ok:
            print(
                f"refusing to {action}: host systemd cgroup slice envelope below minimum: "
                + "; ".join(slice_readiness.errors),
                file=sys.stderr,
                flush=True,
            )
            return REFUSED
        if any(item.present for item in slice_readiness.checks):
            print(f"cgroup slices ready: {slice_readiness.summary()}", flush=True)
        capacities, problem = check_host_capacity_readiness(platform, environ)
        if problem is not None:
            print(f"refusing to {action}: {problem}", file=sys.stderr, flush=True)
            return REFUSED
        if capacities:
            print(f"host capacity ready: {', '.join(capacities)}", flush=True)
        # Compose mounts exactly the trust anchors and envelopes the host verification used; only actions
        # that create containers fix the code-location's GITHUB_TOKEN.
        environment = {**compose_environment(environ), **settings.compose_environment(), **modules,
                       IMAGE_VARIABLE: image_id}
        eff_mem_bytes, mem_warning = resolve_effective_memory_max_bytes(
            compose_path=deployment / "compose.yaml",
            environ=environ,
            environment_file=environment_file,
        )
        if mem_warning is not None:
            print(mem_warning, file=sys.stderr, flush=True)
        if eff_mem_bytes is not None:
            environment[EFFECTIVE_MEMORY_MAX_VARIABLE] = str(eff_mem_bytes)
        try:
            environment["APPSEC_BENCHMARK_CATALOG"] = benchmark_catalog(repository)
        except (OSError, ValueError) as exc:
            print(f"benchmark completion unavailable: {exc}", file=sys.stderr)
            environment["APPSEC_BENCHMARK_CATALOG"] = '{"keys":{}}'
    else:
        environment = non_launching_environment(environment_file, environ)
    from appsec_review.config.host_pins import HOST_PINS_ENV, HOST_PINS_PATH
    pins = Path(environ.get(HOST_PINS_ENV) or repository / HOST_PINS_PATH)
    environment[HOST_PINS_ENV] = str(pins if pins.is_absolute() else repository / pins)
    environment["APPSEC_REVIEW_PROFILE"] = profile
    compose = compose_base(platform, profile)
    recorded = read_environment(environment_file) if environment_file.is_file() else {}
    if environment.get("APPSEC_MSVC_CONTEXTS_DIR", recorded.get("APPSEC_MSVC_CONTEXTS_DIR")):
        compose += ["-f", str(deployment / "compose.msvc.yaml")]
    if environment.get("APPSEC_REVIEW_LEAN_FLEET", recorded.get("APPSEC_REVIEW_LEAN_FLEET")):
        compose += ["-f", str(deployment / "compose.lean-fleet.yaml")]
    if environment.get("APPSEC_REVIEW_HOST_DISK", recorded.get("APPSEC_REVIEW_HOST_DISK")):
        compose += ["-f", str(deployment / "compose.host-disk.yaml")]
    result = runner(compose + commands[action], cwd=repository, env=environment,
                    check=False).returncode
    if action == "status":
        slice_readiness = check_host_slice_readiness(platform)
        if not slice_readiness.ok:
            print(
                "cgroup slice readiness FAILED: " + "; ".join(slice_readiness.errors),
                file=sys.stderr,
                flush=True,
            )
            return FAILED if result == OK else result
        if any(item.present for item in slice_readiness.checks):
            print(f"cgroup slices ready: {slice_readiness.summary()}", flush=True)
        capacities, problem = check_host_capacity_readiness(platform, environ)
        if problem is not None:
            print(f"host capacity FAILED: {problem}", file=sys.stderr, flush=True)
            return FAILED if result == OK else result
        if capacities:
            print(f"host capacity ready: {', '.join(capacities)}", flush=True)
    if action in LAUNCHING and result == OK:
        record_image(environment_file, image_id)
    return result


def main(argv: list[str] | None = None) -> int:
    reject_native_environment()
    parser = argparse.ArgumentParser()
    parser.add_argument("action", choices=commands)
    args = parser.parse_args(argv)
    platform = actual_platform()
    validate_deployment(repository, environment_file, platform)
    if args.action in {"build", "start", "reload"}:
        reject_other_deployments(platform)
    return run_action(args.action, platform, deployment_profile(environment_file))


if __name__ == "__main__":
    sys.exit(main())
