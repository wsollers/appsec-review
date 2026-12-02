"""Pre-intake gate: every image the review depends on resolves to exactly its pinned image.

The job builds nothing. Images are built and re-pinned on the host by the operator
(``containers/build.py build``, then ``appsec-review update-image-pins``). The gate reads
``containers/catalog.toml`` and the run's frozen configuration, runs ``docker image inspect`` for each
tag or declared CodeQL build/runtime ID through an injectable command runner (tests never reach
Docker), and fails the run naming every missing, mismatched or uninspectable reference. Failures
retain per-reference diagnostic gaps but never publish an accepted handoff.
"""

from __future__ import annotations

from collections.abc import Mapping
import hashlib
import json
import logging
from pathlib import Path
import tomllib
from typing import Any

from appsec_review.config.image_pin_verification import (
    ImagePinVerificationSettings, parse_image_pin_verification_settings,
)
from appsec_review.config.host_pins import bound_catalog_images, parse_host_pins
from appsec_review.container_runtime.build_executor import Runner
from appsec_review.interchange import GapCode, producer_gap
from appsec_review.jobs.cataloging import write_json
from appsec_review.jobs.job_image_pin_verification.datasets import CONTRACT, DATASETS
from appsec_review.jobs.job_image_pin_verification.pins import (
    CATALOG, PASSING, configured_pins, describe, verify_pins,
)
from appsec_review.runtime import Job, Unit, UnitContext, UnitExecutor
from appsec_review.runtime.selection import resolved_job_is_enabled


LOGGER = logging.getLogger(__name__)
JOB_ID = "job_image_pin_verification"
PLAN_SCHEMA = "appsec-review/image-pin-plan/2"
VERIFICATION_SCHEMA = "appsec-review/image-pin-verification/1"
RECORD_NAME = "image-pin-verification.json"
HANDOFF_NAME = "image-pin-verification-handoff.json"
TOPOLOGY = {
    "selection": ("resolve_pins",),
    "verification": ("inspect_images",),
    "publication": ("publish_handoff",),
}


class ImagePinVerificationFailed(RuntimeError):
    """At least one pinned image does not resolve on the local daemon; the review cannot start."""


def settings_of(config) -> ImagePinVerificationSettings:
    return parse_image_pin_verification_settings(config.settings)


def _identity(unit: UnitContext, path: Path, document: Mapping[str, Any]) -> dict[str, Any]:
    identity = write_json(path, document)
    identity["path"] = path.relative_to(unit.job.run_root).as_posix()
    return identity


def build_job(*, runner: Runner | None = None) -> Job:
    def validate(context, _result) -> None:
        if tuple(context.config.steps) != tuple(TOPOLOGY):
            raise ValueError("image pin verification topology does not match configuration")
        for step, tasks in TOPOLOGY.items():
            if tuple(context.config.step(step).tasks) != tasks:
                raise ValueError(f"image pin verification task order mismatch: {step}")
        settings_of(context.config)
        if runner is None:
            # Refused at claim time: a gate that cannot inspect images must not start a review.
            raise ValueError("image inspection runner is not wired into this job instance")

    def resolve_pins(unit: UnitContext) -> Mapping[str, Any]:
        settings_of(unit.job.config)
        catalog_path = unit.job.repository_root / CATALOG
        if not catalog_path.is_file():
            raise FileNotFoundError(f"image pin verification requires {CATALOG.as_posix()}")
        catalog_bytes = catalog_path.read_bytes()
        images = tomllib.loads(catalog_bytes.decode("utf-8")).get("images", [])
        from appsec_review.graph.settings import _active_config_sha256
        config_sha = _active_config_sha256(unit.job.run_root, getattr(unit.job, "resolved_config_sha256", None))
        base_config_dir = unit.job.run_root / "data" / "configuration"
        base_frozen = base_config_dir / "resolved.json"
        if isinstance(config_sha, str) and config_sha and (
            not base_frozen.is_file()
            or hashlib.sha256(base_frozen.read_bytes()).hexdigest() != config_sha
            or (base_config_dir / "manifest.json").is_file()
        ):
            from appsec_review.runtime.configuration import configuration_snapshot
            snapshot = configuration_snapshot(unit.job.run_root, config_sha)
            frozen = snapshot.directory / "resolved.json"
        else:
            frozen = base_frozen
        frozen_bytes = frozen.read_bytes()
        resolved = json.loads(frozen_bytes)
        candidate_host = frozen.parent / "host-pins.toml"
        host_path = candidate_host if candidate_host.is_file() else base_config_dir / "host-pins.toml"
        host_bytes = host_path.read_bytes()
        host_record = resolved.get("configuration_host_pins", {})
        if (host_record.get("sha256") != hashlib.sha256(host_bytes).hexdigest()
                or host_record.get("document") != parse_host_pins(host_bytes)):
            raise ValueError("image pin verification host-pins identity mismatch")
        codeql = resolved.get("jobs", {}).get("job_codeql_analysis")
        if isinstance(codeql, Mapping) and resolved_job_is_enabled("job_codeql_analysis", codeql):
            if (codeql.get("settings", {}).get("preinstalled_runtimes")
                    != host_record["document"]["preinstalled_runtimes"]):
                raise ValueError("image pin verification preinstalled runtime declarations differ from host pins")
        pins = configured_pins(bound_catalog_images(images, resolved), resolved)
        if not pins:
            raise ValueError("image pin verification found no enabled catalog image or configured pin")
        document = {
            "schema": PLAN_SCHEMA,
            "catalog": {"path": CATALOG.as_posix(), "sha256": hashlib.sha256(catalog_bytes).hexdigest(),
                        "release_id": unit.job.review_policy.releases.values.get("platform")},
            "configuration": {"path": frozen.relative_to(unit.job.run_root).as_posix(),
                              "sha256": hashlib.sha256(frozen_bytes).hexdigest()},
            "host_pins": {"path": host_path.relative_to(unit.job.run_root).as_posix(),
                          "sha256": hashlib.sha256(host_bytes).hexdigest()},
            "pins": pins,
        }
        identity = _identity(unit, unit.unit_root / "image-pin-plan.json", document)
        return {"schema": PLAN_SCHEMA, "artifact": identity, "pins": pins, "pin_count": len(pins)}

    def inspect_images(unit: UnitContext) -> Mapping[str, Any]:
        assert runner is not None  # validate() refused the claim otherwise
        plan = unit.output("selection.resolve_pins")
        pins = [dict(pin) for pin in plan["pins"]]
        unit.job.events.write("IMAGE_PIN_VERIFICATION_STARTED", unit_id=unit.unit_id, pin_count=len(pins))
        results = verify_pins(pins, runner)
        failures = [item for item in results if item["status"] not in PASSING]
        # One producer-gap/1 record per failing pin: machine-readable beside the human lines, and
        # retryable because the operator fixes it on the host (rebuild, re-pin) and resumes.
        gaps = [producer_gap(GapCode.PRODUCER_BLOCKED, describe(item), unit_id=unit.unit_id,
                             scope_id=str(item["source"]), retryable=True) for item in failures]
        document = {"schema": VERIFICATION_SCHEMA, "plan": plan["artifact"],
                    "status": "FAILED" if failures else "PASSED", "pins": results, "gaps": gaps}
        identity = _identity(unit, unit.unit_root / RECORD_NAME, document)
        if failures:
            lines = [describe(item) for item in failures]
            unit.job.events.write("IMAGE_PIN_VERIFICATION_FAILED", unit_id=unit.unit_id,
                                  failures=failures, record=identity["path"])
            message = "\n".join([
                f"image pin verification failed: {len(failures)} of {len(results)} image pins do not "
                "resolve on the selected daemon to their pinned image; rebuild and re-pin on the host "
                "(docs/operations/image-pin-verification.md) before the review can continue",
                *lines, f"verification record: {unit.unit_root / RECORD_NAME}"])
            LOGGER.error("%s", message)
            raise ImagePinVerificationFailed(message)
        unit.job.events.write("IMAGE_PIN_VERIFICATION_COMPLETED", unit_id=unit.unit_id,
                              pin_count=len(results))
        return {"schema": VERIFICATION_SCHEMA, "artifact": identity, "pin_count": len(results),
                "images": [{key: item[key] for key in ("source", "tag", "image_id", "resolved_image_id",
                                                       "status", "docker_context") if key in item}
                           for item in results]}

    def publish_handoff(unit: UnitContext) -> Mapping[str, Any]:
        verified = unit.output("verification.inspect_images")
        document = {"schema": VERIFICATION_SCHEMA, "artifact": verified["artifact"],
                    "images": verified["images"]}
        identity = _identity(unit, unit.unit_root / HANDOFF_NAME, document)
        return {"schema": VERIFICATION_SCHEMA, "artifact": identity, "pin_count": verified["pin_count"],
                "images": verified["images"], "terminal_status": "SUCCEEDED", "gaps": []}

    units = (
        Unit("selection.resolve_pins", resolve_pins),
        Unit("verification.inspect_images", inspect_images, ("selection.resolve_pins",)),
        Unit("publication.publish_handoff", publish_handoff, ("verification.inspect_images",)),
    )
    implementation = None
    return Job(
        JOB_ID, "image_pin_verification", UnitExecutor(units).execute,
        input_validators=(validate,), schema_identity="appsec-review/image-pin-verification-job/3",
        implementation_identity=implementation, validation_identity=implementation,
        units=units, datasets=DATASETS, contract=CONTRACT,
        always_execute=True, propagate_handoff=False, strict_gaps=True,
    )
