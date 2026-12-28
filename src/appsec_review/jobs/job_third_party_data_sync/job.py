from __future__ import annotations

from collections.abc import Callable, Mapping
from datetime import datetime
import os
from pathlib import Path
from typing import Any

from appsec_review.config.grype import GrypeSettings
from appsec_review.container_runtime import ContainerExecutor, load_catalog
from appsec_review.jobs.artifacts import FEED_SYNC_WORK
from appsec_review.jobs.job_third_party_data_sync.publication import HttpDownloader, publish_metadata, stamp
from appsec_review.jobs.job_third_party_data_sync.steps.cve_bin_tool_db_build import database as cve_db
from appsec_review.jobs.job_third_party_data_sync.steps.epss_sync import feed as epss_feed
from appsec_review.jobs.job_third_party_data_sync.steps.grype_db_sync import feed as grype_feed
from appsec_review.jobs.job_third_party_data_sync.steps.kev_sync import feed as kev_feed
from appsec_review.jobs.job_third_party_data_sync.steps.mitre_sync import feed as mitre_feed
from appsec_review.jobs.job_third_party_data_sync.steps.nvd_sync.feed import NvdClient, NvdPublisher
from appsec_review.jobs.job_third_party_data_sync.steps.nvd_sync.models import NvdSettings
from appsec_review.jobs.job_third_party_data_sync.steps.osv_sync import feed as osv_feed
from appsec_review.runtime import Job, JobContext, Unit, UnitContext, UnitExecutor
from appsec_review.runtime.contracts import DispatchClass, TargetAccess
from appsec_review.storage import atomic_json, file_sha256


JOB_ID = "job_third_party_data_sync"
PRODUCES = (FEED_SYNC_WORK,)
CONSUMES = ()

TOPOLOGY = {
    "nvd_sync": ("fetch", "process", "publish"),
    "osv_sync": ("fetch", "index", "publish"),
    "grype_db_sync": ("fetch", "import", "publish"),
    "mitre_sync": ("fetch", "normalize", "publish"),
    "cve_bin_tool_db_build": ("resolve_nvd_snapshot", "build", "publish"),
    "kev_sync": ("fetch", "normalize", "publish"),
    "epss_sync": ("fetch", "normalize", "publish"),
}


def _nvd(context: JobContext) -> NvdSettings:
    return NvdSettings.from_mapping(context.repository_root, context.config.step("nvd_sync").settings)


def _osv(context: JobContext) -> osv_feed.OsvSettings:
    return osv_feed.OsvSettings.from_mapping(context.repository_root, context.config.step("osv_sync").settings)


def _mitre(context: JobContext) -> mitre_feed.MitreSettings:
    return mitre_feed.MitreSettings.from_mapping(context.repository_root, context.config.step("mitre_sync").settings)


def _kev(context: JobContext) -> kev_feed.KevSettings:
    return kev_feed.KevSettings.from_mapping(context.repository_root, context.config.step("kev_sync").settings)


def _epss(context: JobContext) -> epss_feed.EpssSettings:
    return epss_feed.EpssSettings.from_mapping(context.repository_root, context.config.step("epss_sync").settings)


def _cve(context: JobContext) -> cve_db.CveBinToolSettings:
    return cve_db.CveBinToolSettings.from_mapping(
        context.repository_root, context.config.step("cve_bin_tool_db_build").settings
    )


def _grype(context: JobContext) -> GrypeSettings:
    return GrypeSettings.from_mapping(context.repository_root, context.config.step("grype_db_sync").settings)


def _inside(root: Path, path: Path, label: str) -> None:
    resolved_root = root.resolve()
    resolved = path.resolve()
    if resolved != resolved_root and resolved_root not in resolved.parents:
        raise ValueError(f"{label} must be inside {resolved_root}")


def validate_input(context: JobContext, result: Mapping[str, Any] | None) -> None:
    if set(context.config.steps) != set(TOPOLOGY):
        raise ValueError(f"third-party sync steps must be exactly {sorted(TOPOLOGY)}")
    for step_id, task_ids in TOPOLOGY.items():
        step = context.config.step(step_id)
        if tuple(step.tasks) != task_ids:
            raise ValueError(f"{step_id} tasks must be ordered exactly as {list(task_ids)}")
    data_root = (context.repository_root / "data").resolve()
    for label, path in (("NVD feed_root", _nvd(context).feed_root), ("OSV feed_root", _osv(context).feed_root),
                        ("MITRE feed_root", _mitre(context).feed_root),
                        ("cve-bin-tool feed_root", _cve(context).feed_root),
                        ("Grype feed_root", _grype(context).feed_root),
                        ("KEV feed_root", _kev(context).feed_root), ("EPSS feed_root", _epss(context).feed_root)):
        _inside(data_root, path, label)
    runs_root = context.run_root.parent
    # Product-scoped runs live in runs/<product> and share the metadata area next to it (config.loader).
    if context.metadata_root.resolve() != (runs_root.parent / "metadata").resolve():
        _inside(runs_root, context.metadata_root, "metadata_root")


def _publisher(context: JobContext, client: NvdClient | None, clock: Callable[[], datetime] | None,
               pause: Callable[[float], None] | None) -> NvdPublisher:
    arguments: dict[str, Any] = {"client": client}
    if clock is not None:
        arguments["clock"] = clock
    if pause is not None:
        arguments["pause"] = pause
    return NvdPublisher(_nvd(context), **arguments)


def _schema(expected: str):
    def validate(context: UnitContext, result: Mapping[str, Any] | None) -> None:
        if result is None or result.get("schema") != expected:
            raise ValueError(f"{context.unit_id} returned an invalid result schema")
    return validate


def build_job(
    *,
    client: NvdClient | None = None,
    clock: Callable[[], datetime] | None = None,
    pause: Callable[[float], None] | None = None,
    osv_downloader: HttpDownloader | None = None,
    mitre_downloader: HttpDownloader | None = None,
    kev_downloader: HttpDownloader | None = None,
    epss_downloader: HttpDownloader | None = None,
    grype_downloader: HttpDownloader | None = None,
    grype_executor_factory: Callable[[UnitContext], ContainerExecutor] | None = None,
    cve_runner: Callable[[cve_db.CveBinToolSettings, Path, Path], Mapping[str, str]] | None = None,
) -> Job:
    def nvd_fetch(unit: UnitContext) -> Mapping[str, Any]:
        publisher = _publisher(unit.job, client, clock, pause)
        pointer = publisher.sync(f"{unit.job.run_id}/{unit.job.attempt_id}", os.environ.get(publisher.settings.api_key_env))
        return {"schema": "appsec-review/nvd-fetch/1", **pointer}

    def nvd_process(unit: UnitContext) -> Mapping[str, Any]:
        expected = unit.output("nvd_sync.fetch")
        verified = _publisher(unit.job, client, clock, pause).verify()
        if verified["snapshot_id"] != expected["snapshot_id"]:
            raise ValueError("NVD current snapshot changed between fetch and process")
        return {"schema": "appsec-review/nvd-process/1", **verified,
                "manifest_sha256": expected["manifest_sha256"]}

    def nvd_publish(unit: UnitContext) -> Mapping[str, Any]:
        identity = dict(unit.output("nvd_sync.process"))
        path = publish_metadata(unit.job.metadata_root, "feeds", "nvd", {
            "schema": "appsec-review/global-feed-metadata/1", "feed_id": "nvd", "updated_at": stamp(),
            "run_id": unit.job.run_id, "attempt_id": unit.job.attempt_id, "identity": identity,
        })
        return {"schema": "appsec-review/nvd-publication/1", "identity": identity, "metadata_path": str(path)}

    def _unit_output(unit: UnitContext, key: str) -> Mapping[str, Any]:
        if key in unit.outputs:
            return unit.output(key)
        attempt_root = getattr(unit.job, "attempt_root", None)
        if attempt_root is not None:
            import hashlib
            import json
            from appsec_review.runtime.artifacts import unit_step_dir
            dep_root = unit_step_dir(Path(attempt_root), key)
            status_path = dep_root / "status.json"
            result_path = dep_root / "result.json"
            if status_path.is_file() and result_path.is_file():
                status = json.loads(status_path.read_text(encoding="utf-8"))
                raw = result_path.read_bytes()
                expected_sha = status.get("result_sha256")
                if status.get("status") == "SUCCEEDED" and (
                    not isinstance(expected_sha, str)
                    or hashlib.sha256(raw).hexdigest() == expected_sha
                ):
                    return json.loads(raw.decode("utf-8"))
        return unit.output(key)

    def _context_config_document(context: JobContext) -> Mapping[str, Any]:
        import json
        root = Path(context.run_root)
        manifest_path = root / "data/configuration/manifest.json"
        resolved_path = root / "data/configuration/resolved.json"
        expected_sha = getattr(context, "resolved_config_sha256", None) or None
        if manifest_path.is_file() and resolved_path.is_file():
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            if isinstance(manifest, Mapping) and manifest.get("schema") == "appsec-review/run-configuration/3":
                resolved_sha = str(manifest.get("resolved_sha256") or "")
                target_sha = expected_sha or resolved_sha
                if resolved_sha and resolved_sha == target_sha and file_sha256(resolved_path) == resolved_sha:
                    return json.loads(resolved_path.read_text(encoding="utf-8"))
        from appsec_review.runtime.configuration import context_configuration
        return context_configuration(context)

    def osv_fetch(unit: UnitContext) -> Mapping[str, Any]:
        return osv_feed.fetch(_osv(unit.job), unit.unit_root / "work", osv_downloader)

    def osv_index(unit: UnitContext) -> Mapping[str, Any]:
        return osv_feed.index(_osv(unit.job), _unit_output(unit, "osv_sync.fetch"), unit.unit_root / "work")

    def osv_publish(unit: UnitContext) -> Mapping[str, Any]:
        settings = _osv(unit.job)
        pointer = osv_feed.publish(settings, _unit_output(unit, "osv_sync.fetch"), _unit_output(unit, "osv_sync.index"))
        identity = osv_feed.verify(settings, pointer=pointer)
        path = publish_metadata(unit.job.metadata_root, "feeds", "osv", {
            "schema": "appsec-review/global-feed-metadata/1", "feed_id": "osv", "updated_at": stamp(),
            "run_id": unit.job.run_id, "attempt_id": unit.job.attempt_id, "pointer": pointer, "identity": identity,
        })
        return {"schema": "appsec-review/osv-publication/1", "pointer": pointer, "identity": identity,
                "metadata_path": str(path)}

    def mitre_fetch(unit: UnitContext) -> Mapping[str, Any]:
        return mitre_feed.fetch(_mitre(unit.job), unit.unit_root / "work", mitre_downloader)

    def mitre_normalize(unit: UnitContext) -> Mapping[str, Any]:
        return mitre_feed.normalize(_mitre(unit.job), _unit_output(unit, "mitre_sync.fetch"), unit.unit_root / "work")

    def mitre_publish(unit: UnitContext) -> Mapping[str, Any]:
        settings = _mitre(unit.job)
        pointer = mitre_feed.publish(settings, _unit_output(unit, "mitre_sync.fetch"), _unit_output(unit, "mitre_sync.normalize"))
        identity = mitre_feed.verify(settings, pointer=pointer)
        path = publish_metadata(unit.job.metadata_root, "feeds", "mitre", {
            "schema": "appsec-review/global-feed-metadata/1", "feed_id": "mitre", "updated_at": stamp(),
            "run_id": unit.job.run_id, "attempt_id": unit.job.attempt_id, "pointer": pointer, "identity": identity,
        })
        return {"schema": "appsec-review/mitre-publication/1", "pointer": pointer, "identity": identity,
                "metadata_path": str(path)}

    def reference_feed(feed_id: str, module: Any, settings_of: Callable[[JobContext], Any],
                       downloader: HttpDownloader | None) -> tuple[Callable, Callable, Callable]:
        step = f"{feed_id}_sync"

        def fetch(unit: UnitContext) -> Mapping[str, Any]:
            return module.fetch(settings_of(unit.job), unit.unit_root / "work", downloader)

        def normalize(unit: UnitContext) -> Mapping[str, Any]:
            return module.normalize(settings_of(unit.job), _unit_output(unit, f"{step}.fetch"), unit.unit_root / "work")

        def publish(unit: UnitContext) -> Mapping[str, Any]:
            settings = settings_of(unit.job)
            pointer = module.publish(settings, _unit_output(unit, f"{step}.fetch"), _unit_output(unit, f"{step}.normalize"))
            identity = module.verify(settings, pointer=pointer)
            path = publish_metadata(unit.job.metadata_root, "feeds", feed_id, {
                "schema": "appsec-review/global-feed-metadata/1", "feed_id": feed_id, "updated_at": stamp(),
                "run_id": unit.job.run_id, "attempt_id": unit.job.attempt_id, "pointer": pointer,
                "identity": identity,
            })
            return {"schema": f"appsec-review/{feed_id}-publication/1", "pointer": pointer, "identity": identity,
                    "metadata_path": str(path)}
        return fetch, normalize, publish

    kev_fetch, kev_normalize, kev_publish = reference_feed("kev", kev_feed, _kev, kev_downloader)
    epss_fetch, epss_normalize, epss_publish = reference_feed("epss", epss_feed, _epss, epss_downloader)

    def grype_fetch(unit: UnitContext) -> Mapping[str, Any]:
        return grype_feed.fetch(_grype(unit.job), unit.unit_root / "work", grype_downloader,
                                now=clock() if clock else None)

    def grype_import(unit: UnitContext) -> Mapping[str, Any]:
        if grype_executor_factory is not None:
            executor = grype_executor_factory(unit)
        else:
            document = _context_config_document(unit.job)
            executor = ContainerExecutor(load_catalog(unit.job.repository_root, resolved_config=document),
                                         unit.job.run_root)
        return grype_feed.import_database(_grype(unit.job), _unit_output(unit, "grype_db_sync.fetch"),
                                          unit.unit_root / "work", executor, now=clock() if clock else None)

    def grype_publish(unit: UnitContext) -> Mapping[str, Any]:
        settings = _grype(unit.job)
        pointer = grype_feed.publish(settings, _unit_output(unit, "grype_db_sync.fetch"),
                                     _unit_output(unit, "grype_db_sync.import"), now=clock() if clock else None)
        identity = grype_feed.verify(settings, now=clock() if clock else None)
        if pointer["snapshot_id"] != identity["snapshot_id"]:
            raise ValueError("Grype current snapshot changed during publication")
        path = publish_metadata(unit.job.metadata_root, "feeds", "grype", {
            "schema": "appsec-review/global-feed-metadata/1", "feed_id": "grype", "updated_at": stamp(),
            "run_id": unit.job.run_id, "attempt_id": unit.job.attempt_id, "pointer": pointer, "identity": identity,
        })
        return {"schema": "appsec-review/grype-publication/1", "pointer": pointer, "identity": identity,
                "metadata_path": str(path)}

    def cve_resolve(unit: UnitContext) -> Mapping[str, Any]:
        nvd_identity = _unit_output(unit, "nvd_sync.publish")["identity"]
        return cve_db.resolve_nvd_snapshot(_nvd(unit.job).feed_root, nvd_identity)

    def cve_build(unit: UnitContext) -> Mapping[str, Any]:
        return cve_db.build(_cve(unit.job), _unit_output(unit, "cve_bin_tool_db_build.resolve_nvd_snapshot"),
                            unit.unit_root / "work", cve_runner)

    def cve_publish(unit: UnitContext) -> Mapping[str, Any]:
        settings = _cve(unit.job)
        built = _unit_output(unit, "cve_bin_tool_db_build.build")
        pointer = cve_db.publish(settings, built)
        identity = cve_db.verify(settings, _unit_output(unit, "cve_bin_tool_db_build.resolve_nvd_snapshot"), pointer=pointer)
        path = publish_metadata(unit.job.metadata_root, "feeds", "cve-bin-tool", {
            "schema": "appsec-review/global-feed-metadata/1", "feed_id": "cve-bin-tool", "updated_at": stamp(),
            "run_id": unit.job.run_id, "attempt_id": unit.job.attempt_id, "pointer": pointer, "identity": identity,
        })
        return {"schema": "appsec-review/cve-bin-tool-publication/1", "pointer": pointer, "identity": identity,
                "metadata_path": str(path)}

    units = (
        Unit("nvd_sync.fetch", nvd_fetch, output_validators=(_schema("appsec-review/nvd-current-pointer/1"),)),
        Unit("osv_sync.fetch", osv_fetch, output_validators=(_schema("appsec-review/osv-fetch/1"),)),
        Unit("grype_db_sync.fetch", grype_fetch, output_validators=(_schema("appsec-review/grype-fetch/1"),)),
        Unit("mitre_sync.fetch", mitre_fetch, output_validators=(_schema("appsec-review/mitre-fetch/1"),)),
        Unit("kev_sync.fetch", kev_fetch, output_validators=(_schema("appsec-review/kev-fetch/1"),)),
        Unit("epss_sync.fetch", epss_fetch, output_validators=(_schema("appsec-review/epss-fetch/1"),)),
        Unit("nvd_sync.process", nvd_process, ("nvd_sync.fetch",),
             output_validators=(_schema("appsec-review/nvd-process/1"),)),
        Unit("osv_sync.index", osv_index, ("osv_sync.fetch",),
             output_validators=(_schema("appsec-review/osv-index/2"),)),
        Unit("grype_db_sync.import", grype_import, ("grype_db_sync.fetch",),
             output_validators=(_schema("appsec-review/grype-import/1"),)),
        Unit("mitre_sync.normalize", mitre_normalize, ("mitre_sync.fetch",),
             output_validators=(_schema("appsec-review/mitre-normalize/2"),)),
        Unit("kev_sync.normalize", kev_normalize, ("kev_sync.fetch",),
             output_validators=(_schema("appsec-review/kev-normalize/1"),)),
        Unit("epss_sync.normalize", epss_normalize, ("epss_sync.fetch",),
             output_validators=(_schema("appsec-review/epss-normalize/1"),)),
        Unit("nvd_sync.publish", nvd_publish, ("nvd_sync.process",),
             output_validators=(_schema("appsec-review/nvd-publication/1"),)),
        Unit("osv_sync.publish", osv_publish, ("osv_sync.index",),
             output_validators=(_schema("appsec-review/osv-publication/1"),)),
        Unit("grype_db_sync.publish", grype_publish, ("grype_db_sync.import",),
             output_validators=(_schema("appsec-review/grype-publication/1"),)),
        Unit("mitre_sync.publish", mitre_publish, ("mitre_sync.normalize",),
             output_validators=(_schema("appsec-review/mitre-publication/1"),)),
        Unit("kev_sync.publish", kev_publish, ("kev_sync.normalize",),
             output_validators=(_schema("appsec-review/kev-publication/1"),)),
        Unit("epss_sync.publish", epss_publish, ("epss_sync.normalize",),
             output_validators=(_schema("appsec-review/epss-publication/1"),)),
        Unit("cve_bin_tool_db_build.resolve_nvd_snapshot", cve_resolve, ("nvd_sync.publish",),
             output_validators=(_schema("appsec-review/resolved-nvd-snapshot/1"),)),
        Unit("cve_bin_tool_db_build.build", cve_build, ("cve_bin_tool_db_build.resolve_nvd_snapshot",),
             output_validators=(_schema("appsec-review/cve-bin-tool-build/1"),)),
        Unit("cve_bin_tool_db_build.publish", cve_publish, ("cve_bin_tool_db_build.build",),
             output_validators=(_schema("appsec-review/cve-bin-tool-publication/1"),)),
    )
    executor = UnitExecutor(units)

    def transform(context: JobContext, value: Mapping[str, Any]) -> Mapping[str, Any]:
        result = dict(value)
        result = {**result, "schema": "appsec-review/job-result/third-party-data-sync/1"}
        if hasattr(context, "write_json"):
            sync_path = context.write_json(FEED_SYNC_WORK, "third-party-data-sync.json", result)
        else:
            sync_path = Path(context.attempt_root) / "out" / FEED_SYNC_WORK.name / "third-party-data-sync.json"
            atomic_json(sync_path, result)
        artifact = {
            "path": sync_path.resolve().relative_to(Path(context.run_root).resolve()).as_posix(),
            "sha256": file_sha256(sync_path),
            "size_bytes": sync_path.stat().st_size,
        }
        publish_metadata(context.metadata_root, "jobs", "job_third_party_data_sync", {
            "schema": "appsec-review/global-job-metadata/1", "job_id": "job_third_party_data_sync",
            "updated_at": stamp(), "run_id": context.run_id, "attempt_id": context.attempt_id,
            "trigger": context.trigger, "status": result["status"], "steps": result["steps"],
            "orchestration": dict(context.orchestration),
            "failed_units": result["failed_units"], "skipped_units": result["skipped_units"],
        })
        return {**result, "artifact": artifact}

    def validate_output(context: JobContext, result: Mapping[str, Any] | None) -> None:
        if result is None or result.get("schema") != "appsec-review/job-result/third-party-data-sync/1":
            raise ValueError("third-party data sync returned an invalid result schema")
        if set(result.get("units", {})) != {unit.unit_id for unit in units}:
            raise ValueError("third-party data sync omitted unit receipts")

    return Job(
        JOB_ID, "third_party_data_sync", executor.execute,
        produces=PRODUCES, consumes=CONSUMES, schedule_after=(),
        dispatch=DispatchClass.MAINTENANCE, target_access=TargetAccess.NONE,
        always_execute=True, propagate_handoff=True, strict_gaps=True,
        input_validators=(validate_input,), output_validators=(validate_output,),
        units=units, result_transform=transform,
    )
