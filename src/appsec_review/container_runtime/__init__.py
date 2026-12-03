"""Typed, policy-enforcing execution of cataloged scanner containers."""

from .catalog import ContainerCatalog, ToolImage, load_catalog
from .build_executor import BuildCommandResult, BuildContainerExecutor, BuildProfile, profiles_from_settings
from .build_capture import (
    BuildExecutionRecorder, CaptureIntegrityError, CaptureScope, VerifiedCapture,
    verify_capture_record,
)
from .derived_images import (
    DERIVED_IMAGES_CLEANUP_SCHEMA,
    DERIVED_IMAGES_SCHEMA,
    cleanup_run_derived_images,
    record_run_derived_image,
)
from .project_images import (
    ProjectImage,
    ProjectImageBuildError,
    ProjectImageResolver,
    derived_base_image_id,
    ensure_retained_project_image,
    project_dependency_environment,
    project_recipe_identity,
)
from .executor import (
    ContainerExecutor,
    ExecutionRequest,
    ExecutionResult,
    Mount,
)

__all__ = [
    "BuildCommandResult",
    "BuildExecutionRecorder",
    "BuildContainerExecutor",
    "BuildProfile",
    "CaptureIntegrityError",
    "CaptureScope",
    "VerifiedCapture",
    "DERIVED_IMAGES_CLEANUP_SCHEMA",
    "DERIVED_IMAGES_SCHEMA",
    "cleanup_run_derived_images",
    "record_run_derived_image",
    "ProjectImage",
    "ProjectImageBuildError",
    "ProjectImageResolver",
    "project_dependency_environment",
    "ContainerCatalog",
    "ContainerExecutor",
    "ExecutionRequest",
    "ExecutionResult",
    "Mount",
    "ToolImage",
    "derived_base_image_id",
    "ensure_retained_project_image",
    "load_catalog",
    "profiles_from_settings",
    "project_recipe_identity",
    "verify_capture_record",
]
