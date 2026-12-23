"""Ask the image that a project was built in about its libraries.

A program links the libraries of that image, which need not be those of the tool image. The image is found by the ID
in the build receipt, because its tag may name another image by now. It is never rebuilt or replaced by another one:
if it can't be used, nothing is known about the libraries.
"""

from __future__ import annotations

import json
import os
import shutil
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from appsec_review.container_runtime.build_executor import BuildContainerExecutor, BuildProfile, Runner
from appsec_review.container_runtime.project_images import derived_base_image_id
from appsec_review.lean.left_files import read_left_file
from appsec_review.signing.core import SignatureVerificationError
from appsec_review.signing.images import ImageSignatureVerifier

from .capture import HARNESS

SCRIPT = "libraries.py"
TIMEOUT_SECONDS = 300
OUTPUT_BYTES = 4 * 1024 * 1024


class BuildImageError(Exception):
    """The image that the project was built in doesn't tell its libraries."""


def build_image_request(image: Mapping[str, Any], work: Path, request: Mapping[str, Any], *,
                        runner: Runner | None = None,
                        image_verifier: ImageSignatureVerifier | None = None) -> dict[str, Any]:
    """Run ``harness/libraries.py`` in the image of a build receipt, without a network, in the folder ``work``."""
    tag, image_id = str(image["image_tag"]), str(image["image_id"])
    named = f"the image that the project was built in ({tag}, {image_id[:19]})"
    work.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(HARNESS / SCRIPT, work / SCRIPT)
    (work / "request.json").write_text(json.dumps(request, sort_keys=True))
    result = work / "result.json"
    result.unlink(missing_ok=True)
    try:
        executor = BuildContainerExecutor(
            BuildProfile(str(image["family"]), image_id, image_id, str(image["user"]), derived_base_image_id(image)),
            timeout_seconds=TIMEOUT_SECONDS, output_bytes=OUTPUT_BYTES, network="none", runner=runner,
            image_verifier=image_verifier)
        executor.resolve()
        done = executor.execute(("python3", "-B", SCRIPT), workspace=work, working_directory=".", environment={})
    except (RuntimeError, ValueError, TimeoutError, OSError, SignatureVerificationError) as error:
        raise BuildImageError(f"{named} can't be used: {error}") from error
    if done.timed_out or done.exit_code or not os.path.lexists(result):
        said = done.stderr.decode("utf-8", "replace").strip().splitlines()[-1:]
        why = f"no answer after {TIMEOUT_SECONDS} seconds" if done.timed_out else said[0][:300] if said else (
            f"exit code {done.exit_code}")
        raise BuildImageError(f"{named} doesn't tell its libraries: {why}")
    return json.loads(read_left_file(result))
