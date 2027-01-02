"""Each entry module imports in a process that has imported nothing else.

Within a test session another module has usually been imported first, and that hides a circular import.
"""
import subprocess
import sys

import pytest


@pytest.mark.parametrize("code", [
    "import appsec_review.cli",
    "from appsec_review.runtime.registry import builtin_registry; builtin_registry()",
    "import appsec_review.jobs.job_artifact_security_analysis.formats",
    "import appsec_review.jobs.job_target_catalog",
    "import appsec_review.owasp_workbench",
], ids=["cli", "registry", "artifact_formats", "target_catalog", "owasp_workbench"])
def test_an_entry_module_imports_in_a_fresh_process(code):
    result = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=60)
    assert result.returncode == 0, result.stderr[-2000:]
