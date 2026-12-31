"""The job's settings: off by default, given by the host, and adoptable by a run that began without the job."""
import json
from copy import deepcopy

import pytest

from appsec_review.config import load_config
from appsec_review.config.linked_binary_index import linked_binary_settings
from appsec_review.config.operational import operational_changes
from appsec_review.jobs.job_linked_binary_index.job import JOB_ID

from .support import IMAGE, ROOT

HOST = {"enabled": True, "docker_context": "windows", "docker_network": "offline", "docker_image": "tool:1",
        "docker_image_id": IMAGE, "tool_sha256": "c" * 64}


def configuration(layer=None):
    return load_config(ROOT / "appsec-review.toml", **({"exclusions": layer} if layer else {}))


def test_the_job_is_off_until_a_host_names_its_image_and_tool(tmp_path):
    settings = dict(configuration().job(JOB_ID).settings)
    assert linked_binary_settings(settings).enabled is False
    with pytest.raises(ValueError, match="docker_network, docker_image, docker_image_id, tool_sha256"):
        linked_binary_settings({**settings, "enabled": True})
    layer = tmp_path / "local-exclusions.toml"
    layer.write_text(f"[jobs.{JOB_ID}.settings]\n" + "".join(f"{name} = {json.dumps(value)}\n" for name, value in HOST.items()),
                     encoding="utf-8")
    assert linked_binary_settings(configuration(layer).job(JOB_ID).settings).tool_sha256 == "c" * 64
    layer.write_text(f"[jobs.{JOB_ID}.settings]\nretries = 3\n", encoding="utf-8")
    with pytest.raises(ValueError, match="may set only"):
        configuration(layer)


@pytest.mark.parametrize("change", [
    {"docker_network": "nat"}, {"docker_host": "tcp://192.0.2.1:2375"}, {"tool_sha256": "abc"}, {"docker_image_id": "tool:1"},
    {"isolation": "none"}, {"free_disk_mb": 100}, {"threads": True}, {"binaries": [r"bin\engine.dll"]}, {"binaries": ["a.dll", "a.dll"]},
    {"max_binaries": -1}, {"unknown": 1},
], ids=lambda change: "-".join(change))
def test_a_wrong_setting_is_refused(change):
    with pytest.raises(ValueError, match=JOB_ID):
        linked_binary_settings({**configuration().job(JOB_ID).settings, **HOST, **change})


def test_a_run_that_began_without_the_job_continues_and_says_when_it_is_switched_on():
    now = json.loads(configuration().resolved_json)
    frozen = deepcopy(now)
    del frozen["jobs"][JOB_ID]
    assert operational_changes(frozen, now) == []
    now["jobs"][JOB_ID]["settings"].update(HOST)
    changes = {item["path"][-1]: item["category"] for item in operational_changes(frozen, now)}
    assert set(changes) == set(HOST) and changes["enabled"] == changes["tool_sha256"] == "coverage"
