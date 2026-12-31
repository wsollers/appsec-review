"""The private list of entry points: restarting a run with it or with repaired tagging rules."""
from __future__ import annotations

from copy import deepcopy
import json
from pathlib import Path

import pytest

from appsec_review.config import EXCLUSIONS_ENVIRONMENT, load_config
from appsec_review.config.operational import MaterialConfigurationChange, operational_changes
from appsec_review.runtime.resume import job_config_sha256

ROOT = Path(__file__).resolve().parents[1]
ENTRY = {"function": "Receiver::HandleMessage", "path": "src/Receiver.cpp"}
# The code graph, tagging and the program stores read the list. No job before the code graph does, so a restart
# can keep those.
READERS = {"job_code_graph_index", "job_program_reachability", "job_security_tagging"}


def test_a_frozen_run_accepts_the_extended_fields(tmp_path, monkeypatch) -> None:
    monkeypatch.delenv(EXCLUSIONS_ENVIRONMENT, raising=False)
    old = '[[declared_entry_points.entries]]\nfunction = "Receiver::HandleMessage"\npath = "src/Receiver.cpp"\n'
    new = old + ('[[declared_entry_points.entries]]\nfunction = "*::Execute"\npath = "src/**/*.cpp"\nparameter = -1\n'
                 'parameter_type = "const Customer&"\nsender = "logged_in_user"\ncertain = false\n')
    configs = [load_config(ROOT / "appsec-review.toml")]
    for number, text in enumerate((old, new)):
        path = tmp_path / f"{number}.toml"
        path.write_text(text, encoding="utf-8")
        configs.append(load_config(ROOT / "appsec-review.toml", exclusions=path))
    documents = [json.loads(config.resolved_json) for config in configs]
    assert documents[1]["declared_entry_points"] == {"entries": [ENTRY]}
    for before, after in ((0, 2), (1, 2), (2, 1)):
        changes = operational_changes(documents[before], documents[after])
        assert (["declared_entry_points"], "coverage") in [(change["path"], change["category"]) for change in changes]
        assert {job for job in configs[0].jobs
                if job_config_sha256(configs[before], job) != job_config_sha256(configs[after], job)
                } == READERS


def test_a_frozen_run_accepts_the_list_and_only_its_readers_change(tmp_path, monkeypatch) -> None:
    monkeypatch.delenv(EXCLUSIONS_ENVIRONMENT, raising=False)

    def load(function: str):
        path = tmp_path / "list.toml"
        path.write_text(f'[[declared_entry_points.entries]]\nfunction = "{function}"\npath = "src/Receiver.cpp"\n',
                        encoding="utf-8")
        return load_config(ROOT / "appsec-review.toml", exclusions=path)

    configs = [load_config(ROOT / "appsec-review.toml"), load("Receiver::One"), load("Receiver::Two")]
    documents = [json.loads(config.resolved_json) for config in configs]
    assert "declared_entry_points" not in documents[0]
    for before, after in ((0, 1), (1, 2), (1, 0)):
        changes = operational_changes(documents[before], documents[after])
        assert [change["category"] for change in changes
                if change["path"] == ["declared_entry_points"]] == ["coverage"]
        assert {job for job in configs[0].jobs
                if job_config_sha256(configs[before], job) != job_config_sha256(configs[after], job)
                } == READERS
    broken = deepcopy(documents[1])
    broken["declared_entry_points"]["entries"][0]["path"] = "/etc/passwd"
    with pytest.raises(MaterialConfigurationChange, match="path"):
        operational_changes(documents[0], broken)


def test_a_run_without_a_list_keeps_the_identity_of_its_code_graph(tmp_path, monkeypatch) -> None:
    monkeypatch.delenv(EXCLUSIONS_ENVIRONMENT, raising=False)
    path = tmp_path / "empty.toml"
    path.write_text("[declared_entry_points]\nentries = []\n", encoding="utf-8")
    plain, empty = load_config(ROOT / "appsec-review.toml"), load_config(ROOT / "appsec-review.toml", exclusions=path)
    job = "job_code_graph_index"
    # Only a list that is attached to the job takes part in its identity.
    assert plain.jobs[job].declared_entry_points is empty.jobs[job].declared_entry_points is None
    assert job_config_sha256(plain, job) == job_config_sha256(empty, job)


@pytest.mark.parametrize("frozen", [
    "a5c88666ba573e0779e8cf68172c6fe0ad6483bde1c51680b25b57cd7827b10a",
    "3954f1a96b6a69f80634b1fb95bce15b7d8b38c9fcaf0148cc94764f28fb5a7a",
], ids=["d96e2f1da", "369c7fcd7"])
def test_a_frozen_run_accepts_repaired_tagging_rules(monkeypatch, frozen) -> None:
    monkeypatch.delenv(EXCLUSIONS_ENVIRONMENT, raising=False)
    current = json.loads(load_config(ROOT / "appsec-review.toml").resolved_json)

    def pinned(value: str) -> dict:
        document = deepcopy(current)
        document["jobs"]["job_security_tagging"]["settings"]["taxonomy"]["capability_rules_sha256"] = value
        return document

    changes = operational_changes(pinned(frozen), current)
    assert [(change["job_id"], change["path"]) for change in changes] == [
        ("job_security_tagging", ["settings", "taxonomy", "capability_rules_sha256"])]
    with pytest.raises(MaterialConfigurationChange, match="sha256"):
        operational_changes(current, pinned("latest"))


def test_the_cert_map_is_pinned_in_code_and_changes_no_frozen_configuration(monkeypatch) -> None:
    """A run frozen before the map existed restarts without a configuration change to admit."""
    from appsec_review.review.cert_weaknesses import CERT_CWE_PATH, CERT_CWE_SHA256
    monkeypatch.delenv(EXCLUSIONS_ENVIRONMENT, raising=False)
    resolved = json.dumps(json.loads(load_config(ROOT / "appsec-review.toml").resolved_json))
    assert CERT_CWE_PATH.name not in resolved and CERT_CWE_SHA256 not in resolved
