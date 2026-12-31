"""Without `whole_source_lookups`, the turns after the first are what they were before it: their answers were paid for."""
from __future__ import annotations

from dataclasses import replace
import hashlib
import json

import pytest

from appsec_review.inference import ModelResult, recording
from appsec_review.owasp_workbench import assessment, missing_source
from appsec_review.storage import canonical_json

from .test_audit_assessment import BATCH, PROFILE, ROOT, SQL, assessment_package, unknown_turn

STORED = ROOT / "tests" / "fixtures" / "owasp_first_turn" / "later_turns.json"
FILES = {
    "app.py": SQL, "large.py": f"value = 1  # {'filler ' * 25}\n" * 90,
    "helper.py": "def clean_name(name):\n    return name.replace(\"'\", '')\n",
    "names.py": "def full_name(name):\n    return clean_name(name) + LAST\n",
}
CONSTANTS = "".join(f"static const int kLimit{number} = {number};\n" for number in range(9))
CODE = {"app/run.cpp": "void Own::run() {\n    fill();\n}\n", "app/limits.h": CONSTANTS,
        "app/fill.cpp": "void Own::fill() {\n" + "    step();\n" * 100 + "}\n"}


@pytest.fixture
def ask(accepted, settings, tmp_path):
    boundary = accepted(FILES)
    first, *others = boundary.files
    package = assessment_package(boundary.resolver.materialize(first.identity, component_id="api"))
    package["expansion_identities"] += [item.identity for item in others]

    def request(path, last):
        item = next(item for item in boundary.files if item.path == path)
        location = boundary.entities[item.identity]["location"]
        return {"source_identity": item.identity, "locator": {
            "kind": "source", "path": path, "file_sha256": location["file_sha256"], "lines": [1, last],
            "source_custody": location.get("producer_location")}}

    def asked(room, **limits):
        calls = []

        def infer(sent, **_):
            calls.append(sent)
            if sent.role == "control_assessor" and not sent.transcript:
                return ModelResult({"schema": assessment.TURN_SCHEMA, "action": "retrieve",
                                    "requests": [request("large.py", 90), request("helper.py", 2)]})
            turn = unknown_turn(sent)
            for item in turn["results"][0]["obligations"]:
                item["rationale"] = "The body of full_name is not in the evidence, and the callers were not supplied."
            return ModelResult(turn)

        assessment.run_batch(
            repository_root=ROOT, run_root=tmp_path / f"{room}-{len(limits)}", batch=BATCH, packages=[package],
            settings=replace(settings, cannot_verify_review_share=1.0, max_turns=4, max_assessor_rounds=3, **limits),
            worker_profile=PROFILE, reviewer_profile={**PROFILE, "model": "another", "max_input_tokens": room},
            resolver=boundary.resolver, infer=infer)
        return [f"{sent.role} {recording.request_key(sent)[0]}" for sent in calls]

    asked.resolver = boundary.resolver
    return asked


class Read:
    language, sha256 = missing_source.C_CPP, "s"

    def __init__(self, path):
        from appsec_review.owasp_workbench.subject_selection import parse_subjects
        self.path, self.lines = path, CODE[path].splitlines()
        self.subjects = parse_subjects(CODE[path], language=self.language)


def given(**whole):
    record = {"evidence_id": "e", "source_subject": {"language": missing_source.C_CPP, "name": "Own::run"},
              "reference": {"source_identity": "app/run.cpp", "locator": {
                  "path": "app/run.cpp", "file_sha256": "s", "lines": [1, 3]}}}
    caller = {"name": "Own::serve", "identity": "app/fill.cpp", "path": "app/fill.cpp", "file_sha256": "s", "lines": [1, 102],
              "line": 5, "match": "exact"}
    package = {"row_id": "r", "component": {"component_id": "c"}, "evidence_references": [record],
               "proof_obligations": [{"obligation_id": "o", "evidence_ids": ["e"], "supported": True, "subject": {"name": "Own::run"}}],
               "called_functions": {"e": [{"name": "Own::fill", "identity": "app/fill.cpp", "path": "app/fill.cpp",
                                           "file_sha256": "s", "lines": [1, 102], "line": 2, "readable": False}]},
               "known_callers": {"e": [{"name": "Own::run", "callers": [caller], "builds": [], "complete": True, "because": [],
                                        "possible": 0, "limits": []}]}}
    answer = {"obligation_id": "o", "outcome": "cannot_verify", "evidence_requests": [], "limitations": [], "assumptions": [],
              "rationale": "The body of Own::fill and the values of " + ", ".join(f"kLimit{number}" for number in range(9))
                           + " are missing."}
    return missing_source.missing_definitions(
        {"results": [{"row_id": "r", "obligations": [answer]}]}, [package],
        {"entries": {}, "used": {}, "files": ["app/limits.h"], "around": {"app/run.cpp": [0]}, "readers": {}, "defined": {}},
        open_source=Read, listed=(), **whole)


def digest(value):
    return hashlib.sha256(canonical_json(value)).hexdigest()


def test_without_the_setting_the_later_turns_still_use_the_answers_paid_for(ask):
    from appsec_review.owasp_workbench.whole_source import WholeSource
    ask.resolver.whole_source = whole = WholeSource(ask.resolver.scope.source_files, open_source=ask.resolver.source_text)
    now = {"enough_room": ask(60_000), "little_room": ask(18_000), "definitions": digest(given())}
    assert now == json.loads(STORED.read_text(encoding="utf-8")), (
        "a follow-up or a review changed although `whole_source_lookups` is off: a restart of an older run would pay for "
        "every stored answer to it again")
    assert digest(given(whole=whole)) != now["definitions"]
    assert ask(18_000, whole_source_lookups=True) != now["little_room"]


def test_a_receipt_is_tied_to_the_setting_only_if_it_is_on(settings):
    def key(**limits):
        return assessment._receipt_key((), assessment.Part((), {}, True, ()), guidance={"bundle_sha256": "b"}, profile={},
                                       settings=replace(settings, **limits))

    assert key(whole_source_lookups=True) != key()
    assert key() == key(wider_repeats=True)
