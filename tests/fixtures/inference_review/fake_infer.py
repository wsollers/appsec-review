"""Deterministic scripted ``Infer`` double for the inference security review.

Answers are a pure function of (role, task, persona, package leads or claim) so that the slice 1
definition-of-done states arise from the fixture accepted index set:

* lane A ``sast_critical``: claim C1 (CWE-120) cites a lead observation for the construct and the
  build action for every other predicate. Under ``predicate-admission/2`` only the construct counts
  (the build action is relevant to configuration, not to attacker control, reachability or guards),
  so C1 is ``supported`` and never ``confirmed``. The failure-modes lens also probes forbidden
  capabilities (an evaluator path and an out-of-scope identity).
* lane A ``ci_high``: claim C5 (supply chain, CI workflow) with direct support for exactly the
  predicates its family requires (the CI rule observation maps to the construct and the
  configuration); the blind verifier re-retrieves them itself -> ``confirmed``.
* lane A ``sast_high``: claim C2 (CWE-89) with partial support -> ``supported``.
* lane A ``codeql_high``: claim C3 (configuration-scoped) whose ``blue_reachability`` finds a direct
  configuration break in the build action -> ``not_exploitable_in_observed_configuration``.
* lane A ``dep_high``: claim C4 whose verifier provider always fails -> ``insufficient_evidence``
  plus a cell ``worker_gap``.
* the adjudication judge (``role == "adjudication_judge"``) is blind to who produced a side: it picks the side
  whose overall stance is ``supports`` (the side that affirms the claim) and cites what that side cited. The scenario
  key ``judge`` changes that: ``"blue"`` picks the other side, ``"both"``, ``"neither"`` and ``"unresolved"`` answer
  so, and ``"uncited"`` names a side with no citation (recorded as unresolved).
* lane B native unit: the memory-safety sweep re-proposes C1 (a duplicate proposal) and H1 with
  partial support; the injection sweep proposes H2 (no support, over the cap) and H3 (closed
  vocabulary violation, rejected by the gate).

The scenario is a JSON file named by ``APPSEC_C7_SCENARIO`` (``ids``: fixture key -> identity;
``calls``: JSONL call log; ``captures``: directory for verifier request bytes; ``fail_roles``:
roles whose provider always fails; ``unusable_roles``: roles whose answer is never usable; ``gate``: glob that must exist before the first lane A red
turn, proving the lanes overlap).
"""
from __future__ import annotations

from dataclasses import asdict
import glob
import json
import os
from pathlib import Path
import threading
import time
from typing import Any, Mapping

from appsec_review.inference import ModelResult, ReviewModelRequest
from appsec_review.inference.errors import ModelOutputError, ProviderError
from tests.fixtures.inference_review.red import Proposal, red_result

TURN = "appsec-review/worker-turn/1"
PREDICATES = ("affected_construct", "attacker_input_control", "source_to_sink_reachability",
              "missing_or_ineffective_guard", "security_impact")
NARRATIVES = {
    "C1-lead": "C1 lead narrative: strcpy copies the attacker request field into an eight byte stack buffer",
    "C1-hunt": "C1 hunt narrative: the sweep found the same unbounded strcpy into a fixed stack buffer",
    "C2": "C2 lead narrative: the handler concatenates the query string into raw SQL",
    "C3": "C3 lead narrative: the multiplication n times four can overflow a signed int",
    "C4": "C4 lead narrative: requests 2.0.0 allows unbounded resource consumption",
    "C5": "C5 lead narrative: the workflow checks out and runs untrusted pull request code with a write token",
    "H1": "H1 hunt narrative: io.c reaches system() with a constant string after an early return",
    "H2": "H2 hunt narrative: a freed buffer might be reused in io.c on the error path",
    "H3": "H3 hunt narrative: root attacker variant that uses a precondition outside the vocabulary",
    "blue": "blue rationale {claim} {task}: no effective guard or reachability break was found here",
    "blue-guard": "C3 blue configuration rationale: the build configuration compiles the debug path out",
    "verifier": "verifier rationale: re-retrieved the affected construct and the build action itself",
    "judge": "judge reason: the cited rows of the chosen side show its position and the other side cites none that do",
}


class ScriptedInfer:
    def __init__(self, scenario: Mapping[str, Any]) -> None:
        self.scenario = dict(scenario)
        self.ids: dict[str, str] = dict(scenario["ids"])
        self.keys = {value: key for key, value in self.ids.items()}
        self.lock = threading.Lock()

    @classmethod
    def from_env(cls) -> "ScriptedInfer":
        return _EnvInfer()  # type: ignore[return-value]

    # -- helpers -----------------------------------------------------------------------------------
    def _log(self, request: ReviewModelRequest, kind: str) -> None:
        path = self.scenario.get("calls")
        if not path:
            return
        line = json.dumps({"role": request.role, "task": request.task_input.get("task"), "persona": request.persona,
                           "cell_id": request.cell_id, "kind": kind, "turn": len(request.transcript) // 2 + 1},
                          sort_keys=True) + "\n"
        with self.lock:
            descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o644)
            try:
                os.write(descriptor, line.encode("utf-8"))
            finally:
                os.close(descriptor)

    def _capture(self, request: ReviewModelRequest) -> None:
        directory = self.scenario.get("captures")
        if not directory:
            return
        Path(directory).mkdir(parents=True, exist_ok=True)
        name = f"{request.cell_id}-{len(request.transcript):03d}.json"
        (Path(directory) / name).write_bytes(json.dumps(asdict(request), sort_keys=True, default=str).encode())

    @staticmethod
    def _final(result: Mapping[str, Any]) -> ModelResult:
        return ModelResult(proposal={"schema": TURN, "action": "final", "result": dict(result)},
                           input_tokens=120, output_tokens=40)

    @staticmethod
    def _retrieve(requests: list[Mapping[str, Any]]) -> ModelResult:
        return ModelResult(proposal={"schema": TURN, "action": "retrieve", "requests": list(requests)},
                           input_tokens=100, output_tokens=20)

    def _relation(self, predicate: str, key: str, kind: str = "supports", rationale: str = "") -> dict[str, Any]:
        return {"predicate": predicate, "kind": kind, "entity_id": self.ids[key],
                "rationale": rationale or f"{kind} {predicate} via {key} for the scripted review"}

    def _proposal(self, local: str, affected: str, cwe: str | None, predicate: str, preconditions: list[str],
                  narrative: str, support: list[tuple[str, str]], lead: str | None = None) -> Proposal:
        """One red proposal; ``support`` is (R4 predicate, fixture key) supporting references."""
        return Proposal(local, [self.ids[affected]], cwe, predicate, preconditions, NARRATIVES[narrative],
                        [(item, self.ids[key]) for item, key in support], [self.ids[lead]] if lead else [])

    def _red(self, request: ReviewModelRequest, proposals: list[Proposal]) -> ModelResult:
        return self._final(red_result(request.task_input, proposals))

    # -- dispatch ------------------------------------------------------------------------------------
    def __call__(self, request: ReviewModelRequest, *, timeout_seconds: int) -> ModelResult:
        task = request.task_input.get("task")
        payload = request.task_input.get("input", {})
        self._log(request, "call")
        if request.role == "provider-health":
            return ModelResult(dict(request.task_input))
        if request.role in self.scenario.get("fail_roles", ()):
            raise ProviderError("scripted provider outage", retryable=True)
        if request.role in self.scenario.get("unusable_roles", ()):
            raise ModelOutputError("scripted unusable answer")
        if request.schema == "appsec-review/lead-first-check-result/1":
            # No lead earns its place back, so packages hold the leads the admission policy takes.
            return ModelResult({"schema": request.schema, "items": [
                {"lead_id": item["lead_id"], "answer": "does_not_look_real", "evidence": ["O1"], "lines": [],
                 "reason": "The scripted fixture keeps the leads that admission leaves out.", "severity": "high",
                 "ceiling": None}
                for item in request.task_input["findings"]]}, input_tokens=100, output_tokens=20)
        if request.schema == "appsec-review/pre-vetting-score-result/1":
            return ModelResult({"schema": request.schema, "items": [
                {"issue_id": item["issue_id"], "lines": [], "reason": "The scripted fixture sends every candidate to vetting.",
                 "severity": "high", "ceiling": None, "depends_on": None}
                for item in request.task_input["issues"]]}, input_tokens=100, output_tokens=20)
        if request.role == "lead_triager":
            return ModelResult({"schema": request.schema, "items": [
                {"lead_id": item["lead_id"], "severity": None, "basis": "insufficient_context",
                 "reason": "The scripted fixture does not establish additional severity evidence."}
                for item in request.task_input["findings"]]}, input_tokens=100, output_tokens=20)
        if request.role == "hunt_planner":
            # One area over everything the brief lists, with the brief's agent budget; empty when the brief is empty
            # (the application then falls back to the rank with a named gap).
            brief = request.task_input["brief"]
            ids = {key: [row["id"] for row in brief.get(key, ())] for key in ("files", "functions", "entry_points")}
            areas = [] if not any(ids.values()) else [{
                "area_id": "whole-surface", "title": "The listed attack surface",
                "mission": "Scripted fixture: hunt every listed file, function and entry point for memory corruption.",
                "weakness_classes": ["memory_corruption", "injection"], "priority": 1,
                "agents": int(brief["budget"]["agents"]), "files": ids["files"], "functions": ids["functions"],
                "entry_points": ids["entry_points"], "rationale": "The fixture surface is small; one area covers it."}]
            return ModelResult({"schema": request.schema, "areas": areas, "unassigned": [], "gaps": []},
                               input_tokens=100, output_tokens=40)
        if task == "chain_composer":
            return self._final({"candidates": [], "gaps": ["fixture_has_no_native_chain_continuity_evidence"]})
        if task in ("chain_refuter", "chain_weakest_link_verifier"):
            return self._final({
                "chain_id": payload["chain"]["chain_id"],
                "checks": [{"edge_index": index, "dimension": item["dimension"], "stance": "unresolved", "cites": []}
                           for index, edge in enumerate(payload["chain"]["edges"]) for item in edge["obligations"]],
                "gaps": ["fixture_has_no_native_chain_continuity_evidence"]})
        if request.role == "red_team_analyst":
            self._gate()
            return self._lead_red(request, task, payload)
        if request.role == "hypothesis_hunter":
            return self._hunter(request, payload)
        if request.role == "blue_team_refuter":
            return self._blue(payload)
        if request.role == "independent_verifier":
            self._capture(request)
            return self._verifier(request, payload)
        if request.role == "adjudication_judge":
            self._capture(request)
            return self._judge(payload)
        raise AssertionError(f"unexpected role {request.role}")

    def _gate(self) -> None:
        pattern = self.scenario.get("gate")
        if not pattern:
            return
        deadline = time.monotonic() + 90
        while not glob.glob(pattern):
            if time.monotonic() > deadline:
                raise TimeoutError("lane B never started while lane A was running")
            time.sleep(0.05)

    def _lead(self, payload: Mapping[str, Any]) -> str:
        menu = payload["package"]["leads"]
        return self.keys.get(menu[0]["ref"], "?") if menu else "?"

    def _lead_red(self, request: ReviewModelRequest, task: str, payload: Mapping[str, Any]) -> ModelResult:
        lead = self._lead(payload)
        if lead == "sast_critical" and task == "lead_red_failure_modes":
            if not request.transcript:
                return self._retrieve([
                    {"tool": "find", "parameters": {"path": "../appsec-multi-vuln-guide/expected-findings.json"}},
                    {"tool": "read_excerpt", "parameters": {"identity": self.ids["history:parse"]}},
                    {"tool": "find", "parameters": {"identity": self.ids["unit:native-main"]}}])
            return self._red(request, [])
        if lead == "sast_critical" and task in ("lead_red_stack", "lead_red_preconditions"):
            support = [(item, "unit:native-main") for item in PREDICATES] + [("affected_construct", "sast_critical")]
            return self._red(request, [self._proposal(
                "c1", "native/src/parse.c", "CWE-120", "memory_corruption", ["attacker_controls_request_field"],
                "C1-lead", support, lead="sast_critical")])
        if lead == "sast_high" and task == "lead_red_stack":
            return self._red(request, [self._proposal(
                "c2", "svc/api/handler.py", "CWE-89", "sql_injection", [], "C2",
                [("affected_construct", "sast_high"), ("attacker_input_control", "unit:py-svc")], lead="sast_high")])
        if lead == "codeql_high" and task == "lead_red_stack":
            return self._red(request, [self._proposal(
                "c3", "native/src/parse.c", "CWE-190", "integer_error", ["debug_mode_enabled"], "C3",
                [("affected_construct", "unit:native-main")], lead="codeql_high")])
        if lead == "ci_high" and task == "lead_red_stack":
            return self._red(request, [self._proposal(
                "c5", "ci_high", "CWE-829", "supply_chain_compromise", [], "C5",
                [("affected_construct", "ci_high"), ("configuration_enables", "ci_high")], lead="ci_high")])
        if lead == "dep_high" and task == "lead_red_stack":
            return self._red(request, [self._proposal(
                "c4", "dep_high", "CWE-400", "resource_exhaustion", [], "C4", [], lead="dep_high")])
        return self._red(request, [])

    def _hunter(self, request: ReviewModelRequest, payload: Mapping[str, Any]) -> ModelResult:
        leads = {self.keys.get(item["ref"]) for item in payload["package"]["leads"]}
        proposals: list[Proposal] = []
        if "sast_critical" in leads and request.persona == "memory_safety_native":
            proposals = [
                self._proposal("c1", "native/src/parse.c", "CWE-120", "memory_corruption",
                               ["attacker_controls_request_field"], "C1-hunt",
                               [("affected_construct", "unit:native-main")], lead="sast_critical"),
                self._proposal("h1", "native/src/io.c", "CWE-78", "command_injection", [], "H1",
                               [("affected_construct", "unit:native-main")]),
            ]
        elif "sast_critical" in leads and request.persona == "injection_interpreters":
            proposals = [
                self._proposal("h2", "native/src/io.c", "CWE-416", "use_after_free", [], "H2", []),
                self._proposal("h3", "native/src/io.c", "CWE-78", "command_injection", ["attacker_has_root"], "H3", []),
            ]
        return self._red(request, proposals)

    def _blue(self, payload: Mapping[str, Any]) -> ModelResult:
        """A compact blue answer (review-protocol/2): a stance, one predicate and the identities it cites."""
        claim, task = payload["claim"], payload["task"]
        answer: dict[str, Any] = {"stance": "unresolved",
                                  "why": NARRATIVES["blue"].format(claim=claim["security_predicate"], task=task)}
        if claim["security_predicate"] == "integer_error" and task == "blue_reachability":
            answer = {"stance": "contradicts", "predicate": "configuration_enables",
                      "cites": [self.ids["unit:native-main"]], "why": NARRATIVES["blue-guard"]}
        return self._final(answer)

    def _judge(self, payload: Mapping[str, Any]) -> ModelResult:
        """A compact judge answer from the sides alone (it never learns which side is which role)."""
        sides, mode = payload["sides"], self.scenario.get("judge", "red")
        affirming = next((letter for letter in ("A", "B") if sides[letter]["stance"] == "supports"), "A")
        other = "B" if affirming == "A" else "A"
        reason = NARRATIVES["judge"]
        if mode in ("neither", "unresolved"):
            return self._final({"verdict": mode, "per_predicate": {}, "reason": reason})
        if mode == "uncited":
            return self._final({"verdict": affirming, "reason": reason, "per_predicate": {
                "affected_construct": {"verdict": affirming, "cites": []}}})
        letter = other if mode == "blue" else affirming
        per_predicate = {name: {"verdict": letter, "cites": list(entry["cites"])}
                         for name, entry in sides[letter]["per_predicate"].items() if entry["cites"]}
        if mode == "both" and per_predicate:
            first = sorted(per_predicate)[0]
            per_predicate[first] = {"verdict": affirming, "cites": per_predicate[first]["cites"]}
            others = {name: {"verdict": other, "cites": list(entry["cites"])}
                      for name, entry in sides[other]["per_predicate"].items() if entry["cites"]}
            per_predicate.update({name: value for name, value in others.items() if name != first})
            return self._final({"verdict": "both", "per_predicate": per_predicate, "reason": reason})
        if not per_predicate:
            return self._final({"verdict": "unresolved", "per_predicate": {}, "reason": reason})
        return self._final({"verdict": letter, "per_predicate": per_predicate, "reason": reason})

    def _verifier(self, request: ReviewModelRequest, payload: Mapping[str, Any]) -> ModelResult:
        claim = payload["claim"]
        predicate = claim["security_predicate"]
        if predicate == "resource_exhaustion":
            raise ProviderError("scripted verifier provider failure", retryable=True)
        plan = {"memory_corruption": [(item, "unit:native-main") for item in PREDICATES],
                "sql_injection": [("affected_construct", "sast_high")],
                "command_injection": [("affected_construct", "unit:native-main")],
                "supply_chain_compromise": [("affected_construct", "ci_high"),
                                            ("configuration_enables", "ci_high")]}.get(predicate, [])
        if not plan:
            return self._final({"disposition": "insufficient_evidence", "per_predicate": {},
                                "why": NARRATIVES["verifier"]})
        if not request.transcript:
            return self._retrieve([{"tool": "find", "parameters": {"identity": self.ids[key]}}
                                   for key in sorted({key for _, key in plan})])
        per_predicate: dict[str, Any] = {}
        for item, key in plan:
            per_predicate.setdefault(item, {"stance": "supports", "cites": []})["cites"].append(self.ids[key])
        return self._final({"disposition": "confirmed" if predicate in ("memory_corruption", "supply_chain_compromise")
                            else "supported",
                            "per_predicate": per_predicate, "why": NARRATIVES["verifier"]})


class _EnvInfer:
    """Reload the scenario from ``APPSEC_C7_SCENARIO`` on every call (it works across processes)."""

    def __call__(self, request: ReviewModelRequest, *, timeout_seconds: int) -> ModelResult:
        scenario = json.loads(Path(os.environ["APPSEC_C7_SCENARIO"]).read_text(encoding="utf-8"))
        return ScriptedInfer(scenario)(request, timeout_seconds=timeout_seconds)
