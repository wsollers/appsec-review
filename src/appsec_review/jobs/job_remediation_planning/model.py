"""Bounded no-tools model turns, shared by the independent remediation writer and reviewer."""
from __future__ import annotations

from dataclasses import asdict
import hashlib
from pathlib import Path
import subprocess
import time
from typing import Any, Callable, Mapping

from appsec_review.config.remediation import RemediationModel
from appsec_review.inference import Infer, ModelOutputError, ReviewModelRequest
from appsec_review.inference.errors import ExecutionLimit, ModelTokenCapExceeded, ProviderError
from appsec_review.inference.execution import Execution
from appsec_review.review.models import IntegrityError
from appsec_review.storage import canonical_json

TURN_SCHEMA = "appsec-review/worker-turn/1"
ROLE_JOBS = {"remediation_writer": "job_remediation_planning",
             "remediation_reviewer": "job_remediation_validation"}


QUERYING_SKILL_ID = "evidence-and-graph-querying"


def load_remediation_querying_skill(repository_root: Path) -> str:
    from appsec_review.guidance.skills import load_runtime_skill

    return load_runtime_skill(Path(repository_root), QUERYING_SKILL_ID, job_id="job_remediation_planning",
                              fallback_to_package=False).body


def guidance(repository_root: Path, run_root: Path, role: str, *, job_id: str) -> tuple[str, str]:
    if ROLE_JOBS.get(role) != job_id:
        raise IntegrityError("remediation role is not allowed for this job")
    from appsec_review.guidance.compose import compose_selected_bundle, pin_bundle, render_prompt
    from appsec_review.guidance.skills import load_runtime_skill
    from appsec_review.guidance.workers import publish_worker_guidance, worker_bundle, worker_root

    if job_id == "job_remediation_planning":
        root = worker_root(repository_root)
        base_bundle = worker_bundle(repository_root, role)
        querying_skill = load_runtime_skill(root, QUERYING_SKILL_ID, job_id=job_id, fallback_to_package=False)
        sections = []
        for sec in base_bundle["sections"][1:]:
            copy_sec = {k: v for k, v in sec.items() if k != "sha256"}
            if copy_sec["name"] == "procedures":
                items = list(copy_sec["items"])
                if not any(item["id"] == querying_skill.name for item in items):
                    items.append({
                        "id": querying_skill.name,
                        "path": querying_skill.path,
                        "text": querying_skill.text,
                        "source_sha256": querying_skill.sha256,
                    })
                copy_sec["items"] = items
            sections.append(copy_sec)
        bundle = compose_selected_bundle(
            root,
            job=job_id,
            role=role,
            sections=sections,
            identity=base_bundle.get("identity"),
        )
        pinned = pin_bundle(run_root, bundle)
        return render_prompt(bundle), pinned["bundle_sha256"]
    return publish_worker_guidance(repository_root, run_root, role)


def run_model(*, infer: Infer, profile: RemediationModel, role: str, cell_id: str,
              guidance_text: str, guidance_sha256: str, task: Mapping[str, Any],
              validate: Callable[[Any], Mapping[str, Any]],
              retrieve: Callable[[Mapping[str, Any]], Mapping[str, Any]] | None = None
              ) -> tuple[Mapping[str, Any] | None, dict[str, Any]]:
    transcript: list[Mapping[str, Any]] = []
    turns: list[dict[str, Any]] = []
    receipt: dict[str, Any] = {"role": role, "cell_id": cell_id, "model": asdict(profile),
                               "guidance_bundle_sha256": guidance_sha256, "turns": turns,
                               "status": "failed", "reason": "turn_bound_reached"}
    queries = 0
    started = time.monotonic()
    engine = Execution(timeout_seconds=max(1, profile.max_turns) * profile.timeout_seconds,
                       max_calls=profile.max_turns)
    for number in range(1, profile.max_turns + 1):
        request = ReviewModelRequest(
            TURN_SCHEMA, role, "", "", guidance_sha256, guidance_text,
            {"task": dict(task), "protocol": {"actions": ["retrieve", "final"] if retrieve else ["final"],
              "retrieve_shape": {"action": "retrieve", "request": {"path": "<admitted path>",
                                 "start_line": 1, "end_line": 40}},
              "final_shape": {"action": "final", "result": "<task output object>"},
              "queries_remaining": max(0, profile.max_queries - queries)},
             "capability_limits": {"max_queries": profile.max_queries, "max_turns": profile.max_turns},
             "remaining_budget": {"remaining_queries": max(0, profile.max_queries - queries),
                                  "remaining_turns": profile.max_turns - number + 1,
                                  "final_required": number == profile.max_turns or queries >= profile.max_queries}},
            tuple(transcript), profile.provider, profile.model, profile.reasoning,
            profile.max_input_tokens, profile.max_output_tokens, cell_id=cell_id)
        receipt_count = len(engine.receipts)
        try:
            result = engine.call(infer, request, timeout_seconds=profile.timeout_seconds)
        except ModelTokenCapExceeded as exc:
            receipt["reason"] = ("input_budget_exceeded" if exc.dimension == "input"
                                 else "output_budget_exceeded")
            break
        except ExecutionLimit as exc:
            receipt["reason"] = {"input_byte_bound": "input_budget_exceeded",
                                 "cumulative_output_byte_bound": "output_budget_exceeded"}.get(exc.code, exc.code)
            break
        except ModelOutputError as exc:
            receipt["reason"] = ("output_budget_exceeded" if "byte bound" in str(exc)
                                 else f"model_failure:{type(exc).__name__}")
            break
        except (TimeoutError, subprocess.TimeoutExpired, ProviderError) as exc:
            receipt["reason"] = f"model_failure:{type(exc).__name__}"
            break
        finally:
            call = engine.receipts[-1] if len(engine.receipts) > receipt_count else None
            if call is not None and call.dispatched:
                turns.append({"number": number, "response_sha256": call.response_sha256,
                              **call.usage.actual, "usage_source": call.usage.source,
                              "usage_unavailable_reason": call.usage.unavailable_reason,
                              "duration_ms": call.elapsed_ms})
        value = result.proposal
        try:
            if not isinstance(value, Mapping) or value.get("schema", TURN_SCHEMA) != TURN_SCHEMA:
                raise ValueError("reply must be a worker-turn object")
            body = {key: item for key, item in value.items() if key != "schema"}
            if body.get("action") == "final" and set(body) == {"action", "result"}:
                answer = validate(body["result"])
                receipt.update(status="answered", reason="", queries=queries,
                               duration_ms=max(0, int((time.monotonic() - started) * 1000)),
                               result_sha256=hashlib.sha256(
                    canonical_json(answer)).hexdigest())
                return answer, receipt
            if (body.get("action") != "retrieve" or set(body) != {"action", "request"}
                    or not isinstance(body.get("request"), Mapping)
                    or retrieve is None or queries >= profile.max_queries):
                raise ValueError("invalid action or retrieval budget exhausted")
        except IntegrityError:
            raise
        except (ValueError, TypeError, KeyError) as exc:
            receipt["reason"] = f"invalid_output:{str(exc)[:180]}"
            # Invalid final output is a terminal outcome, not a policy-bypass repair opportunity.
            break
        queries += 1
        try:
            engine.deadline.remaining()
            try:
                response = retrieve(body["request"])
            except IntegrityError:
                raise
            except ValueError as exc:
                receipt["reason"] = f"invalid_output:{str(exc)[:180]}"
                break
            engine.deadline.remaining()
        except ExecutionLimit as exc:
            receipt["reason"] = exc.code
            break
        transcript.extend(({"speaker": "worker", "turn": dict(body)},
                           {"speaker": "application", "response": dict(response)}))
    receipt["queries"] = queries
    receipt["duration_ms"] = max(0, int((time.monotonic() - started) * 1000))
    return None, receipt


def emit_model_event(events: Any, receipt: Mapping[str, Any]) -> None:
    """Only finite outcomes and aggregate usage enter telemetry; never source, prompts or answers."""
    turns = receipt["turns"]
    unavailable_count = sum(turn["input_tokens"] is None or turn["output_tokens"] is None for turn in turns)
    unavailable = not turns or bool(unavailable_count)
    def total(key: str) -> int | None:
        return (sum(turn[key] for turn in turns)
                if turns and all(turn[key] is not None for turn in turns) else None)
    unavailable_reason = (next((turn.get("usage_unavailable_reason") for turn in turns
                                if turn.get("usage_unavailable_reason")), "provider_usage_missing")
                          if unavailable else None)
    events.write("REMEDIATION_MODEL_COMPLETED", role=receipt["role"], cell_id=receipt["cell_id"],
                 outcome=receipt["status"], duration_ms=receipt["duration_ms"],
                 turn_count=len(turns), query_count=receipt["queries"],
                 input_tokens=total("input_tokens"), output_tokens=total("output_tokens"),
                 usage_unavailable=unavailable, usage_unavailable_count=unavailable_count,
                 usage_unavailable_reason=("no_completed_turns" if not turns else
                                           unavailable_reason),
                 timeout_count=int(receipt["reason"] in {"model_failure:TimeoutError",
                                                         "model_failure:TimeoutExpired",
                                                         "model_failure:ModelTimeout"}))
