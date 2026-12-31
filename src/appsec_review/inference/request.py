from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass, field
import json
import threading
from typing import TYPE_CHECKING, Any, Iterator, Literal, Mapping, Protocol

if TYPE_CHECKING:
    from appsec_review.guidance.fixed_text import FixedText


@dataclass(frozen=True, slots=True)
class ModelRequest:
    schema: str
    persona: str
    role: str
    guidance: str
    summary: Mapping[str, Any]
    allowed_scanners: tuple[str, ...]
    allowed_build_systems: tuple[str, ...]
    allowed_components: tuple[str, ...]
    allowed_paths: tuple[str, ...]
    allowed_build_units: tuple[str, ...]
    provider: str
    model: str
    reasoning: str
    max_input_tokens: int
    max_output_tokens: int
    allowed_image_profiles: tuple[str, ...] = ()
    repair_errors: tuple[str, ...] = ()
    prior_response: str | None = None
    remediation_attempt: int = 0
    capability_artifact_card: Mapping[str, Any] = field(init=False)

    def __post_init__(self) -> None:
        from appsec_review.guidance.cards import request_card
        object.__setattr__(self, "capability_artifact_card", request_card(self))


@dataclass(frozen=True, slots=True)
class FixedTextRequest(ModelRequest):
    """A request with text that is the same for every question of its role, so a provider can cache it.

    The caller names a text of the closed list (``guidance.fixed_text``) and cannot supply one. It is
    a class of its own because requests are identified by all their fields: a new field in
    ``ModelRequest`` would change the identity of every request.
    """

    fixed_text_name: str = field(kw_only=True)
    fixed_text: FixedText = field(init=False)

    def __post_init__(self) -> None:
        from appsec_review.application_paths import application_root
        from appsec_review.guidance.fixed_text import FIXED_TEXTS_PATH, load_fixed_text
        ModelRequest.__post_init__(self)
        object.__setattr__(self, "fixed_text", load_fixed_text(
            application_root(FIXED_TEXTS_PATH), self.fixed_text_name, role=self.role))


@dataclass(frozen=True, slots=True)
class ReviewModelRequest:
    """One bounded turn of an inference-review cell (design R2).

    The transport sends the hash-pinned guidance, the task input, and the application-mediated
    transcript. It never receives build-planning fields, and the model is granted no tools: every
    retrieval runs in-process through the application between turns.
    """

    schema: str                                  # worker-turn schema the reply must carry
    role: str
    persona: str
    stack_profile: str
    guidance_bundle_sha256: str
    guidance_text: str
    task_input: Mapping[str, Any]
    transcript: tuple[Mapping[str, Any], ...]
    provider: str
    model: str
    reasoning: str
    max_input_tokens: int
    max_output_tokens: int
    repair_errors: tuple[str, ...] = ()
    cell_id: str = ""
    rejected_output: str | None = None
    remediation_attempt: int = 0
    capability_artifact_card: Mapping[str, Any] = field(init=False)

    def __post_init__(self) -> None:
        from appsec_review.guidance.cards import request_card
        object.__setattr__(self, "capability_artifact_card", request_card(self))


@dataclass(frozen=True, slots=True)
class ModelResult:
    proposal: Mapping[str, Any]
    input_tokens: int | None = None
    output_tokens: int | None = None
    cache_tokens: int | None = None
    raw_response: str | None = None
    served_model: str | None = None
    served_provider: str | None = None
    usage_source: Literal["provider", "replay"] = "provider"
    usage_unavailable_reason: str | None = None
    cache_write_tokens: int | None = None
    client_reused: bool | None = None
    client_cold_start_ms: int | None = None
    peak_input_tokens: int | None = None
    model_limits: Mapping[str, Any] | None = None
    model_answer: Mapping[str, Any] | None = None
    # Set when another model refused this request or an earlier one of its conversation.
    refusal_fallback: Mapping[str, Any] | None = None
    transport: Mapping[str, Any] | None = None


class Infer(Protocol):
    """The shape of `appsec_review.inference.infer`, and of a test double that replaces it."""

    def __call__(self, request: ModelRequest | ReviewModelRequest, *,
                 timeout_seconds: int) -> ModelResult: ...


def _parameter_type(schema: Mapping[str, Any]) -> str:
    """Compact rendering of the closed retrieval schema vocabulary (not used for validation)."""
    if "oneOf" in schema or "anyOf" in schema:
        options = schema.get("oneOf") if "oneOf" in schema else schema.get("anyOf")
        return " | ".join(_parameter_type(option) for option in (options or ()))
    kind = str(schema.get("type", "string"))
    if kind == "object":
        return "{" + ", ".join(f"{k}{'' if k in schema.get('required', ()) else '?'}:{_parameter_type(v)}"
                                for k, v in schema["properties"].items()) + "}"
    if kind == "array":
        return f"[{_parameter_type(schema['items'])}]"
    if "enum" in schema:
        return kind + "(" + "|".join(map(str, schema["enum"])) + ")"
    if "pattern" in schema:
        return f"{kind}/{schema['pattern']}/"
    if "minimum" in schema or "maximum" in schema:
        return f"{kind}[{schema.get('minimum', '')}..{schema.get('maximum', '')}]"
    return kind


def _signature(operation: Mapping[str, Any]) -> dict[str, Any]:
    from appsec_review.guidance.cards import REVIEW_SELECTORS
    from appsec_review.review.capability import FORBIDDEN_PARAMETERS
    schema = operation["parameters"]
    signature = {"name": operation["name"], "required": schema.get("required", []),
                 "fields": {name: _parameter_type(prop) for name, prop in schema["properties"].items()
                            if name not in FORBIDDEN_PARAMETERS}}
    if alternatives := REVIEW_SELECTORS.get(operation["name"]):
        signature["selectors"] = alternatives
    return signature


def _reviewer_protocol(protocol: dict[str, Any], card: Mapping[str, Any], capability: Mapping[str, Any]) -> None:
    protocol.pop("retrieve_shape", None)  # No invented K1 or empty structured filter.
    if card["remaining"].get("final_required") or not card["operations"]:
        protocol["actions"] = ["final"]
        return
    if "find" in card["operations"] and capability["indexes"]:
        example = next(({"kind": r["find_kinds"][0], "indexes": [r["name"].removeprefix("index/")]}
                        for r in card["datasets"] if r.get("find_kinds")), None)
        if example is None and capability.get("entities"):
            example = {"identity": capability["entities"][0]}
        if example:
            protocol["request_example"] = {"tool": "find", "parameters": example}
    protocol["request_rule"] = ('For a retrieval turn return {"action":"retrieve","requests":[...]} as JSON; each '
                                "request is exactly {tool, parameters} from tool_catalog. The example, if shown, "
                                "illustrates one request, not a required route. Respect this turn's batch bounds.")


# A granted entity a worker can address without having seen a row of it: the unit's files and its component.
_LISTED_ENTITY_KINDS = ("source_file", "component")


def _prompt_grant(grant: Mapping[str, Any]) -> dict[str, Any]:
    """The capability as the worker reads it: ids of files and the component, the other ids as a count per kind.

    A unit can grant over 16,000 entities, and an id costs about 54 tokens in every turn. An id is a digest, so a
    list of them says nothing about the rows: a worker takes an id from the package or from a returned row.
    """
    listed, others = [], {}
    for identity in grant["entities"]:
        kind = identity.split(":")[1]
        if kind in _LISTED_ENTITY_KINDS:
            listed.append(identity)
        else:
            others[kind] = others.get(kind, 0) + 1
    return {**grant, "entities": listed, "entities_not_listed": {
        "granted_by_kind": others,
        "use": "Also granted. Take the identity from the package or from a returned row."}}


def review_prompt(request: ReviewModelRequest, *, include_guidance: bool) -> dict[str, Any]:
    """The review-turn message every transport sends: task input, transcript, and limits.

    Guidance travels here only for a transport without a separate system channel.
    """
    from appsec_review.guidance.cards import verify_card
    from .response_contract import compile_request_response_contract
    from .response_remediation import build_remediation_envelope
    prompt: dict[str, Any] = {
        "response_schema": request.schema,
        "response_contract": compile_request_response_contract(request),
        "role": request.role, "persona": request.persona, "stack_profile": request.stack_profile,
        "guidance_bundle_sha256": request.guidance_bundle_sha256,
        "task_input": {key: value for key, value in request.task_input.items() if key != "artifact_admission"},
        "transcript": [dict(turn) for turn in request.transcript],
        "capability_artifact_card": verify_card(request.capability_artifact_card),
        "limits": {"max_input_tokens": request.max_input_tokens,
                   "max_output_tokens": request.max_output_tokens},
    }
    card = prompt["capability_artifact_card"]
    if "catalog_sha256" in card:
        from appsec_review.guidance.cards import catalog_digest
        from appsec_review.guidance.fragments import GuidanceError
        task = prompt["task_input"]
        protocol = dict(task.get("turn_protocol", {}))
        catalog = protocol.get("tool_catalog", ())
        if catalog_digest(catalog) != card["catalog_sha256"]:
            raise GuidanceError("review catalog changed after admission")
        if "reviewer_directory" in card:
            _reviewer_protocol(protocol, card, task["capability"])
        previous = request.task_input.get("artifact_admission", {}).get("previous_catalog_sha256")
        if request.transcript and previous == card["catalog_sha256"]:
            protocol["tool_catalog"] = [_signature(op) for op in catalog]
            protocol["catalog_format"] = "typed_signatures"
        else:
            protocol["catalog_format"] = "full_schemas"
        task["turn_protocol"] = protocol
    if "entities" in prompt["task_input"].get("capability", {}):
        prompt["task_input"]["capability"] = _prompt_grant(prompt["task_input"]["capability"])
    if include_guidance:
        prompt["guidance"] = request.guidance_text
    if request.repair_errors or request.rejected_output is not None:
        prompt["repair"] = build_remediation_envelope(
            request,
            validation_errors=request.repair_errors,
            previous_response=request.rejected_output,
            attempt=request.remediation_attempt or 1,
        )
    return prompt


def plan_prompt(request: ModelRequest, *, include_persona: bool = True) -> dict[str, Any]:
    """One renderer for all specialized transports, with the same generated card."""
    from appsec_review.guidance.cards import verify_card
    from .response_contract import compile_request_response_contract
    from .response_remediation import build_remediation_envelope
    prompt: dict[str, Any] = {
        "task": request.guidance, "response_schema": request.schema,
        "response_contract": compile_request_response_contract(request),
        "catalog_summary": request.summary,
        "capability_artifact_card": verify_card(request.capability_artifact_card),
        "allowlists": {"scanners": request.allowed_scanners, "build_systems": request.allowed_build_systems,
                      "components": request.allowed_components, "paths": request.allowed_paths,
                      "build_units": request.allowed_build_units, "image_profiles": request.allowed_image_profiles},
        "limits": {"max_input_tokens": request.max_input_tokens, "max_output_tokens": request.max_output_tokens},
    }
    if include_persona:
        prompt.update(persona=request.persona, role=request.role)
    if request.repair_errors or request.prior_response is not None:
        prompt["repair"] = build_remediation_envelope(
            request,
            validation_errors=request.repair_errors,
            previous_response=request.prior_response,
            attempt=request.remediation_attempt or 1,
            include_rejected_response_alias=True,
        )
    return prompt


def plan_wire(request: ModelRequest) -> tuple[str | None, str]:
    """The system text and the message exactly as the request's provider gets them.

    Fixed text goes into the system text. The Claude CLI takes only a message, so there it comes first.
    """
    fixed = request.fixed_text.text if isinstance(request, FixedTextRequest) else None
    if request.provider == "anthropic-api":
        message = json.dumps(plan_prompt(request, include_persona=False), sort_keys=True)
        return "\n\n".join(part for part in (fixed, request.persona, request.role) if part) or None, message
    message = json.dumps(plan_prompt(request), sort_keys=True)
    if fixed is not None and request.provider == "claude-cli":
        return None, f"{fixed}\n\n{message}"
    return fixed, message


# Keep Copilot's stable prefix while preserving the existing byte-for-byte provider formats.
_COPILOT_ORDER = {
    (): ("guidance", "response_schema", "response_contract", "guidance_bundle_sha256", "role", "persona", "stack_profile",
         "limits", "tool_catalog", "task_input", "capability_artifact_card", "transcript", "repair"),
    ("task_input",): ("tool_catalog", "turn_protocol", "protocol", "output_schema", "task"),
    ("task_input", "turn_protocol"): ("tool_catalog",),
}
_SECTIONS = {
    ("guidance",): "guidance_bytes",
    ("task_input",): "task_input_bytes",
    ("capability_artifact_card",): "capability_card_bytes",
    ("transcript",): "transcript_bytes",
    ("task_input", "tool_catalog"): "tool_catalog_bytes",
    ("task_input", "turn_protocol", "tool_catalog"): "tool_catalog_bytes",
}


def _render_review(request: ReviewModelRequest) -> tuple[str, dict[str, int | bool]]:
    separate_system = request.provider == "anthropic-api"
    prompt = review_prompt(request, include_guidance=not separate_system)
    compact = request.provider == "copilot-sdk"
    comma, colon = (",", ":") if compact else (", ", ": ")
    metrics = dict.fromkeys(_SECTIONS.values(), 0)

    def encode(value: Any, path: tuple[str, ...] = ()) -> str:
        if path in _COPILOT_ORDER and isinstance(value, dict):
            first = _COPILOT_ORDER[path] if compact else ()
            keys = [k for k in first if k in value] + sorted(value.keys() - set(first))
            text = "{" + comma.join(json.dumps(k) + colon + encode(value[k], (*path, k)) for k in keys) + "}"
        else:
            text = json.dumps(value, separators=(comma, colon), sort_keys=True)
        if path in _SECTIONS:
            metrics[_SECTIONS[path]] += len(text.encode("utf-8"))
        return text

    user_text = encode(prompt)
    system_bytes = len(request.guidance_text.encode("utf-8")) if separate_system else 0
    metrics["guidance_bytes"] += system_bytes
    metrics["prompt_bytes"] = len(user_text.encode("utf-8")) + system_bytes
    metrics["task_input_bytes"] -= metrics["tool_catalog_bytes"]
    protocol = prompt["task_input"].get("turn_protocol")
    metrics["catalog_deduped"] = ("catalog_sha256" in prompt["capability_artifact_card"] and
                                  isinstance(protocol, Mapping) and protocol.get("catalog_format") == "typed_signatures")
    return user_text, metrics


_dispatch = threading.local()


def _review_wire(request: ReviewModelRequest) -> tuple[str, dict[str, int | bool]]:
    bound = getattr(_dispatch, "review", None)
    return bound[1] if bound is not None and bound[0] is request else _render_review(request)


def review_user_text(request: ReviewModelRequest) -> str:
    return _review_wire(request)[0]


def review_prompt_metrics(request: ReviewModelRequest) -> dict[str, int | bool]:
    """Wire UTF-8 bytes, excluding transport framing. JSON sections include value delimiters."""
    return dict(_review_wire(request)[1])


@contextmanager
def prepared_prompt(request: ModelRequest | ReviewModelRequest) -> Iterator[dict[str, int | bool]]:
    """Share the exact render only within this synchronous dispatch, never in request identity."""
    if not isinstance(request, ReviewModelRequest):
        yield {}
        return
    previous = getattr(_dispatch, "review", None)
    rendered = _render_review(request)
    _dispatch.review = (request, rendered)
    try:
        yield rendered[1]
    finally:
        _dispatch.review = previous
