from __future__ import annotations

import json
import math
from http.client import HTTPException, IncompleteRead
import os
import socket
import ssl
import time
from typing import Any, Mapping, Sequence
from urllib.parse import quote
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

from .claude_cli import ModelOutputError, _usage, parse_model_payload
from .cyber_filter import build_policy_detail, is_cyber_policy_rejection
from .request import ModelRequest, ModelResult, ReviewModelRequest, review_user_text
from .untrusted_boundary import sanitize_transport_request
from .errors import ExecutionContractError, ModelTimeout, ProviderError
from .usage import Usage, reported_cache_write


_THINKING_BUDGETS = {"low": 1024, "medium": 2048, "high": 4096, "xhigh": 6144}


ENDPOINT = "https://api.anthropic.com/v1/messages"


def send(request: ModelRequest | ReviewModelRequest, *, timeout_seconds: int,
         endpoint: str = ENDPOINT) -> ModelResult:
    """Anthropic Messages API transport; no SDK or agent tools are involved."""
    key = os.environ.get("ANTHROPIC_API_KEY")
    if not key:
        raise ProviderError("Anthropic API authentication is unavailable", code="authentication_missing")
    sanitized, _ = sanitize_transport_request(request)
    if isinstance(sanitized, ReviewModelRequest):
        # Hash-pinned guidance is the trusted system channel; task input and the
        # application-mediated transcript are the untrusted user message.
        prompt, system = review_user_text(sanitized), request.guidance_text
    else:
        prompt, system = json.dumps(_plan_prompt(sanitized), sort_keys=True), "\n\n".join(
            part for part in (request.persona, request.role) if part)
    budget = min(_THINKING_BUDGETS.get(request.reasoning, 2048),
                 max(1024, request.max_output_tokens - 1024))
    body: dict[str, Any] = {
        "model": request.model, "max_tokens": request.max_output_tokens,
        "messages": [{"role": "user", "content": prompt}],
        "thinking": {"type": "enabled", "budget_tokens": budget},
    }
    if system:
        body["system"] = system
    return _post(body, request.schema, key=key, endpoint=endpoint, timeout_seconds=timeout_seconds)


def _plan_prompt(request: ModelRequest) -> dict[str, Any]:
    from .request import plan_prompt
    return plan_prompt(request, include_persona=False)


def _post(body: Mapping[str, Any], schema: str, *, key: str, endpoint: str,
          timeout_seconds: int) -> ModelResult:
    encoded = json.dumps(body, separators=(",", ":")).encode("utf-8")
    http_request = Request(endpoint, data=encoded, method="POST", headers={
        "content-type": "application/json", "x-api-key": key,
        "anthropic-version": "2023-06-01", "user-agent": "appsec-review/0.0.0",
    })
    raw = _read_response(http_request, timeout_seconds, 2 * 1024 * 1024)
    if len(raw) > 2 * 1024 * 1024:
        raise ModelOutputError("Anthropic API response exceeded the response bound")
    raw_text = raw.decode("utf-8", "replace").encode("utf-8")[:2 * 1024 * 1024].decode("utf-8", "ignore")
    try:
        envelope = json.loads(raw)
    except (ValueError, UnicodeError):
        raise ModelOutputError("Anthropic API returned invalid JSON",
                               raw_response=raw_text) from None
    if not isinstance(envelope, Mapping):
        raise ModelOutputError("Anthropic API response is not an object")
    content = envelope.get("content")
    if (not isinstance(content, list) or
            any(not isinstance(item, Mapping) or
                item.get("type") == "text" and not isinstance(item.get("text"), str)
                for item in content)):
        raise ModelOutputError("Anthropic API returned invalid content blocks")
    text = "\n".join(item["text"] for item in content if item.get("type") == "text")
    stop_reason = envelope.get("stop_reason")
    stop_reason_str = stop_reason[:256] if isinstance(stop_reason, str) and stop_reason else None
    try:
        proposal = parse_model_payload(text, schema)
        if stop_reason_str == "max_tokens":
            # The object that parsed may be one the model was still going to correct or replace.
            raise ModelOutputError("the answer was cut off at the output limit")
    except ModelOutputError as exc:
        failure_class = ("truncated_output" if stop_reason_str == "max_tokens"
                         else "refusal" if stop_reason_str == "refusal"
                         else exc.failure_class)
        wrapped = ModelOutputError(
            "Anthropic response was not a complete schema object",
            raw_response=raw_text,
            rejected_output=text.encode("utf-8")[:131072].decode("utf-8", "ignore"),
            failure_class=failure_class,
            stop_reason=stop_reason_str,
            usage=_usage(envelope),
        )
        for note in getattr(exc, "__notes__", ()) or ():
            if isinstance(note, str):
                wrapped.add_note(note[:1024])
        raise wrapped from exc
    usage = envelope.get("usage", {}) if isinstance(envelope.get("usage"), Mapping) else {}
    if envelope.get("model") is not None and not isinstance(envelope["model"], str):
        raise ModelOutputError("Anthropic API returned an invalid model identity")
    result = ModelResult(proposal=proposal, input_tokens=usage.get("input_tokens"),
                       output_tokens=usage.get("output_tokens"),
                       cache_tokens=usage.get("cache_read_input_tokens"), cache_write_tokens=reported_cache_write(usage),
                       raw_response=raw_text,
                       served_model=envelope.get("model"), served_provider="anthropic-api",
                       usage_unavailable_reason=("invalid_provider_usage"
                           if "usage" in envelope and not isinstance(envelope["usage"], Mapping) else None))
    return Usage.from_result(result).normalize(result)


def _read_response(request: Request, timeout_seconds: int, limit: int) -> bytes:
    from appsec_review.runtime import execution_safety as safety
    if (type(timeout_seconds) not in (int, float) or not math.isfinite(timeout_seconds)
            or timeout_seconds <= 0):
        raise ExecutionContractError("Anthropic timeout_seconds must be finite and positive")
    safety.check_running()
    deadline = time.monotonic() + timeout_seconds
    try:
        with urlopen(request, timeout=timeout_seconds) as response:
            read = getattr(response, "read1", response.read)
            streaming = hasattr(response, "read1")
            chunks = bytearray()
            while len(chunks) <= limit:
                safety.check_running()
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise ModelTimeout("Anthropic API call timed out")
                # urllib's HTTPResponse retains the socket under its buffered reader.
                # Refresh the read budget after headers and every chunk; never restart a POST.
                transport_socket = getattr(getattr(getattr(response, "fp", None), "raw", None),
                                           "_sock", None)
                if transport_socket is not None:
                    transport_socket.settimeout(remaining)
                chunk = read(min(65536, limit + 1 - len(chunks)) if streaming else limit + 1)
                if not chunk:
                    break
                chunks.extend(chunk)
                if not streaming:
                    break
            raw = bytes(chunks)
    except HTTPError as exc:
        err_bytes = b""
        req_id: str | None = None
        try:
            headers = getattr(exc, "headers", None)
            if headers is not None and hasattr(headers, "get"):
                req_id = headers.get("request-id") or headers.get("x-request-id")
            err_bytes = exc.read(8192)
        except Exception:
            pass
        finally:
            exc.close()
        err_type, err_msg = _http_error_fields(err_bytes)
        if is_cyber_policy_rejection(status_code=exc.code, error_code=err_type, message=err_msg):
            raise ProviderError(
                "Anthropic API blocked the request under content policy",
                code="content_filter",
                retryable=False,
                policy_detail=build_policy_detail(
                    provider="anthropic-api",
                    status_code=exc.code,
                    error_code=err_type,
                    request_id=req_id,
                    raw_message=err_msg,
                ),
            ) from None
        raise ProviderError(f"Anthropic API returned HTTP {exc.code}", code=f"http_{exc.code}",
                            retryable=exc.code in {408, 425, 429, 500, 502, 503, 504, 529}) from None
    except URLError as exc:
        if isinstance(exc.reason, TimeoutError):
            raise ModelTimeout("Anthropic API call timed out") from None
        transient = (isinstance(exc.reason, ConnectionError) or
                     isinstance(exc.reason, socket.gaierror) and exc.reason.errno == socket.EAI_AGAIN)
        if isinstance(exc.reason, ssl.SSLError):
            transient = False
        raise ProviderError("Anthropic API connection failed", code="network",
                            retryable=transient) from None
    except TimeoutError:
        raise ModelTimeout("Anthropic API call timed out") from None
    except ConnectionError:
        raise ProviderError("Anthropic API connection failed", code="network", retryable=True) from None
    except ssl.SSLError:
        raise ProviderError("Anthropic API TLS connection failed", code="tls") from None
    except HTTPException as exc:
        raise ProviderError("Anthropic API HTTP transport failed", code="http_protocol",
                            retryable=isinstance(exc, IncompleteRead)) from None
    safety.check_running()
    if time.monotonic() >= deadline:
        raise ModelTimeout("Anthropic API call timed out")
    return raw


def _http_error_fields(raw: bytes) -> tuple[str | None, str]:
    text = raw.decode("utf-8", "replace").strip() if raw else ""
    if not text:
        return None, ""
    try:
        parsed = json.loads(text)
    except ValueError:
        return None, text
    if isinstance(parsed, Mapping):
        err = parsed.get("error")
        if isinstance(err, Mapping):
            err_type = str(err.get("type") or "").strip() or None
            err_msg = str(err.get("message") or "").strip() or text
            return err_type, err_msg
    return None, text


MODELS_ENDPOINT = "https://api.anthropic.com/v1/models"


def _get(url: str, key: str, timeout_seconds: int) -> tuple[int, Mapping[str, Any]]:
    http_request = Request(url, method="GET", headers={
        "x-api-key": key, "anthropic-version": "2023-06-01", "user-agent": "appsec-review/0.0.0"})
    try:
        raw = _read_response(http_request, timeout_seconds, 4 * 1024 * 1024)
    except ProviderError as exc:
        if exc.code == "http_404":
            return 404, {}
        raise
    if len(raw) > 4 * 1024 * 1024:
        raise ModelOutputError("Anthropic model catalog exceeds the response bound")
    try:
        value = json.loads(raw)
    except (ValueError, UnicodeError):
        raise ModelOutputError("Anthropic model catalog returned invalid JSON") from None
    if not isinstance(value, Mapping):
        raise ModelOutputError("Anthropic API model response is not an object")
    return 200, value


def models(names: Sequence[str], *, timeout_seconds: int,
           endpoint: str = MODELS_ENDPOINT) -> dict[str, Any]:
    """List the account's models and confirm each named model, resolving aliases by lookup."""
    key = os.environ.get("ANTHROPIC_API_KEY")
    if not key:
        raise ProviderError("Anthropic API authentication is unavailable", code="authentication_missing")
    _status, listing = _get(endpoint + "?limit=1000", key, timeout_seconds)
    listed = sorted(str(item["id"]) for item in listing.get("data", ())
                    if isinstance(item, Mapping) and isinstance(item.get("id"), str))
    result: dict[str, Any] = {}
    for name in names:
        if name in listed:
            result[name] = {"available": True, "detail": "listed by the provider"}
            continue
        # An alias is served but not listed; the provider resolves it on direct lookup.
        status, value = _get(f"{endpoint}/{quote(name, safe='')}", key, timeout_seconds)
        result[name] = ({"available": True, "detail": f"resolved by the provider to {value.get('id')}"}
                        if status == 200 and value.get("id") else
                        {"available": False, "detail": "the provider does not serve this model"})
    return {"method": "catalog", "listed": listed, "models": result}
