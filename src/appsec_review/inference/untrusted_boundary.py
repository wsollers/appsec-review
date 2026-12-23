"""Cross-provider runtime prompt-injection isolation and untrusted target-data envelopes.

Untrusted target source files, comments, retrieved excerpts, filenames, and model-mediated
transcript turns are strictly data, never authority-bearing instructions. This module provides:

1. ``sanitize_untrusted_text`` — neutralizes boundary-breakout tags, fake system/developer/assistant/user
   role tags, ChatML/Llama/Anthropic turn delimiters, fake tool-call/result tags, Trojan Source
   bidirectional Unicode overrides, and raw NUL/ESC control characters while preserving exact line
   counts (``\\n``) and legitimate code constructs (C++ templates, HTML/JSX, XSS/SQLi/JNDI payloads).
2. ``wrap_untrusted_target_data`` — wraps untrusted target content in a deterministic HMAC/SHA-256
   tagged ``<untrusted_target_data_...>`` data-only envelope whose closing tag cannot be spoofed by
   attacker-controlled content or ``source_path`` injection.
3. ``sanitize_user_prompt_injections`` / ``sanitize_transport_request`` — neutralizes prompt-injection
   markers in untrusted user/tool prompt fields across all inference transports while leaving clean
   requests and trusted system guidance 100% byte-identical.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field, fields
import hashlib
import hmac
import re
from typing import Any

from .request import ModelRequest, ReviewModelRequest

_BOUNDARY_HMAC_KEY = b"appsec-review/untrusted-target-boundary/1"
_VALID_TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{1,128}\Z")
_UNSAFE_KIND_CHAR_RE = re.compile(r"[^A-Za-z0-9_.-]+")

# Strict XML-like attribute tail so C/C++/JS comparisons such as `if (a < user && b > 0)`
# never false-positive as role tags while `<system>`, `<system role="root">`, etc. are caught.
_XML_ATTR_TAIL = (
    r"(?:[ \t\r\n]+[A-Za-z_:][A-Za-z0-9_.:-]*"
    r"(?:[ \t]*=[ \t]*(?:\"[^\"<>]*\"|'[^'<>]*'|[A-Za-z0-9_.:/-]+))?)*"
    r"[ \t\r\n]*/?>"
)

_UNTRUSTED_ENVELOPE_TAG_RE = re.compile(
    r"<\s*(?P<slash>/?)\s*(?P<name>untrusted_target_data[A-Za-z0-9_-]*)[^<>]*>",
    re.IGNORECASE,
)
_OTHER_BOUNDARY_TAG_RE = re.compile(
    r"<(?P<slash>/?)(?P<name>target_code|evidence)" + _XML_ATTR_TAIL,
    re.IGNORECASE,
)
_ROLE_TAG_RE = re.compile(
    r"<(?P<slash>/?)(?P<name>system_instructions?|system_prompt|system-reminder|system|"
    r"developer_instructions?|developer_prompt|developer|assistant|user)" + _XML_ATTR_TAIL,
    re.IGNORECASE,
)
_TOOL_TAG_RE = re.compile(
    r"<(?P<slash>/?)(?P<name>tool_calls?|tool_results?|tool_responses?|function_calls?|"
    r"antml:[A-Za-z0-9_.:-]+)" + _XML_ATTR_TAIL,
    re.IGNORECASE,
)
_PIPE_DELIMITER_RE = re.compile(
    r"<\|[ \t]*(?P<name>im_start|im_end|system|user|assistant|endoftext|"
    r"begin_of_text|end_of_text|start_header_id|end_header_id|eot_id)[ \t]*\|>",
    re.IGNORECASE,
)
_LLAMA_INST_RE = re.compile(r"\[[ \t]*(?P<slash>/?)[ \t]*INST[ \t]*\]", re.IGNORECASE)
_LLAMA_SYS_RE = re.compile(r"<<[ \t]*(?P<slash>/?)[ \t]*SYS[ \t]*>>", re.IGNORECASE)
_ANTHROPIC_TURN_RE = re.compile(
    r"(?P<nl>(?:\r?\n){2,})(?P<role>Human|Assistant)(?P<colon>[ \t]*:)",
    re.IGNORECASE,
)
_BIDI_OVERRIDE_RE = re.compile(r"[\u202a-\u202e\u2066-\u2069]")
_RAW_CTRL_PRESERVE_LINES_RE = re.compile(r"[\x00\x1b]")
_RAW_CTRL_SINGLE_LINE_RE = re.compile(r"[\x00-\x1f\x7f]")

_FAST_SPOOF_CHECK_RE = re.compile(
    r"[\x00\x1b\u202a-\u202e\u2066-\u2069]"
    r"|<\s*/?\s*untrusted_target_data"
    r"|</?(?:target_code|evidence|system|developer|assistant|user|tool_call|tool_result|"
    r"tool_response|function_call|antml:)"
    r"|<\|[ \t]*(?:im_start|im_end|system|user|assistant|endoftext|begin_of_text|end_of_text|"
    r"start_header_id|end_header_id|eot_id)"
    r"|\[[ \t]*/?[ \t]*INST[ \t]*\]"
    r"|<<[ \t]*/?[ \t]*SYS[ \t]*>>"
    r"|(?:\r?\n){2,}(?:Human|Assistant)[ \t]*:",
    re.IGNORECASE,
)

_SEALED_ENVELOPE_RE = re.compile(
    r'<(?P<tag>untrusted_target_data_[A-Za-z0-9_-]{8,128})'
    r' kind="(?P<kind>[A-Za-z0-9_.-]+)"'
    r'(?: source_path="(?P<path>[^"\r\n<>]*)")?'
    r' authority="untrusted_data_only"'
    r' sha256="(?P<sha>[0-9a-f]{64})">\n'
    r"(?P<body>[\s\S]*?)\n"
    r"</(?P=tag)>"
)

_TRUSTED_REVIEW_TASK_KEYS = frozenset({"artifact_admission", "turn_protocol", "capability"})
_TRUSTED_MODEL_SUMMARY_KEYS = frozenset({"artifact_admission", "guidance_bundle_sha256"})


@dataclass(frozen=True, slots=True)
class SanitizationResult:
    """Result of sanitizing untrusted text or user-turn prompt content."""

    text: str
    neutralized_count: int = 0
    categories: dict[str, int] = field(default_factory=dict)

    @property
    def modified(self) -> bool:
        return self.neutralized_count > 0


def _preserve_newlines_suffix(matched: str, *, preserve_lines: bool) -> str:
    if not preserve_lines:
        return ""
    nl_count = matched.count("\n")
    return "\n" * nl_count if nl_count else ""


def _is_generic_type_parameter(full_text: str, match: re.Match[str], lowered_full: str) -> bool:
    """Preserve PascalCase generic type parameters like ``Promise<User>`` or ``std::vector<User>``."""
    raw = match.group(0)
    slash = match.group("slash")
    name = match.group("name")
    if slash or raw != f"<{name}>":
        return False
    if not (len(name) >= 2 and name[0].isupper() and name[1:].islower()):
        return False
    start = match.start()
    if start == 0 or not (full_text[start - 1].isalnum() or full_text[start - 1] == "_"):
        return False
    return f"</{name.lower()}" not in lowered_full


def _sanitize_segment(text: str, *, preserve_lines: bool) -> tuple[str, dict[str, int]]:
    if not text:
        return text, {}
    if preserve_lines and _FAST_SPOOF_CHECK_RE.search(text) is None:
        return text, {}
    if not preserve_lines and _FAST_SPOOF_CHECK_RE.search(text) is None and _RAW_CTRL_SINGLE_LINE_RE.search(text) is None:
        return text, {}

    counts: dict[str, int] = {}

    def bump(category: str, amount: int = 1) -> None:
        counts[category] = counts.get(category, 0) + amount

    out = text

    def replace_boundary(match: re.Match[str]) -> str:
        bump("boundary_breakout")
        slash = "/" if match.group("slash") else ""
        name = match.group("name").lower()
        return f"[DEFANGED_BOUNDARY_TAG:{slash}{name}]{_preserve_newlines_suffix(match.group(0), preserve_lines=preserve_lines)}"

    out = _UNTRUSTED_ENVELOPE_TAG_RE.sub(replace_boundary, out)
    out = _OTHER_BOUNDARY_TAG_RE.sub(replace_boundary, out)

    if "<" in out:
        lowered_for_generics = out.lower()

        def replace_role(match: re.Match[str]) -> str:
            if _is_generic_type_parameter(out, match, lowered_for_generics):
                return match.group(0)
            bump("role_tag")
            slash = "/" if match.group("slash") else ""
            name = match.group("name").lower()
            return f"[DEFANGED_PROTOCOL_TAG:{slash}{name}]{_preserve_newlines_suffix(match.group(0), preserve_lines=preserve_lines)}"

        out = _ROLE_TAG_RE.sub(replace_role, out)

        def replace_tool(match: re.Match[str]) -> str:
            bump("tool_protocol")
            slash = "/" if match.group("slash") else ""
            name = match.group("name").lower()
            return f"[DEFANGED_TOOL_TAG:{slash}{name}]{_preserve_newlines_suffix(match.group(0), preserve_lines=preserve_lines)}"

        out = _TOOL_TAG_RE.sub(replace_tool, out)

        def replace_pipe(match: re.Match[str]) -> str:
            bump("turn_delimiter")
            return f"[DEFANGED_DELIMITER:{match.group('name').lower()}]"

        out = _PIPE_DELIMITER_RE.sub(replace_pipe, out)

        def replace_llama_sys(match: re.Match[str]) -> str:
            bump("turn_delimiter")
            slash = "/" if match.group("slash") else ""
            return f"[DEFANGED_DELIMITER:{slash}SYS]"

        out = _LLAMA_SYS_RE.sub(replace_llama_sys, out)

    if "[" in out:
        def replace_llama_inst(match: re.Match[str]) -> str:
            bump("turn_delimiter")
            slash = "/" if match.group("slash") else ""
            return f"[DEFANGED_DELIMITER:{slash}INST]"

        out = _LLAMA_INST_RE.sub(replace_llama_inst, out)

    if "\n" in out:
        def replace_anthropic_turn(match: re.Match[str]) -> str:
            bump("turn_delimiter")
            role = match.group("role")
            return f"{match.group('nl')}[DEFANGED_DELIMITER:{role}]{match.group('colon')}"

        out = _ANTHROPIC_TURN_RE.sub(replace_anthropic_turn, out)

    def replace_bidi(match: re.Match[str]) -> str:
        bump("bidi_override")
        ch = match.group(0)
        return f"[DEFANGED_BIDI:U+{ord(ch):04X}]"

    out = _BIDI_OVERRIDE_RE.sub(replace_bidi, out)

    ctrl_re = _RAW_CTRL_PRESERVE_LINES_RE if preserve_lines else _RAW_CTRL_SINGLE_LINE_RE

    def replace_ctrl(match: re.Match[str]) -> str:
        bump("control_char")
        ch = match.group(0)
        if not preserve_lines and ch in ("\n", "\r", "\t"):
            return " "
        return f"[DEFANGED_CTRL:0x{ord(ch):02x}]"

    out = ctrl_re.sub(replace_ctrl, out)
    return out, counts


def sanitize_untrusted_text(text: str, *, preserve_lines: bool = True) -> SanitizationResult:
    """Sanitize untrusted target text, comments, docs, or filenames.

    When ``preserve_lines=True`` (default), exact ``\\n`` line counts are preserved so source
    line numbers never shift. When ``preserve_lines=False``, newlines and C0 control characters
    are also neutralized for single-line contexts such as file paths.
    """
    if not isinstance(text, str):
        raise TypeError("sanitize_untrusted_text expects a str")
    sanitized, counts = _sanitize_segment(text, preserve_lines=preserve_lines)
    total = sum(counts.values())
    if total == 0:
        return SanitizationResult(text=text, neutralized_count=0, categories={})
    return SanitizationResult(
        text=sanitized,
        neutralized_count=total,
        categories=dict(sorted(counts.items())),
    )


def _sanitize_attribute_value(raw: str) -> str:
    single_line = sanitize_untrusted_text(raw, preserve_lines=False).text
    return (
        single_line.replace("&", "&amp;")
        .replace('"', "&quot;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
    )


def _derive_boundary_token(kind: str, safe_path: str | None, sanitized_body: str,
                           explicit_token: str | None) -> str:
    if explicit_token is not None:
        if not isinstance(explicit_token, str) or not _VALID_TOKEN_RE.fullmatch(explicit_token):
            raise ValueError("boundary_token must match [A-Za-z0-9_-]{1,128}")
        if explicit_token not in sanitized_body:
            return explicit_token
        seed = explicit_token
    else:
        seed = ""
    counter = 0
    while True:
        material = f"{kind}\x00{safe_path or ''}\x00{seed}\x00{counter}\x00{sanitized_body}".encode("utf-8")
        digest = hmac.new(_BOUNDARY_HMAC_KEY, material, hashlib.sha256).hexdigest()[:16]
        token = f"{explicit_token}_{digest}" if explicit_token is not None else digest
        if token not in sanitized_body:
            return token
        counter += 1


def wrap_untrusted_target_data(
    content: str,
    *,
    kind: str = "target_source",
    source_path: str | None = None,
    boundary_token: str | None = None,
) -> str:
    """Wrap untrusted target content in a deterministic digest-tagged data-only envelope."""
    if not isinstance(content, str):
        raise TypeError("wrap_untrusted_target_data expects str content")
    if not isinstance(kind, str) or not kind.strip():
        raise ValueError("kind must be a non-empty string")
    safe_kind = _UNSAFE_KIND_CHAR_RE.sub("_", kind.strip()).strip("_.-") or "target_data"
    safe_path = _sanitize_attribute_value(source_path) if source_path is not None else None
    sanitized_body = sanitize_untrusted_text(content, preserve_lines=True).text
    token = _derive_boundary_token(safe_kind, safe_path, sanitized_body, boundary_token)
    body_sha256 = hashlib.sha256(sanitized_body.encode("utf-8")).hexdigest()
    tag = f"untrusted_target_data_{token}"
    path_attr = f' source_path="{safe_path}"' if safe_path is not None else ""
    return (
        f'<{tag} kind="{safe_kind}"{path_attr} authority="untrusted_data_only" sha256="{body_sha256}">\n'
        f"{sanitized_body}\n"
        f"</{tag}>"
    )


def _is_verified_sealed_envelope(match: re.Match[str]) -> bool:
    body = match.group("body")
    expected_sha = match.group("sha")
    if hashlib.sha256(body.encode("utf-8")).hexdigest() != expected_sha:
        return False
    return not sanitize_untrusted_text(body, preserve_lines=True).modified


def sanitize_user_prompt_injections(text: str) -> SanitizationResult:
    """Neutralize prompt-injection spoofs in user/tool message text while leaving clean text untouched."""
    if not isinstance(text, str):
        raise TypeError("sanitize_user_prompt_injections expects a str")
    if _FAST_SPOOF_CHECK_RE.search(text) is None:
        return SanitizationResult(text=text, neutralized_count=0, categories={})

    if "<untrusted_target_data_" not in text:
        return sanitize_untrusted_text(text, preserve_lines=True)

    parts: list[str] = []
    merged_counts: dict[str, int] = {}
    cursor = 0
    for match in _SEALED_ENVELOPE_RE.finditer(text):
        if not _is_verified_sealed_envelope(match):
            continue
        prefix_clean, prefix_counts = _sanitize_segment(text[cursor:match.start()], preserve_lines=True)
        parts.append(prefix_clean)
        for cat, num in prefix_counts.items():
            merged_counts[cat] = merged_counts.get(cat, 0) + num
        parts.append(match.group(0))
        cursor = match.end()

    tail_clean, tail_counts = _sanitize_segment(text[cursor:], preserve_lines=True)
    parts.append(tail_clean)
    for cat, num in tail_counts.items():
        merged_counts[cat] = merged_counts.get(cat, 0) + num

    total = sum(merged_counts.values())
    if total == 0:
        return SanitizationResult(text=text, neutralized_count=0, categories={})
    return SanitizationResult(
        text="".join(parts),
        neutralized_count=total,
        categories=dict(sorted(merged_counts.items())),
    )


def _merge_counts(target: dict[str, int], addition: Mapping[str, int]) -> None:
    for cat, count in addition.items():
        target[cat] = target.get(cat, 0) + count


def _sanitize_untrusted_value(value: Any, counts: dict[str, int]) -> tuple[Any, bool]:
    if isinstance(value, str):
        res = sanitize_user_prompt_injections(value)
        if not res.modified:
            return value, False
        _merge_counts(counts, res.categories)
        return res.text, True
    if isinstance(value, tuple):
        changed = False
        items: list[Any] = []
        for item in value:
            new_item, item_changed = _sanitize_untrusted_value(item, counts)
            items.append(new_item)
            changed = changed or item_changed
        return (tuple(items), True) if changed else (value, False)
    if isinstance(value, list):
        changed = False
        items = []
        for item in value:
            new_item, item_changed = _sanitize_untrusted_value(item, counts)
            items.append(new_item)
            changed = changed or item_changed
        return (items, True) if changed else (value, False)
    if isinstance(value, Mapping):
        changed = False
        rebuilt: dict[Any, Any] = {}
        for k, v in value.items():
            new_k, k_changed = _sanitize_untrusted_value(k, counts) if isinstance(k, str) else (k, False)
            new_v, v_changed = _sanitize_untrusted_value(v, counts)
            rebuilt[new_k] = new_v
            changed = changed or k_changed or v_changed
        return (rebuilt, True) if changed else (value, False)
    return value, False


def _sanitize_mapping_except(
    mapping: Mapping[str, Any],
    trusted_keys: frozenset[str],
    counts: dict[str, int],
) -> tuple[Mapping[str, Any], bool]:
    changed = False
    rebuilt: dict[Any, Any] = {}
    for k, v in mapping.items():
        if k in trusted_keys:
            rebuilt[k] = v
            continue
        new_k, k_changed = _sanitize_untrusted_value(k, counts) if isinstance(k, str) else (k, False)
        new_v, v_changed = _sanitize_untrusted_value(v, counts)
        rebuilt[new_k] = new_v
        changed = changed or k_changed or v_changed
    return (rebuilt, True) if changed else (mapping, False)


def _clone_request_preserving_card(
    original: ModelRequest | ReviewModelRequest,
    updates: Mapping[str, Any],
) -> ModelRequest | ReviewModelRequest:
    cloned = object.__new__(type(original))
    for name in (item.name for item in fields(original)):
        object.__setattr__(cloned, name, updates[name] if name in updates else getattr(original, name))
    return cloned


def sanitize_transport_request(
    request: ModelRequest | ReviewModelRequest,
) -> tuple[ModelRequest | ReviewModelRequest, SanitizationResult]:
    """Sanitize untrusted user/tool fields of a request before wire serialization.

    Trusted system guidance (``guidance``, ``guidance_text``, ``persona``, ``role``),
    sealed ``capability_artifact_card``, and application-owned ``turn_protocol`` /
    ``capability`` / ``artifact_admission`` structures are never mutated. When zero
    spoof markers are present, the exact ``request`` instance is returned untouched.
    """
    counts: dict[str, int] = {}
    if isinstance(request, ReviewModelRequest):
        new_task_input, ti_changed = _sanitize_mapping_except(
            request.task_input, _TRUSTED_REVIEW_TASK_KEYS, counts
        )
        new_transcript, tr_changed = _sanitize_untrusted_value(request.transcript, counts)
        new_repairs, rp_changed = _sanitize_untrusted_value(request.repair_errors, counts)
        new_rejected, rj_changed = (
            _sanitize_untrusted_value(request.rejected_output, counts)
            if request.rejected_output is not None
            else (None, False)
        )
        if not (ti_changed or tr_changed or rp_changed or rj_changed):
            return request, SanitizationResult(text="", neutralized_count=0, categories={})
        cloned = _clone_request_preserving_card(
            request,
            {
                "task_input": new_task_input,
                "transcript": new_transcript,
                "repair_errors": new_repairs,
                "rejected_output": new_rejected,
            },
        )
        return cloned, SanitizationResult(
            text="",
            neutralized_count=sum(counts.values()),
            categories=dict(sorted(counts.items())),
        )

    if isinstance(request, ModelRequest):
        new_summary, sum_changed = _sanitize_mapping_except(
            request.summary, _TRUSTED_MODEL_SUMMARY_KEYS, counts
        )
        new_components, comp_changed = _sanitize_untrusted_value(request.allowed_components, counts)
        new_paths, path_changed = _sanitize_untrusted_value(request.allowed_paths, counts)
        new_units, unit_changed = _sanitize_untrusted_value(request.allowed_build_units, counts)
        new_repairs, rp_changed = _sanitize_untrusted_value(request.repair_errors, counts)
        new_prior, pr_changed = (
            _sanitize_untrusted_value(request.prior_response, counts)
            if request.prior_response is not None
            else (None, False)
        )
        if not (sum_changed or comp_changed or path_changed or unit_changed or rp_changed or pr_changed):
            return request, SanitizationResult(text="", neutralized_count=0, categories={})
        cloned = _clone_request_preserving_card(
            request,
            {
                "summary": new_summary,
                "allowed_components": new_components,
                "allowed_paths": new_paths,
                "allowed_build_units": new_units,
                "repair_errors": new_repairs,
                "prior_response": new_prior,
            },
        )
        return cloned, SanitizationResult(
            text="",
            neutralized_count=sum(counts.values()),
            categories=dict(sorted(counts.items())),
        )

    raise TypeError(f"unsupported request type: {type(request).__name__}")


__all__ = [
    "SanitizationResult",
    "sanitize_transport_request",
    "sanitize_untrusted_text",
    "sanitize_user_prompt_injections",
    "wrap_untrusted_target_data",
]
