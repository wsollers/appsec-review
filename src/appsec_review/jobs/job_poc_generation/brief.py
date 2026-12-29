"""The brief the writer receives for one candidate (review-judge-and-poc.md, section 5.1, step "plan").

The brief is data: the finding package fields, the ``poc_basis`` and its identities resolved against the
labelled package view, the declarations at the sink and the safe build facts of the translation unit
that contains it, plus the closed limits the validators enforce. It also fixes what the validators
will expect (:class:`~.policy.Expectation`): the sink name, the functions on the brief's call path and
the numeric trigger constraints. None of those come from the model's answer.
"""
from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
import re
from typing import Any

from appsec_review.graph.bounds import compiled_function_has_no_guard
from appsec_review.retrieval.source_text import decode_source_lossy
from appsec_review.review.secret_redaction import redact_source_line
from appsec_review.storage import canonical_json

from .buildctx import BuildUnit, Headers, declarations, header_files, tu_declarations
from .candidates import PocCandidate
from .inputs import core_find, find_identity
from .policy import Expectation, Requirement, numeric_requirement
from .settings import PocGenerationSettings

BRIEF_SCHEMA = "appsec-review/poc-writer-brief/1"
ANSWER_SCHEMA = "appsec-review/poc-writer-answer/1"
PEELF_DISSECTION_PRODUCER = "tool-exe-viewer:peelf_dissection/1"
_MAX_COMPILED_FUNCTIONS = 8
_MAX_COMPILED_BUFFERS = 8
_MAX_COMPILED_GUARDS = 6
_MAX_COMPILED_SUMMARY_CHARS = 180
_MAX_LEAN_WITNESS_BINDINGS = 8
_MAX_LEAN_MODULES = 8
_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*(?:::[A-Za-z_~][A-Za-z0-9_]*)*")
_WORD = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_ASR_ID_RE = re.compile(r"\basr:[A-Za-z0-9_]+:[0-9a-fA-F]+\b")
_CALL_ANNOT_RE = re.compile(r"\((?:direct|indirect|virtual|dispatch|callback|inline|tail|L\d+|line\s*\d+)\)", re.I)
_NOT_TYPES = frozenset({"std", "const", "struct", "class", "union", "enum", "void", "int", "char", "bool", "unsigned"})


class BriefTooLarge(ValueError):
    """The complete brief cannot fit the configured budget without dropping evidence."""


def check_brief_size(document: Mapping[str, Any], byte_limit: int) -> None:
    size = len(canonical_json(document))
    if size > byte_limit:
        raise BriefTooLarge(f"brief_byte_bound_exceeded: complete brief is {size} bytes; "
                            f"brief.max_brief_bytes is {byte_limit}; no evidence was dropped")


def _fit_brief(assemble: Callable[[int, int, Mapping[str, Any]], tuple[dict[str, Any], list[str]]],
               facts: Callable[[dict[str, Any]], dict[str, Any]], *, places: int, own_rows: int, rows: int,
               byte_limit: int) -> tuple[dict[str, Any], list[str]]:
    """The complete brief or, if that is too large, what fits.

    ``assemble`` builds it for a number of call path places and of declarations. Room goes first to the sink's own
    declarations, then to the small ``facts``, the call path and the other declarations: the writer can look up a
    declaration, but not a place on the path. One place and one declaration always stay.
    """
    own_rows = max(own_rows, min(rows, 1))
    one = min(places, 1)

    def fits(shown: int, declared: int, extra: Mapping[str, Any]) -> bool:
        return len(canonical_json(assemble(shown, declared, extra)[0])) <= byte_limit

    def most(low: int, high: int, fit: Callable[[int], bool]) -> int:
        if fit(high):
            return high
        while high - low > 1:
            middle = (low + high) // 2
            low, high = (middle, high) if fit(middle) else (low, middle)
        return low

    for shown, declared in ((places, own_rows), (places, rows), (one, own_rows), (one, min(rows, 1))):
        if fits(shown, declared, {}):
            break
    else:
        check_brief_size(assemble(places, rows, {})[0], byte_limit)
    extra = facts(assemble(shown, declared, {})[0])
    shown = most(shown, places, lambda number: fits(number, declared, extra))
    declared = most(declared, rows, lambda number: fits(shown, number, extra))
    return assemble(shown, declared, extra)


def _path_ends(path: Sequence[str], shown: int, gaps: list[str]) -> list[str]:
    """``shown`` places of the path, taken from its two ends; what is left out is named in ``gaps``."""
    if shown < len(path):
        gaps.append(f"the brief shows {shown} of the {len(path)} places on the call path; the {len(path) - shown} "
                    "in its middle do not fit brief.max_brief_bytes")
    return [*path[:shown - shown // 2], *path[len(path) - shown // 2:]]


def _declared(rows: Sequence[dict[str, Any]], ranks: Sequence[int], count: int,
              gaps: list[str]) -> list[dict[str, Any]]:
    """The ``count`` declarations with the lowest rank, in their order; how many are left out is named in ``gaps``."""
    if count < len(rows):
        gaps.append(f"the brief shows {count} of the {len(rows)} prototypes and type declarations found for the sink "
                    "and the call path; the others do not fit brief.max_brief_bytes")
    chosen = set(sorted(range(len(rows)), key=ranks.__getitem__)[:count])
    return [row for index, row in enumerate(rows) if index in chosen]


def _type_words(rows: Iterable[Mapping[str, Any]]) -> set[str]:
    return {word for row in rows for line in row["text"] for word in _WORD.findall(line.split("|", 1)[-1])
            if word not in _NOT_TYPES and len(word) > 2}


_SKIP_CALL_NAMES = frozenset({
    "main", "wmain", "WinMain", "wWinMain", "DllMain", "_start", "_main", "DllEntryPoint",
    "LLVMFuzzerTestOneInput",
})


def _core_row_and_calls(identity: str, item: Mapping[str, Any], *, core: Any = None,
                        symbol_cache: dict[str, str | None] | None = None) -> tuple[dict[str, Any], list[str]]:
    loc = item.get("location") or {}
    path = str(loc.get("path") or "")
    start = int(loc.get("start_line") or loc.get("line") or 0)
    end = int(loc.get("end_line") or start)
    lines = f"{start}-{end}" if start and end and end != start else (str(start) if start else "")
    summary = str(item.get("summary") or item.get("name") or item.get("kind") or identity)[:240]
    row = {"label": "CORE", "ref": identity, "role": str(item.get("kind") or "retrieved"),
           "path": path, "lines": lines, "summary": summary}
    calls: list[str] = []
    symbol_ids: list[str] = []

    def add_name(raw: Any) -> None:
        if not isinstance(raw, str) or raw.startswith("asr:"):
            return
        for candidate in _function_names(raw):
            bare = candidate.rsplit("::", 1)[-1]
            if bare in _SKIP_CALL_NAMES or candidate in _SKIP_CALL_NAMES:
                continue
            if candidate not in calls:
                calls.append(candidate)

    def add_symbol_ref(raw_sym: Any) -> None:
        if isinstance(raw_sym, str) and raw_sym.startswith("asr:symbol:") and raw_sym not in symbol_ids:
            symbol_ids.append(raw_sym)

    is_endpoint = identity.startswith(("asr:sink_site:", "asr:entry_point:"))
    if not is_endpoint and not identity.startswith("asr:dataflow_path:"):
        add_name(item.get("name"))
    call_keys = ("function", "enclosing_function") if is_endpoint else (
        "callee", "caller", "function", "enclosing_function", "target_name", "sink_name"
    )
    payload = item.get("payload")
    stack: list[Any] = [payload] if isinstance(payload, (Mapping, list, tuple)) else []
    while stack:
        cur = stack.pop()
        if isinstance(cur, Mapping):
            for key in call_keys:
                val = cur.get(key)
                if isinstance(val, str):
                    if val.startswith("asr:symbol:"):
                        add_symbol_ref(val)
                    elif not val.startswith("asr:"):
                        add_name(val)
                elif isinstance(val, Mapping):
                    add_name(val.get("name") or val.get("display"))
                    add_symbol_ref(val.get("symbol") or val.get("identity"))
            sym_val = cur.get("symbol")
            if isinstance(sym_val, str):
                if sym_val.startswith("asr:symbol:"):
                    add_symbol_ref(sym_val)
                elif not sym_val.startswith("asr:"):
                    add_name(sym_val)
            elif isinstance(sym_val, Mapping):
                add_name(sym_val.get("name") or sym_val.get("display"))
                add_symbol_ref(sym_val.get("symbol") or sym_val.get("identity"))
            for val in cur.values():
                if isinstance(val, (Mapping, list, tuple)):
                    stack.append(val)
        elif isinstance(cur, (list, tuple)):
            for elem in reversed(cur):
                if isinstance(elem, (Mapping, list, tuple)):
                    stack.append(elem)

    if symbol_ids and core is not None and hasattr(core, "find"):
        cache = symbol_cache if symbol_cache is not None else {}
        for sym_id in symbol_ids:
            if sym_id not in cache:
                sym_item, _ = find_identity(core, sym_id)
                resolved_name: str | None = None
                if sym_item is not None:
                    sym_payload = sym_item.get("payload") if isinstance(sym_item.get("payload"), Mapping) else {}
                    sym_inner = (sym_payload.get("result")
                                 if isinstance(sym_payload.get("result"), Mapping) else sym_payload)
                    candidate_name = (
                        sym_item.get("name")
                        or (sym_inner.get("qualified_name") if isinstance(sym_inner, Mapping) else None)
                        or (sym_inner.get("name") if isinstance(sym_inner, Mapping) else None)
                        or (sym_inner.get("display") if isinstance(sym_inner, Mapping) else None)
                    )
                    if isinstance(candidate_name, str) and candidate_name and not candidate_name.startswith("asr:"):
                        resolved_name = candidate_name
                cache[sym_id] = resolved_name
            if cache[sym_id]:
                add_name(cache[sym_id])

    if not calls and not is_endpoint and isinstance(item.get("summary"), str):
        add_name(item["summary"])
    return row, calls

@dataclass(frozen=True, slots=True)
class Brief:
    document: Mapping[str, Any]
    expectation_inputs: Mapping[str, Any]
    sink_names: tuple[str, ...]
    gaps: tuple[str, ...]
    synthesized_header: str | None = None

    def expectation(self, functions: tuple[str, ...]) -> Expectation:
        triggers: list[Requirement] = []
        unchecked: list[str] = []
        for row in self.expectation_inputs["triggers"]:
            requirement = numeric_requirement(str(row.get("constraint", "")))
            if requirement is None:
                unchecked.append(str(row.get("constraint", ""))[:120])
            else:
                triggers.append(requirement)
        return Expectation(functions, self.sink_names, frozenset(self.expectation_inputs["path_calls"]),
                           tuple(triggers), tuple(unchecked))


def rows_by_label(document: Any) -> dict[str, Mapping[str, Any]]:
    """Every labelled row of a package view document, by label."""
    found: dict[str, Mapping[str, Any]] = {}

    def walk(node: Any) -> None:
        if isinstance(node, Mapping):
            label = node.get("label")
            if isinstance(label, str) and label not in found:
                found[label] = node
            for value in node.values():
                if isinstance(value, (Mapping, list)):
                    walk(value)
        elif isinstance(node, list):
            for item in node:
                walk(item)

    walk(document)
    return found


def _function_names(summary: str) -> list[str]:
    """Function-looking qualified names in a call-site summary such as ``relay -> relay::parse_header (L7)``."""
    cleaned = _CALL_ANNOT_RE.sub(" ", _ASR_ID_RE.sub(" ", summary))
    return [name for name in _NAME.findall(cleaned) if not re.fullmatch(r"L\d+|line", name)]

def _guard_instruction_text(guard: Any) -> str:
    if isinstance(guard, str):
        raw = " ".join(guard.split())
    elif isinstance(guard, Mapping):
        cand = (
            guard.get("summary")
            or guard.get("display")
            or guard.get("instruction")
            or guard.get("asm")
            or guard.get("condition")
            or guard.get("text")
        )
        if isinstance(cand, str) and cand.strip():
            raw = " ".join(cand.split())
        elif isinstance(guard.get("mnemonic"), str) and guard["mnemonic"].strip():
            ops = guard.get("operands")
            op_str = (
                ", ".join(str(x).strip() for x in ops if str(x).strip())
                if isinstance(ops, Sequence) and not isinstance(ops, (str, bytes, bytearray))
                else str(ops or "").strip()
            )
            raw = f"{guard['mnemonic'].strip()} {op_str}".strip()
        else:
            parts = [
                f"{k}={v}"
                for k in ("va", "operator", "op", "bound")
                if (v := guard.get(k)) is not None and isinstance(v, (str, int, float, bool))
            ]
            raw = " ".join(parts)
    else:
        raw = ""
    if not raw:
        return ""
    return " ".join(redact_source_line(raw).split())[:160]


def _format_compiled_function(item: Mapping[str, Any], payload: Mapping[str, Any]) -> dict[str, Any]:
    raw_fn = str(payload.get("demangled_name") or payload.get("function") or item.get("name") or "unknown").strip()
    fn_name = redact_source_line(raw_fn, assignments=False).strip() or "unknown"
    frame_raw = payload.get("stack_frame_bytes")
    frame_bytes = int(frame_raw) if isinstance(frame_raw, int) and not isinstance(frame_raw, bool) else None
    canary_raw = payload.get("has_stack_canary")
    has_canary = canary_raw if isinstance(canary_raw, bool) else None
    ibt_raw = payload.get("has_ibt_endbr")

    buffers: list[dict[str, Any]] = []
    buf_tokens: list[str] = []
    raw_buffers = payload.get("local_buffers")
    if isinstance(raw_buffers, Sequence) and not isinstance(raw_buffers, (str, bytes, bytearray)):
        for buf in raw_buffers[:_MAX_COMPILED_BUFFERS]:
            if isinstance(buf, Mapping):
                bname = redact_source_line(str(buf.get("name") or "local").strip(), assignments=False)
                btype = redact_source_line(str(buf.get("type") or "").strip(), assignments=False)
                bsize_raw = buf.get("size_bytes")
                bsize = int(bsize_raw) if isinstance(bsize_raw, int) and not isinstance(bsize_raw, bool) else None
                foff_raw = buf.get("frame_offset")
                foff = int(foff_raw) if isinstance(foff_raw, int) and not isinstance(foff_raw, bool) else None
                entry: dict[str, Any] = {"name": bname}
                if btype:
                    entry["type"] = btype
                if bsize is not None:
                    entry["size_bytes"] = bsize
                if foff is not None:
                    entry["frame_offset"] = foff
                buffers.append(entry)
                if len(buf_tokens) < 4:
                    if btype and ("[" in btype or bsize is None):
                        buf_tokens.append(f"{bname}:{btype}")
                    elif btype and bsize is not None:
                        buf_tokens.append(f"{bname}:{btype}[{bsize}B]")
                    elif bsize is not None:
                        buf_tokens.append(f"{bname}:{bsize}B")
                    else:
                        buf_tokens.append(bname)
            elif isinstance(buf, str) and buf.strip():
                btext = redact_source_line(buf.strip(), assignments=False)
                buffers.append({"name": btext})
                if len(buf_tokens) < 4:
                    buf_tokens.append(btext)

    guards: list[str] = []
    raw_guards = payload.get("dominating_guards")
    total_guards = 0
    if isinstance(raw_guards, Sequence) and not isinstance(raw_guards, (str, bytes, bytearray)):
        total_guards = len(raw_guards)
        for guard in raw_guards[:_MAX_COMPILED_GUARDS]:
            gtext = _guard_instruction_text(guard)
            if gtext:
                guards.append(gtext)

    frame_tok = f"frame={frame_bytes}B" if frame_bytes is not None else "frame=unknown"
    canary_tok = f"canary={has_canary}" if has_canary is not None else "canary=unknown"
    buf_tok = f"buffers={','.join(buf_tokens)}" if buf_tokens else "buffers=none"
    guards_known = total_guards > 0 or compiled_function_has_no_guard(payload)
    guard_tok = f"guards={total_guards if guards_known else 'unknown'}"
    if guards:
        guard_tok += f" ({'; '.join(guards[:2])})"
    summary = " ".join(
        redact_source_line(f"{fn_name} {frame_tok} {canary_tok} {buf_tok} {guard_tok}", assignments=False).split()
    )[:_MAX_COMPILED_SUMMARY_CHARS]

    loc = item.get("location") if isinstance(item.get("location"), Mapping) else {}
    loc_path = str(loc.get("path") or payload.get("source_file") or "").strip()
    line_raw = loc.get("start_line") or loc.get("line") or payload.get("source_line") or 0
    loc_line = int(line_raw) if isinstance(line_raw, int) and not isinstance(line_raw, bool) and line_raw > 0 else 0

    record: dict[str, Any] = {}
    ident = item.get("identity")
    if isinstance(ident, str) and ident:
        record["ref"] = ident
    record["function"] = fn_name
    if loc_path:
        record["path"] = loc_path
    if loc_line > 0:
        record["line"] = loc_line
    record["stack_frame_bytes"] = frame_bytes
    record["has_stack_canary"] = has_canary
    if isinstance(ibt_raw, bool):
        record["has_ibt_endbr"] = ibt_raw
    record["local_buffers"] = buffers
    record["dominating_guards"] = guards if guards_known else None
    record["summary"] = summary
    return record


def _compiled_binary_facts(
    core: Any,
    *,
    sink: Mapping[str, Any] | None,
    path_calls: Iterable[str],
) -> list[dict[str, Any]]:
    raw_indexes = getattr(core, "indexes", None)
    if core is None or not hasattr(core, "find"):
        return []
    if not isinstance(raw_indexes, (Mapping, set, frozenset, list, tuple)) or "build_security" not in raw_indexes:
        return []

    matched: list[Mapping[str, Any]] = []
    seen_keys: set[str] = set()

    def _accept(rows: Iterable[Any]) -> None:
        for row in rows:
            if not isinstance(row, Mapping):
                continue
            ident = str(row.get("identity") or "")
            if ident.startswith("asr:tool_observation:"):
                continue
            if row.get("kind") not in (None, "binary_function"):
                continue
            payload = row.get("payload")
            if not isinstance(payload, Mapping):
                continue
            if not (
                payload.get("producer") == PEELF_DISSECTION_PRODUCER
                or any(k in payload for k in ("stack_frame_bytes", "local_buffers", "has_stack_canary"))
            ):
                continue
            dedup = ident or f"{payload.get('function')}:{payload.get('va')}:{row.get('name')}"
            if dedup in seen_keys:
                continue
            seen_keys.add(dedup)
            matched.append(row)

    sink_path = str((sink or {}).get("path") or "").strip()
    if sink_path:
        try:
            resp = core_find(core, kind="binary_function", path=sink_path, indexes=("build_security",), limit=8)
        except (ValueError, LookupError, PermissionError, TypeError, OSError):
            resp = {}
        _accept(resp.get("results") or ())

    sink_name = str((sink or {}).get("name") or "").strip()
    sink_bare = sink_name.rsplit("::", 1)[-1] if sink_name else ""
    if not matched:
        candidate_names: list[str] = []
        for raw_name in (sink_name, sink_bare, *sorted(path_calls)):
            if not raw_name:
                continue
            if raw_name not in candidate_names:
                candidate_names.append(raw_name)
            bare = raw_name.rsplit("::", 1)[-1]
            if bare and bare not in candidate_names:
                candidate_names.append(bare)
        for target_name in candidate_names[:6]:
            try:
                resp = core_find(core, kind="binary_function", name=target_name, indexes=("build_security",), limit=4)
            except (ValueError, LookupError, PermissionError, TypeError, OSError):
                resp = {}
            _accept(resp.get("results") or ())
            if len(matched) >= _MAX_COMPILED_FUNCTIONS:
                break

    if not matched:
        return []

    call_set = set(path_calls) | {c.rsplit("::", 1)[-1] for c in path_calls}
    ranked: list[tuple[tuple[int, str, int, str, str], dict[str, Any]]] = []
    for item in matched:
        payload = item["payload"]
        formatted = _format_compiled_function(item, payload)
        fn = formatted["function"]
        fn_bare = fn.rsplit("::", 1)[-1]
        if sink_name and (fn == sink_name or fn_bare == sink_bare):
            prio = 0
        elif fn in call_set or fn_bare in call_set:
            prio = 1
        else:
            prio = 2
        sort_key = (
            prio,
            str(formatted.get("path") or ""),
            int(formatted.get("line") or 0),
            fn,
            str(formatted.get("ref") or ""),
        )
        ranked.append((sort_key, formatted))
    ranked.sort(key=lambda pair: pair[0])
    return [rec for _, rec in ranked[:_MAX_COMPILED_FUNCTIONS]]



def _format_lean_counterexample(
    lean_witness: Mapping[str, Any] | None,
    lean_result: Mapping[str, Any] | None,
) -> dict[str, Any] | None:
    if not isinstance(lean_witness, Mapping):
        return None
    if isinstance(lean_result, Mapping):
        verdict = str(lean_result.get("verdict") or "").strip()
        if verdict and verdict != "corroborated_by_counterexample":
            return None
    decl_raw = str(lean_witness.get("declaration_name") or (lean_result or {}).get("declaration_name") or "").strip()
    decl_name = redact_source_line(decl_raw, assignments=False).strip()[:128]
    expected_raw = str(lean_witness.get("expected_violation") or "").strip()
    expected_violation = " ".join(redact_source_line(expected_raw).split())[:400]
    raw_bindings = lean_witness.get("witness_bindings")
    bindings: list[dict[str, str]] = []
    if isinstance(raw_bindings, Sequence) and not isinstance(raw_bindings, (str, bytes, bytearray)):
        for item in raw_bindings[:_MAX_LEAN_WITNESS_BINDINGS]:
            if not isinstance(item, Mapping):
                continue
            param = redact_source_line(str(item.get("parameter") or "").strip(), assignments=False).strip()[:80]
            lval = redact_source_line(str(item.get("lean_value") or "").strip(), assignments=False).strip()[:200]
            csum = " ".join(redact_source_line(str(item.get("concrete_summary") or "").strip()).split())[:240]
            if param and (lval or csum):
                bindings.append({
                    "parameter": param,
                    "lean_value": lval,
                    "concrete_summary": csum,
                })
    if not decl_name and not expected_violation and not bindings:
        return None
    raw_modules = lean_witness.get("lean_modules") or (lean_result or {}).get("lean_modules") or ()
    modules: list[str] = []
    if isinstance(raw_modules, Sequence) and not isinstance(raw_modules, (str, bytes, bytearray)):
        for mod in raw_modules[:_MAX_LEAN_MODULES]:
            mtext = redact_source_line(str(mod or "").strip(), assignments=False).strip()[:128]
            if mtext:
                modules.append(mtext)
    proof_strength = str((lean_result or {}).get("proof_strength") or "COUNTEREXAMPLE_CHECKED").strip()[:64]
    entry: dict[str, Any] = {
        "verdict": "corroborated_by_counterexample",
        "proof_strength": proof_strength,
        "declaration_name": decl_name,
        "witness_bindings": bindings,
        "expected_violation": expected_violation,
    }
    if modules:
        entry["lean_modules"] = modules
    return entry


def _attach_lean_counterexample(
    document: dict[str, Any],
    lean_entry: Mapping[str, Any] | None,
    byte_limit: int,
) -> dict[str, Any]:
    if lean_entry is None:
        return document
    candidate_doc = {**document, "lean_counterexample": dict(lean_entry)}
    if len(canonical_json(candidate_doc)) <= byte_limit:
        return candidate_doc
    bindings = list(lean_entry.get("witness_bindings") or ())
    for count in range(len(bindings) - 1, -1, -1):
        trimmed_entry = {
            "verdict": lean_entry["verdict"],
            "proof_strength": lean_entry["proof_strength"],
            "declaration_name": lean_entry["declaration_name"],
            "witness_bindings": bindings[:count],
            "expected_violation": str(lean_entry.get("expected_violation") or "")[:200],
        }
        candidate_doc = {**document, "lean_counterexample": trimmed_entry}
        if len(canonical_json(candidate_doc)) <= byte_limit:
            return candidate_doc
    return document


def build_brief(candidate: PocCandidate, *, finding: Mapping[str, Any], package: Mapping[str, Any],
                view: Any, sink: Mapping[str, Any] | None, unit: BuildUnit | None, headers: Headers | None,
                settings: PocGenerationSettings, answer_example: Mapping[str, Any] | None = None,
                core: Any = None, lean_witness: Mapping[str, Any] | None = None,
                lean_result: Mapping[str, Any] | None = None) -> Brief:
    """Assemble the brief; ``gaps`` names everything the writer was not given."""
    unresolved: list[tuple[str, str]] = []
    labels = rows_by_label(view.document) if view is not None else {}
    identities = {row["ref"]: row for row in labels.values() if isinstance(row.get("ref"), str)}
    basis = candidate.poc_basis
    resolved: dict[str, Any] = {}
    core_path_calls: dict[str, list[str]] = {}
    symbol_cache: dict[str, str | None] = {}
    for identity in (*basis.entry, *basis.path):
        row = identities.get(identity)
        timed_out = False
        if row is None and core is not None and hasattr(core, "find"):
            found_item, timed_out = find_identity(core, identity)
            if found_item is not None:
                core_row, extra_calls = _core_row_and_calls(
                    identity, found_item, core=core, symbol_cache=symbol_cache
                )
                resolved[identity] = core_row
                core_path_calls[identity] = extra_calls
                continue
        if row is None:
            if timed_out:
                unresolved.append((identity, f"poc_basis identity {identity} timed out during bounded retrieval"))
            else:
                unresolved.append((identity, f"poc_basis identity {identity} does not resolve in the package view"))
            continue
        resolved[identity] = {key: value for key, value in row.items()
                              if key in {"label", "ref", "summary", "text", "path", "lines", "role", "tag"}}
        ref = str(row.get("ref") or identity)
        if identity in basis.path and ref.startswith(
            ("asr:dataflow_path:", "asr:sink_site:", "asr:entry_point:", "asr:call_site:", "asr:symbol:")
        ):
            if core is not None and hasattr(core, "find"):
                found_item, _ = find_identity(core, ref)
                if found_item is not None:
                    _, extra_calls = _core_row_and_calls(
                        ref, found_item, core=core, symbol_cache=symbol_cache
                    )
                    core_path_calls[identity] = extra_calls
            if identity not in core_path_calls and ref.startswith(("asr:sink_site:", "asr:entry_point:")):
                core_path_calls[identity] = []

    path_calls: set[str] = set()
    for identity in basis.path:
        row = resolved.get(identity)
        if row is not None:
            if identity in core_path_calls:
                path_calls.update(core_path_calls[identity])
            else:
                path_calls.update(_function_names(str(row.get("summary", ""))))
    sink_names = (str(sink["name"]),) if sink else ()
    context_gaps: list[str] = []
    if sink is None:
        context_gaps.append("the review package names no function that holds the sink")
    rows: list[dict[str, Any]] = []
    ranks: list[int] = []
    synth_hdr: str | None = None
    if unit is not None and headers is not None:
        call_targets = [*sink_names, *sorted(path_calls)]
        rows = declarations(unit, headers, call_targets, source_bytes=65536,
                            max_files=settings.brief.max_source_files, max_lines=settings.brief.declaration_lines)
        tu_rows, synth_hdr = tu_declarations(
            unit, rows, call_targets, headers=headers,
            allowed_std_headers=tuple(settings.policy.allowed_std_headers),
            source_bytes=65536, max_lines=settings.brief.declaration_lines,
        )
        rows = [*rows, *tu_rows]
        sink_calls = {name.rsplit("::", 1)[-1] for name in sink_names}
        ranks = [2 if sink_calls.isdisjoint(_WORD.findall(row["text"][0])) else 0 for row in rows]
        # The struct and class layouts the prototypes name (the sizes the trigger must exceed or fit).
        words = _type_words(rows)
        if words:
            seen = {(row["path"], row["lines"]) for row in rows}
            sink_words = _type_words(row for row, rank in zip(rows, ranks) if rank == 0)
            layouts = [row for row in declarations(
                unit, headers, sorted(words), source_bytes=65536, max_files=settings.brief.max_source_files,
                max_lines=settings.brief.declaration_lines, types_only=True)
                if (row["path"], row["lines"]) not in seen]
            rows += layouts
            ranks += [3 if sink_words.isdisjoint(_WORD.findall(row["text"][0])) else 1 for row in layouts]
        header_count = len(header_files(unit, headers))
        if header_count > settings.brief.max_source_files:
            context_gaps.append(f"declarations were searched in {settings.brief.max_source_files} of the "
                                f"{header_count} project headers on the include path (brief.max_source_files)")
    if not rows:
        context_gaps.append("no prototype of the sink function was found in the project headers on the include path")

    def assembled(shown: int, declared: int, extra: Mapping[str, Any]) -> tuple[dict[str, Any], list[str]]:
        room_gaps: list[str] = []
        path = _path_ends(basis.path, shown, room_gaps)
        given = {*basis.entry, *path}
        shown_rows = _declared(rows, ranks, declared, room_gaps)
        document: dict[str, Any] = {
            "schema": BRIEF_SCHEMA,
            "answer_schema": ANSWER_SCHEMA,
            "claim": {"label": finding.get("label"), "state": candidate.state,
                      "judge_verdict": candidate.judge_verdict, "title": finding.get("title"),
                      "lane": finding.get("lane"), "missing_predicates": list(finding.get("missing_predicates", ()))},
            "poc_basis": {**basis.record(), "path": path},
            "poc_basis_labels": {identity: row for identity, row in resolved.items() if identity in given},
            "sink": dict(sink) if sink else None,
            "declarations": shown_rows,
            "build_facts": unit.command.facts() if unit is not None else None,
            "package_view": view.document if view is not None else None,
            "limits": limits(settings),
            "gaps": [*(gap for identity, gap in unresolved if identity in given), *room_gaps, *context_gaps],
            **extra,
        }
        if answer_example is not None:
            document["answer_shape"] = dict(answer_example)
        return document, room_gaps

    compiled_facts = _compiled_binary_facts(core, sink=sink, path_calls=path_calls)
    lean_entry = _format_lean_counterexample(lean_witness, lean_result)
    fact_gaps: list[str] = []

    def facts(document: dict[str, Any]) -> dict[str, Any]:
        if compiled_facts:
            for count in range(len(compiled_facts), 0, -1):
                candidate_doc = {**document, "compiled_functions": compiled_facts[:count]}
                if len(canonical_json(candidate_doc)) <= settings.brief.max_brief_bytes:
                    document = candidate_doc
                    break
            else:
                first = compiled_facts[0]
                compact_entry: dict[str, Any] = {"function": first["function"], "summary": first["summary"]}
                if first.get("ref"):
                    compact_entry["ref"] = first["ref"]
                candidate_doc = {**document, "compiled_functions": [compact_entry]}
                if len(canonical_json(candidate_doc)) <= settings.brief.max_brief_bytes:
                    document = candidate_doc
            given_facts = len(document.get("compiled_functions", ()))
            if given_facts < len(compiled_facts):
                fact_gaps.append(f"the brief shows {given_facts} of the {len(compiled_facts)} compiled functions; "
                                 "the others do not fit brief.max_brief_bytes")
        document = _attach_lean_counterexample(document, lean_entry, settings.brief.max_brief_bytes)
        if lean_entry is not None and "lean_counterexample" not in document:
            fact_gaps.append("the Lean counterexample does not fit brief.max_brief_bytes")
        return {key: document[key] for key in ("compiled_functions", "lean_counterexample") if key in document}

    document, room_gaps = _fit_brief(assembled, facts, places=len(basis.path), own_rows=sum(rank < 2 for rank in ranks),
                                     rows=len(rows), byte_limit=settings.brief.max_brief_bytes)
    # What was left out comes first: the published candidate names only the first few of these gaps.
    return Brief(document, {"triggers": [dict(row) for row in basis.trigger], "path_calls": sorted(path_calls)},
                 sink_names, (*room_gaps, *fact_gaps, *(gap for _, gap in unresolved), *context_gaps),
                 synthesized_header=synth_hdr)


def limits(settings: PocGenerationSettings) -> dict[str, Any]:
    """The closed limits the deterministic validators enforce, stated as data (not as instructions)."""
    bounds = settings.bounds
    return {"function_name": "poc_<lowercase words>", "max_function_lines": bounds.max_function_lines,
            "max_file_bytes": bounds.max_file_bytes, "max_includes": bounds.max_includes,
            "max_loop_iterations": bounds.max_loop_iterations, "max_array_elements": bounds.max_array_elements,
            "max_string_literal_bytes": bounds.max_string_literal_bytes,
            "allowed_standard_headers": sorted(settings.policy.allowed_std_headers),
            "allowed_standard_calls": sorted(settings.policy.call_allowlist),
            "allowed_types": sorted(settings.policy.type_allowlist),
            "project_calls": ("the sink and the functions of the brief's call path"
                              if settings.policy.project_calls == "sink_and_path" else "any project function")}


def build_non_native_brief(candidate: PocCandidate, *, finding: Mapping[str, Any], package: Mapping[str, Any],
                           view: Any, sink: Mapping[str, Any] | None, ws_file: Any,
                           settings: PocGenerationSettings, core: Any = None,
                           lean_witness: Mapping[str, Any] | None = None,
                           lean_result: Mapping[str, Any] | None = None) -> Brief:
    """Assemble a language-aware PoC brief for Python, Java, JS, Go, Rust, C#, Ruby, or PHP."""
    from .buildctx import workspace_bytes
    labels = rows_by_label(view.document) if view is not None else {}
    identities = {row["ref"]: row for row in labels.values() if isinstance(row.get("ref"), str)}
    basis = candidate.poc_basis
    resolved: dict[str, Any] = {}
    core_path_calls: dict[str, list[str]] = {}
    symbol_cache: dict[str, str | None] = {}
    for identity in (*basis.entry, *basis.path):
        row = identities.get(identity)
        if row is None and core is not None and hasattr(core, "find"):
            found_item, _ = find_identity(core, identity)
            if found_item is not None:
                core_row, extra_calls = _core_row_and_calls(identity, found_item, core=core, symbol_cache=symbol_cache)
                resolved[identity] = core_row
                core_path_calls[identity] = extra_calls
                continue
        if row is not None:
            resolved[identity] = {k: v for k, v in row.items()
                                  if k in {"label", "ref", "summary", "text", "path", "lines", "role", "tag"}}
    path_calls = {call for calls in core_path_calls.values() for call in calls}
    sink_names = (str(sink["name"]),) if sink else ()
    decl_rows: list[dict[str, Any]] = []
    data = workspace_bytes(ws_file.workspace, ws_file.workspace_manifest, ws_file.path, byte_limit=65536)
    if data is not None:
        lines = decode_source_lossy(data).splitlines()
        sink_line = int((sink or {}).get("line") or 1)
        start = max(1, sink_line - 30)
        end = min(len(lines), sink_line + 50)
        decl_rows.append({
            "path": ws_file.path,
            "lines": f"{start}-{end}",
            "text": [f"{ln}| {lines[ln - 1][:200]}" for ln in range(start, end + 1)],
        })
    lang = str(ws_file.language)
    language_limits = {
        **limits(settings),
        "target_language": lang,
        "language_instructions": (
            f"Write BOTH unit-test fixtures in {lang} (`def poc_<case>():` and `def poc_<control>():` for python) "
            f"with at least one `assert` statement contrasting the vulnerable behavior vs the negative control, "
            f"referencing `{sink_names[0].rsplit('.', 1)[-1] if sink_names else ''}`, and listing module imports "
            f"(such as `{ws_file.path.removesuffix('.py').replace('/', '.')}`) in `test_function.includes`. "
            f"Zero subprocess, socket, network, or destructive filesystem calls."
        ),
    }

    def assembled(shown: int, _declared_rows: int, extra: Mapping[str, Any]) -> tuple[dict[str, Any], list[str]]:
        gaps: list[str] = []
        path = _path_ends(basis.path, shown, gaps)
        given = {*basis.entry, *path}
        document: dict[str, Any] = {
            "schema": BRIEF_SCHEMA,
            "answer_schema": ANSWER_SCHEMA,
            "claim": {"label": finding.get("label"), "state": candidate.state, "judge_verdict": candidate.judge_verdict,
                      "title": finding.get("title"), "lane": finding.get("lane"),
                      "missing_predicates": list(finding.get("missing_predicates", ()))},
            "poc_basis": {**basis.record(), "path": path},
            "poc_basis_labels": {identity: row for identity, row in resolved.items() if identity in given},
            "sink": dict(sink) if sink else None,
            "declarations": decl_rows,
            "build_facts": {"language": lang, "source": ws_file.path, "compiler": f"{lang}-static-ast"},
            "package_view": view.document if view is not None else None,
            "limits": language_limits,
            "gaps": list(gaps),
            **extra,
        }
        return document, gaps

    lean_entry = _format_lean_counterexample(lean_witness, lean_result)
    fact_gaps: list[str] = []

    def facts(document: dict[str, Any]) -> dict[str, Any]:
        document = _attach_lean_counterexample(document, lean_entry, settings.brief.max_brief_bytes)
        if lean_entry is not None and "lean_counterexample" not in document:
            fact_gaps.append("the Lean counterexample does not fit brief.max_brief_bytes")
        return {key: document[key] for key in ("lean_counterexample",) if key in document}

    document, gaps = _fit_brief(assembled, facts, places=len(basis.path), own_rows=0, rows=0,
                                byte_limit=settings.brief.max_brief_bytes)
    return Brief(document, {"triggers": [dict(r) for r in basis.trigger], "path_calls": sorted(path_calls)},
                 sink_names, (*gaps, *fact_gaps))


__all__ = ["ANSWER_SCHEMA", "BRIEF_SCHEMA", "Brief", "PEELF_DISSECTION_PRODUCER", "build_brief", "build_non_native_brief", "limits", "rows_by_label"]
