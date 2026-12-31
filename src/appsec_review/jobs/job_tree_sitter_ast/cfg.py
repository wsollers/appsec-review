"""Universal deterministic intra-procedural Tree-sitter CFG and branch guard polarity synthesizer (T-168).

Operates in pure Python over extracted Tree-sitter CST node arrays (``ordinal_path`` + byte/point spans)
or nested/summarized syntax trees across all 9 target language families:
C/C++ (``c``, ``cpp``), Java (``java``), JavaScript/TypeScript (``javascript``, ``typescript``, ``tsx``),
Python (``python``), Ruby (``ruby``), Go (``go``), C# (``csharp``), Rust (``rust``), and PHP (``php``).
"""

from __future__ import annotations

from collections.abc import Iterator, Mapping, Sequence
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field
import hashlib
import json
import os
from pathlib import Path
import re
import tempfile
from typing import Any

from appsec_review.storage import atomic_json, file_sha256
from appsec_review.storage.atomic import timed_fsync

CFG_SCHEMA = "appsec-review/tree-sitter-cfg/1"
CFG_BUILDER_IDENTITY = "appsec-review/tree-sitter-cfg-builder/2"

EDGE_KINDS = (
    "entry",
    "true_branch",
    "false_branch",
    "unconditional",
    "loop_back",
    "break_edge",
    "continue_edge",
    "return_exit",
    "exception_edge",
    "fallthrough",
)

GUARD_POLARITIES = (
    "null_check",
    "bounds_check",
    "auth_or_role_check",
    "error_return_guard",
    "sanitization_guard",
    "general_condition",
)

LANGUAGE_GRAMMAR_ALIASES: dict[str, str] = {
    "c": "c",
    "cpp": "cpp",
    "c++": "cpp",
    "c/c++": "cpp",
    "java": "java",
    "javascript": "javascript",
    "js": "javascript",
    "typescript": "typescript",
    "ts": "typescript",
    "tsx": "tsx",
    "python": "python",
    "py": "python",
    "ruby": "ruby",
    "rb": "ruby",
    "go": "go",
    "golang": "go",
    "csharp": "csharp",
    "c#": "csharp",
    "cs": "csharp",
    "rust": "rust",
    "rs": "rust",
    "php": "php",
    "kotlin": "kotlin",
}

CANONICAL_CFG_LANGUAGE: dict[str, str] = {
    "c": "cpp",
    "cpp": "cpp",
    "java": "java",
    "javascript": "javascript",
    "typescript": "typescript",
    "tsx": "typescript",
    "python": "python",
    "ruby": "ruby",
    "go": "go",
    "csharp": "csharp",
    "rust": "rust",
    "php": "php",
    "kotlin": "kotlin",
}

FUNCTION_NODE_TYPES: dict[str, frozenset[str]] = {
    "c": frozenset({"function_definition"}),
    "cpp": frozenset({"function_definition", "lambda_expression"}),
    "java": frozenset({"method_declaration", "constructor_declaration", "compact_constructor_declaration"}),
    "javascript": frozenset({
        "function_declaration", "function_expression", "arrow_function",
        "method_definition", "generator_function_declaration",
    }),
    "typescript": frozenset({
        "function_declaration", "function_expression", "arrow_function",
        "method_definition", "generator_function_declaration",
    }),
    "tsx": frozenset({
        "function_declaration", "function_expression", "arrow_function",
        "method_definition", "generator_function_declaration",
    }),
    "python": frozenset({"function_definition", "async_function_definition"}),
    "ruby": frozenset({"method", "singleton_method"}),
    "go": frozenset({"function_declaration", "method_declaration", "func_literal"}),
    "csharp": frozenset({"method_declaration", "constructor_declaration", "local_function_statement"}),
    "rust": frozenset({"function_item", "closure_expression"}),
    "php": frozenset({"function_definition", "method_declaration", "anonymous_function", "arrow_function"}),
    "kotlin": frozenset({"function_declaration"}),
}

CALL_NODE_TYPES: frozenset[str] = frozenset({
    "call_expression", "new_expression", "invocation_expression", "object_creation_expression",
    "method_invocation", "call", "function_call_expression", "member_call_expression",
    "scoped_call_expression", "macro_invocation",
})

IDENTIFIER_TYPES: frozenset[str] = frozenset({
    "identifier", "simple_identifier", "field_identifier", "property_identifier",
    "variable_name", "name", "shorthand_property_identifier",
})

C_DECLARATOR_TYPES: frozenset[str] = frozenset({
    "array_declarator", "attributed_declarator", "function_declarator", "parenthesized_declarator",
    "pointer_declarator", "pointer_type_declarator", "reference_declarator", "variadic_declarator",
})
C_DECLARED_NAME_TYPES: frozenset[str] = frozenset({
    "destructor_name", "field_identifier", "identifier", "operator_cast", "operator_name",
    "qualified_identifier", "template_function", "template_method",
})
C_PARAMETER_TYPES: frozenset[str] = frozenset({
    "optional_parameter_declaration", "parameter_declaration", "variadic_parameter_declaration",
})
# Microsoft source annotations are macros the grammar reads as the parameter's type.
_C_SOURCE_ANNOTATION_RE = re.compile(
    r"_(?:In|Out|Inout|Outptr|COM_Outptr|Reserved|Frees_ptr|Pre|Post|Ret|Printf_format_string)[A-Za-z_]*_"
    r"|__(?:in|out|inout|deref)[a-z_]*|IN|OUT"
)

PARAMETER_NAME_TYPES: frozenset[str] = frozenset({
    "identifier", "simple_identifier", "variable_name", "shorthand_field_identifier",
    "shorthand_property_identifier_pattern",
})
PARAMETER_LIST_FIELDS: frozenset[str] = frozenset({
    "parameters", "formal_parameters", "parameter_list", "parameter", "receiver",
})
PARAMETER_DETAIL_FIELDS: frozenset[str] = frozenset({
    "decorator", "default_value", "key", "right", "type", "value",
})
PARAMETER_DETAIL_TYPES: frozenset[str] = frozenset({
    "annotation", "attribute", "attribute_list", "decorator", "function_type", "modifiers",
    "parameter_modifiers", "type_annotation",
})

BLOCK_WRAPPER_TYPES: frozenset[str] = frozenset({
    "compound_statement", "block", "statement_block", "body_statement", "declaration_list",
    "do_block", "block_body", "then", "else", "else_clause", "consequence", "alternative",
    "switch_body", "switch_block", "match_block", "enum_body", "program", "module",
    "translation_unit", "source_file", "compilation_unit", "statement_list",
    "constructor_body", "function_body", "statements", "control_structure_body",
    "unsafe_block", "let_else_block",
})

IF_TYPES: frozenset[str] = frozenset({
    "if_statement", "if_expression", "if", "unless", "elif_clause", "elsif", "else_if_clause",
    "conditional_expression", "ternary_expression",
})

SWITCH_TYPES: frozenset[str] = frozenset({
    "switch_statement", "switch_expression", "expression_switch_statement",
    "type_switch_statement", "match_statement", "match_expression", "case",
    "when_expression",
})

CASE_CLAUSE_TYPES: frozenset[str] = frozenset({
    "case_statement", "switch_section", "switch_block_statement_group", "switch_rule",
    "switch_case", "switch_default", "expression_case", "default_case", "type_case",
    "case_clause", "match_arm", "conditional_arm", "when", "when_entry",
})

LOOP_TYPES: frozenset[str] = frozenset({
    "while_statement", "while_expression", "while", "until", "do_statement", "do_while_statement",
    "for_statement", "for_in_statement", "for_range_loop", "enhanced_for_statement",
    "foreach_statement", "for_expression", "loop_expression", "for",
})

RETURN_TYPES: frozenset[str] = frozenset({"return_statement", "return_expression", "return"})
BREAK_TYPES: frozenset[str] = frozenset({"break_statement", "break_expression", "break"})
CONTINUE_TYPES: frozenset[str] = frozenset({"continue_statement", "continue_expression", "next"})
THROW_TYPES: frozenset[str] = frozenset({"throw_statement", "throw_expression", "raise_statement"})
TRY_TYPES: frozenset[str] = frozenset({"try_statement", "try_with_resources_statement", "begin"})
CATCH_TYPES: frozenset[str] = frozenset({"catch_clause", "except_clause", "except_group_clause", "rescue", "catch_block"})
FINALLY_TYPES: frozenset[str] = frozenset({"finally_clause", "finally_block", "ensure"})
TRY_ELSE_TYPES: frozenset[str] = frozenset({"else_clause", "else"})
SCOPED_BLOCK_TYPES: frozenset[str] = frozenset({
    "with_statement", "async_with_statement", "synchronized_statement",
    "using_statement", "lock_statement", "checked_statement", "unchecked_statement",
    "unsafe_statement", "fixed_statement",
})
FALLTHROUGH_STMT_TYPES: frozenset[str] = frozenset({"fallthrough_statement"})

ASSIGNMENT_TYPES: frozenset[str] = frozenset({
    "assignment_expression", "assignment", "augmented_assignment", "augmented_assignment_expression",
    "variable_declarator", "init_declarator", "short_var_declaration", "var_spec",
    "let_declaration", "local_variable_declaration", "property_declaration", "for_expression",
    "parameter", "formal_parameter", "required_parameter", "optional_parameter", "simple_parameter",
})

STATEMENT_IGNORE_TYPES: frozenset[str] = frozenset({
    "comment", "line_comment", "block_comment", "{", "}", "(", ")", ";", ":", ",",
    "modifiers", "annotation", "marker_annotation", "attribute_list",
    "attribute_item", "inner_attribute_item", "loop_label",
})

MAX_STATEMENT_TEXT_CHARS = 240
MAX_GUARD_EXPR_CHARS = 240
MAX_CFG_NODES_PER_FUNCTION = 8192
MAX_CFG_FUNCTIONS_PER_FILE = 4000
MAX_CFG_BLOCKS_PER_FUNCTION = 8192
MAX_CFG_EDGES_PER_FUNCTION = 32768

_ACTIVE_CFG_LIMITS: ContextVar[tuple[int | None, int | None, int | None]] = ContextVar(
    "_ACTIVE_CFG_LIMITS", default=(None, None, None)
)


@contextmanager
def cfg_limits_context(
    *,
    max_functions_per_file: int | None = None,
    max_blocks_per_function: int | None = None,
    max_edges_per_function: int | None = None,
) -> Iterator[None]:
    token = _ACTIVE_CFG_LIMITS.set(
        (max_functions_per_file, max_blocks_per_function, max_edges_per_function)
    )
    try:
        yield
    finally:
        _ACTIVE_CFG_LIMITS.reset(token)


def active_cfg_limits() -> tuple[int | None, int | None, int | None]:
    return _ACTIVE_CFG_LIMITS.get()


def cfg_builder_identity() -> dict[str, str | int]:
    ctx_fns, ctx_blocks, ctx_edges = _ACTIVE_CFG_LIMITS.get()
    identity: dict[str, str | int] = {
        "algorithm": CFG_BUILDER_IDENTITY,
        "max_nodes_per_function": ctx_blocks if ctx_blocks is not None else MAX_CFG_NODES_PER_FUNCTION,
    }
    if ctx_fns is not None and ctx_fns != MAX_CFG_FUNCTIONS_PER_FILE:
        identity["max_functions_per_file"] = ctx_fns
    if ctx_edges is not None and ctx_edges != MAX_CFG_EDGES_PER_FUNCTION:
        identity["max_edges_per_function"] = ctx_edges
    return identity


class _CfgLimitReached(Exception):
    pass


class _CfgEdgeLimitReached(Exception):
    pass


@dataclass
class _Transfer:
    source: str
    kind: str
    target: str | list[str]
    finally_depth: int


_AUTH_RE = re.compile(
    r"\b("
    r"is_authenticated|isauthenticated|authenticated|is_authorized|isauthorized|"
    r"has_role|hasrole|isinrole|is_in_role|check_role|checkrole|require_role|require_auth|has_authority|hasauthority|has_permission|haspermission|"
    r"check_permission|checkpermission|can_access|canaccess|authorize|check_auth|checkauth|"
    r"is_admin|isadmin|verify_token|verifytoken|validate_token|validatetoken|"
    r"verify_jwt|verifyjwt|check_csrf|verify_csrf|csrf_valid|session_valid|"
    r"securitycontext|claimsprincipal|user\.is_staff|user\.is_superuser|"
    r"req\.user|ctx\.user|current_user|\.role\b|roles\b|permissions\b"
    r")",
    re.IGNORECASE,
)

_SANITIZE_RE = re.compile(
    r"\b("
    r"sanitize|sanitise|escape|html_escape|htmlescape|htmlspecialchars|htmlentities|addslashes|escapeshellarg|escapeshellcmd|real_escape_string|pg_escape_string|dompurify|encode_for_html|shell_escape|sql_escape|"
    r"is_valid|isvalid|validate|validator|allowlist|whitelist|allowed_|safe_|"
    r"fullmatch|pattern\.matches|regexp\.match|preg_match|ctype_alnum|ctype_digit|"
    r"filter_var|filepath\.clean|path\.normalize|startswith|starts_with|hasprefix|has_prefix|"
    r"isinstance|number\.isinteger|number\.issafeinteger|tryparse|int\.tryparse"
    r")",
    re.IGNORECASE,
)

_ERROR_GUARD_RE = re.compile(
    r"("
    r"\berr\s*(!=|==)\s*nil\b|\berror\s*(!=|==)\s*nil\b|"
    r"\.is_err\s*\(|\.is_ok\s*\(|"
    r"\blet\s+(?:ok|err)\s*[\(\{]|"
    r"\bFAILED\s*\(|\bSUCCEEDED\s*\(|"
    r"\b(rc|ret|rv|status|err|errno|hr|res)\s*(!=\s*0|<\s*0|>=\s*0|==\s*0|!=\s*ok\b)|"
    r"!\s*ok\b"
    r")",
    re.IGNORECASE,
)

_NULL_CHECK_RE = re.compile(
    r"("
    r"(!=|==|===|!==)\s*(null|nullptr|nil|none|undefined|intptr\.zero)\b|"
    r"\b(null|nullptr|nil|none|undefined)\s*(!=|==|===|!==)|"
    r"\bis\s+not\s+none\b|\bis\s+none\b|\bis\s+not\s+null\b|\bis\s+null\b|"
    r"\.nil\?|\.is_none\s*\(|\.is_some\s*\(|\.ispresent\s*\(|\.isempty\s*\(|"
    r"\bisset\s*\(|\bempty\s*\(|"
    r"\bsome\s*\(|\bnone\b"
    r")",
    re.IGNORECASE,
)

_BOUNDS_OP_RE = re.compile(
    r"(<=|>=|<|>|\b(len|length|size|sizeof|count|cap|capacity|max|min|limit|bound|offset|index|idx)\b)",
    re.IGNORECASE,
)

_ROUTE_HINT_RE = re.compile(
    r"(@(?:app|router|bp|blueprint)\.(?:route|get|post|put|delete|patch)\b|"
    r"@(?:GetMapping|PostMapping|PutMapping|DeleteMapping|PatchMapping|RequestMapping)\b|"
    r"\[(?:HttpGet|HttpPost|HttpPut|HttpDelete|HttpPatch|Route)\b|"
    r"#\[(?:get|post|put|delete|patch|route)\b|"
    r"\b(?:http\.HandleFunc|mux\.Handle|r\.(?:GET|POST|PUT|DELETE|PATCH)|"
    r"app\.(?:get|post|put|delete|patch|use)|router\.(?:get|post|put|delete|patch)|"
    r"Route::(?:get|post|put|delete|patch|any))\b)",
    re.IGNORECASE,
)

_IDENT_TOKEN_RE = re.compile(r"\b[A-Za-z_$][A-Za-z0-9_$]*\b")
_STOP_IDENTIFIERS = frozenset({
    "if", "else", "elif", "elsif", "unless", "while", "for", "in", "return", "true", "false",
    "null", "nullptr", "nil", "None", "none", "undefined", "and", "or", "not", "is", "new",
    "sizeof", "isset", "empty", "Some", "Ok", "Err", "let", "var", "const", "mut",
})


def normalize_grammar_name(language_or_grammar: str) -> str:
    key = str(language_or_grammar or "").strip().lower()
    return LANGUAGE_GRAMMAR_ALIASES.get(key, key)


def classify_guard_polarity(
    condition_text: str,
    *,
    early_exit: bool = False,
    language: str = "",
) -> tuple[str, str, list[str]]:
    """Classify a branch guard condition into one of the 6 canonical polarities."""
    cleaned = " ".join((condition_text or "").strip().split())
    if len(cleaned) > MAX_GUARD_EXPR_CHARS:
        cleaned = cleaned[:MAX_GUARD_EXPR_CHARS]
    identifiers = sorted({
        tok for tok in _IDENT_TOKEN_RE.findall(cleaned)
        if tok not in _STOP_IDENTIFIERS and tok.lower() not in _STOP_IDENTIFIERS
    })[:16]
    if not cleaned:
        return ("error_return_guard" if early_exit else "general_condition"), "", identifiers

    if _AUTH_RE.search(cleaned):
        return "auth_or_role_check", cleaned, identifiers
    if _SANITIZE_RE.search(cleaned):
        return "sanitization_guard", cleaned, identifiers
    if _ERROR_GUARD_RE.search(cleaned):
        return "error_return_guard", cleaned, identifiers
    if _NULL_CHECK_RE.search(cleaned):
        return "null_check", cleaned, identifiers
    if re.fullmatch(r"!\s*[A-Za-z_$][A-Za-z0-9_$.*->]*", cleaned):
        ident_lower = identifiers[0].lower() if identifiers else ""
        if ident_lower in {"err", "error", "ok", "valid", "success"} or (early_exit and ident_lower in {"res", "ret", "status"}):
            return "error_return_guard", cleaned, identifiers
        return "null_check", cleaned, identifiers
    if _BOUNDS_OP_RE.search(cleaned) and any(op in cleaned for op in ("<", ">", "<=", ">=")):
        return "bounds_check", cleaned, identifiers
    if early_exit and any(tok.lower() in {"err", "error", "fail", "failed", "invalid", "bad"} for tok in identifiers):
        return "error_return_guard", cleaned, identifiers
    return "general_condition", cleaned, identifiers


def flatten_syntax_tree(
    tree_or_nodes: Any,
    source_bytes: bytes | str | None = None,
) -> tuple[list[dict[str, Any]], bytes]:
    """Normalize either a flat CST node sequence or a nested AST dict/Node into flat ordinal nodes + bytes."""
    if isinstance(source_bytes, str):
        raw_bytes = source_bytes.encode("utf-8")
    elif isinstance(source_bytes, (bytes, bytearray)):
        raw_bytes = bytes(source_bytes)
    else:
        raw_bytes = b""

    if isinstance(tree_or_nodes, Sequence) and not isinstance(tree_or_nodes, (bytes, bytearray, str)):
        items = list(tree_or_nodes)
        if not items:
            return [], raw_bytes
        if isinstance(items[0], Mapping) and "ordinal_path" in items[0] and "children" not in items[0]:
            normalized = []
            for item in items:
                start_pt = list(item.get("start_point") or [max(0, int(item.get("start_line", 1)) - 1), 0])
                end_pt = list(item.get("end_point") or [max(0, int(item.get("end_line", start_pt[0] + 1)) - 1), 0])
                normalized.append({
                    "ordinal_path": [int(x) for x in item["ordinal_path"]],
                    "field": item.get("field"),
                    "type": str(item["type"]),
                    "named": bool(item.get("named", True)),
                    "missing": bool(item.get("missing", False)),
                    "start_byte": int(item.get("start_byte", 0)),
                    "end_byte": int(item.get("end_byte", 0)),
                    "start_point": start_pt,
                    "end_point": end_pt,
                    "text": item.get("text"),
                })
            return normalized, raw_bytes

    root_obj = getattr(tree_or_nodes, "root_node", tree_or_nodes)
    chunks: list[bytes] = []
    synthesized_offsets = len(raw_bytes) == 0
    cursor_byte = 0
    flat: list[dict[str, Any]] = []

    def visit(node: Any, ordinal: tuple[int, ...], field_name: str | None, line_hint: int) -> tuple[int, int, int, int]:
        nonlocal cursor_byte
        if isinstance(node, Mapping):
            ntype = str(node.get("type", "unknown"))
            field_val = node.get("field", field_name)
            named = bool(node.get("named", True))
            missing = bool(node.get("missing", False))
            children = list(node.get("children") or ())
            node_text = node.get("text")
            sb = node.get("start_byte")
            eb = node.get("end_byte")
            sl = int(node.get("start_line", line_hint))
            el = int(node.get("end_line", sl))
        else:
            ntype = str(getattr(node, "type", "unknown"))
            field_val = field_name
            named = bool(getattr(node, "is_named", True))
            missing = bool(getattr(node, "is_missing", False))
            raw_children = list(getattr(node, "children", ()) or ())
            children = []
            for idx, ch in enumerate(raw_children):
                ch_field = node.field_name_for_child(idx) if hasattr(node, "field_name_for_child") else None
                children.append((ch, ch_field))
            node_text = None
            sb = getattr(node, "start_byte", None)
            eb = getattr(node, "end_byte", None)
            sp = getattr(node, "start_point", (line_hint - 1, 0))
            ep = getattr(node, "end_point", sp)
            sl, el = int(sp[0]) + 1, int(ep[0]) + 1

        idx_pos = len(flat)
        flat.append({})
        child_starts: list[int] = []
        child_ends: list[int] = []
        cur_line = sl
        for c_idx, child_entry in enumerate(children):
            if isinstance(child_entry, tuple) and len(child_entry) == 2 and not isinstance(child_entry[0], (int, str)):
                ch_node, ch_field = child_entry
            else:
                ch_node, ch_field = child_entry, (child_entry.get("field") if isinstance(child_entry, Mapping) else None)
            csb, ceb, csl, cel = visit(ch_node, (*ordinal, c_idx), ch_field, cur_line)
            child_starts.append(csb)
            child_ends.append(ceb)
            cur_line = max(cur_line, cel)

        if synthesized_offsets:
            if isinstance(node_text, str) and not children:
                encoded = node_text.encode("utf-8")
                start_b = cursor_byte
                chunks.append(encoded + b" ")
                cursor_byte += len(encoded) + 1
                end_b = start_b + len(encoded)
            elif child_starts:
                start_b = child_starts[0]
                end_b = child_ends[-1]
            else:
                encoded = (str(node_text) if node_text is not None else "").encode("utf-8")
                start_b = cursor_byte
                chunks.append(encoded + b" ")
                cursor_byte += len(encoded) + 1
                end_b = start_b + len(encoded)
        else:
            start_b = int(sb if sb is not None else (child_starts[0] if child_starts else 0))
            end_b = int(eb if eb is not None else (child_ends[-1] if child_ends else start_b))

        end_line_final = max(el, cur_line)
        flat[idx_pos] = {
            "ordinal_path": list(ordinal),
            "field": field_val,
            "type": ntype,
            "named": named,
            "missing": missing,
            "start_byte": start_b,
            "end_byte": end_b,
            "start_point": [max(0, sl - 1), 0],
            "end_point": [max(0, end_line_final - 1), 0],
            "text": node_text if isinstance(node_text, str) else None,
        }
        return start_b, end_b, sl, end_line_final

    visit(root_obj, (), None, 1)
    if synthesized_offsets:
        raw_bytes = b"".join(chunks)
    return flat, raw_bytes


@dataclass(frozen=True)
class GuardDominator:
    branch_node_id: str
    branch_ast_identity: str | None
    branch_arm: str
    guard_expression: str
    guard_polarity: str
    guarded_identifiers: tuple[str, ...]
    start_line: int
    end_line: int
    early_exit: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "branch_node_id": self.branch_node_id,
            "branch_ast_identity": self.branch_ast_identity,
            "branch_arm": self.branch_arm,
            "guard_expression": self.guard_expression,
            "guard_polarity": self.guard_polarity,
            "guarded_identifiers": list(self.guarded_identifiers),
            "start_line": self.start_line,
            "end_line": self.end_line,
            "early_exit": self.early_exit,
        }


@dataclass
class CfgNode:
    node_id: str
    function_id: str
    function_name: str
    kind: str
    ast_type: str
    language: str
    source_identity: str
    path: str
    file_sha256: str
    start_line: int
    end_line: int
    start_byte: int
    end_byte: int
    ordinal_path: tuple[int, ...] = ()
    ast_identity: str | None = None
    statement_text: str = ""
    guard_expression: str | None = None
    guard_polarity: str | None = None
    guarded_identifiers: tuple[str, ...] = ()
    early_exit: bool = False
    calls: tuple[str, ...] = ()
    defs: tuple[str, ...] = ()
    uses: tuple[str, ...] = ()
    guard_dominators: tuple[GuardDominator, ...] = ()

    def to_jsonl_record(self) -> dict[str, Any]:
        return {
            "schema": CFG_SCHEMA,
            "record_type": "cfg_node",
            "node_id": self.node_id,
            "ast_identity": self.ast_identity,
            "function_id": self.function_id,
            "function_name": self.function_name,
            "kind": self.kind,
            "ast_type": self.ast_type,
            "language": self.language,
            "source_identity": self.source_identity,
            "path": self.path,
            "file_sha256": self.file_sha256,
            "start_line": self.start_line,
            "end_line": self.end_line,
            "start_byte": self.start_byte,
            "end_byte": self.end_byte,
            "ordinal_path": list(self.ordinal_path),
            "statement_text": self.statement_text,
            "guard_expression": self.guard_expression,
            "guard_polarity": self.guard_polarity,
            "calls": list(self.calls),
            "defs": list(self.defs),
            "uses": list(self.uses),
            "guard_dominators": [g.to_dict() for g in self.guard_dominators],
        }


@dataclass(frozen=True)
class CfgEdge:
    edge_id: str
    function_id: str
    source_node_id: str
    target_node_id: str
    edge_kind: str
    language: str
    source_identity: str
    path: str
    guard_expression: str | None = None
    guard_polarity: str | None = None

    def to_jsonl_record(self) -> dict[str, Any]:
        return {
            "schema": CFG_SCHEMA,
            "record_type": "cfg_edge",
            "edge_id": self.edge_id,
            "function_id": self.function_id,
            "source_node_id": self.source_node_id,
            "target_node_id": self.target_node_id,
            "edge_kind": self.edge_kind,
            "language": self.language,
            "source_identity": self.source_identity,
            "path": self.path,
            "guard_expression": self.guard_expression,
            "guard_polarity": self.guard_polarity,
        }


@dataclass
class FunctionCfg:
    function_id: str
    ast_identity: str | None
    function_name: str
    qualified_name: str
    language: str
    grammar: str
    source_identity: str
    path: str
    file_sha256: str
    start_line: int
    end_line: int
    start_byte: int
    end_byte: int
    ordinal_path: tuple[int, ...]
    entry_node_id: str
    exit_node_id: str
    nodes: list[CfgNode]
    edges: list[CfgEdge]
    dominators: dict[str, tuple[str, ...]] = field(default_factory=dict)
    ordinal_to_node_id: dict[tuple[int, ...], str] = field(default_factory=dict)
    ordinal_guard_dominators: dict[tuple[int, ...], tuple[GuardDominator, ...]] = field(default_factory=dict)
    parameters: tuple[str, ...] = ()
    decorators: tuple[str, ...] = ()
    is_entrypoint_candidate: bool = False
    entrypoint_route: str | None = None
    truncated: bool = False
    unmodeled_constructs: tuple[str, ...] = ()
    gaps: tuple[str, ...] = ()

    @property
    def guard_count(self) -> int:
        return sum(1 for node in self.nodes if node.guard_polarity is not None)

    def release_ast_maps(self) -> None:
        """Drop transient AST-ordinal lookup tables once AST/CFG indexing finishes."""
        self.dominators.clear()
        self.ordinal_to_node_id.clear()
        self.ordinal_guard_dominators.clear()

    def to_summary(self) -> dict[str, Any]:
        return {
            "function_id": self.function_id,
            "ast_identity": self.ast_identity,
            "function_name": self.function_name,
            "qualified_name": self.qualified_name,
            "language": self.language,
            "source_identity": self.source_identity,
            "path": self.path,
            "file_sha256": self.file_sha256,
            "start_line": self.start_line,
            "end_line": self.end_line,
            "start_byte": self.start_byte,
            "end_byte": self.end_byte,
            "entry_node_id": self.entry_node_id,
            "exit_node_id": self.exit_node_id,
            "node_count": len(self.nodes),
            "edge_count": len(self.edges),
            "guard_count": self.guard_count,
            "parameters": list(self.parameters),
            "decorators": list(self.decorators),
            "is_entrypoint_candidate": self.is_entrypoint_candidate,
            "entrypoint_route": self.entrypoint_route,
            "coverage_status": "partial" if self.gaps else "complete",
            "truncated": self.truncated,
            "unmodeled_constructs": list(self.unmodeled_constructs),
            "gaps": list(self.gaps),
        }

    def to_entity_payload(self) -> dict[str, Any]:
        return {
            "schema": CFG_SCHEMA,
            **self.to_summary(),
            "nodes": [node.to_jsonl_record() for node in self.nodes],
            "edges": [edge.to_jsonl_record() for edge in self.edges],
        }


@dataclass
class FileCfgResult:
    path: str
    language: str
    grammar: str
    source_identity: str
    file_sha256: str
    functions: list[FunctionCfg]
    omitted_functions: int = 0

    @property
    def total_nodes(self) -> int:
        return sum(len(fn.nodes) for fn in self.functions)

    @property
    def total_edges(self) -> int:
        return sum(len(fn.edges) for fn in self.functions)

    @property
    def total_guards(self) -> int:
        return sum(fn.guard_count for fn in self.functions)


def compute_dominators(entry_id: str, node_ids: Sequence[str], edges: Sequence[CfgEdge]) -> dict[str, set[str]]:
    """Compute iterative dataflow dominators ``dom[n]`` from ``entry_id``."""
    all_nodes = list(dict.fromkeys(node_ids))
    preds: dict[str, list[str]] = {nid: [] for nid in all_nodes}
    succs: dict[str, list[str]] = {nid: [] for nid in all_nodes}
    for edge in edges:
        if edge.source_node_id in preds and edge.target_node_id in preds:
            preds[edge.target_node_id].append(edge.source_node_id)
            succs[edge.source_node_id].append(edge.target_node_id)

    reachable: list[str] = []
    seen: set[str] = set()
    stack = [entry_id]
    while stack:
        cur = stack.pop()
        if cur in seen or cur not in succs:
            continue
        seen.add(cur)
        reachable.append(cur)
        for nxt in reversed(succs[cur]):
            if nxt not in seen:
                stack.append(nxt)

    reach_set = set(reachable)
    dom: dict[str, set[str]] = {entry_id: {entry_id}}
    for nid in reachable:
        if nid != entry_id:
            dom[nid] = set(reach_set)

    changed = True
    while changed:
        changed = False
        for nid in reachable:
            if nid == entry_id:
                continue
            valid_preds = [p for p in preds[nid] if p in dom]
            if not valid_preds:
                new_dom = {nid}
            else:
                inter = set(dom[valid_preds[0]])
                for p in valid_preds[1:]:
                    inter &= dom[p]
                new_dom = {nid} | inter
            if new_dom != dom[nid]:
                dom[nid] = new_dom
                changed = True

    for nid in all_nodes:
        dom.setdefault(nid, {nid})
    return dom


def compute_guard_dominators(
    entry_id: str,
    exit_id: str,
    nodes: Sequence[CfgNode],
    edges: Sequence[CfgEdge],
    dominators: Mapping[str, set[str]],
) -> dict[str, tuple[GuardDominator, ...]]:
    """Compute ordered branch guards that strictly control-dominate each node."""
    by_id = {n.node_id: n for n in nodes}
    node_order = {n.node_id: idx for idx, n in enumerate(nodes)}
    forward_adj: dict[str, list[CfgEdge]] = {n.node_id: [] for n in nodes}
    for edge in edges:
        if edge.edge_kind == "loop_back":
            continue
        if edge.source_node_id in forward_adj:
            forward_adj[edge.source_node_id].append(edge)

    branch_arms: dict[str, list[CfgEdge]] = {}
    for node in nodes:
        if node.guard_polarity is None:
            continue
        arms = [
            e for e in forward_adj.get(node.node_id, ())
            if e.edge_kind in {"true_branch", "false_branch"}
        ]
        if arms:
            branch_arms[node.node_id] = arms

    arm_reach: dict[tuple[str, str], set[str]] = {}
    for b_id, arms in branch_arms.items():
        for arm in arms:
            key = (b_id, arm.edge_kind)
            visited = arm_reach.setdefault(key, set())
            queue = [arm.target_node_id]
            while queue:
                cur = queue.pop()
                if cur in visited or cur == b_id or cur == exit_id:
                    continue
                visited.add(cur)
                for nxt_edge in forward_adj.get(cur, ()):
                    if nxt_edge.target_node_id not in visited:
                        queue.append(nxt_edge.target_node_id)

    result: dict[str, tuple[GuardDominator, ...]] = {}
    for node in nodes:
        nid = node.node_id
        if nid in {entry_id, exit_id}:
            result[nid] = ()
            continue
        strict_doms = sorted(
            (d for d in dominators.get(nid, set()) if d != nid and d in branch_arms),
            key=lambda d: node_order.get(d, 0),
        )
        guards: list[GuardDominator] = []
        for b_id in strict_doms:
            b_node = by_id[b_id]
            reaching_arms = [
                arm_kind for arm_kind in ("true_branch", "false_branch")
                if nid in arm_reach.get((b_id, arm_kind), set())
            ]
            if len(reaching_arms) == 1:
                guards.append(
                    GuardDominator(
                        branch_node_id=b_id,
                        branch_ast_identity=b_node.ast_identity,
                        branch_arm=reaching_arms[0],
                        guard_expression=b_node.guard_expression or "",
                        guard_polarity=b_node.guard_polarity or "general_condition",
                        guarded_identifiers=b_node.guarded_identifiers,
                        start_line=b_node.start_line,
                        end_line=b_node.end_line,
                        early_exit=b_node.early_exit,
                    )
                )
        result[nid] = tuple(guards)
    return result


def synthesize_file_cfg(
    nodes_or_tree: Any,
    source_bytes: bytes | str | None = None,
    *,
    language: str,
    path: str = "<memory>",
    file_sha256: str = "0" * 64,
    source_identity: str = "asr:source_file:memory",
    ast_identities: Mapping[tuple[int, ...], str] | None = None,
    max_functions_per_file: int | None = None,
    max_blocks_per_function: int | None = None,
    max_edges_per_function: int | None = None,
) -> FileCfgResult:
    """Build deterministic intra-procedural CFGs and guard polarities for all functions in one file."""
    ctx_fns, ctx_blocks, ctx_edges = _ACTIVE_CFG_LIMITS.get()
    effective_max_functions = (
        max_functions_per_file
        if max_functions_per_file is not None
        else (ctx_fns if ctx_fns is not None else MAX_CFG_FUNCTIONS_PER_FILE)
    )
    effective_max_blocks = (
        max_blocks_per_function
        if max_blocks_per_function is not None
        else (ctx_blocks if ctx_blocks is not None else MAX_CFG_NODES_PER_FUNCTION)
    )
    effective_max_edges = (
        max_edges_per_function
        if max_edges_per_function is not None
        else (ctx_edges if ctx_edges is not None else MAX_CFG_EDGES_PER_FUNCTION)
    )
    grammar = normalize_grammar_name(language)
    canonical_lang = CANONICAL_CFG_LANGUAGE.get(grammar, grammar)
    flat_nodes, raw_bytes = flatten_syntax_tree(nodes_or_tree, source_bytes)
    if not flat_nodes:
        return FileCfgResult(path, canonical_lang, grammar, source_identity, file_sha256, [])

    by_ordinal: dict[tuple[int, ...], dict[str, Any]] = {
        tuple(int(v) for v in item["ordinal_path"]): item for item in flat_nodes
    }
    children: dict[tuple[int, ...], list[dict[str, Any]]] = {}
    for ordinal, item in sorted(by_ordinal.items()):
        if ordinal:
            children.setdefault(ordinal[:-1], []).append(item)

    ast_id_map = dict(ast_identities or {})

    def slice_text(node: Mapping[str, Any], max_chars: int = MAX_STATEMENT_TEXT_CHARS) -> str:
        explicit = node.get("text")
        if isinstance(explicit, str) and explicit.strip():
            txt = " ".join(explicit.strip().split())
            return txt[:max_chars]
        sb, eb = int(node.get("start_byte", 0)), int(node.get("end_byte", 0))
        if 0 <= sb <= eb <= len(raw_bytes) and eb > sb:
            txt = " ".join(raw_bytes[sb:eb].decode("utf-8", errors="replace").strip().split())
            return txt[:max_chars]
        return str(node.get("type", ""))[:max_chars]

    def subtree_ordinals(root_ord: tuple[int, ...], stop_functions: set[tuple[int, ...]]) -> list[tuple[int, ...]]:
        out: list[tuple[int, ...]] = []
        stack = [root_ord]
        while stack:
            cur = stack.pop()
            if cur != root_ord and cur in stop_functions:
                continue
            out.append(cur)
            for ch in reversed(children.get(cur, ())):
                stack.append(tuple(int(v) for v in ch["ordinal_path"]))
        return out

    fn_types = FUNCTION_NODE_TYPES.get(grammar, frozenset())
    fn_ordinals = sorted(
        ord_path for ord_path, item in by_ordinal.items()
        if str(item["type"]) in fn_types
    )
    fn_ordinal_set = set(fn_ordinals)
    omitted_functions = max(0, len(fn_ordinals) - effective_max_functions)
    fn_ordinals = fn_ordinals[:effective_max_functions]

    def ordinal_of(node: Mapping[str, Any]) -> tuple[int, ...]:
        return tuple(int(v) for v in node["ordinal_path"])

    def inner_c_declarator(node: Mapping[str, Any]) -> dict[str, Any] | None:
        """One step from a C/C++ declaration or declarator towards the name it declares."""
        ch_list = children.get(ordinal_of(node), ())
        kind = str(node["type"])
        field_name = "name" if kind == "qualified_identifier" else "declarator"
        inner = next((c for c in ch_list if c.get("field") == field_name), None)
        if inner is not None or kind not in C_DECLARATOR_TYPES:
            return inner
        # reference, parenthesized and variadic declarators carry no field on the inner declarator.
        accepted_types = C_DECLARATOR_TYPES | C_DECLARED_NAME_TYPES
        if kind == "pointer_type_declarator":
            accepted_types |= {"type_identifier"}
        return next((c for c in reversed(ch_list) if not c.get("field") and str(c["type"]) in accepted_types), None)

    def c_function_declarator(fn_node: Mapping[str, Any]) -> dict[str, Any] | None:
        """The declarator that declares the function itself.

        A function that returns a function pointer nests its own declarator in the returned type's, so
        the innermost one on the way to the name is the function's.
        """
        found = None
        step = inner_c_declarator(fn_node)
        while step is not None:
            if str(step["type"]) in {"function_declarator", "lambda_declarator", "abstract_function_declarator"}:
                found = step
            step = inner_c_declarator(step)
        return found

    def misplaced_c_parameter_name(node: Mapping[str, Any], following: Mapping[str, Any] | None) -> str | None:
        """The name in ``_In_ HANDLE name``: the parser reports it as an error after the parameter."""
        if following is None or str(following["type"]) != "ERROR":
            return None
        between = raw_bytes[int(node["end_byte"]):int(following["start_byte"])]
        parts = children.get(ordinal_of(following), ())
        if between.strip() or len(parts) != 1 or str(parts[0]["type"]) != "identifier":
            return None
        return slice_text(parts[0], 64)

    def c_parameter_names(fn_node: Mapping[str, Any]) -> tuple[str, ...]:
        """Named parameters in order. ``void``, ``...`` and unnamed parameters define nothing."""
        declarator = c_function_declarator(fn_node)
        if declarator is None:
            return ()
        param_list = next(
            (c for c in children.get(ordinal_of(declarator), ()) if c.get("field") == "parameters"), None,
        )
        if param_list is None:
            return ()
        names: list[str] = []
        entries = children.get(ordinal_of(param_list), ())
        for index, entry in enumerate(entries):
            param: Mapping[str, Any] | None = entry
            if str(entry["type"]) == "explicit_object_parameter_declaration":
                param = next(
                    (c for c in children.get(ordinal_of(entry), ()) if str(c["type"]) in C_PARAMETER_TYPES), None,
                )
            if param is None:
                continue
            name = ""
            if str(param["type"]) == "identifier":
                name = slice_text(param, 64)
            elif str(param["type"]) in C_PARAMETER_TYPES:
                leaf = None
                step = inner_c_declarator(param)
                while step is not None:
                    leaf = step
                    step = inner_c_declarator(step)
                if leaf is not None and str(leaf["type"]) in {"identifier", "type_identifier"}:
                    name = slice_text(leaf, 64)
                declared_type = next(
                    (c for c in children.get(ordinal_of(param), ()) if c.get("field") == "type"), None,
                )
                if not name or (
                    declared_type is not None and _C_SOURCE_ANNOTATION_RE.fullmatch(slice_text(declared_type, 64))
                ):
                    following = entries[index + 1] if index + 1 < len(entries) else None
                    name = misplaced_c_parameter_name(param, following) or name
            if name and name not in names:
                names.append(name)
        return tuple(names)

    def parameter_names(fn_ord: tuple[int, ...]) -> tuple[str, ...]:
        """Named parameters in order, without their types, default values, annotations or named results."""
        if grammar in {"c", "cpp"}:
            return c_parameter_names(by_ordinal[fn_ord])
        names: list[str] = []
        pending = [
            ch for ch in children.get(fn_ord, ())
            if ch.get("field") in PARAMETER_LIST_FIELDS
            or (not ch.get("field") and "parameter" in str(ch["type"]) and "type_parameter" not in str(ch["type"]))
        ]
        roots = {ordinal_of(ch) for ch in pending}
        pending.reverse()
        while pending:
            node = pending.pop()
            if str(node["type"]) in PARAMETER_NAME_TYPES:
                name = slice_text(node, 64)
                if name and name not in names:
                    names.append(name)
                continue
            node_ord = ordinal_of(node)
            parts = children.get(node_ord, ())
            if str(node["type"]) == "pair_pattern":
                parts = [c for c in parts if c.get("field") == "value"]
            elif str(node["type"]) == "function_value_parameters":
                parts = [c for c in parts if str(c["type"]) == "parameter"]
            elif node_ord not in roots:
                for field_name in ("pattern", "name", "left"):
                    declared = [c for c in parts if c.get("field") == field_name]
                    if declared:
                        parts = declared
                        break
                else:
                    parts = [c for c in parts if c.get("field") not in PARAMETER_DETAIL_FIELDS]
            else:
                parts = [c for c in parts if c.get("field") not in PARAMETER_DETAIL_FIELDS]
            pending.extend(
                c for c in reversed(parts)
                if ordinal_of(c) not in fn_ordinal_set and str(c["type"]) not in PARAMETER_DETAIL_TYPES
            )
        return tuple(names)

    def extract_function_name_and_meta(
        fn_ord: tuple[int, ...],
    ) -> tuple[str, str, tuple[str, ...], tuple[str, ...], bool, str | None]:
        fn_node = by_ordinal[fn_ord]
        name = ""
        probe = fn_ord
        if grammar in {"c", "cpp"}:
            declarator = c_function_declarator(fn_node)
            if declarator is not None:
                probe = ordinal_of(declarator)
        for _ in range(8):
            ch_list = children.get(probe, ())
            named_child = next(
                (c for f in ("name", "declarator", "property", "field") for c in ch_list if c.get("field") == f),
                None,
            )
            if named_child is None:
                id_child = next(
                    (c for c in ch_list
                     if c["type"] in IDENTIFIER_TYPES and c.get("field") not in {"parameter", "body"}),
                    None,
                )
                if id_child is not None:
                    name = slice_text(id_child, 128)
                break
            if named_child["type"] in IDENTIFIER_TYPES:
                name = slice_text(named_child, 128)
                break
            probe = tuple(int(v) for v in named_child["ordinal_path"])
        if not name:
            line_no = int(fn_node["start_point"][0]) + 1
            name = f"<anonymous@{line_no}>"

        qualifiers: list[str] = []
        for depth in range(1, len(fn_ord)):
            anc_ord = fn_ord[:depth]
            anc = by_ordinal.get(anc_ord)
            if anc is None:
                continue
            atype = str(anc["type"])
            if atype in {
                "class_declaration", "class_definition", "class_specifier", "class",
                "module", "namespace_definition", "namespace_declaration", "impl_item",
                "interface_declaration", "struct_specifier", "struct_item",
            }:
                anc_id = next(
                    (c for c in children.get(anc_ord, ()) if c.get("field") in {"name", "type"} or c["type"] in IDENTIFIER_TYPES | {"type_identifier", "constant"}),
                    None,
                )
                if anc_id is not None:
                    qtxt = slice_text(anc_id, 80)
                    if qtxt:
                        qualifiers.append(qtxt)
        qualified = "::".join([*qualifiers, name]) if qualifiers else name

        params = parameter_names(fn_ord)

        decorators: list[str] = []
        check_ords = [fn_ord]
        if fn_ord:
            parent = by_ordinal.get(fn_ord[:-1])
            if parent and str(parent["type"]) in {"decorated_definition", "export_statement", "declaration"}:
                check_ords.append(fn_ord[:-1])
        if fn_ord:
            siblings = children.get(fn_ord[:-1], ())
            pos = next((i for i, s in enumerate(siblings) if tuple(int(v) for v in s["ordinal_path"]) == fn_ord), -1)
            for back in range(max(0, pos - 3), pos):
                sib = siblings[back]
                if any(k in str(sib["type"]) for k in ("attribute", "decorator", "annotation")):
                    decorators.append(slice_text(sib, 160))
        for cord in check_ords:
            for ch in children.get(cord, ()):
                ctype = str(ch["type"])
                if any(k in ctype for k in ("decorator", "annotation", "attribute", "modifiers")):
                    dtxt = slice_text(ch, 160)
                    if dtxt and dtxt not in decorators:
                        decorators.append(dtxt)

        joined_meta = " ".join(decorators) + " " + name
        is_entry = bool(_ROUTE_HINT_RE.search(joined_meta)) or name in {
            "main", "ServeHTTP", "doGet", "doPost", "doPut", "doDelete", "handle", "handler",
        }
        route_str = decorators[0] if (decorators and _ROUTE_HINT_RE.search(" ".join(decorators))) else None
        return name, qualified, params, tuple(decorators[:8]), is_entry, route_str

    def extract_calls_defs_uses(
        stmt_ord: tuple[int, ...],
        stop_ords: set[tuple[int, ...]],
    ) -> tuple[tuple[str, ...], tuple[str, ...], tuple[str, ...]]:
        calls: list[str] = []
        defs: list[str] = []
        uses: list[str] = []
        def_ords: set[tuple[int, ...]] = set()
        sub_ords = subtree_ordinals(stmt_ord, fn_ordinal_set | stop_ords)
        for ord_cur in sub_ords:
            item = by_ordinal[ord_cur]
            itype = str(item["type"])
            if itype in CALL_NODE_TYPES:
                ch_list = children.get(ord_cur, ())
                callee = next(
                    (c for f in ("function", "name", "method", "member", "constructor") for c in ch_list if c.get("field") == f),
                    None,
                )
                if callee is None and ch_list:
                    callee = next((c for c in ch_list if c.get("named", True)), ch_list[0])
                if callee is not None:
                    cname = slice_text(callee, 96).split("(")[0].strip()
                    if cname and cname not in calls and len(calls) < 16:
                        calls.append(cname)
            elif itype in ASSIGNMENT_TYPES:
                ch_list = children.get(ord_cur, ())
                lhs = next(
                    (c for f in ("left", "name", "declarator", "pattern") for c in ch_list if c.get("field") == f),
                    None,
                )
                if lhs is None and ch_list:
                    lhs = next((c for c in ch_list if c["type"] in IDENTIFIER_TYPES), None)
                if lhs is not None:
                    lhs_ord = tuple(int(v) for v in lhs["ordinal_path"])
                    for id_ord in subtree_ordinals(lhs_ord, fn_ordinal_set):
                        if by_ordinal[id_ord]["type"] in IDENTIFIER_TYPES:
                            def_ords.add(id_ord)
                            dname = slice_text(by_ordinal[id_ord], 64)
                            if dname and dname not in _STOP_IDENTIFIERS and dname not in defs and len(defs) < 16:
                                defs.append(dname)
        for ord_cur in sub_ords:
            if ord_cur in def_ords:
                continue
            item = by_ordinal[ord_cur]
            if str(item["type"]) in IDENTIFIER_TYPES:
                uname = slice_text(item, 64)
                if uname and uname not in _STOP_IDENTIFIERS and uname not in calls and uname not in uses and len(uses) < 24:
                    uses.append(uname)
        return tuple(calls), tuple(defs), tuple(uses)

    functions_out: list[FunctionCfg] = []

    for fn_ord in fn_ordinals:
        fn_raw = by_ordinal[fn_ord]
        fn_name, qualified_name, params, decorators, is_entry, route_str = extract_function_name_and_meta(fn_ord)
        fn_start_line = int(fn_raw["start_point"][0]) + 1
        fn_end_line = int(fn_raw["end_point"][0]) + 1
        fn_sb = int(fn_raw["start_byte"])
        fn_eb = int(fn_raw["end_byte"])
        fn_hash = hashlib.sha256(
            f"{source_identity}:{path}:{fn_ord}:{fn_name}:{fn_sb}:{fn_eb}".encode("utf-8")
        ).hexdigest()[:20]
        fn_id = f"cfgfn:{fn_hash}"
        fn_ast_id = ast_id_map.get(fn_ord)

        nodes_acc: list[CfgNode] = []
        edges_acc: list[CfgEdge] = []
        seen_edges: set[tuple[str, str, str]] = set()
        ord_to_block: dict[tuple[int, ...], str] = {}
        cfg_gaps: set[str] = set()
        unmodeled: set[str] = set()
        truncated = False

        def note_unmodeled(root: tuple[int, ...], stop: set[tuple[int, ...]] | None = None) -> None:
            control_types = (
                IF_TYPES | LOOP_TYPES | SWITCH_TYPES | TRY_TYPES
                | RETURN_TYPES | BREAK_TYPES | CONTINUE_TYPES | THROW_TYPES
                | (frozenset({"try_expression", "jump_expression"}) if grammar == "kotlin" else frozenset())
            )
            for sub in subtree_ordinals(root, fn_ordinal_set | (stop or set())):
                if not by_ordinal[sub].get("named", True):
                    continue
                typ = str(by_ordinal[sub]["type"])
                if typ in {"goto_statement", "labeled_statement"} or (sub != root and typ in control_types):
                    unmodeled.add(typ)
                    cfg_gaps.add(f"cfg_unmodeled_construct:{typ}")

        def make_node(
            kind: str,
            ast_node: Mapping[str, Any],
            *,
            stmt_text: str = "",
            guard_expr: str | None = None,
            guard_pol: str | None = None,
            guarded_ids: tuple[str, ...] = (),
            early_exit: bool = False,
            calls: tuple[str, ...] = (),
            defs: tuple[str, ...] = (),
            uses: tuple[str, ...] = (),
            suffix: str = "",
            synthetic: bool = False,
        ) -> CfgNode:
            idx = len(nodes_acc)
            if idx >= effective_max_blocks:
                raise _CfgLimitReached
            ord_t = () if synthetic else tuple(int(v) for v in ast_node["ordinal_path"])
            nid = f"{fn_id}:n{idx}{suffix}"
            sl = int(ast_node["start_point"][0]) + 1
            el = max(sl, int(ast_node["end_point"][0]) + 1)
            sb = int(ast_node["start_byte"])
            eb = max(sb, int(ast_node["end_byte"]))
            cnode = CfgNode(
                node_id=nid,
                function_id=fn_id,
                function_name=fn_name,
                kind=kind,
                ast_type=str(ast_node["type"]),
                language=canonical_lang,
                source_identity=source_identity,
                path=path,
                file_sha256=file_sha256,
                start_line=sl,
                end_line=el,
                start_byte=sb,
                end_byte=eb,
                ordinal_path=ord_t,
                ast_identity=None if synthetic else ast_id_map.get(ord_t),
                statement_text=stmt_text,
                guard_expression=guard_expr,
                guard_polarity=guard_pol,
                guarded_identifiers=guarded_ids,
                early_exit=early_exit,
                calls=calls,
                defs=defs,
                uses=uses,
            )
            nodes_acc.append(cnode)
            if ord_t and not synthetic and kind not in {"entry", "exit"}:
                ord_to_block.setdefault(ord_t, nid)
            return cnode

        def add_edge(
            src_id: str,
            dst_id: str,
            edge_kind: str,
            *,
            guard_expr: str | None = None,
            guard_pol: str | None = None,
        ) -> None:
            key = (src_id, dst_id, edge_kind)
            if key in seen_edges:
                return
            if len(edges_acc) >= effective_max_edges:
                raise _CfgEdgeLimitReached
            seen_edges.add(key)
            eid = f"{fn_id}:e{len(edges_acc)}"
            edges_acc.append(
                CfgEdge(
                    edge_id=eid,
                    function_id=fn_id,
                    source_node_id=src_id,
                    target_node_id=dst_id,
                    edge_kind=edge_kind,
                    language=canonical_lang,
                    source_identity=source_identity,
                    path=path,
                    guard_expression=guard_expr,
                    guard_polarity=guard_pol,
                )
            )

        entry_node = make_node("entry", fn_raw, stmt_text=f"ENTRY {qualified_name}", defs=params, suffix=":entry")
        exit_node = make_node("exit", fn_raw, stmt_text=f"EXIT {qualified_name}", suffix=":exit")

        fn_children = children.get(fn_ord, ())
        body_child = next((c for c in fn_children if c.get("field") == "body"), None)
        if body_child is None:
            body_child = next((c for c in fn_children if str(c["type"]) in BLOCK_WRAPPER_TYPES), None)
        if body_child is None and fn_children:
            body_child = fn_children[-1]

        break_fixups: list[tuple[list[str], int]] = []
        loop_headers: list[tuple[str, int]] = []
        catch_targets: list[tuple[list[str], int]] = []
        finalizers: list[list[_Transfer]] = []

        def transfer(source: str, kind: str, target: str | list[str], depth: int) -> None:
            if len(finalizers) > depth:
                finalizers[-1].append(_Transfer(source, kind, target, depth))
            elif isinstance(target, list):
                target.append(source)
            else:
                add_edge(source, target, kind)

        def exceptional(source: str) -> None:
            targets, depth = catch_targets[-1] if catch_targets else ([exit_node.node_id], 0)
            for target in targets:
                transfer(source, "exception_edge", target, depth)

        def emit_rust_try_escape(
            src_node_id: str,
            root_ord: tuple[int, ...],
            stop_ords: set[tuple[int, ...]] | None = None,
        ) -> None:
            if grammar == "rust" and any(
                str(by_ordinal[sub]["type"]) == "try_expression"
                for sub in subtree_ordinals(root_ord, fn_ordinal_set | (stop_ords or set()))
            ):
                exceptional(src_node_id)

        def named_exec_children(ord_path: tuple[int, ...]) -> list[dict[str, Any]]:
            return [
                c for c in children.get(ord_path, ())
                if c.get("named", True) and str(c["type"]) not in STATEMENT_IGNORE_TYPES
            ]

        def unwrap_parens(ord_path: tuple[int, ...]) -> tuple[int, ...]:
            cur = ord_path
            for _ in range(16):
                if str(by_ordinal[cur]["type"]) != "parenthesized_expression":
                    break
                named = named_exec_children(cur)
                if len(named) != 1:
                    break
                nxt = tuple(int(v) for v in named[0]["ordinal_path"])
                if nxt != fn_ord and nxt in fn_ordinal_set:
                    break
                cur = nxt
            return cur

        def kotlin_jump_kind(ord_path: tuple[int, ...]) -> tuple[str | None, bool]:
            if grammar != "kotlin" or str(by_ordinal[ord_path]["type"]) != "jump_expression":
                return None, False
            ch_list = children.get(ord_path, ())
            labeled = any(
                c.get("field") == "label" or str(c["type"]) == "label" or "@" in str(c["type"])
                for c in ch_list
            )
            raw_txt = slice_text(by_ordinal[ord_path], 48).lstrip()
            for kw in ("return", "throw", "break", "continue"):
                if any(str(c["type"]) in {kw, f"{kw}@"} for c in ch_list) or re.match(rf"^{kw}(?:\b|@)", raw_txt):
                    if raw_txt.startswith(f"{kw}@"):
                        labeled = True
                    return kw, labeled
            return None, False

        def is_rust_lowerable_expr(ord_path: tuple[int, ...]) -> bool:
            if grammar != "rust":
                return False
            cur = unwrap_parens(ord_path)
            if cur != fn_ord and cur in fn_ordinal_set:
                return False
            ctype = str(by_ordinal[cur]["type"])
            if ctype in (
                IF_TYPES | LOOP_TYPES | SWITCH_TYPES | RETURN_TYPES | BREAK_TYPES | CONTINUE_TYPES | THROW_TYPES
            ):
                return True
            if ctype == "try_expression":
                named = named_exec_children(cur)
                return len(named) == 1 and is_rust_lowerable_expr(tuple(int(v) for v in named[0]["ordinal_path"]))
            if ctype in {"block", "unsafe_block"}:
                blk_ord = cur
                if ctype == "unsafe_block":
                    bnamed = named_exec_children(cur)
                    if len(bnamed) == 1 and str(bnamed[0]["type"]) == "block":
                        blk_ord = tuple(int(v) for v in bnamed[0]["ordinal_path"])
                stmts = named_exec_children(blk_ord)
                if len(stmts) >= 2:
                    return True
                ctrl = IF_TYPES | LOOP_TYPES | SWITCH_TYPES | TRY_TYPES | RETURN_TYPES | BREAK_TYPES | CONTINUE_TYPES | THROW_TYPES
                return any(
                    str(by_ordinal[sub]["type"]) in ctrl
                    for sub in subtree_ordinals(blk_ord, fn_ordinal_set)
                )
            return False

        def executable_wrapper(ord_path: tuple[int, ...]) -> tuple[int, ...] | None:
            ntype_cur = str(by_ordinal[ord_path]["type"])
            if ntype_cur == "expression_statement":
                named = named_exec_children(ord_path)
                if len(named) != 1:
                    return None
                inner_ord = unwrap_parens(tuple(int(v) for v in named[0]["ordinal_path"]))
            elif ntype_cur == "parenthesized_expression":
                inner_ord = unwrap_parens(ord_path)
                if inner_ord == ord_path:
                    return None
            else:
                return None
            if inner_ord != fn_ord and inner_ord in fn_ordinal_set:
                return None
            itype = str(by_ordinal[inner_ord]["type"])
            if itype in THROW_TYPES:
                return inner_ord
            if grammar == "kotlin" and (
                itype in {"try_expression", "if_expression", "when_expression"}
                or kotlin_jump_kind(inner_ord)[0] is not None
            ):
                return inner_ord
            if grammar == "rust":
                if itype in (
                    IF_TYPES | LOOP_TYPES | SWITCH_TYPES | RETURN_TYPES
                    | BREAK_TYPES | CONTINUE_TYPES | THROW_TYPES | BLOCK_WRAPPER_TYPES
                ):
                    return inner_ord
                if itype == "try_expression" and is_rust_lowerable_expr(inner_ord):
                    return inner_ord
                if ntype_cur == "expression_statement" and itype == "assignment_expression":
                    rhs = next((c for c in children.get(inner_ord, ()) if c.get("field") == "right"), None)
                    if rhs is not None and is_rust_lowerable_expr(tuple(int(v) for v in rhs["ordinal_path"])):
                        return inner_ord
            return None

        _THROW_CALL_NAMES = frozenset({
            "raise", "panic", "panic!", "unreachable", "unreachable!",
            "todo", "todo!", "unimplemented", "unimplemented!", "abort", "throw",
        })

        def subtree_has_always_exit(
            target_ord: tuple[int, ...],
            *,
            switch_binds_break: bool = False,
        ) -> bool:
            wrapped = executable_wrapper(target_ord)
            if wrapped is not None:
                return subtree_has_always_exit(wrapped, switch_binds_break=switch_binds_break)
            node = by_ordinal[target_ord]
            ntype = str(node["type"])
            if ntype in RETURN_TYPES | THROW_TYPES | CONTINUE_TYPES:
                return True
            if ntype in BREAK_TYPES:
                return not switch_binds_break
            if grammar == "kotlin":
                kt_k, _ = kotlin_jump_kind(target_ord)
                if kt_k in {"return", "throw", "continue"}:
                    return True
                if kt_k == "break":
                    return not switch_binds_break
            if ntype in BLOCK_WRAPPER_TYPES and not (
                ntype == "body_statement"
                and any(str(c["type"]) in CATCH_TYPES | FINALLY_TYPES for c in children.get(target_ord, ()))
            ):
                named_stmts = named_exec_children(target_ord)
                return any(
                    subtree_has_always_exit(
                        tuple(int(v) for v in st["ordinal_path"]),
                        switch_binds_break=switch_binds_break,
                    )
                    for st in named_stmts
                )
            if ntype in SCOPED_BLOCK_TYPES:
                ch_list = children.get(target_ord, ())
                body_c = next((c for c in ch_list if c.get("field") == "body"), None)
                if body_c is None:
                    b_candidates = [c for c in ch_list if str(c["type"]) in BLOCK_WRAPPER_TYPES]
                    body_c = b_candidates[-1] if b_candidates else None
                if body_c is not None:
                    return subtree_has_always_exit(
                        tuple(int(v) for v in body_c["ordinal_path"]),
                        switch_binds_break=switch_binds_break,
                    )
                return False
            if ntype in IF_TYPES:
                ch_list = children.get(target_ord, ())
                cond_node = condition_child_of(target_ord)
                cons = next((c for f in ("consequence", "body", "then") for c in ch_list if c.get("field") == f), None)
                alt = next((c for f in ("alternative", "else") for c in ch_list if c.get("field") == f), None)
                if cons is None:
                    blocks = [
                        c for c in ch_list
                        if c is not cond_node and c.get("named", True) and str(c["type"]) not in STATEMENT_IGNORE_TYPES
                    ]
                    if blocks:
                        cons = blocks[0]
                    if len(blocks) > 1 and alt is None:
                        alt = blocks[1]
                if cons is not None and alt is not None:
                    return (
                        subtree_has_always_exit(
                            tuple(int(v) for v in cons["ordinal_path"]),
                            switch_binds_break=switch_binds_break,
                        )
                        and subtree_has_always_exit(
                            tuple(int(v) for v in alt["ordinal_path"]),
                            switch_binds_break=switch_binds_break,
                        )
                    )
                return False
            if ntype in SWITCH_TYPES and grammar == "rust":
                arms: list[dict[str, Any]] = []
                for ch in children.get(target_ord, ()):
                    ct = str(ch["type"])
                    if ct in CASE_CLAUSE_TYPES:
                        arms.append(ch)
                    elif ct in BLOCK_WRAPPER_TYPES:
                        for gch in children.get(tuple(int(v) for v in ch["ordinal_path"]), ()):
                            if str(gch["type"]) in CASE_CLAUSE_TYPES:
                                arms.append(gch)
                if arms:
                    return all(
                        any(
                            subtree_has_always_exit(
                                tuple(int(v) for v in sc["ordinal_path"]),
                                switch_binds_break=switch_binds_break,
                            )
                            for sc in children.get(tuple(int(v) for v in arm["ordinal_path"]), ())
                            if sc.get("field") == "value"
                        )
                        for arm in arms
                    )
                return False
            if grammar == "rust" and ntype == "let_declaration":
                val_c = next((c for c in children.get(target_ord, ()) if c.get("field") == "value"), None)
                if val_c is not None and subtree_has_always_exit(
                    tuple(int(v) for v in val_c["ordinal_path"]),
                    switch_binds_break=switch_binds_break,
                ):
                    return True
            if ntype in {"expression_statement", "macro_invocation"} | CALL_NODE_TYPES:
                scalls, _, _ = extract_calls_defs_uses(target_ord, set())
                if any(c in _THROW_CALL_NAMES for c in scalls):
                    return True
            return False

        def build_seq(
            stmts: Sequence[dict[str, Any]],
            incoming: list[tuple[str, str, str | None, str | None]],
        ) -> list[tuple[str, str, str | None, str | None]]:
            cur = list(incoming)
            for stmt in stmts:
                if not cur:
                    break
                cur = build_stmt(tuple(int(v) for v in stmt["ordinal_path"]), cur)
            return cur

        def connect_incoming(
            incoming: Sequence[tuple[str, str, str | None, str | None]],
            target_id: str,
        ) -> None:
            for src_id, ekind, gexpr, gpol in incoming:
                add_edge(src_id, target_id, ekind, guard_expr=gexpr, guard_pol=gpol)

        def condition_child_of(ord_path: tuple[int, ...]) -> dict[str, Any] | None:
            ch_list = children.get(ord_path, ())
            cond = next(
                (c for f in ("condition", "value", "subject", "test", "left") for c in ch_list if c.get("field") == f),
                None,
            )
            if cond is not None:
                return None if cond.get("missing") else cond
            for c in ch_list:
                ctype = str(c["type"])
                if (
                    c.get("named", True)
                    and not c.get("missing")
                    and ctype not in BLOCK_WRAPPER_TYPES | CASE_CLAUSE_TYPES | CATCH_TYPES | FINALLY_TYPES | STATEMENT_IGNORE_TYPES
                    and ctype not in IF_TYPES
                    and c.get("field") not in {"body", "consequence", "alternative", "label"}
                ):
                    return c
            return None

        def is_labeled_jump(ord_path: tuple[int, ...]) -> bool:
            for c in children.get(ord_path, ()):
                if c.get("field") == "label" or str(c["type"]) in {"label", "loop_label", "statement_identifier"}:
                    return True
                if grammar in {"java", "go"} and str(c["type"]) == "identifier":
                    return True
            return False

        def build_stmt(
            stmt_ord: tuple[int, ...],
            incoming: list[tuple[str, str, str | None, str | None]],
        ) -> list[tuple[str, str, str | None, str | None]]:
            if stmt_ord != fn_ord and stmt_ord in fn_ordinal_set:
                return incoming
            node = by_ordinal[stmt_ord]
            ntype = str(node["type"])
            if not node.get("named", True) or ntype in STATEMENT_IGNORE_TYPES:
                return incoming
            wrapped = executable_wrapper(stmt_ord)
            if wrapped is not None:
                return build_stmt(wrapped, incoming)

            is_ruby_body_try = (
                ntype == "body_statement"
                and any(str(c["type"]) in CATCH_TYPES | FINALLY_TYPES for c in children.get(stmt_ord, ()))
            )
            if ntype in BLOCK_WRAPPER_TYPES and not is_ruby_body_try:
                inner = named_exec_children(stmt_ord)
                return build_seq(inner, incoming)

            if ntype in SCOPED_BLOCK_TYPES:
                ch_list = children.get(stmt_ord, ())
                body_c = next((c for c in ch_list if c.get("field") == "body"), None)
                if body_c is None:
                    b_candidates = [c for c in ch_list if str(c["type"]) in BLOCK_WRAPPER_TYPES]
                    body_c = b_candidates[-1] if b_candidates else None
                if body_c is not None:
                    body_c_ord = tuple(int(v) for v in body_c["ordinal_path"])
                    stop_scoped = {body_c_ord}
                    hcalls, hdefs, huses = extract_calls_defs_uses(stmt_ord, stop_scoped)
                    note_unmodeled(stmt_ord, stop_scoped)
                    if hcalls or hdefs or huses:
                        hdr = make_node(
                            "statement", node, stmt_text=slice_text(node, 120),
                            calls=hcalls, defs=hdefs, uses=huses,
                        )
                        connect_incoming(incoming, hdr.node_id)
                        if (catch_targets or finalizers) and hcalls:
                            exceptional(hdr.node_id)
                        return build_stmt(body_c_ord, [(hdr.node_id, "unconditional", None, None)])
                    return build_stmt(body_c_ord, incoming)

            if grammar == "rust" and ntype == "try_expression" and is_rust_lowerable_expr(stmt_ord):
                named = named_exec_children(stmt_ord)
                op_ord = tuple(int(v) for v in named[0]["ordinal_path"])
                op_tails = build_stmt(op_ord, incoming)
                if not op_tails:
                    return []
                qnode = make_node("statement", node, stmt_text=slice_text(node))
                connect_incoming(op_tails, qnode.node_id)
                exceptional(qnode.node_id)
                return [(qnode.node_id, "unconditional", None, None)]

            if grammar == "rust" and ntype == "let_declaration":
                ch_list = children.get(stmt_ord, ())
                pat_child = next((c for c in ch_list if c.get("field") == "pattern"), None)
                val_child = next((c for c in ch_list if c.get("field") == "value"), None)
                alt_child = next((c for c in ch_list if c.get("field") == "alternative"), None)
                val_ord = tuple(int(v) for v in val_child["ordinal_path"]) if val_child is not None else None
                val_lowerable = val_ord is not None and is_rust_lowerable_expr(val_ord)
                if alt_child is not None:
                    alt_ord = tuple(int(v) for v in alt_child["ordinal_path"])
                    cur_in = build_stmt(val_ord, incoming) if (val_ord is not None and val_lowerable) else incoming
                    if not cur_in:
                        return []
                    pat_txt = slice_text(pat_child, 100) if pat_child is not None else "_"
                    val_txt = slice_text(val_child, 120) if val_child is not None else ""
                    cond_text = f"let {pat_txt} = {val_txt}".strip()
                    early_exit = subtree_has_always_exit(alt_ord)
                    polarity, norm_expr, guarded_ids = classify_guard_polarity(
                        cond_text, early_exit=early_exit, language=canonical_lang
                    )
                    stop_let = {alt_ord} | ({val_ord} if (val_ord is not None and val_lowerable) else set())
                    lcalls, ldefs, luses = extract_calls_defs_uses(stmt_ord, stop_let)
                    note_unmodeled(stmt_ord, stop_let)
                    b_node = make_node(
                        "branch",
                        node,
                        stmt_text=f"if ({norm_expr})",
                        guard_expr=norm_expr,
                        guard_pol=polarity,
                        guarded_ids=tuple(guarded_ids),
                        early_exit=early_exit,
                        calls=lcalls,
                        defs=ldefs,
                        uses=luses,
                    )
                    connect_incoming(cur_in, b_node.node_id)
                    emit_rust_try_escape(b_node.node_id, stmt_ord, stop_let)
                    alt_tails = build_stmt(alt_ord, [(b_node.node_id, "false_branch", norm_expr, polarity)])
                    return [(b_node.node_id, "true_branch", norm_expr, polarity), *alt_tails]
                if val_ord is not None and val_lowerable:
                    val_tails = build_stmt(val_ord, incoming)
                    if not val_tails:
                        return []
                    stop_let = {val_ord}
                    lcalls, ldefs, luses = extract_calls_defs_uses(stmt_ord, stop_let)
                    note_unmodeled(stmt_ord, stop_let)
                    let_node = make_node(
                        "statement", node, stmt_text=slice_text(node), calls=lcalls, defs=ldefs, uses=luses
                    )
                    connect_incoming(val_tails, let_node.node_id)
                    emit_rust_try_escape(let_node.node_id, stmt_ord, stop_let)
                    return [(let_node.node_id, "unconditional", None, None)]

            if grammar == "rust" and ntype == "assignment_expression":
                rhs = next((c for c in children.get(stmt_ord, ()) if c.get("field") == "right"), None)
                if rhs is not None:
                    rhs_ord = tuple(int(v) for v in rhs["ordinal_path"])
                    if is_rust_lowerable_expr(rhs_ord):
                        rhs_tails = build_stmt(rhs_ord, incoming)
                        if not rhs_tails:
                            return []
                        stop_assign = {rhs_ord}
                        acalls, adefs, auses = extract_calls_defs_uses(stmt_ord, stop_assign)
                        note_unmodeled(stmt_ord, stop_assign)
                        asgn_node = make_node(
                            "statement", node, stmt_text=slice_text(node), calls=acalls, defs=adefs, uses=auses
                        )
                        connect_incoming(rhs_tails, asgn_node.node_id)
                        emit_rust_try_escape(asgn_node.node_id, stmt_ord, stop_assign)
                        return [(asgn_node.node_id, "unconditional", None, None)]

            if ntype in IF_TYPES:
                ch_list = children.get(stmt_ord, ())
                cond_node = condition_child_of(stmt_ord)
                cond_text = slice_text(cond_node, MAX_GUARD_EXPR_CHARS) if cond_node is not None else None
                cons = next((c for f in ("consequence", "body", "then") for c in ch_list if c.get("field") == f), None)
                alt = next((c for f in ("alternative", "else") for c in ch_list if c.get("field") == f), None)
                if cons is None:
                    blocks = [
                        c for c in ch_list
                        if c is not cond_node and c.get("named", True) and str(c["type"]) not in STATEMENT_IGNORE_TYPES
                    ]
                    if blocks:
                        cons = blocks[0]
                    if len(blocks) > 1 and alt is None:
                        alt = blocks[1]

                cons_ord = tuple(int(v) for v in cons["ordinal_path"]) if cons is not None else None
                alt_ord_opt = tuple(int(v) for v in alt["ordinal_path"]) if alt is not None else None
                early_exit = (
                    (subtree_has_always_exit(cons_ord) if cons_ord is not None else False)
                    or (subtree_has_always_exit(alt_ord_opt) if alt_ord_opt is not None else False)
                )
                if cond_text is None:
                    cfg_gaps.add(f"cfg_missing_condition:{ntype}")
                    polarity, norm_expr, guarded_ids = None, None, []
                else:
                    polarity, norm_expr, guarded_ids = classify_guard_polarity(
                        cond_text, early_exit=early_exit, language=canonical_lang
                    )
                stop_sub: set[tuple[int, ...]] = set()
                if cons_ord is not None:
                    stop_sub.add(cons_ord)
                if alt_ord_opt is not None:
                    stop_sub.add(alt_ord_opt)
                b_calls, b_defs, b_uses = extract_calls_defs_uses(stmt_ord, stop_sub)
                note_unmodeled(stmt_ord, stop_sub)
                b_node = make_node(
                    "branch",
                    node,
                    stmt_text=f"if ({norm_expr})" if ntype != "unless" else f"unless ({norm_expr})",
                    guard_expr=norm_expr,
                    guard_pol=polarity,
                    guarded_ids=tuple(guarded_ids),
                    early_exit=early_exit,
                    calls=b_calls,
                    defs=b_defs,
                    uses=b_uses,
                )
                connect_incoming(incoming, b_node.node_id)
                if (catch_targets or finalizers) and b_calls:
                    exceptional(b_node.node_id)
                emit_rust_try_escape(b_node.node_id, stmt_ord, stop_sub)

                is_unless = ntype == "unless"
                cons_edge = "false_branch" if is_unless else "true_branch"
                alt_edge = "true_branch" if is_unless else "false_branch"

                out_tails: list[tuple[str, str, str | None, str | None]] = []
                if cons_ord is not None:
                    cons_tails = build_stmt(cons_ord, [(b_node.node_id, cons_edge, norm_expr, polarity)])
                    out_tails.extend(cons_tails)
                else:
                    out_tails.append((b_node.node_id, cons_edge, norm_expr, polarity))

                if alt_ord_opt is not None:
                    alt_tails = build_stmt(alt_ord_opt, [(b_node.node_id, alt_edge, norm_expr, polarity)])
                    out_tails.extend(alt_tails)
                else:
                    out_tails.append((b_node.node_id, alt_edge, norm_expr, polarity))
                return out_tails

            if ntype in SWITCH_TYPES:
                case_nodes: list[dict[str, Any]] = []
                stop_sw: set[tuple[int, ...]] = set()
                for ch in children.get(stmt_ord, ()):
                    ctype = str(ch["type"])
                    ch_ord = tuple(int(v) for v in ch["ordinal_path"])
                    if ctype in CASE_CLAUSE_TYPES:
                        case_nodes.append(ch)
                        stop_sw.add(ch_ord)
                    elif ctype in BLOCK_WRAPPER_TYPES:
                        stop_sw.add(ch_ord)
                        for gch in children.get(ch_ord, ()):
                            if str(gch["type"]) in CASE_CLAUSE_TYPES:
                                case_nodes.append(gch)

                # Rust match does not bind break; it targets an enclosing loop.
                binds_break = grammar != "rust"
                has_default = grammar == "rust" and bool(case_nodes)
                prepared_cases: list[tuple[dict[str, Any], tuple[int, ...], str, list[dict[str, Any]], bool]] = []
                for case_item in case_nodes:
                    c_ord = tuple(int(v) for v in case_item["ordinal_path"])
                    c_txt = slice_text(case_item, 120)
                    case_stmts = [
                        c for c in children.get(c_ord, ())
                        if c.get("named", True)
                        and str(c["type"]) not in STATEMENT_IGNORE_TYPES
                        and (c.get("field") == "value" if grammar == "rust"
                             else c.get("field") not in {"value", "pattern"})
                    ]
                    if grammar == "rust":
                        pat_child = next(
                            (c for c in children.get(c_ord, ()) if c.get("field") == "pattern" or str(c["type"]) == "match_pattern"),
                            None,
                        )
                        pat_txt = slice_text(pat_child, 80).strip() if pat_child is not None else ""
                        is_default = (
                            pat_txt == "_"
                            or c_txt.startswith("_ =>")
                            or bool(re.match(r"^(?:Err\s*[\(\{]|None\b|false\b)", pat_txt))
                        )
                    else:
                        is_default = (
                            "default" in str(case_item["type"])
                            or c_txt.startswith("default")
                            or c_txt.startswith("_ =>")
                            or c_txt.startswith("case _")
                            or (grammar == "kotlin" and c_txt.startswith("else"))
                        )
                    if is_default:
                        has_default = True
                    prepared_cases.append((case_item, c_ord, c_txt, case_stmts, is_default))

                sw_early_exit = any(
                    bool(stmts) and any(
                        subtree_has_always_exit(
                            tuple(int(v) for v in st["ordinal_path"]),
                            switch_binds_break=binds_break,
                        )
                        for st in stmts
                    )
                    for _, _, _, stmts, _ in prepared_cases
                )

                cond_node = condition_child_of(stmt_ord)
                if cond_node is None and grammar == "kotlin" and ntype == "when_expression":
                    polarity, norm_expr, guarded_ids = "general_condition", "when", []
                elif cond_node is None:
                    cfg_gaps.add(f"cfg_missing_condition:{ntype}")
                    polarity, norm_expr, guarded_ids = None, None, []
                else:
                    cond_text = slice_text(cond_node, MAX_GUARD_EXPR_CHARS)
                    polarity, norm_expr, guarded_ids = classify_guard_polarity(
                        cond_text, early_exit=sw_early_exit, language=canonical_lang
                    )
                sw_calls, sw_defs, sw_uses = extract_calls_defs_uses(stmt_ord, stop_sw)
                note_unmodeled(stmt_ord, stop_sw)
                sw_node = make_node(
                    "switch",
                    node,
                    stmt_text=f"switch ({norm_expr})",
                    guard_expr=norm_expr,
                    guard_pol=polarity,
                    guarded_ids=tuple(guarded_ids),
                    early_exit=sw_early_exit,
                    calls=sw_calls,
                    defs=sw_defs,
                    uses=sw_uses,
                )
                connect_incoming(incoming, sw_node.node_id)
                if (catch_targets or finalizers) and sw_calls:
                    exceptional(sw_node.node_id)
                emit_rust_try_escape(sw_node.node_id, stmt_ord, stop_sw)

                break_fixups_here: list[str] = []
                if binds_break:
                    break_fixups.append((break_fixups_here, len(finalizers)))
                out_tails = []
                allows_implicit_fallthrough = canonical_lang in {"cpp", "java", "javascript", "typescript", "php"}
                prev_fallthrough_sources: list[str] = []

                arm_edges: list[str]
                if grammar == "rust" and len(prepared_cases) == 1:
                    arm_edges = ["unconditional"]
                else:
                    arm_edges = ["false_branch" if is_def else "true_branch" for _, _, _, _, is_def in prepared_cases]
                    if grammar == "rust" and len(prepared_cases) >= 2:
                        if all(edge == "true_branch" for edge in arm_edges):
                            arm_exits = [
                                bool(stmts) and all(
                                    subtree_has_always_exit(tuple(int(v) for v in st["ordinal_path"]))
                                    for st in stmts
                                )
                                for _, _, _, stmts, _ in prepared_cases
                            ]
                            if any(arm_exits) and not all(arm_exits):
                                arm_edges = ["false_branch" if ex else "true_branch" for ex in arm_exits]
                            else:
                                arm_edges[-1] = "false_branch"
                        elif all(edge == "false_branch" for edge in arm_edges):
                            arm_edges[0] = "true_branch"

                for (case_item, c_ord, c_txt, case_stmts, _), arm_edge in zip(prepared_cases, arm_edges):
                    case_in: list[tuple[str, str, str | None, str | None]] = [
                        (sw_node.node_id, arm_edge, norm_expr if arm_edge != "unconditional" else None, polarity if arm_edge != "unconditional" else None)
                    ]
                    for ft_src in prev_fallthrough_sources:
                        case_in.append((ft_src, "fallthrough", None, None))
                    prev_fallthrough_sources = []

                    if grammar == "rust":
                        for sub in subtree_ordinals(c_ord, fn_ordinal_set):
                            if by_ordinal[sub].get("field") == "condition":
                                unmodeled.add("match_guard")
                                cfg_gaps.add("cfg_unmodeled_construct:match_guard")
                    if not case_stmts:
                        c_hdr = make_node("statement", case_item, stmt_text=c_txt[:120])
                        connect_incoming(case_in, c_hdr.node_id)
                        case_tails = [(c_hdr.node_id, "unconditional", None, None)]
                    else:
                        case_tails = build_seq(case_stmts, case_in)

                    explicit_ft = any(
                        str(by_ordinal[sub]["type"]) in FALLTHROUGH_STMT_TYPES
                        for sub in subtree_ordinals(c_ord, fn_ordinal_set)
                    )
                    if explicit_ft or allows_implicit_fallthrough:
                        prev_fallthrough_sources = [src_id for src_id, _, _, _ in case_tails]
                    else:
                        out_tails.extend(case_tails)

                if binds_break:
                    break_fixups.pop()
                for src_id in prev_fallthrough_sources:
                    out_tails.append((src_id, "unconditional", None, None))
                for brk_src in break_fixups_here:
                    out_tails.append((brk_src, "break_edge", None, None))
                if not has_default:
                    out_tails.append((sw_node.node_id, "false_branch", norm_expr, polarity))
                return out_tails

            if ntype in LOOP_TYPES:
                cond_node = condition_child_of(stmt_ord)
                is_unconditional_loop = ntype == "loop_expression"
                is_post_test = ntype in {"do_statement", "do_while_statement"}
                cond_text = "" if is_unconditional_loop else (
                    slice_text(cond_node, MAX_GUARD_EXPR_CHARS) if cond_node is not None else None
                )
                if cond_text is None:
                    cfg_gaps.add(f"cfg_missing_condition:{ntype}")
                polarity, norm_expr, guarded_ids = (
                    (None, None, [])
                    if is_unconditional_loop or cond_text is None
                    else classify_guard_polarity(cond_text, language=canonical_lang)
                )
                body_child_loop = next(
                    (c for f in ("body", "consequence") for c in children.get(stmt_ord, ()) if c.get("field") == f),
                    None,
                )
                if body_child_loop is None:
                    ch_blocks = [c for c in children.get(stmt_ord, ()) if str(c["type"]) in BLOCK_WRAPPER_TYPES]
                    if ch_blocks:
                        body_child_loop = ch_blocks[-1]
                stop_loop = {tuple(int(v) for v in body_child_loop["ordinal_path"])} if body_child_loop is not None else set()
                l_calls, l_defs, l_uses = extract_calls_defs_uses(stmt_ord, stop_loop)
                note_unmodeled(stmt_ord, stop_loop)
                loop_node = make_node(
                    "loop_header",
                    node,
                    stmt_text=f"loop ({norm_expr or 'unconditional'})",
                    guard_expr=norm_expr,
                    guard_pol=polarity,
                    guarded_ids=tuple(guarded_ids),
                    calls=l_calls,
                    defs=l_defs,
                    uses=l_uses,
                )
                if not is_post_test:
                    connect_incoming(incoming, loop_node.node_id)
                if (catch_targets or finalizers) and l_calls:
                    exceptional(loop_node.node_id)
                emit_rust_try_escape(loop_node.node_id, stmt_ord, stop_loop)

                loop_breaks: list[str] = []
                break_fixups.append((loop_breaks, len(finalizers)))
                loop_headers.append((loop_node.node_id, len(finalizers)))

                enter_edge = "unconditional" if is_unconditional_loop else ("false_branch" if ntype == "until" else "true_branch")
                exit_edge = "true_branch" if ntype == "until" else "false_branch"
                body_tails: list[tuple[str, str, str | None, str | None]] = []
                if body_child_loop is not None:
                    b_ord = tuple(int(v) for v in body_child_loop["ordinal_path"])
                    if is_post_test:
                        body_entry = make_node("statement", body_child_loop, stmt_text="do body", synthetic=True)
                        connect_incoming(incoming, body_entry.node_id)
                        add_edge(
                            loop_node.node_id,
                            body_entry.node_id,
                            "loop_back",
                            guard_expr=norm_expr,
                            guard_pol=polarity,
                        )
                        body_tails = build_stmt(b_ord, [(body_entry.node_id, "unconditional", None, None)])
                        connect_incoming(body_tails, loop_node.node_id)
                    else:
                        body_in = [(loop_node.node_id, enter_edge, norm_expr, polarity)]
                        body_tails = build_stmt(b_ord, body_in)
                        if any(tail[1] in {"true_branch", "false_branch"} for tail in body_tails):
                            latch = make_node("statement", body_child_loop, stmt_text="loop latch", synthetic=True)
                            connect_incoming(body_tails, latch.node_id)
                            add_edge(latch.node_id, loop_node.node_id, "loop_back")
                        else:
                            connect_incoming(
                                [(src, "loop_back", expr, pol) for src, _, expr, pol in body_tails],
                                loop_node.node_id,
                            )
                else:
                    if is_post_test:
                        connect_incoming(incoming, loop_node.node_id)
                    add_edge(
                        loop_node.node_id,
                        loop_node.node_id,
                        "loop_back",
                        guard_expr=norm_expr if is_post_test else None,
                        guard_pol=polarity if is_post_test else None,
                    )

                loop_headers.pop()
                break_fixups.pop()

                loop_cond_reachable = (
                    not is_post_test
                    or bool(body_tails)
                    or any(e.target_node_id == loop_node.node_id for e in edges_acc)
                )
                out_tails = []
                if not is_unconditional_loop and loop_cond_reachable:
                    out_tails.append((loop_node.node_id, exit_edge, norm_expr, polarity))
                for brk_src in loop_breaks:
                    out_tails.append((brk_src, "break_edge", None, None))
                return out_tails

            if ntype in TRY_TYPES or (grammar == "kotlin" and ntype == "try_expression") or is_ruby_body_try:
                ch_list = children.get(stmt_ord, ())
                catches = [c for c in ch_list if str(c["type"]) in CATCH_TYPES]
                finallies = [c for c in ch_list if str(c["type"]) in FINALLY_TYPES]
                else_clauses = [c for c in ch_list if str(c["type"]) in TRY_ELSE_TYPES]
                try_body = next(
                    (
                        c for c in ch_list
                        if c.get("field") == "body"
                        and str(c["type"]) not in CATCH_TYPES | FINALLY_TYPES | TRY_ELSE_TYPES
                    ),
                    None,
                )
                try_stmts = [
                    c for c in ch_list
                    if c.get("named", True)
                    and str(c["type"]) not in CATCH_TYPES | FINALLY_TYPES | TRY_ELSE_TYPES | STATEMENT_IGNORE_TYPES
                    and c.get("field") != "resources"
                ]
                if try_body is None and len(try_stmts) == 1 and str(try_stmts[0]["type"]) in BLOCK_WRAPPER_TYPES:
                    try_body = try_stmts[0]

                stop_try_hdr = {
                    tuple(int(v) for v in c["ordinal_path"])
                    for c in (([try_body] if try_body is not None else try_stmts) + catches + else_clauses + finallies)
                }
                t_calls, t_defs, t_uses = extract_calls_defs_uses(stmt_ord, stop_try_hdr)
                note_unmodeled(stmt_ord, stop_try_hdr)
                try_hdr = make_node("try_header", node, stmt_text="try", calls=t_calls, defs=t_defs, uses=t_uses)
                connect_incoming(incoming, try_hdr.node_id)

                catch_hdr_nodes: list[tuple[CfgNode, dict[str, Any]]] = []
                for c_item in catches:
                    chdr = make_node("catch_handler", c_item, stmt_text=slice_text(c_item, 100))
                    catch_hdr_nodes.append((chdr, c_item))

                pending: list[_Transfer] = []
                if finallies:
                    finalizers.append(pending)
                handler_ids = [chdr.node_id for chdr, _ in catch_hdr_nodes]
                if handler_ids:
                    catch_targets.append((handler_ids, len(finalizers)))
                # Calls are not the only throwing expressions (property access,
                # division, etc.). Preserve the region's conservative escape.
                exceptional(try_hdr.node_id)

                try_tails: list[tuple[str, str, str | None, str | None]] = []
                if try_body is not None and str(try_body["type"]) in BLOCK_WRAPPER_TYPES:
                    try_tails.extend(
                        build_stmt(
                            tuple(int(v) for v in try_body["ordinal_path"]),
                            [(try_hdr.node_id, "unconditional", None, None)],
                        )
                    )
                elif try_stmts:
                    try_tails.extend(build_seq(try_stmts, [(try_hdr.node_id, "unconditional", None, None)]))
                else:
                    try_tails.append((try_hdr.node_id, "unconditional", None, None))
                if handler_ids:
                    catch_targets.pop()

                if else_clauses and try_tails:
                    cur_else = try_tails
                    for e_item in else_clauses:
                        if not cur_else:
                            break
                        e_ord = tuple(int(v) for v in e_item["ordinal_path"])
                        e_body = next(
                            (
                                c for c in children.get(e_ord, ())
                                if c.get("field") == "body" or str(c["type"]) in BLOCK_WRAPPER_TYPES
                            ),
                            None,
                        )
                        if e_body is not None:
                            cur_else = build_stmt(tuple(int(v) for v in e_body["ordinal_path"]), cur_else)
                        else:
                            e_stmts = named_exec_children(e_ord)
                            cur_else = build_seq(e_stmts, cur_else) if e_stmts else cur_else
                    try_tails = cur_else

                normal_tails: list[tuple[str, str, str | None, str | None]] = list(try_tails)
                has_catch_all = canonical_lang in {"javascript", "typescript"}
                typed_catch_headers: list[str] = []
                for chdr, c_item in catch_hdr_nodes:
                    c_ord = tuple(int(v) for v in c_item["ordinal_path"])
                    c_children = children.get(c_ord, ())
                    c_body = next(
                        (c for c in c_children if c.get("field") == "body" or str(c["type"]) in BLOCK_WRAPPER_TYPES),
                        None,
                    )
                    if not has_catch_all:
                        specifiers = [
                            c for c in c_children
                            if c is not c_body and c.get("named", True) and str(c["type"]) not in STATEMENT_IGNORE_TYPES
                        ]
                        if not specifiers:
                            has_catch_all = True
                        else:
                            typed_catch_headers.append(chdr.node_id)
                    if c_body is not None:
                        normal_tails.extend(
                            build_stmt(
                                tuple(int(v) for v in c_body["ordinal_path"]),
                                [(chdr.node_id, "unconditional", None, None)],
                            )
                        )
                    else:
                        normal_tails.append((chdr.node_id, "unconditional", None, None))
                if not has_catch_all:
                    for chdr_id in typed_catch_headers:
                        exceptional(chdr_id)

                if finallies:
                    finalizers.pop()
                    fin_item = finallies[0]
                    fin_ord = tuple(int(v) for v in fin_item["ordinal_path"])
                    fin_body = next(
                        (
                            c for c in children.get(fin_ord, ())
                            if c.get("field") == "body" or str(c["type"]) in BLOCK_WRAPPER_TYPES
                        ),
                        None,
                    )
                    fin_direct_stmts = named_exec_children(fin_ord) if fin_body is None else []

                    def cleanup(tails: list[tuple[str, str, str | None, str | None]]) -> list[tuple[str, str, str | None, str | None]]:
                        if not tails:
                            return []
                        fin_hdr = make_node("finally_block", fin_item, stmt_text="finally")
                        connect_incoming(tails, fin_hdr.node_id)
                        fin_in = [(fin_hdr.node_id, "unconditional", None, None)]
                        if fin_body is not None:
                            return build_stmt(tuple(int(v) for v in fin_body["ordinal_path"]), fin_in)
                        if fin_direct_stmts:
                            return build_seq(fin_direct_stmts, fin_in)
                        cfg_gaps.add("cfg_missing_finally_body")
                        return fin_in

                    # A separate cleanup copy preserves each continuation's destination.
                    # Sharing one exit would allow return -> normal continuation cross-edges.
                    resumed_normal = cleanup(normal_tails)
                    for completion in pending:
                        incoming_kind = "exception_edge" if completion.kind == "exception_edge" else "unconditional"
                        resumed = cleanup([(completion.source, incoming_kind, None, None)])
                        for src, ekind, expr, pol in resumed:
                            if ekind in {"true_branch", "false_branch"}:
                                resume_node = make_node(
                                    "statement", fin_item, stmt_text="resume completion", synthetic=True
                                )
                                connect_incoming([(src, ekind, expr, pol)], resume_node.node_id)
                                src = resume_node.node_id
                            transfer(src, completion.kind, completion.target, completion.finally_depth)
                    return resumed_normal
                return normal_tails

            kt_jump, kt_labeled = kotlin_jump_kind(stmt_ord)
            if ntype in RETURN_TYPES or kt_jump == "return":
                if kt_jump == "return" and kt_labeled:
                    note_unmodeled(stmt_ord)
                    unmodeled.add("labeled_return")
                    cfg_gaps.add("cfg_unmodeled_construct:labeled_return")
                    rnode = make_node("return", node, stmt_text=slice_text(node))
                    connect_incoming(incoming, rnode.node_id)
                    return []
                if grammar == "rust":
                    ret_children = named_exec_children(stmt_ord)
                    if len(ret_children) == 1:
                        ret_val_ord = tuple(int(v) for v in ret_children[0]["ordinal_path"])
                        if is_rust_lowerable_expr(ret_val_ord):
                            ret_tails = build_stmt(ret_val_ord, incoming)
                            if not ret_tails:
                                return []
                            stop_ret = {ret_val_ord}
                            rcalls, rdefs, ruses = extract_calls_defs_uses(stmt_ord, stop_ret)
                            note_unmodeled(stmt_ord, stop_ret)
                            rnode = make_node(
                                "return", node, stmt_text=slice_text(node), calls=rcalls, defs=rdefs, uses=ruses
                            )
                            connect_incoming(ret_tails, rnode.node_id)
                            transfer(rnode.node_id, "return_exit", exit_node.node_id, 0)
                            return []
                note_unmodeled(stmt_ord)
                rcalls, rdefs, ruses = extract_calls_defs_uses(stmt_ord, set())
                rnode = make_node("return", node, stmt_text=slice_text(node), calls=rcalls, defs=rdefs, uses=ruses)
                connect_incoming(incoming, rnode.node_id)
                if (catch_targets or finalizers) and rcalls:
                    exceptional(rnode.node_id)
                transfer(rnode.node_id, "return_exit", exit_node.node_id, 0)
                return []

            if ntype in BREAK_TYPES or kt_jump == "break":
                note_unmodeled(stmt_ord)
                labeled = kt_labeled if kt_jump == "break" else is_labeled_jump(stmt_ord)
                bcalls, bdefs, buses = extract_calls_defs_uses(stmt_ord, set())
                if labeled:
                    unmodeled.add("labeled_break")
                    cfg_gaps.add("cfg_unmodeled_construct:labeled_break")
                bnode = make_node("jump", node, stmt_text=slice_text(node), calls=bcalls, defs=bdefs, uses=buses)
                connect_incoming(incoming, bnode.node_id)
                if (catch_targets or finalizers) and bcalls:
                    exceptional(bnode.node_id)
                emit_rust_try_escape(bnode.node_id, stmt_ord)
                if labeled:
                    return []
                if break_fixups:
                    targets, depth = break_fixups[-1]
                    transfer(bnode.node_id, "break_edge", targets, depth)
                else:
                    transfer(bnode.node_id, "break_edge", exit_node.node_id, 0)
                return []

            if ntype in CONTINUE_TYPES or kt_jump == "continue":
                note_unmodeled(stmt_ord)
                labeled = kt_labeled if kt_jump == "continue" else is_labeled_jump(stmt_ord)
                if labeled:
                    unmodeled.add("labeled_continue")
                    cfg_gaps.add("cfg_unmodeled_construct:labeled_continue")
                    cnode = make_node("jump", node, stmt_text=slice_text(node))
                    connect_incoming(incoming, cnode.node_id)
                    return []
                cnode = make_node("jump", node, stmt_text=slice_text(node))
                connect_incoming(incoming, cnode.node_id)
                if loop_headers:
                    target, depth = loop_headers[-1]
                    transfer(cnode.node_id, "continue_edge", target, depth)
                else:
                    transfer(cnode.node_id, "continue_edge", exit_node.node_id, 0)
                return []

            if ntype in FALLTHROUGH_STMT_TYPES:
                fnode = make_node("jump", node, stmt_text="fallthrough")
                connect_incoming(incoming, fnode.node_id)
                return [(fnode.node_id, "fallthrough", None, None)]

            note_unmodeled(stmt_ord)
            scalls, sdefs, suses = extract_calls_defs_uses(stmt_ord, set())
            is_throw_call = any(c in _THROW_CALL_NAMES for c in scalls)
            if ntype in THROW_TYPES or kt_jump == "throw" or is_throw_call:
                tnode = make_node("throw", node, stmt_text=slice_text(node), calls=scalls, defs=sdefs, uses=suses)
                connect_incoming(incoming, tnode.node_id)
                exceptional(tnode.node_id)
                return []

            snode = make_node("statement", node, stmt_text=slice_text(node), calls=scalls, defs=sdefs, uses=suses)
            connect_incoming(incoming, snode.node_id)
            if (catch_targets or finalizers) and scalls:
                exceptional(snode.node_id)
            emit_rust_try_escape(snode.node_id, stmt_ord)
            return [(snode.node_id, "unconditional", None, None)]

        try:
            if body_child is not None:
                body_ord = tuple(int(v) for v in body_child["ordinal_path"])
                tails = build_stmt(body_ord, [(entry_node.node_id, "entry", None, None)])
                for tail_src, ekind, gexpr, gpol in tails:
                    final_kind = "unconditional" if ekind == "entry" else ekind
                    add_edge(tail_src, exit_node.node_id, final_kind, guard_expr=gexpr, guard_pol=gpol)
            else:
                cfg_gaps.add("cfg_missing_function_body")
                add_edge(entry_node.node_id, exit_node.node_id, "entry")
        except _CfgLimitReached:
            truncated = True
            cfg_gaps.add("cfg_node_limit_reached")
        except _CfgEdgeLimitReached:
            truncated = True
            cfg_gaps.add("cfg_edge_limit_reached")

        dom_map = compute_dominators(
            entry_node.node_id, [n.node_id for n in nodes_acc], edges_acc
        )
        guard_dom_map = {} if cfg_gaps else compute_guard_dominators(
            entry_node.node_id, exit_node.node_id, nodes_acc, edges_acc, dom_map
        )
        for n in nodes_acc:
            n.guard_dominators = guard_dom_map.get(n.node_id, ())

        # A repeated finally ordinal has several execution contexts. Only common
        # guards may be attributed to the source occurrence, never one copy's arm.
        branch_source_key_by_id = {
            bn.node_id: (bn.ast_identity or bn.ordinal_path or bn.node_id)
            for bn in nodes_acc
        }

        def guard_occurrence_key(g: GuardDominator) -> tuple[Any, ...]:
            return (
                g.branch_ast_identity or branch_source_key_by_id.get(g.branch_node_id, g.branch_node_id),
                g.branch_arm,
                g.guard_expression,
                g.guard_polarity,
                g.guarded_identifiers,
                g.start_line,
                g.end_line,
                g.early_exit,
            )

        ordinal_guards: dict[tuple[int, ...], set[tuple[Any, ...]]] = {}
        contextual_ordinals: set[tuple[int, ...]] = set()
        for n in nodes_acc:
            if n.kind in {"entry", "exit"} or not n.ordinal_path:
                continue
            gkeys = {guard_occurrence_key(g) for g in n.guard_dominators}
            if n.ordinal_path in ordinal_guards:
                contextual_ordinals.add(n.ordinal_path)
                ordinal_guards[n.ordinal_path].intersection_update(gkeys)
            else:
                ordinal_guards[n.ordinal_path] = gkeys
        fn_sub_ords = subtree_ordinals(fn_ord, fn_ordinal_set)
        ord_guards: dict[tuple[int, ...], tuple[GuardDominator, ...]] = {}
        ord_blocks_full: dict[tuple[int, ...], str] = {}
        for sub_ord in fn_sub_ords:
            probe = sub_ord
            matched_block: str | None = None
            while len(probe) >= len(fn_ord):
                if probe in ord_to_block:
                    matched_block = ord_to_block[probe]
                    break
                if not probe:
                    break
                probe = probe[:-1]
            if matched_block is not None:
                if probe not in contextual_ordinals:
                    ord_blocks_full[sub_ord] = matched_block
                allowed_keys = ordinal_guards.get(probe, set())
                ord_guards[sub_ord] = tuple(
                    g for g in guard_dom_map.get(matched_block, ())
                    if guard_occurrence_key(g) in allowed_keys
                )

        functions_out.append(
            FunctionCfg(
                function_id=fn_id,
                ast_identity=fn_ast_id,
                function_name=fn_name,
                qualified_name=qualified_name,
                language=canonical_lang,
                grammar=grammar,
                source_identity=source_identity,
                path=path,
                file_sha256=file_sha256,
                start_line=fn_start_line,
                end_line=fn_end_line,
                start_byte=fn_sb,
                end_byte=fn_eb,
                ordinal_path=fn_ord,
                entry_node_id=entry_node.node_id,
                exit_node_id=exit_node.node_id,
                nodes=nodes_acc,
                edges=edges_acc,
                dominators={k: tuple(sorted(v)) for k, v in sorted(dom_map.items())},
                ordinal_to_node_id=ord_blocks_full,
                ordinal_guard_dominators=ord_guards,
                parameters=params,
                decorators=decorators,
                is_entrypoint_candidate=is_entry,
                entrypoint_route=route_str,
                truncated=truncated,
                unmodeled_constructs=tuple(sorted(unmodeled)),
                gaps=tuple(sorted(cfg_gaps)),
            )
        )

    functions_out.sort(key=lambda fn: (fn.path, fn.start_byte, fn.end_byte, fn.function_id))
    return FileCfgResult(
        path=path,
        language=canonical_lang,
        grammar=grammar,
        source_identity=source_identity,
        file_sha256=file_sha256,
        functions=functions_out,
        omitted_functions=omitted_functions,
    )


def _atomic_stream_jsonl(path: Path, records: Iterator[Mapping[str, Any]]) -> int:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary = tempfile.mkstemp(prefix=".tmp-", dir=path.parent)
    count = 0
    try:
        with os.fdopen(descriptor, "wb") as stream:
            for record in records:
                stream.write(json.dumps(record, sort_keys=True, separators=(",", ":")).encode("utf-8"))
                stream.write(b"\n")
                count += 1
            stream.flush()
            timed_fsync(stream.fileno())
        os.replace(temporary, path)
    except BaseException:
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass
        raise
    return count


def write_scope_cfg_artifacts(
    *,
    run_root: Path,
    cfg_dir: Path,
    scope_id: str,
    language: str,
    grammar: str,
    target_snapshot: str,
    file_results: Sequence[FileCfgResult],
    consume_results: bool = False,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Write ``cfg-nodes.jsonl``, ``cfg-edges.jsonl``, and ``cfg-manifest.json`` under ``cfg_dir``."""
    cfg_dir.mkdir(parents=True, exist_ok=True)
    nodes_path = cfg_dir / "cfg-nodes.jsonl"
    edges_path = cfg_dir / "cfg-edges.jsonl"
    manifest_path = cfg_dir / "cfg-manifest.json"

    fn_summaries: list[dict[str, Any]] = []
    langs: set[str] = set()

    ordered_files = sorted(file_results, key=lambda r: r.path)
    for fres in ordered_files:
        if fres.functions:
            langs.add(fres.language)
        for fn in fres.functions:
            fn_summaries.append(fn.to_summary())

    def _iter_node_records() -> Iterator[Mapping[str, Any]]:
        for fres in ordered_files:
            for fn in fres.functions:
                for cnode in fn.nodes:
                    yield cnode.to_jsonl_record()
                if consume_results:
                    fn.nodes.clear()

    def _iter_edge_records() -> Iterator[Mapping[str, Any]]:
        for fres in ordered_files:
            for fn in fres.functions:
                for cedge in fn.edges:
                    yield cedge.to_jsonl_record()
                if consume_results:
                    fn.edges.clear()

    nodes_emitted = _atomic_stream_jsonl(nodes_path, _iter_node_records())
    edges_emitted = _atomic_stream_jsonl(edges_path, _iter_edge_records())

    def _ref(p: Path) -> dict[str, Any]:
        return {
            "path": p.relative_to(run_root).as_posix(),
            "sha256": file_sha256(p),
            "size_bytes": p.stat().st_size,
        }

    nodes_ref = _ref(nodes_path)
    edges_ref = _ref(edges_path)
    guards_count = sum(int(item["guard_count"]) for item in fn_summaries)
    counts = {
        "cfg_functions_built": len(fn_summaries),
        "cfg_nodes_emitted": nodes_emitted,
        "cfg_edges_emitted": edges_emitted,
        "cfg_guards_classified": guards_count,
        "cfg_languages": sorted(langs),
        "cfg_partial_functions": sum(bool(item["gaps"]) for item in fn_summaries),
        "cfg_truncated_functions": sum(item["truncated"] for item in fn_summaries),
        "cfg_unmodeled_constructs": sum(len(item["unmodeled_constructs"]) for item in fn_summaries),
    }
    manifest_doc = {
        "schema": CFG_SCHEMA,
        "record_type": "cfg_manifest",
        "scope_id": scope_id,
        "language": language,
        "grammar": grammar,
        "target_snapshot": target_snapshot,
        "counts": counts,
        "nodes_artifact": nodes_ref,
        "edges_artifact": edges_ref,
        "functions": fn_summaries,
    }
    atomic_json(manifest_path, manifest_doc)
    manifest_ref = _ref(manifest_path)
    return {
        "manifest": manifest_ref,
        "nodes": nodes_ref,
        "edges": edges_ref,
    }, counts
