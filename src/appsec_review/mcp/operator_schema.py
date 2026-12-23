"""Operator-only schemas; these are never added to review-worker capabilities."""

from typing import Any

from appsec_review import private_index
from appsec_review.lean.coverage import query as lean_coverage
from appsec_review.owasp_workbench.crosswalk import FORWARD_ID_PATTERN, REVERSE_ID_PATTERN
from appsec_review.retrieval import dfd_controls

TEXT = {"type": "string", "minLength": 1, "maxLength": 2048}
LINE = {"type": "integer", "minimum": 1, "maximum": 2**31 - 1}
JOB = {"type": "string", "pattern": "^[a-z][a-z0-9_]{0,127}$"}
ATTEMPT = {"type": "string", "pattern": "^attempt_[0-9]{4,10}$"}
HASH = {"type": "string", "pattern": "^[0-9a-f]{64}$"}
PAGE = {
    "limit": {"type": "integer", "minimum": 1, "maximum": 100},
    "cursor": {"type": "string", "minLength": 1, "maxLength": 4096},
}


def _tool(name: str, description: str, properties: dict[str, Any],
          required: tuple[str, ...] = (), **constraints: Any) -> dict[str, Any]:
    return {"name": name, "description": description,
            "annotations": {"readOnlyHint": True, "destructiveHint": False, "openWorldHint": False},
            "inputSchema": {"type": "object", "additionalProperties": False,
                            "properties": properties, "required": list(required), **constraints}}


ACCEPTED_OPERATOR_TOOLS = (
    _tool(dfd_controls.QUERY,
          "Page generated DFD control assessments for an exact threat or flow. For a flow, "
          "view=boundary_context returns separate context-only hints, never mitigation evidence.",
          {"subject": {"type": "string", "pattern": rf"^{dfd_controls.SUBJECT}(?![\s\S])"},
           "view": {"type": "string", "enum": list(dfd_controls.VIEWS), "default": "assessment"}, **PAGE},
          ("subject",),
          **{"if": {"required": ["view"], "properties": {"view": {"const": "boundary_context"}}},
             "then": {"properties": {"subject": {"pattern": "^flow:"}}}}),
)

OPERATOR_TOOLS = (
    *ACCEPTED_OPERATOR_TOOLS,
    _tool("lookup_control_crosswalk",
          "Look up a pinned ASVS crosswalk by control (forward) or failure-mode, CWE, CAPEC or "
          "ATT&CK ID (reverse). Reference context only; not target evidence or a mitigation verdict.",
          {"direction": {"type": "string", "enum": ["forward", "reverse"]},
           "identifier": {"type": "string", "minLength": 1, "maxLength": 128},
           "offset": {"type": "integer", "minimum": 0, "maximum": 100000, "default": 0},
           "limit": {"type": "integer", "minimum": 1, "maximum": 25, "default": 10}},
          ("direction", "identifier"),
          **{"if": {"properties": {"direction": {"const": "forward"}}},
             "then": {"properties": {"identifier": {"pattern": rf"^{FORWARD_ID_PATTERN}(?![\s\S])"}}},
             "else": {"properties": {"identifier": {"pattern": rf"^{REVERSE_ID_PATTERN}(?![\s\S])"}}}}),
    _tool("inspect_run", "Inspect the explicitly selected application run, not a Dagster dispatch.", {}),
    _tool("list_jobs", "Page job identities in this run; existence does not imply acceptance.", PAGE),
    _tool("list_attempts", "Page attempts of one exact job, without choosing the latest.",
          {"job_id": JOB, **PAGE}, ("job_id",)),
    _tool("inspect_attempt", "Inspect an exact attempt's structural status and protected failure references.",
          {"job_id": JOB, "attempt_id": ATTEMPT}, ("job_id", "attempt_id")),
    _tool("read_logs", "Page bounded structural pipeline events. Messages and raw details are withheld.",
          {**PAGE, "job_id": JOB, "attempt_id": ATTEMPT,
           "level": {"type": "string", "enum": ["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"]},
           "event_type": {"type": "string", "pattern": "^[A-Z][A-Z0-9_]{0,95}$"}}),
    _tool("inspect_recovery_plan", "Inspect an exact recorded RESUME_PLANNED event, never compute or execute recovery.",
          {"offset": {"type": "integer", "minimum": 0, "maximum": 2**63 - 1}, "sha256": HASH},
          ("offset", "sha256")),
    _tool(private_index.TOOL,
          "What Lean covers in the reviewed code. summary: totals (scope all, component or file). functions: by file, "
          "line, component, kind, level, binary or assumption. function: one function with its models, assumptions, "
          "and what the shipped binaries contain of it. findings: the exact statement or why there is none, its checks, "
          "the decision and what it rests on. earlier_jobs: results of the older Lean jobs. assumptions, "
          "assumption_users: what rests on an assumption. binaries: what was built (role image is what ships). gaps: "
          "what the index does not know. issues: jobs that asked for this index without being allowed to. "
          "Lookup only: cite the artifact a row names, never the index. "
          "Not for reviewing, writing or checking statements, or judging findings.",
          {"mode": {"type": "string", "enum": [*lean_coverage.MODES, "issues"]},
           "scope": {"type": "string", "enum": list(lean_coverage.SCOPES)},
           "path": TEXT, "start_line": LINE, "end_line": LINE, "function": TEXT, "component": TEXT, "finding": TEXT,
           "kind": {"type": "string", "enum": list(lean_coverage.KINDS)}, "level": TEXT, "assumption_id": TEXT,
           "binary": TEXT, "role": {"type": "string", "enum": list(lean_coverage.ROLES)},
           "binary_status": {"type": "string", "enum": list(lean_coverage.BINARY_STATUSES)},
           "code": TEXT, **PAGE},
          ("mode",)),
    _tool("inspect_dagster", "Read one explicitly named Dagster dispatch at the startup-configured endpoint.",
          {"dispatch_id": {"type": "string",
                           "pattern": "^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$"}},
          ("dispatch_id",)),
)
