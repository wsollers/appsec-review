"""Authorization and serialization adapter; retrieval behavior stays in the core."""

from __future__ import annotations

import json
import time
from typing import Any, Iterable, Mapping

from appsec_review import private_index
from appsec_review.mcp.schema import TOOLS
from appsec_review.mcp.owasp import query_owasp_workbench
from appsec_review.retrieval import RetrievalCore
from appsec_review.retrieval.by_name import lookup
from appsec_review.retrieval.core import active_caller
from appsec_review.retrieval.neighborhood import LIST_CODEQL_DATABASES, QUERY_CODEQL_NEIGHBORHOOD
from appsec_review.storage.validation import validation_scope

SCOPED_GRAPH_TOOLS = frozenset({LIST_CODEQL_DATABASES, QUERY_CODEQL_NEIGHBORHOOD})


class RetrievalMcpAdapter:
    def __init__(self, core: RetrievalCore, *, operator: bool = False):
        self.core = core
        self._operator = operator
        tools = TOOLS
        if operator:
            from appsec_review.mcp.operator_schema import ACCEPTED_OPERATOR_TOOLS
            tools = (*tools, *ACCEPTED_OPERATOR_TOOLS)
        self._tools = {item["name"]: item["inputSchema"] for item in tools}

    def call(self, name: str, arguments: Mapping[str, Any], *,
             graph_scopes: Iterable[str] | None = None) -> dict[str, Any]:
        """``graph_scopes`` is not a tool argument: only the capability layer sets it, to restrict the
        CodeQL database cards the two neighborhood tools can see to the scopes a review grants."""
        if not self._operator:
            private_index.log_request(self.core.run_root, name, arguments, job_id=active_caller().get("job_id"))
        if name not in self._tools:
            raise ValueError("unknown MCP retrieval tool")
        if not isinstance(arguments, Mapping):
            raise ValueError("tool arguments must be an object")
        allowed = set(self._tools[name]["properties"])
        unknown = set(arguments) - allowed
        if unknown:
            raise ValueError(f"unknown tool arguments: {sorted(unknown)}")
        if graph_scopes is not None and name not in SCOPED_GRAPH_TOOLS:
            raise ValueError("graph_scopes applies only to the CodeQL neighborhood tools")
        core_snap = getattr(self.core, "_validation_snapshot", None)
        snap_copy = core_snap.copy() if core_snap is not None else None
        method = (lambda **values: query_owasp_workbench(
            self.core.run_root.parent, self.core.run_id, values, snapshot=snap_copy
        )) if name == "query_owasp_workbench" else lookup(self.core, name)
        started = time.monotonic()
        token, invocation = self.core.begin_mcp_invocation(name, arguments)
        try:
            with validation_scope(self.core.run_root, snapshot=snap_copy):
                result = method(**dict(arguments), **({} if graph_scopes is None else {"graph_scopes": list(graph_scopes)}))
        except BaseException as exc:
            self.core.complete_mcp_invocation(token, invocation, error=exc,
                                              duration_ms=max(0, int((time.monotonic() - started) * 1000)))
            raise
        self.core.complete_mcp_invocation(token, invocation, response=result,
                                          duration_ms=max(0, int((time.monotonic() - started) * 1000)))
        return result

    def mcp_result(self, name: str, arguments: Mapping[str, Any]) -> dict[str, Any]:
        result = self.call(name, arguments)
        return {"content": [{"type": "text", "text": json.dumps(result, sort_keys=True)}],
                "structuredContent": result, "isError": False}
