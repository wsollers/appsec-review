"""Budgeted ESBMC checks of the functions that hold scanner findings.

Selection, staging, execution receipts and publication are CBMC's. What differs is the engine: ESBMC
reads the source itself, so each function gets a generated harness, one check per paired input and
unwind limit, and a branch count that shows how much a pass examined.
"""

from collections.abc import Mapping, Sequence
from contextlib import suppress
import copy
from dataclasses import dataclass, field, replace
from functools import cached_property
import json
from pathlib import Path, PurePosixPath
from typing import Any

from appsec_review.container_runtime.executor import ImageMismatchError, ImageUnavailableError, Mount
from appsec_review.jobs.artifacts import ESBMC_RAW
from appsec_review.jobs.cpp_index_scopes import IndexScope
from appsec_review.jobs.job_cbmc_analysis.analysis import (
    Analysis, BudgetExhausted, ExecutionIncomplete, _artifact_identity, _verify_artifact_identity,
    resolve_native_locations,
)
from appsec_review.jobs.job_cbmc_analysis.protocol import (
    CompilePreflight, CompileRejected, OutputRejected, function_entries, preflight_compile_row, source_position,
)
from appsec_review.jobs.job_esbmc_analysis.compat import HEADER, HEADER_SHA256
from appsec_review.jobs.job_esbmc_analysis.harness import (
    Function, Harness, HarnessUnavailable, Listing, build_harness, coverage_text, object_modes, parse_listing,
    stub_text,
)
from appsec_review.jobs.job_esbmc_analysis.protocol import (
    ASSUMPTIONS, FALSE_SAFE_CONDITIONS, FRONTEND, branch_coverage, check_argv, coverage_argv, first_errors,
    judgment, listing_argv, stop_reason, stubbed_functions, with_system_headers,
)
from appsec_review.signing.core import SignatureVerificationError
from appsec_review.storage import atomic_bytes

_COMPAT = "/inputs/compat.h"
_REFUSALS = {
    ImageUnavailableError: ("image_unavailable", "the ESBMC container image is not on this host"),
    ImageMismatchError: ("image_mismatch", "the local ESBMC image is not the one this configuration pins"),
    SignatureVerificationError: ("image_signature_refused", "the ESBMC container image failed signature verification"),
}
_FAILURES = (OutputRejected, ExecutionIncomplete, BudgetExhausted, *_REFUSALS, OSError)
#: Gaps that mean a check did not finish within its limits, as opposed to finding something doubtful.
_UNFINISHED = frozenset({"unwinding_incomplete", "harness_end_unreachable", "engine_stopped_early",
                         "properties_not_checked"})
_UNRESOLVED = {
    "function_missing": "no function with a body in this translation unit contains the finding's lines",
    "function_ambiguous": "more than one function in this translation unit fits the finding's lines equally well",
}
_BASIS_TEXT = {
    "direct": "whether a real caller can supply those inputs is not established",
    "stubbed_callee": "it can depend on values returned by functions without a body, and whether a real "
                      "caller can supply those inputs is not established",
    "arbitrary_object_state": "it starts from arbitrary object contents that real code may never produce",
}


class EngineStopped(ExecutionIncomplete):
    """ESBMC ended without a usable answer; ``code`` is the gap to record."""

    def __init__(self, code: str, detail: str, *, missing_header: bool = False):
        super().__init__(detail)
        self.code = code
        self.missing_header = missing_header


def _gap_code(exc: BaseException) -> str:
    for kind, (code, _) in _REFUSALS.items():
        if isinstance(exc, kind):
            return code
    if isinstance(exc, BudgetExhausted):
        return "time_budget"
    fallback = "execution_limit" if isinstance(exc, ExecutionIncomplete) else type(exc).__name__
    return str(getattr(exc, "code", None) or fallback)


@dataclass(frozen=True, slots=True)
class _Target:
    scope: IndexScope
    root: Path
    preflight: CompilePreflight
    source: str
    language: str
    listing: Listing
    function: Function
    started: float


@dataclass(slots=True)
class _Attempt:
    """One function checked with one object state and one pair of limits."""

    mode: str
    input_limit: int
    unwind: int
    judgment: str
    gaps: list[str]
    reason: str = ""
    parsed: dict[str, Any] | None = None
    harness: Harness | None = None
    harness_artifact: dict[str, Any] | None = None
    stubs: list[str] = field(default_factory=list)
    output: dict[str, Any] | None = None
    execution: dict[str, Any] | None = None
    coverage: dict[str, Any] | None = None

    @property
    def search_complete(self) -> bool:
        return self.parsed is not None and not _UNFINISHED & set(self.gaps)

    @property
    def unfinished(self) -> bool:
        """Whether the limits, rather than something ESBMC found, kept this check from an answer."""
        return self.judgment != "counterexample_candidate" and (
            self.parsed is None or set(self.gaps) <= _UNFINISHED)

    @property
    def fully_covered(self) -> bool:
        return self.coverage is not None and self.coverage["reached"] >= self.coverage["branches"]

    def outcome(self) -> dict[str, Any]:
        return {"object_state": self.mode, "judgment": self.judgment, "input_limit": self.input_limit,
                "unwind": self.unwind, "gaps": sorted(set(self.gaps)),
                "search_complete": self.search_complete, "branch_coverage": self.coverage}


class EsbmcAnalysis(Analysis):
    label = "ESBMC"
    raw_artifact = ESBMC_RAW
    assumptions = ASSUMPTIONS
    # A deadline can still leave a partial results table on record.
    deadline_exit_codes = frozenset()

    def __init__(self, unit: Any, settings: Any, **options: Any):
        super().__init__(unit, settings, **options)
        self._observed_image: str | None = None
        self._rounds: list[dict[str, Any]] = []
        self._inputs = 0

    # --- container admission -------------------------------------------------------------------

    @property
    def image_id(self) -> str | None:
        return self._observed_image

    @cached_property
    def _host_pins(self) -> Mapping[str, Any]:
        """Image IDs the run's resolved configuration binds; a host without one is not an error."""
        with suppress(OSError, ValueError, KeyError, TypeError):
            document = json.loads((self.unit.job.run_root / "data/configuration/resolved.json").read_text("utf-8"))
            return dict(document["configuration_host_pins"]["document"]["images"])
        return {}

    def _admitted_tool(self, catalog: Any) -> Any:
        tool = catalog.tool(self.settings.tool_id)
        expected = self._observed_image or self._host_pins.get(tool.tag)
        return replace(tool, expected_image_id=str(expected)) if expected else tool

    def _confirm_image(self, image_id: str) -> None:
        if self._observed_image not in {None, image_id}:
            raise ImageMismatchError("the ESBMC image changed during the job")
        self._observed_image = image_id

    def _request_options(self, argv: tuple[str, ...], expected_counterexample: bool) -> dict[str, Any]:
        memory = f"{self.settings.memory_mib}m"
        # ESBMC reports parse errors, exhausted memory and its own crashes through the exit code.
        # Each is a recorded gap, never a failed job.
        return {"tool_id": self.settings.tool_id, "memory": memory, "memory_swap": memory,
                "accepted_exit_codes": frozenset(range(256))}

    def execute(self, *args: Any, **options: Any):
        try:
            return super().execute(*args, **options)
        except tuple(_REFUSALS) as exc:
            code = _gap_code(exc)
            reason = next(reason for name, reason in _REFUSALS.values() if name == code)
            self.refusal = (code, f"{reason}: {str(exc)[:400]}")
            raise

    def can_reuse_without_staging(self, *_args: Any, **_options: Any) -> tuple[None, bool]:
        return None, False

    # --- running ESBMC --------------------------------------------------------------------------

    def _write_input(self, name: str, text: str) -> tuple[Path, dict[str, Any]]:
        self._inputs += 1
        path = self.root / "inputs" / f"{self._inputs:05d}-{name}"
        path.parent.mkdir(parents=True, exist_ok=True)
        atomic_bytes(path, text.encode("utf-8"))
        path.chmod(0o644)
        return path, _artifact_identity(self.unit.job.run_root, path)

    @cached_property
    def _compat(self) -> Path:
        return self._write_input("compat.h", HEADER)[0]

    def _run(self, scope: IndexScope, root: Path, preflight: CompilePreflight, argv: tuple[str, ...],
             unit_path: Path, unit_mount: str) -> tuple[int | None, str]:
        result, stdout, _, _ = self.execute(
            root, argv, working_directory=preflight.working_directory,
            extra_mounts=(*self._compile_mounts(scope, root), Mount(self._compat, _COMPAT),
                          Mount(unit_path, unit_mount)))
        # ESBMC writes everything but its version line to stderr.
        stderr = _verify_artifact_identity(self.unit.job.run_root, self.calls[-1]["stderr"]).read_bytes()
        return result.exit_code, (stdout + stderr).decode("utf-8", "replace")

    def _listing(self, scope: IndexScope, root: Path, preflight: CompilePreflight, source: str,
                 language: str) -> Listing:
        suffix = ".c" if language == "c" else ".cpp"
        path, _ = self._write_input(f"listing{suffix}", stub_text(source))
        mount = f"/inputs/listing{suffix}"
        tables = []
        for symbols in (True, False):
            exit_code, text = self._run(
                scope, root, preflight, listing_argv(preflight, mount, _COMPAT, symbols=symbols), path, mount)
            stop = stop_reason(text, exit_code)
            if stop is not None or exit_code != 0:
                raise EngineStopped(stop or "tool_error", "ESBMC could not read this translation unit: "
                                    + ("; ".join(first_errors(text)) or f"exit {exit_code}"),
                                    missing_header="' file not found" in text)
            tables.append(text)
        return parse_listing(tables[0], tables[1], language=language)

    def _system_headers(self, scope: IndexScope) -> tuple[str, ...]:
        """Container paths of the headers the C++ build job kept from the build image."""
        sysroot = self._verify_scope_support_dirs(scope)["sysroot"]
        include = sysroot / "usr/include" if sysroot is not None else None
        if include is None or not include.is_dir():
            return ()
        platform = sorted(path.name for path in include.glob("*-linux-*") if path.is_dir())
        return tuple(str(PurePosixPath("/target/sysroot/usr/include", name)) for name in (*platform, ""))

    def _read_unit(self, scope: IndexScope, root: Path, preflight: CompilePreflight, source: str,
                   language: str) -> tuple[CompilePreflight, Listing]:
        """List the unit; if a header is missing, try once more with the build image's headers.

        Those headers include a C library that ESBMC models itself, so they stay off the path of
        every unit that can be read without them.
        """
        try:
            return preflight, self._listing(scope, root, preflight, source, language)
        except EngineStopped as exc:
            headers = self._system_headers(scope) if exc.missing_header else ()
            if not headers:
                raise
        preflight = with_system_headers(preflight, headers)
        return preflight, self._listing(scope, root, preflight, source, language)

    def _within_function_budget(self, target: _Target) -> None:
        if self.clock() - target.started >= self.settings.function_timeout_seconds:
            raise EngineStopped("function_time_budget", "the time budget for this function is exhausted")

    def _check(self, target: _Target, mode: str, limit: int, unwind: int) -> _Attempt:
        attempt = _Attempt(mode, limit, unwind, "inconclusive", [])
        first_call = len(self.calls)
        try:
            attempt.harness = harness = build_harness(
                target.listing, target.function.symbol, source=target.source, language=target.language,
                input_limit=limit, mode=mode)
            attempt.mode = harness.object_state
            self._within_function_budget(target)
            suffix = ".c" if target.language == "c" else ".cpp"
            path, attempt.harness_artifact = self._write_input(f"harness{suffix}", harness.text)
            mount = f"/inputs/harness{suffix}"
            exit_code, text = self._run(
                target.scope, target.root, target.preflight,
                check_argv(target.preflight, mount, _COMPAT, unwind=unwind,
                           memory_mib=self.settings.memory_mib * 3 // 4), path, mount)
            attempt.stubs = stubbed_functions(text)
            stop = stop_reason(text, exit_code)
            if stop is not None and "** Results:" not in text:
                raise EngineStopped(stop, "; ".join(first_errors(text)) or f"ESBMC stopped: {stop}")
            parsed = judgment(
                text, exit_code, target_functions=target.listing.names(target.listing.reachable(target.function.symbol)),
                call_line=harness.call_line, max_properties=self.settings.max_properties,
                max_trace_steps=self.settings.max_trace_steps,
                max_trace_value_chars=self.settings.max_trace_value_chars)
            self._locate(target, parsed)
            attempt.parsed, attempt.judgment = parsed, parsed["judgment"]
            attempt.gaps = [*parsed["gaps"], *([stop] if stop is not None else [])]
        except HarnessUnavailable as exc:
            attempt.judgment, attempt.gaps, attempt.reason = (
                "not_attempted", [str(exc)], "no harness can call this kind of function")
        except _FAILURES as exc:
            started = len(self.calls) > first_call
            attempt.judgment = "inconclusive" if started else "not_attempted"
            attempt.gaps, attempt.reason = [_gap_code(exc)], str(exc)[:500]
        if len(self.calls) > first_call:
            attempt.output, attempt.execution = self.calls[-1]["stderr"], self.calls[-1]["receipt"]
        self._note_round("check", attempt, attempt.judgment, attempt.gaps, attempt.reason,
                         ran=len(self.calls) > first_call)
        return attempt

    def _locate(self, target: _Target, parsed: dict[str, Any]) -> None:
        """Resolve locations; a failure inside a library model is placed on the function that led there."""
        function = target.function
        for prop in parsed["properties"]:
            if (prop["status"] == "FAILURE" and prop["kind"] == "safety" and prop["source"] is None
                    and not prop["outside_target"] and not prop["model_value"]):
                prop["source"] = source_position({"file": function.file, "line": function.start})
                prop["source_basis"] = "enclosing_function"
        resolve_native_locations(parsed, target.scope, target.root, run_root=self.unit.job.run_root,
                                 line_counts_cache=self._line_counts)

    def _cover(self, target: _Target, attempt: _Attempt) -> None:
        """Count the branches the passing check's inputs reach; a pass that skips code is not a clean one."""
        function = target.function
        assert attempt.harness is not None
        if not function.branches:
            attempt.coverage = {"branches": 0, "reached": 0, "unreached_lines": [], "omitted_lines": 0}
            return
        first_call = len(self.calls)
        gaps, reason = [], ""
        try:
            if function.file != target.source:
                # ESBMC instruments only the file its unit is named after, and refuses header names.
                raise EngineStopped("branch_coverage_unavailable", "ESBMC cannot count branches in a header")
            self._within_function_budget(target)
            name = PurePosixPath(target.source).name
            path, _ = self._write_input("coverage" + PurePosixPath(name).suffix,
                                        coverage_text(attempt.harness, target.source))
            mount = f"/inputs/cov/{name}"
            exit_code, text = self._run(
                target.scope, target.root, target.preflight,
                coverage_argv(target.preflight, mount, _COMPAT, unwind=attempt.unwind,
                              memory_mib=self.settings.memory_mib * 3 // 4), path, mount)
            attempt.coverage = branch_coverage(text, function)
            if attempt.coverage is None:
                raise EngineStopped("branch_coverage_unavailable",
                                    f"the branch count did not finish: {stop_reason(text, exit_code) or 'no report'}")
        except _FAILURES as exc:
            gaps, reason = ["branch_coverage_unavailable"], str(exc)[:500]
        self._note_round("branch_coverage", attempt, None, gaps, reason, ran=len(self.calls) > first_call)

    def _note_round(self, kind: str, attempt: _Attempt, result: str | None, gaps: Sequence[str], reason: str, *,
                    ran: bool) -> None:
        self._rounds.append({
            "kind": kind, "object_state": attempt.mode, "input_limit": attempt.input_limit, "unwind": attempt.unwind,
            "status": "not_attempted" if not ran else "validated" if not reason else "failed",
            "judgment": result, "gaps": list(gaps), **({"reason": reason} if reason else {}),
            **({"output": self.calls[-1]["stderr"], "execution": self.calls[-1]["receipt"]} if ran else {})})

    # --- choosing what a function's checks establish --------------------------------------------

    def _best(self, target: _Target, mode: str) -> _Attempt:
        """Raise the limits until a failure, full branch coverage or a check that does not finish."""
        limits = list(zip(self.settings.input_limits, self.settings.unwind_limits))
        kept: _Attempt | None = None
        for position, (limit, unwind) in enumerate(limits):
            attempt = self._check(target, mode, limit, unwind)
            final = position + 1 == len(limits)
            if attempt.judgment == "bounded_pass":
                kept = attempt
                if position or final:
                    self._cover(target, kept)
                    if kept.fully_covered:
                        break
            elif kept is not None and attempt.unfinished:
                # The smaller limits were decided; say that the larger ones were not.
                kept.gaps.append("larger_bound_incomplete")
                break
            elif final or not (attempt.parsed is not None and attempt.parsed["retry_unwind"]):
                return attempt
        assert kept is not None
        if kept.coverage is None and not any(
                round_["kind"] == "branch_coverage" and round_["unwind"] == kept.unwind
                and round_["object_state"] == kept.mode for round_ in self._rounds):
            self._cover(target, kept)
        if kept.coverage is None:
            kept.gaps.append("branch_coverage_unavailable")
        elif not kept.fully_covered:
            kept.gaps.append("branches_not_reached")
        return kept

    @staticmethod
    def _basis(attempt: _Attempt) -> str:
        if attempt.mode == "arbitrary":
            return "arbitrary_object_state"
        return "stubbed_callee" if attempt.stubs else "direct"

    def _reason(self, attempt: _Attempt, result: str) -> str:
        if result == "counterexample_candidate":
            return ("ESBMC found bounded inputs that break a checked property; "
                    + _BASIS_TEXT[self._basis(attempt)] + ".")
        if result == "bounded_pass":
            coverage = attempt.coverage
            reached = ("how many branches this examined is unknown" if coverage is None else
                       "the function has no branches" if not coverage["branches"] else
                       f"{coverage['reached']} of {coverage['branches']} branch outcomes were reached")
            return (f"No checked error for inputs up to {attempt.input_limit} elements and loops up to "
                    f"{attempt.unwind} iterations; {reached}. This does not prove the function safe: larger inputs "
                    "were not examined, and an overrun from one struct member into another can be missed.")
        return attempt.reason or "ESBMC did not decide this function within the recorded limits."

    def _function(self, target: _Target, entry: Mapping[str, Any], row: Mapping[str, Any],
                  listing_calls: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
        self._rounds = []
        first_call = len(self.calls)
        outcomes: list[_Attempt] = []
        for mode in object_modes(target.listing, target.function.symbol):
            outcomes.append(self._best(target, mode))
            if outcomes[-1].judgment == "counterexample_candidate":
                break
        chosen = outcomes[-1]
        result, gaps = chosen.judgment, list(chosen.gaps)
        if len(outcomes) > 1 and result not in {"counterexample_candidate", "bounded_pass"}:
            # A fresh object is one state among many, so its pass cannot stand for the others.
            if outcomes[0].parsed is not None and (outcomes[0].judgment == "bounded_pass" or chosen.parsed is None):
                chosen = outcomes[0]
            result = "inconclusive" if any(item.judgment != "not_attempted" for item in outcomes) else result
            gaps = [gap for item in outcomes for gap in item.gaps]
        function = target.function
        dependencies = target.listing.dependencies(function.symbol)
        capped: dict[str, Any] = {"indirect_calls": dependencies["indirect_calls"]}
        for name in ("stubbed", "modelled"):
            values = list(dependencies[name])  # type: ignore[call-overload]
            capped[name] = values[:self.settings.max_dependencies]
            capped[f"omitted_{name}"] = max(0, len(values) - self.settings.max_dependencies)
        harness = chosen.harness
        parsed = chosen.parsed or {}
        record = self.record(
            target.scope, entry["seeds"], result, "", engine="esbmc", library_model={"header_sha256": HEADER_SHA256},
            function="::".join(function.path) if function.path else function.name,
            function_symbol=function.symbol,
            accepted_compile_database=dict(target.scope.compile_database),
            normalized_compile_arguments=list(row["arguments"]),
            admitted_compile_arguments=list(target.preflight.argv),
            replaced_build_arguments=list(target.preflight.replaced),
            executions=copy.deepcopy([*listing_calls, *self.calls[first_call:]]))
        record.update({name: parsed[name] for name in (
            "properties", "property_count", "candidate_count", "end_reached", "exception_exit") if name in parsed})
        if result != "counterexample_candidate":
            record["candidate_count"] = 0
        record.update(
            gaps=sorted(set(gaps)),
            object_states=[item.outcome() for item in outcomes],
            bounds={"input_limit": chosen.input_limit, "unwind": chosen.unwind, "object_state": chosen.mode,
                    "search_complete": chosen.search_complete},
            branch_coverage=chosen.coverage,
            dependencies=capped, stubs_reached=chosen.stubs[:self.settings.max_dependencies],
            omitted_stubs_reached=max(0, len(chosen.stubs) - self.settings.max_dependencies),
            native_complete="engine_stopped_early" not in chosen.gaps)
        if harness is not None:
            record.update(input_limits=list(harness.input_limits),
                          assumptions=[*ASSUMPTIONS, *harness.assumptions], harness=chosen.harness_artifact)
        if result == "counterexample_candidate":
            record["counterexample_basis"] = self._basis(chosen)
        else:
            record["false_safe_conditions"] = list(FALSE_SAFE_CONDITIONS)
        if chosen.parsed is not None:
            record.update(native_output=chosen.output, native_execution=chosen.execution)
        record["reason"] = self._reason(chosen, result)
        self._finish_record(record, sorted({round_["unwind"] for round_ in self._rounds if "execution" in round_}),
                            self._rounds)
        return record

    def translation_unit(self, scope: IndexScope, row: Mapping[str, Any], seeds: Sequence[Mapping[str, Any]],
                         target: Path, *, preflight: CompilePreflight | None = None,
                         dedup_key: str | None = None) -> list[dict[str, Any]]:
        first_call = len(self.calls)
        try:
            preflight = preflight or preflight_compile_row(row, project_root=scope.root, frontend=FRONTEND)
            source = preflight.argv[-1]
            language = "c" if source.lower().endswith(".c") else "c++"
            preflight, listing = self._read_unit(scope, target, preflight, source, language)
            entries, unresolved = function_entries(listing.compact(), seeds,
                                                   max_instructions=self.settings.max_instructions)
        except (CompileRejected, *_FAILURES) as exc:
            kind = ("not_attempted" if isinstance(exc, (CompileRejected, BudgetExhausted, *_REFUSALS))
                    else "inconclusive")
            return [self.record(scope, seeds, kind, self.refusal[1] if self.refusal else str(exc)[:500],
                                executions=copy.deepcopy(self.calls[first_call:]), gaps=[_gap_code(exc)])]
        listing_calls = copy.deepcopy(self.calls[first_call:])
        records = [self.record(scope, [seed], "not_attempted", _UNRESOLVED[seed["reason"]], gaps=[seed["reason"]])
                   for seed in unresolved]
        for entry in entries:
            if self.function_count >= self.settings.max_functions:
                records.append(self.record(scope, entry["seeds"], "not_attempted", "function budget exhausted",
                                           function=entry["function"], gaps=["function_budget"]))
                continue
            self.function_count += 1
            records.append(self._function(
                _Target(scope, target, preflight, source, language, listing, listing.functions[entry["function"]],
                        self.clock()), entry, row, listing_calls))
        return records
