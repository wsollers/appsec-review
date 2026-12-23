"""ESBMC's command line and bounded text output, independent of Docker and the runtime.

ESBMC's JSON report embeds every source file it read, so the results table and counterexamples are
parsed from the text output. The table is checked against the totals ESBMC prints under it.
"""

from collections.abc import Collection, Sequence
from dataclasses import replace
import re
from typing import Any

from appsec_review.jobs.job_cbmc_analysis.protocol import (
    CompilePreflight, CompileRejected, Frontend, OutputRejected, source_position,
)
from appsec_review.jobs.job_esbmc_analysis.harness import (
    END_MARKER, ENTRY_POINT, MODEL_ROOTS, THROW_MARKER, Function,
)


IMPLEMENTATION = "appsec-review/esbmc-analysis/1"
EXECUTABLE = "/usr/bin/esbmc"
CHECKS = ("array and heap bounds", "pointer validity", "division by zero", "signed overflow",
          "undefined shift", "uninitialised variables", "loop and recursion unwinding")
ASSUMPTIONS = (
    "A generated harness calls the function once; caller preconditions and attacker reachability are not established.",
    "Original accepted translation unit parsed by ESBMC's Clang front end with ESBMC's C and C++ library models.",
    "Only the recorded checks, input limits and unwind limits were analyzed.",
    "Neither bounded passes nor counterexample candidates confirm or dismiss a finding.",
)
#: Known ways ESBMC can report no bug where one exists. Recorded with every result.
FALSE_SAFE_CONDITIONS = (
    "Inputs, loops or recursion beyond the recorded limits were not examined.",
    "A function without a body returns any value but changes nothing it was given a pointer to.",
    "A pointer taken without a length gets a buffer of the recorded input limit, which can be larger than real callers pass.",
    "A length next to a pointer is read as a number of elements; if it counts bytes, the buffer is larger than real callers pass.",
    "An overrun from one struct member into another can be missed: ESBMC does not report it for a memset of constant size.",
    "Branches listed as not reached were never executed, so nothing after them was examined.",
    "ESBMC's C and C++ library models are simplified and can hide errors in how the library is used.",
    "ESBMC documents constructor and destructor ordering errors that can make a faulty program verify.",
    "Global and static variables start from their initial values, not from a state earlier calls left.",
    "Code compiled out by the recorded build options, inline assembly and other threads were not examined.",
)
#: Failures that are undefined or surprising but do not show an invalid memory access by themselves.
WEAK_CLASSES = {
    "pointer_relation": "pointer_comparison_outside_object",
    "pointer_arithmetic": "pointer_arithmetic_outside_object",
    "float_overflow": "floating_point_overflow",
    "type": "incompatible_type_access",
}

_CPP_STANDARD = re.compile(r"-std=(?:c|gnu)\+\+(?:98|03|0x|11|1y|14|1z|17|2a|20|2b|23)")
_OLD_C = re.compile(r"-std=(?:(?:c|gnu)(?:89|90)|iso9899:(?:1990|199409))")
_EXTRA_FLAGS = re.compile(
    r"-f(?:no-)?(?:exceptions|rtti|plt|semantic-interposition|threadsafe-statics|sized-deallocation"
    r"|stack-clash-protection|asynchronous-unwind-tables|unwind-tables|lto|math-errno|trapping-math)"
    r"|-flto=[A-Za-z0-9]+|-stdlib=lib(?:std)?c\+\+|-f(?:file|debug|macro)-prefix-map=.+")
_COMPILER_MACRO = re.compile(r"__.*|linux|unix|i386")


def _command(source: str, admitted: Sequence[str]) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """Project an admitted compile command onto ESBMC's options; name every flag it has no form for."""
    includes: dict[str, list[str]] = {"-iquote": [], "-I": [], "-isystem": [], "-idirafter": []}
    defines: dict[str, str] = {}
    forced: list[str] = []
    ignored: list[str] = []
    standard = "gnu17" if source.lower().endswith(".c") else "gnu++17"
    width: list[str] = []
    unsigned_char = False
    index = 0
    while index < len(admitted):
        flag = admitted[index]
        index += 1
        if flag in {"-D", "-U", "-include", "-imacros", *includes}:
            operand = admitted[index]
            index += 1
        elif flag.startswith(("-D", "-U", "-I")):
            flag, operand = flag[:2], flag[2:]
        else:
            operand = ""
        if flag == "-imacros":
            raise CompileRejected("ESBMC has no form of -imacros")
        if flag == "-include":
            forced.extend(("--include-file", operand))
        elif flag in includes:
            includes[flag].append(operand)
        elif flag == "-D":
            defines[re.split(r"[=(]", operand, maxsplit=1)[0]] = operand
        elif flag == "-U":
            if defines.pop(operand, None) is None and _COMPILER_MACRO.fullmatch(operand):
                raise CompileRejected(f"ESBMC cannot undefine the compiler macro {operand[:160]}")
        elif flag.startswith("-std="):
            standard = flag[5:]
            if _OLD_C.fullmatch(flag):
                # ESBMC's own C headers need C99.
                ignored.append(flag)
                standard = "gnu99"
        elif flag in {"-m32", "-m64"}:
            width = ["--32"] if flag == "-m32" else []
        elif flag in {"-funsigned-char", "-fno-signed-char", "-fsigned-char", "-fno-unsigned-char"}:
            unsigned_char = flag in {"-funsigned-char", "-fno-signed-char"}
        else:
            ignored.append(flag)
    options = [option for name in ("-iquote", "-I", "-isystem") for path in includes[name] for option in ("-I", path)]
    options += [option for path in includes["-idirafter"] for option in ("--idirafter", path)]
    options += [option for value in defines.values() for option in ("-D", value)]
    options += ["--std", standard, *width, *(["--funsigned-char"] if unsigned_char else []), *forced]
    return (EXECUTABLE, *options, source), tuple(ignored)


FRONTEND = Frontend(
    label="ESBMC", cpp_standard=_CPP_STANDARD, cpp_standards_text="C++98 to C++23",
    missing_cpp_standard=None, extra_flags=_EXTRA_FLAGS, command=_command,
    searches_forced_includes=True)


def with_system_headers(preflight: CompilePreflight, directories: Sequence[str]) -> CompilePreflight:
    """Search ``directories`` after every other include path, ESBMC's own library models included."""
    options = [option for path in directories for option in ("--idirafter", path)]
    return replace(preflight, argv=(*preflight.argv[:-1], *options, preflight.argv[-1]))


def _unit(preflight: CompilePreflight, unit: str, compat: str) -> list[str]:
    """The compile options with the harness or stub in place of the source file."""
    return [EXECUTABLE, unit, "--include-file", compat, *preflight.argv[1:-1],
            "-f", "no-access-control", "--function", ENTRY_POINT, "--color", "never"]


def listing_argv(preflight: CompilePreflight, unit: str, compat: str, *, symbols: bool) -> tuple[str, ...]:
    return (*_unit(preflight, unit, compat), "--symbol-table-only" if symbols else "--goto-functions-only")


def check_argv(preflight: CompilePreflight, unit: str, compat: str, *, unwind: int, memory_mib: int) -> tuple[str, ...]:
    wrap = [flag for flag in preflight.normalized_flags if flag in {"-fwrapv", "-fno-wrapv"}]
    overflow = [] if wrap[-1:] == ["-fwrapv"] else ["--overflow-check"]
    return (*_unit(preflight, unit, compat), "--bitwuzla", "--multi-property", *overflow, "--ub-shift-check",
            "--uninitialised-vars-check", "--no-align-check", "--memlimit", f"{memory_mib}m",
            "--unwind", str(unwind))


def coverage_argv(preflight: CompilePreflight, unit: str, compat: str, *, unwind: int, memory_mib: int) -> tuple[str, ...]:
    """Measure which branches the bounded inputs reach.

    ESBMC instruments only files whose base name matches the unit's, so ``unit`` must be named after
    the target source.
    """
    options = _unit(preflight, unit, compat)
    entry = options.index("--function")
    del options[entry:entry + 2]
    return (*options, "--bitwuzla", "--branch-coverage-claims", "--no-align-check", "--memlimit", f"{memory_mib}m",
            "--unwind", str(unwind))


_REACHED = re.compile(r"^  (\S.*)\tfile (/.+?) line (\d+)(?: column (\d+))?(?: function .*)?$")


def branch_coverage(text: str, function: Function, *, max_lines: int = 32) -> dict[str, Any] | None:
    """Branch outcomes of ``function`` that some bounded input reached, or None without a report.

    ESBMC lists only branches its search arrived at, so the total comes from the GOTO listing. A
    conditional expression has no branch of its own there and is counted once it is reached.
    """
    found = re.search(r"^\[Coverage\]\n\nBranches : \d+\nReached : (\d+)\n", text, re.M)
    if found is None:
        return None
    reached: dict[tuple[int, int], set[str]] = {}
    lines = text[found.end():].splitlines()[:int(found.group(1))]
    for match in map(_REACHED.match, lines):
        if match is None:
            raise OutputRejected("ESBMC coverage report has an unrecognized line")
        if match.group(2) == function.file and function.start <= int(match.group(3)) <= function.end:
            place = (int(match.group(3)), int(match.group(4) or 0))
            reached.setdefault(place, set()).add(match.group(1))
    total = {place: max(2 * function.branches.get(place, 1), len(reached.get(place, ())))
             for place in {*function.branches, *reached}}
    missed = sorted({place[0] for place, count in total.items() if len(reached.get(place, ())) < count})
    return {"branches": sum(total.values()), "reached": sum(map(len, reached.values())),
            "unreached_lines": missed[:max_lines], "omitted_lines": max(0, len(missed) - max_lines)}


def stop_reason(text: str, exit_code: int | None) -> str | None:
    """Why ESBMC ended without deciding its properties, or None when it reached a verdict."""
    if exit_code in {124, 137}:
        return "timeout"
    if exit_code in {0, 1}:
        return None
    if "PARSING ERROR" in text:
        return "parse_error"
    if re.search(r"out of memory", text, re.I):
        return "memory_limit"
    return "conversion_error" if "CONVERSION ERROR" in text else "tool_error"


def first_errors(text: str, limit: int = 3) -> list[str]:
    lines = [line.strip() for line in text.splitlines() if re.search(r"(?:: (?:fatal )?error:|^ERROR:)", line)]
    return [line[:300] for line in lines[:limit]]


def stubbed_functions(text: str) -> list[str]:
    """Functions the check reached and found no body for."""
    found = re.findall(r"^WARNING: no body for function (?:c:@(?:[NS]@\w+@)*F@)?([^\s#]+)", text, re.M)
    return sorted(set(found))


_ROW = re.compile(r"^  (PASSED|FAILED|NOT CHECKED|UNKNOWN)\s+\[(.+?)\]\s+line\s+(\d+)\s+(.*)$")
_TOTAL = re.compile(r"^\*\* (\d+) of (\d+) properties failed")
_FILE = re.compile(r"^(/.+?)(?:, function (.*))?$")
_STATE = re.compile(r"^State \d+ file (.+?) line (\d+)(?: column \d+)?(?: function (.*?))? thread \d+$")
_PLACE = re.compile(r"^  (?:called from )?file (.+?) line (\d+)(?: column \d+)?(?: function (.*))?$")
_ASSIGNMENT = re.compile(r"^  (\S.*?) = (.*)$")
_STATUS = {"PASSED": "SUCCESS", "FAILED": "FAILURE", "NOT CHECKED": "NOT_CHECKED", "UNKNOWN": "UNKNOWN"}
_CLASSES = (
    ("uncaught exception", "exception"),
    ("arithmetic overflow on floating-point", "float_overflow"),
    ("arithmetic overflow", "overflow"), ("Cast arithmetic overflow", "overflow"),
    ("undefined behavior on shift", "shift"),
    ("division by zero", "division"),
    ("use of uninitialized variable", "uninitialised"),
    ("Relational comparison between pointers", "pointer_relation"),
    ("pointer arithmetic out of bounds", "pointer_arithmetic"),
    ("dereference failure: Object accessed with incompatible base type", "type"),
    ("dereference failure: array bounds violated", "bounds"),
    ("dereference failure: Access to object out of bounds", "bounds"),
    ("array bounds violated", "bounds"),
    ("dereference failure: invalidated dynamic object", "memory"),
    ("Operand of free", "memory"),
    ("dereference failure", "pointer"),
)


def _class(description: str) -> str:
    return next((name for prefix, name in _CLASSES if description.startswith(prefix)), "assertion")


def _counterexamples(lines: Sequence[str]) -> list[dict[str, Any]]:
    """Each counterexample's steps, the place that failed and the places it was called from."""
    found: list[dict[str, Any]] = []
    current: dict[str, Any] | None = None
    state: tuple[str, int, str | None] | None = None
    violated = False
    for line in lines:
        if line == "[Counterexample]":
            current = {"steps": [], "places": [], "message": None}
            found.append(current)
            state, violated = None, False
        elif current is None or current["message"] is not None:
            continue
        elif line == "Violated property:":
            violated = True
        elif violated:
            place = _PLACE.match(line)
            if place is not None:
                current["places"].append((place.group(1), int(place.group(2)), place.group(3)))
            elif line.strip():
                current["message"] = line.strip()
        elif (match := _STATE.match(line)) is not None:
            state = (match.group(1), int(match.group(2)), match.group(3))
        elif state is not None and (match := _ASSIGNMENT.match(line)) is not None:
            value = re.sub(r" \([01 ]+\)$", "", match.group(2))
            current["steps"].append((state, match.group(1), value))
    return [item for item in found if item["message"] is not None]


def _is_model(path: str) -> bool:
    return path.startswith(MODEL_ROOTS)


def judgment(text: str, exit_code: int | None, *, target_functions: Collection[str], call_line: int,
             max_properties: int, max_trace_steps: int = 24, max_trace_value_chars: int = 200) -> dict[str, Any]:
    """Turn one check into CBMC's normalized result shape.

    The harness ends with an assertion that must fail. When it does not, no input reached the end of
    the call, so the other properties say nothing and the result is never a pass. ``call_line`` is the
    harness line holding the call: ESBMC leaves the target's own frame out when a library model builds
    its return value, so a model failure reached from that line happened inside the target.
    """
    lines = text.splitlines()
    try:
        start = lines.index("** Results:")
    except ValueError:
        raise OutputRejected("ESBMC output has no results table") from None
    rows: list[tuple[str, str, str, int, str]] = []
    file = ""
    total: re.Match[str] | None = None
    for line in lines[start + 1:]:
        if (row := _ROW.match(line)) is not None:
            rows.append((file, row.group(1), row.group(2), int(row.group(3)), row.group(4)))
        elif (total := _TOTAL.match(line)) is not None:
            break
        elif (header := _FILE.match(line)) is not None:
            file = header.group(1)
        elif not line.strip():
            file = ""  # The rows that follow have no location.
        else:
            raise OutputRejected("ESBMC results table has an unrecognized line")
    if total is None or not rows or len(rows) > max_properties:
        raise OutputRejected("ESBMC results table is empty, incomplete or exceeds its bound")
    failures = sum(row[1] == "FAILED" for row in rows)
    if (failures, len(rows)) != (int(total.group(1)), int(total.group(2))):
        raise OutputRejected("ESBMC results table contradicts its own totals")
    verdicts = {line for line in lines[start:] if line.startswith("VERIFICATION ")}
    partial = exit_code not in {0, 1}
    if not partial and verdicts != {"VERIFICATION FAILED" if failures else "VERIFICATION SUCCESSFUL"}:
        raise OutputRejected("ESBMC verdict contradicts its results table")

    pending = _counterexamples(lines[:start])
    normalized: list[dict[str, Any]] = []
    identifiers: set[str] = set()
    end_reached = exception_exit = False
    gaps: set[str] = set()
    for ordinal, (path, status, name, line_number, description) in enumerate(rows):
        failed = status == "FAILED"
        match = next((item for item in pending if failed
                      and (item["places"][0][:2] if item["places"] else ("", 0)) == (path, line_number)
                      and description.startswith(item["message"])), None)
        if match is not None:
            pending.remove(match)
        if description.startswith(END_MARKER):
            end_reached = failed
            continue
        if description.startswith(THROW_MARKER):
            exception_exit = failed
            continue
        kind = "unwinding" if re.match(r"(?:recursion )?unwinding assertion", description) else "safety"
        places = match["places"] if match is not None else [(path, line_number, None)] if path else []
        place = next((item for item in places if not _is_model(item[0])), None)
        in_call = place is not None and len(places) > 1 and place[1:] == (call_line, ENTRY_POINT)
        outside = failed and kind == "safety" and place is not None and not in_call and (
            place[0].startswith("/inputs/")
            or place[2] is not None and place[2] not in target_functions)
        # ESBMC's own library code leaves a local unset to mean "any value".
        own_value = failed and _is_model(path) and _class(description) == "uninitialised"
        steps = [] if match is None else [step for step in match["steps"] if not _is_model(step[0][0])]
        selected = steps if len(steps) <= max_trace_steps else steps[:max_trace_steps - 1] + steps[-1:]
        identifier = name if name not in identifiers else f"{name}@{path}"
        while identifier in identifiers:
            identifier += "+"
        identifiers.add(identifier)
        normalized.append({
            "property_id": identifier[:2048], "description": description[:1000], "status": _STATUS[status],
            "kind": kind, "property_class": kind if kind == "unwinding" else _class(description),
            "outside_target": outside,
            "model_value": own_value,
            "trace_steps": len(match["steps"]) if match is not None else 0,
            "trace": [{"kind": "assignment", "lhs": lhs[:max_trace_value_chars], "value": value[:max_trace_value_chars],
                       "source": source_position({"file": where[0], "line": where[1]})}
                      for where, lhs, value in selected],
            "trace_omitted": (len(match["steps"]) if match is not None else 0) - len(selected),
            "source": (source_position({"file": place[0], "line": place[1]})
                       if place is not None and not in_call else None),
            "ordinal": ordinal,
        })
        if failed and kind == "unwinding":
            gaps.add("unwinding_incomplete")
        elif own_value:
            pass
        elif failed and outside:
            gaps.add("failure_outside_target")
        elif failed and match is None:
            gaps.add("failed_property_without_trace")
        elif failed and normalized[-1]["property_class"] in WEAK_CLASSES:
            gaps.add(WEAK_CLASSES[normalized[-1]["property_class"]])
        elif status in {"NOT CHECKED", "UNKNOWN"}:
            gaps.add("properties_not_checked")
        normalized[-1]["_candidate"] = (failed and kind == "safety" and not outside and not own_value and match is not None
                                        and normalized[-1]["property_class"] not in WEAK_CLASSES)
    candidates = sum(item.pop("_candidate") for item in normalized)
    if partial:
        gaps.add("engine_stopped_early")
    if not end_reached:
        gaps.add("harness_end_unreachable")
    result = "counterexample_candidate" if candidates else "inconclusive" if gaps else "bounded_pass"
    return {"judgment": result, "properties": normalized, "property_count": len(normalized),
            "candidate_count": candidates, "gaps": sorted(gaps), "end_reached": end_reached,
            "exception_exit": exception_exit,
            "retry_unwind": (not candidates and "unwinding_incomplete" in gaps
                             and gaps <= {"unwinding_incomplete", "harness_end_unreachable"})}
