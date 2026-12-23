"""Compiler admission and bounded native CBMC JSON, independent of Docker and the runtime."""

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
import json
from pathlib import PurePosixPath
import posixpath
import re
from typing import Any


IMPLEMENTATION = "appsec-review/cbmc-analysis/1"
CHECKS = ("--bounds-check", "--pointer-check", "--pointer-overflow-check",
          "--signed-overflow-check", "--div-by-zero-check", "--unwinding-assertions")
ASSUMPTIONS = (
    "Symbolic function-entry inputs; caller preconditions and attacker reachability are not established.",
    "Original accepted translation unit; CBMC initialization and library models, not native execution.",
    "Only the recorded properties, compile-argument projection and unwind limits were analyzed.",
    "Neither bounded passes nor counterexample candidates confirm or dismiss a finding.",
)
_ALLOWED_INCLUDE_ROOTS = (
    PurePosixPath("/target/source"),
    PurePosixPath("/target/build"),
    PurePosixPath("/target/sysroot"),
)
_ALLOWED_WORKDIR_ROOTS = (
    PurePosixPath("/target/source"),
    PurePosixPath("/target/build"),
)
_JOINED_INCLUDE_PREFIXES = ("-idirafter", "-isystem", "-iquote")
_REPLACED_DIAGNOSTIC_FLAGS = frozenset({
    "-fdiagnostics-color", "-fdiagnostics-color=always",
    "-fdiagnostics-color=auto", "-fdiagnostics-color=never", "-fno-diagnostics-color",
    "-fcolor-diagnostics", "-fno-color-diagnostics",
})
_BENIGN_COMPILE_FLAGS = frozenset({
    "-m32", "-m64", "-pthread", "-pipe",
    "-funsigned-char", "-fsigned-char", "-fno-signed-char", "-fno-unsigned-char",
    "-fPIC", "-fPIE", "-fpic", "-fpie", "-fno-PIC", "-fno-PIE", "-fno-pic", "-fno-pie",
    "-fcommon", "-fno-common", "-fstrict-aliasing", "-fno-strict-aliasing",
    "-fwrapv", "-fno-wrapv", "-ftrapv", "-fno-trapv", "-fno-delete-null-pointer-checks",
    "-fomit-frame-pointer", "-fno-omit-frame-pointer",
    "-ffunction-sections", "-fdata-sections", "-fno-function-sections", "-fno-data-sections",
    "-fvisibility-inlines-hidden",
    "-fstack-protector", "-fstack-protector-strong", "-fstack-protector-all",
    "-fstack-protector-explicit", "-fno-stack-protector",
    "-fcf-protection",
    "-mmmx", "-msse", "-msse2", "-msse3", "-mssse3", "-msse4", "-msse4.1", "-msse4.2",
    "-mavx", "-mavx2", "-maes", "-mpclmul", "-mpopcnt", "-mbmi", "-mbmi2", "-mfma", "-mf16c", "-mlzcnt",
    "-mno-mmx", "-mno-sse", "-mno-sse2", "-mno-sse3", "-mno-ssse3",
    "-mno-sse4", "-mno-sse4.1", "-mno-sse4.2", "-mno-avx", "-mno-avx2",
    "-mno-aes", "-mno-pclmul", "-mno-popcnt", "-mno-bmi", "-mno-bmi2", "-mno-fma", "-mno-f16c", "-mno-lzcnt",
    "-mfpmath=sse", "-mfpmath=387", "-mfpmath=sse+387", "-mfpmath=both",
    "-mcmodel=small", "-mcmodel=medium", "-mcmodel=large", "-mcmodel=kernel",
    "-O", "-O0", "-O1", "-O2", "-O3", "-Os", "-Og", "-Oz", "-Ofast",
})
_BENIGN_COMPILE_PATTERN = re.compile(
    r"-(?:fvisibility=(?:default|hidden|internal|protected)"
    r"|fcf-protection=(?:full|branch|return|none)"
    r"|march=[A-Za-z0-9_.+-]+|mtune=[A-Za-z0-9_.+-]+)"
)


class CompileRejected(ValueError):
    """The accepted native command cannot be faithfully admitted to this frontend."""


class OutputRejected(ValueError):
    """The native output is incomplete, inconsistent or outside its declared bounds."""


@dataclass(frozen=True, slots=True)
class Frontend:
    """What one model checker's C/C++ front end accepts, and how it is invoked.

    ``command`` receives the source and the admitted flags. It returns the native argument vector and
    the admitted flags the checker has no equivalent for. ``searches_forced_includes`` leaves a
    relative ``-include`` name for the checker to look up in its working directory and include paths,
    as a compiler does.
    """

    label: str
    cpp_standard: re.Pattern[str]
    cpp_standards_text: str
    missing_cpp_standard: str | None
    extra_flags: re.Pattern[str] | None
    command: Callable[[str, Sequence[str]], tuple[tuple[str, ...], tuple[str, ...]]]
    searches_forced_includes: bool = False


CBMC_FRONTEND = Frontend(
    label="CBMC goto-cc",
    cpp_standard=re.compile(r"-std=(?:c|gnu)\+\+(?:98|03)"),
    cpp_standards_text="C++98/03",
    missing_cpp_standard=(
        "C++ translation unit omits explicit -std=c++98/-std=c++03 and defaults to modern C++17, "
        "which CBMC goto-cc does not support"
    ),
    extra_flags=None,
    command=lambda source, admitted: (
        ("/usr/bin/goto-cc", "-c", *admitted, source, "-o", "/scratch/unit.goto"), ()),
)


def compile_working_directory(row: Mapping[str, Any]) -> str:
    raw = row.get("directory", "/target/source")
    if (not isinstance(raw, str) or not raw or "\\" in raw
            or any(c in raw for c in "\0\r\n") or raw.startswith("@")):
        raise CompileRejected("compile working directory is malformed")
    stripped = raw.rstrip("/") or "/"
    if not raw.startswith("/") or ".." in PurePosixPath(raw).parts or posixpath.normpath(raw) != stripped:
        raise CompileRejected("compile working directory is not a canonical container path")
    path = PurePosixPath(stripped)
    if not any(path == root or root in path.parents for root in _ALLOWED_WORKDIR_ROOTS):
        raise CompileRejected("compile working directory is outside the accepted source/build context")
    return str(path)


def _include(value: str, working_directory: str = "/target/source") -> str:
    if (not value or "\\" in value or any(c in value for c in "\0\r\n")
            or value.startswith(("@", "="))):
        raise CompileRejected("include path is not a canonical accepted-source path")
    if value.startswith("/"):
        if ".." in PurePosixPath(value).parts:
            raise CompileRejected("include path is not a canonical accepted-source path")
        path = PurePosixPath(posixpath.normpath(value))
    else:
        path = PurePosixPath(posixpath.normpath(f"{working_directory}/{value}"))
    if not any(path == root or root in path.parents for root in _ALLOWED_INCLUDE_ROOTS):
        raise CompileRejected("include path is outside the accepted source/build/sysroot snapshot")
    return str(path)


def _matches_selected_source(token: str, source: str, working_directory: str) -> bool:
    if token == source:
        return True
    if token.startswith(("-", "@", "/")) or "\\" in token:
        return False
    return posixpath.normpath(f"{working_directory}/{token}") == source


def _admit(row: Mapping[str, Any], frontend: Frontend) -> tuple[str, tuple[str, ...], tuple[str, ...]]:
    """The accepted source, the flags that affect meaning, and the flags that are replaced."""
    working_directory = compile_working_directory(row)
    source_raw = row.get("file")
    if (not isinstance(source_raw, str) or "\\" in source_raw
            or any(c in source_raw for c in "\0\r\n")):
        raise CompileRejected("translation unit is outside the accepted source snapshot")
    source = source_raw
    if (not source.startswith("/target/source/") or ".." in PurePosixPath(source).parts
            or posixpath.normpath(source) != source):
        raise CompileRejected("translation unit is outside the accepted source snapshot")
    suffix = PurePosixPath(source).suffix.lower()
    if suffix not in {".c", ".cc", ".cpp", ".cxx", ".c++"}:
        raise CompileRejected("translation unit is not supported C/C++")
    is_cpp = suffix != ".c"
    cpp_std: str | None = None
    arguments = row.get("arguments")
    if (not isinstance(arguments, (list, tuple)) or not arguments
            or any(not isinstance(v, str) or not v or any(c in v for c in "\0\r\n") for v in arguments)):
        raise CompileRejected("compile arguments are malformed")
    admitted: list[str] = []
    replaced: list[str] = []
    position = 1
    sources = 0
    while position < len(arguments):
        value = arguments[position]
        position += 1
        if _matches_selected_source(value, source, working_directory):
            sources += 1
        elif value in {"-o", "-MF", "-MT", "-MQ"}:
            if position == len(arguments):
                raise CompileRejected(f"{value} has no operand")
            replaced.extend((value, arguments[position]))
            position += 1
        elif (value in {"-c", "-MD", "-MMD", "-MP"}
              or value in _REPLACED_DIAGNOSTIC_FLAGS
              or re.fullmatch(r"-g(?:[0-3]|gdb[0-3]?)?", value)):
            replaced.append(value)
        elif value.startswith("-W") and not value.startswith(("-Wa,", "-Wl,", "-Wp,")):
            replaced.append(value)
        elif value in {"-D", "-U", "-I", "-isystem", "-iquote", "-idirafter", "-include", "-imacros"}:
            if position == len(arguments):
                raise CompileRejected(f"{value} has no operand")
            operand = arguments[position]
            position += 1
            if value not in {"-D", "-U"}:
                resolved = _include(operand, working_directory)
                if not (value == "-include" and frontend.searches_forced_includes
                        and not operand.startswith("/") and ".." not in PurePosixPath(operand).parts):
                    operand = resolved
            admitted.extend((value, operand))
        elif value.startswith(("-D", "-U")) and len(value) > 2:
            admitted.append(value)
        elif value.startswith("-I") and len(value) > 2:
            admitted.append("-I" + _include(value[2:], working_directory))
        elif any(value.startswith(prefix) and len(value) > len(prefix) for prefix in _JOINED_INCLUDE_PREFIXES):
            prefix = next(p for p in _JOINED_INCLUDE_PREFIXES if value.startswith(p) and len(value) > len(p))
            admitted.extend((prefix, _include(value[len(prefix):], working_directory)))
        elif value in {"-std", "--std"} or value.startswith(("-std=", "--std=")):
            if value in {"-std", "--std"}:
                if position == len(arguments):
                    raise CompileRejected(f"{value} has no operand")
                std_value = f"-std={arguments[position]}"
                position += 1
            else:
                std_value = "-std=" + value.split("=", 1)[1]
            if is_cpp:
                if frontend.cpp_standard.fullmatch(std_value):
                    cpp_std = std_value
                    admitted.append(std_value)
                else:
                    raise CompileRejected(
                        f"unsupported C++ language standard for {frontend.label} "
                        f"(only {frontend.cpp_standards_text} is supported): {std_value[:160]}"
                    )
            elif re.fullmatch(
                r"-std=(?:c|gnu)(?:89|90|99|11|17|18|2x|23)|-std=iso9899:(?:1990|199409|1999|2011|2017|2018)",
                std_value,
            ):
                admitted.append(std_value)
            else:
                raise CompileRejected(f"unsupported C language standard for {frontend.label}: {std_value[:160]}")
        elif (value in _BENIGN_COMPILE_FLAGS or _BENIGN_COMPILE_PATTERN.fullmatch(value)
              or (frontend.extra_flags is not None and frontend.extra_flags.fullmatch(value))):
            admitted.append(value)
        else:
            raise CompileRejected(f"unsupported semantic compiler argument: {value[:160]}")
    if sources != 1:
        raise CompileRejected("compile command must name exactly the selected source")
    if is_cpp and cpp_std is None and frontend.missing_cpp_standard is not None:
        raise CompileRejected(frontend.missing_cpp_standard)
    return source, tuple(admitted), tuple(replaced)


def compile_argv(row: Mapping[str, Any], *,
                 frontend: Frontend = CBMC_FRONTEND) -> tuple[tuple[str, ...], tuple[str, ...]]:
    source, admitted, replaced = _admit(row, frontend)
    argv, ignored = frontend.command(source, admitted)
    return argv, (*replaced, *ignored)


@dataclass(frozen=True, slots=True)
class CompilePreflight:
    working_directory: str
    argv: tuple[str, ...]
    replaced: tuple[str, ...]
    target_source: str
    normalized_flags: tuple[str, ...]
    logical_source_includes: tuple[str, ...]
    uses_build_include: bool


def _project_prefix(project_root: str) -> str:
    value = str(project_root).strip("/")
    return "" if value in {"", "."} else f"{value}/"


def _normalize_admitted_include(path_value: str, prefix: str, *, is_file: bool) -> tuple[str, str | None, bool]:
    if path_value == "/target/source" or path_value.startswith("/target/source/"):
        rel = path_value.removeprefix("/target/source").lstrip("/")
        combined = posixpath.normpath(f"{prefix}{rel}") if (prefix or rel) else "."
        clean = "" if combined == "." else combined
        logical = f"/logical/source/{clean}" if clean else "/logical/source"
        inc_dir = posixpath.dirname(clean) if is_file else clean
        return logical, inc_dir, False
    if path_value == "/target/build" or path_value.startswith("/target/build/"):
        return path_value, None, True
    return path_value, None, False


def preflight_compile_row(row: Mapping[str, Any], *, project_root: str = "",
                          frontend: Frontend = CBMC_FRONTEND) -> CompilePreflight:
    working_directory = compile_working_directory(row)
    source, admitted, replaced = _admit(row, frontend)
    argv, ignored = frontend.command(source, admitted)
    replaced = (*replaced, *ignored)
    prefix = _project_prefix(project_root)
    rel_source = source.removeprefix("/target/source/")
    target_source = posixpath.normpath(f"{prefix}{rel_source}") if (prefix or rel_source) else ""
    normalized: list[str] = []
    source_includes: list[str] = []
    uses_build = False
    index = 0
    while index < len(admitted):
        token = admitted[index]
        if token in {"-D", "-U"} and index + 1 < len(admitted):
            normalized.append(f"{token}{admitted[index + 1]}")
            index += 2
            continue
        if token in {"-I", "-isystem", "-iquote", "-idirafter", "-include", "-imacros"} and index + 1 < len(admitted):
            logical, inc_dir, is_build = _normalize_admitted_include(
                admitted[index + 1], prefix, is_file=token in {"-include", "-imacros"}
            )
            normalized.extend((token, logical))
            if inc_dir is not None:
                source_includes.append(inc_dir)
            if is_build:
                uses_build = True
            index += 2
            continue
        if token.startswith("-I") and len(token) > 2:
            logical, inc_dir, is_build = _normalize_admitted_include(token[2:], prefix, is_file=False)
            normalized.extend(("-I", logical))
            if inc_dir is not None:
                source_includes.append(inc_dir)
            if is_build:
                uses_build = True
            index += 1
            continue
        normalized.append(token)
        index += 1
    return CompilePreflight(
        working_directory=working_directory,
        argv=argv,
        replaced=replaced,
        target_source=target_source,
        normalized_flags=tuple(normalized),
        logical_source_includes=tuple(sorted(set(source_includes))),
        uses_build_include=uses_build,
    )

def _object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise OutputRejected(f"duplicate JSON field: {key}")
        result[key] = value
    return result


def native_json(data: bytes, max_bytes: int) -> list[dict[str, Any]]:
    if len(data) > max_bytes:
        raise OutputRejected("native JSON exceeds the output bound")
    try:
        value = json.loads(data.decode("utf-8"), object_pairs_hook=_object)
    except (UnicodeError, ValueError, RecursionError) as exc:
        raise OutputRejected("native output is not complete UTF-8 JSON") from exc
    if not isinstance(value, list) or not value or any(not isinstance(row, dict) for row in value):
        raise OutputRejected("native JSON must be a nonempty array of records")
    return value


def source_position(value: Any) -> tuple[str, int] | None:
    if not isinstance(value, Mapping):
        return None
    file, line = value.get("file"), value.get("line")
    if (not isinstance(file, str) or not file.startswith("/target/source/")
            or "\\" in file or ".." in PurePosixPath(file).parts
            or not isinstance(line, (str, int)) or isinstance(line, bool)
            or not re.fullmatch(r"[1-9][0-9]{0,8}", str(line))):
        return None
    return file.removeprefix("/target/source/"), int(line)


_GOTO_FUNCTION_SEPARATOR = "^" * 44
_GOTO_END_FUNCTION = re.compile(r"^(?:[ ]+|[ ]*(?:[0-9]+:[ ]+)+)END_FUNCTION$")
_GOTO_LOCATION_COMMENT = re.compile(r"^        // [0-9]+(?: (.*))?$")
_GOTO_SOURCE_LOCATION = re.compile(r"^file (.+) line ([1-9][0-9]{0,8})(?: column [0-9]+)?(?: function .*)?$")


def goto_functions_output(data: bytes, max_bytes: int, *, max_instructions: int) -> list[dict[str, Any]]:
    if len(data) > max_bytes:
        raise OutputRejected("GOTO function output exceeds the output bound")
    try:
        text = data.decode("utf-8")
    except UnicodeError as exc:
        raise OutputRejected("GOTO function output is not valid UTF-8") from exc
    lines = text.splitlines()
    first = next((line for line in lines if line.strip()), "")
    if not first.startswith("Reading GOTO program from "):
        raise OutputRejected("GOTO function output is missing program header")
    functions: list[dict[str, Any]] = []
    seen: set[str] = set()
    total_instructions = 0
    index = 0
    while index < len(lines):
        if lines[index] != _GOTO_FUNCTION_SEPARATOR:
            index += 1
            continue
        index += 1
        while index < len(lines) and not lines[index].strip():
            index += 1
        if index >= len(lines):
            raise OutputRejected("incomplete GOTO function header")
        header = lines[index]
        if " /* " not in header or not header.endswith(" */"):
            raise OutputRejected("invalid GOTO function header")
        name = header.split(" /* ", 1)[0]
        if not name or len(name) > 2048 or any(c in name for c in "\0\r\n") or name in seen:
            raise OutputRejected("invalid or duplicate GOTO function name")
        seen.add(name)
        is_internal = name.startswith("__CPROVER_")
        index += 1
        instruction_count = 0
        spans: dict[str, list[int]] = {}
        ended = False
        while index < len(lines) and lines[index] != _GOTO_FUNCTION_SEPARATOR:
            line = lines[index]
            index += 1
            if _GOTO_END_FUNCTION.fullmatch(line) is not None:
                ended = True
                continue
            match = _GOTO_LOCATION_COMMENT.match(line)
            if match is None or is_internal:
                continue
            total_instructions += 1
            if total_instructions > max_instructions:
                raise OutputRejected("GOTO instruction bound exceeded")
            instruction_count += 1
            detail = match.group(1) or ""
            loc_match = _GOTO_SOURCE_LOCATION.match(detail)
            if loc_match is not None:
                position = source_position({"file": loc_match.group(1), "line": int(loc_match.group(2))})
                if position is not None:
                    path, line_no = position
                    span = spans.setdefault(path, [line_no, line_no])
                    span[0], span[1] = min(span[0], line_no), max(span[1], line_no)
        if not ended:
            raise OutputRejected(f"incomplete GOTO function body: {name[:160]}")
        functions.append({
            "name": name,
            "isBodyAvailable": True,
            "isInternal": is_internal,
            "instructionCount": instruction_count,
            "sourceSpans": spans,
        })
    return [{"functions": functions}]


def function_entries(records: Sequence[Mapping[str, Any]], seeds: Sequence[Mapping[str, Any]], *,
                     max_instructions: int) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    tables = [record["functions"] for record in records if "functions" in record]
    if len(tables) != 1 or not isinstance(tables[0], list):
        raise OutputRejected("GOTO output must contain exactly one function table")
    ranges: dict[str, dict[str, list[int]]] = {}
    count = 0
    seen: set[str] = set()
    for function in tables[0]:
        if not isinstance(function, dict) or not isinstance(function.get("name"), str):
            raise OutputRejected("invalid GOTO function")
        name = function["name"]
        if not name or len(name) > 2048 or any(c in name for c in "\0\r\n") or name in seen:
            raise OutputRejected("invalid or duplicate GOTO function name")
        seen.add(name)
        if function.get("isBodyAvailable") is not True or function.get("isInternal") is not False:
            continue
        if "instructionCount" in function and "sourceSpans" in function:
            instruction_count = function["instructionCount"]
            source_spans = function["sourceSpans"]
            if (not isinstance(instruction_count, int) or isinstance(instruction_count, bool)
                    or instruction_count < 0 or not isinstance(source_spans, dict)):
                raise OutputRejected("invalid compact GOTO function summary")
            count += instruction_count
            if count > max_instructions:
                raise OutputRejected("GOTO instruction bound exceeded")
            for path, span in source_spans.items():
                if (not isinstance(path, str) or not isinstance(span, list) or len(span) != 2
                        or any(not isinstance(v, int) or isinstance(v, bool) or v < 1 for v in span)
                        or span[0] > span[1]):
                    raise OutputRejected("invalid compact GOTO source span")
                position = source_position({"file": f"/target/source/{path}", "line": span[0]})
                if position is None:
                    raise OutputRejected("compact GOTO source span is outside accepted source")
                ranges.setdefault(name, {})[position[0]] = [span[0], span[1]]
            continue
        instructions = function.get("instructions")
        if not isinstance(instructions, list):
            raise OutputRejected("GOTO function body has no instruction array")
        count += len(instructions)
        if count > max_instructions:
            raise OutputRejected("GOTO instruction bound exceeded")
        for instruction in instructions:
            if not isinstance(instruction, dict):
                raise OutputRejected("invalid GOTO instruction")
            position = source_position(instruction.get("sourceLocation"))
            if position is not None:
                path, line = position
                span = ranges.setdefault(name, {}).setdefault(path, [line, line])
                span[0], span[1] = min(span[0], line), max(span[1], line)
    entries: dict[str, dict[str, Any]] = {}
    unresolved = []
    for seed in seeds:
        candidates = [
            (span[1] - span[0], name, span) for name, locations in ranges.items()
            if (span := locations.get(str(seed["path"]))) is not None
            and span[0] <= seed["start_line"] <= seed["end_line"] <= span[1]
        ]
        candidates.sort()
        if not candidates or (len(candidates) > 1 and candidates[0][0] == candidates[1][0]):
            unresolved.append({**seed, "reason": "function_missing" if not candidates else "function_ambiguous"})
            continue
        _, name, span = candidates[0]
        entry = entries.setdefault(name, {"function": name, "seeds": [], "ranges": ranges[name]})
        entry["seeds"].append(dict(seed))
    return [entries[key] for key in sorted(entries)], unresolved


def judgment(records: Sequence[Mapping[str, Any]], exit_code: int | None, *,
             max_properties: int, max_trace_steps: int = 24, max_trace_value_chars: int = 200) -> dict[str, Any]:
    terminals = [row["cProverStatus"] for row in records if "cProverStatus" in row]
    groups = [row["result"] for row in records if "result" in row]
    if len(terminals) != 1 or len(groups) != 1 or not isinstance(groups[0], list):
        raise OutputRejected("CBMC must produce one terminal status and one property array")
    properties = groups[0]
    if not 1 <= len(properties) <= max_properties:
        raise OutputRejected("CBMC property count is empty or exceeds its bound")
    if not isinstance(terminals[0], str) or (exit_code, terminals[0]) not in {(0, "success"), (10, "failure")}:
        raise OutputRejected("CBMC exit code and terminal status are inconsistent")
    normalized = []
    ids = set()
    for ordinal, prop in enumerate(properties):
        if (not isinstance(prop, dict) or not isinstance(prop.get("property"), str)
                or not prop["property"] or prop["property"] in ids
                or not isinstance(prop.get("status"), str)
                or prop.get("status") not in {"SUCCESS", "FAILURE", "UNKNOWN", "NOT_CHECKED"}):
            raise OutputRejected("invalid, duplicate or unrecognized CBMC property")
        ids.add(prop["property"])
        trace = prop.get("trace", [])
        if not isinstance(trace, list):
            raise OutputRejected("CBMC trace must be an array")
        if any(not isinstance(step, dict) for step in trace):
            raise OutputRejected("CBMC trace contains a malformed step")
        visible = [step for step in trace if not step.get("hidden") and step.get("stepType") in {
            "assignment", "assumption", "failure", "function-call", "function-return"}]
        selected = visible if len(visible) <= max_trace_steps else visible[:max_trace_steps - 1] + visible[-1:]
        preview = []
        for step in selected:
            value = step.get("value")
            value = value.get("data") if isinstance(value, dict) else value
            preview.append({"kind": step["stepType"], "lhs": str(step.get("lhs", ""))[:max_trace_value_chars],
                            "value": str(value)[:max_trace_value_chars] if value is not None else None,
                            "source": source_position(step.get("sourceLocation"))})
        property_id = prop["property"]
        kind = ("unwinding" if ".unwind." in property_id else
                "missing_body" if ".no-body." in property_id or "no body for" in str(prop.get("description", "")).lower()
                else "safety")
        normalized.append({
            "property_id": property_id[:2048], "description": str(prop.get("description", ""))[:1000],
            "status": prop["status"], "kind": kind, "trace_steps": len(trace),
            "trace": preview, "trace_omitted": len(trace) - len(preview),
            "source": source_position(prop.get("sourceLocation")), "ordinal": ordinal,
        })
    failed = [p for p in normalized if p["status"] == "FAILURE"]
    if (exit_code == 0 and any(p["status"] != "SUCCESS" for p in normalized)) or (exit_code == 10 and not failed):
        raise OutputRejected("CBMC property statuses contradict its terminal status")
    gaps = []
    if any(str(row.get("messageType", "")).upper() in {"WARNING", "ERROR"} for row in records):
        gaps.append("engine_reported_model_warning")
    if any(p["status"] in {"UNKNOWN", "NOT_CHECKED"} for p in normalized):
        gaps.append("properties_not_checked")
    if any(p["kind"] == "unwinding" for p in failed):
        gaps.append("unwinding_incomplete")
    if any(p["kind"] == "missing_body" for p in failed):
        gaps.append("external_function_body_missing")
    candidates = [p for p in failed if p["kind"] == "safety" and p["trace_steps"] > 0]
    if any(p["kind"] == "safety" and not p["trace_steps"] for p in failed):
        gaps.append("failed_property_without_trace")
    result = "counterexample_candidate" if candidates else "bounded_pass" if exit_code == 0 and not gaps else "inconclusive"
    return {"judgment": result, "properties": normalized, "property_count": len(normalized),
            "candidate_count": len(candidates), "gaps": gaps,
            "retry_unwind": bool(failed) and all(p["kind"] == "unwinding" for p in failed) and not
            any(reason != "unwinding_incomplete" for reason in gaps)}
