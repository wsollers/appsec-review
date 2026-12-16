"""Immutable attempt-owned developer files of one compile-only candidate.

``poc_<name>.cpp`` (both functions and the generated includes), ``compile.json`` (policy verdict,
commands, exit codes, diagnostics and the symbol check), ``README.md`` (what it shows, where to add
it, the expected observation, breakpoints and limitations) and ``provenance.json`` (the hashes that
tie the files to the brief, the review package, the source tree, the image and the model). The
source is stored verbatim as data; nothing here executes it. Model text in the README is shown in
code spans or fenced blocks that cannot be closed from inside.
"""
from __future__ import annotations

from collections.abc import Mapping, Sequence
import hashlib
from pathlib import Path
import re
from typing import Any

from appsec_review.jobs.bound_artifacts import artifact_ref
from appsec_review.jobs.completion_contracts import nonexecution_assurance
from appsec_review.review.models import IntegrityError
from appsec_review.jobs.job_final_report_publication.render import code, plain
from appsec_review.storage import atomic_bytes, atomic_json

from .candidates import PocCandidate
from .source import NAME, WriterAnswer
from .statuses import COMPILE_VERIFIED

PROVENANCE_SCHEMA = "appsec-review/poc-provenance/2"
POLICY_SCHEMA = "appsec-review/poc-policy/1"
SLIM_REPRODUCER_SCHEMA = "appsec-review/poc-slim-reproducer/1"
DESCRIPTION_LIMIT = 300
PREVIEW_EXCERPT_LIMIT = 2000
STATUS_TEXT = {
    "compile_verified": "the functions compile against the project's own build flags and every symbol they need "
                        "resolves",
    "compile_failed": "the generated code does not build; this does not contradict the finding",
    "artifact_generated": "the functions were generated but could not be verified against a build (a named gap)",
    "policy_denied": "a deterministic validator refused the functions; they are kept as data and were not compiled",
}


_EXT_BY_LANG = {
    "c": ".c", "cxx": ".cpp", "cpp": ".cpp",
    "python": ".py", "java": ".java", "javascript": ".js", "typescript": ".ts",
    "ruby": ".rb", "go": ".go", "csharp": ".cs", "rust": ".rs", "php": ".php",
}
_SAFE_CLI_TOKEN = re.compile(r"^[A-Za-z0-9_./+=-]{1,160}$")


def source_file_name(answer: WriterAnswer, language: str) -> str:
    name = answer.test_name if NAME.fullmatch(answer.test_name) else "poc_refused"
    return f"{name}{_EXT_BY_LANG.get(language, '.cpp')}"


def slim_reproducer_file_name(language: str) -> str:
    return f"repro_standalone{_EXT_BY_LANG.get(language, '.cpp')}"


def _safe_cli_tokens(values: Sequence[Any], *, prefix: str = "", limit: int = 6) -> list[str]:
    out: list[str] = []
    for raw in values[:limit]:
        if isinstance(raw, str) and raw and _SAFE_CLI_TOKEN.fullmatch(raw):
            out.append(f"{prefix}{raw}" if prefix and not raw.startswith(prefix) else raw)
    return out


def render_slim_reproducer(
    *,
    claim_id: str,
    answer: WriterAnswer,
    language: str,
    source_name: str,
    facts: Mapping[str, Any] | None = None,
) -> tuple[str, str, str]:
    """Build ``(file_name, source_text, one_line_command)`` for the slim standalone developer reproducer."""
    repro_name = slim_reproducer_file_name(language)
    test_fn = answer.test_name
    ctrl_fn = answer.control_name if NAME.fullmatch(answer.control_name) else ""
    stem = Path(source_name).stem

    if language in {"c", "cxx", "cpp"}:
        compiler = "clang" if language == "c" else "clang++"
        std_flag = ""
        if isinstance(facts, Mapping):
            raw_std = facts.get("standard")
            if isinstance(raw_std, str) and _SAFE_CLI_TOKEN.fullmatch(raw_std):
                std_flag = raw_std if raw_std.startswith("-std=") else f"-std={raw_std}"
        inc_flags = ["-I."]
        if isinstance(facts, Mapping):
            for inc in _safe_cli_tokens(tuple(facts.get("include_paths") or ()), limit=6):
                cleaned = inc.removeprefix("/workspace/")
                if cleaned and cleaned != "." and f"-I{cleaned}" not in inc_flags:
                    inc_flags.append(f"-I{cleaned}")
        target_src = ""
        if isinstance(facts, Mapping):
            raw_src = facts.get("source")
            if isinstance(raw_src, str) and _SAFE_CLI_TOKEN.fullmatch(raw_src):
                target_src = raw_src.removeprefix("/workspace/")
        ctrl_block = (
            f'    if (argc > 1 && strcmp(argv[1], "--control") == 0) {{\n'
            f"        {ctrl_fn}();\n"
            f"        return 0;\n"
            f"    }}\n"
            if ctrl_fn
            else ""
        )
        body = (
            f"// Slim standalone developer reproducer for {claim_id}.\n"
            f"// Calls {test_fn}() directly with zero framework dependencies.\n"
            + (f'// Pass "--control" to exercise {ctrl_fn}() instead.\n' if ctrl_fn else "")
            + "#include <string.h>\n"
            + f'#include "{source_name}"\n\n'
            + "int main(int argc, char **argv) {\n"
            + ("    (void)argc;\n    (void)argv;\n" if not ctrl_fn else "")
            + ctrl_block
            + f"    {test_fn}();\n"
            + "    return 0;\n"
            + "}\n"
        )
        parts = [
            compiler,
            "-fsanitize=address,undefined",
            "-fno-omit-frame-pointer",
            "-g",
            "-O1",
            *([std_flag] if std_flag else []),
            *inc_flags,
            repro_name,
            *([target_src] if target_src else []),
            "-o",
            "repro_standalone",
        ]
        cmd = " ".join(parts) + " && ./repro_standalone"
        return repro_name, body, cmd

    if language == "python":
        imports = f"from {stem} import {test_fn}" + (f", {ctrl_fn}" if ctrl_fn else "")
        ctrl_block = (
            f'    if len(sys.argv) > 1 and sys.argv[1] == "--control":\n'
            f"        {ctrl_fn}()\n"
            f"        return 0\n"
            if ctrl_fn
            else ""
        )
        body = (
            "#!/usr/bin/env python3\n"
            f"# Slim standalone developer reproducer for {claim_id}.\n"
            "import sys\n"
            f"{imports}\n\n\n"
            "def main() -> int:\n"
            f"{ctrl_block}"
            f"    {test_fn}()\n"
            "    return 0\n\n\n"
            'if __name__ == "__main__":\n'
            "    raise SystemExit(main())\n"
        )
        return repro_name, body, f"PYTHONPATH=. python3 {repro_name}"

    if language in {"javascript", "typescript"}:
        runner = "node" if language == "javascript" else "npx tsx"
        exports = f"{test_fn}" + (f", {ctrl_fn}" if ctrl_fn else "")
        ctrl_line = f'if (process.argv.includes("--control")) {{ {ctrl_fn}(); process.exit(0); }}\n' if ctrl_fn else ""
        body = (
            f"// Slim standalone developer reproducer for {claim_id}.\n"
            f'import {{ {exports} }} from "./{source_name}";\n\n'
            f"{ctrl_line}"
            f"{test_fn}();\n"
        )
        return repro_name, body, f"{runner} {repro_name}"

    if language == "go":
        ctrl_line = (
            f'\tif len(os.Args) > 1 && os.Args[1] == "--control" {{\n\t\t{ctrl_fn}()\n\t\treturn\n\t}}\n'
            if ctrl_fn
            else ""
        )
        os_import = '\nimport "os"\n' if ctrl_fn else ""
        body = (
            f"// Slim standalone developer reproducer for {claim_id}.\n"
            "package main\n"
            f"{os_import}\n"
            "func main() {\n"
            f"{ctrl_line}"
            f"\t{test_fn}()\n"
            "}\n"
        )
        return repro_name, body, f"go run {repro_name} {source_name}"

    if language == "java":
        ctrl_line = (
            f'        if (args.length > 0 && "--control".equals(args[0])) {{\n'
            f"            {ctrl_fn}();\n"
            f"            return;\n"
            f"        }}\n"
            if ctrl_fn
            else ""
        )
        body = (
            f"// Slim standalone developer reproducer for {claim_id}.\n"
            "class ReproStandalone {\n"
            "    public static void main(String[] args) {\n"
            f"{ctrl_line}"
            f"        {test_fn}();\n"
            "    }\n"
            "}\n"
        )
        return repro_name, body, f"java {repro_name}"

    if language == "rust":
        ctrl_line = (
            f'    if std::env::args().nth(1).as_deref() == Some("--control") {{\n'
            f"        {ctrl_fn}();\n"
            f"        return;\n"
            f"    }}\n"
            if ctrl_fn
            else ""
        )
        body = (
            f"// Slim standalone developer reproducer for {claim_id}.\n"
            f'include!("{source_name}");\n\n'
            "fn main() {\n"
            f"{ctrl_line}"
            f"    {test_fn}();\n"
            "}\n"
        )
        return repro_name, body, f"rustc {repro_name} -o repro_standalone && ./repro_standalone"

    if language == "ruby":
        ctrl_line = f'if ARGV.first == "--control"\n  {ctrl_fn}\n  exit 0\nend\n' if ctrl_fn else ""
        body = (
            f"# Slim standalone developer reproducer for {claim_id}.\n"
            f'require_relative "{stem}"\n\n'
            f"{ctrl_line}"
            f"{test_fn}\n"
        )
        return repro_name, body, f"ruby {repro_name}"

    if language == "csharp":
        ctrl_line = (
            f'        if (args.Length > 0 && args[0] == "--control") {{ {ctrl_fn}(); return 0; }}\n'
            if ctrl_fn
            else ""
        )
        body = (
            f"// Slim standalone developer reproducer for {claim_id}.\n"
            "public static class ReproStandalone {\n"
            "    public static int Main(string[] args) {\n"
            f"{ctrl_line}"
            f"        {test_fn}();\n"
            "        return 0;\n"
            "    }\n"
            "}\n"
        )
        return repro_name, body, f"dotnet run {repro_name}"

    if language == "php":
        ctrl_line = (
            f'if (($argv[1] ?? "") === "--control") {{ {ctrl_fn}(); exit(0); }}\n'
            if ctrl_fn
            else ""
        )
        body = (
            "<?php\n"
            f"// Slim standalone developer reproducer for {claim_id}.\n"
            f"require_once __DIR__ . '/{source_name}';\n"
            f"{ctrl_line}"
            f"{test_fn}();\n"
        )
        return repro_name, body, f"php {repro_name}"

    return repro_name, f"// Slim standalone developer reproducer for {claim_id}.\n", f"cat {repro_name}"


def describe(status: str, answer: WriterAnswer | None, reason: str) -> str:
    """The bounded description the handoff and the report carry."""
    if answer is None:
        return reason[:DESCRIPTION_LIMIT]
    head = f"{status}: {answer.test_name} (negative control {answer.control_name}). "
    return (head + (answer.expected_observation or reason))[:DESCRIPTION_LIMIT]


def fence(text: str) -> str:
    """A code fence longer than any backtick run in ``text``, so the content cannot close it."""
    longest = max((len(run) for run in re.findall(r"`+", text)), default=0)
    return "`" * max(3, longest + 1)


def render_readme(*, candidate: PocCandidate, finding: Mapping[str, Any], answer: WriterAnswer, status: str,
                  reason: str, source_name: str, source_text: str, facts: Mapping[str, Any] | None,
                  violations: Sequence[Mapping[str, Any]],
                  slim_reproducer: Mapping[str, Any] | None = None,
                  sandbox_execution: Mapping[str, Any] | None = None) -> str:
    marks = fence(source_text)
    lines = [
        f"# Proof of concept for {code(candidate.claim_id)}", "",
        f"- finding {code(finding.get('title', ''))} ({code(candidate.state)}, judge verdict "
        f"{code(candidate.judge_verdict)})",
        f"- status {code(status)}: {plain(STATUS_TEXT.get(status, reason))}",
        f"- detail: {plain(reason)}", "",
        "This is a unit-test function for developers, written by a model and checked by deterministic validators. "
        "The pipeline compiled it (when the status says so) and checked that its symbols resolve. "
        "It never ran it, and it has no `main`.", "",
        "## What it shows", "", plain(answer.expected_observation) or "No observation was stated.", "",
        f"- test function {code(answer.test_name)}",
        f"- negative control {code(answer.control_name)} (a safe input that must not trigger the condition)", ""]
    if slim_reproducer is not None:
        cmd = str(slim_reproducer.get("one_line_command") or "")
        cmd_fence = fence(cmd)
        repro_file = str(slim_reproducer.get("file_name") or "")
        lines += [
            "## Quick 1-Command Developer Repro", "",
            f"Standalone companion entrypoint: {code(repro_file)}", "",
            f"{cmd_fence}sh",
            cmd,
            cmd_fence, "",
            f"Append {code('--control')} to exercise the negative control ({code(answer.control_name)}) instead.", "",
        ]
    if sandbox_execution is not None:
        lines += [
            "## Sandbox Execution Receipt", "",
            f"- sandbox status: {code(str(sandbox_execution.get('status', 'unknown')))}",
            f"- crash reproduced: {code(str(bool(sandbox_execution.get('crash_reproduced'))).lower())}",
            f"- negative control passed: {code(str(bool(sandbox_execution.get('negative_control_passed'))).lower())}",
            "",
        ]
    if answer.setup:
        lines += ["## Setup", ""] + [f"- {plain(item)}" for item in answer.setup] + [""]
    lines += ["## Where to add it", "",
              f"Add {code(source_name)} (or just the two functions) to the unit-test target of the project. The "
              "functions need the project's headers on the include path"]
    if facts:
        paths = ", ".join(code(item) for item in facts.get("include_paths", ())[:8]) or "none recorded"
        lines[-1] += f"; the sink's translation unit compiled with: include paths {paths}, standard " \
                     f"{code(facts.get('standard') or 'default')}."
    else:
        lines[-1] += "."
    lines += ["", "To observe the fault, build the test with `-fsanitize=address,undefined -g -O0` "
              "(`-fno-omit-frame-pointer` helps stack traces) and run it under a debugger yourself.", ""]
    if answer.breakpoints:
        lines += ["## Breakpoints", ""] + [
            f"- {code(item['function'])} line {item['line']}: {plain(item['why'])}" for item in answer.breakpoints] + [""]
    if answer.notes:
        lines += ["## Notes from the writer", "", plain(answer.notes), ""]
    if violations:
        lines += ["## Why a validator refused it", ""] + [
            f"- {code(item['rule'])}: {plain(item['message'])}" for item in violations[:20]] + [""]
    lines += ["## Limitations", "",
              "- The functions are untrusted model output. Read them before adding them to a test target.",
              "- A status other than `compile_verified` means the build check did not pass or did not run; "
              "`compile_failed` does not contradict the finding.",
              "- By default nothing is linked into an executable or executed by the pipeline unless opt-in isolated "
              "sandbox execution (`execute_in_sandbox = true`) was explicitly commissioned.", "",
              "## Source", "", f"{marks}cpp", source_text.rstrip("\n"), marks, ""]
    return "\n".join(lines).rstrip("\n") + "\n"


def write_candidate(run_root: Path, *, output_root: Path, candidate: PocCandidate, finding: Mapping[str, Any], answer: WriterAnswer,
                    status: str, reason: str, source_text: str, language: str, compile_record: Mapping[str, Any],
                    violations: Sequence[Mapping[str, Any]], policy_verdict: str, provenance: Mapping[str, Any],
                    facts: Mapping[str, Any] | None,
                    sandbox_execution: Mapping[str, Any] | None = None) -> dict[str, Any]:
    """Write candidate artifacts; returned primary references are run-relative, hashed and schema-strict."""
    root = Path(output_root).resolve() / candidate.claim_id
    resolved_run_root = Path(run_root).resolve()
    legacy_attempts = resolved_run_root / "data" / "jobs" / "job_poc_generation" / "attempts"
    modern_jobs_root = resolved_run_root / "jobs" / "job_poc_generation"
    owned_by_attempt = root.is_relative_to(legacy_attempts)
    if not owned_by_attempt and root.is_relative_to(modern_jobs_root):
        rel_parts = root.relative_to(modern_jobs_root).parts
        owned_by_attempt = (
            len(rel_parts) >= 3
            and rel_parts[0] not in ("", ".", "..")
            and bool(re.fullmatch(r"attempt_\d{4}", rel_parts[1]))
        )
    if not owned_by_attempt:
        raise IntegrityError("PoC files must be owned by a producer attempt")
    if root.exists():
        raise IntegrityError("PoC candidate artifacts are immutable; use a new attempt")
    source_name = source_file_name(answer, language)
    atomic_bytes(root / source_name, source_text.encode("utf-8"))

    slim_meta: dict[str, Any] | None = None
    provenance_files: dict[str, Any] = {
        "source": {"name": source_name, "sha256": hashlib.sha256(source_text.encode()).hexdigest()},
        "compile": {"name": "compile.json"},
        "readme": {"name": "README.md"},
    }
    if status != "policy_denied" and NAME.fullmatch(answer.test_name):
        repro_name, repro_text, one_line_cmd = render_slim_reproducer(
            claim_id=candidate.claim_id,
            answer=answer,
            language=language,
            source_name=source_name,
            facts=facts,
        )
        repro_bytes = repro_text.encode("utf-8")
        atomic_bytes(root / repro_name, repro_bytes)
        repro_ref = artifact_ref(run_root, root / repro_name)
        sidecar_doc = {
            "schema": SLIM_REPRODUCER_SCHEMA,
            "claim_id": candidate.claim_id,
            "language": language,
            "file_name": repro_name,
            "source": repro_ref,
            "size_bytes": len(repro_bytes),
            "entrypoint": answer.test_name,
            "control_entrypoint": answer.control_name if NAME.fullmatch(answer.control_name) else None,
            "one_line_command": one_line_cmd,
            "preview_excerpt": repro_text[:PREVIEW_EXCERPT_LIMIT],
        }
        atomic_json(root / "slim_reproducer.json", sidecar_doc)
        sidecar_ref = artifact_ref(run_root, root / "slim_reproducer.json")
        slim_meta = {**sidecar_doc, "sidecar": sidecar_ref}
        provenance_files["slim_reproducer"] = {"name": repro_name, "sha256": repro_ref["sha256"]}
        provenance_files["slim_reproducer_metadata"] = {
            "name": "slim_reproducer.json",
            "sha256": sidecar_ref["sha256"],
        }

    sandbox_meta: dict[str, Any] | None = None
    if sandbox_execution is not None:
        atomic_json(root / "sandbox-execution.json", dict(sandbox_execution))
        sandbox_ref = artifact_ref(run_root, root / "sandbox-execution.json")
        sandbox_meta = {**dict(sandbox_execution), "receipt": sandbox_ref}
        provenance_files["sandbox_execution"] = {
            "name": "sandbox-execution.json",
            "sha256": sandbox_ref["sha256"],
        }

    compile_payload: dict[str, Any] = {
        **compile_record,
        "policy": {"schema": POLICY_SCHEMA, "verdict": policy_verdict, "violations": list(violations)},
    }
    if slim_meta is not None:
        compile_payload["slim_reproducer"] = slim_meta
    if sandbox_meta is not None:
        compile_payload["sandbox_execution"] = sandbox_meta
    atomic_json(root / "compile.json", compile_payload)

    atomic_bytes(
        root / "README.md",
        render_readme(
            candidate=candidate,
            finding=finding,
            answer=answer,
            status=status,
            reason=reason,
            source_name=source_name,
            source_text=source_text,
            facts=facts,
            violations=violations,
            slim_reproducer=slim_meta,
            sandbox_execution=sandbox_meta,
        ).encode("utf-8"),
    )

    provenance_payload: dict[str, Any] = {
        "schema": PROVENANCE_SCHEMA,
        **provenance,
        **nonexecution_assurance(),
        "files": provenance_files,
    }
    if slim_meta is not None:
        provenance_payload["slim_reproducer"] = slim_meta
    if sandbox_meta is not None:
        provenance_payload["sandbox_execution"] = sandbox_meta
    atomic_json(root / "provenance.json", provenance_payload)

    return {"source": artifact_ref(run_root, root / source_name), "compile": artifact_ref(run_root, root / "compile.json"),
            "readme": artifact_ref(run_root, root / "README.md"),
            "provenance": artifact_ref(run_root, root / "provenance.json")}


__all__ = ["COMPILE_VERIFIED", "DESCRIPTION_LIMIT", "SLIM_REPRODUCER_SCHEMA", "describe", "render_readme",
           "render_slim_reproducer", "slim_reproducer_file_name", "source_file_name", "write_candidate"]
