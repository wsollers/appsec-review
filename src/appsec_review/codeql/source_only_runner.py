"""Create a C# CodeQL database from source alone, inside the CodeQL container.

The runner built into the CodeQL images refuses C# without a build. This stdlib-only script is
staged next to the workspace for the one scope whose plan chose source-only extraction, and it
accepts nothing else. It runs in the Linux and in the Windows image.
"""
from __future__ import annotations

from collections.abc import Sequence
import importlib.util
import os
from pathlib import Path
import shutil
import sys
from types import ModuleType


SCHEMA = "appsec-review/codeql-source-only-runner/1"
LANGUAGE = "csharp"
WINDOWS = os.name == "nt"
STAGED_DIRECTORY = "runner"
STAGED_NAME = "source_only_runner.py"
IMAGE_RUNNER = r"C:\appsec\codeql_runner.py" if WINDOWS else "/opt/appsec/codeql_runner.py"
NO_DOTNET = "the CodeQL image has no dotnet command, which the C# extractor needs; rebuild the image"


def is_staged(scratch: Path) -> bool:
    return (scratch / STAGED_DIRECTORY / STAGED_NAME).is_file()


def _load(name: str, path: Path) -> ModuleType:
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"CodeQL runner module is unavailable: {name}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def main(argv: Sequence[str] | None = None) -> int:
    if WINDOWS:
        for stream in (sys.stdout, sys.stderr):
            stream.reconfigure(encoding="utf-8", errors="replace", newline="\n")
    runner = _load("codeql_image_runner", Path(IMAGE_RUNNER))
    try:
        parsed = runner.parser().parse_args(argv)
        if (parsed.action != "database" or parsed.language != LANGUAGE or parsed.mode != "none"
                or parsed.replay is not None):
            raise ValueError("the staged CodeQL runner supports only source-only C# databases")
        if shutil.which("dotnet") is None:
            raise RuntimeError(NO_DOTNET)
        runner.NONE_LANGUAGES = {*runner.NONE_LANGUAGES, LANGUAGE}
        runner.database(parsed)
    except Exception as exc:
        print(f"codeql-runner: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2
    finally:
        runner._make_host_accessible()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
