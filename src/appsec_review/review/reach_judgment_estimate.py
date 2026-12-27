"""Command line: what ``review.reach_judgments`` would ask about a set of findings. No model is called.

Writes the core's answer per item to ``--output`` and beside it the estimate, the first questions and the summary. Give it
an output of its own, so that it doesn't replace real decisions.
"""
from __future__ import annotations

import argparse
from collections import defaultdict
from functools import lru_cache
import hashlib
import json
import os
from pathlib import Path
import sys

from appsec_review.config import PROFILES, InferenceSecurityReviewSettings, load_config
from appsec_review.jobs.job_inference_security_review.schemas import SCHEMA_DIRECTORY, SchemaSet
from appsec_review.review.lead_first_check_sources import _File
from appsec_review.review.reach_judgment_sources import AcceptedFunctionSources
from appsec_review.review.reach_judgments import judge_reachability, load_reach_judgment_guidance


class FolderSources(AcceptedFunctionSources):
    """The same source blocks from a folder. Only good for an estimate: the files aren't checked against a run."""

    def __init__(self, root: Path) -> None:
        super().__init__(None, job_id="reach_judgment_estimate")
        self.root = root.resolve(strict=True)
        self._file = lru_cache(maxsize=64)(self._file_at)
        self._spellings = lru_cache(maxsize=1)(self._all_spellings)

    def _code_file(self, path: str, name: str) -> _File | None:
        if (found := self._file(path)) is None:
            with self._lock:
                spellings = self._spellings().get(path.casefold(), [])
            found = self._file(spellings[0]) if len(spellings) == 1 else None
        return found

    def _file_at(self, path: str) -> _File | None:
        place = (self.root / path).resolve()
        if not place.is_relative_to(self.root) or not place.is_file():
            return None
        content = place.read_bytes()
        text = content.decode("utf-8", errors="replace").replace("\r\n", "\n")
        return _File(place.relative_to(self.root).as_posix(), hashlib.sha256(content).hexdigest(),
                     tuple(text.removesuffix("\n").split("\n")))

    def _all_spellings(self) -> dict[str, list[str]]:
        found: dict[str, list[str]] = defaultdict(list)
        for folder, folders, files in os.walk(self.root):
            folders[:] = [name for name in folders if name != ".git"]
            for name in files:
                path = (Path(folder) / name).relative_to(self.root).as_posix()
                found[path.casefold()].append(path)
        return found


def main(arguments: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m appsec_review.review.reach_judgment_estimate", description=__doc__)
    parser.add_argument("--config", type=Path, default=Path("appsec-review.toml"), help="in the repository root")
    parser.add_argument("--profile", choices=PROFILES, default=None)
    parser.add_argument("--store", type=Path, action="append", required=True, help="program store, one per build")
    parser.add_argument("--items", type=Path, required=True, help="JSON lines: item, and function or path and line")
    parser.add_argument("--source-root", type=Path, required=True, help="folder that the paths in the stores start from")
    parser.add_argument("--output", type=Path, required=True, help="JSON lines")
    parser.add_argument("--cache", type=Path, help="folder that keeps finished passes")
    options = parser.parse_args(arguments)
    try:
        settings = load_config(options.config, profile=options.profile).job("job_inference_security_review").typed_settings
        if not isinstance(settings, InferenceSecurityReviewSettings):
            raise ValueError("inference review settings are unavailable")
        root = options.config.resolve().parent
        with options.items.open(encoding="utf-8") as stream:
            items = [json.loads(line) for line in stream if line.strip()]
        summary = judge_reachability(
            options.store, items, options.output, settings=settings.reach_judgments,
            profile=settings.models[settings.reach_judgments.model_profile], infer=None, estimate_only=True,
            guidance=load_reach_judgment_guidance(root), schemas=SchemaSet(root / SCHEMA_DIRECTORY),
            sources=FolderSources(options.source_root), cache=options.cache, log=lambda line: print(line, file=sys.stderr))
    except (ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(summary["estimate"], indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
