"""Command line: what ``review.reach_judgments`` would ask about a set of findings. No model is called.

Writes the core's answer per item to ``--output`` and beside it the estimate, the first questions and the summary. With
``--outside`` it does the same for the findings that aren't in a C++ function (``review.reach_outside_code``). Give it
outputs of its own, so that it doesn't replace real decisions.
"""
from __future__ import annotations

import argparse
from collections import defaultdict
from collections.abc import Sequence
from contextlib import ExitStack, closing
from functools import cached_property, lru_cache
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import sys

from appsec_review.config import PROFILES, InferenceSecurityReviewSettings, load_config
from appsec_review.jobs.job_inference_security_review.schemas import SCHEMA_DIRECTORY, SchemaSet
from appsec_review.review.lead_first_check_sources import _File
from appsec_review.review.line_owners import ParsedFile, read_parsed
from appsec_review.review.reach_judgment_sources import AcceptedFunctionSources
from appsec_review.review.reach_judgments import judge_reachability, load_reach_judgment_guidance
from appsec_review.review.reach_outside_code import judge_outside_code, load_outside_code_guidance


_WORD = re.compile(r"[^\W_]+")          # as the text index of a run splits a name


class _NotChecked(ParsedFile):
    def doubt(self, *_: object) -> None:
        return None


class FolderSources(AcceptedFunctionSources):
    """The same source blocks from a folder. Only good for an estimate: the files aren't checked against a run.

    ``syntax`` has the files of tree-sitter's accepted output. Without them every line counts as confirmed.
    """

    def __init__(self, root: Path, syntax: Sequence[Path] = ()) -> None:
        super().__init__(None, job_id="reach_judgment_estimate")
        self.root, self.syntax = root.resolve(strict=True), syntax
        self._file = lru_cache(maxsize=64)(self._file_at)
        self._spellings = lru_cache(maxsize=1)(self._all_spellings)
        self._words = lru_cache(maxsize=1)(self._all_words)

    def parsed(self, path: str, *, name: str) -> ParsedFile | None:
        return super().parsed(path, name=name) if self.syntax else _NotChecked()

    @cached_property
    def _parsed(self) -> dict[str, ParsedFile]:
        with ExitStack() as opened:
            return read_parsed(opened.enter_context(closing(sqlite3.connect(f"{path.resolve().as_uri()}?mode=ro&immutable=1", uri=True)))
                               for path in self.syntax)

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

    def naming(self, word: str) -> tuple[tuple[str, ...], bool]:
        with self._lock:
            words = self._words()
        parts = _WORD.findall(word.casefold())
        return tuple(sorted(set.intersection(*(words[part] for part in parts)))) if parts else (), bool(parts)

    def _all_words(self) -> dict[str, set[str]]:
        found: dict[str, set[str]] = defaultdict(set)
        for path in (path for paths in self._spellings().values() for path in paths):
            content = (self.root / path).read_bytes() if (self.root / path).is_file() else b"\0"
            if b"\0" not in content:
                for word in set(_WORD.findall(content.decode("utf-8", errors="replace").casefold())):
                    found[word].add(path)
        return found


def main(arguments: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m appsec_review.review.reach_judgment_estimate", description=__doc__)
    parser.add_argument("--config", type=Path, default=Path("appsec-review.toml"), help="in the repository root")
    parser.add_argument("--profile", choices=PROFILES, default=None)
    parser.add_argument("--store", type=Path, action="append", required=True, help="program store, one per build")
    parser.add_argument("--items", type=Path, required=True,
                        help="JSON lines: item, and function or path and line; --outside needs a statement as well, and reads "
                             "rule, family, package and advisory; weaknesses are the CWE names of a finding")
    parser.add_argument("--source-root", type=Path, required=True, help="folder that the paths in the stores start from")
    parser.add_argument("--syntax", type=Path, nargs="+", default=(), metavar="FILE",
                        help="SQLite files of the run's job_tree_sitter_ast; without them the lines of the findings aren't checked, "
                             "and there are more questions than a review asks")
    parser.add_argument("--output", type=Path, required=True, help="JSON lines")
    parser.add_argument("--outside", type=Path, help="JSON lines: the same for the findings outside C++ functions")
    parser.add_argument("--cache", type=Path, help="folder that keeps finished passes")
    options = parser.parse_args(arguments)
    try:
        config = load_config(options.config, profile=options.profile)
        settings = config.job("job_inference_security_review").typed_settings
        if not isinstance(settings, InferenceSecurityReviewSettings):
            raise ValueError("inference review settings are unavailable")
        root = options.config.resolve().parent
        with options.items.open(encoding="utf-8") as stream:
            items = [json.loads(line) for line in stream if line.strip()]
        asking = {
            "settings": settings.reach_judgments, "profile": settings.models[settings.reach_judgments.model_profile],
            "infer": None, "estimate_only": True, "not_reachable_is_proof": config.vetting.not_reachable_is_proof,
            "schemas": SchemaSet(root / SCHEMA_DIRECTORY),
            "sources": FolderSources(options.source_root, options.syntax), "log": lambda line: print(line, file=sys.stderr)}
        summaries = [judge_reachability(options.store, items, options.output, cache=options.cache,
                                        allow_files_not_built=config.vetting.allow_files_not_built,
                                        guidance=load_reach_judgment_guidance(root), **asking)]
        if options.outside is not None:
            summaries.append(judge_outside_code(options.output, items, options.outside,
                                                guidance=load_outside_code_guidance(root), **asking))
    except (ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    for summary in summaries:
        print(json.dumps(summary["estimate"], indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
