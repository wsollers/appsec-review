"""What a published store was made from. The job rebuilds a store, and the import refuses one, if any of it differs."""

from __future__ import annotations

import hashlib
import re
from collections.abc import Iterable, Mapping
from dataclasses import asdict, dataclass
from functools import cache
from pathlib import Path
from typing import TYPE_CHECKING, Any

from appsec_review.storage import canonical_json, file_sha256

from .store import FORMAT
from .tables import KEY_VERSION

if TYPE_CHECKING:
    from appsec_review.config.declared_entry_points import DeclaredEntryPoint

EVIDENCE_FOLDER = "program-evidence"
BINARIES = "binaries.txt"
_IMPORT = re.compile(r"^\s*from \.(\w+) import", re.MULTILINE)
_SHA256 = re.compile(r"[0-9a-f]{64}")


def _code(*modules: str) -> str:
    """The hash of these modules and what they import from this package."""
    folder, needed, waiting = Path(__file__).parent, {}, list(modules)
    while waiting:
        if (name := waiting.pop()) not in needed:
            text = (folder / f"{name}.py").read_bytes()
            needed[name] = hashlib.sha256(text).hexdigest()
            waiting += _IMPORT.findall(text.decode("utf-8"))
    return hashlib.sha256(canonical_json(needed)).hexdigest()


@cache
def builder_identity() -> str:
    """The Python code that turns query results into a store."""
    return _code("export")


@cache
def converter_identity() -> str:
    """The Python code that turns the recording of a linked binary into evidence."""
    return _code("binary_index", "recorded_index")


@dataclass(frozen=True, slots=True)
class BinaryEvidence:
    files: tuple[Path, ...] = ()
    binaries: tuple[str, ...] = ()

    def identity(self) -> dict[str, Any]:
        return {"files": sorted(file_sha256(path) for path in self.files), "binaries": sorted(self.binaries)}


def binary_evidence(metadata_root: Path, database_identity: str) -> BinaryEvidence:
    """What was put into ``<metadata root>/program-evidence/<database identity>/``: ``*.jsonl`` files with facts from linked
    binaries, and ``binaries.txt`` with the SHA-256 of every binary of the build, one per line."""
    folder = Path(metadata_root) / EVIDENCE_FOLDER / database_identity
    files = tuple(sorted(folder.glob("*.jsonl")))
    listed = folder / BINARIES
    binaries = tuple(listed.read_text(encoding="utf-8").split()) if listed.is_file() else ()
    if wrong := [value for value in binaries if _SHA256.fullmatch(value) is None]:
        raise ValueError(f"{listed} must have one SHA-256 per line, not {wrong[0][:80]!r}")
    return BinaryEvidence(files, binaries)


def producer(*, pack_sha256: str, release: str, source_fingerprint: str, declared: Iterable[DeclaredEntryPoint],
             evidence: BinaryEvidence, missing: Iterable[str] = (), accepted_empty: Iterable[str] = (),
             clean_full_build: bool = False, linked: Mapping[str, Any] | None = None) -> dict[str, Any]:
    """The ``producer`` of the manifest. ``missing`` names the queries without a result, ``accepted_empty`` the tables that the
    operator accepts as empty. ``clean_full_build``: the operator says that the traced build compiled all its files.
    ``linked`` says what the run itself read from the linked binaries, if the store has it."""
    inputs = {"source": source_fingerprint, "declared": [asdict(entry) for entry in declared], "evidence": evidence.identity()}
    if accepted_empty := sorted(accepted_empty):
        inputs["accepted_empty"] = accepted_empty
    if clean_full_build:
        inputs["clean_full_build"] = True
    if linked:
        inputs["linked"] = linked
    return {"pack": pack_sha256, "codeql": release, "builder": builder_identity(), "format": FORMAT, "keys": KEY_VERSION,
            "inputs": hashlib.sha256(canonical_json(inputs)).hexdigest(), "missing": sorted(missing)}


_MEANING = {"pack": "version of the queries", "codeql": "CodeQL release", "builder": "version of the code that builds stores",
            "format": "store format", "keys": "version of the function keys",
            "inputs": "source, declared entry points, accepted empty tables, declared clean builds or binary evidence"}


def manifest_name(producer: Mapping[str, Any]) -> str:
    """The manifest of what is made from exactly this. Another run with the same database may declare other entry points."""
    parts = {key: producer[key] for key in _MEANING}
    return f"manifest-{hashlib.sha256(canonical_json(parts)).hexdigest()[:16]}.json"


def difference(found: object, expected: Mapping[str, Any]) -> str:
    """Why a store with the producer ``found`` can't stand for one that this run would build, or ""."""
    if not isinstance(found, Mapping):
        return "it doesn't record what it was made from"
    if other := [text for key, text in _MEANING.items() if found.get(key) != expected[key]]:
        return f"it was made with another {', another '.join(other)}"
    if found.get("missing") != []:
        return f"queries without a result: {', '.join(map(str, found.get('missing') or ('unknown',)))}"
    return ""


__all__ = ["BinaryEvidence", "binary_evidence", "builder_identity", "converter_identity", "difference", "manifest_name", "producer"]
