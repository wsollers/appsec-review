"""Lean lemmas about ``CxxModel`` that a proof may import.

The lemmas say what an operation of the model needs and what it leaves, for any function. They name no
analyzed program. ``CxxModel`` says what the C++ means; this library only follows from it, so a mistake
here makes a proof fail and can't make a false statement provable.
"""
from __future__ import annotations

import hashlib
from collections.abc import Mapping
from pathlib import Path

PROOF_LIBRARY_ROOT = "CxxProof"

_HERE = Path(__file__).resolve().parent


def proof_library_modules() -> dict[str, str]:
    """The text of every module of the library, by module name."""
    return {".".join(path.relative_to(_HERE).with_suffix("").parts): path.read_text(encoding="utf-8")
            for path in sorted(_HERE.rglob("*.lean"))}


def proof_library_digest(modules: Mapping[str, str] | None = None) -> str:
    """Identifies the text of the library. It doesn't cover ``CxxModel``, which the model's manifest records."""
    rows = proof_library_modules() if modules is None else modules
    return hashlib.sha256("".join(
        f"{name}\0{hashlib.sha256(text.encode()).hexdigest()}\n" for name, text in sorted(rows.items())
    ).encode()).hexdigest()


__all__ = ["PROOF_LIBRARY_ROOT", "proof_library_digest", "proof_library_modules"]
