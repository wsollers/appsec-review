"""Which language a source file is written in, as far as its name says so."""
from __future__ import annotations

from typing import Mapping

_NATIVE_EXTENSIONS = frozenset({
    "c", "cc", "cpp", "cxx", "c++", "h", "hh", "hpp", "hxx", "h++", "ipp", "inl", "tpp",
    "m", "mm", "s", "asm", "f", "f90", "rs", "zig",
})
_RUNTIME_FAMILY_BY_EXT: Mapping[str, str] = {
    **{ext: "native" for ext in _NATIVE_EXTENSIONS},
    "py": "python", "pyw": "python", "pyx": "python",
    "js": "javascript", "jsx": "javascript", "mjs": "javascript", "cjs": "javascript",
    "ts": "javascript", "tsx": "javascript", "vue": "javascript", "svelte": "javascript",
    "java": "jvm", "kt": "jvm", "kts": "jvm", "scala": "jvm", "groovy": "jvm", "clj": "jvm",
    "cs": "dotnet", "fs": "dotnet", "vb": "dotnet",
    "go": "go",
    "rb": "ruby", "erb": "ruby",
    "php": "php", "phtml": "php",
    "sh": "shell", "bash": "shell", "zsh": "shell", "ps1": "shell",
}


def module_stem(path: str) -> str:
    """The path without its extension, which the two halves of a module share (``a/b.h`` and ``a/b.cpp``)."""
    head, dot, _ = path.rpartition(".")
    return head if dot and "/" not in path[len(head):] else path


def runtime_family(path: str | None) -> str | None:
    """The language family of a source file, by its extension; ``None`` when that says nothing."""
    if not isinstance(path, str) or not path.strip():
        return None
    filename = path.strip().replace("\\", "/").rsplit("/", 1)[-1]
    if "." not in filename:
        return None
    ext = filename.rsplit(".", 1)[-1].lower()
    return _RUNTIME_FAMILY_BY_EXT.get(ext)
