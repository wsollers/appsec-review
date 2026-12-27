"""The C and C++ library functions that start another program, with the position of the command argument.

The Windows headers define names such as ``CreateProcess`` as macros for the ``A`` or ``W`` function. Source code
mostly has the plain name, and binaries only have the other two, so all three are listed.
"""
from __future__ import annotations

from collections.abc import Mapping
from types import MappingProxyType

_POSIX = {
    "system": 0, "popen": 0, "execl": 0, "execle": 0, "execlp": 0, "execv": 0, "execve": 0, "execvp": 0,
    "execvpe": 0, "fexecve": 1, "posix_spawn": 1, "posix_spawnp": 1,
}
_WINDOWS_TEXT = {
    "CreateProcess": 1, "CreateProcessAsUser": 2, "ShellExecute": 2, "ShellExecuteEx": 0,
}
_WINDOWS = {
    "WinExec": 0, "CreateProcessWithLogonW": 5, "CreateProcessWithTokenW": 3,
    "_popen": 0, "_wpopen": 0, "_tpopen": 0, "_wsystem": 0, "_tsystem": 0,
    **{name + suffix: position for name, position in _WINDOWS_TEXT.items() for suffix in ("", "A", "W")},
    **{f"_{text}{family}{suffix}": position for family, position in (("exec", 0), ("spawn", 1))
       for text in ("", "w", "t") for suffix in ("l", "le", "lp", "lpe", "v", "ve", "vp", "vpe")},
}

WINDOWS_PROCESS_LAUNCHES: Mapping[str, int] = MappingProxyType(_WINDOWS)
PROCESS_LAUNCHES: Mapping[str, int] = MappingProxyType({**_POSIX, **_WINDOWS})


def launch_family(name: str) -> str:
    """The function without the text variant, so that one rule covers ``CreateProcess``, ``?A`` and ``?W``."""
    if name in {"_popen", "_wpopen", "_tpopen"}:
        return "popen"
    if name in {"_wsystem", "_tsystem"}:
        return "system"
    if name[:-1] in _WINDOWS_TEXT:
        return name[:-1]
    return name
