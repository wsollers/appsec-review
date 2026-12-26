"""The build configuration (Debug, Release, ...) that an accepted build receipt records."""
from __future__ import annotations

from collections.abc import Mapping, Sequence
import re
from typing import Any

UNKNOWN_BUILD_CONFIGURATION = "unknown"

_SHELLS = frozenset({"sh", "bash", "cmd", "powershell", "pwsh"})
_NAME = re.compile(r"[A-Za-z][A-Za-z0-9_ .+-]{0,63}")
_CMAKE_TYPE = re.compile(r"(?:-D)?CMAKE_BUILD_TYPE(?::[A-Za-z]+)?=(.*)")
_MSBUILD_PROPERTY = re.compile(r"(?i)(?:/|--?)p(?:roperty)?:(?:[^;]*;)*Configuration=([^;]*)")
_MULTI_CONFIG_GENERATOR = re.compile(r"(?i)-G\s*[\"']?(?:Visual Studio|Xcode|Ninja Multi-Config)")
_OPTIONS = frozenset({"--configuration", "-configuration", "-config", "--buildtype", "-dbuildtype", "--build-type"})
# Options that name a configuration only for one tool.
_TOOL_OPTIONS = {"-c": "dotnet", "-T": "waf", "--profile": "cargo"}
_SCRIPT_ARGUMENTS = frozenset({"debug", "release", "relwithdebinfo", "minsizerel"})


def _tool_name(value: str) -> str:
    return re.sub(r"\.(?:exe|bat|cmd)$", "", re.split(r"[/\\]", value)[-1].lower())


def _words(argv: object) -> list[str]:
    if not isinstance(argv, Sequence) or isinstance(argv, (str, bytes)) or not argv:
        return []
    words = [str(item) for item in argv]
    if _tool_name(words[0]) not in _SHELLS:
        return words
    if words[1:2] in (["-c"], ["-lc"]):
        del words[1]
    return [word for item in words for word in re.split(r"[\s;&|]+", re.sub(r"[\"']", "", item)) if word]


def recorded_build_configuration(receipt: object) -> str:
    """The one configuration an accepted build receipt records, or ``"unknown"``.

    Nothing is inferred: a default that the receipt does not record, or commands that name
    different configurations, give ``"unknown"``.
    """
    if not isinstance(receipt, Mapping):
        return UNKNOWN_BUILD_CONFIGURATION
    windows_msvc = receipt.get("windows_msvc")
    if isinstance(windows_msvc, Mapping) and windows_msvc.get("configuration"):
        return _single([str(windows_msvc["configuration"])])
    recipe: Mapping[str, Any] = receipt["recipe"] if isinstance(receipt.get("recipe"), Mapping) else {}
    commands = [*(recipe.get("configure_commands") or ()), *(recipe.get("build_commands") or ())]
    # A Windows build script has no recipe; its receipt records the operator's command itself.
    script = receipt.get("build_system") == "windows_script"
    if script:
        commands.extend(item.get("argv") for item in receipt.get("commands") or () if isinstance(item, Mapping))
    named: list[str] = []
    cmake_types: list[str] = []
    cmake_configs: list[str] = []
    multi_config = runs_cmake = False
    for words in map(_words, commands):
        tools = {_tool_name(word) for word in words}
        runs_cmake = runs_cmake or "cmake" in tools
        multi_config = multi_config or bool(_MULTI_CONFIG_GENERATOR.search(" ".join(words)))
        for word, following in zip(words, [*words[1:], ""]):
            if match := _CMAKE_TYPE.fullmatch(word):
                cmake_types.append(match[1])
                continue
            if match := _MSBUILD_PROPERTY.match(word):
                named.append(match[1])
                continue
            option, *attached = re.split(r"[=:]", word, maxsplit=1)
            value = attached[0] if attached else following
            if option.lower() in _OPTIONS or _TOOL_OPTIONS.get(option) in tools:
                named.append(value)
            elif option == "--config" and "cmake" in tools:
                cmake_configs.append(value)
            elif word == "--release" and "cargo" in tools:
                named.append("release")
            elif script and word.lower() in _SCRIPT_ARGUMENTS:
                named.append(word)
    environment = recipe.get("environment")
    if runs_cmake and not cmake_types and isinstance(environment, Mapping) and environment.get("CMAKE_BUILD_TYPE"):
        cmake_types.append(str(environment["CMAKE_BUILD_TYPE"]))
    # Multi-configuration generators read --config; every other one reads CMAKE_BUILD_TYPE only.
    return _single([*named, *(cmake_configs if multi_config else cmake_types)])


def _single(values: Sequence[str]) -> str:
    names = [value.strip().strip("\"'") for value in values]
    if len({name.casefold() for name in names}) != 1 or not _NAME.fullmatch(names[0]):
        return UNKNOWN_BUILD_CONFIGURATION
    return names[0]
