"""What the build recipe says about linking. It is a hint about platforms and configurations, never proof."""
from __future__ import annotations

from collections.abc import Iterable, Mapping
from pathlib import Path, PurePosixPath
import re

from .inventory import Signature, normal

RECIPE_SUFFIXES = (".cmake", ".vcxproj", ".props", ".targets", ".build.cs", ".target.cs", ".gyp", ".gn", ".gni", ".bazel", ".mk", ".lua", ".pro")
RECIPE_NAMES = frozenset(("cmakelists.txt", "conanfile.txt", "conanfile.py", "vcpkg.json", "meson.build", "build.bazel", "build",
                          "makefile", "premake5.lua", "sconstruct", "sconscript", "wscript", "configure.ac"))
MAX_BYTES = 4 * 1024 * 1024
_WORD = re.compile(r"[A-Za-z0-9_+.-]+")
_CMAKE_OPEN = re.compile(r"^\s*(if|elseif|else|endif)\s*\((.*)\)\s*$", re.IGNORECASE)
_HASH_OPEN = re.compile(r"^\s*(?:#\s*)?(if|elif|else|endif|ifeq|ifneq|ifdef|ifndef)\b[ \t]*(.*)$")
_BRACE_OPEN = re.compile(r"^\s*\}?\s*(else\s+if|if|else)\b\s*(?:\((.*)\))?\s*\{?\s*$")
_COMMAND = re.compile(r"^\s*(\w+)\s*\(")
_LINKS = re.compile(r"(?i)link_libraries|DependencyModuleNames|AdditionalLibraries|AdditionalDependencies|DelayLoadDLLs|LDLIBS|LDFLAGS|"
                    r"\blibs\b|(?:^|\s)-l\w")
_CONDITION = re.compile(r'Condition\s*=\s*"([^"]+)"')


def is_recipe(path: str) -> bool:
    name = PurePosixPath(path).name.casefold()
    return name in RECIPE_NAMES or name.endswith(RECIPE_SUFFIXES)


def scan(root: Path, paths: Iterable[str], libraries: Mapping[str, Signature]) -> tuple[list[dict], int]:
    """(library, path, line, conditions, links) for every line of a build recipe that names a library.

    ``links`` marks a line that puts the library into a product; the others only declare or configure it.
    """
    names = {normal(name): item.library for item in libraries.values() for name in {item.library, *item.folders} if len(normal(name)) > 2}
    rows: list[dict] = []
    read = 0
    for path in sorted(paths):
        source = root / path
        try:
            if source.stat().st_size > MAX_BYTES:
                continue
            data = source.read_bytes()
        except OSError:
            continue
        read += len(data)
        rows.extend(_scan_text(path, data.decode("utf-8", "replace"), names, libraries))
    return rows, read


def _scan_text(path: str, text: str, names: Mapping[str, str], libraries: Mapping[str, Signature]) -> Iterable[dict]:
    lower = path.casefold()
    cmake = lower.endswith("cmakelists.txt") or lower.endswith(".cmake")
    script = lower.endswith((".mk", "makefile"))
    braces = lower.endswith(".cs")
    xml = lower.endswith((".vcxproj", ".props", ".targets"))
    stack: list[str] = []
    group = command = waiting = last = ""
    blocks: list[bool] = []
    for number, line in enumerate(text.splitlines(), 1):
        match = _CMAKE_OPEN.match(line) if cmake else _HASH_OPEN.match(line) if script else None
        if match:
            word, condition = match.group(1).casefold(), match.group(2).strip()
            if word.startswith("if"):
                stack.append(f"{word} {condition}" if word != "if" else condition)
            elif word in ("else", "elseif", "elif") and stack:
                stack[-1] = f"not ({stack[-1]})" + (f" and {condition}" if word != "else" and condition else "")
            elif word == "endif" and stack:
                stack.pop()
            continue
        if braces and (match := _BRACE_OPEN.match(line)):
            word, condition = " ".join(match.group(1).split()), (match.group(2) or "").strip()
            _close_blocks(line, blocks, stack)
            waiting = condition if word == "if" else f"not ({last})" + (f" and {condition}" if condition else "")
            last = waiting
            if line.rstrip().endswith("{"):
                blocks.append(True)
                stack.append(waiting)
                waiting = ""
            continue
        if braces and waiting and line.strip().startswith("{"):
            blocks.append(True)
            stack.append(waiting)
            waiting = ""
            continue
        if xml and "<ItemDefinitionGroup" in line:
            found = _CONDITION.search(line)
            group = found.group(1) if found else ""
        if line.lstrip().startswith(("#", "//")) and not xml:
            continue
        if cmake and (match := _COMMAND.match(line)):
            command = match.group(1)
        seen = set()
        for word in _WORD.findall(line):
            library = names.get(normal(word)) or names.get(normal(word.rsplit(".", 1)[0]))
            if library is None:
                library = next((item.library for item in libraries.values() if item.is_file(word)), None)
            if library and library not in seen:
                seen.add(library)
                found = _CONDITION.search(line) if xml else None
                conditions = [*stack, *([waiting] if waiting else []), *([group] if group else []), *([found.group(1)] if found else [])]
                yield {"library": library, "path": path, "line": number, "conditions": conditions, "text": line.strip()[:200],
                       "links": bool(_LINKS.search(command if cmake else line))}
        if braces and line.strip():
            waiting = ""
            _close_blocks(line, blocks, stack)
            blocks += [False] * max(0, line.count("{") - line.count("}"))


def _close_blocks(line: str, blocks: list[bool], stack: list[str]) -> None:
    ended = line.count("}") - (0 if line.lstrip().startswith("}") else line.count("{"))
    for _ in range(max(0, ended)):
        if blocks and blocks.pop() and stack:
            stack.pop()


def link_inputs(text: str) -> dict[str, list[str]]:
    """Output file name to its link inputs, from ``build.ninja``."""
    found: dict[str, list[str]] = {}
    current = ""
    for line in text.replace("$\n", " ").splitlines():
        if line.startswith("build ") and ":" in line:
            outputs, rest = line[6:].split(":", 1)
            words = rest.split()
            current = ""
            if words and re.search(r"(?i)link", words[0]):
                current = outputs.split("|")[0].split()[0].rsplit("/", 1)[-1]
                found.setdefault(current, []).extend(word for word in words[1:] if word not in ("|", "||"))
        elif current and re.match(r"\s+(?:LINK_LIBRARIES|LINK_FLAGS)\s*=", line):
            found[current].extend(line.split("=", 1)[1].split())
        elif not line.startswith(" "):
            current = ""
    return found
