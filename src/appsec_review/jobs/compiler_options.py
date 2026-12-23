"""Options of a captured compile command that an analysis compiler must not be given.

An analysis repeats a captured command for its include paths, macros and language options. It never needs
an option that makes the compiler load or run something the build supplied: a plugin, a configuration or
response file, or replacements for the compiler's own programs.
"""
from __future__ import annotations

import re
from collections.abc import Sequence

# Matched after reducing leading dashes to one, because the drivers accept both spellings for many options.
_CODE_LOADING = re.compile(
    r"-(?:"
    r"fplugin|fpass-plugin|iplugindir|plugin|add-plugin|load(?:$|=|-pass-plugin)"  # compiler plugins
    r"|fmodule-mapper"                                                             # GCC: may name a program
    r"|config|specs"                                                               # files holding more options
    r"|wrapper|B|prefix"                                                           # programs the driver runs
    r"|mllvm"                                                                      # options for LLVM itself
    r")")
_TAKES_NEXT = frozenset({"-load", "-plugin", "-add-plugin", "-config", "-specs", "-wrapper", "-B", "-prefix", "-mllvm"})
_PLUGIN_ARGUMENT = "-plugin-arg-"      # "-plugin-arg-NAME" takes the next argument
# These can carry macros or include directories: files of options, preprocessor lists, and the directory
# prefixes, which GCC also searches for headers.
_CARRIES_CONTEXT = re.compile(r"@|-Wp,|-(?:config|specs|B|prefix)")
# "-Wp,-MD,FILE" only names the dependency file to write.
_DEPENDENCY_FILE = re.compile(r"-Wp,-MM?D,[^,-][^,]*")
# These hand their value to another stage of the compiler, so they go when their value goes.
_FORWARDS_NEXT = re.compile(r"-X(?:clang|preprocessor|analyzer|assembler|linker|arch_.+|openmp-target.*)")


def _loads_code(argument: str) -> bool:
    if argument.startswith("@"):
        return len(argument) > 1
    if argument.startswith("-Wp,"):
        return (_DEPENDENCY_FILE.fullmatch(argument) is None
                and not all(part.startswith(("-D", "-U")) for part in argument[4:].split(",")))
    if argument.startswith("-Xclang="):
        return _loads_code(argument.removeprefix("-Xclang="))
    return _CODE_LOADING.match(_one_dash(argument)) is not None


def _one_dash(argument: str) -> str:
    return "-" + argument.lstrip("-") if argument.startswith("-") else argument


def _takes_next(argument: str) -> bool:
    return argument in _TAKES_NEXT or argument.startswith(_PLUGIN_ARGUMENT)


def may_carry_macros_or_includes(dropped: str) -> bool:
    """Whether a dropped entry could have set macros or include directories the analysis now lacks."""
    words = dropped.split(" ")
    while len(words) > 1 and _FORWARDS_NEXT.fullmatch(words[0]):
        words.pop(0)
    return _CARRIES_CONTEXT.match(_one_dash(words[0].removeprefix("-Xclang="))) is not None


def split_code_loading_options(arguments: Sequence[str]) -> tuple[list[str], list[str]]:
    """Return the arguments to keep, and the dropped ones, each with the value it takes.

    Every argument is checked by itself, wherever it stands, so an argument that follows an option taking a
    value is not trusted to be only that value.
    """
    kept: list[str] = []
    dropped: list[str] = []
    index = 0
    while index < len(arguments):
        argument = arguments[index]
        index += 1
        if not _loads_code(argument):
            kept.append(argument)
            continue
        entry = [argument]
        if kept and _FORWARDS_NEXT.fullmatch(kept[-1]):
            entry.insert(0, kept.pop())
        if _takes_next(_one_dash(argument)) and index < len(arguments):
            if _FORWARDS_NEXT.fullmatch(arguments[index]) and index + 1 < len(arguments):
                entry.append(arguments[index])
                index += 1
            entry.append(arguments[index])
            index += 1
        dropped.append(" ".join(entry))
    return kept, dropped
