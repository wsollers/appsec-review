"""Which options of a captured compile command an analysis compiler is given.

An analysis repeats a captured command for its include paths, macros and language options. It never needs
an option that makes the compiler load or run something the build supplied: a plugin, a configuration or
response file, or replacements for the compiler's own programs. Every other option is either repeated,
known not to change the code of a source file, or reported as left out.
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
# These can carry macros or include directories: files of options, preprocessor lists, the directory prefixes,
# which GCC also searches for headers, and the options that select headers, a library or a system root.
_CARRIES_CONTEXT = re.compile(r"@|-Wp,|-(?:config|specs|B|prefix)"
                              r"|-(?:i(?!plugindir)|nostd|nobuiltininc|stdlib|gcc-|arch|target|sysroot|[ADFIU]"
                              r"|define-macro|undefine-macro|no-standard-inc)")
# "-Wp,-MD,FILE" only names the dependency file to write.
_DEPENDENCY_FILE = re.compile(r"-Wp,-MM?D,[^,-][^,]*")
# These hand their value to another stage of the compiler, so they go when their value goes.
_FORWARDS_NEXT = re.compile(r"-X(?:clang|preprocessor|analyzer|assembler|linker|arch_.+|openmp-target.*)")

PATH_FLAGS = ("-isystem", "-iquote", "-idirafter", "-include", "-imacros", "-I", "--sysroot")
_KEPT_WITH_NEXT = frozenset({*PATH_FLAGS, "-D", "-U", "-x", "-target", "--target"})
_KEPT = re.compile(r"-(?:[DUfmWx]|-?std=|-target=|isystem|iquote|idirafter|include|imacros|I|-sysroot).+"
                   r"|-(?:pthread|ansi|undef|trigraphs)", re.S)
_KEPT_FOR_FRONTEND = re.compile(r"-[DUfmW].+", re.S)
# These start like an option above, but are another one.
_NOT_KEPT = re.compile(r"-include-pch|-isystem-after.*")
OPTIMIZATION = re.compile(r"-O(?:\d+|[gsz]|fast)?")
# Outputs, messages, debug information, profiling and linking. None of them changes what a source file means.
_NO_EFFECT = re.compile(
    r"-(?:[cSpsvwQW]|[olLTz].+|g(?!cc-).*|M(?:M?D?|P|G|V|[FTQJ].+)|pg|pipe|time|pedantic(?:-errors)?|emit-llvm|save-temps(?:=.*)?"
    r"|-?coverage|-verbose|###|Qunused-arguments|f(?:no-)?color-diagnostics|f(?:no-)?diagnostics-color(?:=.*)?"
    r"|shared|static|static-pie|pie|no-pie|rdynamic|nostdlib(?:\+\+)?|nodefaultlibs|nostartfiles|nolibc"
    r"|shared-libgcc|static-lib(?:gcc|stdc\+\+|asan|tsan|ubsan))", re.S)
_NO_EFFECT_WITH_NEXT = frozenset({
    "-o", "-MF", "-MT", "-MQ", "-MJ", "-l", "-L", "-T", "-z", "-u", "-e", "-Xlinker", "-Xassembler", "-Xanalyzer",
    "-framework", "-dumpdir", "-dumpbase", "-dumpbase-ext", "-aux-info", "-serialize-diagnostics",
    "--serialize-diagnostics"})
_LEFT_OUT_WITH_NEXT = frozenset({
    "-isysroot", "-iframework", "-iprefix", "-iwithprefix", "-iwithprefixbefore", "-imultilib", "-isystem-after",
    "-cxx-isystem", "-stdlib++-isystem", "-ivfsoverlay", "-include-pch", "-gcc-toolchain", "-arch", "-F", "-A", "-G",
    "--param"})
_INPUT = re.compile(r".+\.(?:c|cc|cp|cpp|cxx|c\+\+|m|mm|i|ii|s|sx|h|hh|hpp|cppm|ixx|o|lo|obj|a|so)", re.I | re.S)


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


def split_replayed_options(arguments: Sequence[str]) -> tuple[list[list[str]], list[list[str]]]:
    """Split a command without code-loading options into the options to repeat and those left out.

    Each option is a list with the values it takes. An option that this module does not know is left out,
    and one that cannot change the code of the source file is in neither list. Input files are ignored.
    """
    kept: list[list[str]] = []
    left_out: list[list[str]] = []
    optimization: list[str] = []
    values = [argument for argument in arguments if argument != "-Xpreprocessor"]
    index = 0
    previous_left_out = False      # an unknown option may take the argument that follows it
    while index < len(values):
        value, following = values[index], values[index + 1:index + 2]
        index += 1
        after_left_out, previous_left_out = previous_left_out, False
        if value == "-Xclang" and following in ([flag] for flag in (*PATH_FLAGS, "-include-pch")) \
                and values[index + 1:index + 2] == ["-Xclang"] and index + 2 < len(values):
            (left_out if following == ["-include-pch"] else kept).append([*following, values[index + 2]])
            index += 3
        elif value == "-Xclang" and following and _KEPT_FOR_FRONTEND.fullmatch(following[0]):
            kept.append([value, *following])
            index += 1
        elif value in _NO_EFFECT_WITH_NEXT:
            index += 1
        elif _FORWARDS_NEXT.fullmatch(value) or value in _LEFT_OUT_WITH_NEXT:
            left_out.append([value, *following])
            index += 1
        elif value in _KEPT_WITH_NEXT:
            (kept if following else left_out).append([value, *following])
            index += 1
        elif OPTIMIZATION.fullmatch(value):
            optimization = [value]
        elif not value.startswith("-"):
            if after_left_out and not _INPUT.fullmatch(value):
                left_out[-1].append(value)
        elif _NO_EFFECT.fullmatch(value):
            pass
        elif _KEPT.fullmatch(value) and not _NOT_KEPT.fullmatch(value):
            kept.append([value])
        else:
            left_out.append([value])
            previous_left_out = True
    # A precompiled header changes nothing when the header itself is included as well.
    included = {option[1] for option in kept if option[0] == "-include"}
    left_out = [option for option in left_out
                if not (option[0] == "-include-pch" and option[-1].removesuffix(".pch") in included)]
    if optimization not in ([], ["-O0"]):
        left_out.append(optimization)
    return kept, left_out


_LAUNCHERS = frozenset({"ccache", "sccache", "distcc", "icecc"})


def split_compiler(argv: Sequence[str]) -> tuple[str, list[str]]:
    """The name of the compiler a captured command runs, and its arguments."""
    names = [argument.replace("\\", "/").rsplit("/", 1)[-1] for argument in argv[:2]]
    first = 1 if len(names) > 1 and names[0] in _LAUNCHERS and not names[1].startswith("-") else 0
    return names[first], list(argv[first + 1:])
