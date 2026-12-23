"""Read ESBMC's own function listings and write one bounded harness per function.

ESBMC gives a function's pointer arguments no valid target, so checking an entry point directly
reports almost every dereference. The harness gives each argument a bounded, valid object, calls the
function once and then asserts false: that last assertion must fail, or the inputs were impossible
and every other check passed for no reason.
"""

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
import hashlib
import re


ENTRY_POINT = "appsec_esbmc_entry"
END_MARKER = "appsec_esbmc: harness end reached"
THROW_MARKER = "appsec_esbmc: an exception left the function"
MODEL_ROOTS = ("/esbmc-vfs/",)
OBJECT_MODES = ("constructed", "arbitrary")
BASE_ASSUMPTIONS = (
    "Global and static variables hold their initial values when the function is called.",
    "A variable that another file defines holds any value, but a static class member defined there is zero.",
    "Allocation of the harness inputs succeeds, and no pointer argument is null except callbacks.",
    "The function is called once.",
)
EXCEPTION_ASSUMPTION = "A C++ exception that leaves the function is caught by the harness and is not a failure."

_SEPARATOR = "^" * 44
_HEADER = re.compile(r"^(.*?) \((c:.*|[^()\s]+)\):$")
_LOCATION = re.compile(r"^\s+// \d+ file (.+?) line (\d+)(?: column (\d+))?(?: function .*)?$")
_BRANCH = re.compile(r"^\s+(?:\d+: )?IF ")
_CALL = re.compile(r"^\s+(?:\d+: )?FUNCTION_CALL:\s+(.*)$")
_NAMED_RETURN = re.compile(r"return_value\$_(.+?)\$\d+=")
_CALLEE = re.compile(r"(?:[^=(]*=)?(~?[A-Za-z_]\w*|operator[^\s\w(]+|operator\(\)|operator \w+)\(")
_SYMBOL = re.compile(
    r"^Symbol\.+: (.*)\nModule\.+: .*\nBase name\.+: (.*)\nMode\.+: .*\nType\.+: (.*)$", re.M)
_EXTERNAL = re.compile(
    r"^Symbol\.+: .*\nModule\.+: .*\nBase name\.+: (\w+)\n(?:(?!Symbol\.+: ).*\n)*?"
    r"Flags\.+: .*\bstatic_lifetime extern\b", re.M)
_PARAMETER = re.compile(r"^(.*)::(\d+)$")
_IDENTIFIER = re.compile(r"[A-Za-z_]\w*|operator[^\s\w]+")
#: ESBMC prints ``unsigned int`` as ``unsigned``.
_WHOLE = r"(?:(?:un)?signed|(?:(?:un)?signed )?(?:long long int|long int|short int|int|short|long|char))"
_INTEGER = re.compile(rf"(?:const )?{_WHOLE}")
_SCALAR = re.compile(rf"{_WHOLE}|_Bool|float|double|long double")
_CHARACTER = frozenset({"char", "signed char", "unsigned char", "void"})
_LENGTH_NAME = re.compile(
    r"(size|len|length|count|num|bytes|cap|capacity|avail|max|limit)|^n$|^sz$|cb$", re.I)
_END_NAME = re.compile(r"(end|last|limit|stop)$", re.I)
_SETUP_NAME = re.compile(r"(reset|init|initialize|initialise|open|load|start|setup|create)", re.I)
_VECTOR = re.compile(r"\bstd::vector<(unsigned|(?:(?:un)?signed )?(?:long int|int|short int|char))[,>]")


class HarnessUnavailable(ValueError):
    """No harness can be written for this function; the message is a stable reason code."""


@dataclass(frozen=True, slots=True)
class Parameter:
    name: str
    type: str


@dataclass(frozen=True, slots=True)
class Function:
    symbol: str
    name: str
    file: str | None
    start: int
    end: int
    parameters: tuple[Parameter, ...]
    receiver: str | None
    calls: frozenset[str]
    indirect_calls: int
    instructions: int
    spans: Mapping[str, tuple[int, int]]
    #: Two-way branches in ``file``, counted per line and column.
    branches: Mapping[tuple[int, int], int] = field(default_factory=dict)
    #: Variables the body names that this translation unit declares but does not define.
    externals: frozenset[str] = frozenset()

    @property
    def path(self) -> tuple[str, ...] | None:
        return qualified_name(self.symbol)


@dataclass(frozen=True, slots=True)
class Listing:
    functions: Mapping[str, Function]
    by_name: Mapping[str, tuple[str, ...]] = field(repr=False)

    def reachable(self, symbol: str) -> frozenset[str]:
        """Functions a call to ``symbol`` may enter. Calls carry base names, so homonyms all count."""
        seen: set[str] = set()
        pending = [symbol]
        while pending:
            current = pending.pop()
            if current in seen or current not in self.functions:
                continue
            seen.add(current)
            for name in self.functions[current].calls:
                pending.extend(self.by_name.get(name, ()))
        return frozenset(seen)

    def names(self, symbols: Iterable[str]) -> frozenset[str]:
        return frozenset(self.functions[symbol].name for symbol in symbols)

    def dependencies(self, symbol: str) -> dict[str, object]:
        """External functions the check replaces: no body at all, or one of ESBMC's own models."""
        reached = [self.functions[item] for item in self.reachable(symbol)]
        called = {name for function in reached for name in function.calls}
        return {
            "stubbed": sorted(name for name in called if name not in self.by_name),
            "modelled": sorted({function.name for function in reached
                                if function.file is not None and function.file.startswith(MODEL_ROOTS)}),
            "external_variables": sorted({name for function in reached for name in function.externals
                                          if not (function.file or "").startswith(MODEL_ROOTS)}),
            "indirect_calls": sum(function.indirect_calls for function in reached),
        }

    def compact(self) -> list[dict[str, object]]:
        """The function table shape CBMC's seed-to-function mapping already reads."""
        prefix = "/target/source/"
        return [{"functions": [{
            "name": function.symbol, "isBodyAvailable": True,
            "isInternal": not any(path.startswith(prefix) for path in function.spans),
            "instructionCount": function.instructions,
            "sourceSpans": {path.removeprefix(prefix): list(span)
                            for path, span in function.spans.items() if path.startswith(prefix)},
        } for function in self.functions.values()]}]


@dataclass(frozen=True, slots=True)
class Harness:
    text: str
    sha256: str
    call_line: int
    object_state: str
    input_limits: tuple[str, ...]
    assumptions: tuple[str, ...]


# --- reading the listings ----------------------------------------------------------------------

def _without_unit(symbol: str) -> str:
    return re.sub(r"^c:[^@]*(?:@\d+)?@", "@", symbol)


def _one_line(text: str) -> str:
    return re.sub(r"\s+", " ", text).strip()


def qualified_name(symbol: str) -> tuple[str, ...] | None:
    """Turn a Clang symbol id into its name path, or None for templates and unnamed scopes."""
    body = _without_unit(symbol).split("#")[0]
    if "<" in body or ">" in body:
        operator = re.search(r"@F@operator[<>=]+$", body)
        if operator is None or re.search(r"[<>]", body[:operator.start()]):
            return None
    tokens = body.split("@")[1:]
    path: list[str] = []
    index = 0
    while index < len(tokens):
        if tokens[index] == "aN":
            index += 1
        elif tokens[index] in {"N", "S", "F", "U", "SA", "E"} and index + 1 < len(tokens):
            path.append(tokens[index + 1])
            index += 2
        else:
            return None
    if not path or any(_IDENTIFIER.fullmatch(part.removeprefix("~")) is None for part in path):
        return None
    return tuple(path)


def _callee(text: str) -> str | None:
    named = _NAMED_RETURN.match(text)
    if named is not None and text[named.end():].startswith(named.group(1) + "("):
        return named.group(1)
    plain = _CALLEE.match(text)
    return plain.group(1) if plain is not None else None


def _cpp_parameters(symbols: str) -> tuple[dict[str, tuple[Parameter, ...]], dict[str, str]]:
    """C++ parameters are named ``name::ordinal`` under their function's symbol id."""
    listed: dict[str, dict[int, Parameter]] = {}
    receivers: dict[str, str] = {}
    for identifier, base, type_text in _SYMBOL.findall(symbols):
        numbered = _PARAMETER.match(base)
        if numbered is not None:
            key = _without_unit(identifier)
            cut = key.rfind(f"@{numbered.group(1)}::")
            if cut > 0:
                listed.setdefault(key[:cut], {})[int(numbered.group(2))] = Parameter(
                    numbered.group(1), _one_line(type_text))
        elif base == "this" and identifier.endswith("this"):
            receivers[identifier[:-4]] = _one_line(type_text)
    return ({key: tuple(items[index] for index in sorted(items)) for key, items in listed.items()}, receivers)


def _split_types(text: str) -> list[str]:
    parts, depth, current = [], 0, ""
    for character in text:
        depth += (character in "(<[") - (character in ")>]")
        if character == "," and depth == 0:
            parts.append(current)
            current = ""
        else:
            current += character
    return [part.strip() for part in [*parts, current] if part.strip()]


def _parameter_list(function_type: str) -> list[str] | None:
    """The types between the last balanced pair of parentheses in a function type."""
    if not function_type.endswith(")"):
        return None
    depth = 0
    for index in range(len(function_type) - 1, -1, -1):
        depth += (function_type[index] == ")") - (function_type[index] == "(")
        if depth == 0:
            return [part for part in _split_types(function_type[index + 1:-1]) if part != "void"]
    return None


def _c_parameters(symbols: str) -> dict[str, tuple[Parameter, ...]]:
    """C parameters carry no ordinal, so order them by the function's own type."""
    names: dict[str, list[Parameter]] = {}
    signatures: dict[str, list[str]] = {}
    for identifier, base, type_text in _SYMBOL.findall(symbols):
        head, _, tail = identifier.rpartition("@")
        if not identifier.startswith("c:") or tail != base:
            continue
        text = _one_line(type_text)
        types = _parameter_list(text) if head.endswith("@F") else None
        if types is not None:
            signatures[_without_unit(identifier)] = types
        else:
            names.setdefault(_without_unit(head), []).append(Parameter(base, text))
    ordered = {}
    for symbol, types in signatures.items():
        available = list(names.get(symbol, ()))
        result = []
        for position, type_text in enumerate(types):
            found = next((item for item in available if item.type == type_text), None)
            if found is not None:
                available.remove(found)
            result.append(found or Parameter(f"argument{position}", type_text))
        ordered[symbol] = tuple(result)
    return ordered


def parse_listing(symbols: str, goto: str, *, language: str) -> Listing:
    """Join the symbol table (types) with the GOTO listing (bodies, calls and source spans)."""
    parameters, receivers = _cpp_parameters(symbols) if language == "c++" else (_c_parameters(symbols), {})
    externals = frozenset(_EXTERNAL.findall(symbols))
    functions: dict[str, Function] = {}
    header: tuple[str, str] | None = None
    spans: dict[str, tuple[int, int]] = {}
    calls: set[str] = set()
    words: set[str] = set()
    branches: dict[tuple[str, int, int], int] = {}
    place = ("", 0, 0)
    indirect = instructions = 0

    def close() -> None:
        if header is None or header[1] in functions or header[0].startswith("__ESBMC_"):
            return
        name, symbol = header
        file = next(iter(spans), None)
        start, end = spans[file] if file is not None else (0, 0)
        functions[symbol] = Function(
            symbol, name, file, start, end, parameters.get(_without_unit(symbol), ()),
            receivers.get(symbol), frozenset(calls), indirect, instructions, dict(spans),
            {(line, column): count for (path, line, column), count in branches.items() if path == file},
            externals & words)

    for line in goto.splitlines():
        if line == _SEPARATOR:
            close()
            header, spans, calls, words, branches, indirect, instructions = None, {}, set(), set(), {}, 0, 0
        elif header is None:
            match = _HEADER.match(line)
            header = (match.group(1), match.group(2)) if match is not None else None
        elif (location := _LOCATION.match(line)) is not None:
            instructions += 1
            path, number = location.group(1), int(location.group(2))
            low, high = spans.get(path, (number, number))
            spans[path] = (min(low, number), max(high, number))
            place = (path, number, int(location.group(3) or 0))
            continue
        if externals and header is not None:
            words.update(re.findall(r"\w+", line))
        if _BRANCH.match(line) is not None:
            branches[place] = branches.get(place, 0) + 1
        elif (call := _CALL.match(line)) is not None:
            name = _callee(call.group(1))
            if name is None:
                indirect += not call.group(1).startswith("(anonymous")
            elif not name.startswith("__ESBMC_"):
                calls.add(name)
    close()
    by_name: dict[str, list[str]] = {}
    for symbol, function in functions.items():
        by_name.setdefault(function.name, []).append(symbol)
    return Listing(functions, {name: tuple(items) for name, items in by_name.items()})


# --- planning the arguments --------------------------------------------------------------------

@dataclass(frozen=True, slots=True)
class _Plan:
    kind: str
    partner: int | None = None


def _core(type_text: str) -> str:
    plain = re.sub(r"\b(const|volatile|restrict|struct|class|union|enum)\b", "", type_text)
    return _one_line(plain).rstrip("*& ")


def _is_pointer(type_text: str) -> bool:
    return re.sub(r"\s*\b(const|restrict)$", "", type_text).endswith("*")


def _is_callback(type_text: str) -> bool:
    return "(" in type_text and "(anonymous" not in type_text


def _pair_lengths(parameters: Sequence[Parameter]) -> dict[int, int]:
    """Match each buffer with the integer that most likely holds its length."""
    pointers = [index for index, item in enumerate(parameters)
                if _is_pointer(item.type) and not _is_callback(item.type) and item.type.count("*") == 1]
    lengths = [index for index, item in enumerate(parameters)
               if _INTEGER.fullmatch(item.type) and _LENGTH_NAME.search(item.name)]
    paired: dict[int, int] = {}

    def free(index: int) -> bool:
        return index in lengths and index not in paired.values()

    for pointer in pointers:
        stem = re.sub(r"^(?:m_)?p(?=[A-Z])", "", parameters[pointer].name).lower()
        match = next((index for index in lengths if free(index) and len(stem) > 1
                      and stem in parameters[index].name.lower()), None)
        if match is not None:
            paired[pointer] = match
    start = 0
    while start < len(parameters):
        run = start
        while run in pointers and run not in paired:
            run += 1
        width = run - start
        if width >= 2 and all(free(run + offset) for offset in range(width)):
            paired.update({start + offset: run + offset for offset in range(width)})
        start = max(run, start + 1)
    for pointer in pointers:
        if pointer not in paired:
            match = next((index for index in (pointer + 1, pointer - 1) if free(index)), None)
            if match is not None:
                paired[pointer] = match
    return paired


def plan_arguments(parameters: Sequence[Parameter]) -> list[_Plan]:
    paired = _pair_lengths(parameters)
    plans: list[_Plan] = []
    for index, item in enumerate(parameters):
        core, text = _core(item.type), item.type
        previous = plans[index - 1].kind if index else None
        if index in paired.values():
            plan = _Plan("length")
        elif _is_callback(text):
            plan = _Plan("callback")
        elif _is_pointer(text):
            if text.count("*") > 1:
                plan = _Plan("handle")
            elif index in paired:
                plan = _Plan("buffer", paired[index])
            elif (_END_NAME.search(item.name) and previous in {"text", "bytes", "element"}
                    and _core(parameters[index - 1].type) == core):
                plans[index - 1] = _Plan("range")
                plan = _Plan("end", index - 1)
            elif (_SCALAR.fullmatch(core) and core not in _CHARACTER and "const" not in text
                    and _LENGTH_NAME.search(item.name) and previous in {"text", "bytes"}):
                plan = _Plan("length_pointer")
            elif core in {"char", "signed char"} and "const" in text:
                plan = _Plan("text")
            elif core in _CHARACTER:
                plan = _Plan("bytes")
            else:
                plan = _Plan("element" if _SCALAR.fullmatch(core) else "object_pointer")
        elif "basic_string<" in text or "basic_string_view<" in text:
            plan = _Plan("string")
        elif _VECTOR.search(text):
            plan = _Plan("vector")
        elif text.endswith("&") or re.search(r"\b(struct|class|union)\b", text):
            plan = _Plan("object")
        else:
            plan = _Plan("scalar")
        plans.append(plan)
    return plans


_LIMIT_TEXT = {
    "length": "0 to {limit}",
    "callback": "null function pointer",
    "handle": "pointer to a buffer of {limit} elements",
    "bytes": "{limit} bytes; the function takes no matching length",
    "text": "NUL-terminated text of at most {below} characters",
    "range": "buffer of at most {limit} elements",
    "end": "end of the preceding buffer",
    "length_pointer": "one length of at most {limit}",
    "element": "one element",
    "object_pointer": "one object with arbitrary contents",
    "string": "string of at most {below} characters",
    "vector": "vector of at most {limit} elements",
    "object": "one object; arbitrary contents if trivially copyable, otherwise default constructed",
    "scalar": "any value",
}


def _limits(parameters: Sequence[Parameter], plans: Sequence[_Plan], limit: int, prefix: str = "") -> list[str]:
    return [f"{prefix}{item.name}: " + (
        f"buffer of exactly {parameters[plan.partner].name} elements" if plan.kind == "buffer"
        else _LIMIT_TEXT[plan.kind].format(limit=limit, below=limit - 1))
        for item, plan in zip(parameters, plans, strict=True)]


def _declare(parameters: Sequence[Parameter], plans: Sequence[_Plan], types: Sequence[str], *,
             limit: int, prefix: str, cpp: bool) -> tuple[list[str], list[str]]:
    """Statements that create the arguments, and the argument expressions."""
    make = "appsec_esbmc_make"
    lines: list[str] = []
    for index in sorted(range(len(plans)), key=lambda item: plans[item].kind != "length"):
        plan, type_text, name = plans[index], types[index], f"{prefix}{index}"
        bare = f"appsec_esbmc::bare<{type_text}>::type"
        size = "1" if _core(parameters[index].type) in _CHARACTER else f"sizeof(*{name})"
        kind = plan.kind

        def typed(bytes_text: str) -> list[str]:
            # Allocated where its type is visible: ESBMC then knows the members of the object and can
            # report an overrun that leaves one member without leaving the object.
            return [f"{type_text} {name} = ({type_text})malloc({bytes_text});", f"__ESBMC_assume({name} != 0);"]

        if kind in {"length", "scalar"} or (kind == "object" and not cpp):
            plain = re.sub(r"^const ", "", type_text)
            lines.append(f"{bare} {name} = appsec_esbmc::any<{bare}>();" if cpp
                         else f"{plain} {name} = *({plain} *){make}(sizeof({plain}));")
            if kind == "length":
                lines.append(f"__ESBMC_assume({name} >= 0 && {name} <= {limit});")
        elif kind == "callback":
            lines.append(f"{type_text} {name} = 0;" if cpp else f"void *{name} = 0;")
        elif kind == "buffer":
            lines += typed(f"(size_t){prefix}{plan.partner} * {size}")
        elif kind in {"text", "bytes"}:
            lines.append(f"{type_text} {name} = ({type_text}){make}({limit});")
            if kind == "text":
                lines.append(f"((char *){name})[{limit - 1}] = 0;")
        elif kind == "range":
            lines += [f"size_t {name}_count = *(size_t *){make}(sizeof(size_t));",
                      f"__ESBMC_assume({name}_count <= {limit});", *typed(f"{name}_count * {size}")]
        elif kind == "end":
            lines.append(f"{type_text} {name} = {prefix}{plan.partner} + {prefix}{plan.partner}_count;")
        elif kind in {"element", "length_pointer"} or (kind == "object_pointer" and not cpp):
            lines += typed(f"sizeof(*{name})")
            if kind == "length_pointer":
                lines.append(f"__ESBMC_assume(*{name} >= 0 && *{name} <= {limit});")
        elif kind == "handle":
            lines += [f"void **{name}_inner = (void **){make}(sizeof(void *));",
                      f"*{name}_inner = {make}({limit} * sizeof(long));",
                      f"{type_text} {name} = ({type_text}){name}_inner;"]
        elif kind == "object_pointer":
            lines.append(f"{type_text} {name} = appsec_esbmc::one<{bare}>(0);")
        elif kind == "string":
            lines += [f"char *{name}_text = (char *){make}({limit});",
                      f"size_t {name}_size = appsec_esbmc::any<size_t>();",
                      f"__ESBMC_assume({name}_size < {limit});",
                      f"{bare} {name}({name}_text, {name}_size);"]
        elif kind == "vector":
            lines += [f"size_t {name}_size = appsec_esbmc::any<size_t>();",
                      f"__ESBMC_assume({name}_size <= {limit});",
                      f"{bare} {name};",
                      f"for (size_t i = 0; i < {name}_size; ++i) "
                      f"{name}.push_back(appsec_esbmc::any<{bare}::value_type>());"]
        else:
            lines.append(f"{bare} &{name} = appsec_esbmc::object<{bare}>();")
    values = [f"static_cast<{types[index]}>({prefix}{index})" if item.type.endswith("&&") else f"{prefix}{index}"
              for index, item in enumerate(parameters)]
    return lines, values


# --- writing the harness -----------------------------------------------------------------------

_C_HELPERS = """
#include <stddef.h>
#include <stdlib.h>
static void *appsec_esbmc_make(size_t bytes)
{
  void *p = malloc(bytes);
  __ESBMC_assume(p != 0);
  return p;
}
"""
_CPP_HELPERS = _C_HELPERS + """
namespace appsec_esbmc
{
template <size_t I, class H, class... T> struct at { typedef typename at<I - 1, T...>::type type; };
template <class H, class... T> struct at<0, H, T...> { typedef H type; };
template <class... A> struct list { template <size_t I> struct arg { typedef typename at<I, A...>::type type; }; };
template <class F> struct sig;
template <class R, class... A> struct sig<R (*)(A...)> : list<A...> {};
template <class R, class C, class... A> struct sig<R (C::*)(A...)> : list<A...> { typedef C self; };
template <class R, class C, class... A> struct sig<R (C::*)(A...) const> : list<A...> { typedef C self; };
#if __cplusplus >= 201703L
template <class R, class... A> struct sig<R (*)(A...) noexcept> : list<A...> {};
template <class R, class C, class... A> struct sig<R (C::*)(A...) noexcept> : list<A...> { typedef C self; };
template <class R, class C, class... A> struct sig<R (C::*)(A...) const noexcept> : list<A...> { typedef C self; };
#endif
template <class T> struct bare { typedef T type; };
template <class T> struct bare<const T> { typedef T type; };
template <class T> struct bare<T &> { typedef typename bare<T>::type type; };
template <class T> struct bare<T &&> { typedef typename bare<T>::type type; };
template <class T> struct bare<T *> { typedef typename bare<T>::type type; };
template <class T> T &any() { T *p = (T *)malloc(sizeof(T)); __ESBMC_assume(p != 0); return *p; }
template <class T, bool> struct source { static T &get() { return any<T>(); } };
template <class T> struct source<T, false> { static T &get() { return *new T(); } };
template <class T> T &object() { return source<T, __is_trivially_copyable(T)>::get(); }
template <class T, size_t = sizeof(T)> T *one(int) { return &any<T>(); }
template <class T> T *one(...) { return (T *)appsec_esbmc_make(1); }
}
"""
_CONSTRUCTOR_KINDS = frozenset({"length", "scalar", "buffer", "text", "bytes", "element", "string", "callback"})


def _c_type(text: str) -> str:
    named = re.sub(r"\b(?:struct|union|enum) __anon_typedef_(\w+?)_at_[^\s*,()]*", r"\1", text)
    if "__anon" in named or "(anonymous" in named:
        raise HarnessUnavailable("unnamed_parameter_type")
    return named


def _overloads(listing: Listing, function: Function) -> int:
    path = function.path
    return sum(listing.functions[symbol].path == path for symbol in listing.by_name.get(function.name, ()))


def _constructor(listing: Listing, owner: tuple[str, ...]) -> tuple[bool, Function | None]:
    """Whether the class has listed constructors, and the simplest one the harness can call."""
    listed = [function for function in listing.functions.values() if function.path == (*owner, owner[-1])]
    usable = [function for function in listed
              if not any(owner[-1] in item.type for item in function.parameters)
              and all(plan.kind in _CONSTRUCTOR_KINDS for plan in plan_arguments(function.parameters))]
    return bool(listed), min(usable, key=lambda item: (len(item.parameters), item.symbol), default=None)


def _setup_method(listing: Listing, owner: tuple[str, ...], target: Function) -> Function | None:
    methods = [function for function in listing.functions.values()
               if function.receiver is not None and (path := function.path) is not None and path[:-1] == owner
               and _SETUP_NAME.match(path[-1]) and function.symbol != target.symbol
               and _overloads(listing, function) == 1]
    return min(methods, key=lambda item: (item.start, item.symbol), default=None)


def object_modes(listing: Listing, symbol: str) -> tuple[str, ...]:
    """How the harness can create the receiver; free and static functions need only one mode."""
    function = listing.functions[symbol]
    path = function.path
    if function.receiver is None or path is None or len(path) < 2:
        return ("arbitrary",)
    listed, constructor = _constructor(listing, path[:-1])
    if constructor is None and (listed or _setup_method(listing, path[:-1], function) is None):
        return ("arbitrary",)
    return OBJECT_MODES


def _receiver(listing: Listing, function: Function, owner: tuple[str, ...], mode: str,
              limit: int) -> tuple[list[str], list[str]]:
    if mode == "arbitrary":
        return (["signature::self *self = &appsec_esbmc::any<signature::self>();"],
                ["object: arbitrary contents, including states no caller can create"])
    lines: list[str] = []
    limits = ["object: freshly constructed"]
    values: list[str] = []
    _, constructor = _constructor(listing, owner)
    if constructor is not None and constructor.parameters:
        plans = plan_arguments(constructor.parameters)
        types = [re.sub(r"(?<!un)signed char", "char", item.type).replace("_Bool", "bool")
                 for item in constructor.parameters]
        lines, values = _declare(constructor.parameters, plans, types, limit=limit, prefix="c", cpp=True)
        limits += _limits(constructor.parameters, plans, limit, "constructor ")
    lines.append("signature::self *self = new signature::self" + (f"({', '.join(values)});" if values else ";"))
    setup = _setup_method(listing, owner, function)
    if setup is not None and setup.path is not None:
        name = "::".join(setup.path)
        plans = plan_arguments(setup.parameters)
        types = [f"setup::arg<{index}>::type" for index in range(len(plans))]
        declared, values = _declare(setup.parameters, plans, types, limit=limit, prefix="s", cpp=True)
        lines += [f"typedef appsec_esbmc::sig<__decltype(&::{name})> setup;", *declared,
                  f"self->{name}({', '.join(values)});"]
        limits[0] = f"object: freshly constructed, then {setup.name}() once"
        limits += _limits(setup.parameters, plans, limit, f"{setup.name} ")
    return lines, limits


def build_harness(listing: Listing, symbol: str, *, source: str, language: str,
                  input_limit: int, mode: str = "arbitrary") -> Harness:
    """Write the translation unit that calls ``symbol`` once with bounded inputs."""
    if mode not in OBJECT_MODES or not source.startswith("/") or '"' in source or input_limit < 1:
        raise ValueError("harness request is malformed")
    function = listing.functions[symbol]
    path = function.path
    if function.name == "operator()":
        raise HarnessUnavailable("lambda_or_call_operator")
    if path is None:
        raise HarnessUnavailable("template_or_unnamed_scope")
    if path[-1].startswith("~") or (len(path) > 1 and path[-1] == path[-2]):
        raise HarnessUnavailable("constructor_or_destructor")
    if path == ("main",):
        raise HarnessUnavailable("program_entry_point")
    if _overloads(listing, function) > 1:
        raise HarnessUnavailable("overloaded_function")
    cpp = language == "c++"
    plans = plan_arguments(function.parameters)
    limits = _limits(function.parameters, plans, input_limit)
    state = "arbitrary" if any(plan.kind in {"object_pointer", "object", "handle"} for plan in plans) else "none"
    body: list[str] = []
    if cpp:
        body.append(f"typedef appsec_esbmc::sig<__decltype(&::{'::'.join(path)})> signature;")
        types = [f"signature::arg<{index}>::type" for index in range(len(plans))]
    else:
        types = [_c_type(item.type) for item in function.parameters]
    if function.receiver is not None:
        state = mode
        prepared, notes = _receiver(listing, function, path[:-1], mode, input_limit)
        body += prepared
        limits = [*notes, *limits]
    declared, values = _declare(function.parameters, plans, types, limit=input_limit, prefix="a", cpp=cpp)
    body += declared
    target = ("self->" if function.receiver is not None else "::" if cpp else "") + "::".join(path)
    call = f"{target}({', '.join(values)});"
    head = f'#include "{source}"\n{_CPP_HELPERS if cpp else _C_HELPERS}void {ENTRY_POINT}(void)\n{{\n'
    call_line = head.count("\n") + "\n".join(body).count("\n") + 2
    body.append(f"try {{ {call} }}" if cpp else call)
    if cpp:
        body.append(f'catch (...) {{ __ESBMC_assert(0, "{THROW_MARKER}"); }}')
    body.append(f'__ESBMC_assert(0, "{END_MARKER}");')
    text = head + "".join(f"  {line}\n" for line in body) + "}\n"
    assumptions = (*BASE_ASSUMPTIONS, EXCEPTION_ASSUMPTION) if cpp else BASE_ASSUMPTIONS
    return Harness(text, hashlib.sha256(text.encode()).hexdigest(), call_line, state, tuple(limits), assumptions)


def stub_text(source: str) -> str:
    """The unit used to list a file's functions; ESBMC needs an entry point that exists."""
    return f'#include "{source}"\nvoid {ENTRY_POINT}(void) {{}}\n'


def coverage_text(harness: Harness, source: str) -> str:
    """The same harness with a ``main``: ESBMC measures only the entry function under ``--function``."""
    include = f'#include "{source}"\n'
    return ("#define main appsec_esbmc_target_main\n" + include + "#undef main\n"
            + harness.text.removeprefix(include) + f"int main(void) {{ {ENTRY_POINT}(); return 0; }}\n")
