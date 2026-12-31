"""Operations, argument roles, allocator kinds and lifetime rules, plus the standard library starting points.

Names appear here only for functions whose behaviour a standard or platform header fixes. A project's own
functions are never recognised by name.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from functools import lru_cache

ALLOCATE, RESIZE, RELEASE = "allocate", "resize", "release"
COPY, MOVE, FILL, COMPARE, STRING, FORMAT = "copy", "move", "fill", "compare", "string", "format"
RESET = "release_all"  # ends every block of one allocator at once
OPERATIONS = (ALLOCATE, RESIZE, RELEASE, RESET, COPY, MOVE, FILL, COMPARE, STRING, FORMAT)

DESTINATION, SOURCE, RELEASED, LEFT, RIGHT = "destination", "source", "released", "left", "right"
SIZE = "size"  # bytes or elements the operation touches or allocates
COUNT = "count"  # multiplies ``size``
CAPACITY = "capacity"  # room in the destination, as claimed by the caller
RESULT = "result"  # where the address of new memory is written when it is not returned
STATE = "allocator"  # the allocator object itself
ROLES = (DESTINATION, SOURCE, SIZE, COUNT, CAPACITY, RELEASED, LEFT, RIGHT, RESULT, STATE)

# Roles that must come from a function's own parameters before it counts as a wrapper of the operation.
REQUIRED = {
    ALLOCATE: (),
    RESIZE: (RELEASED,),
    RELEASE: (RELEASED,),
    RESET: (STATE,),
    COPY: (DESTINATION,),
    MOVE: (DESTINATION,),
    FILL: (DESTINATION,),
    COMPARE: (LEFT, RIGHT),
    STRING: (DESTINATION,),
    FORMAT: (DESTINATION,),
}

HEAP_WRAPPER = "heap_wrapper"
CLASS_HEAP = "class_heap"
POOL = "fixed_pool"
SLOT_COUNTER = "slot_counter"
ARENA = "arena"
STACK = "stack"
RING = "ring"
ROTATING_BUFFER = "rotating_buffer"
STATIC_BUFFER = "static_buffer"
FREE_LIST = "free_list"
FREE_STACK = "free_stack"
BLOCK_HEAP = "block_heap"
GROWABLE_ARENA = "growable_arena"
GROWABLE_SLOT = "growable_slot"
RECYCLER = "recycler"

INDIVIDUAL, RELEASE_ALL, REWIND = "individual_release", "release_all", "rewind_to_mark"
SLOT_REUSE, OVERWRITE, NEXT_CALL, GROWTH = "slot_reuse", "overwrite_on_wrap", "overwrite_on_next_call", "moved_by_growth"
OLDEST = "oldest_released"  # the allocator picks the block, the caller does not name it


@dataclass(frozen=True, slots=True)
class Kind:
    meaning: str
    ends: tuple[str, ...]  # what ends the lifetime of memory it handed out


KINDS = {
    HEAP_WRAPPER: Kind("returns memory from a standard allocation function, sized by the caller", (INDIVIDUAL,)),
    CLASS_HEAP: Kind("class-level operator new over a standard allocation function", (INDIVIDUAL,)),
    POOL: Kind("hands out an element of a fixed array after checking and setting its in-use mark", (INDIVIDUAL, SLOT_REUSE)),
    SLOT_COUNTER: Kind("fills a fixed array in order, one element per call", (RELEASE_ALL, SLOT_REUSE)),
    ARENA: Kind("moves a stored cursor forward by the requested size", (RELEASE_ALL,)),
    STACK: Kind("an arena whose cursor can also be moved back", (REWIND, RELEASE_ALL)),
    RING: Kind("a cursor that starts again at the front of its storage", (OVERWRITE,)),
    ROTATING_BUFFER: Kind("static buffers used in turn", (OVERWRITE,)),
    STATIC_BUFFER: Kind("one static buffer rewritten by every call", (NEXT_CALL,)),
    FREE_LIST: Kind("takes the head of a linked list of free blocks", (INDIVIDUAL, SLOT_REUSE)),
    FREE_STACK: Kind("takes the last entry of an array of free blocks", (INDIVIDUAL, SLOT_REUSE)),
    BLOCK_HEAP: Kind("searches variable-sized blocks for one that is free and large enough", (INDIVIDUAL, SLOT_REUSE)),
    GROWABLE_ARENA: Kind("a range inside a growable array, sized by the caller", (GROWTH, RELEASE_ALL)),
    GROWABLE_SLOT: Kind("an element inside a container that grows", (GROWTH, RELEASE_ALL)),
    RECYCLER: Kind("reuses a block kept in a container and allocates a new one when there is none", (INDIVIDUAL, SLOT_REUSE)),
}

C_HEAP, CPP_NEW, CPP_NEW_ARRAY = "c_heap", "cpp_new", "cpp_new_array"
RELEASED_BY = {
    C_HEAP: ("free", "realloc"),
    CPP_NEW: ("operator delete",),
    CPP_NEW_ARRAY: ("operator delete[]",),
    "microsoft_aligned": ("_aligned_free", "_aligned_realloc"),
    "win32_heap": ("HeapFree", "HeapReAlloc"),
    "win32_local": ("LocalFree",),
    "win32_global": ("GlobalFree",),
    "win32_pages": ("VirtualFree",),
    "win32_com": ("CoTaskMemFree",),
    "pages": ("munmap",),
    "stack_frame": (),
}


@dataclass(frozen=True, slots=True)
class Standard:
    name: str
    operation: str
    roles: tuple[tuple[int, str], ...]
    family: str = ""
    returns: int | None = None  # argument the function returns unchanged

    def role_map(self) -> dict[str, int]:
        return {role: position for position, role in self.roles}


_D, _S, _N, _K, _C, _P, _L, _R, _O = DESTINATION, SOURCE, SIZE, COUNT, CAPACITY, RELEASED, LEFT, RIGHT, RESULT


def _table() -> dict[str, Standard]:
    table: dict[str, Standard] = {}

    def add(names: str, operation: str, roles: dict[int, str], family: str = "", returns: int | None = None) -> None:
        for name in names.split():
            table[name] = Standard(name, operation, tuple(sorted(roles.items())), family, returns)

    add("malloc valloc pvalloc", ALLOCATE, {0: _N}, C_HEAP)
    add("calloc", ALLOCATE, {0: _K, 1: _N}, C_HEAP)
    add("aligned_alloc memalign", ALLOCATE, {1: _N}, C_HEAP)
    add("posix_memalign", ALLOCATE, {0: _O, 2: _N}, C_HEAP)
    add("strdup _strdup wcsdup _wcsdup _mbsdup", ALLOCATE, {0: _S}, C_HEAP)
    add("strndup", ALLOCATE, {0: _S, 1: _N}, C_HEAP)
    add("asprintf vasprintf", ALLOCATE, {0: _O}, C_HEAP)
    add("realloc", RESIZE, {0: _P, 1: _N}, C_HEAP)
    add("reallocarray _recalloc", RESIZE, {0: _P, 1: _K, 2: _N}, C_HEAP)
    add("free cfree", RELEASE, {0: _P}, C_HEAP)
    add("alloca _alloca _malloca", ALLOCATE, {0: _N}, "stack_frame")
    add("mmap mmap64", ALLOCATE, {1: _N}, "pages")
    add("mremap", RESIZE, {0: _P, 2: _N}, "pages")
    add("munmap", RELEASE, {0: _P, 1: _N}, "pages")
    add("_aligned_malloc", ALLOCATE, {0: _N}, "microsoft_aligned")
    add("_aligned_realloc", RESIZE, {0: _P, 1: _N}, "microsoft_aligned")
    add("_aligned_free", RELEASE, {0: _P}, "microsoft_aligned")
    add("HeapAlloc RtlAllocateHeap", ALLOCATE, {2: _N}, "win32_heap")
    add("HeapReAlloc RtlReAllocateHeap", RESIZE, {2: _P, 3: _N}, "win32_heap")
    add("HeapFree RtlFreeHeap", RELEASE, {2: _P}, "win32_heap")
    add("LocalAlloc", ALLOCATE, {1: _N}, "win32_local")
    add("LocalReAlloc", RESIZE, {0: _P, 1: _N}, "win32_local")
    add("LocalFree", RELEASE, {0: _P}, "win32_local")
    add("GlobalAlloc", ALLOCATE, {1: _N}, "win32_global")
    add("GlobalReAlloc", RESIZE, {0: _P, 1: _N}, "win32_global")
    add("GlobalFree", RELEASE, {0: _P}, "win32_global")
    add("VirtualAlloc", ALLOCATE, {1: _N}, "win32_pages")
    add("VirtualAllocEx", ALLOCATE, {2: _N}, "win32_pages")
    add("VirtualFree", RELEASE, {0: _P}, "win32_pages")
    add("CoTaskMemAlloc", ALLOCATE, {0: _N}, "win32_com")
    add("CoTaskMemRealloc", RESIZE, {0: _P, 1: _N}, "win32_com")
    add("CoTaskMemFree", RELEASE, {0: _P}, "win32_com")

    add("memcpy wmemcpy CopyMemory RtlCopyMemory", COPY, {0: _D, 1: _S, 2: _N}, returns=0)
    add("mempcpy", COPY, {0: _D, 1: _S, 2: _N})
    add("memccpy _memccpy", COPY, {0: _D, 1: _S, 3: _N})
    add("memcpy_s wmemcpy_s", COPY, {0: _D, 1: _C, 2: _S, 3: _N})
    add("memmove wmemmove MoveMemory RtlMoveMemory", MOVE, {0: _D, 1: _S, 2: _N}, returns=0)
    add("memmove_s wmemmove_s", MOVE, {0: _D, 1: _C, 2: _S, 3: _N})
    add("bcopy", MOVE, {0: _S, 1: _D, 2: _N})
    add("memset wmemset memset_explicit", FILL, {0: _D, 2: _N}, returns=0)
    add("memset_s", FILL, {0: _D, 1: _C, 3: _N})
    add("bzero explicit_bzero ZeroMemory RtlZeroMemory RtlSecureZeroMemory SecureZeroMemory", FILL, {0: _D, 1: _N})
    add("FillMemory RtlFillMemory", FILL, {0: _D, 1: _N})
    add("memcmp bcmp wmemcmp timingsafe_bcmp timingsafe_memcmp CRYPTO_memcmp", COMPARE, {0: _L, 1: _R, 2: _N})
    add("strcmp strcoll wcscmp strcasecmp stricmp _stricmp _strcmpi wcscasecmp _wcsicmp lstrcmpA lstrcmpW lstrcmpiA lstrcmpiW",
        COMPARE, {0: _L, 1: _R})
    add("strncmp strncasecmp strnicmp _strnicmp wcsncmp wcsncasecmp _wcsnicmp", COMPARE, {0: _L, 1: _R, 2: _N})

    add("strcpy strcat wcscpy wcscat lstrcpyA lstrcpyW lstrcatA lstrcatW _mbscpy _mbscat", STRING, {0: _D, 1: _S}, returns=0)
    add("stpcpy", STRING, {0: _D, 1: _S})
    add("strncpy strncat wcsncpy wcsncat _mbsncpy _mbsncat", STRING, {0: _D, 1: _S, 2: _N}, returns=0)
    add("stpncpy", STRING, {0: _D, 1: _S, 2: _N})
    add("strlcpy strlcat wcslcpy wcslcat", STRING, {0: _D, 1: _S, 2: _C})
    add("strcpy_s strcat_s wcscpy_s wcscat_s _mbscpy_s _mbscat_s", STRING, {0: _D, 1: _C, 2: _S})
    add("strncpy_s strncat_s wcsncpy_s wcsncat_s", STRING, {0: _D, 1: _C, 2: _S, 3: _N})
    add("gets", STRING, {0: _D}, returns=0)
    add("fgets fgetws", STRING, {0: _D, 1: _C})
    add("sprintf vsprintf wsprintfA wsprintfW _vswprintf", FORMAT, {0: _D})
    add("snprintf vsnprintf swprintf vswprintf sprintf_s vsprintf_s swprintf_s vswprintf_s", FORMAT, {0: _D, 1: _C})
    add("_snprintf _vsnprintf _snwprintf _vsnwprintf", FORMAT, {0: _D, 1: _N})
    add("_snprintf_s _vsnprintf_s _snwprintf_s _vsnwprintf_s", FORMAT, {0: _D, 1: _C, 2: _N})
    # Universal CRT entry points that the inline printf family of the Microsoft headers expands to.
    add("__stdio_common_vsprintf __stdio_common_vswprintf", FORMAT, {1: _D, 2: _C})
    add("__stdio_common_vsprintf_s __stdio_common_vswprintf_s", FORMAT, {1: _D, 2: _C})
    add("__stdio_common_vsnprintf_s __stdio_common_vsnwprintf_s", FORMAT, {1: _D, 2: _C, 3: _N})

    # Fortified forms: the extra argument is the destination size the compiler worked out.
    add("__memcpy_chk", COPY, {0: _D, 1: _S, 2: _N, 3: _C}, returns=0)
    add("__memmove_chk", MOVE, {0: _D, 1: _S, 2: _N, 3: _C}, returns=0)
    add("__memset_chk", FILL, {0: _D, 2: _N, 3: _C}, returns=0)
    add("__strcpy_chk __strcat_chk __wcscpy_chk __wcscat_chk", STRING, {0: _D, 1: _S, 2: _C}, returns=0)
    add("__strncpy_chk __strncat_chk", STRING, {0: _D, 1: _S, 2: _N, 3: _C}, returns=0)
    add("__sprintf_chk __vsprintf_chk", FORMAT, {0: _D, 2: _C})
    add("__snprintf_chk __vsnprintf_chk", FORMAT, {0: _D, 1: _C})
    add("__fgets_chk", STRING, {0: _D, 2: _C})

    table["operator new"] = Standard("operator new", ALLOCATE, ((0, _N),), CPP_NEW)
    table["operator new[]"] = Standard("operator new[]", ALLOCATE, ((0, _N),), CPP_NEW_ARRAY)
    table["operator delete"] = Standard("operator delete", RELEASE, ((0, _P),), CPP_NEW)
    table["operator delete[]"] = Standard("operator delete[]", RELEASE, ((0, _P),), CPP_NEW_ARRAY)
    return table


STANDARD = _table()

# Global operator new and delete as the two C++ name-mangling schemes spell them. Placement new only
# returns its argument, so its symbols are excluded.
_OPERATORS = (
    (re.compile(r"_Zna[mj](?:St11align_val_t)?(?:RKSt9nothrow_t)?|\?\?_U@YAP[A-Z]*X.*"), "operator new[]"),
    (re.compile(r"_Znw[mj](?:St11align_val_t)?(?:RKSt9nothrow_t)?|\?\?2@YAP[A-Z]*X.*"), "operator new"),
    (re.compile(r"_ZdaPv.*|\?\?_V@YAX.*"), "operator delete[]"),
    (re.compile(r"_ZdlPv.*|\?\?3@YAX.*"), "operator delete"),
)
_PLACEMENT = re.compile(r"_Z(?:nw|na)[mj]Pv|\?\?(?:2|_U)@YAP[A-Z]*X[A-Z_]*KP[A-Z]*X@Z|_Zd[la]PvS_")

# A C library function that a header declares without ``extern "C"``, so it carries a C++ symbol. Only
# parameters of built-in types count: a project function of the same name usually takes its own types.
_C_NAME_AS_CPP = re.compile(r"_Z(\d+)(\w+)|\?(\w+)@@Y[AGI][^@UV]*@?Z")
_PLAIN_TYPES = re.compile(r"(?:P|K|S\d*_|[abchijlmstvxyz])+")

# Standard-library templates that allocate and keep ownership themselves.
MANAGED_ALLOCATION = re.compile(r"^std::(?:__\w+::)?(make_unique|make_shared|allocate_shared|make_unique_for_overwrite)\b")

# Standard containers, by what a member function does to the elements it holds.
CONTAINER = re.compile(r"^std::(?:__\w+::)?(vector|deque|list|forward_list|queue|stack|priority_queue|set|map|unordered_set|unordered_map|basic_string)<")
CONTAINER_PEEK = frozenset({"back", "front", "top", "begin", "operator[]", "at", "data", "emplace_back", "emplace"})
CONTAINER_TAKE = frozenset({"pop_back", "pop_front", "pop", "erase", "extract"})
CONTAINER_PUT = frozenset({"push_back", "push_front", "push", "insert", "emplace_back", "emplace_front", "emplace"})
CONTAINER_GROW = frozenset({"push_back", "emplace_back", "resize", "insert"})
CONTAINER_CLEAR = frozenset({"clear", "resize", "assign", "swap", "operator="})
MOVES_ON_GROWTH = frozenset({"vector", "basic_string"})


def plain_name(symbol: str) -> str:
    """The last name in a linkage symbol, for functions that have no body and so no source name."""
    if symbol.startswith("?"):
        return symbol.lstrip("?").split("@")[0]
    if not symbol.startswith("_Z"):
        return symbol.split("@")[0]
    rest, last = symbol[2:].lstrip("NKVrLROS"), ""
    while match := re.match(r"(\d+)L?", rest):
        end = match.end() + int(match[1])
        last, rest = rest[match.end():end], rest[end:]
    return last or symbol


def unchecked(name: str) -> str:
    """The standard function behind a fortified form such as ``__memcpy_chk``."""
    match = re.fullmatch(r"__(\w+)_chk", name)
    return match[1] if match and match[1] in STANDARD else name


@lru_cache(maxsize=None)
def standard(symbol: str) -> Standard | None:
    """The standard operation a linkage symbol or plain name stands for, if any."""
    if not symbol:
        return None
    if symbol[0] == "?" or symbol.startswith("_Z"):
        if _PLACEMENT.fullmatch(symbol):
            return None
        for pattern, name in _OPERATORS:
            if pattern.fullmatch(symbol):
                return STANDARD[name]
        match = _C_NAME_AS_CPP.fullmatch(symbol)
        if match is None:
            return None
        name = match[2][:int(match[1])] if match[1] else match[3]
        rest = match[2][int(match[1]):] if match[1] else ""
        return STANDARD.get(name) if not rest or _PLAIN_TYPES.fullmatch(rest) else None
    found = STANDARD.get(symbol)
    if found is None and symbol.startswith("__builtin_"):
        found = STANDARD.get(symbol.removeprefix("__builtin_")) or STANDARD.get("__" + symbol.removeprefix("__builtin___"))
    if found is None and symbol.startswith("__imp_"):
        found = STANDARD.get(symbol.removeprefix("__imp_"))
    return found


def container_member(name: str) -> tuple[str, str] | None:
    """(container, member function) for a qualified standard container member, else None."""
    match = CONTAINER.match(name)
    if match is None:
        return None
    depth, last = 0, 0
    for index, char in enumerate(name):
        if char == "<":
            depth += 1
        elif char == ">" and name[index - 1] != "-":
            depth -= 1
        elif depth == 0 and name.startswith("::", index):
            last = index + 2
    member = name[last:]
    return (match[1], member.split("<")[0] if not member.startswith("operator") else member)
