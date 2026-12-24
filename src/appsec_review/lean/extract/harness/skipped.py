"""Source ranges the preprocessor skipped, read through libclang. Runs inside the native tool image."""

from __future__ import annotations

import ctypes as c
import os
from concurrent.futures import ProcessPoolExecutor

from batches import in_time

LIBRARY = "/usr/lib/llvm-18/lib/libclang.so.1"
RESOURCES = "/usr/lib/llvm-18/lib/clang/18"
DETAILED_PREPROCESSING, INCOMPLETE = 0x01, 0x02


class Location(c.Structure):
    _fields_ = [("data", c.c_void_p * 2), ("offset", c.c_uint)]


class Range(c.Structure):
    _fields_ = [("data", c.c_void_p * 2), ("begin", c.c_uint), ("end", c.c_uint)]


class RangeList(c.Structure):
    _fields_ = [("count", c.c_uint), ("ranges", c.POINTER(Range))]


class String(c.Structure):
    _fields_ = [("data", c.c_void_p), ("flags", c.c_uint)]


VISITOR = c.CFUNCTYPE(None, c.c_void_p, c.POINTER(Location), c.c_uint, c.c_void_p)


def scan(item: dict) -> dict:
    """How often each target file was entered, and which ranges were skipped, once per skip."""
    lib = c.CDLL(LIBRARY)
    lib.clang_createIndex.restype = c.c_void_p
    lib.clang_parseTranslationUnit2FullArgv.argtypes = [
        c.c_void_p, c.c_char_p, c.POINTER(c.c_char_p), c.c_int, c.c_void_p, c.c_uint, c.c_uint, c.POINTER(c.c_void_p)
    ]
    lib.clang_getInclusions.argtypes = [c.c_void_p, VISITOR, c.c_void_p]
    lib.clang_getFileName.argtypes, lib.clang_getFileName.restype = [c.c_void_p], String
    lib.clang_getCString.argtypes, lib.clang_getCString.restype = [String], c.c_char_p
    lib.clang_getAllSkippedRanges.argtypes = [c.c_void_p]
    lib.clang_getAllSkippedRanges.restype = c.POINTER(RangeList)
    for name in ("clang_getRangeStart", "clang_getRangeEnd"):
        getattr(lib, name).argtypes, getattr(lib, name).restype = [Range], Location
    lib.clang_getExpansionLocation.argtypes = [Location, c.POINTER(c.c_void_p), *[c.POINTER(c.c_uint)] * 3]
    os.chdir(item["cwd"])
    words = [w.encode() for w in (*item["argv"], "-resource-dir", RESOURCES, "-w")]
    unit = c.c_void_p()
    code = lib.clang_parseTranslationUnit2FullArgv(
        lib.clang_createIndex(0, 0), None, (c.c_char_p * len(words))(*words), len(words), None, 0,
        DETAILED_PREPROCESSING | INCOMPLETE, c.byref(unit),
    )  # fmt: skip
    if code or not unit:
        return {"name": item["name"], "ok": False, "entered": {}, "skipped": {}}

    def path(file: int) -> str:
        return os.path.normpath((lib.clang_getCString(lib.clang_getFileName(file)) or b"").decode("utf-8", "replace"))

    entered: dict[str, int] = {}

    def visit(file: int, _stack: object, _depth: int, _data: object) -> None:
        name = path(file)
        entered[name] = entered.get(name, 0) + 1

    lib.clang_getInclusions(unit, VISITOR(visit), None)
    skipped: dict[str, list[list[int]]] = {}
    found = lib.clang_getAllSkippedRanges(unit).contents
    for r in (found.ranges[i] for i in range(found.count)):
        lines, file = [], c.c_void_p()
        for end in (lib.clang_getRangeStart(r), lib.clang_getRangeEnd(r)):
            line = c.c_uint()
            lib.clang_getExpansionLocation(end, c.byref(file), c.byref(line), None, None)
            lines.append(line.value)
        skipped.setdefault(path(file), []).append(lines)
    keep = tuple(root.rstrip("/") + "/" for root in item["roots"])
    return {
        "name": item["name"],
        "ok": True,
        "entered": {k: v for k, v in entered.items() if k.startswith(keep)},
        "skipped": {k: sorted(v) for k, v in skipped.items() if k.startswith(keep)},
    }


def regions(request: dict) -> dict:
    pool = ProcessPoolExecutor(2, max_tasks_per_child=1)
    return {"units": in_time(pool, scan, request["units"], request["seconds"])}
