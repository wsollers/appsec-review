"""Synthetic products for the library reachability tests: a font library in two versions, a client, a server and an editor.

The PE and PDB files are written byte by byte, because no Windows compiler is available where the tests run.
"""
from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
import hashlib
import json
from pathlib import Path
import sqlite3
import struct
import subprocess
import zipfile

LIBRARY_OLD, LIBRARY_NEW = "libs/freetype/2.4.0", "tools/freetype-2.9.1"
PREFIX = "/work/arena"
GUID = bytes(range(16))

_HEADER = """#ifndef FREETYPE_H_
#define FREETYPE_H_
#define FREETYPE_MAJOR {0}
#define FREETYPE_MINOR {1}
#define FREETYPE_PATCH {2}
typedef int (*FT_Loader)(const char*, int);
typedef struct FT_Driver_Class_ {{ const char* name; FT_Loader load_glyph; }} FT_Driver_Class;
extern const FT_Driver_Class tt_driver_class;
int FT_Init_FreeType(void);
int FT_New_Library(int);
int FT_Open_Face(const char*, int);
int FT_Done_Face(int);
int FT_Load_Glyph(const char*, int);
int Load_SBit_Png(const char*, int);
#endif
"""
_BASE = """#include "../include/freetype.h"
int FT_New_Library(int memory) { return memory + 1; }
int FT_Init_FreeType(void) { return FT_New_Library(4); }
int FT_Open_Face(const char* data, int size) { return data[0] + size; }
int FT_Done_Face(int face) { return face - 1; }
int FT_Load_Glyph(const char* data, int size) {
  const FT_Driver_Class* clazz = &tt_driver_class;
  return clazz->load_glyph(data, size) + 1;
}
"""
_DRIVER = """#include "../include/freetype.h"
static int tt_glyph_load(const char* data, int size) { return Load_SBit_Png(data, size) + 2; }
const FT_Driver_Class tt_driver_class = { "truetype", tt_glyph_load };
"""
_PNG = """#include "../include/freetype.h"
int Load_SBit_Png(const char* data, int size) { return data[size - 1] * 3; }
"""
_CFF = """int cff_decoder_run(const char* data) { return data[7]; }
"""
_HUD = """#include "freetype.h"
int Hud_DrawText(const char* text, int size) { return FT_Load_Glyph(text, size) + 1; }
"""
_CHAT = """extern long recv(int, void*, unsigned long, int);
extern int Hud_DrawText(const char*, int);
int Chat_OnPacket(int socket) {
  char text[64];
  int size = (int)recv(socket, text, sizeof text, 0);
  return Hud_DrawText(text, size) + 1;
}
"""
_CLIENT = """#include "freetype.h"
extern int Chat_OnPacket(int);
int main(int argc, char** argv) { (void)argv; return FT_Init_FreeType() + FT_Done_Face(FT_Open_Face("x", 1)) + Chat_OnPacket(argc); }
"""
_SERVER = """#include <stdio.h>
int main(void) { puts("needs freetype 9.9.9 on the client"); return 0; }
"""
_EDITOR = """#include "freetype.h"
int Preview_Draw(const char* text) { return FT_Load_Glyph(text, 1) + 1; }
int main(int argc, char** argv) { return FT_Init_FreeType() + FT_Done_Face(FT_Open_Face("x", 1)) + Preview_Draw(argv[argc - 1]); }
"""
CHAT_LINE = 3

SOURCES = {
    "game/hud.c": _HUD, "game/chat.c": _CHAT, "game/client.c": _CLIENT, "game/server.c": _SERVER, "game/editor.c": _EDITOR,
    **{f"{root}/{path}": text for root, version in ((LIBRARY_OLD, (2, 4, 0)), (LIBRARY_NEW, (2, 9, 1))) for path, text in {
        "include/freetype.h": _HEADER.format(*version), "src/ftobjs.c": _BASE, "src/ttdriver.c": _DRIVER, "src/pngshim.c": _PNG,
        "src/cffdecode.c": _CFF}.items()},
}

CVES = {
    # id: (first version that isn't affected, description, CVSS vector, score)
    "CVE-2099-0001": ("2.10.4", "Integer overflow in the Load_SBit_Png function in FreeType before 2.10.4 allows remote code execution "
                                "through a crafted font.", "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H", 8.8),
    "CVE-2099-0002": ("2.10.4", "FreeType has a heap overflow in the function tt_face_load_woff2_table.",
                      "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
    "CVE-2099-0003": ("2.10.4", "A crafted font can crash an application that uses the library.",
                      "CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:N/I:N/A:H", 5.5),
    "CVE-2099-0004": ("2.3.0", "Out-of-bounds read in FT_Open_Face().", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
    "CVE-2099-0005": ("2.10.4", "Buffer over-read in the cff_decoder_run function.", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:L", 6.5),
    "CVE-2099-0006": ("2.5.0", "NULL pointer dereference in the FT_Done_Face function.", "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:N/A:H", 6.5),
}


# --- feeds ----------------------------------------------------------------------------------------------------


def write_feeds(root: Path, cves: Mapping[str, tuple] = CVES, product: tuple[str, str] = ("freetype", "freetype")) -> Path:
    """The five local feeds with only the rows that these tests need."""
    def store(feed: str, name: str, schema: str, rows: Mapping[str, Iterable[tuple]]) -> None:
        folder = root / feed / "snapshots" / "synthetic"
        (folder / name).parent.mkdir(parents=True)
        database = sqlite3.connect(folder / name)
        database.executescript(schema)
        for table, values in rows.items():
            for value in values:
                database.execute(f"INSERT INTO {table} VALUES({','.join('?' * len(value))})", value)
        database.commit()
        database.close()
        (root / feed / "current.json").write_text(json.dumps(
            {"snapshot_id": "synthetic", "published_at": "2099-01-01T00:00:00Z", "manifest_sha256": "0" * 64}))

    store("cve-bin-tool", "cve.db",
          "CREATE TABLE cve_range(cve_number,vendor,product,version,versionStartIncluding,versionStartExcluding,versionEndIncluding,"
          "versionEndExcluding,data_source); CREATE TABLE cve_severity(cve_number,severity,description,score,cvss_version,cvss_vector)",
          {"cve_range": [(cve, *product, "*", "", "", "", row[0], "NVD") for cve, row in cves.items()]})
    store("nvd", "index/nvd.sqlite",
          "CREATE TABLE cve(cve_id,published,description_en,weaknesses_json);"
          "CREATE TABLE cvss(cve_id,family,version,vector,base_score,base_severity)",
          {"cve": [(cve, "2099-01-01", row[1], '["CWE-190"]') for cve, row in cves.items()],
           "cvss": [(cve, "v31", "3.1", row[2], row[3], "HIGH") for cve, row in cves.items()]})
    store("osv", "index/osv.sqlite", "CREATE TABLE advisory(id,raw_json); CREATE TABLE alias(alias,advisory_id)", {})
    store("epss", "index/epss.sqlite", "CREATE TABLE epss(cve_id,epss,percentile,score_date)",
          {"epss": [("CVE-2099-0001", 0.4, 0.97, "2099-01-01")]})
    store("kev", "index/kev.sqlite", "CREATE TABLE kev(cve_id,date_added,due_date,known_ransomware_use)",
          {"kev": [("CVE-2099-0001", "2099-01-02", "2099-01-23", "Unknown")]})
    return root


# --- a finished run -------------------------------------------------------------------------------------------


def _output(run: Path, job: str, artifact: str) -> Path:
    attempt = run / "jobs" / job / "default" / "attempt_0001"
    if not attempt.is_dir():
        attempt.mkdir(parents=True)
        (attempt / "status.json").write_text(json.dumps({"schema": "appsec-review/instance-status/1", "terminal_status": "SUCCEEDED"}))
        (attempt.parent / "current").symlink_to("attempt_0001")
    folder = attempt / "out" / artifact
    folder.mkdir(parents=True, exist_ok=True)
    return folder


def _shard(path: Path, statements: Iterable[tuple[str, tuple]]) -> None:
    store = sqlite3.connect(path)
    store.executescript("CREATE TABLE entities(identity,kind,native_id,name,text,payload_json);"
                        "CREATE TABLE relations(kind,source_id,target_id,exact,confidence,payload_json);"
                        "CREATE TABLE locations(entity_id,path,start_line,end_line)")
    for sql, values in statements:
        store.execute(sql, values)
    store.commit()
    store.close()


def workspace_of(run: Path) -> Path:
    """Where the build put its files. Creates the sealed folders of the build job."""
    folder = _output(run, "job_language_build", "build_workspaces") / "arena"
    folder.mkdir(exist_ok=True)
    return folder


def write_run(run: Path, sources: Mapping[str, str], artifacts: Sequence[Path], *, listed: Iterable[str], recipe: str = "",
              entries: Sequence[tuple[str, int, str]] = (("game/chat.c", CHAT_LINE, "surface:entry:remote-input"),),
              links: Sequence[Mapping] = ()) -> Path:
    """The outputs of earlier jobs that the analysis reads. ``artifacts`` lie inside the build workspace."""
    archive = _output(run, "job_codeql_analysis", "codeql_database") / "database"
    archive.mkdir()
    (archive / "codeql-database.yml").write_text(f"sourceLocationPrefix: {PREFIX}\nprimaryLanguage: cpp\n")
    with zipfile.ZipFile(archive / "src.zip", "w") as target:
        for path, text in sources.items():
            target.writestr(f"{PREFIX.strip('/')}/{path}", text)
    _shard(_output(run, "job_target_catalog", "source_files") / "source.sqlite",
           [("INSERT INTO entities VALUES(?,'source_file','',?,'','{}')", (path, path)) for path in listed])
    rows: list[tuple[str, tuple]] = []
    for number, (path, line, tag) in enumerate(entries):
        rows += [("INSERT INTO entities VALUES(?,'tag_assignment','',?,'','{}')", (f"t{number}", tag)),
                 ("INSERT INTO entities VALUES(?,'function','','','','{}')", (f"f{number}",)),
                 ("INSERT INTO relations VALUES('TAGS',?,?,1,1.0,'{}')", (f"t{number}", f"f{number}")),
                 ("INSERT INTO locations VALUES(?,?,?,?)", (f"f{number}", path, line, line))]
    _shard(_output(run, "job_security_tagging", "tag_assignments") / "tags.sqlite", rows)
    _shard(_output(run, "job_code_graph_index", "code_graph_facts") / "graph-call_site-0.sqlite", [])
    workspace = workspace_of(run)
    if recipe:
        (workspace / "CMakeLists.txt").write_text(recipe)
    link_file = workspace / "link.json"
    link_file.write_text(json.dumps(list(links)))
    kinds = {".a": "static-library", ".lib": "static-library", ".pdb": "pdb", ".dll": "dynamic-library"}
    receipt = {"workspace": workspace.relative_to(run).as_posix(), "recipe": {"configure_commands": [["cmake", "-DCMAKE_BUILD_TYPE=Release"]]},
               "link_database": {"path": link_file.relative_to(run).as_posix()},
               "artifacts": [{"path": path.relative_to(run).as_posix(), "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
                              "kind": kinds.get(path.suffix, "executable"), "workspace_path": path.name, "delivery_status": "unknown"}
                             for path in artifacts]}
    folder = _output(run, "job_language_build", "language_build_receipts")
    (folder / "accepted-language-builds.json").write_text(json.dumps({"receipts": [receipt]}))
    return run


def compile_product(source: Path, out: Path) -> list[Path]:
    """Client with library 2.4.0, editor with 2.9.1 and a server without it, each with symbols."""
    for path, text in SOURCES.items():
        (source / path).parent.mkdir(parents=True, exist_ok=True)
        (source / path).write_text(text)
    objects = source / "obj"
    objects.mkdir()

    def compiled(path: str, name: str, include: str = "") -> Path:
        target = objects / f"{name}.o"
        subprocess.run(["gcc", "-g", "-O1", "-fno-inline", "-fno-ipa-cp", "-fno-optimize-sibling-calls", "-c", path, "-o", str(target),
                        *((f"-I{include}/include",) if include else ())], cwd=source, check=True, stdin=subprocess.DEVNULL)
        return target

    made = []
    for root, archive in ((LIBRARY_OLD, out / "libfreetype.a"), (LIBRARY_NEW, out / "libfreetype_tools.a")):
        members = [compiled(f"{root}/src/{name}.c", f"{archive.stem}-{name}") for name in ("ftobjs", "ttdriver", "pngshim", "cffdecode")]
        subprocess.run(["ar", "rcs", str(archive), *map(str, members)], check=True, stdin=subprocess.DEVNULL)
        made.append(archive)
    for name, files, archive, include in (("arena_client", ("client", "hud", "chat"), made[0], LIBRARY_OLD),
                                          ("arena_editor", ("editor",), made[1], LIBRARY_NEW), ("arena_server", ("server",), None, "")):
        members = [compiled(f"game/{item}.c", f"{name}-{item}", include) for item in files]
        subprocess.run(["gcc", *map(str, members), *([str(archive)] if archive else ()), "-o", str(out / name)],
                       check=True, stdin=subprocess.DEVNULL)
        made.append(out / name)
    return made


# --- PE and PDB -----------------------------------------------------------------------------------------------

_BASE_ADDRESS = 0x140000000
_TEXT, _RDATA, _DATA, _RELOC, _END = 0x1000, 0x2000, 0x3000, 0x4000, 0x5000
_OPCODES = {"call": b"\xe8", "jump": b"\xe9", "import": b"\xff\x15", "use": b"\x48\x8d\x05"}


def write_pe(path: Path, functions: Mapping[str, Sequence[tuple[str, str]]], *, tables: Mapping[str, Sequence[str]] | None = None,
             delayed: Iterable[str] = (), exports: Sequence[str] = (), text: bytes = b"", guid: bytes = GUID, machine: int = 0x8664,
             unlisted: Iterable[str] = (), parts: Mapping[str, str] | None = None, same: Mapping[str, str] | None = None,
             resource: Mapping[str, str] | None = None) -> dict[str, int]:
    """A 64-bit image whose functions do only what their list says.

    An action is ("call", function), ("jump", function), ("import", "file.dll!symbol"), ("use", table) or ("raw", bytes).
    A target may have an offset, as in "function+8". ``unlisted`` functions have no unwind entry, ``parts`` maps the later part
    of a split function to its first part, ``same`` maps a second name to the function whose address it shares, and
    ``resource`` holds texts of the version resource. Returns the address of each function and table.
    """
    tables, parts, unlisted = tables or {}, parts or {}, set(unlisted)
    image = bytearray(_END)
    where = {name: _TEXT + 64 * number for number, name in enumerate(functions)}
    where.update({name: _DATA + 64 * number for number, name in enumerate(tables)})
    where.update({other: where[name] for other, name in (same or {}).items()})
    wanted: dict[str, list[str]] = {}
    for actions in functions.values():
        for kind, target in actions:
            if kind == "import":
                library, _, symbol = target.partition("!")
                if symbol not in wanted.setdefault(library, []):
                    wanted[library].append(symbol)
    at = _RDATA + 0x40

    def put(data: bytes) -> int:
        nonlocal at
        start = at
        image[start:start + len(data)] = data
        at += len(data) + 8 & ~7
        return start

    slots: dict[str, int] = {}
    ordinary, late = b"", b""
    for library, symbols in wanted.items():
        hints = [put(b"\0\0" + symbol.encode() + b"\0") for symbol in symbols]
        names = put(struct.pack(f"<{len(hints) + 1}Q", *hints, 0))
        address = put(struct.pack(f"<{len(hints) + 1}Q", *hints, 0))
        title = put(library.encode() + b"\0")
        slots.update({f"{library}!{symbol}": address + 8 * number for number, symbol in enumerate(symbols)})
        if library in delayed:
            late += struct.pack("<8I", 1, title, 0, address, names, 0, 0, 0)
        else:
            ordinary += struct.pack("<5I", names, 0, 0, title, address)
    directories = [(0, 0)] * 16
    directories[1] = put(ordinary + bytes(20)), len(ordinary) + 20
    directories[13] = put(late + bytes(32)), len(late) + 32
    if exports:
        names = put(struct.pack(f"<{len(exports)}I", *(put(name.encode() + b"\0") for name in exports)))
        addresses = put(struct.pack(f"<{len(exports)}I", *(where[name] for name in exports)))
        ordinals = put(struct.pack(f"<{len(exports)}H", *range(len(exports))))
        title = put(path.name.encode() + b"\0")
        table = struct.pack("<IIHHIIIIIII", 0, 0, 0, 0, title, 1, len(exports), len(exports), addresses, names, ordinals)
        directories[0] = put(table), len(table)
    unwind = put(b"\x01\0\0\0")
    listed = [name for name in functions if name not in unlisted]
    chained = {name: put(b"\x21\0\0\0" + struct.pack("<3I", where[owner], where[owner] + 64, unwind)) for name, owner in parts.items()}
    directories[3] = put(b"".join(struct.pack("<3I", where[name], where[name] + 64, chained.get(name, unwind)) for name in listed)), 12 * len(listed)
    if resource:
        block = "VS_VERSION_INFO\0".encode("utf-16-le")
        for key, value in resource.items():
            block += struct.pack("<HH", len(value), 1) + f"{key}\0{value}\0".encode("utf-16-le")
        directories[2] = put(block), len(block)
    record = put(b"RSDS" + guid + struct.pack("<I", 1) + b"arena.pdb\0")
    directories[6] = put(struct.pack("<IIHHIIII", 0, 0, 0, 0, 2, 34, record, record)), 28
    put(text + b"\0")
    for name, actions in functions.items():
        code = bytearray()
        for kind, target in actions:
            if kind == "raw":
                code += target
                continue
            opcode = _OPCODES[kind]
            name_of, _, offset = target.partition("+")
            goal = slots[target] if kind == "import" else where[name_of] + int(offset or 0)
            code += opcode + struct.pack("<i", goal - (where[name] + len(code) + len(opcode) + 4))
        code += b"\xc3"
        image[where[name]:where[name] + 64] = code.ljust(64, b"\xcc")
    relocations = b""
    for name, targets in tables.items():
        for number, target in enumerate(targets):
            struct.pack_into("<Q", image, where[name] + 8 * number, _BASE_ADDRESS + where[target])
            relocations += struct.pack("<H", 10 << 12 | where[name] + 8 * number - _DATA)
    if relocations:
        relocations += bytes(len(relocations) % 4)
        block = struct.pack("<II", _DATA, 8 + len(relocations)) + relocations
        image[_RELOC:_RELOC + len(block)] = block
        directories[5] = _RELOC, len(block)
    image[:2], image[60:64] = b"MZ", struct.pack("<I", 0x80)
    sections = ((b".text", _TEXT, 0x60000020), (b".rdata", _RDATA, 0x40000040), (b".data", _DATA, 0xC0000040), (b".reloc", _RELOC, 0x42000040))
    header = b"PE\0\0" + struct.pack("<HHIIIHH", machine, len(sections), 0, 0, 0, 240, 0x22)
    optional = bytearray(112)
    struct.pack_into("<H", optional, 0, 0x20B)
    struct.pack_into("<I", optional, 16, _TEXT)
    struct.pack_into("<Q", optional, 24, _BASE_ADDRESS)
    struct.pack_into("<I", optional, 108, 16)
    header += bytes(optional) + b"".join(struct.pack("<II", *item) for item in directories)
    header += b"".join(struct.pack("<8sIIIIIIHHI", name, 0x1000, rva, 0x1000, rva, 0, 0, 0, 0, flags) for name, rva, flags in sections)
    image[0x80:0x80 + len(header)] = header
    path.write_bytes(bytes(image))
    return where


def _symbol(kind: int, body: bytes) -> bytes:
    body += bytes(-(len(body) + 4) % 4)
    return struct.pack("<HH", len(body) + 2, kind) + body


def write_pdb(path: Path, where: Mapping[str, int], modules: Sequence[tuple[str, str, Sequence[str], Sequence[str]]], *,
              inlined: Mapping[str, Sequence[str]] | None = None, publics: Sequence[str] = (), guid: bytes = GUID) -> None:
    """``modules`` are (object, archive, source files, symbols). ``inlined`` maps a function to what was inlined into it."""
    inlined = inlined or {}
    ids = {name: 0x1000 + number for number, name in enumerate(sorted({item for names in inlined.values() for item in names}))}

    def place(name: str) -> tuple[int, int]:
        return (where[name] - _TEXT, 1) if where[name] < _RDATA else (where[name] - _DATA, 3)

    listing = b""
    symbol_streams = []
    for number, (item, archive, _sources, names) in enumerate(modules):
        raw = struct.pack("<I", 4)
        for name in names:
            offset, segment = place(name)
            if segment == 3:
                raw += _symbol(0x110D, struct.pack("<IIH", 0, offset, segment) + name.encode() + b"\0")
                continue
            raw += _symbol(0x1110, struct.pack("<IIIIIIIIHB", 0, 0, 0, 64, 0, 0, 0, offset, segment, 0) + name.encode() + b"\0")
            for other in inlined.get(name, ()):
                raw += _symbol(0x114D, struct.pack("<III", 0, 0, ids[other]))
        symbol_streams.append(raw)
        row = bytearray(64)
        struct.pack_into("<H", row, 34, 6 + number)
        struct.pack_into("<I", row, 36, len(raw))
        row += item.encode() + b"\0" + archive.encode() + b"\0"
        listing += bytes(row) + bytes(-len(row) % 4)
    text, offsets = b"", []
    for _item, _archive, sources, _names in modules:
        for name in sources:
            offsets.append(len(text))
            text += name.encode() + b"\0"
    files = struct.pack("<HH", len(modules), len(offsets)) + struct.pack(f"<{len(modules)}H", *range(len(modules)))
    files += struct.pack(f"<{len(modules)}H", *(len(item[2]) for item in modules)) + struct.pack(f"<{len(offsets)}I", *offsets) + text
    debug = struct.pack("<iIIHHHHHHiiiiiIiiHHI", -1, 19990903, 1, 0xFFFF, 0, 0xFFFF, 0, 5, 0, len(listing), 0, 0, len(files), 0, 0, 0, 0, 0, 0x8664, 0)
    functions = b"".join(_symbol(0x1601, struct.pack("<II", 0, 0) + name.encode() + b"\0") for name in ids)
    records = b""
    for name in publics:
        offset, segment = place(name)
        records += _symbol(0x110E, struct.pack("<IIH", 2 if segment == 1 else 0, offset, segment) + name.encode() + b"\0")
    streams = [b"", struct.pack("<III", 20000404, 0, 1) + guid + bytes(4), b"", debug + listing + files,
               struct.pack("<III", 20040203, 56, 0x1000) + bytes(44) + functions, records, *symbol_streams]
    size = 512
    blocks = [b"", b"", b""]
    places = []
    for raw in streams:
        places.append(list(range(len(blocks), len(blocks) + -(-len(raw) // size))))
        blocks += [raw[start:start + size] for start in range(0, len(raw), size)]
    directory = struct.pack(f"<{len(streams) + 1}I", len(streams), *map(len, streams))
    directory += b"".join(struct.pack(f"<{len(item)}I", *item) for item in places)
    listed = list(range(len(blocks), len(blocks) + -(-len(directory) // size)))
    blocks += [directory[start:start + size] for start in range(0, len(directory), size)]
    blocks.append(struct.pack(f"<{len(listed)}I", *listed))
    blocks[0] = b"Microsoft C/C++ MSF 7.00\r\n\x1aDS\0\0\0" + struct.pack("<IIIIII", size, 1, len(blocks), len(directory), 0, len(blocks) - 1)
    path.write_bytes(b"".join(item.ljust(size, b"\0") for item in blocks))
