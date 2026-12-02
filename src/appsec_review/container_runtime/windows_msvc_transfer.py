"""Restricted Windows build transfers. Archive names are never extraction paths."""
from __future__ import annotations

from contextlib import nullcontext
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import tarfile
from typing import BinaryIO, Callable

from appsec_review.debug_symbols._reader_binary import ReaderFailure, pdb_identity, pe


_MIB = 1024 * 1024
FILE_LIMIT = 64 * _MIB
_SOURCE_LIMIT = 256 * _MIB
_ENTRY_LIMIT = 8192
_MANIFEST_LIMIT = 65536
ARCHIVE_LIMIT = 3 * FILE_LIMIT + 2 * _MANIFEST_LIMIT
_CHUNK = _MIB
_PRODUCTS = {"product.exe", "product.pdb"}
_LOG = "msbuild.binlog"
_MANIFEST = "result.json"
_SOURCE_SUFFIXES = {".c", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp", ".hxx", ".inl", ".ipp", ".tpp"}
_DIR = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
_DEVICES = re.compile(r"CON|PRN|AUX|NUL|COM[0-9]|LPT[0-9]", re.I)


def windows_path(path: str) -> None:
    if not isinstance(path, str) or not path or len(path) > 200:
        raise ValueError("invalid Windows relative path")
    for part in path.split("/"):
        if (not re.fullmatch(r"[a-zA-Z0-9_.()+ -]{1,120}", part)
                or part.startswith(" ") or part.endswith((" ", "."))
                or _DEVICES.fullmatch(part.split(".", 1)[0].rstrip(" "))):
            raise ValueError("ambiguous or unsupported Windows path component")


def _mount_id(fd: int) -> str:
    for line in Path(f"/proc/self/fdinfo/{fd}").read_text().splitlines():
        if line.startswith("mnt_id:"):
            return line.split()[1]
    raise ValueError("cannot identify transfer filesystem")


def native_mount(fd: int) -> str:
    # drvfs/9p/FUSE/network mounts need not expose Windows reparse points as POSIX symlinks.
    mount = _mount_id(fd)
    with Path("/proc/self/mountinfo").open() as mounts:
        if any(line.startswith(mount + " ") and line.split(" - ", 1)[1].split()[0]
               in {"ext4", "xfs", "btrfs", "zfs", "tmpfs", "overlay"} for line in mounts):
            return mount
    raise ValueError("Windows transfers require a native, local Linux filesystem")


def _stamp(info: os.stat_result) -> tuple:
    return (info.st_dev, info.st_ino, info.st_mode, info.st_nlink, info.st_size,
            info.st_ctime_ns, info.st_mtime_ns)


def stage_source(source_fd: int, staged: Path, project: str, project_sha256: str,
                 check: Callable[[], object]) -> set[str]:
    """Snapshot regular bytes with no-follow, handle-relative reads, then pin the staged project."""
    windows_path(project)
    if not project.lower().endswith(".vcxproj") or project.split("/")[-1].startswith(("-", ".")):
        raise ValueError("expected an admitted Visual C++ project")
    project_dir = project[:project.rfind("/") + 1]
    entries = total = 0
    hashes: set[str] = set()
    found = False

    def visit(directory: int, prefix: str, target: Path) -> None:
        nonlocal entries, total, found
        before = os.fstat(directory)
        seen: set[str] = set()
        with os.scandir(directory) as children:
            for child in children:
                check()
                entries += 1
                if entries > _ENTRY_LIMIT:
                    raise ValueError("Windows source entry limit exceeded")
                name = child.name
                key = name.lower()
                relative = prefix + name
                windows_path(relative)
                if key in seen:
                    raise ValueError("Windows case collision")
                seen.add(key)
                if key == ".git":
                    raise ValueError("refusing to transfer Git administration data")
                if (key.startswith(("directory.build.", "directory.solution."))
                        or key.endswith((".user", ".rsp"))
                        or key in {"vcpkg.json", "vcpkg-configuration.json", "directory.packages.props"}):
                    raise ValueError("implicit MSBuild customization is unsupported")
                expected = child.stat(follow_symlinks=False)
                folder = stat.S_ISDIR(expected.st_mode)
                if not folder and not (stat.S_ISREG(expected.st_mode) and expected.st_nlink == 1):
                    raise ValueError("linked or special Windows build input")
                flags = _DIR if folder else os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
                fd = os.open(name, flags, dir_fd=directory)
                try:
                    if _stamp(os.fstat(fd)) != _stamp(expected) or _mount_id(fd) != mount:
                        raise ValueError("changed or mounted Windows build input")
                    output = target / name
                    if folder:
                        output.mkdir(mode=0o700)
                        visit(fd, relative + "/", output)
                        continue
                    size = expected.st_size
                    total += size
                    if size > FILE_LIMIT or total > _SOURCE_LIMIT:
                        raise ValueError("Windows source transfer size limit exceeded")
                    digest = hashlib.sha256()
                    # Do not place target-supplied libraries, binaries, secondary projects or build
                    # scripts beside the trusted compiler. Still exclude their hashes from results.
                    send = (relative == project
                            or relative.startswith(project_dir) and output.suffix.lower() in _SOURCE_SUFFIXES)
                    with (output.open("xb") if send else nullcontext()) as writer:
                        left = size
                        while left:
                            check()
                            chunk = os.read(fd, min(left, _CHUNK))
                            if not chunk:
                                raise ValueError("short Windows source input")
                            digest.update(chunk)
                            if writer is not None:
                                writer.write(chunk)
                            left -= len(chunk)
                    if os.read(fd, 1) or _stamp(os.fstat(fd)) != _stamp(expected):
                        raise ValueError("Windows build input changed during snapshot")
                    hexdigest = digest.hexdigest()
                    hashes.add(hexdigest)
                    if relative == project:
                        if hexdigest != project_sha256:
                            raise ValueError("Windows project descriptor pin mismatch")
                        found = True
                finally:
                    os.close(fd)
        if _stamp(os.fstat(directory)) != _stamp(before):
            raise ValueError("Windows input directory changed during snapshot")

    mount = native_mount(source_fd)
    staged.mkdir(mode=0o700)
    visit(source_fd, "", staged)
    if not found:
        raise ValueError("exact pinned Windows project is absent")
    return hashes


def _read_archive(stream: BinaryIO, root: str, target: Path | None,
                  check: Callable[[], object]) -> dict[str, dict]:
    """Accept only flat USTAR names/types; do not expand pax, sparse, compression or links."""
    rows: dict[str, dict] = {}
    seen_root = False
    while True:
        check()
        header = stream.read(512)
        if header == bytes(512):
            if stream.read(512) != bytes(512):
                raise ValueError("incomplete Windows transfer archive")
            # Only normal end-of-record padding is allowed.
            padding = stream.read(10241)
            if len(padding) > 10240 or len(padding) % 512 or any(padding) or not seen_root:
                raise ValueError("unexpected data at end of Windows archive")
            return rows
        if len(header) != 512:
            raise ValueError("truncated Windows transfer archive")
        try:
            member = tarfile.TarInfo.frombuf(header, "ascii", "strict")
        except (tarfile.HeaderError, UnicodeError) as exc:
            raise ValueError("invalid Windows transfer header") from exc
        raw_name = header[:100].rstrip(b"\0").decode("ascii")
        if member.linkname or any(header[345:500]):
            raise ValueError("link or extended path in Windows transfer archive")
        if (member.type == tarfile.DIRTYPE and raw_name in {root, root + "/"} and member.name == root
                and member.size == 0 and not seen_root):
            seen_root = True
            continue
        name = member.name.removeprefix(root + "/")
        if (target is None or raw_name != member.name or member.name != root + "/" + name or name in rows
                or name not in {*_PRODUCTS, _LOG, _MANIFEST} or member.type != tarfile.REGTYPE
                or not 0 < member.size <= (_MANIFEST_LIMIT if name == _MANIFEST else FILE_LIMIT)):
            raise ValueError("unexpected member of Windows transfer archive")
        # Local path is a protocol constant, not an arbitrary guest path. Ignore archive metadata.
        path = target / name
        digest = hashlib.sha256()
        with path.open("xb") as writer:
            left = member.size
            while left:
                check()
                chunk = stream.read(min(_CHUNK, left))
                if not chunk:
                    raise ValueError("truncated Windows transfer member")
                writer.write(chunk)
                digest.update(chunk)
                left -= len(chunk)
        path.chmod(0o400)
        padding_size = -member.size % 512
        if stream.read(padding_size) != bytes(padding_size):
            raise ValueError("invalid Windows transfer padding")
        rows[name] = {"path": name, "sha256": digest.hexdigest(), "size_bytes": member.size}


def _object(pairs):
    row = dict(pairs)
    if len(row) != len(pairs):
        raise ValueError("duplicate Windows result field")
    return row


def _formats(target: Path) -> None:
    binary = (target / "product.exe").read_bytes()
    offset = int.from_bytes(binary[60:64], "little")
    if binary[offset + 4:offset + 6] != b"\x64\x86" or binary[offset + 24:offset + 26] != b"\x0b\x02":
        raise ValueError("not an amd64 PE32+ executable")
    try:
        image = pe(binary, 96)
        if pdb_identity((target / "product.pdb").read_bytes(), 65536) != (image.guid, image.age):
            raise ValueError("Windows PE/PDB identities do not match")
    except ReaderFailure as exc:
        raise ValueError("invalid native Windows PE/PDB identity") from exc


def receive(archive: Path, target: Path, identity: str, inputs: set[str], check: Callable[[], object]) -> dict:
    target.mkdir(mode=0o700)
    with archive.open("rb") as stream:
        rows = _read_archive(stream, "result", target, check)
    if _MANIFEST not in rows:
        raise ValueError("missing Windows result manifest")
    del rows[_MANIFEST]
    try:
        manifest = json.loads((target / _MANIFEST).read_text(encoding="utf-8-sig"), object_pairs_hook=_object)
    except RecursionError as exc:
        raise ValueError("excessive Windows result nesting") from exc
    if (not isinstance(manifest, dict)
            or set(manifest) != {"schema", "request_identity", "status", "gaps", "outputs", "binlog"}
            or manifest["schema"] != "appsec-review/msvc-result/1" or manifest["request_identity"] != identity):
        raise ValueError("Windows result does not bind the request")
    status, gaps, outputs, log = (manifest[k] for k in ("status", "gaps", "outputs", "binlog"))
    if (status not in ("SUCCEEDED", "FAILED") or not isinstance(gaps, list) or len(gaps) > 32
            or any(not isinstance(g, str) or not 0 < len(g) <= 512 or not g.isprintable() for g in gaps)
            or not isinstance(outputs, list) or (status == "FAILED" and not gaps)):
        raise ValueError("invalid Windows build outcome")
    expected = _PRODUCTS if status == "SUCCEEDED" else set()
    if (len(outputs) != len(expected) or (status == "SUCCEEDED" and log is None)
            or set(rows) != expected | ({_LOG} if log is not None else set())):
        raise ValueError("unexpected Windows build deliverables")

    def verified(row, allowed):
        if (not isinstance(row, dict) or type(row.get("size_bytes")) is not int
                or not isinstance(row.get("path"), str) or row["path"] not in allowed
                or row != rows[row["path"]] or row["sha256"] in inputs):
            raise ValueError("Windows build deliverable changed or duplicates an input")
        return {**row, "path": "result/" + row["path"]}

    products = [verified(row, expected) for row in outputs]
    if len({p["path"] for p in products}) != len(expected):
        raise ValueError("duplicate Windows build deliverable")
    if products:
        _formats(target)
    return {"status": status, "gaps": gaps, "outputs": products,
            "binlog": verified(log, {_LOG}) if log is not None else None}


def check_empty_work(archive: Path, check: Callable[[], object]) -> None:
    with archive.open("rb") as stream:
        _read_archive(stream, "work", None, check)
