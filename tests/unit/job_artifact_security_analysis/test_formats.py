"""Unit tests for formats.py: classify, inspect_archive, parse_wasm, and builtin_observation."""

from __future__ import annotations

import bz2
import gzip
import io
import lzma
from pathlib import Path
import struct
import subprocess
import sys
import tarfile
import zipfile

import pytest

from appsec_review.jobs.job_artifact_security_analysis.formats import (
    ArchiveLimits,
    _packaged_archive_risks,
    _safe_member,
    builtin_observation,
    classify,
    inspect_archive,
    parse_wasm,
)


def _leb128(value: int) -> bytes:
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def _wasm_section(section_id: int, payload: bytes) -> bytes:
    return bytes([section_id]) + _leb128(len(payload)) + payload


def _wasm_name(text: str) -> bytes:
    raw = text.encode("utf-8")
    return _leb128(len(raw)) + raw


def _minimal_jvm_class() -> bytes:
    return (b"\xca\xfe\xba\xbe\0\0\0\x41\0\x05"
            b"\x01\0\x07Minimal\x07\0\x01"
            b"\x01\0\x10java/lang/Object\x07\0\x03"
            + struct.pack(">7H", 0x21, 2, 4, 0, 0, 0, 0))


def _ar_entry(name: str, data: bytes, *, size_text: str | None = None, end: bytes = b"`\n") -> bytes:
    size_str = f"{len(data):<10}" if size_text is None else f"{size_text:<10}"[:10]
    header = (
        f"{name:<16}"[:16].encode("ascii")
        + f"{0:<12}".encode("ascii")
        + f"{0:<6}".encode("ascii")
        + f"{0:<6}".encode("ascii")
        + f"{'100644':<8}".encode("ascii")
        + size_str.encode("ascii")
        + end
    )
    assert len(header) == 60
    pad = b"\n" if len(data) % 2 else b""
    return header + data + pad


@pytest.mark.parametrize(("magic", "name", "size"), [
    (b"!<arch>\n", "/", "-60"),
    (b"!<arch>\n", "//", "-1"),
    (b"!<arch>\n", "normal.o/", "-60"),
    (b"!<thin>\n", "normal.o/", "-1"),
], ids=["symbol-loop", "name-table-read", "member-loop", "thin"])
def test_negative_ar_sizes_reject_without_rewinding_or_unbounded_reads(tmp_path, magic, name, size):
    path = tmp_path / "negative.a"
    path.write_bytes(magic + _ar_entry(name, b"", size_text=size))
    # A separate, deadline-bounded pure parser probe also catches the pre-fix infinite cursor loop.
    code = (
        "import json,sys; from pathlib import Path; "
        "from appsec_review.jobs.job_artifact_security_analysis.formats import inspect_archive; "
        "print(json.dumps(inspect_archive(Path(sys.argv[1]))))"
    )
    try:
        result = subprocess.run([sys.executable, "-c", code, str(path)], timeout=2,
                                capture_output=True, text=True, check=True)
    except subprocess.TimeoutExpired:
        pytest.fail("negative ar size failed to make bounded progress")
    import json
    parsed = json.loads(result.stdout)
    assert parsed["safe"] is False
    assert any("size" in gap and "negative" in gap for gap in parsed["gaps"])
    assert parsed["members"] == [] and parsed["expanded_bytes"] == 0


def test_zero_size_and_normal_ar_members_advance(tmp_path):
    path = tmp_path / "valid.a"
    path.write_bytes(b"!<arch>\n" + _ar_entry("/", b"") + _ar_entry("empty.o/", b"")
                     + _ar_entry("odd.o/", b"abc") + _ar_entry("normal.o/", b"abcd"))
    parsed = inspect_archive(path)
    assert parsed["safe"] is True and parsed["gaps"] == []
    assert [(row["path"], row["size_bytes"]) for row in parsed["members"]] == [
        ("empty.o", 0), ("odd.o", 3), ("normal.o", 4)]
    assert parsed["expanded_bytes"] == 7


@pytest.mark.parametrize("terminator", [b"\0", b"/\n"], ids=["msvc-nul", "gnu-slash"])
def test_ar_long_names_end_at_the_writers_own_terminator(tmp_path, terminator):
    first, second = "build/objects/first_long_member.obj", "build/objects/second_long_member.obj"
    table = first.encode() + terminator + second.encode() + terminator
    path = tmp_path / "long.lib"
    path.write_bytes(b"!<arch>\n" + _ar_entry("//", table) + _ar_entry("/0", b"abc")
                     + _ar_entry(f"/{len(first) + len(terminator)}", b"abcd"))
    parsed = inspect_archive(path)
    assert parsed["safe"] is True and parsed["gaps"] == []
    assert [row["path"] for row in parsed["members"]] == [first, second]


def test_gap_text_taken_from_target_bytes_cannot_invalidate_the_record():
    from appsec_review.runtime.artifacts import coerce_producer_gap

    gap = coerce_producer_gap("unsafe member name: a\0b\x1b[0m\nnext", job_id="job_artifact_security_analysis")
    text = str(gap)
    assert "\0" not in text and "\x1b" not in text


@pytest.mark.parametrize("length", ["-1", "5"])
def test_ar_bsd_name_length_cannot_trigger_unbounded_or_outside_member_reads(tmp_path, length):
    path = tmp_path / "bsd.a"
    path.write_bytes(b"!<arch>\n" + _ar_entry("#1/" + length, b"abc"))
    parsed = inspect_archive(path)
    assert parsed["safe"] is False and parsed["members"] == []
    assert parsed["gaps"] == ["ar archive BSD member name length is invalid"]


@pytest.mark.parametrize(
    ("member", "expected"),
    (
        ("", False),
        (".", True),
        ("a\x00b", False),
        ("/etc/passwd", False),
        ("\\windows\\win.ini", False),
        ("C:/temp/a", False),
        ("../escape", False),
        ("a/../b", False),
        ("a/./b", True),
        ("pkg/sub/file.txt", True),
    ),
)
def test_safe_member_enforces_relative_non_traversal_paths(member: str, expected: bool) -> None:
    assert _safe_member(member) is expected


def test_classify_recognizes_binary_container_producer_and_media_formats(tmp_path: Path) -> None:
    def check(filename: str, data: bytes, producer: dict, *, name: str = "") -> dict:
        path = tmp_path / filename
        path.write_bytes(data)
        return classify(path, producer, name=name)

    assert check("looks.jar", b"\x7fELF\x02\x01" + b"\0" * 32, {"kind": "jar"})["format"] == "elf"
    for idx, magic in enumerate((b"\xfe\xed\xfa\xce", b"\xce\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe")):
        assert check(f"mach{idx}", magic + b"\0" * 12, {})["format"] == "macho"
    assert check("mod.txt", b"\0asm\x01\0\0\0", {"kind": "generated-output"})["format"] == "wasm"
    assert check("cls.bin", _minimal_jvm_class(), {})["format"] == "jvm-class"
    assert check("native.exe", b"MZ" + b"\0" * 32, {}) == {
        "format": "pe",
        "family": "native",
        "container": False,
        "classification_basis": ["bounded-magic"],
        "declared_kind": "",
    }
    assert check("managed_bsjb.dll", b"MZ\0\0BSJB", {})["format"] == "dotnet-assembly"
    assert check("managed_decl.dll", b"MZ\0\0", {"kind": "managed-assembly"})["family"] == "dotnet"
    for idx, coff_magic in enumerate((b"L\x01", b"d\x86", b"\xaa\x64")):
        assert check(f"obj{idx}.obj", coff_magic + b"\0" * 10, {})["format"] == "coff"

    # Zip variants
    plain_zip = tmp_path / "plain.zip"
    with zipfile.ZipFile(plain_zip, "w") as zf:
        zf.writestr("readme.txt", "hi")
    assert classify(plain_zip, {})["format"] == "zip"

    jar_with_class = tmp_path / "app.jar"
    with zipfile.ZipFile(jar_with_class, "w") as zf:
        zf.writestr("META-INF/MANIFEST.MF", "Manifest-Version: 1.0\n")
        zf.writestr("com/example/App.class", b"\xca\xfe\xba\xbe")
    assert classify(jar_with_class, {})["format"] == "jvm-archive"

    dex_jar = tmp_path / "dex.jar"
    with zipfile.ZipFile(dex_jar, "w") as zf:
        zf.writestr("META-INF/MANIFEST.MF", "Manifest-Version: 1.0\n")
        zf.writestr("classes.dex", b"dex\n035\0")
    dex_cls = classify(dex_jar, {})
    assert dex_cls["format"] == "dex-archive" and dex_cls["family"] == "android"

    res_jar = tmp_path / "res.jar"
    with zipfile.ZipFile(res_jar, "w") as zf:
        zf.writestr("META-INF/MANIFEST.MF", "Manifest-Version: 1.0\n")
        zf.writestr("config.properties", "a=1\n")
    assert classify(res_jar, {})["format"] == "jvm-resource-archive"

    wheel = tmp_path / "pkg.whl"
    with zipfile.ZipFile(wheel, "w") as zf:
        zf.writestr("pkg-1.0.dist-info/WHEEL", "Wheel-Version: 1.0\n")
    assert classify(wheel, {})["format"] == "python-wheel"

    node_zip = tmp_path / "node.zip"
    with zipfile.ZipFile(node_zip, "w") as zf:
        zf.writestr("package.json", "{}")
    assert classify(node_zip, {})["format"] == "node-package"

    apk = tmp_path / "app.apk"
    with zipfile.ZipFile(apk, "w") as zf:
        zf.writestr("AndroidManifest.xml", "<manifest/>")
    assert classify(apk, {})["format"] == "android-package"

    corrupt_zip = check("corrupt.zip", b"PK\x03\x04not-a-valid-zip", {})
    assert corrupt_zip["format"] == "zip" and corrupt_zip["corrupt"] is True

    # Compressed, tar, ar, installer, phar, and declared archive overrides
    assert check("sdist.gz", b"\x1f\x8b" + b"\0" * 20, {"kind": "sdist"})["format"] == "python-package"
    assert check("bz.bz2", b"BZh9" + b"\0" * 20, {"kind": "phar"})["format"] == "php-package"
    assert check("xz.xz", b"\xfd7zXZ\x00" + b"\0" * 20, {"kind": "package-archive", "producer": {"family": "node"}})["format"] == "node-package"
    assert check("xz_non_node.xz", b"\xfd7zXZ\x00" + b"\0" * 20, {"kind": "package-archive", "producer": {"family": "rust"}})["format"] == "compressed-archive"

    tar_path = tmp_path / "sample.tar"
    with tarfile.open(tar_path, "w") as tf:
        info = tarfile.TarInfo("a.txt")
        info.size = 2
        tf.addfile(info, io.BytesIO(b"hi"))
    assert classify(tar_path, {"kind": "war"})["format"] == "jvm-archive"
    assert classify(tar_path, {})["format"] == "tar"

    assert check("lib.a", b"!<arch>\n", {})["format"] == "ar-archive"
    assert check("thin.a", b"!<thin>\n", {})["format"] == "ar-archive"
    assert check("pkg.msi", b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", {})["format"] == "installer"
    assert check("pkg.rpm", b"\xed\xab\xee\xdb\0\0", {})["format"] == "installer"
    assert check("app.phar", b"<?php __HALT_COMPILER(); ?>GBMB", {})["format"] == "php-phar"

    # Producer-kind fallbacks & media precedence
    assert check("mod.pyc", b"x" * 16, {"kind": "pyc"})["format"] == "python-bytecode"
    assert check("short.pyc", b"x" * 8, {"kind": "pyc"})["format"] == "unknown"
    assert check("custom.so", b"RAWBYTES", {"kind": "shared-library"})["format"] == "unrecognized-native"
    assert check("bundle.js", b"console.log(1)", {"kind": "javascript-bundle"})["format"] == "generated-bundle"

    png_magic = b"\x89PNG\r\n\x1a\n" + b"\0" * 24
    media_over_kind = check("icon.bin", png_magic, {"kind": "executable"})
    assert media_over_kind["family"] == "media-asset"
    assert media_over_kind["classification_basis"] == ["bounded-magic"]

    svg_suffix = check("logo.svg", b"<svg xmlns='http://www.w3.org/2000/svg'/>", {}, name="logo.svg")
    assert svg_suffix["family"] == "media-asset"
    assert svg_suffix["classification_basis"] == ["bounded-magic-unrecognized", "media-suffix"]

    # Suffix must NOT override accepted-producer-kind when magic is unrecognized
    not_media = check("bundle.svg", b"plain bundle bytes", {"kind": "generated-output"}, name="bundle.svg")
    assert not_media["format"] == "generated-bundle"


def test_inspect_archive_handles_zip_tar_ar_and_rejects_unsafe_or_oversized_inputs(tmp_path: Path) -> None:
    assert inspect_archive(tmp_path / "any", ArchiveLimits(depth=1), depth=2) == {
        "members": [],
        "gaps": ["archive nesting depth exceeded"],
        "safe": False,
    }

    # Zip limits: member count, traversal, symlink, member_bytes, ratio, expanded_bytes
    unsafe_zip = tmp_path / "unsafe.zip"
    with zipfile.ZipFile(unsafe_zip, "w") as zf:
        zf.writestr("../escape", b"bad")
        sym = zipfile.ZipInfo("link")
        sym.external_attr = 0o120777 << 16
        zf.writestr(sym, b"target")
        zf.writestr("big.txt", b"A" * 2048, compress_type=zipfile.ZIP_DEFLATED)
        zf.writestr("extra.txt", b"B" * 10)
    zip_res = inspect_archive(
        unsafe_zip,
        ArchiveLimits(members=3, member_bytes=512, expanded_bytes=1024, ratio=2),
    )
    assert zip_res["safe"] is False
    assert "archive member count exceeded" in zip_res["gaps"]
    assert "archive member rejected: ../escape" in zip_res["gaps"]
    assert "archive member rejected: link" in zip_res["gaps"]
    assert "archive member byte limit exceeded: big.txt" in zip_res["gaps"]
    assert "archive expansion ratio exceeded: big.txt" in zip_res["gaps"]
    assert "archive expanded byte limit exceeded" in zip_res["gaps"]

    # Tar: valid directory + file, symlink, FIFO, member_bytes, member count
    tar_file = tmp_path / "mixed.tar"
    with tarfile.open(tar_file, "w") as tf:
        d = tarfile.TarInfo("dir")
        d.type = tarfile.DIRTYPE
        tf.addfile(d)
        f = tarfile.TarInfo("dir/ok.txt")
        f.size = 20
        tf.addfile(f, io.BytesIO(b"x" * 20))
        sym = tarfile.TarInfo("sym")
        sym.type, sym.linkname = tarfile.SYMTYPE, "../x"
        tf.addfile(sym)
        fifo = tarfile.TarInfo("pipe")
        fifo.type = tarfile.FIFOTYPE
        tf.addfile(fifo)
        extra = tarfile.TarInfo("extra.txt")
        extra.size = 1
        tf.addfile(extra, io.BytesIO(b"y"))
    tar_res = inspect_archive(tar_file, ArchiveLimits(members=4, member_bytes=10))
    assert tar_res["safe"] is False
    assert [m["type"] for m in tar_res["members"]] == ["directory", "file"]
    assert "archive member byte limit exceeded: dir/ok.txt" in tar_res["gaps"]
    assert "archive member rejected: sym" in tar_res["gaps"]
    assert "archive member rejected: pipe" in tar_res["gaps"]
    assert "archive member count exceeded" in tar_res["gaps"]
    full_tar = inspect_archive(tar_file, ArchiveLimits(members=10, member_bytes=100))
    assert len(full_tar["members"]) == 3

    # Corrupt archive
    corrupt = tmp_path / "corrupt.tar"
    corrupt.write_bytes(b"not a tar or zip")
    corrupt_res = inspect_archive(corrupt)
    assert corrupt_res["safe"] is False
    assert corrupt_res["gaps"][0].startswith("corrupt or unsupported archive:")

    # Unix ar: GNU long names, BSD #1/ names, special symbol table '/', unsafe name, member byte limit, odd-byte pad
    long_table = b"very_long_member_name.o/\nunterminated_name.o"
    bsd_payload = b"bsd_name.o\x00\x00obj"
    ar_good = tmp_path / "libgood.a"
    ar_good.write_bytes(
        b"!<arch>\n"
        + _ar_entry("/", b"sym")
        + _ar_entry("//", long_table)
        + _ar_entry("/0", b"123")
        + _ar_entry("/25", b"12")
        + _ar_entry(f"#1/{len(bsd_payload)}", bsd_payload)
        + _ar_entry("short.o/", b"a" * 60)
        + _ar_entry("../bad/", b"x")
    )
    ar_res = inspect_archive(ar_good, ArchiveLimits(member_bytes=50))
    assert [m["path"] for m in ar_res["members"]] == [
        "very_long_member_name.o",
        "unterminated_name.o",
        "bsd_name.o",
        "short.o",
    ]
    assert "archive member byte limit exceeded: short.o" in ar_res["gaps"]
    assert "archive member rejected: ../bad" in ar_res["gaps"]

    # Thin ar archive: header declares external size without inline member bytes
    thin_ar = tmp_path / "thin.a"
    thin_ar.write_bytes(b"!<thin>\n" + _ar_entry("ext.o/", b"", size_text="4096"))
    thin_res = inspect_archive(thin_ar)
    assert thin_res["safe"] is True and thin_res["expanded_bytes"] == 4096

    # Malformed / truncated ar variants
    for name, raw_bytes, limits, expected_gap in (
        ("bad_end.a", b"!<arch>\n" + _ar_entry("a.o", b"x", end=b"!\n")[:60], ArchiveLimits(), "header is malformed"),
        ("bad_size.a", b"!<arch>\n" + _ar_entry("a.o", b"", size_text="notint"), ArchiveLimits(), "size is malformed"),
        ("big_long.a", b"!<arch>\n" + _ar_entry("//", b"abcd"), ArchiveLimits(member_bytes=2), "long-name table exceeds"),
        ("bad_bsd.a", b"!<arch>\n" + _ar_entry("#1/xyz", b"abcd"), ArchiveLimits(), "BSD member name is malformed"),
        ("count_ar.a", b"!<arch>\n" + _ar_entry("a.o", b"x") + _ar_entry("b.o", b"y"), ArchiveLimits(members=1), "member count exceeded"),
        ("trunc_ar.a", b"!<arch>\n" + _ar_entry("a.o", b"", size_text="99"), ArchiveLimits(), "member data is truncated"),
        ("tail_ar.a", b"!<arch>\n" + _ar_entry("a.o", b"xy") + b"trailing", ArchiveLimits(), "ends inside a member header"),
    ):
        p = tmp_path / name
        p.write_bytes(raw_bytes)
        res = inspect_archive(p, limits)
        assert any(expected_gap in gap for gap in res["gaps"]), (name, res["gaps"])


def test_parse_wasm_parses_sections_features_and_rejects_malformed_modules() -> None:
    custom_empty = _wasm_section(0, b"")
    custom_named = _wasm_section(0, _wasm_name("producers") + b"\x00")
    imports_payload = (
        _leb128(5)
        + _wasm_name("env") + _wasm_name("fn") + b"\x00" + _leb128(0)
        + _wasm_name("env") + _wasm_name("tbl") + b"\x01\x70\x01" + _leb128(1) + _leb128(4)
        + _wasm_name("env") + _wasm_name("mem") + b"\x02\x07" + _leb128(1) + _leb128(8)
        + _wasm_name("wasi") + _wasm_name("glob") + b"\x03\x7f\x01"
        + _wasm_name("wasi") + _wasm_name("tag") + b"\x04" + _leb128(0) + _leb128(2)
    )
    tables_payload = _leb128(1) + b"\x6f\x00" + _leb128(2)  # externref != 0x70
    memories_payload = (
        _leb128(2)
        + b"\x07" + _leb128(1) + _leb128(2)  # max + shared + memory64
        + b"\x00" + _leb128(1)
    )
    exports_payload = _leb128(1) + _wasm_name("run") + b"\x00" + _leb128(0)
    module = (
        b"\0asm\x01\0\0\0"
        + custom_empty
        + custom_named
        + _wasm_section(2, imports_payload)
        + _wasm_section(4, tables_payload)
        + _wasm_section(5, memories_payload)
        + _wasm_section(7, exports_payload)
    )
    parsed = parse_wasm(module)
    assert parsed["version"] == 1 and parsed["encoding"] == "module"
    assert parsed["custom_sections"] == ["producers"]
    assert len(parsed["imports"]) == 5
    assert parsed["exports"] == [{"name": "run", "kind": 0, "index": 0}]
    assert parsed["capabilities"] == [
        "env",
        "env::fn",
        "env::mem",
        "env::tbl",
        "wasi",
        "wasi::glob",
        "wasi::tag",
    ]
    assert parsed["features"] == {
        "shared_memory": True,
        "memory64": True,
        "multiple_memories": True,
        "reference_tables": True,
    }

    comp = parse_wasm(b"\0asm\x02\0\0\0")
    assert comp["version"] == 2 and comp["encoding"] == "component-or-unknown"

    bad_cases = [
        (b"nope", "invalid WebAssembly header"),
        (b"\0asm\x01\0\0\0\x01\x80", "truncated WebAssembly LEB128"),
        (b"\0asm\x01\0\0\0\x01\x80\x80\x80\x80\x80\x01", "LEB128 exceeds bound"),
        (b"\0asm\x01\0\0\0\x01\x05\x00", "truncated WebAssembly section"),
        (b"\0asm\x01\0\0\0" + _wasm_section(0, _leb128(5000)), "name exceeds bound or section"),
        (b"\0asm\x01\0\0\0" + _wasm_section(5, _leb128(1) + b"\x01\x01"), "truncated WebAssembly LEB128"),
        (
            b"\0asm\x01\0\0\0" + bytes([5]) + _leb128(2) + b"\x01\x01\x01\x02",
            "truncated WebAssembly LEB128",
        ),
        (b"\0asm\x01\0\0\0" + _wasm_section(2, _leb128(10_001)), "import count exceeds bound"),
        (b"\0asm\x01\0\0\0" + _wasm_section(2, _leb128(1) + _wasm_name("m") + _wasm_name("f")), "truncated WebAssembly import"),
        (b"\0asm\x01\0\0\0" + _wasm_section(2, _leb128(1) + _wasm_name("m") + _wasm_name("f") + b"\x01"), "truncated WebAssembly table import"),
        (b"\0asm\x01\0\0\0" + _wasm_section(2, _leb128(1) + _wasm_name("m") + _wasm_name("f") + b"\x09"), "unknown WebAssembly import kind"),
        (b"\0asm\x01\0\0\0" + _wasm_section(4, _leb128(10_001)), "table count exceeds bound"),
        (b"\0asm\x01\0\0\0" + _wasm_section(4, _leb128(1)), "truncated WebAssembly table"),
        (b"\0asm\x01\0\0\0" + _wasm_section(5, _leb128(10_001)), "memory count exceeds bound"),
        (b"\0asm\x01\0\0\0" + _wasm_section(7, _leb128(10_001)), "export count exceeds bound"),
        (b"\0asm\x01\0\0\0" + _wasm_section(7, _leb128(1) + _wasm_name("e")), "truncated WebAssembly export"),
        (b"\0asm\x01\0\0\0" + (b"\x01\x00" * 10_001), "section count exceeds bound"),
    ]
    for payload, message in bad_cases:
        with pytest.raises(ValueError, match=message):
            parse_wasm(payload)


def test_builtin_observation_covers_all_inspector_capabilities_and_fallbacks(tmp_path: Path) -> None:
    limits = ArchiveLimits()

    # inventory: plain + container with gap
    plain = tmp_path / "plain.bin"
    plain.write_bytes(b"hello")
    obs, gaps = builtin_observation(plain, {"format": "unknown", "container": False}, "inventory", limits)
    assert obs["size_bytes"] == 5 and gaps == []

    bad_zip = tmp_path / "bad.zip"
    with zipfile.ZipFile(bad_zip, "w") as zf:
        zf.writestr("../escape", b"x")
    obs, gaps = builtin_observation(bad_zip, {"format": "zip", "container": True}, "inventory", limits)
    assert "archive" in obs and any("rejected" in g for g in gaps)

    # native: truncated ELF, little/big/unknown ELF, PE/.NET
    short_elf = tmp_path / "short.elf"
    short_elf.write_bytes(b"\x7fELF\x02")
    assert builtin_observation(short_elf, {"format": "elf"}, "native", limits) == (
        {},
        ["ELF header is truncated"],
    )

    elf_le = tmp_path / "le.elf"
    elf_le.write_bytes(b"\x7fELF\x02\x01" + b"\0" * 12 + struct.pack("<H", 62))
    obs, gaps = builtin_observation(elf_le, {"format": "elf"}, "native", limits)
    assert obs["class_bits"] == 64 and obs["endian"] == "little" and obs["machine"] == 62 and gaps

    elf_be = tmp_path / "be.elf"
    elf_be.write_bytes(b"\x7fELF\x01\x02" + b"\0" * 12 + struct.pack(">H", 8))
    obs, _ = builtin_observation(elf_be, {"format": "elf"}, "native", limits)
    assert obs["class_bits"] == 32 and obs["endian"] == "big" and obs["machine"] == 8

    elf_unk = tmp_path / "unk.elf"
    elf_unk.write_bytes(b"\x7fELF\x09\x09" + b"\0" * 14)
    obs, _ = builtin_observation(elf_unk, {"format": "elf"}, "native", limits)
    assert obs["class_bits"] is None and obs["endian"] == "unknown" and obs["machine"] is None

    obs, gaps = builtin_observation(plain, {"format": "dotnet-assembly"}, "native", limits)
    assert obs == {"binary_format": "dotnet-assembly", "managed": True} and gaps

    # jvm: truncated class, valid class, jvm-archive, jvm-resource-archive
    short_cls = tmp_path / "Short.class"
    short_cls.write_bytes(b"\xca\xfe\xba\xbe")
    assert builtin_observation(short_cls, {"format": "jvm-class"}, "jvm", limits) == (
        {},
        ["JVM class header is truncated"],
    )
    ok_cls = tmp_path / "Ok.class"
    ok_cls.write_bytes(b"\xca\xfe\xba\xbe\x00\x01\x00\x3d")
    obs, gaps = builtin_observation(ok_cls, {"format": "jvm-class"}, "jvm", limits)
    assert obs == {"major_version": 61, "minor_version": 1} and gaps

    good_zip = tmp_path / "good.jar"
    with zipfile.ZipFile(good_zip, "w") as zf:
        zf.writestr("a.txt", "ok")
    obs, gaps = builtin_observation(good_zip, {"format": "jvm-archive"}, "jvm", limits)
    assert "archive" in obs and gaps
    obs, gaps = builtin_observation(good_zip, {"format": "jvm-resource-archive"}, "jvm", limits)
    assert obs["class_count"] == 0 and gaps == []

    # wasm: valid + malformed
    wasm_ok = tmp_path / "ok.wasm"
    wasm_ok.write_bytes(b"\0asm\x01\0\0\0")
    obs, gaps = builtin_observation(wasm_ok, {"format": "wasm"}, "wasm", limits)
    assert obs["version"] == 1 and "pinned validator" in gaps[0]
    obs, gaps = builtin_observation(plain, {"format": "wasm"}, "wasm", limits)
    assert obs == {} and "WebAssembly parse failure" in gaps[0]

    # packages: non-container + container; unsupported fallback
    obs, gaps = builtin_observation(plain, {"format": "generated-bundle", "container": False}, "packages", limits)
    assert obs == {"package_format": "generated-bundle"} and gaps
    obs, gaps = builtin_observation(good_zip, {"format": "python-wheel", "container": True}, "packages", limits)
    assert obs["package_format"] == "python-wheel" and "archive" in obs and gaps
    assert builtin_observation(plain, {"format": "unknown"}, "native", limits) == (
        {},
        ["unsupported format for native: unknown"],
    )


def test_packages_observation_and_archive_risks_handle_ar_static_libraries(tmp_path: Path) -> None:
    """Regression for run 2026-11-25-0002: Unix ar static libraries (.a / .rlib) must not fall
    through to tarfile.open in _packaged_archive_risks and emit bogus ReadError gaps."""
    limits = ArchiveLimits()
    long_table = b"adler32.c.o/\ncompress.c.o/\n"
    bsd_member = b"crc32.c.o\x00\x00\x7fELFobj"
    static_lib = tmp_path / "libsmoke_zlib.a"
    static_lib.write_bytes(
        b"!<arch>\n"
        + _ar_entry("/", b"\x00\x00\x00\x00")
        + _ar_entry("//", long_table)
        + _ar_entry("/0", b"\x7fELFadler")
        + _ar_entry("/13", b"\x7fELFcompress")
        + _ar_entry(f"#1/{11}", bsd_member)
        # Duplicate object basenames from distinct source subdirectories are valid in ar static libs.
        + _ar_entry("util.o/", b"\x7fELFutil1")
        + _ar_entry("util.o/", b"\x7fELFutil2")
    )
    cls = classify(static_lib, {"kind": "static-library"})
    assert cls["format"] == "ar-archive" and cls["container"] is True
    obs, gaps = builtin_observation(static_lib, cls, "packages", limits)
    assert obs["package_format"] == "ar-archive"
    assert obs["archive"]["safe"] is True and obs["archive"]["gaps"] == []
    assert obs["security_risks"] == []
    assert gaps == ["SBOM/dependency vulnerability matching requires available pinned Syft and vulnerability data"]

    # Inline config member inside a regular !<arch> archive is still scanned for packaged secrets,
    # and duplicate config member paths still fail closed.
    secret_cfg = b'JWT_SECRET = "super-secret-production-signing-key-987654"\n'
    ar_with_cfg = tmp_path / "embedded_cfg.a"
    ar_with_cfg.write_bytes(b"!<arch>\n" + _ar_entry("app.env/", secret_cfg))
    cfg_obs, cfg_gaps = builtin_observation(ar_with_cfg, cls, "packages", limits)
    assert any(item["category"] == "packaged_secret" for item in cfg_obs["security_risks"])
    assert not any("incomplete" in g for g in cfg_gaps)

    dup_cfg = tmp_path / "dup_cfg.a"
    dup_cfg.write_bytes(
        b"!<arch>\n" + _ar_entry("app.env/", b"A=1\n") + _ar_entry("app.env/", b"A=2\n")
    )
    risks, risk_gaps = _packaged_archive_risks(dup_cfg, limits)
    assert risks == [] and any("duplicate packaged member path" in g for g in risk_gaps)

    # Thin !<thin> archives never dereference external files: object members succeed cleanly and
    # external config-named members report an explicit omission gap without reading host paths.
    ext_secret = tmp_path / "secret.env"
    ext_secret.write_bytes(secret_cfg)
    thin_obj = tmp_path / "libthin.a"
    thin_obj.write_bytes(b"!<thin>\n" + _ar_entry("adler32.o/", b"", size_text="128"))
    thin_obs, thin_gaps = builtin_observation(thin_obj, classify(thin_obj, {"kind": "static-library"}), "packages", limits)
    assert thin_obs["security_risks"] == []
    assert thin_gaps == [
        "SBOM/dependency vulnerability matching requires available pinned Syft and vulnerability data"
    ]

    thin_cfg = tmp_path / "libthin_cfg.a"
    thin_cfg.write_bytes(
        b"!<thin>\n" + _ar_entry("secret.env/", b"", size_text=str(len(secret_cfg)))
    )
    thin_risks, thin_risk_gaps = _packaged_archive_risks(thin_cfg, limits)
    assert thin_risks == []
    assert thin_risk_gaps == [
        "packaged configuration external thin-archive member not inspected: secret.env"
    ]


def _v7_tar_bytes(member_name: str, payload: bytes) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.USTAR_FORMAT) as tf:
        info = tarfile.TarInfo(member_name)
        info.size = len(payload)
        tf.addfile(info, io.BytesIO(payload))
    raw = bytearray(buf.getvalue())
    # Strip POSIX ustar magic/version/uname/gname to construct a genuine V7 tar header block.
    raw[257:329] = b"\0" * (329 - 257)
    raw[148:156] = b" " * 8
    checksum = sum(raw[:512])
    raw[148:156] = f"{checksum:06o}\0 ".encode("ascii")
    assert raw[257:263] == b"\0" * 6
    return bytes(raw)


def _valid_bmp_bytes() -> bytes:
    return (
        b"BM"
        + struct.pack("<III", 70, 0, 54)
        + struct.pack("<IiiHHIIIIII", 40, 1, 1, 1, 24, 0, 16, 0, 0, 0, 0)
        + b"\0" * 16
    )


def _valid_non_pie_elf64() -> bytes:
    # 64-bit little-endian ET_EXEC (2) ELF with 0 program headers (complete bounded header).
    return struct.pack(
        "<4sBBBB8xHHIQQQIHHHHHH",
        b"\x7fELF",
        2,  # ELFCLASS64
        1,  # ELFDATA2LSB
        1,  # EV_CURRENT
        0,
        2,  # ET_EXEC -> triggers CHECK_PIE
        62,  # EM_X86_64
        1,  # EV_CURRENT
        0x401000,
        0,
        0,
        0,
        64,
        56,
        0,
        64,
        0,
        0,
    )


def test_compressed_tar_archives_preserve_container_classification_and_member_listing(
    tmp_path: Path,
) -> None:
    limits = ArchiveLimits()
    for ext, mode, expected_comp in (
        ("tar.gz", "w:gz", "gzip"),
        ("tar.bz2", "w:bz2", "bzip2"),
        ("tar.xz", "w:xz", "xz"),
    ):
        archive_path = tmp_path / f"pkg.{ext}"
        with tarfile.open(archive_path, mode) as tf:
            info = tarfile.TarInfo("pkg/hello.txt")
            info.size = 5
            tf.addfile(info, io.BytesIO(b"hello"))
        cls = classify(archive_path, {}, name=archive_path.name)
        assert cls["format"] == "compressed-archive"
        assert cls["family"] == "archive"
        assert cls["container"] is True
        assert cls["compression"] == expected_comp
        inspected = inspect_archive(archive_path, limits)
        assert inspected["safe"] is True and inspected["gaps"] == []
        assert [m["path"] for m in inspected["members"]] == ["pkg/hello.txt"]

    # V7 tarball (no ustar magic at offset 257) compressed with gzip still classifies as archive.
    v7_tgz = tmp_path / "legacy-v7.tgz"
    v7_tgz.write_bytes(gzip.compress(_v7_tar_bytes("v7/readme.txt", b"v7-tar")))
    v7_cls = classify(v7_tgz, {}, name=v7_tgz.name)
    assert v7_cls["format"] == "compressed-archive" and v7_cls["container"] is True
    v7_inspected = inspect_archive(v7_tgz, limits)
    assert v7_inspected["safe"] is True and [m["path"] for m in v7_inspected["members"]] == ["v7/readme.txt"]

    # PAX extended header longer than the 4096-byte probe still classifies as compressed-archive.
    pax_tgz = tmp_path / "long-pax.tar.gz"
    long_dir = "/".join(["segment_" + ("a" * 80) for _ in range(60)])
    long_member = f"{long_dir}/leaf.txt"
    with tarfile.open(pax_tgz, "w:gz", format=tarfile.PAX_FORMAT) as tf:
        info = tarfile.TarInfo(long_member)
        info.size = 4
        tf.addfile(info, io.BytesIO(b"data"))
    pax_cls = classify(pax_tgz, {}, name=pax_tgz.name)
    assert pax_cls["format"] == "compressed-archive" and pax_cls["container"] is True
    pax_inspected = inspect_archive(pax_tgz, limits)
    assert pax_inspected["safe"] is True and [m["path"] for m in pax_inspected["members"]] == [long_member]

    # Empty tarballs (two 512-byte NUL EOF blocks) keep compressed-archive classification.
    empty_tbz = tmp_path / "empty.tar.bz2"
    with tarfile.open(empty_tbz, "w:bz2"):
        pass
    empty_cls = classify(empty_tbz, {}, name=empty_tbz.name)
    assert empty_cls["format"] == "compressed-archive" and empty_cls["container"] is True
    assert inspect_archive(empty_tbz, limits) == {
        "members": [],
        "member_count": 0,
        "expanded_bytes": 0,
        "gaps": [],
        "safe": True,
    }

    # Declared package overrides on valid compressed tarballs still keep container=True.
    sdist_cls = classify(v7_tgz, {"kind": "sdist"}, name="pkg-1.0.tar.gz")
    assert sdist_cls["format"] == "python-package" and sdist_cls["container"] is True
    node_cls = classify(
        v7_tgz, {"kind": "package-archive", "producer": {"family": "node"}}, name="pkg-1.0.tgz"
    )
    assert node_cls["format"] == "node-package" and node_cls["container"] is True


def test_corrupt_compressed_streams_preserve_corrupt_archive_reporting(tmp_path: Path) -> None:
    limits = ArchiveLimits()
    for filename, payload, expected_comp in (
        ("bad.gz", b"\x1f\x8b\x08\x00not-deflate-stream", "gzip"),
        ("bad.bz2", b"BZh9not-bzip2-blocks", "bzip2"),
        ("bad.xz", b"\xfd7zXZ\x00not-lzma2-stream", "xz"),
    ):
        corrupt_path = tmp_path / filename
        corrupt_path.write_bytes(payload)
        cls = classify(corrupt_path, {}, name=filename)
        assert cls["format"] == "compressed-archive"
        assert cls["container"] is True
        assert cls["corrupt"] is True
        assert cls["compression"] == expected_comp
        inv_obs, inv_gaps = builtin_observation(corrupt_path, cls, "inventory", limits)
        assert inv_obs["archive"]["safe"] is False
        assert any(g.startswith("corrupt or unsupported archive:") for g in inv_gaps)
        pkg_obs, pkg_gaps = builtin_observation(corrupt_path, cls, "packages", limits)
        assert pkg_obs["archive"]["safe"] is False
        assert any(g.startswith("corrupt or unsupported archive:") for g in pkg_gaps)

    # Mid-stream corruption after a valid >4096-byte tar prefix still reports an honest archive gap
    # (including lzma.LZMAError / EOFError) instead of raising an unhandled exception.
    tar_buf = io.BytesIO()
    with tarfile.open(fileobj=tar_buf, mode="w") as tf:
        first = tarfile.TarInfo("first.cfg")
        body = (b"key=value\n" * 800) + bytes(range(256)) * 20
        first.size = len(body)
        tf.addfile(first, io.BytesIO(body))
        second = tarfile.TarInfo("second.cfg")
        second.size = 4
        tf.addfile(second, io.BytesIO(b"tail"))
    valid_xz = lzma.compress(tar_buf.getvalue(), preset=0)
    mid_corrupt_xz = tmp_path / "truncated.tar.xz"
    mid_corrupt_xz.write_bytes(valid_xz[: len(valid_xz) // 2])
    mid_cls = classify(mid_corrupt_xz, {}, name=mid_corrupt_xz.name)
    assert mid_cls["format"] == "compressed-archive" and mid_cls["container"] is True
    mid_inv = inspect_archive(mid_corrupt_xz, limits)
    assert mid_inv["safe"] is False
    assert any(g.startswith("corrupt or unsupported archive:") for g in mid_inv["gaps"])
    risks, risk_gaps = _packaged_archive_risks(mid_corrupt_xz, limits)
    assert risks == [] and any("packaged configuration inspection incomplete:" in g for g in risk_gaps)


def test_single_file_compressed_streams_and_freeciv_bz2_assets_emit_zero_readerror_gaps(
    tmp_path: Path,
) -> None:
    """Regression for FreeCiv run 2026-12-02-0003: single-file .bz2/.gz/.xz assets (sky.bmp.bz2,
    *.ac.bz2, single-stream data/binaries) must classify with container=False and emit zero
    'corrupt or unsupported archive: ReadError' gaps in job_artifact_security_analysis."""
    from appsec_review.jobs.job_artifact_security_analysis import (
        build_job,
        load_accepted_artifact_security_analysis,
    )
    from appsec_review.runtime import GraphRunner
    from appsec_review.storage import file_sha256
    from tests.artifact_input_support import recorded_job
    from tests.unit.job_artifact_security_analysis import support as asa_tests

    ac3d_payload = b'AC3Db\nMATERIAL "" rgb 1 1 1  amb 0.2 0.2 0.2\nOBJECT world\nkids 0\n'
    bmp_payload = _valid_bmp_bytes()

    sky_bmp_bz2 = tmp_path / "sky.bmp.bz2"
    sky_bmp_bz2.write_bytes(bz2.compress(bmp_payload))
    bmp_cls = classify(sky_bmp_bz2, {"kind": "target-binary"}, name="sky.bmp.bz2")
    assert bmp_cls["format"] == "image-bmp"
    assert bmp_cls["family"] == "media-asset"
    assert bmp_cls["asset_category"] == "image"
    assert bmp_cls["compression"] == "bzip2"
    assert bmp_cls["container"] is False

    adn_ac_bz2 = tmp_path / "adn.ac.bz2"
    adn_ac_bz2.write_bytes(bz2.compress(ac3d_payload))
    ac_cls = classify(adn_ac_bz2, {"kind": "target-binary"}, name="adn.ac.bz2")
    assert ac_cls["format"] == "model-ac3d"
    assert ac_cls["family"] == "media-asset"
    assert ac_cls["asset_category"] == "model"
    assert ac_cls["compression"] == "bzip2"
    assert ac_cls["container"] is False

    svgz = tmp_path / "icon.svgz"
    svgz.write_bytes(gzip.compress(b"<svg xmlns='http://www.w3.org/2000/svg'/>"))
    svg_cls = classify(svgz, {}, name="icon.svgz")
    assert svg_cls["format"] == "image-svg" and svg_cls["family"] == "media-asset"
    assert svg_cls["container"] is False and svg_cls["compression"] == "gzip"

    # Zero-filled single-file .bz2 stream is NOT mistaken for an empty 1024-NUL tar archive.
    zeros_bz2 = tmp_path / "zeros.bin.bz2"
    zeros_bz2.write_bytes(bz2.compress(b"\0" * 2048))
    zeros_cls = classify(zeros_bz2, {"kind": "target-binary"}, name="zeros.bin.bz2")
    assert zeros_cls["format"] == "compressed-data"
    assert zeros_cls["family"] == "compressed"
    assert zeros_cls["container"] is False

    tar_bz2_bytes = io.BytesIO()
    with tarfile.open(fileobj=tar_bz2_bytes, mode="w:bz2") as tf:
        info = tarfile.TarInfo("sub/item.txt")
        info.size = 3
        tf.addfile(info, io.BytesIO(b"abc"))

    def make_artifacts(run_root: Path) -> list[dict]:
        specs = [
            ("sky.bmp.bz2", bz2.compress(bmp_payload), "target-binary"),
            ("adn.ac.bz2", bz2.compress(ac3d_payload), "target-binary"),
            ("notes.txt.gz", gzip.compress(b"plain compressed text\n"), "target-binary"),
            ("module.ko.xz", lzma.compress(_valid_non_pie_elf64()), "shared-library"),
            ("bundle.tar.bz2", tar_bz2_bytes.getvalue(), "package-archive"),
            ("corrupt.bz2", b"BZh9corrupt-stream-payload", "package-archive"),
        ]
        rows = []
        for idx, (fname, data, kind) in enumerate(specs):
            p = run_root / "jobs" / "job_language_build" / "build-unit-fixture" / "attempt_0001" / "out" / "build_workspaces" / "mixed" / fname
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(data)
            rows.append(
                {
                    "path": p.relative_to(run_root).as_posix(),
                    "workspace_path": f"data/graphics/tech/3d/{fname}",
                    "sha256": file_sha256(p),
                    "size_bytes": p.stat().st_size,
                    "kind": kind,
                    "build_unit_id": "build-unit-fixture",
                    "mapping": "exact-workspace-path",
                    "mapping_confidence": 1.0,
                }
            )
        return rows

    job_dir = tmp_path / "job_run"
    job_dir.mkdir()
    config, run_id, run_root, target, fingerprint, _ = asa_tests._fixture(
        job_dir, artifacts_factory=make_artifacts, seed_accepted=True
    )
    scanner_calls: list[tuple[str, str]] = []

    def fake_scanner(capability, path, artifact, timeout, limit):
        scanner_calls.append((capability, Path(artifact["workspace_path"]).name))
        return {
            "stdout": b"",
            "stderr": b"",
            "exit_code": 0,
            "payload": b"[]" if capability == "cve_bin_tool" else b"{}",
            "tool_identity": {"scanner": capability, "image": "fixture", "rules": "fixture"},
        }

    from appsec_review.storage.shared import SharedArtifacts, publication_scope_for_owner
    from .test_job_graph import _unit_context

    job = build_job(scanner_runner=fake_scanner)
    outputs: dict[str, dict] = {}
    for unit in job.units:
        ctx, _ = _unit_context(
            run_root,
            unit_id=unit.unit_id,
            source_fingerprint=fingerprint,
            outputs=outputs,
        )
        with publication_scope_for_owner(SharedArtifacts.for_job(ctx.job)):
            outputs[unit.unit_id] = dict(unit.handler(ctx))
    asa_tests._stage_completed_instance(
        run_root,
        "job_artifact_security_analysis",
        run_root / "jobs/job_artifact_security_analysis/default/attempt_0001",
        artifact_ref=outputs["acceptance.publish_handoff"]["artifact"],
        manifest_ref=outputs["acceptance.publish_handoff"]["index_manifest"],
        gaps=outputs["acceptance.publish_handoff"]["gaps"],
        fingerprint=fingerprint,
    )

    accepted = load_accepted_artifact_security_analysis(run_root)
    # Media .bz2 assets never invoke external catalogers/scanners.
    scanned_names = {fname for _, fname in scanner_calls}
    assert "sky.bmp.bz2" not in scanned_names
    assert "adn.ac.bz2" not in scanned_names
    # External binary-only scanners (blint, cve_bin_tool, spotbugs) are not invoked on compressed streams.
    for cap, fname in scanner_calls:
        assert cap not in {"blint", "cve_bin_tool", "spotbugs"}, (cap, fname)

    all_gaps = accepted["gaps"]
    # Only corrupt.bz2 (1 in inventory + 1 in packages, both keyed to corrupt.bz2's artifact_id)
    # produces a corrupt-archive gap; none of sky.bmp.bz2, adn.ac.bz2, notes.txt.gz, module.ko.xz,
    # or bundle.tar.bz2 emit any gap at all.
    inv_corrupt_gaps = [g for g in accepted["capabilities"]["inventory"]["gaps"] if "corrupt or unsupported archive:" in g]
    pkg_corrupt_gaps = [g for g in accepted["capabilities"]["packages"]["gaps"] if "corrupt or unsupported archive:" in g]
    assert len(inv_corrupt_gaps) == 1
    assert len(pkg_corrupt_gaps) == 1
    corrupt_artifact_prefix = inv_corrupt_gaps[0].split(":", 1)[0]
    assert pkg_corrupt_gaps[0].startswith(f"{corrupt_artifact_prefix}: corrupt or unsupported archive:")
    assert {g for g in all_gaps if "corrupt or unsupported archive:" in g or "ReadError" in g} == {
        inv_corrupt_gaps[0],
        inv_corrupt_gaps[0].split(": ", 1)[1],
    }

    # Verify corrupt_artifact_prefix belongs strictly to corrupt.bz2, and check every persisted
    # inventory shard classification on disk.
    import json as _json

    shard_by_name = {}
    for shard_file in (run_root / "jobs/job_artifact_security_analysis/default/attempt_0001/out/artifact_security_results/inventory").glob("*/result.json"):
        doc = _json.loads(shard_file.read_text(encoding="utf-8"))
        fname = Path(doc["artifact"]["workspace_path"]).name
        shard_by_name[fname] = doc
    assert shard_by_name["corrupt.bz2"]["artifact_id"] == corrupt_artifact_prefix
    assert shard_by_name["sky.bmp.bz2"]["classification"]["format"] == "image-bmp"
    assert shard_by_name["sky.bmp.bz2"]["classification"]["container"] is False
    assert shard_by_name["sky.bmp.bz2"]["gaps"] == []
    assert shard_by_name["adn.ac.bz2"]["classification"]["format"] == "model-ac3d"
    assert shard_by_name["adn.ac.bz2"]["classification"]["container"] is False
    assert shard_by_name["adn.ac.bz2"]["gaps"] == []
    assert shard_by_name["notes.txt.gz"]["classification"]["format"] == "compressed-data"
    assert shard_by_name["notes.txt.gz"]["classification"]["container"] is False
    assert shard_by_name["notes.txt.gz"]["gaps"] == []
    assert shard_by_name["module.ko.xz"]["classification"]["format"] == "compressed-elf"
    assert shard_by_name["module.ko.xz"]["classification"]["container"] is False
    assert shard_by_name["module.ko.xz"]["gaps"] == []
    assert shard_by_name["bundle.tar.bz2"]["classification"]["format"] == "compressed-archive"
    assert shard_by_name["bundle.tar.bz2"]["classification"]["container"] is True
    assert shard_by_name["bundle.tar.bz2"]["gaps"] == []

    # All 6 artifacts are inventoried; only the 2 container archives (bundle.tar.bz2 + corrupt.bz2)
    # enter builtin packages inspection, and module.ko.xz produces the builtin CHECK_PIE finding.
    assert accepted["capabilities"]["inventory"]["observation_count"] == 6
    assert accepted["capabilities"]["packages"]["observation_count"] == 2
    assert accepted["capabilities"]["native"]["observation_count"] == 1
    assert accepted["finding_count"] >= 1


def test_compressed_executable_and_bytecode_streams_classify_and_observe_cleanly(
    tmp_path: Path,
) -> None:
    limits = ArchiveLimits()

    # Compressed ELF (even disguised with a .png.gz media suffix) classifies as compressed-elf.
    disguised_elf = tmp_path / "evil.png.gz"
    disguised_elf.write_bytes(gzip.compress(_valid_non_pie_elf64()))
    elf_cls = classify(disguised_elf, {"kind": "resource"}, name="evil.png.gz")
    assert elf_cls["format"] == "compressed-elf"
    assert elf_cls["compressed_format"] == "elf"
    assert elf_cls["family"] == "native"
    assert elf_cls["container"] is False
    elf_obs, elf_gaps = builtin_observation(disguised_elf, elf_cls, "native", limits)
    assert elf_obs["binary_format"] == "ELF" and elf_obs["class_bits"] == 64
    assert any(r["check_id"] == "CHECK_PIE" for r in elf_obs["security_risks"])
    assert any("pinned scanner" in g for g in elf_gaps)

    # Compressed PE, .NET assembly, COFF, thin Mach-O, universal Mach-O.
    pe_gz = tmp_path / "tool.exe.gz"
    pe_gz.write_bytes(gzip.compress(b"MZ" + b"\0" * 64))
    pe_cls = classify(pe_gz, {}, name="tool.exe.gz")
    assert pe_cls["format"] == "compressed-pe" and pe_cls["family"] == "native" and not pe_cls["container"]
    pe_obs, _ = builtin_observation(pe_gz, pe_cls, "native", limits)
    assert pe_obs == {"binary_format": "pe", "managed": False}

    dotnet_xz = tmp_path / "App.dll.xz"
    dotnet_xz.write_bytes(lzma.compress(b"MZ" + b"\0" * 32 + b"BSJB" + b"\0" * 32))
    dn_cls = classify(dotnet_xz, {}, name="App.dll.xz")
    assert dn_cls["format"] == "compressed-dotnet-assembly" and dn_cls["family"] == "dotnet"
    dn_obs, _ = builtin_observation(dotnet_xz, dn_cls, "native", limits)
    assert dn_obs == {"binary_format": "dotnet-assembly", "managed": True}

    coff_bz2 = tmp_path / "unit.obj.bz2"
    coff_bz2.write_bytes(bz2.compress(b"d\x86" + b"\0" * 38))
    coff_cls = classify(coff_bz2, {}, name="unit.obj.bz2")
    assert coff_cls["format"] == "compressed-coff" and coff_cls["family"] == "native"

    macho_gz = tmp_path / "libx.dylib.gz"
    macho_gz.write_bytes(gzip.compress(struct.pack("<IIIIIIII", 0xFEEDFACF, 0x01000007, 3, 6, 0, 0, 0, 0)))
    macho_cls = classify(macho_gz, {}, name="libx.dylib.gz")
    assert macho_cls["format"] == "compressed-macho" and macho_cls["family"] == "native"
    macho_obs, _ = builtin_observation(macho_gz, macho_cls, "native", limits)
    assert macho_obs == {"binary_format": "macho", "universal": False}

    fat_payload = (
        b"\xca\xfe\xba\xbe"
        + struct.pack(">I", 1)
        + struct.pack(">IIIII", 0x01000007, 3, 32, 32, 3)
        + b"\0" * 4
        + struct.pack("<IIIIIIII", 0xFEEDFACF, 0x01000007, 3, 2, 0, 0, 0, 0)
    )
    fat_bz2 = tmp_path / "universal.bin.bz2"
    fat_bz2.write_bytes(bz2.compress(fat_payload))
    fat_cls = classify(fat_bz2, {}, name="universal.bin.bz2")
    assert fat_cls["format"] == "compressed-macho" and fat_cls["universal"] is True
    fat_obs, _ = builtin_observation(fat_bz2, fat_cls, "native", limits)
    assert fat_obs == {"binary_format": "macho", "universal": True}

    # Compressed JVM class, Wasm module, mid-stream truncated Wasm, PHP phar, and Python bytecode.
    cls_gz = tmp_path / "Minimal.class.gz"
    cls_gz.write_bytes(gzip.compress(_minimal_jvm_class()))
    jvm_cls = classify(cls_gz, {}, name="Minimal.class.gz")
    assert jvm_cls["format"] == "compressed-jvm-class" and jvm_cls["family"] == "jvm"
    jvm_obs, _ = builtin_observation(cls_gz, jvm_cls, "jvm", limits)
    assert jvm_obs == {"major_version": 65, "minor_version": 0}

    wasm_gz = tmp_path / "mod.wasm.gz"
    wasm_gz.write_bytes(gzip.compress(b"\0asm\x01\0\0\0"))
    wasm_cls = classify(wasm_gz, {}, name="mod.wasm.gz")
    assert wasm_cls["format"] == "compressed-wasm" and wasm_cls["family"] == "wasm"
    wasm_obs, _ = builtin_observation(wasm_gz, wasm_cls, "wasm", limits)
    assert wasm_obs["version"] == 1

    # Mid-stream truncated .wasm.xz after >4096 valid prefix reports corrupt compressed stream gap cleanly.
    big_custom = _wasm_section(0, _wasm_name("pad") + bytes((i % 251 for i in range(8192))))
    full_wasm_xz = lzma.compress(b"\0asm\x01\0\0\0" + big_custom, preset=0)
    trunc_wasm_xz = tmp_path / "trunc.wasm.xz"
    trunc_wasm_xz.write_bytes(full_wasm_xz[:-24])
    trunc_cls = classify(trunc_wasm_xz, {}, name="trunc.wasm.xz")
    assert trunc_cls["format"] == "compressed-wasm"
    trunc_obs, trunc_gaps = builtin_observation(trunc_wasm_xz, trunc_cls, "wasm", limits)
    assert trunc_obs == {} and any(g.startswith("corrupt compressed stream:") for g in trunc_gaps)

    phar_gz = tmp_path / "app.phar.gz"
    phar_gz.write_bytes(gzip.compress(b"<?php __HALT_COMPILER(); ?>GBMB"))
    phar_cls = classify(phar_gz, {}, name="app.phar.gz")
    assert phar_cls["format"] == "compressed-php-phar" and phar_cls["container"] is False

    pyc_gz = tmp_path / "mod.pyc.gz"
    pyc_gz.write_bytes(gzip.compress(b"P" * 24))
    pyc_cls = classify(pyc_gz, {"kind": "pyc"}, name="mod.pyc.gz")
    assert pyc_cls["format"] == "compressed-python-bytecode" and pyc_cls["container"] is False
