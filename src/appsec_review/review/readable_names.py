"""Tell a name a person wrote (a folder, a file, a code symbol) from a random string.

The secret redactor hides any long token that mixes letters and digits, which is also what
``src/platform/win32/net_socket.cpp`` and ``Foo2BarHandlerForWin32`` look like. This module supplies the
missing distinction: a name is made of words, a secret is not. It knows nothing about the target, so the
answer is the same in every caller, and it is one-sided: text that cannot be told apart is not a name.
"""
from __future__ import annotations

from pathlib import PurePosixPath
import re

from appsec_review.media_assets import ASSET_FORMATS_BY_FORMAT
from appsec_review.tool_inputs import (
    CHECKOV_CONFIG_SUFFIXES,
    CLANG_COMPILE_UNITS,
    JVM_BYTECODE,
    NATIVE_BINARIES,
    SOURCE_SUFFIXES,
)

# Suffixes a source tree holds that no analysis tool declares as its input.
_OTHER_TREE_SUFFIXES = frozenset({
    ".adoc", ".aidl", ".asm", ".ash", ".asmdef", ".asset", ".awk", ".bash", ".bat", ".bazel", ".bzl", ".cfg",
    ".cer", ".cginc", ".cjs", ".cmake", ".cmd", ".comp", ".compute", ".conf", ".config", ".cs", ".cshtml", ".csproj", ".css",
    ".csv", ".crt", ".cu", ".cuh", ".dart", ".def", ".diff", ".dsp", ".dsw", ".dtd", ".editorconfig", ".el", ".entitlements",
    ".erl", ".ex", ".exs", ".filters", ".frag", ".fs", ".fsproj", ".fx", ".geom", ".gitignore", ".glsl", ".gn", ".gni",
    ".gradle", ".groovy", ".gz", ".hlsl", ".hlsli", ".hs", ".htm", ".html", ".idl", ".in", ".inc", ".ini", ".inl", ".ipp",
    ".jinja", ".jinja2", ".json5", ".jsonc", ".jsonl", ".key", ".kts", ".less", ".lib", ".lock", ".log", ".lua", ".m4", ".mak",
    ".make", ".markdown", ".md", ".meta", ".metal", ".mjs", ".mk", ".ml", ".mm", ".mod", ".mustache", ".natvis",
    ".ninja", ".nuspec", ".obj", ".pas", ".patch", ".pdb", ".pem", ".pl", ".plist", ".pm", ".prefab", ".pri", ".pro",
    ".properties", ".props", ".proto", ".ps1", ".psd1", ".psm1", ".pyi", ".pyx", ".ql", ".qll", ".qls", ".r", ".rc", ".resx",
    ".rst", ".s", ".sass", ".scala", ".scss", ".shader", ".sln", ".slnx", ".sql", ".storyboard", ".sum", ".svelte",
    ".tar", ".targets", ".tcl", ".tgz", ".tmpl", ".toml", ".tpp", ".tpl", ".txt", ".uasset", ".ui", ".umap", ".unity", ".uplugin",
    ".uproject", ".user", ".usf", ".ush", ".vb", ".vbproj", ".vcproj", ".vcxproj", ".vert", ".vim", ".vue", ".wasm", ".wat", ".work",
    ".xaml", ".xcconfig", ".xib", ".xml", ".xsd", ".xsl", ".zig", ".zip",
})
KNOWN_FILE_SUFFIXES = frozenset({
    *SOURCE_SUFFIXES, *CLANG_COMPILE_UNITS, *CHECKOV_CONFIG_SUFFIXES, *JVM_BYTECODE, *NATIVE_BINARIES,
    *(suffix for media in ASSET_FORMATS_BY_FORMAT.values() for suffix in media.suffixes), *_OTHER_TREE_SUFFIXES,
})

# Letter pairs inside the words of ordinary identifiers and file names. The common pairs make up about three
# quarters of the pairs in such words but one in six of the pairs in random letters; about one pair in fifty in a
# word is in neither table, against almost half in random letters.
_COMMON_PAIRS = {
    "a": "bcdgilmnprst", "b": "l", "c": "aehklot", "d": "aei", "e": "acdlmnprstx", "f": "i", "g": "e", "h": "aeo",
    "i": "acdefglmnostv", "k": "e", "l": "aeiloy", "m": "aeiop", "n": "acdegiost", "o": "cdlmnprstuw", "p": "aelort",
    "r": "aeiost", "s": "acehipstu", "t": "aehiors", "u": "lnrst", "v": "ei",
}
_OTHER_WORD_PAIRS = {
    "a": "fkuvwxy", "b": "aceijorstuy", "c": "cdimprsuvy", "d": "bcdfgjlmoprsuvy",
    "e": "befghioquvwy", "f": "adeflorstuy", "g": "aghilmnoprstu", "h": "imrstuy", "i": "biprxz", "j": "aeosu",
    "k": "adinostu", "l": "cdfkmnpstuv", "m": "bcdlmstu", "n": "bfhklmnpruvy", "o": "abefgijkovx", "p": "cdghikmpsuy",
    "q": "u", "r": "bcdfgklmnpruvwy", "s": "bdfgklmnorvwy", "t": "cdflmnptuwy", "u": "abcdefgimop", "v": "aco",
    "w": "aehinors", "x": "aceipt", "y": "aceilmnopst", "z": "aei",
}
# Abbreviations of the trade that no letter statistics can tell from noise.
_ABBREVIATIONS = frozenset({
    "amd", "api", "ascii", "asm", "avx", "bmp", "bsd", "cfg", "cmake", "cpp", "crc", "css", "ctx", "cuda", "cxx", "dhcp",
    "dll", "dns", "dtls", "dx", "ffmpeg", "ftp", "gcc", "gdb", "gl", "glsl", "gnu", "gpu", "grpc", "gtk", "hlsl", "html",
    "http", "https", "hw", "icu", "ipc", "jdk", "jpeg", "jpg", "json", "jvm", "jwt", "kvm", "ldap", "llvm", "lz", "lzma",
    "mfc", "mgr", "mp", "msbuild", "msg", "msvc", "mvc", "mysql", "ndk", "npm", "objc", "pcm", "pgsql", "pkg", "png",
    "pnpm", "posix", "ppc", "qt", "rgb", "rgba", "rtp", "rtsp", "sdk", "sdl", "simd", "sln", "smb", "smtp", "sql",
    "sqlite", "srgb", "sse", "ssh", "ssl", "std", "svg", "tcp", "tls", "udp", "utf", "vcproj", "vcxproj", "vk", "vpn",
    "vuln", "wmv", "xml", "xss", "yaml", "yml", "zlib",
})
# Tenths of a natural-log likelihood ratio, words against random letters and digits. A break is a change of case or
# between letters and digits inside one part; it says less when a word of three or more letters follows.
# Text without a digit is rarely a generated secret, and the token rules never hide it on its own.
_COMMON, _OTHER, _UNUSUAL, _BREAK, _WORD_BREAK, _NO_DIGIT = 15, -3, -25, -10, -5, 40

_PART = re.compile(r"[A-Za-z0-9]+")
_CHUNK = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|[0-9]+")
_HEX_PART = re.compile(r"(?=[0-9]*[A-Fa-f])(?=[A-Fa-f]*[0-9])(?:[0-9a-f]{8,}|[0-9A-F]{8,})")
_HEX_RUN = re.compile(r"[0-9a-fA-F]{16,}")
_SYMBOL = re.compile(r"[A-Za-z_~][A-Za-z0-9_]*(?:\.[A-Za-z_~][A-Za-z0-9_]*)*")
_FILE_STEM = re.compile(r"[A-Za-z0-9._~-]+")
# Numbers that name a size, a width or a version; any other run of three digits is not taken as part of a symbol.
_SIZE_NUMBERS = frozenset({"128", "160", "192", "224", "256", "320", "384", "512", "1024", "2048", "4096", "8192"})
_TOO_SHORT_TO_JUDGE = 8
# Four changes of case or kind within so few characters: a piece of Base64, not ``x64`` or ``IPv4``.
_CONSTANT_CHANGE = -40
_LONG_NAME = 16

# Numbered names of the trade: platforms, processors, toolsets, algorithms, formats, standards and versions. They are
# public vocabulary, not names of a target. Their digits are what makes a file name look random.
_TECHNOLOGY = (
    r"v[0-9]{1,3}(?:\.[0-9]{1,3}){1,3}|v(?:8|9|1[0-4])[0-9]|vc(?:6|7|8|9|1[0-7])|vs20[0-9]{2}"
    r"|win(?:16|32|64)|wow64|x86_64|x(?:86|64)|amd64|arm(?:32|64|v[678])|aarch64|i[3-6]86|mips(?:32|64)"
    r"|sse[234]|avx(?:2|512)|u?int(?:8|16|32|64|128)|(?:float|fp|f|half)(?:16|32|64)"
    r"|(?:d3d|dx|direct3d|directx)(?:9|1[0-2])x?|xaudio2|gles[23]|opengl[1-4]|sm[4-6]|bc[1-7]h?"
    r"|ps[2-5]|xb1|xbox(?:360|one)?"
    r"|aes(?:128|192|256)?|des3|rc[245]|chacha20|poly1305|gcm|cbc|ctr|psk"
    r"|sha(?:1|2|3|224|256|384|512)|md[245]|blake[23][bs]?|murmur[23]|adler32|crc(?:8|16|32|64)"
    r"|hmac|hkdf|hmacsha(?:1|256|384|512)|argon2(?:id|i|d)?|pbkdf2|(?:rs|hs|es|ps)(?:256|384|512)"
    r"|rsa(?:1024|2048|3072|4096)|ecdsa|ecdh|ed25519|x25519|curve25519|secp(?:224|256|384|521)[rk]1|p(?:256|384|521)"
    r"|pkcs(?:1|5|7|8|1[0-2])|x509|oauth2|tls1[0-3]|http[123]|ipv[46]|(?:rfc|iso|iec|fips|cwe|cve)[0-9]{1,5}"
    r"|base(?:16|32|58|64)|utf(?:8|16|32)|lz4|bzip2|gzip|zip64|mp[34]|h26[2-6]|av1|vp[89]"
)
# In a name the token starts a word: after a separator, or with a capital letter as in ``SocketWin32``.
_TECHNOLOGY_WORD = re.compile(
    rf"(?:(?<![A-Za-z0-9])|(?=[A-Z]))(?i:{_TECHNOLOGY})(?![a-z0-9])"
)


def split_known_suffix(name: str) -> tuple[str, str]:
    """``name`` as (stem, suffix); the suffix is empty when a source tree does not normally hold such a file."""
    suffix = PurePosixPath(name).suffix
    if suffix.lower() in KNOWN_FILE_SUFFIXES and len(suffix) < len(name):
        return name[:-len(suffix)], suffix
    return name, ""


def _letter_score(chunk: str) -> tuple[int, int]:
    """Score of the letter pairs of one chunk, and how many of the pairs are unusual."""
    letters = "" if chunk.isdigit() else chunk.lower()
    if letters in _ABBREVIATIONS:
        return _COMMON * (len(letters) - 1), 0
    score = unusual = 0
    for before, after in zip(letters, letters[1:]):
        if after in _COMMON_PAIRS.get(before, ""):
            score += _COMMON
        elif after in _OTHER_WORD_PAIRS[before]:
            score += _OTHER
        else:
            score += _UNUSUAL
            unusual += 1
    return score, unusual


def reads_as_name(text: str, *, strict: bool = False) -> bool:
    """Whether ``text`` (a path segment or an identifier) is made of words rather than random characters.

    ``strict`` is for text that carries no other sign of being a name, such as the segments of a path without a
    known file suffix. Fewer than eight letters and digits say little either way and count as a name
    unless almost every character changes case or kind.
    """
    size = 0
    score = 0 if any(char.isdigit() for char in text) else _NO_DIGIT
    if _HEX_RUN.search(text) and any(char.isalpha() for char in text):
        return False
    for part in _PART.findall(text):
        if part.isdigit():
            continue
        if _HEX_PART.fullmatch(part):
            return False
        chunks = _CHUNK.findall(part)
        size += len(part)
        for index, chunk in enumerate(chunks):
            if index:
                score += _WORD_BREAK if len(chunk) > 2 and chunk.isalpha() else _BREAK
            score += _letter_score(chunk)[0]
    if size < _TOO_SHORT_TO_JUDGE:
        return score > _CONSTANT_CHANGE
    if size < _LONG_NAME:
        return score >= (20 if strict else -10)
    return score >= (90 if strict else 60)


def reads_as_symbol(text: str) -> bool:
    """Whether ``text`` is a code symbol or a bare file name such as ``Foo2BarHandlerForWin32``."""
    stem, suffix = split_known_suffix(text)
    if suffix and _FILE_STEM.fullmatch(stem):
        return reads_as_name(stem, strict=True)
    if not _SYMBOL.fullmatch(stem):
        return False
    if any(len(run) > 2 and run not in _SIZE_NUMBERS for run in re.findall(r"[0-9]+", stem)):
        return False
    return reads_as_name(stem, strict=len(stem) < 20)


def technology_name(stem: str) -> bool | None:
    """Whether a file or folder name around a numbered technology word (``Win32``, ``Aes128``) is made of words.

    The technology word says nothing about the rest, so only the rest is judged. ``True``: it is empty, or has no
    digit and nearly all of its letters are in words. ``False``: it is long enough to judge and mostly not words.
    ``None``: there is no such word, or the rest is in between; :func:`reads_as_name` then decides alone.
    """
    rest = _TECHNOLOGY_WORD.sub("_", stem)
    if rest == stem:
        return None
    score = size = letters = in_words = unusual = 0
    for part in _PART.findall(rest):
        size += len(part)
        for index, chunk in enumerate(_CHUNK.findall(part)):
            if index:
                score += _WORD_BREAK if len(chunk) > 2 and chunk.isalpha() else _BREAK
            if chunk.isdigit():
                continue
            points, odd = _letter_score(chunk)
            score += points
            letters += len(chunk)
            spelled = len(chunk) > 2 and not chunk.isupper()
            unusual += odd if spelled else 0
            if chunk.lower() in _ABBREVIATIONS or (spelled and odd * 8 <= len(chunk)):
                in_words += len(chunk)
    if letters == size and score >= 2 * letters and unusual * 8 <= letters and in_words * 4 >= letters * 3:
        return True
    score += _NO_DIGIT if letters == size else 0
    return False if size >= _TOO_SHORT_TO_JUDGE and in_words * 2 < size and score < 60 else None


__all__ = ["KNOWN_FILE_SUFFIXES", "reads_as_name", "reads_as_symbol", "split_known_suffix", "technology_name"]
