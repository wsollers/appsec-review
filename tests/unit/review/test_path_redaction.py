"""Redaction keeps source paths and code symbols readable and still hides a secret inside them."""
from __future__ import annotations

import pytest

from appsec_review.reporting.detailed_finding_report import sanitize_report_path
from appsec_review.reporting.threat_model_report import _clean_locator
from appsec_review.review.secret_redaction import (
    redact_code_secrets,
    redact_message,
    redact_path_field,
    redact_prose_secrets,
    redact_source_line,
)

PATHS = (
    "src/platform/win32/net_socket.cpp",
    "libs/crypto/hashing/MD5.cpp",
    "src/render/Direct3D11/ShaderCompiler2.hpp",
    "third_party/lib-image-1.6.40/pngread.c",
    "build/config/x64/Release2/settings.json",
    "Source/Math/Matrix4x4SimdSse2.inl",
)
TOKEN = "Q9zX7mK2pL8vR4nW1tY6bJ3cH5fG0dS9"
GITHUB_TOKEN = "ghp_" + "abcdefghijklmnopqrstuvwxyz0123456789"
AWS_KEY_ID = "AKIA" + "QWERTYUIOPASDFGH"
BASE64_WITH_SLASHES = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"


@pytest.mark.parametrize("separator", ["/", "\\"], ids=["posix", "windows"])
@pytest.mark.parametrize("suffix", ["", ":270", ":12:5", ":270-275", "."], ids=["bare", "line", "col", "range", "dot"])
@pytest.mark.parametrize("form", ["{}", "Copy at {}, unchecked", "'{}'", '"{}"', "`{}`", "({})"])
def test_source_path_stays_readable(separator, suffix, form):
    for path in PATHS:
        text = form.format(path.replace("/", separator) + suffix)
        assert redact_prose_secrets(text) == text
        assert redact_code_secrets(text) == text
        assert redact_message(text) == text


@pytest.mark.parametrize("secret", [TOKEN, GITHUB_TOKEN, AWS_KEY_ID], ids=["random", "github", "aws"])
@pytest.mark.parametrize("separator", ["/", "\\"], ids=["posix", "windows"])
def test_only_the_secret_segment_of_a_path_is_hidden(secret, separator):
    path = separator.join(("src", "win32", secret, "net_socket.cpp"))
    for shown in (redact_prose_secrets(f"see {path}:12"), redact_path_field(f"{path}:12")):
        assert secret not in shown
        assert "<redacted:" in shown
        assert shown.endswith(f"{separator}net_socket.cpp:12")
    assert secret not in redact_prose_secrets(separator.join(("src", "win32", f"{secret}.cpp")))


@pytest.mark.parametrize(
    ("text", "secret"),
    [
        (f"key {BASE64_WITH_SLASHES} found", BASE64_WITH_SLASHES),
        (f"https://svc_user:{TOKEN}@host.example/src/win32/a.cpp", TOKEN),
        (f"https://host.example/api/{TOKEN}/win32/a.cpp", TOKEN),
        ("Server=db1;User Id=app;Password=Winter2026!x;", "Winter2026!x"),
        ("password=src/win32/settings_file.ini", "src/win32/settings_file.ini"),
        (f"Authorization: Bearer {TOKEN}", TOKEN),
        (f"value {TOKEN}", TOKEN),
        ("value superSecretTokenValue9876543210", "superSecretTokenValue9876543210"),
    ],
    ids=["base64", "url-login", "url-token", "connection", "password-path", "bearer", "random", "named-secret"],
)
def test_secrets_next_to_or_shaped_like_paths_stay_hidden(text, secret):
    assert secret not in redact_prose_secrets(text)
    assert secret not in redact_message(text)


@pytest.mark.parametrize(
    "symbol",
    ["Foo2BarHandlerForWin32", "net::Win32SocketBuffer2::ReadPacket64", "decode_utf8_to_utf16_buffer"],
)
def test_code_symbol_with_digits_stays_readable(symbol):
    text = f"{symbol} copies the packet"
    assert redact_prose_secrets(text) == text


def test_flagged_secret_line_stays_strict():
    line = 'load("src/platform/win32/net_socket.cpp");'
    assert "net_socket" not in redact_source_line(line)
    assert redact_source_line(line, assignments=False) == line


def test_path_field_skips_the_prose_rules():
    assert sanitize_report_path("src/auth/password/token_store2.cpp:270-270") == (
        "src/auth/password/token_store2.cpp:270-270"
    )
    assert sanitize_report_path("C:\\work\\win32\\net_socket.cpp:9") == "C:\\work\\win32\\net_socket.cpp:9"
    assert sanitize_report_path(f"src/{TOKEN}/a.cpp:9") == "src/[REDACTED]/a.cpp:9"
    assert TOKEN not in sanitize_report_path(f"password: {TOKEN}")
    assert _clean_locator("src/platform/win32/net_socket.cpp:12#b5-90@" + "a" * 64) == (
        "src/platform/win32/net_socket.cpp:12"
    )
