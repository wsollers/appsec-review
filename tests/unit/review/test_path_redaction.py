"""Redaction keeps source paths and code symbols readable and still hides a secret inside them."""
from __future__ import annotations

import random
import string

import pytest

from appsec_review.reporting.detailed_finding_report import sanitize_report_path, sanitize_report_text
from appsec_review.reporting.threat_model_report import _clean_locator
from appsec_review.review.secret_redaction import (
    redact_code_secrets,
    redact_keeping_technology_names,
    redact_message_for_people,
    redact_message_for_request,
    redact_path_field,
    redact_prose_for_people,
    redact_prose_for_request,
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


@pytest.fixture(params=[(redact_prose_for_request, redact_message_for_request),
                        (redact_prose_for_people, redact_message_for_people)], ids=["request", "people"])
def redactors(request):
    """What holds for text in a model request holds for text for people too."""
    return request.param


@pytest.mark.parametrize("separator", ["/", "\\"], ids=["posix", "windows"])
@pytest.mark.parametrize("suffix", ["", ":270", ":12:5", ":270-275", "."], ids=["bare", "line", "col", "range", "dot"])
@pytest.mark.parametrize("form", ["{}", "Copy at {}, unchecked", "'{}'", '"{}"', "`{}`", "({})"])
def test_source_path_stays_readable(separator, suffix, form, redactors):
    redact_prose, redact_message = redactors
    for path in PATHS:
        text = form.format(path.replace("/", separator) + suffix)
        assert redact_prose(text) == text
        assert redact_code_secrets(text) == text
        assert redact_message(text) == text


@pytest.mark.parametrize("secret", [TOKEN, GITHUB_TOKEN, AWS_KEY_ID], ids=["random", "github", "aws"])
@pytest.mark.parametrize("separator", ["/", "\\"], ids=["posix", "windows"])
def test_only_the_secret_segment_of_a_path_is_hidden(secret, separator, redactors):
    redact_prose, _ = redactors
    path = separator.join(("src", "win32", secret, "net_socket.cpp"))
    for shown in (redact_prose(f"see {path}:12"), redact_path_field(f"{path}:12")):
        assert secret not in shown
        assert "<redacted:" in shown
        assert shown.endswith(f"{separator}net_socket.cpp:12")
    assert secret not in redact_prose(separator.join(("src", "win32", f"{secret}.cpp")))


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
def test_secrets_next_to_or_shaped_like_paths_stay_hidden(text, secret, redactors):
    redact_prose, redact_message = redactors
    assert secret not in redact_prose(text)
    assert secret not in redact_message(text)


@pytest.mark.parametrize(
    "symbol",
    ["Foo2BarHandlerForWin32", "net::Win32SocketBuffer2::ReadPacket64", "decode_utf8_to_utf16_buffer"],
)
def test_code_symbol_with_digits_stays_readable(symbol, redactors):
    redact_prose, _ = redactors
    text = f"{symbol} copies the packet"
    assert redact_prose(text) == text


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


TECHNOLOGY_PATHS = (
    "src/audio/KTMixer_XAudio2.cpp",
    "src/net/BQWebChannel_Win32.cpp",
    "src/crypto/DtlsPskWithAes128GcmSha256.cpp",
    "src/render/GLQueueBuilder_D3D12.hpp",
    "db/migration/V12.0.0__Add_Parcel_Weight.sql",
    "tests/KQHandshakeRfc4347Retry.cs",
)


@pytest.mark.parametrize("separator", ["/", "\\"], ids=["posix", "windows"])
@pytest.mark.parametrize("form", ["{}", "Copy at {}:270, unchecked", "'{}'", '"{}"', "`{}:12-15`", "({})"])
def test_technology_words_in_a_file_name_stay_readable_in_a_report(separator, form):
    for path in TECHNOLOGY_PATHS:
        path = path.replace("/", separator)
        text = form.format(path)
        assert sanitize_report_text(text) == text
        assert sanitize_report_text(text, code=True) == text
        assert sanitize_report_path(path) == path
        name = form.format(path.rpartition(separator)[2])
        assert sanitize_report_text(name) == name


@pytest.mark.parametrize(
    "stem",
    [
        "Win32_Q9zX7mK2pL8vR4nW1tY6",
        "Q9zX7mK2pL8vR4nW1tY6_Aes128",
        "Sha256KqXvZtRwPzLmNjGh",
        "win32-uSi8i0JAIM",
        "x64-9f8e7d6c5b4a39281706",
        "TemporaryFile_3FA85F64-5717-4562-B3FC-2C963F66AFA6_Win32",
        GITHUB_TOKEN + "_Win32",
    ],
)
def test_a_technology_word_does_not_uncover_random_text(stem):
    for text in (f"src/net/{stem}.cpp:12", f"see src\\{stem}\\main.cpp", f"{stem}.key"):
        for shown in (sanitize_report_text(text), sanitize_report_text(text, code=True), sanitize_report_path(text)):
            assert stem not in shown
            assert "[REDACTED]" in shown
            assert "x7Q" not in shown and "report_file_name" not in shown


def test_a_technology_name_given_as_a_credential_stays_hidden():
    for text in (
        "password: KTMixer_XAudio2_River.cpp",
        "https://svc_user:KTMixer_XAudio2.cpp@host.example/a",
        "mysql -pKTMixer_XAudio2.cpp",
    ):
        assert "KTMixer" not in sanitize_report_text(text)


def test_technology_names_do_not_change_text_a_model_is_sent():
    text = "src/net/BQWebChannel_Win32.cpp:12"
    assert redact_prose_for_request(text) == "src/net/<redacted:18 chars>.cpp:12"
    assert redact_keeping_technology_names(text, redact_prose_for_request) == text


def test_random_secrets_beside_technology_words_leak_no_more_than_without_the_rule(redactors):
    redact_prose, _ = redactors
    draw = random.Random(20261227)
    everything = string.ascii_letters + string.digits
    words = ("win32", "Win32", "Aes256", "sha256", "GCM", "Psk", "D3D12", "XAudio2", "rfc6520", "PS4", "x64", "Key")
    forms = ("{}", "src/net/{}.cpp:12", "src\\{}\\main.cs", "{}.json", "api_key = {}", 'password: "{}"', "src/Client_{}.h")
    before = after = 0
    for _ in range(1500):
        body = "".join(draw.choices(draw.choice((everything, string.ascii_letters)), k=draw.randint(10, 24)))
        secret = draw.choice(("{0}_{1}", "{0}{1}", "{1}_{0}", "{0}_{1}_{0}", "{1}")).format(draw.choice(words), body)
        for form in forms:
            text = form.format(secret)
            before += secret in redact_prose(text)
            after += secret in redact_keeping_technology_names(text, redact_prose)
    assert 0 < after <= before
