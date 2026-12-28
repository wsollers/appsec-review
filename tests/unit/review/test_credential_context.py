"""A passphrase made of words reads like a symbol; the text around it says that it is a credential."""
from __future__ import annotations

import pytest

from appsec_review.review.credential_context import names_credential
from appsec_review.review.secret_redaction import redact_code_secrets, redact_prose_secrets, redact_source_line

PASSPHRASES = tuple(
    """
    CorrectHorseBatteryStaple42 WinterServerBackup24Main SummerHoliday2024Beach BlueMountainRiver7Stone
    correctHorseBatteryStaple9 orangeTreeHouse12Garden Sunshine4EverAndAlways LetMeInToTheServer2Now
    MainServerWin32Backup SocketHandler2ForWin32 PacketReader128Decoder TinyRobotArmy2Marches
    Correct.Horse.Battery42.Staple Winter.Server.Backup24.Main Golden.Eagle.Flies2.High
    Winter/Server/Backup24/Main Correct/HorseBatteryStaple42 orange/TreeHouse12Garden
    """.split()
)
# Prose treats these as ordinary code names; the stricter line rule does not.
WITH_UNDERSCORES = ("Winter_Server_Backup24", "Golden_Eagle_Flies_2_High", "letMeIn_toTheServer_2_now")
# The code rules judge only long values of mixed characters.
IN_CODE = ("CorrectHorseBatteryStaple42", "WinterServerBackup24Main", "Winter/Server/Backup24/Main")
CODE_CONTEXTS = (
    'char *pw = "{}";',
    'static const wchar_t kPwd[] = L"{}";',
    'std::string admin_pass{{"{}"}};',
    '#define DB_PASS "{}"',
    'if (strcmp(password, "{}") == 0) return true;',
    'login("root", "{}");',
    'new NetworkCredential("svc", "{}");',
    'public string Pwd {{ get; set; }} = "{}";',
    'os.getenv("DB_PASSWORD", "{}")',
    'const p = process.env.DB_PASS ?? "{}";',
    'passwords = ["first", "{}"]',
    '{{"user": "root", "pw": "{}", "x": 1}}',
    "psk: '{}'",
    'connect(url, "root", "{}"); // root password',
    '<add key="DbPassword" value="{}" />',
    '- name: DB_PASSWORD\n  value: "{}"',
)
OTHER_CONTEXTS = (
    "password: {}",
    "passwords:\n  - {}",
    "[db] pass={}",
    "tool --pass {} --verbose",
    "sshpass -p {} ssh host",
    "curl -u admin:{} https://host.example/x",
    "export DB_PASSWORD={}",
    "Server=db1;Uid=app;Pwd={};",
    "X-Api-Key: {}",
    "CREATE USER app IDENTIFIED BY '{}';",
    "mysql://root:{}@db/host",
    "redis://:{}@cache:6379",
    "The password is {}.",
    'The password is "{}".',
    "The `password` is {}.",
    "The password of the admin user is set to {}, which is weak.",
    "Default password ({}) is never changed.",
    "Its password, {}, never expires.",
    "The credentials are root / {}.",
    "{} is the root password.",
    'The string "{}" is used as the password.',
    "| password | {} |",
)
READABLE = (
    "ValidateLogin2ForWin32 reads the password at src/net/win32/login_v2.cpp:88",
    "Foo2BarHandlerForWin32 checks the password before use",
    "The password is checked by Foo2BarHandlerForWin32 first.",
    "Passes the password to Foo2BarHandlerForWin32.",
    "Callers pass Foo2BarHandlerForWin32 to the loader.",
    "In Foo2BarHandlerForWin32, the password is logged.",
    "The password is weak. Foo2BarHandlerForWin32 returns.",
    "The password is wiped; Foo2BarHandlerForWin32 returns.",
    "The bypass is Foo2BarHandlerForWin32.",
    "The compass: Foo2BarHandlerForWin32",
    "It passed: Foo2BarHandlerForWin32 returns.",
    "renderPass = ShadowMapStage2ForWin32",
)


@pytest.mark.parametrize("context", CODE_CONTEXTS + OTHER_CONTEXTS, ids=lambda text: ascii(text)[1:29])
def test_word_like_passphrase_is_hidden_where_it_is_presented_as_a_credential(context):
    for passphrase in PASSPHRASES:
        text = context.format(passphrase)
        assert passphrase not in redact_prose_secrets(text)
    for passphrase in PASSPHRASES + WITH_UNDERSCORES:
        assert passphrase not in redact_source_line(context.format(passphrase), assignments=False)


@pytest.mark.parametrize("context", CODE_CONTEXTS, ids=lambda text: ascii(text)[1:29])
def test_word_like_passphrase_is_hidden_in_code(context):
    for passphrase in IN_CODE:
        assert passphrase not in redact_code_secrets(context.format(passphrase))


@pytest.mark.parametrize("url", [
    "mysql://root:{}@db/host", "redis://:{}@cache:6379", "https://bot:{}@git.example/r.git",
    "mongodb+srv://app:{}@cluster.example/db",
])
@pytest.mark.parametrize("value", ["WinterServerBackup24Main", "winter", "src/net/login_v2.cpp"])
def test_url_login_is_hidden_whatever_it_looks_like(url, value):
    text = url.format(value)
    for redacted in (redact_prose_secrets(text), redact_code_secrets(text), redact_source_line(text, assignments=False)):
        assert value not in redacted
        assert redacted.endswith(url.rsplit("@", 1)[1])
    assert redact_prose_secrets("postgres://winter@db/app") == "postgres://<redacted:6 chars>@db/app"


def test_url_port_and_template_are_not_a_login():
    for text in ("see http://host.example:8080/pkg/name@2", "postgres://{user}:{password}@{host}/app"):
        assert redact_prose_secrets(text) == text


@pytest.mark.parametrize("text", READABLE, ids=lambda text: text[:28])
def test_symbol_or_path_near_a_credential_word_stays_readable(text):
    assert redact_prose_secrets(text) == text
    assert redact_code_secrets(text) == text


def test_source_path_presented_as_a_credential_stays_readable():
    text = 'api_key: "configs/ServerMasterLogin2.key"'
    assert redact_prose_secrets(text) == text


def test_short_credential_names():
    for name in ("pw", "dbPw", "admin_pass", "PGPASS", "--api-key", "wifi_psk", "requirepass", "hPwd"):
        assert names_credential(name), name
    for name in ("bypass", "compass", "passed", "passenger", "renderPass", "depth_pass", "tokenizer"):
        assert not names_credential(name), name
