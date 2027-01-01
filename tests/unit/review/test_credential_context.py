"""A passphrase made of words reads like a symbol; the text around it says that it is a credential."""
from __future__ import annotations

import pytest

from appsec_review.review.credential_context import names_credential
from appsec_review.review.secret_redaction import (
    redact_address_passwords, redact_code_secrets, redact_message_for_people, redact_message_for_request, redact_prose_for_people,
    redact_prose_for_request, redact_source_line,
)

@pytest.fixture(params=[(redact_prose_for_request, redact_message_for_request),
                        (redact_prose_for_people, redact_message_for_people)], ids=["request", "people"])
def redactors(request):
    """What holds for text in a model request holds for text for people too."""
    return request.param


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
COMMANDS = (
    r"net use Z: \\files.example\share {} /user:admin",
    r'net use \\files.example\share /user:admin "{}"',
    "net user bob {} /add",
    "schtasks /create /tn job /ru admin /rp {} /sc daily",
    "openssl enc -aes-256-cbc -k {} -in a",
    "openssl enc -aes-256-cbc -K {} -in a",
    "openssl pkcs12 -in a -passin pass:{} -nodes",
    "openssl genrsa -aes256 -passout pass:{} 4096",
    "mysql -u root -p{} app",
    "sshpass -p {} ssh -p 2222 host",
    "curl -s -u admin:{} https://host.example/x",
    'curl -X POST \\\n  -u "admin:{}" https://host.example/x',
    r"psexec \\host -u admin -p {} cmd",
    "cmdkey /add:host /user:admin /pass:{}",
    "runas /user:admin /pass:{} cmd",
    "docker login -u bot -p {} registry.example",
    'run(["sshpass", "-p", "{}", "ssh", "host"])',
)
NO_COMMAND_SECRET = (
    "tool -p Winter_24 -k Winter_24 /rp Winter_24",
    "ssh -p 2222 host and docker run --name mysql -p 3306:3306 mysql:8",
    "sshpass -e ssh -p 2222 host",
    "sshpass -p $PASS ssh host; mysql -u root -p app",
    "openssl req -key certs/a.pem -passin env:KEY_2 -passout file:out2.txt",
    "gcc -o mysql main.c -pthread",
    r"Use net use Z: \\files.example\share to map the drive.",
    "The sshpass -p option shows the value to every user.",
    'cmd = "sshpass -p " + value2 + " ssh"',
    "curl -k https://host.example/v2 -u admin",
)
SNAKE_CONTEXTS = (
    "The password is {}.",
    'The password is "{}".',
    "password: {}",
    "The password of the admin user is set to {}, which is weak.",
    "Default password ({}) is never changed.",
    "The credentials are root / {}.",
)
READABLE = (
    "The password is checked by check_login_attempt_v2 first.",
    "The password is wiped; check_login_attempt_v2 returns.",
    "The password is check_login_attempt_v2(user).",
    "The password is read from `check_login_attempt_v2`.",
    'The password record["build_result_sha256"] is compared first.',
    'password = record["build_result_sha256"]',
    "Callers pass check_login_attempt_v2 to the loader.",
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
def test_word_like_passphrase_is_hidden_where_it_is_presented_as_a_credential(context, redactors):
    redact_prose, _ = redactors
    for passphrase in PASSPHRASES:
        text = context.format(passphrase)
        assert passphrase not in redact_prose(text)
    for passphrase in PASSPHRASES + WITH_UNDERSCORES:
        assert passphrase not in redact_source_line(context.format(passphrase), assignments=False)


@pytest.mark.parametrize("context", CODE_CONTEXTS, ids=lambda text: ascii(text)[1:29])
def test_word_like_passphrase_is_hidden_in_code(context):
    for passphrase in IN_CODE:
        assert passphrase not in redact_code_secrets(context.format(passphrase))


@pytest.mark.parametrize("command", COMMANDS, ids=lambda text: ascii(text)[1:29])
def test_password_option_of_a_known_command_is_hidden(command, redactors):
    redact_prose, _ = redactors
    for value in PASSPHRASES + WITH_UNDERSCORES + ("Winter_24", "correct_horse_battery_staple42"):
        text = command.replace("{}", value)
        for redact in (redact_prose, redact_code_secrets):
            redacted = redact(text)
            assert value not in redacted
            assert redacted.count("<redacted:") == 1
        assert value not in redact_source_line(text, assignments=False)


@pytest.mark.parametrize("text", NO_COMMAND_SECRET, ids=lambda text: ascii(text)[1:29])
def test_same_option_without_a_password_stays_readable(text, redactors):
    redact_prose, _ = redactors
    assert redact_prose(text) == text
    assert redact_code_secrets(text) == text


@pytest.mark.parametrize("context", SNAKE_CONTEXTS, ids=lambda text: ascii(text)[1:29])
def test_snake_case_passphrase_right_after_a_credential_word_is_hidden_in_prose(context, redactors):
    redact_prose, _ = redactors
    for value in ("correct_horse_battery_staple42", "winter_server_backup_24", "Golden_Eagle_Flies_2_High"):
        assert value not in redact_prose(context.format(value))
        assert value not in redact_source_line(context.format(value), assignments=False)


@pytest.mark.parametrize("url", [
    "mysql://root:{}@db/host", "redis://:{}@cache:6379", "https://bot:{}@git.example/r.git",
    "mongodb+srv://app:{}@cluster.example/db",
])
@pytest.mark.parametrize("value", ["WinterServerBackup24Main", "winter", "src/net/login_v2.cpp"])
def test_url_login_is_hidden_whatever_it_looks_like(url, value, redactors):
    redact_prose, _ = redactors
    text = url.format(value)
    for redacted in (redact_prose(text), redact_code_secrets(text), redact_source_line(text, assignments=False)):
        assert value not in redacted
        assert redacted.endswith(url.rsplit("@", 1)[1])
    assert redact_prose("postgres://winter@db/app") == "postgres://<redacted:6 chars>@db/app"


def test_url_port_and_template_are_not_a_login(redactors):
    redact_prose, _ = redactors
    for text in ("see http://host.example:8080/pkg/name@2", "postgres://{user}:{password}@{host}/app"):
        assert redact_prose(text) == text


@pytest.mark.parametrize("value", ["tea@noon", "it's-late", "50%25@c%3A7"], ids=["at-sign", "apostrophe", "percent"])
def test_no_part_of_a_url_password_stays_readable(value, redactors):
    redact_prose, _ = redactors
    text = f"https://winter:{value}@host.example/x"
    hidden = f"https://winter:<redacted:{len(value)} chars>@host.example/x"
    assert {redact_prose(text), redact_code_secrets(text), redact_address_passwords(text)} == {hidden}


@pytest.mark.parametrize("text", [
    "launch runs fetch ftp://winter:{}@files.example/a; the script is not signed.",
    "`amqps://winter:{}@[::1]:5671/q`, then http://host.example:8080/a@b",
    "REDIS://:{}@cache.example",
], ids=["prose", "code-span", "no-user"])
@pytest.mark.parametrize("value", ["abc", "p%40ss%3Aw0rd", "a/b#c?d"])
def test_statement_loses_only_the_password_in_an_address(text, value):
    hidden = redact_address_passwords(text.format(value))
    assert hidden == text.format(f"<redacted:{len(value)} chars>")
    assert redact_address_passwords(hidden) == hidden


@pytest.mark.parametrize("text", [
    "see https://host.example:8443/pkg/name@2 and https://host.example/?q=a:b@c",
    "https://host.example:8080?mail=a@b.example", "https://host.example?t=x:y@z",
    "ssh://git@host.example/repo.git", "git@host.example:team/repo.git", "mail winter@host.example",
    "http://{user}:{password}@host.example", "http://${USER}:${PASS}@host.example", "http://%s:%s@host.example",
    "http://<user>:<password>@host.example", "url = 'http://winter:' + word + '@host.example'",
    "store::Cache::get(key@2)", r"\\\\host\\share\\name@2",
], ids=lambda text: text[:24])
def test_statement_without_a_password_in_an_address_is_unchanged(text):
    assert redact_address_passwords(text) == text


@pytest.mark.parametrize("text", READABLE, ids=lambda text: text[:28])
def test_symbol_or_path_near_a_credential_word_stays_readable(text, redactors):
    redact_prose, _ = redactors
    assert redact_prose(text) == text
    assert redact_code_secrets(text) == text


def test_source_path_presented_as_a_credential_stays_readable(redactors):
    redact_prose, _ = redactors
    text = 'api_key: "configs/ServerMasterLogin2.key"'
    assert redact_prose(text) == text


def test_short_credential_names():
    for name in ("pw", "dbPw", "admin_pass", "PGPASS", "--api-key", "wifi_psk", "requirepass", "hPwd"):
        assert names_credential(name), name
    for name in ("bypass", "compass", "passed", "passenger", "renderPass", "depth_pass", "tokenizer"):
        assert not names_credential(name), name
