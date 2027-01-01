"""OWASP evidence uses the shared source redactor, bounded to what the excerpt shows."""
from __future__ import annotations

import time

import pytest

from appsec_review.owasp_workbench import evidence
from appsec_review.review.secret_redaction import redact_source_text


@pytest.mark.parametrize("line", [
    "if (token == other)",
    "if (token != other || password == nullptr)",
    "if (token == '\"')",
    "bool same = session_token == expected_token;",
    "assert(credential == lookup(user));",
    "for (Token token : tokens) { use(token); }",
    'query("select password from users where id = ?", id);',
    'out << "password=" << password;',
    "int max_tokens = 4096;",
    "std::string password = request.password;",
    '#define TOKEN_TYPE "header"',
    '#define CHECK_PASSWORD(x) report("password is wrong", x)',
    '#define PASSWORD_FORMAT "%s"',
    "#define API_KEY getKey()",
    "#define TOKEN_LIMIT 40",
    "cc -DTOKEN_LIMIT=40 -DUSE_PASSWORDS main.c",
    "X509_STORE_CTX *copy = X509_STORE_CTX_get1_certs(ctx);",
    "case NET_IPV4_NF_CONNTRACK_TCP_MAX_RETRANS: break;",
    "m_pPrimitive3DProgramTextured->CreateProgram();",
    "#define API_KEY kDefaultKeyV2",
    "#define API_KEY config.access_key",
    "#define SECRET_SIZE_MAX KEY_BYTES+16-SALT_BYTES",
    "#define SECRET_FLAGS flag_one|flag_two",
    "#define PASSWORD_SUPPORT enabled",
    "#define HAVE_API_KEY // set by the build",
    "#define HAVE_API_KEY /* set by the build */",
    "#define PRIVATE_KEY_WORD uint32_t",
    "#define TOKEN_END newline",
    "#define PASSWORD(x) x",
    "#define USE_PASSWORD",
    'password = _T("");',
    'password = R"()";',
    'password = LoadText("login.password");',
    "password = TEXT(name);",
    "m_loginTokenTask = workerExecutor->createTask(arg);",
    "token = holder.sessionState->token;",
    "accessToken = *ptr2Session->value;",
    "auto passwordTask = &m_Executor2Session->task;",
    "token = makeShared2Session<std::vector<Session>>(size);",
])
def test_code_beside_a_credential_name_is_not_a_secret(line):
    assert evidence.redact(line) == (line, False)


@pytest.mark.parametrize(("line", "secret"), [
    ('if (password == "hunter2")', "hunter2"),
    ('const char *password = "short";', "short"),
    ("API_KEY=opaqueCredential", "opaqueCredential"),
    ('#define API_KEY "hunter2abc"', "hunter2abc"),
    ('  #  define SESSION_KEY(id) (L"hunter2abc")', "hunter2abc"),
    ('#define DB_PASSWORD "first" "hunter2abc"', "hunter2abc"),
    ('cc -DAPI_KEY="hunter2abc" main.c', "hunter2abc"),
    ('cc -DAPI_KEY=\\"hunter2abc\\" main.c', "hunter2abc"),
    ("cc '-DAPI_KEY=\"hunter2abc\"' main.c", "hunter2abc"),
    ("#define API_KEY hunter2abc", "hunter2abc"),
    ("#define DB_PASSWORD (swordfish) // for tests", "swordfish"),
    ("#define API_KEY 3f2a-77b0-hunter2", "3f2a-77b0-hunter2"),
    ("#define API_KEY hunter2abc \\", "hunter2abc"),
    ('#define API_KEY _T("hunter2abc")', "hunter2abc"),
    ('#define API_KEY (TEXT("first") TEXT("hunter2abc"))', "hunter2abc"),
    ('#define API_KEY R"(hunter2abc)"', "hunter2abc"),
    ('#define API_KEY u8R"x(a "hunter2abc)" b)x"', "hunter2abc"),
    ("cc -DAPI_KEY=hunter2abc main.c", "hunter2abc"),
    ("cl /DAPI_KEY=hunter2abc main.c", "hunter2abc"),
    ('cc -DAPI_KEY=_T(\\"hunter2abc\\") main.c', "hunter2abc"),
    ('const wchar_t *password = L"hunter2abc";', "hunter2abc"),
    ('const TCHAR *password = _T("hunter2abc");', "hunter2abc"),
    ('settings.password = TEXT( L"hunter2abc" );', "hunter2abc"),
    ('auto password = R"(hunter2abc)";', "hunter2abc"),
    ('auto password = LR"x(a "hunter2abc)" b)x";', "hunter2abc"),
    ('auto password = R"(hunter2abc', "hunter2abc"),
    ("password=correcthorsebatterystaple", "correcthorsebatterystaple"),
    ("Authorization: Bearer abc123456", "abc123456"),
    ('if (token == "Zk39fLq0Xw7Tb2")', "Zk39fLq0Xw7Tb2"),
    ("url = https://svc:pw1@db.example/x", "pw1"),
    ("token = aB3xK9mQ2rT7vL5n->x", "aB3xK9mQ2rT7vL5n"),
    ("token = aB3xK9-mQrTvLn->x", "aB3xK9-mQrTvLn"),
    ("token = ghp_abcdefghijklmnopqrstuvwxyzabcdefghij->x", "ghp_abcdefghijklmnopqrstuvwxyzabcdefghij"),
    ("password = Correct-Horse-Battery->", "Correct-Horse-Battery"),
    ("password = CorrectHorse2Battery-> ", "CorrectHorse2Battery"),
    ("password = CorrectHorse2Battery<b>", "CorrectHorse2Battery"),
    ('x = "aB3dE5fG7hI9jK1lM3nO5pQ7->";', "aB3dE5fG7hI9jK1lM3nO5pQ7"),
    ("ghp_abcdefghijklmnopqrstuvwxyz0123456789", "ghp_abcdefghijklmnopqrstuvwxyz0123456789"),
])
def test_a_literal_beside_a_credential_name_is_hidden(line, secret):
    text, changed = evidence.redact(line)
    assert changed and secret not in text and "<redacted:" in text


def test_the_other_users_of_the_shared_redactor_see_no_change():
    text = 'password = "short"\nfoo(X509V3_EXT_METHOD_sk_type)\n'
    assert "short" in redact_source_text(text)[0]
    assert "short" not in redact_source_text(text, named_credentials=True)[0]
    assert "short" in redact_source_text('#define API_KEY "short"\n')[0]
    for value in ('"Zk39fLq0Xw7Tb2"', "Zk39fLq0Xw7Tb2", '_T("Zk39fLq0Xw7Tb2")'):
        assert "Zk39fLq0Xw7Tb2" not in redact_source_text(f"#define API_KEY {value}\n")[0]
    for text in ('auto password = _T("short");\n', "#define API_KEY hunter2abc\n", "#define API_KEY swordfish\n"):
        assert redact_source_text(text) == (text, False)


def test_only_what_the_excerpt_can_show_is_redacted(monkeypatch):
    seen = []
    shared = evidence.redact
    monkeypatch.setattr(evidence, "redact", lambda text: seen.append(len(text)) or shared(text))
    raw = "\\section{Results} the value of x is 12 and y is 13\n" * 40_000
    started = time.monotonic()
    text, changed, unread = evidence._redact_window(raw, 24_000)
    assert time.monotonic() - started < 5
    assert not changed and seen == [len(text)] and 24_000 <= len(text) <= 24_000 + evidence._REDACTION_REACH
    assert len(text) + unread == len(raw) and raw.startswith(text)


def test_a_secret_across_the_excerpt_bound_is_hidden_whole():
    secret = "Zk39fLq0Xw7Tb2Rm5Yc8Vn1Hs4"
    raw = "x" * 80 + f'\npassword = "{secret}"\n' + "y = 1\n" * 4000
    cap = raw.index(secret) + 6
    text, changed, _ = evidence._redact_window(raw, cap)
    assert changed and secret[:6] not in text[:cap]


@pytest.mark.parametrize("end", ["\n", "\r\n"])
def test_a_credential_on_a_continued_line_is_hidden_and_the_lines_stay(end):
    text = end.join(("int a;", "#define API_KEY \\", '    "hunter2abc"', "#define TWO(x) one(x); \\", "    two(x)", "int b;"))
    clean, changed = evidence.redact(text)
    assert changed and "hunter2abc" not in clean and clean.count(end) == text.count(end)
    assert clean.split(end)[0] == "int a;" and clean.split(end)[3:] == text.split(end)[3:]
