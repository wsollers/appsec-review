"""A password, key or token that code passes to a call is hidden from people, whatever language the code is in."""
from __future__ import annotations

import json
import random
import re
import time

import pytest

from appsec_review.observability.events import EventLog, redact_secret_text
from appsec_review.reporting import _tracker_common, github_export, sarif, workbench_html
from appsec_review.reporting.dossiers import DossierLimits, _Projection, _redact_code_untruncated, build_dossier
from appsec_review.reporting.evidence import lead_boxes
from appsec_review.reporting.suite import _run_extractor
from appsec_review.reporting.tokens import Limits
from appsec_review.review import secret_redaction
from appsec_review.review.secret_redaction import (
    redact_arguments_for_people, redact_code_for_people, redact_code_secrets, redact_diff_for_people,
    redact_message_for_people, redact_message_for_request, redact_prose_for_people, redact_prose_for_request,
    redact_source_for_display, redact_source_for_people, redact_source_line, redact_source_text,
)
from tests.dossier_fixture import seed

# The part between the marks is the credential.
HIDDEN = {
    "login": 'login(user, "«hunter2pass»");',
    "plain-word": 'login(user, "«swordfish»");',
    "login-both-literals": 'client.login("alice", "«swordfish»")',
    "authenticate": 'if (!session.authenticate(name, "«hunter2pass»")) { return; }',
    "set-password": 'account->SetPassword("«swordfish»");',
    "set-password-cs": 'user.set_password("«swordfish»")',
    "connect-user": 'db.connect(host, user, "«swordfish»", "app")',
    "connect-param": 'psycopg2.connect(host="db", password="«swordfish»", user="app")',
    "connect-declared": 'void Connect(const char* host, const char* password);\nConnect("db.local", "«swordfish»");',
    "kw-java-builder": 'Client.builder().apiKey("«ab12cd34ef56gh78»").build();',
    "java-props": 'props.put("password", "«swordfish»");',
    "java-setprop": 'System.setProperty("javax.net.ssl.keyStorePassword", "«changeit»");',
    "java-drivermanager": 'DriverManager.getConnection(url, "app", "«swordfish»");',
    "java-equals": 'if ("«swordfish»".equals(password)) { grant(); }',
    "java-equals2": 'if (password.equals("«swordfish»")) { grant(); }',
    "java-tochararray": 'ks.load(in, "«changeit7»".toCharArray());',
    "java-pbe": 'new PasswordAuthentication("app", "«swordfish»".toCharArray())',
    "cs-credential": 'new NetworkCredential("app", "«swordfish»")',
    "cs-named": 'Open(user: "app", password: "«swordfish»");',
    "cs-verbatim": 'Login(user, @"«sword\\fish9»");',
    "cs-init": 'new Options { UserName = "app", Password = "«swordfish»" };',
    "cs-dict": 'headers.Add("X-Api-Key", "«ab12cd34ef56gh78»");',
    "cs-connstring": 'new SqlConnection("Server=db;User Id=app;Password=«swordfish»;");',
    "py-kw": 'requests.post(url, auth=HTTPBasicAuth("app", "«swordfish»"))',
    "py-secret": 'jwt.encode(payload, secret="«swordfish»")',
    "py-triple": 'login(user, """«swordfish»""")',
    "py-bytes": 'login(user, b"«swordfish»")',
    "py-single": "login(user, '«swordfish»')",
    "py-getenv": 'os.getenv("DB_PASSWORD", "«swordfish»")',
    "py-compare": 'if password == "«swordfish»":',
    "py-compare-rev": 'if "«swordfish»" == request.password:',
    "js-object": 'mysql.createConnection({ host: "db", user: "app", password: "«swordfish»" });',
    "js-tick": 'login(user, `«swordfish9»`)',
    "js-single": "client.auth('app', '«swordfish9»');",
    "js-secret": 'new OAuth({ clientSecret: "«swordfish»", clientId: "web" })',
    "js-or": 'login(user, process.env.PW || "«swordfish»")',
    "c-wide": 'LogonUserW(L"app", L".", L"«swordfish»", 2, 0, &token);',
    "c-u8": 'login(user, u8"«swordfish»");',
    "c-raw": 'login(user, R"(«sword"fish)9»)");',
    "c-raw-delim": 'login(user, R"x(«sword)"fish»)x");',
    "c-text": 'SetPassword(_T("«swordfish»"));',
    "c-text-login": 'login(user, TEXT("«swordfish»"));',
    "c-string": 'login(user, std::string("«swordfish»"));',
    "c-concat": 'login(user, "«sword»" "«fish»");',
    "c-strcpy": 'strcpy(cfg->password, "«swordfish»");',
    "c-strcmp": 'if (strcmp(password, "«swordfish»") == 0) return 1;',
    "c-strcmp-rev": 'if (strcmp("«swordfish»", password) == 0) return 1;',
    "c-curl": 'curl_easy_setopt(curl, CURLOPT_PASSWORD, "«swordfish»");',
    "c-mysql": 'mysql_real_connect(conn, host, user, "«swordfish»", "app", 0, NULL, 0);',
    "c-comment-name": 'Open(host, /*password=*/"«swordfish»");',
    "c-array": "login(user, (char[]){'«h','u','n','t','e','r','2»', 0});",
    "c-array-assign": "char password[] =  {'«h', 'u', 'n', 't', 'e', 'r', '2»', '\\0'};",
    "multi-line": 'login(\n    user,\n    "«swordfish»"\n);',
    "multi-line-kw": 'connect(\n    host="db",\n    user="app",\n    password="«swordfish»",\n)',
    "multi-line-name": 'config.set(\n    "db_password",\n    "«swordfish»");',
    "escaped": 'login(user, "«sword\\"fish»");',
    "nested": 'send(wrap(login(user, "«swordfish»")), "hello world")',
    "comment": '// login(user, "«swordfish»");',
    "prose": 'The call `login(user, "«swordfish»")` holds it.',
    "prose2": 'The function calls login("app", "«swordfish9»") at startup, which doesn\'t help.',
    "vocab-like": 'login(user, "«password123»");',
    "with-percent": 'login(user, "«100%sure9»");',
    "private-key": 'signer.init(private_key="«ab12cd34ef56gh78»")',
    "token-kw": 'Client(token="«ab12cd34ef56gh78»")',
    "js-arrow": 'const c = () => login(user, "«swordfish»");',
    "js-await": 'await page.type("#password", "«swordfish9»");',
    "js-jquery": '$("#password").val("«swordfish9»");',
    "py-dict": 'login({"user": "app", "password": "«swordfish»"})',
    "py-fstring": 'login(user, f"«swordfish9»")',
    "py-tuple": 'requests.get(url, auth=("app", "«swordfish»"))',
    "py-default": 'def login(user, password="«swordfish»"):',
    "py-pair": 'session.auth = ("app", "«swordfish9»")',
    "cs-ternary": 'Login(user, isTest ? "«swordfish»" : other);',
    "cs-interp": 'Login(user, $"«swordfish9»");',
    "java-auth": 'Authenticator.login(new User("app"), "«swordfish»");',
    "java-secretkey": 'new SecretKeySpec("«swordfish12345678»".getBytes(), "AES");',
    "java-hmac": 'Keys.hmacShaKeyFor("«swordfish12345678swordfish»".getBytes());',
    "redis": 'redis.auth("«swordfish9»");',
    "go": 'client.Login(ctx, "app", "«swordfish»")',
    "go-basic": 'req.SetBasicAuth("app", "«swordfish»")',
    "rust": 'let c = Client::login(&user, "«swordfish»")?;',
    "php": "mysqli_connect('db', 'app', '«swordfish»', 'main');",
    "php-pdo": "new PDO('mysql:host=db', 'app', '«swordfish»');",
    "c-wcscpy": 'wcscpy_s(cred.Password, 32, L"«swordfish»");',
    "c-define-call": '#define CONNECT() login(user, "«swordfish»")',
    "c-aes": 'AES_set_encrypt_key("«swordfish12345678»", 128, &k);',
    "qt": 'proxy.setPassword(QStringLiteral("«swordfish»"));',
    "two-calls": 'login(a, "«swordfish»"); login(b, "«catfish»");',
    "diff": '-    login(user, "«swordfish»");\n+    login(user, load());',
    "diff-multi": '-    login(user,\n-          "«swordfish»");\n+    login(user, load());',
    "macro-call": 'DO_LOGIN(user, "«swordfish»");',
    "macro-pass": 'SET_PASSWORD("«swordfish»");',
    "after-long-raw": 'x = R"(' + "q " * 3000 + ')"; login("bob", "«swordfish»");',
    "after-long-verbatim": 'var q = @"' + 'q "" ' * 2000 + '"; Login("bob", "«swordfish»");',
    "docstring-example": 'def f():\n    """Use it::\n\n        login("bob", "«swordfish»")\n    """\n    return 1',
    "macro-value": '#define SERVICE_SECRET "«swordfish»"',
    "macro-option": 'cc -DSERVICE_PASSWORD="«swordfish»" main.c',
}
SHOWN = {
    "format": 'login(user, "%s:%d");',
    "format2": 'printf("password is %s\\n", password);',
    "path": 'load_password(user, "/etc/app/password.txt");',
    "path2": 'login(user, "C:\\\\app\\\\cfg");',
    "url": 'login(user, "https://example.test/login");',
    "field": 'form.get("password")',
    "field2": 'request.getParameter("password");',
    "field3": 'login(form["user"], form["password"]);',
    "field4": 'authenticate(request.get("user"), request.get("password"));',
    "message": 'log.error("invalid password");',
    "message2": 'throw new AuthException("Login failed", "Invalid password for user");',
    "message3": 'login_failed(user, "account locked");',
    "message4": 'setPasswordError("Enter a password");',
    "prompt": 'password = getpass("Password: ")',
    "prompt2": 'read_password(prompt, "Enter password: ");',
    "print": 'print("token", "expired")',
    "log": 'logger.info("login", "user signed in")',
    "ordinary": 'open(path, "rb")',
    "ordinary2": 'connect(host, "tcp")',
    "ordinary3": 'strcpy(name, "alice");',
    "ordinary4": 'strcmp(mode, "fast")',
    "sql": 'db.execute("SELECT password FROM users WHERE id = ?", user)',
    "header": 'headers.set("Authorization", token)',
    "empty": 'login(user, "")',
    "placeholder": 'login(user, "<password>")',
    "envname": 'os.getenv("DB_PASSWORD")',
    "envname2": 'getSecret(client, "DB_PASSWORD")',
    "redacted": 'login(user, "<redacted:9 chars>")',
    "redacted2": 'login(user, "[redacted]")',
    "json": '{"type": "password", "name": "token"}',
    "html": '<input type="password" name="password" placeholder="Your password">',
    "label": 'new Label("Password", "form-label")',
    "keyword-type": 'def login(user: str, password: str = "") -> bool:',
    "token-type": 'Token(kind="identifier", text="name")',
    "parser": 'expect_token(parser, "identifier");',
    "parser2": 'if (token == "while") {',
    "key-lookup": 'map.get(key, "missing")',
    "cachekey": 'cache.set("session", "page", "fast")',
    "route": 'app.post("/login", "handler")',
    "enc": 'password.encode("utf-8")',
    "hash": 'hash_password(password, "sha256")',
    "algo": 'jwt.decode(token, key, "HS256")',
    "apost": 'The user\'s login isn\'t checked, and it doesn\'t fail ("never").',
    "assert": 'assertEquals("login", page.title())',
    "class": 'class Password("Base"): pass',
    "comment": '/* login(user, password) reads "config" */',
    "passthrough": 'passthrough("fast")',
    "compass": 'compass("north", "south")',
    "include": '#include "password.h"',
    "declared-other": 'void Connect(const char* host, const char* password);\nConnect("db.local", password);',
    "py-condition": 'elif kind == "password": pass',
    "py-condition-token": 'if token == "secret":\n    count += 1',
    "word-list": 'PASSWORD_WORDS = ["hunter", "winter", "autumn"]',
    "word-set": 'secret_names = {"alpha", "beta"}',
    "encoding": 'write_secret(name, value, "latin-1")',
    "algorithm": 'derive_key(password, "PBKDF2WithHmacSHA256")',
    "regex": 'PASSWORD_RULE = "^[a-z]{8,}$"',
    "names-itself": 'SHARED_KEY = "shared_key"',
    "names-itself-define": '#define ACTION_TOKEN_REMOVE "remove"',
    "docstring": 'def login(user, password):\n    """Sign the user in."""\n    return 1',
    "after-long-docstring": '"""\n' + "Some text.\n" * 500 + '"""\nif is_credentials(pair):\n    user, password = pair\n    raise Failure("no such account")',
    "setting-label": 'serviceApiKey("service.key", "Service", "general")',
    "token-compare": 'if (strcmp(token, "begin") == 0) return 1;',
    "category": 'groups = {"secrets": "medium", "credentials": "high"}',
    "backtick-names": 'Uses `host`, `password`, `port` as they are.',
    "env-reader": 'connect(host, user, password=EnvVar("DB_PASSWORD"))',
}

CALL = 'login(\n    user,\n    "swordfish");'


def _marked(text):
    """The text without the marks, and what people see of it."""
    shown = re.sub("«([^»]*)»", lambda found: f"<redacted:{len(found[1])} chars>", text)
    return text.replace("«", "").replace("»", ""), shown


@pytest.mark.parametrize("name", HIDDEN)
def test_a_credential_that_code_passes_on_is_hidden(name):
    text, shown = _marked(HIDDEN[name])
    assert redact_arguments_for_people(text) == shown
    assert redact_arguments_for_people(shown) == shown
    for redact in (redact_code_for_people, redact_source_for_people, redact_prose_for_people, redact_message_for_people):
        seen = redact(text)
        assert not [value for value in re.findall("«([^»]*)»", HIDDEN[name]) if value in seen]


@pytest.mark.parametrize("name", SHOWN)
def test_a_literal_that_is_no_credential_stays_readable(name):
    assert redact_arguments_for_people(SHOWN[name]) == SHOWN[name]


def test_no_text_for_a_request_goes_through_the_rule_for_people(monkeypatch):
    def refuse(*_, **__):
        raise AssertionError("a request must keep the bytes that its paid answer is found by")

    for name in ("credential_arguments", "is_shown_literal", "redact_arguments_for_people", "redact_with_arguments",
                 "_argument_spans"):
        monkeypatch.setattr(secret_redaction, name, refuse)
    for text in (*(_marked(text)[0] for text in HIDDEN.values()), *SHOWN.values()):
        for redact in (redact_prose_for_request, redact_message_for_request, redact_code_secrets, redact_source_text,
                       redact_source_line, redact_secret_text):
            redact(text)
        redact_source_text(text, secret_context=True)
    assert redact_prose_for_request('login(user, "swordfish")') == 'login(user, "swordfish")'
    assert redact_code_secrets(CALL) == CALL


FOR_PEOPLE = {
    "code": redact_code_for_people,
    "source": redact_source_for_people,
    "source-secret": lambda text: redact_source_for_people(text, secret_context=True),
    "prose": redact_prose_for_people,
    "prose-secret": lambda text: redact_prose_for_people(text, secret_context=True),
    "diff": redact_diff_for_people,
    "display": redact_source_for_display,
}

# More than one part of the literal is a credential.
CONNECTIONS = {
    "braces": '"Driver=x;Uid=app;Pwd={swordfish;tail9};Database=d"',
    "form": '"user=a&password=swordfish&otp=tail9"',
    "quotes": "\"host=db password='swordfish tail9' user=app\"",
    "spaces": '"Server=db;Password=swordfish tail9;Database=d"',
    "pin": '"user=a;password=swordfish;pin=tail9"',
}


@pytest.mark.parametrize("reader", FOR_PEOPLE)
@pytest.mark.parametrize("name", CONNECTIONS)
def test_no_part_of_a_password_in_a_connection_string_is_left(name, reader):
    for code in (f"connect({CONNECTIONS[name]});", f"dsn = {CONNECTIONS[name]};", f"login(user, {CONNECTIONS[name]});"):
        shown = FOR_PEOPLE[reader](code)
        assert "swordfish" not in shown and "tail9" not in shown


def test_every_literal_in_quoted_code_about_a_secret_is_hidden():
    shown = redact_prose_for_people('Found in `login("swordfish"); open("tail9")`.', secret_context=True)
    assert "swordfish" not in shown and "tail9" not in shown and shown.startswith("Found in ")


def _hidden(text, shown):
    """The places in ``text`` that ``shown`` has a placeholder for."""
    places, position, cursor = set(), 0, 0
    for mark in re.finditer(r"<redacted:([0-9]+) chars>", shown):
        before = shown[cursor:mark.start()]
        assert text.startswith(before, position)
        position += len(before)
        places.update(range(position, position + int(mark[1])))
        position, cursor = position + int(mark[1]), mark.end()
    assert text[position:] == shown[cursor:]
    return places


def _random_code(pick):
    names = ["password", "Pwd", "user", "token", "api_key", "host", "otp", "pin", "PASS", "mode", "client_secret"]
    words = ["swordfish9", "tail9", "a b9c", "x;y7", "it's", "{q;8}", "ab12cd34ef56gh78ij90", "src/a.c:12", "CWE-798", "%s"]

    def literal():
        value = pick.choice(words)
        if pick.random() < 0.5:
            value = pick.choice(";& ").join(
                f"{pick.choice(names)}{pick.choice('=:')}{pick.choice(['{%s}', '%s'])}".replace("%s", pick.choice(words))
                for _ in range(pick.randint(2, 4)))
        return pick.choice(['"%s"', "'%s'", "`%s`", 'L"%s"', 'R"(%s)"']).replace("%s", value)

    def piece(depth=0):
        kind = pick.randrange(6)
        if kind < 2 and depth < 3:
            called = pick.choice(["login", "connect", "set_password", "check", "db.auth", "printf"])
            return f"{called}({', '.join(piece(depth + 1) for _ in range(pick.randint(1, 3)))})"
        if kind == 2:
            return f"{pick.choice(names)}{pick.choice([' = ', ': ', '=', ' == '])}{literal()}"
        if kind == 3:
            return f"The {pick.choice(names)} (`{pick.choice(words)}`, `{literal()}`) is {pick.choice(words)}"
        return pick.choice([literal(), pick.choice(names), f"#define DB_PASSWORD {literal()}"])

    return "".join(piece() + pick.choice([";\n", "\n", ", ", " "]) for _ in range(pick.randint(1, 6)))


def test_nothing_that_the_older_rules_hide_is_shown(monkeypatch):
    pick = random.Random(20261230)
    texts = [_marked(text)[0] for text in HIDDEN.values()] + [f"connect({text});" for text in CONNECTIONS.values()]
    texts += [_random_code(pick) for _ in range(600)]
    readers = {name: FOR_PEOPLE[name] for name in FOR_PEOPLE if name not in ("diff", "display")}
    now = {(name, text): _hidden(text, read(text)) for name, read in readers.items() for text in texts}
    monkeypatch.setattr(secret_redaction, "_argument_spans", lambda *_: [])
    for (name, text), places in now.items():
        assert _hidden(text, readers[name](text)) <= places, (name, text)


ABOUT_SECRETS = [
    "Hard-coded password (`src/net/login.cpp:42`, `kDefaultPassword`)",
    "`verify_password` (`src/auth.cpp:120`)",
    "`password` (`CWE-798`, `CWE-259`)",
    "PASS (`33,426` chars)",
    "password (`asset:credentials`, `hardcoded_credential`)",
]


@pytest.mark.parametrize("text", ABOUT_SECRETS, ids=["place", "function", "weakness", "result", "tag"])
def test_a_sentence_about_a_secret_keeps_its_place_and_kind(text):
    assert redact_prose_for_people(text) == redact_message_for_people(text) == text


def test_code_that_a_sentence_quotes_is_still_read_as_code():
    shown = redact_prose_for_people('It calls `login(user, "swordfish")` (`src/net/login.cpp:42`).')
    assert shown == 'It calls `login(user, "<redacted:9 chars>")` (`src/net/login.cpp:42`).'


def test_a_finished_report_keeps_place_type_and_kind_of_a_secret_finding(tmp_path):
    parts = seed(tmp_path)
    title, statement = ABOUT_SECRETS[0], "; ".join(ABOUT_SECRETS[:3])
    parts["finding"].update(title=title)
    parts["claim"].update(weakness_cwe="CWE-798", security_predicate="hardcoded_credential", statement=statement)
    parts["relations"][0].update(locator="src/net/login.cpp:42-42")
    parts["excerpts"][0]["location"]["path"] = "src/net/login.cpp"
    parts["excerpts"][0].update(
        excerpt='const char* kDefaultPassword = "swordfish9";', excerpt_start_line=42, excerpt_end_line=42)
    dossier = build_dossier(kind="confirmed_finding", **parts)
    text = json.dumps(dossier)
    assert "swordfish9" not in text and "kDefaultPassword = " in text
    assert dossier["title"] == title and dossier["statement"] == statement
    for kept in ("CWE-798", "hardcoded_credential", "src/net/login.cpp:42-42", '"path": "src/net/login.cpp"'):
        assert kept in text


@pytest.mark.parametrize("newline", ["\n", "\r\n"], ids=["lf", "crlf"])
def test_the_number_of_lines_stays_the_same(newline):
    text = f'login(user, """first{newline}second9{newline}third""");{newline}next();'
    shown = redact_source_for_people(text)
    assert "second9" not in shown and shown.count("\n") == text.count("\n") and shown.endswith("next();")


@pytest.mark.parametrize("line", [
    "login(" * 40_000, 'login(a, "x1y", ' * 15_000, "login({" + "'a'," * 60_000, 'login(a, "' + "%(" * 100_000 + '")',
    "login(a, '\\'" * 20_000, 'R"(' * 80_000, '"""' * 80_000, "/*" * 100_000 + 'login(a, "x1y")',
    'login(a, "' + "password=a;" * 20_000 + '")',
], ids=["depth", "literals", "characters", "template", "escapes", "raw", "triple", "comments", "connection"])
def test_a_very_long_line_takes_time_in_proportion_to_its_length(line):
    started = time.process_time()
    redact_arguments_for_people(line)
    assert time.process_time() - started < 6  # below 1 s; quadratic work would take minutes


def test_each_side_of_a_diff_is_read_on_its_own():
    diff = ('--- a/x.c\n+++ b/x.c\n@@ -1,4 +1,4 @@\n login(\n-    name,\n+    user,\n-    "swordfish");\n'
            '+    "catfish9");\n--- counter; login(a, "winter99");\n check("mode");')
    shown = redact_diff_for_people(diff)
    assert shown.split("\n") == [
        "--- a/x.c", "+++ b/x.c", "@@ -1,4 +1,4 @@", " login(", "-    name,", "+    user,",
        '-    "<redacted:9 chars>");', '+    "<redacted:8 chars>");', '--- counter; login(a, "<redacted:8 chars>");',
        ' check("mode");',
    ]


def test_a_line_in_a_hunk_that_looks_like_a_file_header_is_code():
    diff = ('--- a/x.sql\n+++ b/x.sql\n@@ -1,3 +1,3 @@\n w\n--- login(a, "swordfish");\n+++ login(a, "catfish9");\n x\n'
            '--- a/password="b9".c\n+++ b/y.c\n@@ -1 +1 @@\n-login(a, "winter99");\n+z')
    assert redact_diff_for_people(diff).split("\n") == [
        "--- a/x.sql", "+++ b/x.sql", "@@ -1,3 +1,3 @@", " w",
        '--- login(a, "<redacted:9 chars>");', '+++ login(a, "<redacted:8 chars>");', " x", '--- a/password="b9".c', "+++ b/y.c", "@@ -1 +1 @@",
        '-login(a, "<redacted:8 chars>");', "+z"]


def test_a_very_long_line_in_a_report_is_cut_before_its_secrets_are_searched():
    line = '"a1b2c3d4", ' * 11_000
    started = time.process_time()
    record = _run_extractor._build_cpp_excerpt_record(
        affected_files=["src/a.c"], explicit_spans={"src/a.c": [(1, 2)]}, finding_row=None,
        source_texts={"src/a.c": line + "\nnext();"}, source_origins={}, coverage_by_path={})
    assert time.process_time() - started < 1
    text = json.dumps(record)
    assert len(text) < 20_000 and "[line cut: " in text and "next();" in text


@pytest.mark.parametrize("secret", [
    'password = "catfish99tail"', "password=catfish99tail", 'login(user, "catfish99tail")',
    'login(user, "cat fish99tail")', "ghp_catfish99tail" + "aB3" * 9,
    'login(user, "' + "catfish99 " * 60 + '")', 'password = "' + "catfish99 " * 60 + '"', "password=" + "catfish99" * 60,
    "ghp_catfish99" * 60, "https://user:" + "catfish-" * 60 + "@host/x",
], ids=["string", "word", "argument", "phrase", "key", "long-phrase", "long-string", "long-word", "long-key",
        "long-url"])
def test_a_cut_line_shows_no_part_of_a_secret_that_the_cut_goes_through(secret):
    for ahead in range(1, min(len(secret), 60) + 2):
        line = ("x, " * 700)[:1_999 - ahead] + " " + secret + ", y" * 700
        shown = redact_source_for_display("x, " * 700 + "\n" + line)
        assert "[line cut: " in shown and "cat" not in shown, ahead


def test_a_call_that_a_cut_line_opens_still_tells_what_the_next_line_holds():
    shown = redact_source_for_display("f(x), " * 600 + 'login(user,\n  "swordfish");')
    assert shown.split("\n")[1] == '  "<redacted:9 chars>");'


def _patch(old, new):
    return {"schema": github_export.EXACT_PATCH_SCHEMA, "files": [
        {"path": "src/a.c", "before_sha256": "a" * 64, "absence_proof": False,
         "edits": [{"start": 0, "end": len(old), "old": old, "new": new, "start_line": 1, "end_line": 3}]}]}


def _source_window(tmp_path):
    return json.dumps(_run_extractor._build_cpp_excerpt_record(
        affected_files=["src/a.c"], explicit_spans={"src/a.c": [(1, 3)]}, finding_row=None,
        source_texts={"src/a.c": CALL}, source_origins={}, coverage_by_path={}))


def _poc_source(tmp_path):
    (tmp_path / "poc.c").write_text(CALL, encoding="utf-8")
    return _tracker_common.safe_read_text_bounded(tmp_path / "poc.c")


def _lead(**lead):
    return repr(lead_boxes({"lead_menu": [lead], "source_excerpt": CALL}, Limits()))


REPORTS = {
    "dossier": lambda tmp_path: _redact_code_untruncated(CALL),
    "dossier-source": lambda tmp_path: _Projection(DossierLimits()).source(CALL, "source"),
    "workbench-patch": lambda tmp_path: repr(workbench_html._redact_exact_patch(_patch(CALL, CALL))),
    "tracker-diff": lambda tmp_path: _tracker_common._build_remediation_unified_diff(_patch(CALL, "load();"), None),
    "tracker-poc": _poc_source,
    "suite-diff": lambda tmp_path: repr(_run_extractor._build_unified_diff(_patch(CALL, "load();")["files"])),
    "suite-source": _source_window,
    "evidence": lambda tmp_path: _lead(rule_id="r"),
    "evidence-message": lambda tmp_path: _lead(rule_id="r", message='found login(user, "swordfish")'),
}


@pytest.mark.parametrize("report", REPORTS)
def test_every_report_hides_a_password_on_another_line_than_its_call(tmp_path, report):
    text = REPORTS[report](tmp_path)
    assert "swordfish" not in text and "redacted:9 chars" in text.replace("[redacted]", "redacted:9 chars").replace(
        "[REDACTED]", "redacted:9 chars")
    assert "login(" in text


def test_a_log_record_hides_a_password_that_a_message_quotes(tmp_path):
    EventLog(tmp_path / "events.jsonl").write("CHECK", message='line 3: login(user, "swordfish")', reason="invalid password")
    text = (tmp_path / "events.jsonl").read_text(encoding="utf-8")
    assert "swordfish" not in text and "login(user" in text and "invalid password" in text


def _suggestion(new):
    return github_export._build_suggestion_block(
        exact_patch=_patch("start();\n", new), validation_status="build_checked", primary_path="src/a.c",
        primary_start_line=1, primary_end_line=1, source_files=None, dossier_sources=())


def test_a_patch_with_a_hidden_credential_is_no_suggestion_on_github():
    assert "stop();" in _suggestion("stop();\n")[3]
    assert _suggestion('login(user, "swordfish");\n') is None


@pytest.mark.parametrize("change", [
    {"unified_diff": '--- a/src/a.c\n+++ b/src/a.c\n@@ -1,1 +1,1 @@\n-start();\n+login(user, "VALUE");'},
    {"replacement_text": 'login(user, "VALUE");'},
], ids=["diff", "replacement"])
def test_a_patch_with_a_placeholder_is_no_sarif_fix(change):
    def fixes(value):
        fix = {key: text.replace("VALUE", value) for key, text in change.items()}
        return sarif.build_sarif_fixes({"remediation": {"validated": True, **fix}}, primary_uri="src/a.c", primary_line=1)

    assert len(fixes("%s")) == 1
    assert fixes("[redacted]") == fixes("<redacted:9 chars>") == []
