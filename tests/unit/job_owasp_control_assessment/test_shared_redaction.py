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
    "X509_STORE_CTX *copy = X509_STORE_CTX_get1_certs(ctx);",
    "case NET_IPV4_NF_CONNTRACK_TCP_MAX_RETRANS: break;",
    "m_pPrimitive3DProgramTextured->CreateProgram();",
])
def test_code_beside_a_credential_name_is_not_a_secret(line):
    assert evidence.redact(line) == (line, False)


@pytest.mark.parametrize(("line", "secret"), [
    ('if (password == "hunter2")', "hunter2"),
    ('const char *password = "short";', "short"),
    ("API_KEY=opaqueCredential", "opaqueCredential"),
    ("password=correcthorsebatterystaple", "correcthorsebatterystaple"),
    ("Authorization: Bearer abc123456", "abc123456"),
    ('if (token == "Zk39fLq0Xw7Tb2")', "Zk39fLq0Xw7Tb2"),
    ("url = https://svc:pw1@db.example/x", "pw1"),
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
