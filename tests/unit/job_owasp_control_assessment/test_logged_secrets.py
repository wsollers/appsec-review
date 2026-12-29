"""Only a function that passes a secret-like value itself to a logging call carries the signal."""
from __future__ import annotations

import pytest

from appsec_review.owasp_workbench.logged_secrets import logs_secret


def signal(body, *, name="Handle", control="V16.2.5", language="c-cpp"):
    record = {"source_subject": {"language": language, "name": name}, "excerpt": f"void {name}() {{\n  {body}\n}}"}
    return logs_secret(control, {"evidence_ids": ["code"]}, {"code": record})


@pytest.mark.parametrize("body", [
    'LOG_WARN("wrong {} {}", request.authToken, session->GetAuthToken());',
    'if (sent != expected) { logger->info("bad", password.c_str()); }',
    'printf("%s", session_id);',
    'LOG(INFO) << "key " << apiKey;',
    'std::cerr << user.emailAddress << 1;',
    'OutputDebugStringA(credentials);',
    'logContext.Add("who", GetPassword());',
])
def test_a_secret_value_in_a_logging_call_is_seen(body):
    assert signal(body)


@pytest.mark.parametrize("body", [
    'LOG_WARN("the password is wrong");',
    'LOG_WARN("size {}", authToken.size());',
    'LOG_WARN("size {}", strlen(password));',
    'LOG_WARN("same {}", authToken == expected);',
    'LOG_WARN("set {}", authToken ? 1 : 0);',
    'LOG_WARN("{}", passwordLength);',
    'LOG_WARN("{}", Hash(password));',
    'LOG_WARN("{}", ERROR_INVALID_PASSWORD);',
    'LOG_WARN("{}", Field::Password);',
    'LOG_WARN("done"); Store(password);',
    'Store(password); // LOG_WARN(password);',
    'Catalog(password);',
])
def test_a_text_a_size_or_a_check_of_a_secret_is_not(body):
    assert not signal(body)


def test_the_token_of_a_parser_is_no_secret():
    assert signal('LOG_WARN("{}", token);', name="Login")
    assert not signal('LOG_WARN("{}", token);', name="ParseExpression")


def test_only_the_question_about_secrets_in_logs_uses_it():
    assert not signal('LOG_WARN("{}", password);', control="V16.4.1")
