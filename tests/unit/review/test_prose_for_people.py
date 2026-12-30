"""Text for people hides a short or plain password; text for a model request keeps the bytes its answer is found by."""
from __future__ import annotations

import json

import pytest

from appsec_review.observability.events import EventLog, redact_secret_text
from appsec_review.review.secret_redaction import (
    redact_code_for_people, redact_message_for_people, redact_prose_for_people, redact_prose_for_request,
    redact_source_for_people,
)

# Each value stays readable in a request today (T-180).
SHORT_OR_PLAIN = (
    ("password=x", "=x"),
    ("password=secret", "=secret"),
    ("leaked config: password = super_secret_fixture_pw", "super_secret_fixture_pw"),
    ("the server runs with DB_PASSWORD=hunter", "hunter"),
)
NO_LITERAL = (
    "password = get_password()",
    "password = config.password",
    "password = args->password",
    "read(fd, password = &buf)",
    "password = ${DB_PASSWORD}",
    "password = os.environ['DB_PASSWORD']",
    "password: string",
    "The password: read from the file, never logged.",
    "worker_failed: ModelTokenCapExceeded: model_token_cap",
    "auth: missing",
    "std::password::reset clears it",
    "if (password == NULL) return;",
)


@pytest.mark.parametrize("text, literal", SHORT_OR_PLAIN, ids=[text[:24] for text, _ in SHORT_OR_PLAIN])
def test_a_password_after_its_name_is_hidden_from_people_and_a_request_keeps_its_bytes(text, literal):
    for redact in (redact_prose_for_people, redact_message_for_people):
        assert literal not in redact(text)
        assert "<redacted:" in redact(text)
    assert redact_prose_for_request(text) == text


@pytest.mark.parametrize("text", NO_LITERAL, ids=lambda text: ascii(text)[1:25])
def test_code_and_sentences_that_only_name_a_password_stay_readable(text):
    assert redact_prose_for_people(text) == text
    assert redact_code_for_people(text) == text
    assert redact_source_for_people(text) == text


LINE_REFERENCES = (
    "src/net/auth.c:120-134", "token.cpp:12:5", "passwd.c:L12", "passwd.c:L12-L20", "auth.c:120",
    "passwd.c:1234", "src/token_count.c:120-134", "see (auth.c:120-134): no check", "`passwd.c:L120-L134`",
)
NOT_LINE_REFERENCES = (
    ("password: 1234-5678", "1234-5678"),
    ("password.c: 1234-5678", "1234-5678"),
    ("db.password:1234-5678", "1234-5678"),
    ("secret.key:1234-5678", "1234-5678"),
    ("pwd: 12:34", "12:34"),
    ("token.c:hunter2!x", "hunter2!x"),
)


def _logged(tmp_path, text):
    log = EventLog(tmp_path / "events.jsonl")
    log.write("CHECK", message=text)
    return json.loads((tmp_path / "events.jsonl").read_text(encoding="utf-8"))["message"]


@pytest.mark.parametrize("text", LINE_REFERENCES)
def test_a_line_reference_after_a_file_named_for_a_credential_stays_readable(tmp_path, text):
    shown = (redact_prose_for_people(text), redact_message_for_people(text), redact_code_for_people(text))
    assert (*shown, _logged(tmp_path, text), redact_prose_for_request(text)) == (text,) * 5


@pytest.mark.parametrize("text, value", NOT_LINE_REFERENCES, ids=[text for text, _ in NOT_LINE_REFERENCES])
def test_a_value_that_only_resembles_a_line_reference_is_hidden(tmp_path, text, value):
    for shown in (redact_prose_for_people(text), redact_message_for_people(text), _logged(tmp_path, text)):
        assert value not in shown and "<redacted:" in shown
    assert redact_prose_for_request(text) == text


def test_source_in_a_report_hides_a_literal_that_reads_like_a_constant_and_keeps_other_text():
    source = 'key = lookup(name);\nstatic const char *password = "PRIVATE_BUILD_VALUE";\nhash = "' + "ab" * 32 + '";\n'
    assert redact_source_for_people(source) == source.replace("PRIVATE_BUILD_VALUE", "<redacted:19 chars>")


def test_inline_code_hides_the_literal_and_keeps_the_expression():
    text = 'It sets `password = "hunter2"` before `password = get_password()`.'
    assert redact_prose_for_people(text) == 'It sets `password = "<redacted:7 chars>"` before `password = get_password()`.'


def test_a_log_record_hides_the_password_and_keeps_identities(tmp_path):
    digest = "c0ffee" * 10 + "beef"
    log = EventLog(tmp_path / "events.jsonl")
    log.write("CHECK", message="login failed: password=hunter", reason="retry with password = winter",
              rows=[{"note": "passwd=autumn"}], identity=f"asr:claim:{digest}", source=f"key {digest}")
    text = (tmp_path / "events.jsonl").read_text(encoding="utf-8")
    record = json.loads(text)
    assert not any(value in text for value in ("hunter", "winter", "autumn"))
    assert record["identity"] == f"asr:claim:{digest}" and record["source"] == f"key {digest}"


def test_the_rule_shared_with_recorded_answers_is_unchanged():
    assert redact_secret_text("password=hunter") == "password=hunter"
