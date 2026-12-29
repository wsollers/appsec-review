"""Only a function that passes a secret-like value itself to a logging call carries the signal."""
from __future__ import annotations

from dataclasses import replace

import pytest

from appsec_review.config.owasp import ControlGroups, GroupEffort
from appsec_review.owasp_workbench import evidence
from appsec_review.owasp_workbench.build_files import BuildFiles
from appsec_review.owasp_workbench.control_groups import leave_out
from appsec_review.owasp_workbench.engine import question_ranks
from appsec_review.owasp_workbench.logged_secrets import logs_secret
from appsec_review.owasp_workbench.obligations import PROCEDURES, instantiate
from appsec_review.owasp_workbench.preprocessor import SwitchedOff

from .test_preprocessor import LINUX, build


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


HEADER = """#ifdef QUIET
#define LOG_EVENT(...) ((void)0)
#else
#define LOG_EVENT(...) put_event(__VA_ARGS__)
#endif
"""
LOUD, QUIET = "", "-DQUIET"


@pytest.mark.parametrize("body, options", [
    ("LOG_EVENT(authToken);", (LOUD, QUIET)),
    ("LOG_EVENT(authToken);", (QUIET, QUIET)),
    ("LOG_EVENT(authToken);", (QUIET, "undecided")),
    ("#ifdef SERVER\n  LOG_EVENT(authToken);\n#endif", ("-DSERVER", QUIET)),
    ("#ifdef SERVER\n  LOG_EVENT(authToken);\n#endif", ("-DSERVER -DQUIET", LOUD)),
    ('LOG_EVENT("in"); printf("%s", authToken);', (QUIET, QUIET)),
], ids=["one-build", "none", "undecided", "only-in-one", "off-where-loud", "print"])
def test_a_logged_secret_is_asked_about_first_whatever_the_macros_are(accepted, settings, tmp_path, body, options):
    files = {"app/main.cpp": f'#include "report.h"\nvoid handle(const char *authToken) {{\n  {body}\n}}\n',
             "app/report.h": HEADER}
    if "undecided" in options:
        options = tuple("" if item == "undecided" else item for item in options)
        files["app/report.h"] = "#include LOCAL_OPTIONS\n" + HEADER
        files["other/options.h"] = "#define QUIET 1\n"
    recorded = {name: build(tmp_path / name, LINUX, files, options=option)
                for name, option in zip(("server", "client"), options)}
    boundary = accepted(files, languages=dict.fromkeys(files, "C/C++"))
    made = BuildFiles({name: frozenset(files) for name in recorded}, switched_off=SwitchedOff(list(recorded.values())),
                      recorded=recorded)
    items, _ = evidence.component_evidence(
        boundary.resolver, "api", boundary.files, replace(settings, max_evidence_per_component=20), builds=made)
    rule = next(rule for rule in PROCEDURES if rule.language == "c-cpp" and rule.control == "V16.2.5")
    control = {"family": rule.family, "version": rule.version, "id": rule.control, "text": rule.control_text}
    row = {"row_id": "row", "control_identity": f"{rule.family}:{rule.version}:{rule.control}", "component_id": "api",
           "run_id": "unit-run", "target_id": "target-sha256:" + "1" * 64, "evidence_mode": rule.evidence_mode}
    questions = [item for item in instantiate(control, row, items, max_subjects=20) if item["supported"]]
    assert [item["subject"]["name"] for item in questions] == ["log sink in handle"]
    package = {"control": control, "proof_obligations": questions, "evidence_references": items}
    assert question_ranks(package) == [1]
    assert not leave_out([package], ControlGroups(low=("V16.2.5",), low_effort=GroupEffort.SAMPLE, sample_share=0))


def test_personal_data_without_a_known_rule_leaves_the_question_open():
    """An agreed `satisfied` becomes a fact for other jobs, which do not read the rationale."""
    rule = next(rule for rule in PROCEDURES if rule.language == "c-cpp" and rule.control == "V16.2.5")
    personal, = (text for text in rule.static_limits if "is personal data" in text)
    assert "no failure of this control" in personal and "answer cannot_verify" in personal
    assert any(text.startswith("Personal data in clear without a shown rule") for text in rule.cannot_verify)
    assert all("personal data" in text for text in (rule.support, *rule.satisfied))
