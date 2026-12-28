"""Sign-in code and code that uses cryptography is recognised and gets the questions of its own chapters."""
from __future__ import annotations

import pytest

from appsec_review.owasp_workbench import c_subjects as c
from appsec_review.owasp_workbench import crypto_code as k
from appsec_review.owasp_workbench import evidence as evidence_module
from appsec_review.owasp_workbench import login_code as g
from appsec_review.owasp_workbench.evidence import component_evidence

from .test_request_code import HANDLER, _package

SESSION_ID = """std::string MakeSessionId() {
  std::mt19937 generator(std::random_device{}());
  return ToText(generator());
}
"""
PARSER = "int parse_size(const char *text) {\n  char copy[8];\n  strcpy(copy, text);\n  return atoi(copy);\n}\n"


def phases(text: str, family: str) -> set[str]:
    return {phase for item in c.scan(text).functions for phase in item.apart_phases.get(family, ())}


@pytest.mark.parametrize("text, expected", [
    ("bool Accounts::CheckPassword(const User& user, const Text& given) {\n  return user.hash == Hash(given);\n}\n",
     {g.GUESSED}),
    ("bool Login(const Text& username, const Text& pw) {\n  if (username == \"admin\") return true;\n"
     "  return Ask(username, pw);\n}\n", {g.BUILT_IN}),
    ("void Client::Login(const Ticket& ticket) {\n  if (settings.allowFakeLogin) {\n    Welcome();\n    return;\n  }\n"
     "  service.Login(ticket);\n}\n", {g.WAY_AROUND}),
    ("User* FindUser(const Text& externalUserId, int platform) {\n  return table.Find(externalUserId);\n}\n",
     {g.PROVIDER}),
    ("bool VerifyLoginTicket(const Ticket& ticket) {\n  return ticket.expires > Now();\n}\n", {g.ASSERTION}),
], ids=["password", "built-in", "way-around", "provider", "assertion"])
def test_sign_in_code_is_recognised_with_what_it_shows(text, expected) -> None:
    assert phases(text, c.LOGIN_CHECK) == expected


@pytest.mark.parametrize("text", [
    "bool CheckPasswordLength(const Text& password) {\n  return password.size() > 7;\n}\n",
    "bool Parser::CheckToken(const Token& token) {\n  return token.kind == kName;\n}\n",
    "User* FindUser(int userId) {\n  return table.Find(userId);\n}\n",
    "void ShowMenu(const Text& user) {\n  if (user == \"guest\") Hide();\n}\n",
], ids=["length", "parser", "one-provider", "display"])
def test_code_that_decides_nothing_about_an_identity_is_not_asked(text) -> None:
    assert phases(text, c.LOGIN_CHECK) == set()


@pytest.mark.parametrize("text, expected", [
    (SESSION_ID, {k.RANDOM}),
    ("void Seal(Box& box) {\n  EVP_EncryptInit_ex(box.ctx, EVP_aes_128_gcm(), 0, box.key, box.iv);\n}\n", {k.ENCRYPTS}),
    ("bool Choose(Box& box) {\n  return BCryptSetProperty(box.a, BCRYPT_CHAINING_MODE, BCRYPT_CHAIN_MODE_GCM, 32, 0) == 0;\n}\n",
     {k.ENCRYPTS}),
    ("void Choose(Box& box) {\n  box.cipher = EVP_des_ede3_cbc();\n}\n", {k.ENCRYPTS}),
    ("bool Open(Box& box) {\n  return BCryptDecrypt(box.key, box.data, box.size) == 0;\n}\n", {k.DECRYPTS}),
    ("void Seal(Box& box) {\n  EVP_EncryptInit_ex(box.ctx, EVP_aes_128_ecb(), 0, box.key, 0);\n}\n",
     {k.ENCRYPTS, k.WEAK_MODE}),
    ("void Obfuscate(char* text, int size) {\n  for (int i = 0; i < size; ++i) text[i] ^= 0x5a;\n}\n", {k.OWN_CIPHER}),
    ("void Sign(const Text& body, const Text& secretKey) {\n  HMAC(EVP_md5(), secretKey.data(), 16, body.data());\n}\n",
     {k.HASHES}),
    ("bool Check(const Text& authToken, const Text& given) {\n  return strcmp(authToken.c_str(), given.c_str()) == 0;\n}\n",
     {k.COMPARES}),
    ("void Connect(SSL_CTX* ctx) {\n  SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, nullptr);\n}\n", {k.TRUSTS}),
], ids=["random", "encrypts", "chooses-mode", "chooses-cipher", "decrypts", "weak-mode", "own-cipher", "hashes", "compares", "trusts"])
def test_code_that_protects_something_is_recognised_with_what_it_does(text, expected) -> None:
    assert phases(text, c.CRYPTOGRAPHY) == expected


@pytest.mark.parametrize("text", [
    "uint32_t HashFile(const File& file) {\n  return MD5(file.data(), file.size(), nullptr);\n}\n",
    "uint32_t Crc(const char* data, int n) {\n  uint32_t c = 0;\n  while (n--) c ^= *data++;\n  return c;\n}\n",
    "void Retry() {\n  int delay = rand() % 100;\n  Sleep(delay);\n}\n",
    "bool SameToken(const Token& a, const Token& b) {\n  return strcmp(a.text, b.text) == 0;\n}\n",
    "void Connect(SSL_CTX* ctx) {\n  SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, nullptr);\n}\n",
], ids=["file-hash", "checksum", "delay", "parser", "checks-certificate"])
def test_checksums_and_chance_that_protect_nothing_are_not_asked(text) -> None:
    assert phases(text, c.CRYPTOGRAPHY) == set()


def test_each_family_reaches_only_the_questions_of_its_own_chapter(accepted, settings) -> None:
    files = {"src/size.cpp": PARSER, "src/move.cpp": HANDLER, "src/id.cpp": SESSION_ID}
    fixture = accepted(files, languages=dict.fromkeys(files, "C++"))
    evidence, _ = component_evidence(fixture.resolver, "api", fixture.files, settings)

    def shown(control: str) -> set[str]:
        return {item["source_subject"]["name"] for item in _package(fixture, evidence, control)["evidence_references"]}

    assert "MakeSessionId" in shown("V11.5.1") and "MoveBoxMsg::Execute" not in shown("V11.5.1")
    assert "MoveBoxMsg::Execute" in shown("V8.3.1") and "MakeSessionId" not in shown("V8.3.1")
    [asked] = [item for item in _package(fixture, evidence, "V11.5.1")["proof_obligations"] if item["supported"]]
    assert asked["subject"]["source_subject"]["name"] == "MakeSessionId"
    [none] = _package(fixture, evidence, "V11.3.2")["proof_obligations"]
    assert none["supported"] is False and "encrypting data" in str(none)


def test_every_family_has_places_of_its_own(accepted, settings, monkeypatch) -> None:
    monkeypatch.setattr(evidence_module, "_MAX_APART_SUBJECTS", 2)
    text = "void Seal(Box& box) {\n  BCryptEncrypt(box.key, box.data, box.size);\n}\n"
    files = {f"src/{kind}{number}.cpp": body for number in range(3) for kind, body in (("seal", text), ("move", HANDLER))}
    fixture = accepted(files, languages=dict.fromkeys(files, "C++"))
    left_out: dict[str, int] = {}
    evidence, _ = component_evidence(fixture.resolver, "api", fixture.files, settings, omitted_by_kind=left_out)
    assert left_out == {c.REMOTE_REQUEST: 1, c.CRYPTOGRAPHY: 1}
    assert len(evidence) == 4
