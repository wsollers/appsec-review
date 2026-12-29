"""A session control is asked only about code that handles an authenticated session."""
from __future__ import annotations

import pytest

from appsec_review.owasp_workbench import c_subjects as c
from appsec_review.owasp_workbench.subject_selection import _parse_c


HANDLES_A_SESSION = {
    "create": "Session *create_session(int user) { return put(user); }",
    "joined-words": "void newsession(int user) { put(user); }",
    "short-noun": "void sess_destroy(struct sess *s) { memset(s, 0, sizeof *s); }",
    "class-method": "void SessionManager::Expire(const std::string &id) { gone(id); }",
    "class-validate": "bool SessionStore::Validate(const std::string &id) { return known(id); }",
    "class-is-expired": "bool Session::IsExpired() const { return expires_ < now(); }",
    "constructor": "UserSession::UserSession(int user) { user_ = user; }",
    "set-timeout": "void SetSessionTimeout(int seconds) { limit = seconds; }",
    "get-or-create": "bool GetOrCreateSession(int user) { return put(user); }",
    "ensures": "State &Server::ensure_session(const Request &r) { return table[r.id]; }",
    "gives-an-id": "void enter(Request &r) { auto &s = sessions_[r.id]; s.session_id = std::to_string(++last_); }",
    "decodes-jwt": "Claims decode_jwt(const char *text) { return claims(text); }",
    "logout": "void logout(int user) { forget(user); }",
    "issue-token": "std::string IssueAccessToken(int user) { return sign(user); }",
    "revoke-token": "void RevokeToken(const std::string &id) { gone(id); }",
    "class-token": "std::string AuthService::CreateToken(int user) { return sign(user); }",
    "random-token": "std::string GenerateToken() { unsigned char b[32]; RAND_bytes(b, 32); return hex(b); }",
    "ticket": "bool validate_ticket(const char *text) { return check(text); }",
    "class-ticket": "bool TicketAuthority::Verify(const Ticket &t) { return t.expires > now() && mac(t); }",
    "erases-one": "void on_leave(int id) { sessions_.erase(id); }",
    "calls-invalidate": "void leave(Context &c) { c.session().Invalidate(); }",
    "calls-revoke": "void leave(Auth &a) { a.token_service().Revoke(id); }",
    "constructs": "int enter(Request &r) { auto s = std::make_shared<UserSession>(r.user); return keep(s); }",
    "deletes": "void drop(Session *s) { delete s; }",
    "writes-expiry": "void keep(struct session *s) { s->last_seen = time(0); }",
    "tests-expiry": "bool live(const Session &s) { if (now() > s.expires_at) { return false; } return true; }",
    "expiry-through-iterator": "bool ok(Request &r) { auto it = sessions_.find(r.id); return it->second.expires > now(); }",
    "expiry-in-loop": "void sweep() { for (auto &[id, s] : sessions_) { if (s.last_seen + idle < now()) dead(id); } }",
    "looks-up": "Session *find_session(const char *id) { for (int i = 0; i < n; i++) if (same(all[i], id)) return &all[i]; return 0; }",
    "class-looks-up": "Session *Store::GetSession(const std::string &id) { auto it = map_.find(id); return &it->second; }",
    "compares-secret": "int who(const char *t) { for (int i = 0; i < n; i++) if (!strcmp(sessions[i].token, t)) return i; return -1; }",
    "compares-member": "bool known(const Session &s, const std::string &given) { return s.token == given; }",
    "sets-cookie": "void enter(Response &r) { r.header(\"Set-Cookie\", \"session=\" + id + \"; HttpOnly\"); }",
    "takes-over-a-token": "void LoginAnswer::Read(const Json &j) { if (j.ok()) { sessionToken = j.at(\"token\"); } }",
    "constructs-and-answers": "void enter(Request &r, Response &a) { auto s = std::make_shared<UserSession>(r.user); a.headers = keep(s); }",
    "type-with-expiry": "struct AuthToken { long expires_at; };",
    "type-with-user": "struct Session { int user_id; char token[33]; };",
    "type-with-subject": "struct SessionState { std::string session_id; std::string role; };",
    "type-with-methods": "class SessionManager { public: void Expire(int id); };",
}

ONLY_MENTIONS_ONE = {
    "id-getter": "std::string Client::GetSessionId() const { return session_id_; }",
    "name-getter": "const char *session_name(const Session *s) { return s->name; }",
    "own-session-getter": "Session *Client::GetSession() const { return session_; }",
    "null-check": "bool has(const Session *s) { return s->id != 0 && s->token != nullptr; }",
    "telemetry-event": "void Telemetry::SendSessionStart(const Session &s) { Event e(\"session\"); e.add(s.id); send(e); }",
    "telemetry-session": "void AnalyticsClient::StartSession() { session_.start(); }",
    "bi-session": "void BiSessionStore::StartSession(int id) { sessions_.insert(id); }",
    "game-session": "void StartGameSession(int id) { put(id); }",
    "network-session": "NetworkSession::NetworkSession(int port) { port_ = port; }",
    "http-client": "Answer Api::GetItem(int id) { auto session = std::make_shared<http::Session>(); session->SetUrl(url(id)); return send(session); }",
    "logs-a-setting": "void Setting::LogOutSetting() { print(name_); }",
    "thread-sign-off": "void Pool::ThreadSignOff(int id) { count_ -= 1; }",
    "local-copy": "void send(Client &c) { std::string sessionToken = c.token(); post(sessionToken); }",
    "data-model": "void SeasonDataModel::SessionStart() { rows_.clear(); }",
    "session-event": "void TrackSessionEvent(int id) { post(\"session\", id); }",
    "session-log": "void log_session(Session *s) { print(\"%s\", s->id); }",
    "tracker-login-view": "void TicketLoginView::OnLoginClicked() { tracker->Login(user, token); RefreshTicket(1); }",
    "tracker-ticket": "void CreateTicket(const char *title) { post(title); }",
    "tracker-close": "void CloseTicket(int number) { put(number); }",
    "tracker-store": "void TicketStore::Verify(int number) { put(number); }",
    "lexer": "Token Lexer::NextToken() { Token t; t.kind = 1; CreateToken(t); return t; }",
    "tokenize": "Tokens tokenize(const char *s) { Tokens tokens; tokens.push_back(s); tokens.clear(); return tokens; }",
    "scanner-token": "Token *new_token(int kind) { Token *t = take(kind); t->text = 0; return t; }",
    "parameter-only": "int read_body(Session *session) { return recv(session->fd, session->buf, 10, 0); }",
    "calls-ensure": "void on_tick(Request &r) { auto &s = ensure_session(r); s.score += 1; }",
    "iterates": "void walk() { for (auto it = sessions.begin(); it != sessions.end(); ++it) { print(it->first); } }",
    "prints-expiry": "void show(const Session &s) { std::cout << s.expires << s.valid; }",
    "frees-a-buffer": "void clean(Session *s) { free(s->scratch); s->buffer.clear(); }",
    "tls": "void SSL_session_reset(void *p) { zero(p); }",
    "other-word": "void possession_reset(void) { zero(); }",
    "plain-cookie-type": "struct Cookie { int id; };",
    "plain-session-type": "struct Session { char name[32]; char *scratch; };",
    "event-type": "struct SessionStartEvent { int user_id; char id[3]; long expires; };",
    "scanner-token-type": "struct Token { int type; const char *text; };",
}


def _only(text: str) -> c.CFunction:
    [item] = c.scan(text + "\n").functions
    return item


@pytest.mark.parametrize("case", sorted(HANDLES_A_SESSION))
def test_code_that_handles_a_session_is_kept_and_its_excerpt_says_so_too(case) -> None:
    code = HANDLES_A_SESSION[case]
    assert c.SESSION_STATE in _only(code).families
    # In a file the same definition is found again when only its excerpt is read, as a citation is.
    text = "int before;\n\n" + code + "\nint after;\n"
    [whole] = c.scan(text).functions
    [excerpt] = c.scan(text[whole.start:whole.end] + "\n").functions
    assert c.SESSION_STATE in whole.families and c.SESSION_STATE in excerpt.families


PHASES = {
    "create": ("void create_session(int user) { put(user); }", "created"),
    "constructor": ("UserSession::UserSession(int user) { user_ = user; }", "created"),
    "issues": ("std::string IssueRefreshToken(int user) { return sign(user); }", "created"),
    "gives-an-id": ("void enter(Request &r) { auto &s = sessions_[r.id]; s.session_id = next(); }", "created"),
    "sets-cookie": ("void enter(Response &r) { r.header(\"Set-Cookie\", \"session=\" + id + \"; HttpOnly\"); }", "created"),
    "regenerates": ("void regenerate_session(Session *s) { put(s); }", "created kept"),
    "refreshes-token": ("void refresh_token(Session *s) { s->token = next(); }", "created kept"),
    "creates-with-expiry": ("void create_session(Session *s) { s->expires_at = now() + 60; }", "created kept"),
    "ensures": ("State &ensure_session(const Request &r) { return table[r.id]; }", "created kept"),
    "session-type": ("struct Session { int user_id; char token[33]; };", "created kept"),
    "validates": ("bool validate_refresh_token(const std::string &t) { return known(t); }", "kept"),
    "is-expired": ("bool Session::IsExpired() const { return expires_ < now(); }", "kept"),
    "touches": ("void keep(struct session *s) { s->last_seen = time(0); }", "kept"),
    "timeout": ("void ResetSessionTimeout(int seconds) { limit = seconds; }", "kept"),
    "expiry-type": ("struct AuthToken { long expires_at; };", "kept"),
    "expires": ("void SessionManager::Expire(const std::string &id) { gone(id); }", "ended kept"),
    "logout": ("void logout(int user) { forget(user); }", "ended"),
    "destructor": ("UserSession::~UserSession() { gone(); }", "ended"),
    "deletes": ("void drop(Session *s) { delete s; }", "ended"),
    "revokes": ("void RevokeRefreshToken(const std::string &id) { gone(id); }", "ended"),
    "clears-cookie": ("void leave(Response &r) { r.header(\"Set-Cookie\", \"session=; Max-Age=0\"); }", "ended"),
    "clears-token": ("void leave(Session *s) { s->token = \"\"; }", "ended"),
    "marks-revoked": ("void leave(Session *s) { s->revoked = true; }", "ended kept"),
    "signs-in": ("void enter(Session *s) { s->authenticated = true; }", "created kept"),
    "signs-out": ("void leave(Session *s) { s->authenticated = false; }", "ended kept"),
    "both": ("void renew(Session *s) { session_close(s); create_session(1); }", "created ended"),
}


@pytest.mark.parametrize("case", sorted(PHASES))
def test_session_code_is_told_apart_by_what_it_does_to_the_session(case) -> None:
    code, expected = PHASES[case]
    assert " ".join(sorted(_only(code).session_phases)) == expected


@pytest.mark.parametrize("case", sorted(HANDLES_A_SESSION))
def test_every_session_subject_is_asked_about_by_some_control(case) -> None:
    text = "int before;\n\n" + HANDLES_A_SESSION[case] + "\nint after;\n"
    [whole] = c.scan(text).functions
    [excerpt] = c.scan(text[whole.start:whole.end] + "\n").functions
    assert whole.session_phases and whole.session_phases == excerpt.session_phases


@pytest.mark.parametrize("case", sorted(ONLY_MENTIONS_ONE))
def test_code_that_only_mentions_a_session_is_not_asked_about(case) -> None:
    item = _only(ONLY_MENTIONS_ONE[case])
    assert c.SESSION_STATE not in item.families and not item.session_phases


def test_a_mention_stays_in_the_record_so_other_controls_send_the_same_request() -> None:
    [item] = _parse_c("int use(Token *token) {\n  if (!token) {\n    return -1;\n  }\n  return token->id;\n}\n")
    assert item.recognized and set(item.families) == {c.ERROR_PATH}
    assert item.record()["recognisers"] == {c.ERROR_PATH: [3], c.SESSION_STATE: [1]}
    [alone] = _parse_c("int use(Token *token) {\n  return token->id;\n}\n")
    assert not alone.recognized


@pytest.mark.parametrize(("name", "logs"), [
    ("LogMessage", True), ("log_message", True), ("LogOnError", True), ("audit_write", True), ("login_audit", True),
    ("login", False), ("LoginUser", False), ("do_logout", False), ("LogicalAnd", False), ("log2", False),
])
def test_only_a_logging_name_is_a_log_sink(name, logs) -> None:
    assert (c.LOG_SINK in _only(f"void work(int n) {{ {name}(n); }}").families) is logs
    assert (c.LOG_SINK in _only(f"void {name}(int n) {{ printf(\"%d\", n); }}").families) is logs


SIGNS_IN = {
    "ticketed-login": ("Request Client::TicketedLogin(const std::string &ticket) { return post(\"/login\", ticket); }", "signed_in"),
    "asks-for-a-ticket": ("Request LoginClient::RequestTicket(const std::string &loginToken) { return post(loginToken); }", "signed_in"),
    "reads-the-answer": ("void LoginClient::Answer::Read(const Json &j) { sessionToken = j.at(\"token\"); }", "signed_in"),
    "authenticates": ("bool authenticate(const char *user, const char *password) { return check(user, password); }", "checked signed_in"),
    "password": ("bool CheckPassword(const char *user, const char *password) { return same(hash(password), user); }", "checked"),
    "compares-tokens": ("void on_unlock(Player &p, Request &r) { if (p.GetAuthToken() == r.authToken) { run(r); } }", "checked"),
    "admits-by-ticket": ("void Server::HandleNewConnection(const Request &r) { add(r.PlatformTicket); }", "checked"),
    "presence-only": ("bool AuthedValidator::Validate(const Headers &h) { return h.has(GetSessionHeaderKey()); }", "checked"),
}

SIGNS_NOBODY_IN = {
    "joins-with-a-session": "bool Push::PushLogin(const std::string &sessionToken) { return connect(sessionToken); }",
    "auth-headers": "Headers Services::GenerateAuthedHeaders(const std::string &sessionToken) { return {{KEY, sessionToken}}; }",
    "hands-a-token-on": "Request Shop::Buy(const std::string &sessionToken) { return post(\"/buy\", GenerateAuthedHeaders(sessionToken)); }",
    "token-getter": "std::string Client::GetAuthToken() const { return authToken_; }",
    "tracker-call": "Answer AuthenticatedApi::GetIssue(int id) { auto s = std::make_shared<http::Session>(); s->SetAuth(token_); return send(s); }",
    "scanner": "bool Lexer::MatchToken(int kind) { return token_.kind == kind; }",
    "login-view": "void LoginView::OnLogin() { client->Login(user, password); }",
    "login-queue": "void LoginQueue::PushLogin(const Ticket &ticket) { items_.push_back(ticket); }",
    "error-text": "Error ErrAuthTokenMismatch(const std::string &token) { return {code, token}; }",
    "null-token": "bool ready(Client &c) { return c.authToken == nullptr; }",
    "no-credential": "void OnLogin(int user) { players_ += 1; }",
    "outgoing": "void NetClient::RequestConnection(const std::string &ticket) { send(ticket); }",
    "transport-handshake": "void Handshake::HandleHello(const Message &m) { cookie_ = m.cookie; }",
    "device": "void Pad::OnConnectionChanged(int id) { unregister(token_); }",
}


@pytest.mark.parametrize("case", sorted(SIGNS_IN))
def test_sign_in_code_is_recognised_in_a_file_and_in_its_excerpt(case) -> None:
    code, expected = SIGNS_IN[case]
    text = "int before;\n\n" + code + "\nint after;\n"
    [whole] = c.scan(text).functions
    [excerpt] = c.scan(text[whole.start:whole.end] + "\n").functions
    assert c.SIGN_IN in whole.families and c.SIGN_IN in excerpt.families
    assert " ".join(sorted(whole.sign_in_phases)) == " ".join(sorted(excerpt.sign_in_phases)) == expected


@pytest.mark.parametrize("case", sorted(SIGNS_NOBODY_IN))
def test_code_around_a_sign_in_is_not_taken_for_one(case) -> None:
    item = _only(SIGNS_NOBODY_IN[case])
    assert c.SIGN_IN not in item.families and not item.sign_in_phases
