"""T-5013: the C/C++ scanner names complete definitions and the recogniser families inside them.

Positive and negative snippets per family; no model, no index, no file system. The scanner is what makes a
C/C++ subject re-derivable from the excerpt bytes alone, so these tests pin its exact spans and lines.
"""
from __future__ import annotations

import time

import pytest

from appsec_review.owasp_workbench import c_subjects as c
from appsec_review.owasp_workbench import evidence
from appsec_review.owasp_workbench.subject_selection import C_CPP


SERVER = (
    "// Request handling for the smoke server.\n"                       # 1
    "#include <cstdio>\n"                                                 # 2
    "#include <sys/socket.h>\n"                                           # 3
    "\n"                                                                  # 4
    "namespace {\n"                                                       # 5
    "const char *const kRoot = \"/var/lib/smoke\";  // comment with { brace\n"  # 6
    "}  // namespace\n"                                                   # 7
    "\n"                                                                  # 8
    "struct Session {\n"                                                  # 9
    "  char name[32];\n"                                                  # 10
    "  char *scratch;\n"                                                  # 11
    "};\n"                                                                # 12
    "\n"                                                                  # 13
    "/* Writes one line to the log; the client supplies the line. */\n"   # 14
    "void log_message(const char *fmt) {\n"                               # 15
    "  printf(fmt);\n"                                                    # 16
    "  putchar('\\n');\n"                                                 # 17
    "}\n"                                                                 # 18
    "\n"                                                                  # 19
    "long serve_file(const char *name, char *out, size_t cap) {\n"        # 20
    "  char path[512];\n"                                                 # 21
    "  snprintf(path, sizeof(path), \"%s/%s\", kRoot, name);\n"           # 22
    "  FILE *file = fopen(path, \"rb\");\n"                               # 23
    "  if (file == nullptr) {\n"                                          # 24
    "    return -1;\n"                                                    # 25
    "  }\n"                                                               # 26
    "  size_t n = fread(out, 1, cap, file);\n"                            # 27
    "  fclose(file);\n"                                                   # 28
    "  return (long)n;\n"                                                 # 29
    "}\n"                                                                 # 30
    "\n"                                                                  # 31
    "int handle_request(char *line, int sock, Session *session) {\n"      # 32
    "  char cmd[640];\n"                                                  # 33
    "  snprintf(cmd, sizeof(cmd), \"/usr/libexec/report %s\", line);\n"   # 34
    "  FILE *pipe = popen(cmd, \"r\");\n"                                 # 35
    "  unsigned size = (unsigned)line[0] * (unsigned)line[1];\n"          # 36
    "  unsigned char *pixels = (unsigned char *)malloc(size);\n"          # 37
    "  memcpy(pixels, line + 2, size);\n"                                 # 38
    "  free(pixels);\n"                                                   # 39
    "  session->scratch[0] = '\\0';\n"                                    # 40
    "  log_message(line);\n"                                              # 41
    "  return 200;\n"                                                     # 42
    "}\n"                                                                 # 43
    "\n"                                                                  # 44
    "int serve_once(int sock) {\n"                                        # 45
    "  static char line[1024];\n"                                         # 46
    "  ssize_t n = recv(sock, line, sizeof(line) - 1, 0);\n"              # 47
    "  if (n <= 0) {\n"                                                   # 48
    "    return -1;\n"                                                    # 49
    "  }\n"                                                               # 50
    "  return handle_request(line, sock, nullptr);\n"                     # 51
    "}\n"                                                                 # 52
)


def by_name(text: str) -> dict[str, c.CFunction]:
    return {item.name: item for item in c.scan(text).functions}


def test_scan_names_complete_definitions_with_exact_line_spans() -> None:
    scan = c.scan(SERVER)
    assert scan.gaps == ()
    assert [(item.kind, item.name, item.first, item.last) for item in scan.functions] == [
        ("type", "Session", 9, 12), ("function", "log_message", 15, 18), ("function", "serve_file", 20, 30),
        ("function", "handle_request", 32, 43), ("function", "serve_once", 45, 52)]


def test_families_and_lines_match_the_recognised_calls() -> None:
    functions = by_name(SERVER)
    assert functions["Session"].families == {}
    assert functions["log_message"].families == {c.FORMAT_SINK: (16,), c.LOG_SINK: (16, 17)}
    assert functions["serve_file"].families == {c.ERROR_PATH: (25,), c.FILE_PATH: (23,), c.INPUT_ENTRY: (27,)}
    assert functions["serve_file"].entries == (27,)
    assert functions["handle_request"].families == {
        c.ALLOCATION_SIZE: (37,), c.COMMAND_SINK: (35,), c.COPY_SINK: (38,), c.LOG_SINK: (41,),
        c.MEMORY_RELEASE: (39,)}
    assert functions["handle_request"].mentions == {c.SESSION_STATE: (32,)}
    assert functions["serve_once"].families == {c.ERROR_PATH: (49,), c.INPUT_ENTRY: (47,)}


@pytest.mark.parametrize(("family", "positive", "negative"), [
    (c.INPUT_ENTRY, "int main(int argc, char **argv) {\n  return argv[1][0];\n}\n",
     "int f(int n) {\n  return n;\n}\n"),
    (c.INPUT_ENTRY, "int g(void) {\n  char *v = getenv(\"X\");\n  return v != 0;\n}\n",
     "int g(void) {\n  // getenv(\"X\") in a comment\n  const char *s = \"getenv(X)\";\n  return s[0];\n}\n"),
    (c.COMMAND_SINK, "void t(const char *a) {\n  system(a);\n}\n", "void t(const char *a) {\n  puts(a);\n}\n"),
    (c.SQL_SINK, "void q(sqlite3 *d, const char *t) {\n  sqlite3_exec(d, t, 0, 0, 0);\n}\n",
     "void q(sqlite3 *d) {\n  sqlite3_exec(d, \"VACUUM\", 0, 0, 0);\n}\n"),
    (c.FORMAT_SINK, "void l(const char *m) {\n  fprintf(stderr, m);\n}\n",
     "void l(const char *m) {\n  fprintf(stderr, \"%s\", m);\n}\n"),
    (c.FORMAT_SINK, "void l(char *b, const char *m) {\n  snprintf(b, 8, m);\n}\n",
     "void l(char *b, const char *m) {\n  snprintf(b, 8, \"%s\", m);\n}\n"),
    (c.COPY_SINK, "void p(char *s) {\n  char b[8];\n  strcpy(b, s);\n}\n",
     "void p(char *s) {\n  char b[8];\n  strlcpy(b, s, sizeof b);\n}\n"),
    (c.ALLOCATION_SIZE, "void *a(unsigned w, unsigned h) {\n  return malloc(w * h);\n}\n",
     "void *a(void) {\n  void *x = malloc(64);\n  return realloc(x, sizeof(int) * 4);\n}\n"),
    (c.ALLOCATION_SIZE, "int *a(int n) {\n  return new int[n];\n}\n", "int *a(void) {\n  return new int[4];\n}\n"),
    (c.MEMORY_RELEASE, "void r(void *p) {\n  free(p);\n}\n", "void r(void *p) {\n  (void)p;\n}\n"),
    (c.MEMORY_RELEASE, "void r(int *p) {\n  delete[] p;\n}\n", "void r(int *p) {\n  *p = 0;\n}\n"),
    (c.FILE_PATH, "int o(const char *n) {\n  return open(n, 0);\n}\n", "int o(void) {\n  return open(\"/etc/motd\", 0);\n}\n"),
    (c.FILE_PATH, "bool o(const std::string &n) {\n  std::ifstream in(n);\n  return in.good();\n}\n",
     "bool o() {\n  std::ifstream in(\"fixed.txt\");\n  return in.good();\n}\n"),
    (c.SESSION_STATE, "void session_reset(void) {\n}\n", "void frame_reset(void) {\n}\n"),
    (c.SESSION_STATE, "void end(Session *s) {\n  delete s;\n}\n", "int use(Token *token) {\n  return token->id;\n}\n"),
    (c.SESSION_STATE, "struct Session {\n  long expires_at;\n};\n", "struct Cookie {\n  int id;\n};\n"),
    (c.LOG_SINK, "void w(const char *m) {\n  syslog(LOG_INFO, \"%s\", m);\n}\n", "void w(const char *m) {\n  puts(m);\n}\n"),
    (c.LOG_SINK, "void audit_write(const char *m) {\n  puts(m);\n}\n", "void write_all(const char *m) {\n  puts(m);\n}\n"),
    (c.LOG_SINK, "void w(const char *m) {\n  std::cerr << m;\n}\n", "void w(const char *m) {\n  std::cout << m;\n}\n"),
    (c.ERROR_PATH, "int e(int x) {\n  if (x) {\n    return -1;\n  }\n  return 0;\n}\n", "int e(int x) {\n  return x + 1;\n}\n"),
    (c.ERROR_PATH, "void e(int x) {\n  if (x) {\n    abort();\n  }\n}\n", "void e(int x) {\n  (void)x;\n}\n"),
], ids=lambda value: value.split("/")[0] if isinstance(value, str) and value.endswith("/1") else None)
def test_each_family_has_a_positive_and_a_negative_snippet(family: str, positive: str, negative: str) -> None:
    [item] = c.scan(positive).functions
    assert family in item.families, item.families
    [other] = c.scan(negative).functions
    assert family not in other.families, other.families


def test_blanking_keeps_offsets_and_hides_literals_comments_and_preprocessor() -> None:
    text = "#define X \"{\"\n/* { */ int f() { const char *s = \"}\"; char c = '{'; return 0; } // }\n"
    blanked = c.blank(text)
    assert len(blanked) == len(text) and blanked.count("\n") == text.count("\n")
    assert blanked.count("{") == 1 and blanked.count("}") == 1
    [item] = c.scan(text).functions
    assert (item.name, item.first, item.last) == ("f", 2, 2)


def test_members_namespaces_and_qualifiers_are_scanned_and_named() -> None:
    text = (
        "namespace app {\n"
        "struct Handler {\n"
        "  virtual ~Handler() {}\n"
        "  virtual void handle(char *dst, const char *src) = 0;\n"
        "};\n"
        "struct CopyHandler : Handler {\n"
        "  CopyHandler() : Handler() {}\n"
        "  void handle(char *dst, const char *src) override { strcpy(dst, src); }\n"
        "  int size() const noexcept { return 0; }\n"
        "};\n"
        "}  // namespace app\n"
        "extern \"C\" {\n"
        "int c_entry(void) { return 0; }\n"
        "}\n"
        "template <typename T> T first(T *items) { return items[0]; }\n"
        "auto lambda = [](int x) { return x; };\n"
        "int table[] = {1, 2, 3};\n"
    )
    scan = c.scan(text)
    names = [(item.kind, item.name, item.first) for item in scan.functions]
    assert names == [
        ("type", "Handler", 2), ("function", "Handler::~Handler", 3), ("type", "CopyHandler", 6),
        ("function", "CopyHandler::CopyHandler", 7), ("function", "CopyHandler::handle", 8),
        ("function", "CopyHandler::size", 9), ("function", "c_entry", 13), ("function", "first", 15)]
    assert scan.gaps == ()
    assert c.COPY_SINK in by_name(text)["CopyHandler::handle"].families


def test_unbalanced_braces_and_unknown_block_heads_are_named_gaps_not_subjects() -> None:
    scan = c.scan("int f(void) {\n  return 0;\n")
    assert scan.functions == () and scan.gaps == ("unbalanced braces after line 1; later definitions unscanned",)
    scan = c.scan("PRE_HOOK {\n  int x;\n}\nint g(void) { return 1; }\n")
    assert [item.name for item in scan.functions] == ["g"]
    assert scan.gaps == ("line 1: unrecognised block head; 1 block omitted",)


def test_parsed_files_stay_within_their_bound_and_a_dropped_one_reads_the_same(monkeypatch) -> None:
    files = {name: f"int {name}(int a) {{\n  return a;\n}}\n".encode() for name in ("one", "two", "six")}
    size = len(files["one"])
    resolver = evidence.EvidenceResolver.__new__(evidence.EvidenceResolver)
    resolver.reads_late = True
    resolver._subject_cache, resolver._late_cache = evidence._ParsedFiles(2 * size), evidence._ParsedFiles(2 * size)
    parsed, parse = [], evidence.parse_subjects
    monkeypatch.setattr(evidence, "parse_subjects", lambda text, **kw: parsed.append(text[4:7]) or parse(text, **kw))

    def read(name: str):
        return (resolver._subjects(files[name], name, C_CPP), resolver._late_subjects(files[name], name))

    first = {name: read(name) for name in ("one", "two", "one", "six")}
    assert parsed == ["one", "two", "six"]  # "two" was used least recently, so it was dropped.
    assert {name: read(name) for name in ("one", "six", "two")} == first
    assert parsed == ["one", "two", "six", "two"]
    assert resolver._subject_cache.size == resolver._late_cache.size == 2 * size


def test_normalized_identity_ignores_layout_and_comments_but_not_tokens() -> None:
    [first] = c.scan("int f(int a) {\n  return a;  // one\n}\n").functions
    [second] = c.scan("\n\nint f(int a)\n{\n    return a; /* two */\n}\n").functions
    [third] = c.scan("int f(int a) {\n  return a + 1;\n}\n").functions
    one = c.normalized("int f(int a) {\n  return a;  // one\n}\n", first)
    two = c.normalized("\n\nint f(int a)\n{\n    return a; /* two */\n}\n", second)
    assert one == two != c.normalized("int f(int a) {\n  return a + 1;\n}\n", third)


@pytest.mark.parametrize(("path", "language", "expected"), [
    ("src/a.c", "C", True), ("src/a.cpp", "C++", True), ("src/a.h", "C/C++", True), ("src/a.cc", None, True),
    ("src/a.py", "Python", False), ("src/a.c", "Rust", False), ("src/a.js", "JavaScript", False), ("README", None, False),
])
def test_is_c_source_reads_suffix_and_declared_language(path: str, language: str | None, expected: bool) -> None:
    assert c.is_c_source(path, language) is expected


def sql_sites(*body: str) -> tuple[tuple[int, ...], tuple[int, ...]]:
    """Recognised and query lines of a function whose body starts on line 2."""
    text = "\n".join(("void f(Db *handle, const std::string &name) {", *body, "}", ""))
    [item] = c.scan(text).functions
    return item.families.get(c.SQL_SINK, ()), item.query_lines


@pytest.mark.parametrize("call", [
    "sqlite3_exec(handle, name.c_str(), 0, 0, 0);",
    "auto *result = ::PQexec(handle, name.c_str());",
    "SQLExecDirectW(handle, name.data(), SQL_NTS);",
    "auto rows = link->executeQuery(name);",
    "auto prepared = pool.link().prepareStatement(name);",
    "rows[i]->executeUpdate(name);",
    "statement->execute(name);",
    "sqlhelpers::ExecuteUpdate(transaction, name);",
    "sqlhelpers::ExecuteUpdate(transaction);",
    "sqlhelpers::ExecuteUpdate(transaction, \"UPDATE t SET a = '%s'\", name);",
    "link->executeQuery(\"SELECT a FROM t WHERE b = '\" + name + \"'\");",
    "sqlite3_exec(handle, \"DELETE FROM \" TABLE_NAME, 0, 0, 0);",
])
def test_sql_execution_with_a_text_that_is_not_visibly_constant_is_a_site(call: str) -> None:
    assert sql_sites(call)[0] == (2,)


@pytest.mark.parametrize("call", [
    "threadPool.execute(task);",
    "pool->execute([&] { run(name); });",
    "handler->Execute(message);",
    "messageHandler.Execute(name);",
    "randomEngine.execute(name);",
    "engine->execute(seed);",
    "scriptEngine->Execute(name);",
    "script.execute(name);",
    "Execute(name);",
    "executeQuery(name);",
    "SearchIndex::ExecuteQuery(name);",
    "// sqlite3_exec(handle, name)",
    "log(\"sqlite3_exec(handle, name)\");",
])
def test_execution_without_database_evidence_is_not_a_sql_site(call: str) -> None:
    assert sql_sites(call) == ((), ())


def test_a_function_that_defines_a_sql_helper_is_not_a_call_to_it() -> None:
    [item] = c.scan("int sqlhelpers::ExecuteUpdate(Tx &tx, const std::string &q) {\n  return 0;\n}\n").functions
    assert c.SQL_SINK not in item.families


@pytest.mark.parametrize(("body", "sites"), [
    (("std::string query = \"SELECT a FROM t WHERE b = '\" + name;", "query += \"'\";", "link->executeQuery(query);"),
     ((4,), (2, 3))),
    (("char query[200];", "snprintf(query, sizeof(query), \"SELECT %s\", name.c_str());", "mysql_query(handle, query);"),
     ((4,), (2, 3))),
    (("std::ostringstream query;", "query << \"SELECT \" << name;", "", "link->executeQuery(query.str());"),
     ((5,), (2, 3, 5))),
    (("std::string query;", "query.append(name);", "sqlhelpers::ExecuteUpdate(transaction, query);"), ((4,), (2, 3))),
], ids=["joined", "formatted", "streamed", "appended"])
def test_query_lines_show_where_the_text_is_built(body, sites) -> None:
    assert sql_sites(*body) == sites


@pytest.mark.parametrize("body", [
    ("sqlite3_prepare_v2(handle, \"SELECT a FROM t \"", "  \"WHERE b = ?\", -1, &row, 0);"),
    ("link->prepareStatement(R\"(SELECT a FROM t WHERE b = ?)\");",),
    ("const char *query = \"SELECT a FROM t WHERE b = ?\";", "sqlite3_prepare_v2(handle, query, -1, &row, 0);"),
    ("sqlhelpers::ExecuteUpdate(transaction, \"DELETE FROM t\");",),
    ("statement->setString(1, name);", "statement->executeUpdate();", "statement->execute();"),
], ids=["literals", "raw-literal", "constant-variable", "helper-literal", "bound-parameters"])
def test_constant_text_and_prepared_execution_are_not_questions(body) -> None:
    assert sql_sites(*body) == ((), ())


@pytest.mark.parametrize("body", [
    ("const char *query = \"SELECT 1\";", "if (all) query = name.c_str();", "sqlite3_exec(handle, query, 0, 0, 0);"),
    ("{ const char *query = \"SELECT 1\"; }", "", "sqlite3_exec(handle, query, 0, 0, 0);"),
    ("const std::string query = \"SELECT \" + name;", "", "link->executeQuery(query);"),
    ("char query[] = \"SELECT 1\";", "patch(query, name);", "sqlite3_exec(handle, query, 0, 0, 0);"),
    ("const char *query = \"SELECT 1\";", "choose(&query, name);", "sqlite3_exec(handle, query, 0, 0, 0);"),
], ids=["reassigned", "out-of-scope", "joined", "not-const", "address-taken"])
def test_a_variable_that_can_change_stays_a_question(body) -> None:
    assert sql_sites(*body)[0] == (4,)


def test_session_types_are_found_across_a_long_comment_without_slowing_down() -> None:
    comment = "/*" + "x" * 20_000 + "*/"
    started = time.perf_counter()
    functions = by_name(
        f"int plain(Frame {comment} count) {{\n  long {comment} 7;\n  return 0;\n}}\n"
        f"int held(Token {comment} * {comment} & {comment} token) {{\n  return 0;\n}}\n")
    assert time.perf_counter() - started < 5
    assert c.SESSION_STATE not in functions["plain"].mentions
    assert c.SESSION_STATE in functions["held"].mentions


def test_the_subjects_and_the_gaps_of_one_file_share_one_scan(monkeypatch):
    from appsec_review.owasp_workbench.subject_selection import C_CPP, parse_gaps, parse_subjects

    scans, result = [], c.CScan
    monkeypatch.setattr(c, "CScan", lambda *args, **kwargs: scans.append(1) or result(*args, **kwargs))
    text = SERVER + "// a text no other test scans\n"
    subjects = parse_subjects(text, language=C_CPP)
    parse_gaps(text, language=C_CPP)
    assert {item.name for item in subjects} >= {"log_message", "serve_file"}
    assert len(scans) == 1


def file_path_lines(text: str, name: str = "f") -> tuple[int, ...]:
    return by_name(text)[name].families.get(c.FILE_PATH, ())


@pytest.mark.parametrize("statement", [
    "remove(p);", "::remove(p);", "std::remove(p);", "std::remove(p.c_str());", "return ::remove(p);",
    "std::filesystem::remove(p, ec);", "fs::rename(p, q);", "FileTools::remove(p);", "if (access(p, R_OK) != 0) return;",
    "if (ok && !access(p, mode)) return;", "rename(p, q);", "IGNORE(remove(p));", "MUST_CHECK remove(p);",
    "if (ok) remove(p);", "else_case: remove(p);", "stat(p, &st);", "struct stat st; stat(p, &st);", "open(p);",
    "int fd = open(p, O_RDONLY, 0600);", "x = 0 > ::remove(p);", "handle h(fopen(p, mode));", "items.each([&] { remove(p); });",
])
def test_a_call_that_can_be_a_file_operation_is_a_file_path_site(statement: str) -> None:
    assert file_path_lines("void f(const char *p, const char *q) {\n" + statement + "\n}\n") == (2,)


@pytest.mark.parametrize("statement", [
    "_wfopen(p, mode);", "fopen_s(&file, p, mode);", "_access(p, 0);", "::_waccess(p, 0);", "_wremove(p);", "_unlink(p);",
    "_open(p, flags);", "_wrename(p, q);", "_fullpath(full, p, size);",
])
def test_the_underscore_wide_and_checked_forms_are_file_path_sites(statement: str) -> None:
    assert file_path_lines("void f(const wchar_t *p, const wchar_t *q) {\n" + statement + "\n}\n") == (2,)


@pytest.mark.parametrize("statement", ["fopen_s(&file, \"a.txt\", mode);", "_open();", "door->_open(p, q);", "Guard _access(p, q);"])
def test_a_fixed_path_or_a_member_with_an_underscore_name_is_no_file_path_site(statement: str) -> None:
    assert file_path_lines("void f(const char *p, const char *q) {\n" + statement + "\n}\n") == ()


@pytest.mark.parametrize("statement", [
    "v.erase(std::remove(v.begin(), v.end(), x), v.end());", "v.erase(std::remove(begin(v), end(v), x), end(v));",
    "remove(v.begin(), v.end(), x);", "std::ranges::remove(v, x);", "ranges::remove(v, x);",
    "list.remove(x);", "list->remove(x);", "list\n  .remove(x);", "list ->\n  access(x, y);", "Registry::remove(x);",
    "List<int>::remove(x);", "Accessor access(x);", "const Guard<Key, int> &access(x);", "auto *open(x);",
    "ns::Guard remove(x);", "auto remove = [&](int a) { use(a); }; remove(x);", "Accessor access{x}; access(x, y);",
    "open();", "access(x);", "stat(x);", "unlink(a, b);", "Guard fopen(x);",
])
def test_an_everyday_name_that_is_not_a_file_operation_is_no_file_path_site(statement: str) -> None:
    assert file_path_lines("void f(Items &v, Key x) {\n" + statement + "\n}\n") == ()


def test_the_project_s_own_function_of_that_name_is_no_file_path_site() -> None:
    members = ("bool Table::remove(Key k) {\n  return drop(k);\n}\n"
               "void Table::f(Key k) {\n  remove(k);\n  ::remove(path(k));\n}\n"
               "void Other::g(const char *p) {\n  remove(p);\n}\n")
    assert file_path_lines(members, "Table::remove") == ()
    assert file_path_lines(members, "Table::f") == (6,)
    assert file_path_lines(members, "Other::g") == (9,)
    free = "static void f(Node *n) {\n  link(n, n->next);\n  rename(a, b);\n}\nstatic void link(Node *a, Node *b) {\n  a->to = b;\n}\n"
    assert file_path_lines(free) == (3,)


def test_a_project_function_that_stands_in_for_the_library_function_keeps_its_calls() -> None:
    text = "int remove(const char *path) {\n  return drop_file(path);\n}\nvoid f(const char *p) {\n  remove(p);\n}\n"
    assert file_path_lines(text, "remove") == ()
    assert file_path_lines(text) == (5,)


def test_a_constructor_initialiser_can_open_a_file_but_its_member_names_are_no_calls() -> None:
    text = "Log::Log(const char *p, Key k)\n  : file(fopen(p, mode)),\n    access(k, k)\n{\n}\n"
    assert file_path_lines(text, "Log::Log") == (2,)


def test_a_variable_hides_the_file_function_only_where_it_is_in_scope() -> None:
    text = "void f(const char *p) {\n  {\n    Action remove = pick();\n    remove(p);\n  }\n  remove(p);\n}\n"
    assert file_path_lines(text) == (6,)
