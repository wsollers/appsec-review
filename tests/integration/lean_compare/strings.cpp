// One function for each std::string member that the generator describes by a rule instead of from its
// body, because libstdc++ only declares it. Comparing them runs every rule against the library.
#include <string>

using std::size_t;
using std::string;

string make_fill(size_t n, char c) { return string(n, c); }
string make_text(const char *text) { return string(text); }
string make_bytes(const char *text, size_t n) { return string(text, n); }
string copy(const string &s) { return s; }
string move(string &s) { return std::move(s); }
string part(const string &s, size_t at, size_t n) { return s.substr(at, n); }

void resize(string &s, size_t n) { s.resize(n); }
void resize_fill(string &s, size_t n, char c) { s.resize(n, c); }
void reserve(string &s, size_t n) { s.reserve(n); }
void clear(string &s) { s.clear(); }
void push(string &s, char c) { s.push_back(c); }

void assign_fill(string &s, size_t n, char c) { s.assign(n, c); }
void assign_text(string &s, const char *text) { s = text; }
void assign_bytes(string &s, const char *text, size_t n) { s.assign(text, n); }
void assign_copy(string &s, const string &other) { s = other; }
void assign_move(string &s, string &other) { s = std::move(other); }

void append_fill(string &s, size_t n, char c) { s.append(n, c); }
void append_char(string &s, char c) { s += c; }
void append_text(string &s, const char *text) { s += text; }
void append_bytes(string &s, const char *text, size_t n) { s.append(text, n); }
void append_string(string &s, const string &other) { s += other; }

void insert_text(string &s, size_t at, const char *text) { s.insert(at, text); }
void insert_bytes(string &s, size_t at, const char *text, size_t n) { s.insert(at, text, n); }
void insert_string(string &s, size_t at, const string &other) { s.insert(at, other); }

size_t find_char(const string &s, char c, size_t from) { return s.find(c, from); }
size_t find_text(const string &s, const char *text, size_t from) { return s.find(text, from); }
size_t find_last(const string &s, const char *text, size_t from) { return s.rfind(text, from); }

// Only the sign of these results is specified.
int sign(int x) { return (x > 0) - (x < 0); }
int compare_string(const string &s, const string &other) { return sign(s.compare(other)); }
int compare_text(const string &s, const char *text) { return sign(s.compare(text)); }
int compare_part(const string &s, size_t at, size_t n, const string &other) { return sign(s.compare(at, n, other)); }
int compare_part_text(const string &s, size_t at, size_t n, const char *text) { return sign(s.compare(at, n, text)); }

size_t capacity(const string &s) { return s.capacity(); }
char last(string &s) { return s.back(); }
char at_index(const string &s, size_t i) { return s[i]; }
bool is_empty(const string &s) { return s.empty(); }

string join(const string &a, const string &b) { return a + b; }
string join_text(const string &a, const char *b) { return a + b; }
string join_onto(const char *a, const string &b) { return a + b; }
string join_moved(string &a, string &b) { return std::move(a) + std::move(b); }
string number(unsigned value) { return std::to_string(value); }

// The string is its own source, which the library handles while it moves its contents.
void append_itself(string &s) { s += s; }
void append_own_part(string &s, size_t at, size_t n) { if (at <= s.size() && n <= s.size() - at) s.append(s.data() + at, n); }
void insert_own_part(string &s, size_t to, size_t at, size_t n) { if (at <= s.size() && n <= s.size() - at) s.insert(to, s.data() + at, n); }
void assign_own_part(string &s, size_t at, size_t n) { if (at <= s.size() && n <= s.size() - at) s.assign(s.data() + at, n); }
