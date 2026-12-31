// Writes at an index without a limit, in objects that hold a pointer to their own bytes. The model
// reports none of them that stays in the object. tied.ll is the compiled form:
//
//   clang++-18 -O0 -std=c++17 -g -S -emit-llvm -Xclang -disable-O0-optnone -Xclang -disable-llvm-passes
//     -fno-discard-value-names tied.cpp -o tied.ll
#include <cstddef>
#include <cstring>

// 40 bytes. `text` may lead to `own`, which has `number` behind it.
struct Log { char *text; size_t size; char own[16]; size_t number; };
struct Row { char name[16]; };

char *kept;
char *text_of(Log *log);
void report(Log *log);

// Not through the stored pointer.
void at(char *log, char *, size_t n) { log[n] = 0; }
void at_other(char *, char *other, size_t n) { other[n] = 0; }
void at_own(Log *log, char *, size_t n) { log->own[n] = 0; }
void looked_at(Log *log, char *, size_t n) {
  char *raw = reinterpret_cast<char *>(log);
  if (log->text == log->own) log->text = nullptr;
  raw[n] = 0;
}
void in_row(Row *rows, Row **, size_t n) { rows[1].name[n] = 0; }

// Through the stored pointer.
void at_text(Log *log, char *, size_t n) { log->text[n] = 0; }
void at_row(char *, char **names, size_t n) { names[1][n] = 0; }
void at_unknown_row(char *, char **names, size_t n) { names[n][16] = 0; }
void at_one_of_two(Log *log, char *other, size_t n) { (n > 9 ? log->text : other)[n] = 0; }
void copied_from(Log *log, char *other, size_t n) { memcpy(other, log->text, n); }
void filled(Log *log, char *, size_t n) { memset(log->text, 0, n); }
void read_as_bytes(Log *log, char *, size_t n) {
  char *text;
  memcpy(&text, log, sizeof text);
  text[n] = 0;
}
char *text(Log *log) { return log->text; }
void returned(Log *log, char *, size_t n) { text(log)[n] = 0; }
void clear(char *p, size_t n) { p[n] = 0; }
void passed(Log *log, char *, size_t n) { clear(log->text, n); }
void passed_over_a_pointer(Log *log, char *, size_t n) {
  void (*f)(char *, size_t) = n > 9 ? clear : nullptr;
  f(log->text, n);
}
void keep(Log *log) { kept = log->text; }
void clear_kept(size_t n) { kept[n] = 0; }
void stored(Log *log, char *, size_t n) { keep(log); clear_kept(n); }
void given_away(Log *log, char *, size_t n) { report(log); log->number = n; }
void from_outside(Log *log, char *, size_t n) { text_of(log)[n] = 0; }
void only_asked(Log *log, char *, size_t n) { log->number = text_of(log) == nullptr ? n : 0; }
