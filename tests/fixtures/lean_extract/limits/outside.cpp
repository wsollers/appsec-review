// Calls of functions outside the model that get a pointer into a part of an object, or could find one.
// test_outside_uses.py describes these functions. With the descriptions nothing is listed for right_*,
// and the lines marked "unchecked" are for wrong_*. outside.ll is made like limits.ll.

struct Packet { int kind; char token[12]; char rest[8]; Packet *next; char *text; };
template <unsigned long N> struct Sized { static constexpr unsigned long size() { return N; } };
unsigned long one_or_two(bool one) { if (one) return 12; return 13; }
unsigned long given(unsigned long n) { return n; }

extern "C" void fill(char *p, unsigned long n);
extern "C" void put(char *p);
extern "C" void clear(char *p, int count);
extern "C" void behind(Packet *p);
extern "C" void say(const char *text);
extern "C" void note(const char *text);
extern "C" char *same(char *p);
extern "C" void find(char *p, char **where);
extern "C" void anything(char *p);
extern "C" unsigned long number();
[[noreturn]] void stop(const char *text) noexcept;

void right_whole_member(Packet *p) { fill(p->token, 12); }
void right_rest_of_a_member(Packet *p) { fill(p->token + 4, 8); }
void right_fixed_range(Packet *p) { put(p->token + 2); }
void right_number_with_a_limit(Packet *p, unsigned n) { fill(p->token, n % 13); }
void right_several_elements(Packet *p) { clear(p->token, 3); }
void right_nothing_named(Packet *p) {
  p->text = p->token;
  say("done");
}
void right_number_from_a_call(Packet *p) { fill(p->token, Sized<12>::size()); }
void right_number_cut_to_an_int(Packet *p) { clear(p->token, Sized<3>::size()); }
void right_variable_of_the_program(Packet *p) {
  p->text = p->token;
  note("done");
}
void end_of_the_program(Packet *p) {
  p->text = p->token;
  if (p->kind) stop("bad");
  *p->text = 0;
}
void right_first_byte_afterwards(Packet *p) {
  p->text = p->token;
  say("done");
  *p->text = 0;
}

void wrong_one_byte_too_many(Packet *p) {
  fill(p->token, 13); // unchecked
}
void wrong_start_in_the_member(Packet *p) {
  fill(p->token + 1, 12); // unchecked
}
void wrong_fixed_range(Packet *p) {
  put(p->token + 3); // unchecked
}
void wrong_length_of_the_caller(Packet *p, unsigned long n) {
  fill(p->token, n); // unchecked
}
void wrong_number_with_a_limit(Packet *p, unsigned n) {
  fill(p->token, n % 14); // unchecked
}
void wrong_number_from_a_call(Packet *p) {
  fill(p->token, Sized<13>::size()); // unchecked
}
void wrong_number_cut_to_an_int(Packet *p) {
  clear(p->token, Sized<4>::size()); // unchecked
}
void wrong_number_beyond_an_int(Packet *p, unsigned long n) {
  clear(p->token, n & 0xffffffff); // unchecked
}
void wrong_one_of_two_numbers(Packet *p, bool one) {
  fill(p->token, one_or_two(one)); // unchecked
}
void wrong_number_that_is_passed_on(Packet *p, unsigned long n) {
  fill(p->token, given(n)); // unchecked
}
void wrong_number_from_outside(Packet *p) {
  fill(p->token, number()); // unchecked
}
void wrong_several_elements(Packet *p) {
  clear(p->token, 4); // unchecked
}
void wrong_text_in_a_member(Packet *p) {
  say(p->token); // unchecked
}
void wrong_pointer_in_memory(Packet *p) {
  p->text = p->token;
  behind(p); // unchecked
}
void wrong_result(Packet *p) {
  char *q = same(p->token);
  *q = 0; // unchecked
}
void wrong_pointer_it_stored(Packet *p) {
  char *q;
  find(p->token, &q);
  *q = 0; // unchecked
}
void wrong_without_a_description(Packet *p) {
  anything(p->token); // unchecked
}
void wrong_text_for_the_end(Packet *p) {
  stop(p->token); // unchecked
}
