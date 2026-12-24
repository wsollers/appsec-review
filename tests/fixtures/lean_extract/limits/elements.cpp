// Accesses that start in one element of an array of objects or arrays. test_elements.py looks at them.
// Nothing is listed for right_*, and the lines marked "unchecked" are for wrong_*. For fine_* one place too many is
// listed. elements.ll is made like limits.ll.

extern "C" void *memset(void *to, int c, unsigned long n);
extern "C" void *memcpy(void *to, const void *from, unsigned long n);
extern "C" void outside(char *p);
extern "C" void somewhere();

struct Row { long at; double v[3]; };
struct Rows { Row *begin, *end; };
struct Name { char text[8]; };
struct Table { long count; Row rows[4]; };
struct Node { Node *next; };
struct RowNode : Node { long key, value; };
struct Cursor { char *at; };
struct Cell { long a, b; Cell() : a(0), b(0) {} ~Cell() { a = 1; } };

static void clear(Row *r) { memset(r, 0, sizeof *r); }
static void fill(void *p, unsigned long n) {
  memset(p, 0, n); // unchecked
}

void right_one_row(Rows *v, unsigned long i, const Row *from) { memcpy(&v->begin[i], from, sizeof(Row)); }
void right_length_with_a_limit(Rows *v, unsigned long i, unsigned n) { memset(&v->begin[i], 0, n % 33); }
void right_next_row(Rows *v, unsigned long i) { (&v->begin[i])[1].at = 1; }
void right_row_by_row(Rows *v) { for (Row *p = v->begin; p != v->end; ++p) p->at = 0; }
void right_row_by_row_as_bytes(Rows *v) { for (Row *p = v->begin; p != v->end; ++p) memset(p, 0, sizeof *p); }
void right_whole_array() {
  Row rows[4];
  memset(rows, 0, sizeof rows);
}
void right_whole_member(Table *t) { memset(t->rows, 0, sizeof t->rows); }
void right_row_of_an_array_member(Table *t, unsigned long i) { memset(&t->rows[i], 0, sizeof(Row)); }
void right_only_row(unsigned long n) {
  Row row;
  memset(&row, 0, n);
}
void right_index_that_the_model_checks(Rows *v, unsigned long i, unsigned long j) { v->begin[i].v[j] = 0; }
void right_length_that_the_model_checks(Name *names, unsigned long i, unsigned long n) { memset(names[i].text, 0, n); }
void right_row_of_a_matrix(int (*m)[8], unsigned long i, unsigned long j) { m[i][j] = 0; }
void right_loops_of_the_compiler() { Cell cells[3]; }
void right_numbers(long *p, unsigned long i, unsigned long n) { memset(&p[i], 0, n * sizeof(long)); }
void right_byte_in_the_row(Rows *v, unsigned long i) {
  char *p = (char *)&v->begin[i];
  p[31] = 0;
}
void right_row_of_a_call(Rows *v, unsigned long i) { clear(&v->begin[i]); }
void right_row_as_bytes_of_a_call(Rows *v, unsigned long i) { fill(&v->begin[i], sizeof(Row)); }
void right_back_to_a_row(Rows *v, unsigned long i, unsigned long j) {
  char *p = (char *)&v->begin[i];
  ((Row *)p)[j].at = 0;
}
void right_derived_class(Node *n) {
  RowNode *r = static_cast<RowNode *>(n->next);
  r->value = 0;
}
void right_nothing_after_an_unknown_call(Cursor *c, Rows *v, unsigned long i) {
  c->at = (char *)&v->begin[i];
  somewhere();
}

void fine_derived_class_without_a_name(Node *n) { static_cast<RowNode *>(n->next)->value = 0; }
void fine_rows_counted_in_bytes(Row *rows) { memset(rows, 0, 2 * sizeof(Row)); }

void wrong_two_rows(Rows *v, unsigned long i, const Row *from) {
  memcpy(&v->begin[i], from, sizeof(Row) + 8); // unchecked
}
void wrong_length_of_the_caller(Rows *v, unsigned long i, unsigned long n) {
  memset(&v->begin[i], 0, n); // unchecked
}
void wrong_number_of_rows(Row *rows, unsigned long n) {
  memset(rows, 0, n * sizeof(Row)); // unchecked
}
void wrong_byte_behind_the_row(Rows *v, unsigned long i) {
  reinterpret_cast<char *>(&v->begin[i])[32] = 0; // unchecked
}
void wrong_byte_before_the_row(Rows *v, unsigned long i) {
  reinterpret_cast<char *>(&v->begin[i])[-1] = 0; // unchecked
}
void wrong_index_of_a_number(Rows *v, unsigned long i, unsigned long j) {
  reinterpret_cast<long *>(&v->begin[i])[j] = 0; // unchecked
}
void wrong_moved_bytes(Rows *v, unsigned long i, unsigned long n) {
  char *p = (char *)&v->begin[i];
  p += n;
  *p = 0; // unchecked
}
void wrong_byte_by_byte(Rows *v, unsigned long i, unsigned long n) {
  char *p = (char *)&v->begin[i];
  for (unsigned long k = 0; k < n; k++)
    p[k] = 0; // unchecked
}
void wrong_row_between_rows(Rows *v, unsigned long i, unsigned long n) {
  Row *r = (Row *)((char *)&v->begin[i] + n);
  r->at = 0; // unchecked
}
void wrong_row_by_row(Rows *v) {
  for (Row *p = v->begin; p != v->end; ++p)
    memset(p, 0, 40); // unchecked
}
void wrong_row_of_a_matrix(int (*m)[8], unsigned long i, unsigned long n) {
  memset(&m[i], 0, n); // unchecked
}
void wrong_wider_type(Rows *v, unsigned long i) {
  struct Wide { char c[48]; };
  reinterpret_cast<Wide *>(&v->begin[i])->c[40] = 0; // unchecked
}
void wrong_part_of_an_array_member(Table *t) {
  memset(t->rows, 0, sizeof(Row) + 1); // unchecked
}
void wrong_length_in_a_call(Rows *v, unsigned long i, unsigned long n) {
  fill(&v->begin[i], n);
}
void wrong_kept_in_memory(Cursor *c, Rows *v, unsigned long i, unsigned long n) {
  c->at = (char *)&v->begin[i];
  c->at[n] = 0; // unchecked
}
void wrong_rows_of_two_sizes(bool one, Rows *v, Name *names, unsigned long i, unsigned long j) {
  char *p = one ? (char *)&v->begin[i] : (char *)&names[i];
  ((Name *)p)[j].text[0] = 0; // unchecked
}
void wrong_unknown_call(Rows *v, unsigned long i) {
  outside((char *)&v->begin[i]); // unchecked
}
