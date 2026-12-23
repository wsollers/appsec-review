// Accesses in a part of an object that a parameter points to. The functions named own_* leave none
// unchecked if that object stands alone in memory, those named not_* still do. objects.ll is the compiled
// form, made like limits.ll.

struct Row { int id; char name[8]; };
struct Only { char data[8]; };
struct Middle { char name[8]; int last; };
struct Padded { long id; char name[5]; };
struct Pair { Row first; int more; };
struct Wide : Row { int more; };
struct Owner { Row *row; };
union Either { char small[4]; char wide[8]; };
struct Cursor { Row *at; };

extern "C" Row *fetch();

static void put(char *p, unsigned i) { p[i] = 0; }
static void put_any(char *p, int i) { p[i] = 0; }
static void put_row(Row *r, unsigned i) { put(r->name, i); }

// -- the part ends with the object

void own_last(Row *r, unsigned i) { put(r->name, i); }
void own_reference(Row &r, unsigned i) { put(r.name, i); }
void own_two_calls(Row *r, unsigned i) { put_row(r, i); }
void own_both_ends(Only *o, int i) { put_any(o->data, i); }
void own_before_the_first(Middle *m) {
    char *p = m->name;
    p[-1] = 0;
}
void own_largest_of_a_union(Either *u, unsigned i) { put(u->wide, i); }
void own_later_element(Row *r, unsigned n, unsigned i) { put(r[n].name, i); }
void own_again(Row *r, unsigned i) {
    if (i > 8) own_again(r, i - 1);
    put(r->name, i);
}

// -- several parameters

void own_either(Row *a, Row *b, bool first, unsigned i) { put(first ? a->name : b->name, i); }
void own_second(Middle *m, Row *r, unsigned i) {
    m->last = 1;
    put(r->name, i);
}
void part_one_of_two(Middle *m, Row *r, unsigned i) {
    put(m->name, i);
    char *p = r->name;
    p[i] = 0;
}

// -- something of the object lies behind the part, or in front of it

void not_the_last(Middle *m, unsigned i) { put(m->name, i); }
void not_before_padding(Padded *p, unsigned i) { put(p->name, i); }
void not_in_front(Row *r, int i) { put_any(r->name, i); }
void not_smaller_of_a_union(Either *u, unsigned i) { put(u->small, i); }

// -- the pointer does not stand for a whole object, or not only for the one the caller passed

void not_a_member(Pair *p, unsigned i) { put_row(&p->first, i); }
void not_a_base(Wide *w, unsigned i) {
    w->more = 1;
    put_row(w, i);
}
void not_from_memory(Owner *o, unsigned i) { put(o->row->name, i); }
void not_in_a_structure(Cursor c, unsigned i) { put(c.at->name, i); }
void not_earlier_element(Row *r, int n, unsigned i) { put(r[n].name, i); }
void not_a_result(unsigned i) { put(fetch()->name, i); }
void not_declared(void *p, unsigned i) { put(static_cast<Row *>(p)->name, i); }
void not_again(Row *r, Pair *p, unsigned i) {
    if (i > 8) not_again(&p->first, p, i - 1);
    put(r->name, i);
}
void not_through_a_pointer(Row *r, unsigned i);
static void (*const AGAIN[])(Row *, unsigned) = {not_through_a_pointer};
void not_through_a_pointer(Row *r, unsigned i) {
    if (i > 8) AGAIN[i & 0](r, i - 1);
    put(r->name, i);
}
