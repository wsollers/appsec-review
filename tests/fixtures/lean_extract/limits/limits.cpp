// Accesses past a part of an object. The comment "unchecked" marks each access whose end the
// model does not check. The functions named right_* have none. limits.ll is the compiled form:
//
//   clang++-18 -O0 -std=c++17 -g -S -emit-llvm -Xclang -disable-O0-optnone -Xclang -disable-llvm-passes
//     -fno-discard-value-names limits.cpp -o limits.ll
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

struct Row { int id; char name[8]; char tail[4]; int last; };
struct Packet { char data[8]; char next[8]; };
struct Table { Row rows[3]; int end; };
struct Base { int id; char tag[4]; void wipe(size_t n); };
struct Derived : Base { char secret[8]; int level; };
struct Left { int left; };
struct Two : Left, Base { int tail; };
struct Inner { int a; int b; };
struct Outer { Inner in; int next; };
union Either { Inner small; char wide[32]; };
struct Opaque;
struct Holder { char *text; Base *base; };
struct Task { char kept[16]; void (*manage)(char *); int (*check)(const char *); };

extern "C" void outside(char *p);
extern "C" char *through(char *p);
extern "C" void look(Holder *h);
extern "C" void watch(Opaque *o);
extern "C" int note(const char *format, ...);

static void clear(char *p, size_t n) {
    memset(p, 0, n); // unchecked
}
static void clear_base(Base *b, size_t n) {
    memset(b, 0, n); // unchecked
}
static void clear_ref(Base &b, size_t n) {
    memset(&b, 0, n); // unchecked
}
static void clear_any(void *p, size_t n) {
    memset(p, 0, n); // unchecked
}
void Base::wipe(size_t n) {
    memset(this, 0, n); // unchecked
}
static void put(char *p, int i) {
    p[i] = 0; // unchecked
}
static char *name_of(Row *r) { return r->name; }
static char &at(Row *r, unsigned i) { return r->name[i]; }
static Base *up(Derived *d) { return d; }
static void hold(Holder *h, char *p) { h->text = p; }

// -- an array that is a member

void wrong_start(Row *r, unsigned i, size_t n) {
    if (i < 8)
        memset(&r->name[i], 0, n); // unchecked
}
void wrong_result(Row *r, size_t n) {
    memset(name_of(r), 0, n); // unchecked
}
void wrong_reference(Row *r, unsigned i) {
    at(r, i) = 0; // unchecked
}
void wrong_memory(Row *r, size_t n) {
    Holder h;
    hold(&h, r->name);
    memset(h.text, 0, n); // unchecked
}
void wrong_index(Row *r, int i) { put(r->name, i); }
void wrong_end(Row *r, size_t n) {
    char *end = r->name + n;
    *end = 0; // unchecked
}
void wrong_before(Row *r) {
    char *p = r->tail;
    p[-1] = 0; // unchecked
}
void wrong_element(Table *t, int i, int j) {
    char *p = t->rows[i].name;
    p[j] = 0; // unchecked
}
void wrong_loop(Row *r, int n) {
    for (char *p = r->name; n > 0; --n)
        *p++ = 0; // unchecked
}
void wrong_row(size_t n) {
    int grid[4][4];
    int *p = grid[1];
    p[n] = 1; // unchecked
}

// -- code outside the model

void wrong_outside(Row *r) {
    outside(r->name); // unchecked
}
void wrong_outside_result(Row *r) {
    char *p = through(r->name); // unchecked
    p[9] = 0; // unchecked
}
void wrong_outside_memory(Row *r) {
    Holder h;
    h.text = r->name;
    look(&h); // unchecked
}

// -- a member that is not an array

void wrong_scalar(Row *r, size_t n) {
    memset(&r->id, 0, n); // unchecked
}
void wrong_first_struct(Outer *o, size_t n) {
    memset(&o->in, 0, n); // unchecked
}
void wrong_local_struct(size_t n) {
    Outer o;
    memset(&o.in, 0, n); // unchecked
}

// -- the start of an object that is also the start of a part, which the compiled code does not show

void wrong_base(Derived *d, size_t n) { clear_base(d, n); }
void wrong_base_reference(Derived *d, size_t n) { clear_ref(*d, n); }
void wrong_base_method(Derived *d, size_t n) { d->wipe(n); }
void wrong_base_local(Derived *d, size_t n) {
    Base *b = d;
    memset(b, 0, n); // unchecked
}
void wrong_base_result(Derived *d, size_t n) {
    memset(up(d), 0, n); // unchecked
}
void wrong_base_memory(Derived *d, size_t n) {
    Holder h;
    h.base = d;
    memset(h.base, 0, n); // unchecked
}
void wrong_base_choice(Derived *d, Base *other, bool own, size_t n) {
    Base *b = own ? d : other;
    memset(b, 0, n); // unchecked
}
void wrong_second_base(Two *t, size_t n) {
    memset(static_cast<Base *>(t), 0, n); // unchecked
}
void wrong_base_cast(Derived *d, size_t n) {
    memset(static_cast<Base *>(d), 0, n); // unchecked
}
void wrong_base_cast_passed(Derived *d, size_t n) { clear_any(static_cast<Base *>(d), n); }
void wrong_union(Either *u, size_t n) {
    memset(&u->small, 0, n); // unchecked
}

// -- the same, where the pointer is not a variable: only the function called, or other uses of the type,
// -- show what it points to

struct Cursor { Derived *at; Derived *operator->() const { return at; } };
struct Any { void *to; };
struct Bytes { char *to; };
struct Shared { char tag[8]; };
struct Diamond : virtual Shared { char secret[8]; };
struct Cleared : Inner { Cleared() : Inner() {} int next; };
static Derived made() { return Derived(); }
static Derived *same(Derived *d) { return d; }
static Cursor cursor(Derived *d) { return Cursor{d}; }
extern "C" Derived *fetched();

void wrong_temporary(char *to, size_t n) {
    memcpy(to, static_cast<const Base *>(&static_cast<const Derived &>(Derived())), n); // unchecked
}
void wrong_temporary_result(char *to, size_t n) {
    memcpy(to, static_cast<const Base *>(&static_cast<const Derived &>(made())), n); // unchecked
}
void wrong_temporary_passed(size_t n) {
    clear_any(const_cast<Base *>(static_cast<const Base *>(&static_cast<const Derived &>(Derived()))), n);
}
void wrong_called(Derived *d, size_t n) {
    memset(static_cast<Base *>(same(d)), 0, n); // unchecked
}
void wrong_called_passed(Derived *d, size_t n) { clear_any(static_cast<Base *>(same(d)), n); }
void wrong_called_operator(Cursor c, size_t n) {
    memset(static_cast<Base *>(c.operator->()), 0, n); // unchecked
}
void wrong_called_member(Derived *d, size_t n) {
    memset(static_cast<Base *>(cursor(d).at), 0, n); // unchecked
}
void wrong_called_outside(size_t n) {
    memset(static_cast<Base *>(fetched()), 0, n); // unchecked
}
void wrong_untyped_memory(Derived *d, size_t n) {
    Any a;
    a.to = static_cast<Base *>(d);
    memset(a.to, 0, n); // unchecked
}
void wrong_byte_memory(Derived *d, size_t n) {
    Bytes b;
    b.to = reinterpret_cast<char *>(static_cast<Base *>(d));
    memset(b.to, 0, n); // unchecked
}
void right_temporary(char *to) {
    memcpy(to, static_cast<const Base *>(&static_cast<const Derived &>(Derived())), sizeof(Base));
}
void right_temporary_result(char *to) {
    memcpy(to, static_cast<const Base *>(&static_cast<const Derived &>(made())), sizeof(Base));
}
void right_called(Derived *d) { memset(static_cast<Base *>(same(d)), 0, sizeof(Base)); }
void right_called_operator(Cursor c) { memset(static_cast<Base *>(c.operator->()), 0, sizeof(Base)); }
void right_called_member(Derived *d) { memset(static_cast<Base *>(cursor(d).at), 0, sizeof(Base)); }
void right_called_field(Derived *d) { cursor(d)->level = made().level; }

// -- steps in bytes, which are also how the compiler goes to a base class

void wrong_byte_index(Derived *d, size_t i) {
    reinterpret_cast<char *>(static_cast<Base *>(d))[i] = 0; // unchecked
}
void wrong_byte_offset(Derived *d) {
    reinterpret_cast<char *>(static_cast<Base *>(d))[sizeof(Base)] = 0; // unchecked
}
void wrong_byte_index_called(size_t i) {
    reinterpret_cast<char *>(static_cast<Base *>(fetched()))[i] = 0; // unchecked
}
void wrong_int_index_called(size_t i) {
    reinterpret_cast<int *>(static_cast<Base *>(fetched()))[i] = 0; // unchecked
}
void wrong_byte_step_then_length(Derived *d, size_t n) {
    memset(reinterpret_cast<char *>(static_cast<Base *>(d)) + 2, 0, n); // unchecked
}
void wrong_virtual_base(Diamond *d, size_t n) {
    memset(static_cast<Shared *>(d), 0, n); // unchecked
}
void right_virtual_base(Diamond *d) { static_cast<Shared *>(d)->tag[3] = 1; }
void right_byte_index(Packet *p, size_t i) { reinterpret_cast<char *>(p)[i] = 0; }
void right_allocated(size_t n) {
    char *p = static_cast<char *>(malloc(n));
    memset(p, 0, n);
    p[n - 1] = 1;
}
void right_cleared_base() { Cleared c; }
void right_library_result() {
    const char *s = getenv("HOME");
    if (s != nullptr && strlen(s) > 1 && s[1] == '/') puts(s);
}

// -- a type without a definition here: a base class or first member of it would leave no trace

void wrong_opaque(Opaque *o, size_t n) { clear_any(o, n); }
void wrong_opaque_byte(Opaque *o) {
    memset(o, 0, 1); // unchecked
}
void wrong_opaque_outside(Opaque *o) {
    watch(o); // unchecked
}

static const Packet PACKET = {"first", "second"};
static const Outer OUTER = {{1, 2}, 3};
static const Row ROWS[2] = {{1, "one", "o", 1}, {2, "two", "t", 2}};
static const int GRID[2][4] = {{1, 2, 3, 4}, {5, 6, 7, 8}};
void wrong_constant_array(char *to, size_t n) {
    memcpy(to, PACKET.data, n); // unchecked
}
void wrong_constant_struct(char *to, size_t n) {
    memcpy(to, &OUTER.in, n); // unchecked
}
void wrong_constant_row(char *to, size_t n) {
    memcpy(to, GRID[0], n); // unchecked
}

// -- nothing to list

void right_checked_by_the_model(Row *r, size_t n) { memset(r->name, 0, n); }
void right_checked_through_a_local(Row *r, size_t n) {
    char *p = r->name;
    memset(p, 0, n);
}
void right_checked_index(Row *r, unsigned i) { r->name[i] = 2; }
void right_first_byte(Row *r) { name_of(r)[0] = 1; }
void right_member(Row *r) {
    int *p = &r->last;
    *p = 1;
}
void right_whole_local(size_t n) {
    char a[16];
    clear(a, n);
}
void right_whole_local_index(int i) {
    char a[16];
    put(a, i);
}
void right_whole_allocation(size_t n) {
    char *a = new char[16];
    clear(a, n);
}
void right_whole_object(size_t n) {
    Row r;
    memset(&r, 0, n);
}
void right_pointer_from_the_caller(char *p, size_t n) { clear(p, n); }
void right_outside(char *p) { outside(p); }
void right_base_fields(Derived *d) {
    Base *b = d;
    b->id = 1;
    b->tag[3] = 2;
    d->level = 3;
}
void right_file(FILE *f) { fclose(f); }
void right_nothing_of_an_opaque(Opaque *o) { memset(o, 0, 0); }
void right_derived_length(Derived *d) { memset(d, 0, sizeof(Derived)); }
void right_plain_base(Base *b, size_t n) { clear_base(b, n); }
void right_constant_length(char *to) { memcpy(to, PACKET.data, 8); }
void right_text() { outside(const_cast<char *>("text")); }
int right_table_row(unsigned i) { return ROWS[i].last; }

// -- variables that live as long as the program or a thread

void wrong_static_variable(size_t n) {
    static Packet scratch;
    clear(scratch.data, n);
}
void right_thread_variable(size_t n) {
    static thread_local char scratch[16];
    clear(scratch, n);
}

// -- an access in a called function: the model gets the end of an array that is a member

static void clear_through(char *p, size_t n) { clear(p, n); }
static int print_name(char *to, size_t n, const char *name) { return snprintf(to, n, "name %s", name); }

void right_parameter(Row *r, size_t n) { clear(r->name, n); }
void right_two_calls(Row *r, size_t n) { clear_through(r->name, n); }
void right_first_member(Packet *p, size_t n) { clear(p->data, n); }
void right_fixed_length(Row *r) { clear(r->name, 9); }
void right_variable(Row *r, size_t n) {
    char *p = r->name;
    clear(p, n);
}
void right_thread_member(size_t n) {
    static thread_local Packet scratch;
    clear(scratch.data, n);
}
void right_text(Row *from, Packet *to) { print_name(to->data, 16, from->name); }

static void clear_some(char *p, size_t n) {
    if (n > 100) throw 1;
    memset(p, 0, n); // unchecked
}
static int clear_again(char *p, size_t n) {
    int failed = 0;
    for (int i = 0; i < 2; i++) {
        try {
            clear_some(p, n);
        } catch (...) {
            failed++;
        }
    }
    return failed;
}
void right_in_a_loop_with_a_handler(Row *r, size_t n) { clear_again(r->name, n); }

// -- an access in a called function: the length is known here and fits

static void clear_number(void *p, int n) {
    memset(p, 0, n); // unchecked
}

void right_length(Row *r) { clear(r->name, 8); }
void right_rest(Row *r) {
    char *p = r->name + 4;
    clear(p, 4);
}
void right_base_length(Derived *d) { clear_base(d, sizeof(Base)); }
void right_struct_length(Outer *o) { clear_any(&o->in, sizeof(Inner)); }
void right_masked_length(Outer *o, unsigned n) { clear_any(&o->in, n & 7); }
void right_small_length(Outer *o) { clear_number(&o->in, 8); }

// -- an access in a called function that neither the model nor the length bounds

static void clear_next(char *p, size_t n) {
    p++;
    memset(p, 0, n); // unchecked
}
static void clear_more(void *p, size_t n) {
    memset(p, 0, n + 1); // unchecked
}
static void clear_again(char *p, size_t n, int times) {
    memset(p, 0, n); // unchecked
    if (times > 0)
        clear_again(p, n, times - 1);
}
static void clear_any_through(void *p, size_t n) { clear_any(p, n); }

void wrong_struct_parameter(Outer *o, size_t n) { clear_any(&o->in, n); }
void wrong_struct_length(Outer *o) { clear_any(&o->in, sizeof(Inner) + 1); }
void wrong_struct_two_calls(Outer *o) { clear_any_through(&o->in, sizeof(Inner) + 1); }
void wrong_negative_length(Outer *o, int n) { clear_number(&o->in, n); }
void wrong_moved_parameter(Row *r, unsigned i, size_t n) { clear(r->name + i, n); }
void wrong_moved_inside(Row *r, size_t n) { clear_next(r->name, n); }
void wrong_longer_inside(Outer *o) { clear_more(&o->in, sizeof(Inner)); }
void wrong_repeated(Row *r, size_t n) { clear_again(r->name, n, 1); }
void wrong_through_a_pointer(Row *r, size_t n, bool any) {
    void (*how)(char *, size_t) = any ? clear : clear_next;
    how(r->name, n);
}
void wrong_left_through_a_pointer(Task *t, bool any) {
    t->manage = any ? outside : nullptr;
    t->manage(t->kept); // unchecked
}
void wrong_left_like_a_call_by_name(Task *t) {
    outside(nullptr);
    t->manage(t->kept); // unchecked
}
void wrong_left_like_a_call_in_another(Task *t) {
    right_outside(nullptr);
    t->manage(t->kept); // unchecked
}
void wrong_left_like_one_with_more(Task *t) {
    note(nullptr);
    t->check(t->kept); // unchecked
}
void wrong_rule_through_a_pointer(Row *r, bool any) {
    size_t (*measure)(const char *) = any ? strlen : nullptr;
    measure(r->name); // unchecked
}
// No function with a described behavior has the type of the pointer.
void right_through_a_pointer(Task *t) {
    if (t->manage) t->manage(t->kept);
}
void right_other_type_by_name(Task *t) {
    note("%d", 1);
    look(nullptr);
    t->check(t->kept);
}

// -- a loop that moves a pointer to the end of an array

struct Cell { int id = 1; char tag = 0; ~Cell() { tag = 1; } };
struct Board { int id; Cell cells[4]; int last; };
struct Zeroed { int id; Cell cells[4]{}; int last; };

void right_loop_over_an_array(Row *r) {
    for (char &c : r->name) c = 0;
}
void right_loop_over_objects(Board *b) {
    for (Cell &c : b->cells) {
        if (c.id == 3) continue;
        c.tag = 1;
    }
}
void right_loop_in_a_loop(Table *t) {
    for (Row &r : t->rows)
        for (char &c : r.name) c = 0;
}
void right_loop_passes_an_object(Board *b) {
    for (Cell &c : b->cells) clear_any(&c, sizeof c);
}
void right_loop_in_a_constructor() { Board b; }
void right_loop_in_an_initializer() { Zeroed z; }
void right_loop_in_twos(Row *r) {
    for (char *p = r->name; p != r->name + 8; p += 2) *p = 0;
}
void right_loop_backwards(Row *r) {
    for (char *p = r->name + 8; p != r->name;) *--p = 0;
}
void right_loop_with_the_test_at_the_end(Row *r) {
    char *p = r->name;
    do *p = 0;
    while (++p != r->name + 8);
}

void wrong_loop_one_too_far(Row *r) {
    for (char *p = r->name; p != r->name + 9; ++p)
        *p = 0; // unchecked
}
void wrong_loop_to_the_next_member(Row *r) {
    for (char *p = r->name; p != r->tail + 4; ++p)
        *p = 0; // unchecked
}
void wrong_loop_to_a_variable_end(Row *r, int n) {
    for (char *p = r->name; p != r->name + n; ++p)
        *p = 0; // unchecked
}
void wrong_loop_misses_the_end(Row *r) {
    for (char *p = r->name; p != r->name + 7; p += 2)
        *p = 0; // unchecked
}
void wrong_loop_starts_after_the_end(Row *r) {
    for (char *p = r->name + 4; p != r->name + 2; ++p)
        *p = 0; // unchecked
}
void wrong_loop_uses_more_than_it_moves(Row *r) {
    for (char *p = r->name; p != r->name + 8; ++p)
        clear_any(p, 2);
}
void wrong_loop_uses_the_end(Row *r) {
    char *p = r->name;
    for (; p != r->name + 8; ++p) {
    }
    *p = 0; // unchecked
}
void wrong_loop_with_two_steps(Row *r) {
    for (char *p = r->name; p != r->name + 8; ++p)
        if (*p == 0) // unchecked
            ++p;
}
void wrong_loop_tests_after_the_last(Row *r) {
    char *p = r->name;
    do
        *p = 0; // unchecked
    while (p++ != r->name + 8);
}
void wrong_loop_goes_on_at_the_end(Row *r) {
    for (char *p = r->name; p == r->name + 8 || p != nullptr; ++p)
        *p = 0; // unchecked
}

// -- fine, but listed

void fine_loop_below_the_end(Row *r) {
    for (char *p = r->name; p < r->name + 8; ++p) *p = 0;
}

// The compiled form is the same as that of wrong_base_cast.
void fine_whole_derived(Derived *d, size_t n) { memset(d, 0, n); }
// The compiled form is the same as that of a copy from ROWS[0].id.
void fine_constant_table(char *to, size_t n) { memcpy(to, ROWS, n); }
