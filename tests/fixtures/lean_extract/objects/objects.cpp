// Functions named may_* can change a Counter or the memory it owns; other_* cannot, although they
// look alike. Every case has its own class, so that one case cannot hide a mistake in another.
// objects.ll is the compiled form:
//
//   the command of ``extract/capture.py`` for clang++-18 -std=c++20 -O0, with -gline-tables-only
//     instead of -g to keep the file small
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <functional>
#include <string>
#include <vector>

template <int N> struct Counter {
    int hits = 0;
    int *cells = static_cast<int *>(std::malloc(16));
    std::string name;
    int last = 0;
};

// 0: directly
void may_write_directly(Counter<0> *c) { c->hits = 1; }
void other_write_directly(int *n) { *n = 1; }
int other_only_reads(const Counter<0> *c) { return c->hits; }
void other_field(Counter<0> *c) { c->last = 1; }
void may_overflow_into(Counter<0> *c, int n) { (&c->last)[n] = 1; }

// 1: through a field of another object
struct Owner {
    long before;
    Counter<1> *counter;
    int *number;
};
void may_write_through_field(Owner *o) { o->counter->hits = 2; }
void other_write_through_field(Owner *o) { *o->number = 2; }

// 2: through a program variable
Counter<2> *current;
int total;
void may_write_through_variable() { current->hits = 3; }
void other_write_through_variable() { total = 3; }

// 3: through a container
struct Table {
    std::vector<Counter<3> *> list;
    std::vector<int *> numbers;
};
void may_write_through_vector(Table &t) { t.list[0]->hits = 4; }
void other_write_through_vector(Table &t) { *t.numbers[0] = 4; }

// 4: as void* and as a number
void may_write_through_void(void *p) { static_cast<Counter<4> *>(p)->hits = 5; }
void may_write_through_number(std::uintptr_t n) { reinterpret_cast<Counter<4> *>(n)->hits = 5; }
void other_write_through_void(void *p) { *static_cast<int *>(p) = 5; }
void may_clear(void *p, std::size_t n) { std::memset(p, 0, n); }

// 5: as a base class or first member at offset 0
struct Base {
    int kind = 0;
};
struct Derived : Base {
    Counter<5> counter;
};
struct Whole {
    Counter<5> first;
    int last;
};
void may_write_through_base(Base *b) { static_cast<Derived *>(b)->counter.hits = 6; }
void may_write_through_first(int *n) { *n = 6; }
void other_write_beside(Whole *w) { w->last = 6; }

// 6: through callbacks
using Callback = void (*)(void *);
void may_write_when_called(void *p) { static_cast<Counter<6> *>(p)->hits = 7; }
void calls(Callback f, void *p) { f(p); }
struct Shape {
    virtual void touch() = 0;
};
struct Holds : Shape {
    Counter<6> *counter = nullptr;
    void touch() override { counter->hits = 7; }
};
struct Apart : Shape {
    int *number = nullptr;
    void touch() override { *number = 7; }
};
void run_all(const std::function<void(int)> &f) { f(7); }
void other_with_function(const std::function<void(int)> &f) { f(8); }

// 7: from outside the build
extern "C" Counter<7> *made_elsewhere();
extern "C" void given_away(Counter<7> *);
void may_write_what_outside_returns() { made_elsewhere()->hits = 8; }

// 8: memory that the object owns
void may_write_cells(Counter<8> *c) { c->cells[2] = 9; }
void may_release_cells(Counter<8> *c) { std::free(c->cells); }
void may_change_name(Counter<8> *c) { c->name += "x"; }
void other_change_name(std::string &s) { s += "x"; }

// 9: nobody runs this
void never_runs(Counter<9> *c) { c->hits = 10; }

int main(int argc, char **) {
    int number = 0;
    Counter<0> c0;
    may_write_directly(&c0);
    other_write_directly(&number);
    other_only_reads(&c0);
    other_field(&c0);
    may_overflow_into(&c0, argc);

    Counter<1> c1;
    Owner owner{1, &c1, &number};
    may_write_through_field(&owner);
    other_write_through_field(&owner);

    Counter<2> c2;
    current = &c2;
    may_write_through_variable();
    other_write_through_variable();

    Table table;
    table.list.push_back(new Counter<3>);
    table.numbers.push_back(new int);
    may_write_through_vector(table);
    other_write_through_vector(table);

    Counter<4> c4;
    may_write_through_void(&c4);
    may_write_through_number(reinterpret_cast<std::uintptr_t>(&c4));
    other_write_through_void(&number);
    may_clear(&c4.hits, 4);

    Derived derived;
    Whole whole;
    may_write_through_base(&derived);
    may_write_through_first(&whole.first.hits);
    other_write_beside(&whole);

    Counter<6> c6;
    calls(may_write_when_called, &c6);
    Holds holds;
    holds.counter = &c6;
    Apart apart;
    apart.number = &number;
    Shape *shapes[] = {&holds, &apart};
    for (Shape *s : shapes) s->touch();
    run_all([&](int n) { c6.hits = n; });
    other_with_function([&](int n) { number = n; });

    Counter<7> c7;
    given_away(&c7);
    may_write_what_outside_returns();

    Counter<8> c8;
    may_write_cells(&c8);
    may_change_name(&c8);
    may_release_cells(&c8);
    std::string text;
    other_change_name(text);

    Counter<9> c9;
    c9.last = argc;
    return number;
}
