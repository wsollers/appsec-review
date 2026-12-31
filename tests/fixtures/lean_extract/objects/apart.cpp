// Objects that are easily taken for one another. may_* and other_* as in objects.cpp.
// apart.ll is the compiled form, made with the options that objects.cpp names.
#include <map>
#include <memory_resource>
#include <string>

struct Score { int points = 0; };
struct Setting { long value = 0; };

// Two containers of one type in one object, used through the same library functions.
struct Server {
    std::map<int, Score *> scores;
    std::map<int, Score *> limits;
};
void add_score(Server &s, Score *score) { s.scores[1] = score; }
void add_limit(Server &s, Score *limit) { s.limits[1] = limit; }
void may_write_score(Server &s) { s.scores[1]->points = 1; }
void other_write_limit(Server &s) { s.limits[1]->points = 1; }

// A text inside a string object, and what stands beside the string.
struct Named {
    std::string name;
    int hits = 0;
};
struct Tagged {
    std::string name;
    int hits = 0;
};
void may_leave_text(Named *n, int k) { n->name[k] = 'x'; }
void other_leave_text(Tagged *t, int k) { t->name[k] = 'x'; }
void may_count(Named *n) { n->hits = 1; }

// A function of a library that is only known when the program runs.
void may_release(std::pmr::memory_resource *memory, Score *s) { memory->deallocate(s, sizeof *s); }

// A pointer to a function that is never set.
void (*never_set)(int *) = nullptr;
void other_calls_nothing(int *n) { never_set(n); }

int main(int argc, char **) {
    Server server;
    Score *score = new Score, *limit = new Score;
    add_score(server, score);
    add_limit(server, limit);
    may_write_score(server);
    other_write_limit(server);

    Named named;
    Tagged tagged;
    may_leave_text(&named, argc);
    other_leave_text(&tagged, argc);
    may_count(&named);

    Score released;
    may_release(std::pmr::new_delete_resource(), &released);

    Setting setting;
    int number = static_cast<int>(setting.value);
    other_calls_nothing(&number);
    return number;
}
