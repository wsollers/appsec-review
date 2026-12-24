#define STEP 1
#include "shared.hpp"

namespace {
bool in_progress(int error) { return error == 115; }
}

int first_of_two(int n) { return n + 1; } int second_of_two(int n) { return n - 1; }

int with_a_lambda(int n) { auto add = [&](int x) { return n += x; }; return add(n); }

int ends_here(int *rows, int n) {
    rows[n] = 0;
    return n;
} int begins_here(int n) { return n * 2; }

int never_returns(int n) {
    while (true)
        ++n;
} int comes_after(int n) { return n * 3; }

template <typename F> int scaled(F f, int limit) { return f(limit); }

int from_a_list = scaled(
    [](int x) { return x + 1; },
    1000000);

struct Handle {
    int number = 0;
    ~Handle();
};
Handle handle;

int uses_everything(int n) noexcept {
    return next_step(n) + static_cast<int>(twice(2L)) + twice(n) + in_progress(n) + handle.number;
}

int in_both_branches(int n) {
    if (n) {
        return 1;
    } else {
        return 2;
    }
} int after_branches(int n) { return n + 4; }

int passes_a_lambda(int n) {
    return scaled([&](int x) {
        return x + n;
    }, n);
} int after_a_lambda(int n) { return n + 5; }
