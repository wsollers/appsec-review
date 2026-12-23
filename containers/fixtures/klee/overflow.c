/* UBSan fixture. KLEE_FIXTURE_UNSAFE leaves out the range check before the addition. */
#include <klee/klee.h>
#include <limits.h>

int main(void) {
    int value;
    klee_make_symbolic(&value, sizeof value, "value");
#ifndef KLEE_FIXTURE_UNSAFE
    if (value == INT_MAX) {
        return 0;
    }
#endif
    volatile int next = value + 1;
    (void)next;
    return 0;
}
