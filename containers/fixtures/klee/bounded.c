/* C fixture. KLEE_FIXTURE_UNSAFE makes the destination one byte too small for the longest name. */
#include <klee/klee.h>
#include <string.h>

#ifdef KLEE_FIXTURE_UNSAFE
#define COPY_BYTES 3
#else
#define COPY_BYTES 4
#endif

int main(void) {
    char name[4];
    char copy[COPY_BYTES];
    klee_make_symbolic(name, sizeof name, "name");
    klee_assume(name[3] == '\0');
    /* strlen comes from klee-uclibc. Each of the four lengths is a path of its own. */
    size_t length = strlen(name);
    for (size_t i = 0; i <= length; ++i) {
        copy[i] = name[i];
    }
    return copy[length];
}
