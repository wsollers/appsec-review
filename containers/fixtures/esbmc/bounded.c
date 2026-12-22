#include <stddef.h>

size_t esbmc_fixture_index(void);

#ifdef ESBMC_FIXTURE_UNSAFE
#define LIMIT 5
#else
#define LIMIT 4
#endif

int check_lookup(void) {
    int values[4] = {1, 2, 3, 4};
    size_t index = esbmc_fixture_index();
    return index < LIMIT ? values[index] : 0;
}
