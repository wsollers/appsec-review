#define STEP 2
#include "shared.hpp"

int steps_twice(int n) { return next_step(next_step(n)); }
