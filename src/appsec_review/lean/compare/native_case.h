// What the harness and the generated calls share.
//
// It must not include a standard template. The compiler may call or inline any definition it sees, so a
// second copy of a function under test in this code would be tested instead of the target's own.
#pragma once

#include <stdint.h>

union LxValue {
  uint64_t i;
  void *p;
  double d;
  float f;
};

struct LxFunction {
  const char *name;
  void (*call)(const LxValue *, LxValue *);
  const char *result;  // one letter per returned register: 'i' integer, 'p' pointer, 'd' double, 'f' float
};

extern const LxFunction lx_functions[];
extern const int lx_function_count;

/// A constant or function that a model names. The table ends with a null name.
struct LxSymbol {
  const char *name;
  const void *at;
};

extern const LxSymbol lx_symbols[];

/// A variable that cases set. The table ends with a null name.
struct LxVariable {
  const char *name;
  void *(*at)();
};

extern const LxVariable lx_variables[];

/// Whether functions of which C++ only fixes the sign, or only whether it is zero, return -1, 0 or 1.
extern const bool lx_signs;

[[noreturn]] void lx_bad(const char *why);
