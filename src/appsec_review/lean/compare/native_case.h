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
  // One letter per returned register: 'i' integer, 'p' pointer, 'd' double, 'f' float. For a register that
  // holds a structure with unused bytes, its size as a digit.
  const char *result;
};

// A register that holds a structure.
struct LxHeld1 { uint8_t v; };
struct LxHeld2 { uint16_t v; };
struct LxHeld4 { uint32_t v; };
struct LxHeld8 { uint64_t v; };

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
/// End the case because it calls `symbol`, which no run may do. Nothing happens while no case runs.
void lx_refuse(const char *symbol);

// ---- functions that the models leave outside

/// Such a function with the types that a modeled function calls it with. A type is a letter: p, or
/// b c s i l for an integer of 1, 8, 16, 32 or 64 bits.
struct LxOutside {
  int wrapper;
  const char *name;  // as the models name it
  const char *arguments, *results;
  int keeps;  // 0, or a result can point to memory the library keeps: this many bytes, or -1 for a text
  bool chosen;  // whether the case brings the answers along, and the real function does not run
};

/// A wrapper for calls that have no answer, and the function that they lead to.
struct LxEnd {
  int wrapper;
  const char *name;
};

/// For the row of lx_functions with the same number: the functions its model covers, the rows of
/// lx_outside that they call, and the calls of theirs that end the case. The lists end with null and -1.
struct LxCaller {
  const char *const *scope;
  const int *outside;
  const LxEnd *ends;
};

extern const LxOutside lx_outside[];
extern const LxCaller lx_callers[];

/// Any integers and pointers a function returns, as the two registers that hold them.
struct LxRegisters {
  uint64_t r[2];
};

/// The row of lx_outside for a call of wrapper `n` that returns to `from`, or -1 if no model makes it.
int lx_counts(int n, const void *from);
/// The same for a wrapper that has no row, and that hands every other call on.
extern "C" void lx_ends(int n, const void *from);
void lx_before(int row, const uint64_t *arguments);
void lx_after(int row, const uint64_t *results);
void lx_threw(int row);
/// Do what the next answer of the case says, in place of the real function.
void lx_give(int row, const uint64_t *arguments, uint64_t *results);
