// Runs generated cases against sanitizer-built target functions, one forked child per case.
//
// The generated file "native_calls.cpp" supplies `lx_functions`, `lx_symbols` and `lx_variables`. judge.py
// reads the result lines. Nothing here is instrumented for coverage, so the guard table holds target code
// only. Nothing here uses a standard template either: the linker would take this file's copy of one the
// target does not define.
//
// It is built twice. The address build finds bad accesses and reports the resulting memory. The
// memory build only answers whether the function loads an indeterminate value, and where.

#include <sanitizer/allocator_interface.h>
#include <sanitizer/common_interface_defs.h>
#if __has_feature(memory_sanitizer)
#include <sanitizer/msan_interface.h>
#define LX_MEMORY 1
#else
#include <sanitizer/asan_interface.h>
#define LX_MEMORY 0
#endif

#include <cerrno>
#include <climits>
#include <csignal>
#include <cstdarg>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cxxabi.h>
#include <fcntl.h>
#include <new>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <typeinfo>
#include <unistd.h>

#include "native_case.h"

// The library's own classes, without <stdexcept>, which brings in the templates of `std::string`.
namespace std {
class logic_error : public exception {
  const char *text;

 public:
  virtual ~logic_error() noexcept;
  virtual const char *what() const noexcept;
};
class runtime_error : public exception {
  const char *text;

 public:
  virtual ~runtime_error() noexcept;
  virtual const char *what() const noexcept;
};
}  // namespace std

#define RAW __attribute__((no_sanitize("address", "undefined", "memory")))

static void forbid(void *p, size_t n) {
#if !LX_MEMORY
  __asan_poison_memory_region(p, n);
#endif
}

// ---- allocation

static bool g_log;     // whether a recorded call is running, whose blocks are noted
static bool g_inside;  // whether a call to a function outside the model is running
#if !LX_MEMORY
// ASan turns a request for no bytes into one for a readable byte. Take that byte back, and remember the
// block so its size is reported as asked. The build passes --wrap for the two C functions.
static const int MAX_EMPTY = 256;
static void *g_empty[MAX_EMPTY];
static int g_nempty;  // may exceed MAX_EMPTY, and the case then has no answer

// The heap blocks that the target itself requested, to find what it left behind.
struct Made {
  void *base;
  size_t size;
};
static const int MAX_MADE = 4096;
static Made g_made[MAX_MADE];
static int g_nmade;  // may exceed MAX_MADE, and what is left behind is then not known
static bool g_active, g_spacing;

static void made(void *p, size_t n) {
  if (!p || !g_active || !g_spacing || g_inside) return;
  for (int i = 0; i < g_nmade && i < MAX_MADE; i++)
    if (g_made[i].base == p) {
      g_made[i].size = n;
      return;
    }
  if (g_nmade++ < MAX_MADE) g_made[g_nmade - 1] = {p, n};
}

// Blocks that a recorded call allocated, and with which function.
struct Noted {
  const void *at;
  char kind;
};
static const int MAX_LOG = 4096;
static Noted g_noted[MAX_LOG];
static int g_nlog;  // may exceed MAX_LOG, and the call then has no answer

static void *asked(void *p, size_t n, char kind = 'm') {
  if (g_log && g_nlog && g_nlog <= MAX_LOG && g_noted[g_nlog - 1].at == p) g_noted[g_nlog - 1].kind = kind;
  if (p && !n) {
    forbid(p, 1);
    if (g_nempty++ < MAX_EMPTY) g_empty[g_nempty - 1] = p;
  }
  return p;
}
extern "C" void *__real_malloc(size_t);
extern "C" void *__real_calloc(size_t, size_t);
extern "C" void *__real_realloc(void *, size_t);
extern "C" void *__wrap_malloc(size_t n) {
  void *p = __real_malloc(n);
  made(p, n);
  return asked(p, n);
}
extern "C" void *__wrap_calloc(size_t n, size_t each) {
  void *p = __real_calloc(n, each);
  made(p, n * each);
  return asked(p, n && each);
}
extern "C" void *__wrap_realloc(void *old, size_t n) {
  void *p = __real_realloc(old, n);
  made(p, n);
  return asked(p, n);
}

// A failed request must throw as the standard says, rather than end the process as ASan does. The
// nothrow form keeps the allocation tagged as `operator new` for mismatch checks.
void *operator new(size_t n) {
  void *p = ::operator new(n, std::nothrow);
  if (!p) throw std::bad_alloc();
  made(p, n);
  return asked(p, n, 'n');
}
void *operator new[](size_t n) {
  void *p = ::operator new[](n, std::nothrow);
  if (!p) throw std::bad_alloc();
  made(p, n);
  return asked(p, n, 'a');
}

// Exception objects of the target. The C++ runtime keeps data of its own before each, in the same heap block.
struct Thrown {
  const void *block;
  uint8_t *at;
  size_t size;
};
static const int MAX_THROWN = 64;
static Thrown g_thrown[MAX_THROWN];  // the last ones
static int g_nthrown;

extern "C" void *__real___cxa_allocate_exception(size_t) noexcept;
extern "C" void *__wrap___cxa_allocate_exception(size_t n) noexcept {
  void *p = __real___cxa_allocate_exception(n), *block = nullptr;
  char name[256] = "";
  size_t size = 0;
  const char *what = g_active ? __asan_locate_address(p, name, sizeof name, &block, &size) : nullptr;
  if (what && !strcmp(what, "heap")) g_thrown[g_nthrown++ % MAX_THROWN] = {block, static_cast<uint8_t *>(p), n};
  return p;
}
#else
static bool g_active, g_spacing;
// MemorySanitizer does not allow the operators to be replaced, so the build passes --wrap for them.
extern "C" void *__wrap__Znwm(size_t n) {
  void *p = ::operator new(n, std::nothrow);
  if (!p) throw std::bad_alloc();
  return p;
}
extern "C" void *__wrap__Znam(size_t n) {
  void *p = ::operator new[](n, std::nothrow);
  if (!p) throw std::bad_alloc();
  return p;
}
#endif

// ---- very long ranges
//
// A sanitizer looks at every byte of a range before it reports one, which takes minutes for a wrong
// length of many gigabytes. No block is near this long, so the start of the range has the same fault.
// ASan refuses the longest ones at once, and says so.
static size_t judged(size_t n) {
  static const size_t LONGEST = size_t(1) << 26;
  return n > LONGEST && (LX_MEMORY || n < size_t(1) << 47) ? LONGEST : n;
}
#define LX_RANGE(result, name, other, value)                              \
  extern "C" result __real_##name(void *, other, size_t);                 \
  extern "C" result __wrap_##name(void *to, other from, size_t n) {       \
    result out = __real_##name(to, from, judged(n));                      \
    if (judged(n) != n) lx_bad("a range of many gigabytes was readable"); \
    return value;                                                         \
  }
#if LX_MEMORY
LX_RANGE(void *, __msan_memcpy, const void *, out)
LX_RANGE(void *, __msan_memmove, const void *, out)
LX_RANGE(void *, __msan_memset, int, out)
#else
LX_RANGE(void *, __asan_memcpy, const void *, out)
LX_RANGE(void *, __asan_memmove, const void *, out)
LX_RANGE(void *, __asan_memset, int, out)

// ---- local variables
//
// Fill them like a new block of the heap, before they are set and again when their lifetime ends. The memory
// at a call then shows which bytes the program has not set, and a model that lost a store differs.
static const size_t FRAME_HEAD = 32;  // of a frame that AddressSanitizer allocates; its own notes
RAW static void unset(uintptr_t from, uintptr_t to) {
  for (; from < to; from++) *reinterpret_cast<volatile uint8_t *>(from) = 0xbe;
}

extern "C" void __asan_get_shadow_mapping(size_t *scale, size_t *offset);
extern "C" void __real___asan_set_shadow_f8(uintptr_t at, uintptr_t n);
extern "C" RAW void __wrap___asan_set_shadow_f8(uintptr_t at, uintptr_t n) {
  __real___asan_set_shadow_f8(at, n);
  size_t scale, offset;
  __asan_get_shadow_mapping(&scale, &offset);
  unset((at - offset) << scale, (at + n - offset) << scale);
}

// ``alloca`` and arrays whose size is not known before the call.
extern "C" void __real___asan_alloca_poison(uintptr_t at, uintptr_t n);
extern "C" RAW void __wrap___asan_alloca_poison(uintptr_t at, uintptr_t n) {
  __real___asan_alloca_poison(at, n);
  unset(at, at + n);
}

#define LX_FRAME(size)                                                       \
  extern "C" uintptr_t __real___asan_stack_malloc_##size(uintptr_t n);       \
  extern "C" RAW uintptr_t __wrap___asan_stack_malloc_##size(uintptr_t n) {  \
    uintptr_t frame = __real___asan_stack_malloc_##size(n);                  \
    uintptr_t most = (uintptr_t(64) << size) - 8;                            \
    if (frame) unset(frame + FRAME_HEAD, frame + (n < most ? n : most));     \
    return frame;                                                            \
  }
LX_FRAME(0)
LX_FRAME(1)
LX_FRAME(2)
LX_FRAME(3)
LX_FRAME(4)
LX_FRAME(5)
LX_FRAME(6)
LX_FRAME(7)
LX_FRAME(8)
LX_FRAME(9)
LX_FRAME(10)
#endif

// ---- results that C++ leaves open
//
// Only the sign of these results is specified, or only whether they are zero. The model allows every
// such value and runs with the smallest, so a comparison makes the native functions return it too. A
// replay of a finding does not: the finding must not depend on a value that was put there.
static int sign(int r) { return lx_signs ? (r > 0) - (r < 0) : r; }
LX_RANGE(int, memcmp, const void *, sign(out))
LX_RANGE(int, bcmp, const void *, lx_signs ? out != 0 : out)

#define LX_SIGN(name, value, parameters, ...) \
  extern "C" int __real_##name parameters;    \
  extern "C" int __wrap_##name parameters {   \
    int out = __real_##name(__VA_ARGS__);     \
    return value;                             \
  }
LX_SIGN(strcmp, sign(out), (const char *a, const char *b), a, b)
LX_SIGN(strncmp, sign(out), (const char *a, const char *b, size_t n), a, b, n)
LX_SIGN(isdigit, lx_signs ? out != 0 : out, (int c), c)
LX_SIGN(isalnum, lx_signs ? out != 0 : out, (int c), c)

// std::string::compare(string), (const char *), (at, n, string) and (at, n, const char *)
//
// A build can compile these into the unit, where --wrap has no effect. The linker takes a definition from here
// before that one and before the library's. <string> would bring in the templates that LX_LOCAL below defines.
struct Text {
  const char *at;
  size_t size;
};
namespace std {
[[noreturn]] void __throw_out_of_range_fmt(const char *, ...);
}
#define LX_PLAIN [[clang::no_sanitize("undefined")]]
LX_PLAIN static void has(const Text &s, size_t at) {
  if (at > s.size)
    std::__throw_out_of_range_fmt("%s: __pos (which is %zu) > this->size() (which is %zu)", "basic_string::compare", at, s.size);
}
LX_PLAIN static int order(const Text &s, size_t at, size_t n, const char *q, size_t m) {
  n = n < s.size - at ? n : s.size - at;
  size_t both = n < m ? n : m;
  int r = both ? memcmp(s.at + at, q, both) : 0;
  ptrdiff_t more = n - m;
  return sign(r ? r : more > INT_MAX ? INT_MAX : more < INT_MIN ? INT_MIN : int(more));
}
#define LX_COMPARE(tail, parameters, at, ...)                                                        \
  extern "C" LX_PLAIN int _ZNKSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE7compare##tail      \
      parameters {                                                                                  \
    has(s, at);                                                                                     \
    return order(s, at, __VA_ARGS__);                                                               \
  }
LX_COMPARE(ERKS4_, (const Text &s, const Text &t), 0, SIZE_MAX, t.at, t.size)
LX_COMPARE(EPKc, (const Text &s, const char *t), 0, SIZE_MAX, t, strlen(t))
LX_COMPARE(EmmRKS4_, (const Text &s, size_t from, size_t n, const Text &t), from, n, t.at, t.size)
LX_COMPARE(EmmPKc, (const Text &s, size_t from, size_t n, const char *t), from, n, t, strlen(t))

// ---- texts that MemorySanitizer does not check
//
// It carries unset bytes along through strcpy and strncat, and does not know atoi. Each decides by the
// bytes of a text where it ends, so an unset one is an error there.
#if LX_MEMORY
RAW static void set_text(const char *p, size_t n) {
  for (; n; n--, p++) {
    __msan_check_mem_is_initialized(p, 1);
    if (!*p) return;
  }
}
extern "C" char *__real_strcpy(char *, const char *);
extern "C" char *__wrap_strcpy(char *to, const char *from) {
  set_text(from, SIZE_MAX);
  return __real_strcpy(to, from);
}
extern "C" char *__real_strncat(char *, const char *, size_t);
extern "C" char *__wrap_strncat(char *to, const char *from, size_t n) {
  set_text(from, n);
  set_text(to, SIZE_MAX);
  return __real_strncat(to, from, n);
}
extern "C" int __real_atoi(const char *);
extern "C" int __wrap_atoi(const char *p) {
  set_text(p, SIZE_MAX);
  return __real_atoi(p);
}
#endif

// ---- functions that nothing else provides
//
// run.OWN_CODE gives always-inline functions code of their own. These two members of std::string and
// std::wstring are used by its inline functions, but its library does not export them. The local buffer
// follows the pointer and the length.
#define LX_LOCAL(c)                                                                                       \
  extern "C" __attribute__((weak)) void                                                                   \
      _ZNSt7__cxx1112basic_stringI##c##St11char_traitsI##c##ESaI##c##EE17_M_init_local_bufEv(void *) {}   \
  extern "C" __attribute__((weak)) void *                                                                 \
      _ZNSt7__cxx1112basic_stringI##c##St11char_traitsI##c##ESaI##c##EE17_M_use_local_dataEv(char *s) {   \
    return s + sizeof(void *) + sizeof(size_t);                                                           \
  }
LX_LOCAL(c)
LX_LOCAL(w)

// The same holds for two members that std::allocator<char> has since C++20.
extern "C" __attribute__((weak)) void *_ZNSaIcE8allocateEm(void *, size_t n) {
  if (n > PTRDIFF_MAX) throw std::bad_alloc();
  return ::operator new(n);
}
extern "C" __attribute__((weak)) void _ZNSaIcE10deallocateEPcm(void *, char *p, size_t) { ::operator delete(p); }

// ---- heap layout
//
// A redzone catches small overruns only. Every block is followed by poisoned neighbours of the same
// size, so an access that jumps far past a block does not land in another live one.

static void space_after(size_t size) {
  if (LX_MEMORY) return;
  if (!g_spacing || size > (1 << 16)) return;
  g_spacing = false;
  for (int i = 0; i < 8; i++)
    if (void *p = malloc(size ? size : 1)) forbid(p, size ? size : 1);
  g_spacing = true;
}
extern "C" void __sanitizer_malloc_hook(const volatile void *p, size_t size) {
#if !LX_MEMORY
  if (g_log && g_spacing && g_nlog++ < MAX_LOG) g_noted[g_nlog - 1] = {const_cast<const void *>(p), 'm'};
#endif
  space_after(size);
}
extern "C" void __sanitizer_free_hook(const volatile void *) {}

// ---- coverage

// For each guard 0, 1 or 2: a case did not enter the block, entered it once, or more often.
static uint8_t *g_hits;
// The guards that a case entered, in the order of the first time. The first element is their number.
static uint32_t *g_order;
static size_t g_guards;
static const uintptr_t *g_pcs, *g_pcs_end;
static const size_t MAX_GUARDS = 1 << 22;
// Marks a guard in a path that was entered more than once.
static const uint32_t REPEATED = 1u << 31;

extern "C" void __sanitizer_cov_trace_pc_guard_init(uint32_t *start, uint32_t *stop) {
  if (start == stop || *start) return;
  for (uint32_t *g = start; g < stop; g++) *g = ++g_guards;
}
extern "C" void __sanitizer_cov_pcs_init(const uintptr_t *beg, const uintptr_t *end) {
  g_pcs = beg;
  g_pcs_end = end;
}
extern "C" RAW void __sanitizer_cov_trace_pc_guard(uint32_t *guard) {
  if (!g_active || !*guard) return;
  uint8_t *hit = &g_hits[*guard - 1];
  if (*hit == 2) return;
  if (__atomic_exchange_n(hit, uint8_t(*hit + 1), __ATOMIC_RELAXED)) return;
  g_order[1 + __atomic_fetch_add(g_order, 1, __ATOMIC_RELAXED)] = *guard;
}

// ---- where functions are

// The functions that the models cover. Only calls that these make of outside code are recorded.
struct Code {
  uintptr_t at, end;
  const char *symbol;
};
static const int MAX_CODE = 4096;
static Code g_code[MAX_CODE];
static int g_ncode;

/// Read where the code of some functions is: one "<address> <size> <symbol>" a line, in hex.
static bool read_code(const char *path) {
  FILE *in = fopen(path, "r");
  if (!in) return false;
  unsigned long long at, size;
  char *symbol;
  while (fscanf(in, "%llx %llx %ms", &at, &size, &symbol) == 3) {
    if (g_ncode == MAX_CODE) return false;
    g_code[g_ncode++] = {uintptr_t(at), uintptr_t(at + size), symbol};
  }
  return !fclose(in);
}

// ---- indeterminate values

#if LX_MEMORY
// MemorySanitizer waits until a value decides a branch. The model stops at the load, so check there. The
// load of a structure can include bytes that belong to no member. The driver lists the addresses that the
// checks of such loads return to, each with a bit for every byte that the model checks. That is none if the
// load only moves the structure into a register. MemorySanitizer keeps all other bytes marked, so their
// first use is still reported.
struct Copy {
  uintptr_t back;
  unsigned long needed;
};
static Copy *g_copies;
static size_t g_ncopies;

RAW static bool allowed(const void *p, size_t n, const void *from) {
  for (size_t i = 0; i < g_ncopies; i++) {
    if (g_copies[i].back != reinterpret_cast<uintptr_t>(from)) continue;
    for (size_t at = 0; at < n; at++)
      if (g_copies[i].needed >> at & 1 && __msan_test_shadow(static_cast<const char *>(p) + at, 1) >= 0) return false;
    return true;
  }
  return false;
}

// Code outside the model may load what nobody set, such as the unused bytes of a structure.
RAW static void loaded(const void *p, size_t n, const void *from) {
  if (!g_active || g_inside || __msan_test_shadow(p, n) < 0 || allowed(p, n, from)) return;
  g_active = false;
  static const char text[] = "==1==ERROR: MemorySanitizer: load of an indeterminate value\n";
  if (write(2, text, sizeof text - 1) < 0) _exit(76);
  __sanitizer_print_stack_trace();
  _exit(77);
}
extern "C" RAW void __sanitizer_cov_load1(uint8_t *p) { loaded(p, 1, __builtin_return_address(0)); }
extern "C" RAW void __sanitizer_cov_load2(uint16_t *p) { loaded(p, 2, __builtin_return_address(0)); }
extern "C" RAW void __sanitizer_cov_load4(uint32_t *p) { loaded(p, 4, __builtin_return_address(0)); }
extern "C" RAW void __sanitizer_cov_load8(uint64_t *p) { loaded(p, 8, __builtin_return_address(0)); }
extern "C" RAW void __sanitizer_cov_load16(__uint128_t *p) { loaded(p, 16, __builtin_return_address(0)); }
#endif

// ---- the trees under std::map and std::set

#include "native_tree.h"

// ---- output

struct Shared {
  size_t used;
  bool overflow;
  bool finished;  // the text is the answer, not what a target that ended the program left behind
  bool stopped;   // the text is the memory of a target that ended the program
  size_t done;    // end of the last complete line, where the text has several
  char text[1 << 23];
};
static Shared *g_out;

static void put(const char *fmt, ...) {
  va_list ap;
  va_start(ap, fmt);
  size_t room = sizeof g_out->text - g_out->used;
  int n = vsnprintf(g_out->text + g_out->used, room, fmt, ap);
  va_end(ap);
  if (n < 0 || size_t(n) >= room) g_out->overflow = true;
  else g_out->used += n;
}

RAW static void put_hex(const uint8_t *p, size_t n) {
  static const char digit[] = "0123456789abcdef";
  if (g_out->used + 2 * n + 1 >= sizeof g_out->text) {
    g_out->overflow = true;
    return;
  }
  char *t = g_out->text + g_out->used;
  for (size_t i = 0; i < n; i++) {
    t[2 * i] = digit[p[i] >> 4];
    t[2 * i + 1] = digit[p[i] & 15];
  }
  g_out->used += 2 * n;
}

/// The content of a block: 32 or more equal bytes are written as `+<byte><how many>.`
RAW static void put_content(const uint8_t *p, size_t n) {
  for (size_t i = 0, end; i < n && !g_out->overflow; i = end) {
    for (end = i + 1; end < n && p[end] == p[i];) end++;
    if (end - i >= 32) {
      put("+%02x%zu.", p[i], end - i);
      continue;
    }
    end = i + 1;
    put_hex(p + i, 1);
  }
}

/// A register that holds a structure. The memory build knows which of its bytes were never set.
RAW static void put_held(const LxValue *r, size_t n) {
  const uint8_t *p = reinterpret_cast<const uint8_t *>(r);
  put(" h ");
  for (size_t i = 0; i < n; i++) {
#if LX_MEMORY
    if (__msan_test_shadow(p + i, 1) >= 0) {
      put("??");
      continue;
    }
#endif
    put_hex(p + i, 1);
  }
}

// ---- cases

struct Buffer {
  char kind;
  size_t align, size;
  uint8_t *base;
};

static const int MAX_BUFFERS = 64, MAX_ARGS = 16, MAX_REGIONS = 256;
static Buffer g_buf[MAX_BUFFERS];
static int g_nbuf;

struct Region {
  uint8_t *base;
  size_t size;
  /// 'b' input buffer, 'v' variable of the case, 'h' other heap block, 'g' other global, 's' stack
  /// variable, 'e' exception object, 'l' storage of the library.
  char kind;
  int object;  // its number among the objects that recorded calls returned, or -1
  char made;   // the function that made this object, as in an answer
};
static Region g_region[MAX_REGIONS];
static int g_nregion;
static bool g_stack;  // whether stack variables count as regions

// Pointers that recorded calls stored to memory that the program has no name for. An answer gives them no value.
struct Opaque {
  const uint8_t *at;
  uint64_t value;
};
static const int MAX_OPAQUE = 256;
static Opaque g_opaque[MAX_OPAQUE];
static int g_nopaque;

static bool opaque(uint64_t value) {
  for (int i = 0; i < g_nopaque; i++)
    if (g_opaque[i].value == value) return true;
  return false;
}

static char *g_cur;
static char *word() {
  while (*g_cur == ' ') g_cur++;
  char *start = g_cur;
  while (*g_cur && *g_cur != ' ' && *g_cur != '\n') g_cur++;
  if (*g_cur) *g_cur++ = 0;
  return start;
}
static uint64_t number(int base = 10) { return strtoull(word(), nullptr, base); }
static int64_t integer() { return strtoll(word(), nullptr, 10); }

[[noreturn]] static void finish(int code = 0) {
  g_active = false;
  g_out->finished = true;
  _exit(code);
}

[[noreturn]] void lx_bad(const char *why) {
  put("harness %s", why);
  finish(3);
}
static void bad(const char *why) { lx_bad(why); }

static void *allocate(char kind, size_t align, size_t n) {
  space_after(n);
  if (kind == 'n') return ::operator new(n);
  if (kind == 'a') return ::operator new[](n);
  if (align > 16) return aligned_alloc(align, n);
  return malloc(n);
}

static int nibble(char c) { return c <= '9' ? c - '0' : c - 'a' + 10; }

/// `to` is the number of a buffer, or `@` and the name a model uses for a constant or function.
static void *reference(const char *to, int64_t off) {
  uintptr_t base = 0;
  if (*to == '@') {
    for (const LxSymbol *s = lx_symbols; s->name; s++)
      if (!strcmp(s->name, to + 1)) base = reinterpret_cast<uintptr_t>(s->at);
    if (!base) bad("reference to a symbol that the build lacks");
  } else {
    uint64_t b = strtoull(to, nullptr, 10);
    if (b >= uint64_t(g_nbuf)) bad("reference to a missing buffer");
    base = reinterpret_cast<uintptr_t>(g_buf[b].base);
  }
  return reinterpret_cast<void *>(base + off);
}

/// Index of the region that holds `v`, or -1 when it is not the address of an object.
RAW static int region_of(uintptr_t v, int64_t *off) {
  // No object is up there, and to ask the sanitizer about every word of filler takes most of the time.
  if (v < 65536 || v >> 47) return -1;
  int found = -1;
  for (int i = 0; i < g_nbuf; i++) {
    uintptr_t b = reinterpret_cast<uintptr_t>(g_buf[i].base);
    if (v < b || v > b + g_buf[i].size) continue;
    *off = int64_t(v - b);
    found = i;
    // One variable can start where another ends.
    if (v < b + g_buf[i].size) break;
  }
  if (found >= 0) return found;
  for (int i = g_nbuf; i < g_nregion; i++) {
    uintptr_t b = reinterpret_cast<uintptr_t>(g_region[i].base);
    if (g_region[i].kind == 'l' && v >= b && v <= b + g_region[i].size) {
      *off = int64_t(v - b);
      return i;
    }
  }
  char name[256] = "";
  void *base = nullptr;
  size_t size = 0;
#if LX_MEMORY
  const char *what = nullptr;
#else
  // ASan also names a constant that starts up to 64 bytes after the address. Step back from such a
  // one until the constant that holds `v` is named.
  const char *what = nullptr;
  uintptr_t ask = v;
  for (int i = 0; i < 8; i++) {
    base = nullptr;
    what = __asan_locate_address(reinterpret_cast<void *>(ask), name, sizeof name, &base, &size);
    if (!what || strcmp(what, "global") || reinterpret_cast<uintptr_t>(base) <= v) break;
    ask = reinterpret_cast<uintptr_t>(base) - 64;
  }
  if (reinterpret_cast<uintptr_t>(base) > v) return -1;
#endif
  if (!what || !base) return -1;
  char kind = !strcmp(what, "heap") ? 'h' : !strcmp(what, "global") ? 'g' : g_stack && !strcmp(what, "stack") ? 's' : 0;
  if (!kind) return -1;
#if !LX_MEMORY
  const uint8_t *end = static_cast<uint8_t *>(base) + size;
  for (const Thrown &t : g_thrown)
    if (kind == 'h' && t.block == base && t.at + t.size == end && v >= reinterpret_cast<uintptr_t>(t.at)) {
      base = t.at;
      size = t.size;
      kind = 'e';
    }
#endif
  *off = int64_t(v - reinterpret_cast<uintptr_t>(base));
  for (int i = 0; i < g_nregion; i++)
    if (g_region[i].base == base) return i;
  if (g_nregion == MAX_REGIONS) {
    g_out->overflow = true;
    return -1;
  }
#if !LX_MEMORY
  if (g_nempty > MAX_EMPTY) g_out->overflow = true;
  for (int i = 0; i < g_nempty && i < MAX_EMPTY; i++)
    if (g_empty[i] == base) size = 0;
#endif
  g_region[g_nregion] = {static_cast<uint8_t *>(base), size, kind, -1, 0};
  return g_nregion++;
}

RAW static bool live(const Region &r) {
  if (strchr("glv", r.kind)) return true;
#if !LX_MEMORY
  if (r.kind == 's') {
    // A frame too large for the sanitizer's own stack stays readable after its function has returned.
    uintptr_t at = reinterpret_cast<uintptr_t>(r.base), here = reinterpret_cast<uintptr_t>(__builtin_frame_address(0));
    if (at < here && here - at < size_t(1) << 23) return false;
  }
  if (strchr("se", r.kind)) return !__asan_address_is_poisoned(r.base);
#endif
  return __sanitizer_get_ownership(r.base);
}

/// Print a pointer that the program holds. Returns its region, or -1.
static int put_pointer(uint64_t v, int64_t *off) {
  int r = -1;
  if (!v) put(" n");
  else if ((r = region_of(v, off)) < 0) put(" x");
  else put(" p %d %lld", r, static_cast<long long>(*off));
  if (v) put(" @%llx", static_cast<unsigned long long>(v));
  return r;
}

/// Print which bytes of a region belong to pointers without a name: those in place, and copies of whole ones.
RAW static void put_opaque(const Region &r) {
  const uint8_t *here[MAX_OPAQUE];
  uint64_t held[MAX_OPAQUE];
  int n = 0;
  for (int i = 0; i < g_nopaque; i++)
    if (g_opaque[i].at >= r.base && g_opaque[i].at < r.base + r.size) {
      here[n] = g_opaque[i].at;
      held[n++] = g_opaque[i].value;
    }
  size_t start = 0, count = 0, whole = 0;
  for (size_t i = 0; i < r.size && g_nopaque; i++) {
    const uint8_t *p = r.base + i;
    uint64_t v = i + 8 <= r.size ? *reinterpret_cast<const volatile uint64_t *>(p) : 0;
    if (v >= 65536 && !(v >> 47) && opaque(v)) whole = i + 8;
    bool found = i < whole;
    for (int j = 0; j < n && !found; j++)
      found = p >= here[j] && p < here[j] + 8 && *(const volatile uint8_t *)p == uint8_t(held[j] >> (8 * (p - here[j])));
    if (found && !count++) start = i;
    if (count && (!found || i + 1 == r.size)) {
      put(" %zu ** %zu", start, count);
      count = 0;
    }
  }
}

RAW static void dump_state() {
  for (int i = 0; i < g_nregion && !g_out->overflow; i++) {
    Region r = g_region[i];
    bool there = live(r);
    put(" R %d %c %zu %d ", i, r.kind == 'l' ? 'g' : r.kind, r.size, there ? 1 : 0);
    if (!there || r.size == 0) {
      put("- ]");
      continue;
    }
    put_content(r.base, r.size);
    for (size_t k = 0; k + 8 <= r.size && !g_out->overflow; k += 8) {
      uintptr_t v;
      memcpy(&v, r.base + k, 8);
      int64_t off = 0;
      int t = region_of(v, &off);
      if (t >= 0) put(" %zu %d %lld", k, t, static_cast<long long>(off));
    }
    put_opaque(r);
    put(" ]");
  }
}

/// Forget what a recorded call looked at. Only the buffers and the objects it returned keep a number.
static void leave_call() {
  int n = g_nbuf;
  for (int i = g_nbuf; i < g_nregion; i++)
    if (g_region[i].object >= 0) g_region[n++] = g_region[i];
  g_nregion = n;
  g_inside = false;
}

void lx_refuse(const char *symbol) {
  if (!g_active) return;
  g_active = g_log = false;
  put("refused %s", symbol);
  finish();
}

/// Write down what a finished call left behind: whether the C++ runtime still counts an exception as
/// being handled, and the size and region of each live heap block that the target requested or that a
/// function outside the model gave to it.
RAW static void dump_left() {
#if !LX_MEMORY
  if (g_nmade > MAX_MADE) return;
  put(" L %d", *reinterpret_cast<void **>(abi::__cxa_get_globals()) ? 1 : 0);
  for (int i = 0; i < g_nmade; i++) {
    if (!__sanitizer_get_ownership(g_made[i].base)) continue;
    int r = g_nregion - 1;
    while (r >= 0 && g_region[r].base != g_made[i].base) r--;
    put(" %zu %d", g_made[i].size, r);
  }
  for (int r = 0; r < g_nregion; r++)
    if (g_region[r].object >= 0 && g_region[r].made != 'l' && live(g_region[r])) put(" %zu %d", g_region[r].size, r);
#endif
}

/// Write down the exception that the target threw: the symbol of its type information, as the model names
/// a class, and its message if its class has one.
template <class E>
RAW static void dump_thrown(const E *e) {
  const std::type_info *t = abi::__cxa_current_exception_type();
  put("threw %s%s", t ? "_ZTI" : "unknown", t ? t->name() : "");
#if !LX_MEMORY
  if (!e) return;
  const char *what = e->E::what();
  size_t n = 0;
  while (what[n]) n++;
  put(" w %s", n ? "" : "-");
  put_hex(reinterpret_cast<const uint8_t *>(what), n);
#endif
}

/// Write down the memory of a target that ended the program itself, for example in a failed assertion.
RAW static void stopped() {
  if (!g_active) return;
  if (g_inside) leave_call();
  g_active = g_spacing = g_log = false;
  g_out->used = 0;
  g_out->overflow = false;
  dump_state();
  g_out->stopped = !g_out->overflow;
}

/// Exit code of a target that ended the program itself.
static const int ENDED = 79;

// These end the program without running any handler. The build passes --wrap for them, so the calls in this
// file come here too. They must not count as the end of the target, so they clear g_active first.
extern "C" [[noreturn]] void __real__exit(int);
extern "C" [[noreturn]] RAW void __wrap__exit(int code) {
  if (g_active) {
    if (!LX_MEMORY) stopped();
    code = ENDED;
  }
  __real__exit(code);
}
extern "C" [[noreturn]] RAW void __wrap__Exit(int code) { __wrap__exit(code); }
extern "C" [[noreturn]] RAW void __wrap_quick_exit(int code) { __wrap__exit(code); }

/// A variable of the program, with indeterminate contents.
static uint8_t *variable(const char *name, size_t size) {
  for (const LxVariable *v = lx_variables; v->name; v++) {
    void *at = strcmp(v->name, name) ? nullptr : v->at();
    if (!at) continue;
    memset(at, 190, size);  // What both allocators fill fresh memory with.
#if LX_MEMORY
    __msan_poison(at, size);
#endif
    return static_cast<uint8_t *>(at);
  }
  bad("a variable of the case has no address in the native build");
  return nullptr;
}
#include "native_outside.h"

static void run_case() {
  int fn = int(number());
  if (fn < 0 || fn >= lx_function_count) bad("unknown function");
  g_function = fn;
  g_nbuf = int(number());
  if (g_nbuf > MAX_BUFFERS) bad("too many buffers");
  struct Link {
    int buf;
    size_t at;
    const char *to;
    int64_t off;
  };
  static Link links[4096];
  static char *content[MAX_BUFFERS], *name[MAX_BUFFERS];
  int nlinks = 0;
  for (int i = 0; i < g_nbuf; i++) {
    Buffer &b = g_buf[i];
    char *kind = word();
    b.kind = *kind;
    name[i] = kind[1] == ':' ? kind + 2 : nullptr;
    b.align = number();
    b.size = number();
    content[i] = word();
    int k = int(number());
    for (int j = 0; j < k; j++) {
      if (nlinks == 4096) bad("too many pointers");
      Link &l = links[nlinks++];
      l.buf = i;
      l.at = number();
      l.to = word();
      l.off = integer();
    }
  }
  LxValue args[MAX_ARGS], result[2];
  memset(args, 0, sizeof args);
  memset(result, 0, sizeof result);
  int nargs = int(number());
  if (nargs > MAX_ARGS) bad("too many arguments");
  char *arg_text = g_cur;
  g_spacing = true;
  for (int i = 0; i < g_nbuf; i++) {
    Buffer &b = g_buf[i];
    b.base = name[i] ? variable(name[i], b.size) : static_cast<uint8_t *>(allocate(b.kind, b.align, b.size));
    if (!b.base) bad("allocation");
    size_t k = 0;
    for (char *t = content[i]; *t && *t != '-' && k < b.size;) {
      size_t repeated = 1;
      const char *pair = t;
      if (*t == '+') {
        pair++;
        repeated = strtoull(t + 3, &t, 10);
        t++;
      } else t += 2;
      if (*pair == '?') {
        k += repeated;
        continue;
      }
      uint8_t value = uint8_t(nibble(pair[0]) << 4 | nibble(pair[1]));
      while (repeated-- && k < b.size) b.base[k++] = value;
    }
    // ASan rounds an empty block up to one readable byte.
    if (!b.size) forbid(b.base, 1);
    g_region[i] = {b.base, b.size, name[i] ? 'v' : 'b', -1, 0};
  }
  g_nregion = g_nbuf;
  int error = errno;  // One of the variables may be errno.
  for (int i = 0; i < nlinks; i++) {
    void *p = reference(links[i].to, links[i].off);
    memcpy(g_buf[links[i].buf].base + links[i].at, &p, 8);
  }
  g_cur = arg_text;
  for (int i = 0; i < nargs; i++) {
    char kind = *word();
    if (kind == 'f') number();
    if (kind == 'i' || kind == 'f') args[i].i = number(16);
    else if (kind == 'p') {
      const char *to = word();
      args[i].p = reference(to, integer());
    } else if (kind == 'h') {
      uint8_t *to = reinterpret_cast<uint8_t *>(&args[i]);
      for (const char *t = word(); *t; t += 2, to++) {
        *to = *t == '?' ? 0xbe : uint8_t(nibble(t[0]) << 4 | nibble(t[1]));
#if LX_MEMORY
        if (*t == '?') __msan_poison(to, 1);
#endif
      }
    }
  }

  g_answers = number();

  const LxFunction &f = lx_functions[fn];
#if !LX_MEMORY
  // The sanitizer handles SIGABRT and SIGILL. Any other report already says what went wrong.
  __sanitizer_set_death_callback([] {
    if (!strcmp(__asan_get_report_description(), "signal")) stopped();
  });
#endif
  atexit([] {
    if (!LX_MEMORY) stopped();
    _exit(ENDED);
  });
  g_active = true;
  errno = error;
  try {
    f.call(args, result);
    error = errno;
    g_active = false;
    put("ok");
#if LX_MEMORY
    // Enough to see whether this build ran the same code: storage and other values may differ here.
    for (int k = 0; f.result[k]; k++) {
      if (f.result[k] < 'a') {
        put_held(&result[k], f.result[k] - '0');
        continue;
      }
      __msan_unpoison(&result[k], sizeof result[k]);
      if (f.result[k] == 'p') put(result[k].p ? " x" : " n");
      else put(" i %d", result[k].i != 0);
    }
    finish();
#endif
    if (!*f.result) put(" u");
    for (int k = 0; f.result[k]; k++) {
      int64_t off = 0;
      if (f.result[k] < 'a') put_held(&result[k], f.result[k] - '0');
      else if (f.result[k] == 'i') put(" i %llx", static_cast<unsigned long long>(result[k].i));
      else if (f.result[k] == 'p') put_pointer(result[k].i, &off);
      else put(" f %d %llx", f.result[k] == 'd' ? 64 : 32, static_cast<unsigned long long>(result[k].i));
    }
  } catch (const std::runtime_error &e) {
    error = errno;
    g_active = false;
    dump_thrown(&e);
  } catch (const std::logic_error &e) {
    g_active = false;
    dump_thrown(&e);
  } catch (...) {
    error = errno;
    g_active = false;
    dump_thrown<std::runtime_error>(nullptr);
  }
  if (LX_MEMORY) finish();
  // The exception is destroyed by now, so its own storage is not left behind.
  errno = error;
  dump_state();
  dump_left();
  finish();
}

// Before `fork`, the sanitizers lock their tables one entry at a time, and unlock them in both processes. That takes
// longer than a case. It is only needed if another thread could hold one of these locks, so `_Fork` leaves it out.
// The kernel counts the threads of this process as links of the folder, which has two links besides.
static pid_t start_case() {
  struct stat threads;
  bool alone = stat("/proc/self/task", &threads) == 0 && threads.st_nlink == 3;
  return alone ? _Fork() : fork();
}

// How long a case may take. A function that waits forever or never ends for one input often does so for many, and
// then every case would take the full time. `late` is how many of its cases were stopped before.
static void limit_time(unsigned late) {
  rlimit cpu = {5, 6};  // equal limits would end in SIGKILL
  itimerval real = {{0, 0}, {10, 0}};
  if (late >= 10) real.it_value = {0, 500000};
  else if (late >= 3) real.it_value = {1, 0};
  setrlimit(RLIMIT_CPU, &cpu);
  setitimer(ITIMER_REAL, &real, nullptr);
}

// The blocks that a case entered. Cases with the same path share one line in the output.
struct Way {
  uint64_t hash;
  uint32_t n;
  uint32_t *guards;
};

// Turns the record of the last case into a path, in place.
static Way last_way() {
  Way way = {14695981039346656037ull, 0, g_order + 1};
  for (uint32_t i = 1; i <= g_order[0]; i++) {
    uint32_t guard = g_order[i];
    if (!guard) continue;  // The case ended before it wrote this one.
    if (g_hits[guard - 1] == 2) guard |= REPEATED;
    way.guards[way.n++] = guard;
    way.hash = (way.hash ^ guard) * 1099511628211ull;
  }
  return way;
}

int main(int argc, char **argv) {
  if (argc != 7 || !read_code(argv[6])) return 2;
  int in = open(argv[1], O_RDONLY);
  FILE *out = fopen(argv[2], "w");
  FILE *cov = fopen(argv[3], "w");
  int err = open(argv[4], O_RDWR | O_CREAT | O_TRUNC, 0600);
  if (in < 0 || !out || !cov || err < 0) return 2;
  // Each case is one line. A line can be longer than what the allocation limit lets `getline` have.
  off_t whole = lseek(in, 0, SEEK_END);
  char *next = whole > 0 ? static_cast<char *>(mmap(nullptr, whole, PROT_READ | PROT_WRITE, MAP_PRIVATE, in, 0)) : nullptr;
  if (next == MAP_FAILED || (next && next[whole - 1] != '\n')) return 2;
  char *const last = next + whole;
#if LX_MEMORY
  FILE *copies = fopen(argv[5], "r");
  if (!copies || fscanf(copies, "%zu", &g_ncopies) != 1) return 2;
  g_copies = static_cast<Copy *>(calloc(g_ncopies + 1, sizeof *g_copies));
  if (!g_copies) return 2;
  for (size_t i = 0; i < g_ncopies; i++)
    if (fscanf(copies, "%lx %lx", &g_copies[i].back, &g_copies[i].needed) != 2) return 2;
  fclose(copies);
#endif
  int prot = PROT_READ | PROT_WRITE, flags = MAP_SHARED | MAP_ANONYMOUS | MAP_NORESERVE;
  g_out = static_cast<Shared *>(mmap(nullptr, sizeof(Shared), prot, flags, -1, 0));
  if (g_guards > MAX_GUARDS) return 2;
  g_hits = static_cast<uint8_t *>(mmap(nullptr, MAX_GUARDS, prot, flags, -1, 0));
  g_order = static_cast<uint32_t *>(mmap(nullptr, (MAX_GUARDS + 1) * sizeof *g_order, prot, flags, -1, 0));
  g_calls = static_cast<Shared *>(mmap(nullptr, sizeof(Shared), prot, flags, -1, 0));
  if (g_out == MAP_FAILED || g_hits == MAP_FAILED || g_order == MAP_FAILED || g_calls == MAP_FAILED) return 2;
#if !LX_MEMORY
  flags = MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE;
  g_arena = static_cast<uint8_t *>(mmap(nullptr, ARENA, prot, flags, -1, 0));
  if (g_arena == MAP_FAILED) return 2;
#endif

  // Every case runs in a fork of this process, so these addresses hold for all of them.
  fprintf(out, "symbols addresses");
  for (const LxSymbol *s = lx_symbols; s->name; s++)
    fprintf(out, " %s=%llx", s->name, static_cast<unsigned long long>(reinterpret_cast<uintptr_t>(s->at)));
  for (const LxVariable *v = lx_variables; v->name; v++)
    fprintf(out, " g:%s=%llx", v->name, static_cast<unsigned long long>(reinterpret_cast<uintptr_t>(v->at())));
  fputc('\n', out);

  static char report[16384];
  static Way paths[1 << 17];
  size_t npaths = 0;
  long function = -1;
  unsigned late = 0;
  while (next < last) {
    memset(g_hits, 0, g_guards);
    memset(g_order, 0, (g_order[0] + size_t{1}) * sizeof *g_order);
    g_cur = next;
    next = static_cast<char *>(memchr(next, '\n', last - next));
    *next++ = 0;
    char *id = word();
    g_id = id;
    // The number of the function comes first in the name of a case.
    long number = 0;
    for (const char *c = id; *c >= '0' && *c <= '9'; c++) number = 10 * number + (*c - '0');
    if (number != function) function = number, late = 0;
    Shared *const both[] = {g_out, g_calls};
    for (Shared *s : both) {
      s->used = s->done = 0;
      s->overflow = s->finished = s->stopped = false;
    }
    if (ftruncate(err, 0) || lseek(err, 0, SEEK_SET)) return 2;
    fflush(out);
    pid_t pid = start_case();
    if (pid < 0) return 2;
    if (pid == 0) {
      dup2(err, 2);
      int null = open("/dev/null", O_RDWR);
      dup2(null, 0);
      dup2(null, 1);
      limit_time(late);
      run_case();
    }
    int status = 0;
    while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
    late += WIFSIGNALED(status) && (WTERMSIG(status) == SIGALRM || WTERMSIG(status) == SIGXCPU);
    fwrite(g_calls->text, 1, g_calls->done, out);
    if (g_calls->stopped) fprintf(out, "%s harness the record of a call failed\n", id);
    else if (g_calls->overflow || (g_out->finished && g_out->overflow)) fprintf(out, "%s harness output limit\n", id);
    else if (g_out->finished) {
      fprintf(out, "%s ", id);
      fwrite(g_out->text, 1, g_out->used, out);
      fputc('\n', out);
    } else {
      int code = WIFSIGNALED(status) ? 1000 + WTERMSIG(status) : WEXITSTATUS(status);
      ssize_t n = pread(err, report, sizeof report, 0);
      fprintf(out, "%s died %d ", id, code);
      for (ssize_t i = 0; i < n; i++) fprintf(out, "%02x", uint8_t(report[i]));
      if (n <= 0) fputc('-', out);
      if (g_out->stopped) {
        fputc(' ', out);
        fwrite(g_out->text, 1, g_out->used, out);
      }
      fputc('\n', out);
    }
    size_t at = 0;
    Way way = last_way();
    const size_t bytes = way.n * sizeof *way.guards;
    while (at < npaths && (paths[at].hash != way.hash || paths[at].n != way.n || memcmp(paths[at].guards, way.guards, bytes))) at++;
    if (at == npaths) {
      if (npaths == sizeof paths / sizeof *paths) return 2;
      uint32_t *guards = static_cast<uint32_t *>(malloc(bytes + 1));
      if (!guards) return 2;
      memcpy(guards, way.guards, bytes);
      way.guards = guards;
      paths[npaths++] = way;
      fprintf(cov, "path");
      for (uint32_t i = 0; i < way.n; i++)
        fprintf(cov, guards[i] & REPEATED ? " %u+" : " %u", (guards[i] & ~REPEATED) - 1);
      fputc('\n', cov);
    }
    fprintf(cov, "case %s %zu\n", id, at);
  }
  size_t n = size_t(g_pcs_end - g_pcs) / 2;
  for (size_t i = 0; i < n && i < g_guards; i++)
    fprintf(cov, "pc %lx %lx\n", (unsigned long)g_pcs[2 * i], (unsigned long)g_pcs[2 * i + 1]);
  return fclose(out) || fclose(cov) ? 2 : 0;
}
