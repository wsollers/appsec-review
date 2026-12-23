// Runs generated cases against sanitizer-built target functions, one forked child per case.
//
// The generated file "shims.inc" supplies `lx_functions`, `lx_symbols` and `lx_variables`. judge.py reads the result lines. Nothing here is
// instrumented for coverage, so the guard table holds target code only.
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
#include <csignal>
#include <cstdarg>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cxxabi.h>
#include <dlfcn.h>
#include <fcntl.h>
#include <map>
#include <vector>
#include <new>
#include <string>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <typeinfo>
#include <unistd.h>

#define RAW __attribute__((no_sanitize("address", "undefined", "memory")))

union LxValue {
  uint64_t i;
  void *p;
};

struct LxFunction {
  const char *name;
  void (*call)(const LxValue *, LxValue *);
  const char *result;  // one letter per returned register: 'i' integer, 'p' pointer
};

/// A constant or function that a model names. The table ends with a null name.
struct LxSymbol {
  const char *name;
  const void *at;
};

/// A variable that cases set. The table ends with a null name.
struct LxVariable {
  const char *name;
  void *(*at)();
};

static void bad(const char *why);
#include "shims.inc"

// A failed request must throw as the standard says, rather than end the process as ASan does. The
// nothrow form keeps the allocation tagged as `operator new` for mismatch checks. MemorySanitizer
// does not allow the operators to be replaced, so there such a case ends without an answer.
#if !LX_MEMORY
void *operator new(size_t n) {
  void *p = ::operator new(n, std::nothrow);
  if (!p) throw std::bad_alloc();
  return p;
}
void *operator new[](size_t n) {
  void *p = ::operator new[](n, std::nothrow);
  if (!p) throw std::bad_alloc();
  return p;
}
#endif

// ---- heap layout
//
// A redzone catches small overruns only. Every block is followed by poisoned neighbours of the same
// size, so an access that jumps far past a block does not land in another live one.

static bool g_spacing;

static void forbid(void *p, size_t n) {
#if !LX_MEMORY
  __asan_poison_memory_region(p, n);
#endif
}
static void space_after(size_t size) {
  if (LX_MEMORY) return;
  if (!g_spacing || size > (1 << 16)) return;
  g_spacing = false;
  for (int i = 0; i < 8; i++)
    if (void *p = malloc(size)) forbid(p, size ? size : 1);
  g_spacing = true;
}
extern "C" void __sanitizer_malloc_hook(const volatile void *, size_t size) { space_after(size); }
extern "C" void __sanitizer_free_hook(const volatile void *) {}

// ---- coverage

static uint8_t *g_hits;
static size_t g_guards;
static const uintptr_t *g_pcs, *g_pcs_end;
static bool g_active;
static const size_t MAX_GUARDS = 1 << 20;

extern "C" void __sanitizer_cov_trace_pc_guard_init(uint32_t *start, uint32_t *stop) {
  if (start == stop || *start) return;
  for (uint32_t *g = start; g < stop; g++) *g = ++g_guards;
}
extern "C" void __sanitizer_cov_pcs_init(const uintptr_t *beg, const uintptr_t *end) {
  g_pcs = beg;
  g_pcs_end = end;
}
extern "C" RAW void __sanitizer_cov_trace_pc_guard(uint32_t *guard) {
  if (g_active && *guard && *guard < MAX_GUARDS) g_hits[*guard - 1] = 1;
}

// ---- indeterminate values

#if LX_MEMORY
// MemorySanitizer waits until a value decides a branch. The model stops at the load, so check there.
RAW static void loaded(const void *p, size_t n) {
  if (!g_active || __msan_test_shadow(p, n) < 0) return;
  g_active = false;
  static const char text[] = "==1==ERROR: MemorySanitizer: load of an indeterminate value\n";
  if (write(2, text, sizeof text - 1) < 0) _exit(76);
  __sanitizer_print_stack_trace();
  _exit(77);
}
extern "C" RAW void __sanitizer_cov_load1(uint8_t *p) { loaded(p, 1); }
extern "C" RAW void __sanitizer_cov_load2(uint16_t *p) { loaded(p, 2); }
extern "C" RAW void __sanitizer_cov_load4(uint32_t *p) { loaded(p, 4); }
extern "C" RAW void __sanitizer_cov_load8(uint64_t *p) { loaded(p, 8); }
extern "C" RAW void __sanitizer_cov_load16(__uint128_t *p) { loaded(p, 16); }
#endif

// ---- output

struct Shared {
  size_t used;
  bool overflow;
  bool finished;  // the text is the answer, not what a target that ended the program left behind
  bool stopped;   // the text is the memory of a target that ended the program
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
  char kind;  // 'b' input buffer, 'v' variable of the case, 'h' other heap block, 'g' other global
};
static Region g_region[MAX_REGIONS];
static int g_nregion;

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
  g_out->finished = true;
  _exit(code);
}

static void bad(const char *why) {
  put("harness %s", why);
  finish(3);
}

static void *allocate(char kind, size_t align, size_t n) {
  space_after(n);
  if (kind == 'n') return ::operator new(n);
  if (kind == 'a') return ::operator new[](n);
  if (align > 16) return aligned_alloc(align, n);
  return malloc(n);
}

static int nibble(char c) { return c <= '9' ? c - '0' : c - 'a' + 10; }

static void *reference(uint64_t b, int64_t off) {
  if (b >= uint64_t(g_nbuf)) bad("reference to a missing buffer");
  return reinterpret_cast<void *>(reinterpret_cast<uintptr_t>(g_buf[b].base) + off);
}

/// Index of the region that holds `v`, or -1 when it is not the address of an object.
RAW static int region_of(uintptr_t v, int64_t *off) {
  if (v < 65536) return -1;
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
  char kind = !strcmp(what, "heap") ? 'h' : !strcmp(what, "global") ? 'g' : 0;
  if (!kind) return -1;
  *off = int64_t(v - reinterpret_cast<uintptr_t>(base));
  for (int i = 0; i < g_nregion; i++)
    if (g_region[i].base == base) return i;
  if (g_nregion == MAX_REGIONS) {
    g_out->overflow = true;
    return -1;
  }
  g_region[g_nregion] = {static_cast<uint8_t *>(base), size, kind};
  return g_nregion++;
}

RAW static void dump_state() {
  for (int i = 0; i < g_nregion && !g_out->overflow; i++) {
    Region r = g_region[i];
    bool live = r.kind == 'g' || r.kind == 'v' || __sanitizer_get_ownership(r.base);
    put(" R %d %c %zu %d ", i, r.kind, r.size, live ? 1 : 0);
    if (!live || r.size == 0) {
      put("- ]");
      continue;
    }
    put_hex(r.base, r.size);
    for (size_t k = 0; k + 8 <= r.size && !g_out->overflow; k += 8) {
      uintptr_t v;
      memcpy(&v, r.base + k, 8);
      int64_t off = 0;
      int t = region_of(v, &off);
      if (t >= 0) put(" %zu %d %lld", k, t, static_cast<long long>(off));
    }
    put(" ]");
  }
}

/// Write down the memory of a target that ended the program itself, for example in a failed assertion.
RAW static void stopped() {
  if (!g_active) return;
  g_active = g_spacing = false;
  g_out->used = 0;
  g_out->overflow = false;
  dump_state();
  g_out->stopped = !g_out->overflow;
}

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

static void run_case() {
  int fn = int(number());
  if (fn < 0 || fn >= int(sizeof lx_functions / sizeof *lx_functions)) bad("unknown function");
  g_nbuf = int(number());
  if (g_nbuf > MAX_BUFFERS) bad("too many buffers");
  struct Link {
    int buf;
    size_t at;
    uint64_t to;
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
      l.to = number();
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
    if (content[i][0] != '-')
      for (size_t k = 0; k < b.size; k++)
        if (content[i][2 * k] != '?')
          b.base[k] = uint8_t(nibble(content[i][2 * k]) << 4 | nibble(content[i][2 * k + 1]));
    // ASan rounds an empty block up to one readable byte.
    if (!b.size) forbid(b.base, 1);
    g_region[i] = {b.base, b.size, name[i] ? 'v' : 'b'};
  }
  g_nregion = g_nbuf;
  for (int i = 0; i < nlinks; i++) {
    void *p = reference(links[i].to, links[i].off);
    memcpy(g_buf[links[i].buf].base + links[i].at, &p, 8);
  }
  g_cur = arg_text;
  for (int i = 0; i < nargs; i++) {
    char kind = *word();
    if (kind == 'i') args[i].i = number(16);
    else if (kind == 'p') {
      uint64_t b = number();
      args[i].p = reference(b, integer());
    }
  }

  const LxFunction &f = lx_functions[fn];
#if !LX_MEMORY
  // The sanitizer handles SIGABRT and SIGILL. Any other report already says what went wrong.
  __sanitizer_set_death_callback([] {
    if (!strcmp(__asan_get_report_description(), "signal")) stopped();
  });
#endif
  atexit([] {
    if (!LX_MEMORY) stopped();
    _exit(79);
  });
  g_active = true;
  try {
    f.call(args, result);
    g_active = false;
    put("ok");
    if (LX_MEMORY) finish();
    if (!*f.result) put(" u");
    for (int k = 0; f.result[k]; k++) {
      int64_t off = 0;
      void *p = result[k].p;
      if (f.result[k] == 'i') put(" i %llx", static_cast<unsigned long long>(result[k].i));
      else if (!p) put(" n");
      else {
        int r = region_of(reinterpret_cast<uintptr_t>(p), &off);
        if (r < 0) put(" x");
        else put(" p %d %lld", r, static_cast<long long>(off));
        put(" @%llx", static_cast<unsigned long long>(result[k].i));
      }
    }
  } catch (...) {
    g_active = false;
    if (LX_MEMORY) {
      // The type's name comes from a library that this build does not check.
      put("threw unknown");
      finish();
    }
    const std::type_info *t = abi::__cxa_current_exception_type();
    int status = 0;
    char *name = t ? abi::__cxa_demangle(t->name(), nullptr, nullptr, &status) : nullptr;
    for (char *c = name; c && *c; c++)
      if (*c == ' ') *c = '_';
    put("threw %s", name ? name : "unknown");
    dump_state();
    finish();
  }
  dump_state();
  finish();
}

int main(int argc, char **argv) {
  if (argc != 5) return 2;
  FILE *in = fopen(argv[1], "r");
  FILE *out = fopen(argv[2], "w");
  FILE *cov = fopen(argv[3], "w");
  int err = open(argv[4], O_RDWR | O_CREAT | O_TRUNC, 0600);
  if (!in || !out || !cov || err < 0) return 2;
  int prot = PROT_READ | PROT_WRITE, flags = MAP_SHARED | MAP_ANONYMOUS | MAP_NORESERVE;
  g_out = static_cast<Shared *>(mmap(nullptr, sizeof(Shared), prot, flags, -1, 0));
  g_hits = static_cast<uint8_t *>(mmap(nullptr, MAX_GUARDS, prot, flags, -1, 0));
  if (g_out == MAP_FAILED || g_hits == MAP_FAILED) return 2;

  // Every case runs in a fork of this process, so these addresses hold for all of them.
  fprintf(out, "symbols addresses");
  for (const LxSymbol *s = lx_symbols; s->name; s++)
    fprintf(out, " %s=%llx", s->name, static_cast<unsigned long long>(reinterpret_cast<uintptr_t>(s->at)));
  for (const LxVariable *v = lx_variables; v->name; v++)
    fprintf(out, " g:%s=%llx", v->name, static_cast<unsigned long long>(reinterpret_cast<uintptr_t>(v->at())));
  fputc('\n', out);

  char *line = nullptr;
  size_t cap = 0;
  static char report[16384];
  std::vector<std::vector<uint8_t>> paths;
  while (getline(&line, &cap, in) > 0) {
    memset(g_hits, 0, g_guards);
    g_cur = line;
    char *id = word();
    g_out->used = 0;
    g_out->overflow = g_out->finished = g_out->stopped = false;
    if (ftruncate(err, 0) || lseek(err, 0, SEEK_SET)) return 2;
    fflush(out);
    pid_t pid = fork();
    if (pid < 0) return 2;
    if (pid == 0) {
      dup2(err, 2);
      int null = open("/dev/null", O_RDWR);
      dup2(null, 0);
      dup2(null, 1);
      rlimit cpu = {5, 5};
      setrlimit(RLIMIT_CPU, &cpu);
      alarm(10);
      run_case();
    }
    int status = 0;
    while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
    if (g_out->finished && g_out->overflow) fprintf(out, "%s harness output limit\n", id);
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
    // Cases that took the same blocks share one path line.
    std::vector<uint8_t> path(g_hits, g_hits + g_guards);
    size_t at = 0;
    while (at < paths.size() && paths[at] != path) at++;
    if (at == paths.size()) {
      paths.push_back(path);
      fprintf(cov, "path");
      for (size_t i = 0; i < g_guards; i++)
        if (g_hits[i]) fprintf(cov, " %zu", i);
      fputc('\n', cov);
    }
    fprintf(cov, "case %s %zu\n", id, at);
  }
  size_t n = size_t(g_pcs_end - g_pcs) / 2;
  for (size_t i = 0; i < n && i < g_guards; i++)
    fprintf(cov, "pc %lx %lx\n", (unsigned long)g_pcs[2 * i], (unsigned long)g_pcs[2 * i + 1]);
  return fclose(out) || fclose(cov) ? 2 : 0;
}
