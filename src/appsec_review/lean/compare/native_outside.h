// Records the calls of functions that the models leave outside. Part of native_runtime.cpp.
//
// The build sends the target's calls of such a function to a generated wrapper. The wrapper asks here
// whether a modeled function made the call, and reports what is there before and after it. Each call gives
//
//   <id>@<n> call <function> <argument types>> <arguments> <memory>     in the form of a result line
//   <id>@<n>= answer <what the call did>                                in the form of lean/compare/answers.py
//   <id>@<n>= lost <why its answer can't be written down>
//
// The second line is missing if the call never came back. A function that no run may call does not run: the
// case brings its answers along, and the wrapper does what they say.
//
// Nothing here may allocate, and memory is read with volatile loads: the compiler could turn a loop into
// memcpy, which the sanitizer checks even when it is called from here.
#pragma once

static Shared *g_calls;
static const char *g_id;
static int g_function;
static int g_nobject;

// ---- answers that a case brings along
//
// They stand in for functions that no run may call. All objects that they name were made here, so the number
// of an object is its place in g_given, in both builds.

static uint64_t g_answers;  // how many are left at g_cur
static const uint64_t *g_arguments;

struct Given {
  uint8_t *base;
  char kind;
};
static Given g_given[MAX_REGIONS];

/// A place that an answer names. A new object only gets its address when the answer is carried out.
struct To {
  uint8_t *at;
  int object;  // or -1
  int64_t off;
};
struct Value {
  char how;  // 'i' for a number, 'n' for null, or a place
  uint64_t number;
  To to;
};
struct Stored {
  size_t at;
  Value v;
};
static const int MAX_STORED = 4096;
static Stored g_stored[MAX_STORED];
static int g_nstored;

/// Bytes to set from a place on, and the pointers among them.
struct Part {
  To to;
  const char *data;
  int first, end;
};

static uint8_t *address(const To &t) { return t.object < 0 ? t.at : g_given[t.object].base + t.off; }
static uint64_t bits(const Value &v) {
  return v.how == 'i' ? v.number : v.how == 'n' ? 0 : reinterpret_cast<uint64_t>(address(v.to));
}

/// Read a list's length.
static int several(int most) {
  uint64_t n = number();
  if (n > uint64_t(most)) bad("an answer is too long");
  return int(n);
}

RAW static To place_of(const char *kind) {
  if (*kind == 'd') {
    int64_t off = integer();
    To from = place_of(word());
    return {*reinterpret_cast<uint8_t *const volatile *>(address(from)) + off, -1, 0};
  }
  uint64_t n = number();
  int64_t off = integer();
  if (*kind == 'a') return {reinterpret_cast<uint8_t *>(g_arguments[n]) + off, -1, 0};
  if (*kind == 'p' && n < uint64_t(g_nbuf)) return {g_buf[n].base + off, -1, 0};
  if (*kind != 'o' || n >= MAX_REGIONS) bad("an answer names an unknown place");
  return {nullptr, int(n), off};
}

static Value value_of() {
  const char *kind = word();
  if (*kind == 'i') return {'i', number(16), {}};
  if (*kind == 'n') return {'n', 0, {}};
  return {'p', 0, place_of(kind)};
}

static Part part_of(const To &to) {
  Part p = {to, word(), g_nstored, g_nstored};
  for (int left = several(MAX_STORED - g_nstored); left; left--) {
    size_t at = number();
    g_stored[g_nstored++] = {at, value_of()};
  }
  p.end = g_nstored;
  return p;
}

RAW static void fill(const Part &p) {
  uint8_t *to = address(p.to);
  if (*p.data != '-')
    for (const char *t = p.data; *t; t += 2, to++) {
      if (*t == '=') continue;
      bool set = *t != '?' && *t != '*';
      *(volatile uint8_t *)to = set ? uint8_t(nibble(t[0]) << 4 | nibble(t[1])) : 0xbe;
#if LX_MEMORY
      if (!set) __msan_poison(to, 1);
#endif
    }
  for (int i = p.first; i < p.end; i++)
    *reinterpret_cast<volatile uint64_t *>(address(p.to) + g_stored[i].at) = bits(g_stored[i].v);
}

static void release(uint8_t *p) {
  char kind = 'm';
  for (int i = 0; i < g_nbuf; i++)
    if (g_buf[i].base == p) kind = g_buf[i].kind;
  for (int i = 0; i < g_nobject; i++)
    if (g_given[i].base == p) kind = g_given[i].kind;
  if (kind == 'n') ::operator delete(p);
  else if (kind == 'a') ::operator delete[](p);
  else free(p);
}

RAW void lx_give(int row, const uint64_t *arguments, uint64_t *results) {
  int error = errno;
  g_active = g_log = false;
  const LxOutside &f = lx_outside[row];
  const char *symbol = "", *types = "";
  if (g_answers) {
    g_answers--;
    symbol = word();
    types = word();
  }
  size_t n = strlen(f.arguments);
  if (strcmp(symbol, f.name) || strncmp(types, f.arguments, n) || types[n] != '>' || strcmp(types + n + 1, f.results)) {
    put("unanswered %s", f.name);
    finish();
  }
  char ending = *word();
  if (ending != 'r' && ending != 'e') bad("a stand-in can only return or end the program");
  g_arguments = arguments;
  g_nstored = 0;
  static Part part[MAX_REGIONS];
  static To gone[MAX_REGIONS];
  Value value[2];
  int values = several(2), parts = 0;
  for (int i = 0; i < values; i++) value[i] = value_of();
  if (number()) bad("a stand-in reads nothing");
  // The places are those before the call, so all of them are looked up before anything changes.
  int writes = several(MAX_REGIONS / 2);
  for (int i = 0; i < writes; i++) {
    To to = place_of(word());
    part[parts++] = part_of(to);
  }
  for (int made = several(MAX_REGIONS / 2); made; made--) {
    char kind = *word();
    size_t align = number(), size = number();
    if (g_nobject == MAX_REGIONS || g_nregion == MAX_REGIONS) bad("too many objects");
    auto base = static_cast<uint8_t *>(allocate(kind, align, size));
    if (!base) bad("allocation");
    g_given[g_nobject] = {base, kind};
    if (!LX_MEMORY) g_region[g_nregion++] = {base, size, 'h', g_nobject, kind};
    part[parts++] = part_of({nullptr, g_nobject++, 0});
  }
  int released = several(MAX_REGIONS);
  for (int i = 0; i < released; i++) gone[i] = place_of(word());

  // One of the changes may be to errno.
  errno = error;
  for (int i = writes; i < parts; i++) fill(part[i]);
  for (int i = 0; i < writes; i++) fill(part[i]);
  error = errno;
  for (int i = 0; i < values; i++) results[i] = bits(value[i]);
  for (int i = 0; i < released; i++) release(address(gone[i]));
  errno = error;
  g_active = true;
  if (ending == 'r') return;
  lx_after(row, nullptr);
  abort();
}

// ---- which calls count

static const int MAX_CALLS = 64;
static int g_call;

/// Whether a call that returns to `from` is in code that the model of `f` covers.
static bool modeled(const LxCaller &f, const void *from) {
  uintptr_t at = reinterpret_cast<uintptr_t>(from) - 1;
  for (int i = 0; i < g_ncode; i++)
    if (at >= g_code[i].at && at < g_code[i].end)
      for (const char *const *s = f.scope; *s; s++)
        if (!strcmp(*s, g_code[i].symbol)) return true;
  return false;
}

/// The table row for this call, or -1 if the model does not make it. If it has no answer, the case ends.
int lx_counts(int wrapper, const void *from) {
  if (!g_active || g_inside) return -1;
  const LxCaller &f = lx_callers[g_function];
  for (const int *row = f.outside; *row >= 0; row++)
    if (lx_outside[*row].wrapper == wrapper && modeled(f, from)) return *row;
  for (const LxEnd *e = f.ends; e->name; e++)
    if (e->wrapper == wrapper && modeled(f, from)) lx_refuse(e->name);
  return -1;
}
void lx_ends(int wrapper, const void *from) { lx_counts(wrapper, from); }

static Shared *g_result;
static int g_errno;
static void recording(bool on) {
  if (on) {
    g_errno = errno;
    g_active = false;
    g_log = false;
    g_stack = true;
    g_result = g_out;
    g_out = g_calls;
    g_calls->stopped = true;
  } else {
    g_calls->stopped = false;
    g_out = g_result;
    g_stack = false;
    g_active = true;
    errno = g_errno;
  }
}

#if LX_MEMORY
// This build stops at the first read of an unset value. It only notes which calls come before that, without
// what they find.
void lx_before(int row, const uint64_t *) {
  recording(true);
  g_inside = true;
  const LxOutside &f = lx_outside[row];
  if (g_call == MAX_CALLS) g_out->overflow = true;
  put("%s@%d call %s %s>\n", g_id, g_call++, f.name, f.arguments);
  if (!g_out->overflow) g_calls->done = g_calls->used;
  recording(false);
}
void lx_after(int, const uint64_t *) { leave_call(); }
void lx_threw(int) { leave_call(); }
#else

// ---- what a call finds

static const size_t ARENA = size_t(1) << 26;
static uint8_t *g_arena;
static size_t g_arena_used;
static const char *g_lost;

static void lose(const char *why) {
  if (!g_lost) g_lost = why;
}

/// A region as it was before the call, and how the program's own pointers lead to it.
struct Snap {
  Region r;
  bool live;
  uint8_t *copy, *mark;
  char how;       // 'p' buffer, 'o' object, 'a' argument, 'd' pointer stored in region `from` at `slot`
  int from;
  int64_t lands;  // where in this region that pointer leads
  size_t slot;
  bool library;  // whether only a pointer that has no value in the answers leads here
};
static Snap g_snap[MAX_REGIONS];
static int g_nsnap;

// Memory of the program that earlier calls found, and could have kept a pointer to. When a later call no longer
// finds it, an answer has no name for it, so that call may not change it.
static Region g_known[MAX_REGIONS];
static int g_nknown;
struct Kept {
  Region r;
  uint8_t *copy;
};
static Kept g_kept[MAX_REGIONS];
static int g_nkept;

RAW static uint8_t *room(size_t n) {
  size_t whole = (n + 15) & ~size_t(15);
  if (whole > ARENA - g_arena_used) {
    lose("too much memory");
    return nullptr;
  }
  g_arena_used += whole;
  return g_arena + g_arena_used - whole;
}

RAW static uint64_t slot(const uint8_t *base, size_t at) {
  return *reinterpret_cast<const volatile uint64_t *>(base + at);
}
RAW static uint8_t byte(const uint8_t *base, size_t at) { return *(const volatile uint8_t *)(base + at); }

RAW static uint8_t *copied(const uint8_t *from, size_t n) {
  uint8_t *to = room(n);
  if (to)
    for (size_t i = 0; i < n; i++) *(volatile uint8_t *)(to + i) = byte(from, i);
  return to;
}

static void note(int r, char how, int from, int64_t lands, size_t at, bool library = false) {
  g_snap[g_nsnap++] = {g_region[r], live(g_region[r]), nullptr, nullptr, how, from, lands, at, library};
}

/// Copy what this call no longer finds of the memory that earlier ones did, and remember what it finds.
RAW static void keep() {
  int n = 0;
  g_nkept = 0;
  for (int i = 0; i < g_nknown; i++) {
    const Region r = g_known[i];
    bool found = false;
    for (int j = 0; j < g_nsnap; j++)
      found |= !g_snap[j].library && r.base < g_snap[j].r.base + g_snap[j].r.size && g_snap[j].r.base < r.base + r.size;
    if (found || !live(r)) continue;
    g_kept[g_nkept++] = {r, copied(r.base, r.size)};
    g_known[n++] = r;
  }
  g_nknown = n;
  for (int i = 0; i < g_nsnap; i++) {
    const Snap &s = g_snap[i];
    if (s.library || !s.live || !s.r.size || s.how == 'p' || s.how == 'o') continue;
    if (g_nknown == MAX_REGIONS) lose("earlier calls found too many blocks");
    else g_known[g_nknown++] = s.r;
  }
}

/// Note a pointer that the call stored, to memory that the program had none to.
static void remember(const uint8_t *at, uint64_t value) {
  for (int i = 0; i < g_nopaque; i++)
    if (g_opaque[i].at == at && g_opaque[i].value == value) return;
  if (g_nopaque == MAX_OPAQUE) lose("it stored too many pointers to memory that the program had none to");
  else g_opaque[g_nopaque++] = {at, value};
}

static uint64_t cut(uint64_t v, char type) {
  int bits = type == 'b' ? 1 : type == 'c' ? 8 : type == 's' ? 16 : type == 'i' ? 32 : 64;
  return bits == 64 ? v : v & ((uint64_t(1) << bits) - 1);
}

RAW void lx_before(int row, const uint64_t *a) {
  recording(true);
  g_inside = true;
  g_lost = nullptr;
  g_arena_used = 0;
  g_nsnap = 0;
  const LxOutside &f = lx_outside[row];
  if (g_call == MAX_CALLS) g_out->overflow = true;
  for (int i = 0; i < g_nregion; i++)
    if (i < g_nbuf) note(i, 'p', i, 0, 0);
    else note(i, 'o', g_region[i].object, 0, 0);
  put("%s@%d call %s %s>", g_id, g_call, f.name, f.arguments);
  for (int i = 0; f.arguments[i]; i++) {
    int64_t off = 0;
    if (f.arguments[i] != 'p') put(" i %llx", static_cast<unsigned long long>(cut(a[i], f.arguments[i])));
    else if (put_pointer(a[i], &off) >= g_nsnap) note(g_nsnap, 'a', i, off, 0);
  }
  // The first pass leaves out pointers without a value. What only they lead to is the library's: the program has
  // no name for it, so a change there is not part of the answer.
  for (int library = 0; library <= (g_nopaque > 0); library++)
    for (int i = 0; i < g_nsnap && !g_out->overflow; i++) {
      Snap &s = g_snap[i];
      if (!s.live || !(s.copy || (s.copy = copied(s.r.base, s.r.size)))) continue;
      for (size_t k = 0; k + 8 <= s.r.size && !g_out->overflow; k += 8) {
        int64_t off = 0;
        uint64_t v = slot(s.copy, k);
        if (!library && opaque(v)) continue;
        if (region_of(v, &off) >= g_nsnap) note(g_nsnap, 'd', i, off, k, library);
      }
    }
  if (!g_out->overflow) keep();
  dump_state();
  put("\n");
  if (!g_out->overflow) g_calls->done = g_calls->used;
  g_nlog = 0;
  recording(false);
  g_log = true;
}

// ---- what a call did

enum Mark : uint8_t { SAME, CHANGED, LINK, LINKED, OPAQUE };

static int g_new[MAX_REGIONS], g_nnew;

/// Whether an answer can name this region. A block that this call allocated becomes the next object.
static bool named(int r) {
  if ((r < g_nsnap && !g_snap[r].library) || g_region[r].object >= 0) return true;
  if (g_region[r].kind != 'h' || !live(g_region[r])) return false;
  for (int i = 0; i < g_nlog && i < MAX_LOG; i++)
    if (g_noted[i].at == g_region[r].base) {
      g_region[r].made = g_noted[i].kind;
      g_region[r].object = g_nobject++;
      g_new[g_nnew++] = r;
      return true;
    }
  return false;
}

/// Mark the pointer slot at `k` if it holds one. Memory the program had no pointer to stays the library's.
RAW static void mark_slot(const uint8_t *base, uint8_t *mark, size_t k) {
  int64_t off = 0;
  int r = region_of(slot(base, k), &off);
  if (r < 0) return;
  bool known = named(r);
  if (!known) remember(base + k, slot(base, k));
  for (size_t i = 0; i < 8; i++) mark[k + i] = !known ? OPAQUE : i ? LINKED : LINK;
}

RAW static void compare(Snap &s) {
  size_t n = s.r.size;
  if (!s.copy || !(s.mark = room(n))) return;
  for (size_t i = 0; i < n; i++) s.mark[i] = byte(s.r.base, i) == s.copy[i] ? SAME : CHANGED;
  for (size_t k = 0; k + 8 <= n; k += 8)
    if (slot(s.r.base, k) != slot(s.copy, k)) mark_slot(s.r.base, s.mark, k);
}

/// Mark the content of a new object. A byte with the value that fills new blocks counts as never set.
RAW static uint8_t *content(const Region &r) {
  uint8_t *mark = room(r.size);
  if (!mark) return nullptr;
  for (size_t i = 0; i < r.size; i++) mark[i] = r.kind == 'h' && byte(r.base, i) == 0xbe ? OPAQUE : CHANGED;
  for (size_t k = 0; k + 8 <= r.size; k += 8) mark_slot(r.base, mark, k);
  return mark;
}

static void put_place(int r, int64_t off) {
  if (r >= g_nsnap || g_snap[r].library) {
    put(" o %d %lld", g_region[r].object, static_cast<long long>(off));
    return;
  }
  const Snap &s = g_snap[r];
  bool direct = s.how == 'p' || s.how == 'o';
  long long at = off - (direct ? 0 : s.lands);
  if (s.how != 'd') {
    put(" %c %d %lld", s.how, s.from, at);
    return;
  }
  put(" d %lld", at);
  put_place(s.from, int64_t(s.slot));
}

RAW static void put_marked(const uint8_t *base, const uint8_t *mark, size_t start, size_t end) {
  put(start == end ? " -" : " ");
  int links = 0;
  for (size_t i = start; i < end; i++) {
    uint8_t zero = 0, now = byte(base, i);
    if (mark[i] == SAME) put("==");
    else if (mark[i] == OPAQUE) put("**");
    else put_hex(mark[i] == CHANGED ? &now : &zero, 1);
    links += mark[i] == LINK;
  }
  put(" %d", links);
  for (size_t i = start; i < end; i++) {
    if (mark[i] != LINK) continue;
    int64_t off = 0;
    int r = region_of(slot(base, i), &off);
    put(" %zu", i - start);
    put_place(r, off);
  }
}

/// Each changed range of a region. An unchanged byte that could have been set to the value it had is part
/// of the range next to it: "==" says that it has the old value, but that the call may have set it.
RAW static int put_writes(int r, bool print) {
  const Snap &s = g_snap[r];
  int count = 0;
  if (!s.mark) return 0;
  auto unset = [&](size_t i) {
    return strchr("bvhse", s.r.kind) && byte(s.r.base, i) == 0xbe;
  };
  for (size_t i = 0; i < s.r.size;) {
    if (s.mark[i] == SAME) {
      i++;
      continue;
    }
    size_t start = i, end = i;
    for (; i < s.r.size && i <= end + 8; i++)
      if (s.mark[i] != SAME) end = i + 1;
    i = end;
    count++;
    if (!print) continue;
    if (start && unset(start - 1)) start--;
    if (end < s.r.size && unset(end)) end++;
    put_place(r, int64_t(start));
    put_marked(s.r.base, s.mark, start, end);
  }
  return count;
}

RAW static void answer(int row, const uint64_t *result, const char *thrown) {
  const LxOutside &f = lx_outside[row];
  if (g_nlog > MAX_LOG) lose("too many allocations");
  g_nnew = 0;
  int count = 0, values[2] = {-1, -1};
  int64_t at[2] = {0, 0};
  bool gone[MAX_REGIONS];
  for (; result && f.results[count]; count++) {
    if (f.results[count] != 'p' || !result[count]) continue;
    int r = region_of(result[count], &at[count]);
    if (r < 0 && f.keeps) {
      const char *text = reinterpret_cast<const char *>(result[count]);
      if ((r = g_nregion) == MAX_REGIONS) lose("too many regions");
      else g_region[g_nregion++] = {(uint8_t *)text, f.keeps < 0 ? strlen(text) + 1 : size_t(f.keeps), 'g', -1, 0};
    }
    if (r < 0 || r == MAX_REGIONS) lose("the result points to unknown memory");
    else if (!named(r)) {
      if (!f.keeps) lose("the result points to memory the program had no pointer to");
      g_region[r].kind = 'l';
      g_region[r].made = 'l';
      g_region[r].object = g_nobject++;
      g_new[g_nnew++] = r;
    }
    values[count] = r;
  }
  for (int i = 0; i < g_nsnap; i++) {
    bool known = g_snap[i].live && !g_snap[i].library;
    gone[i] = known && !live(g_snap[i].r);
    if (known && !gone[i]) compare(g_snap[i]);
  }
  for (int i = 0; i < g_nkept; i++) {
    const Kept &k = g_kept[i];
    bool same = live(k.r);
    for (size_t j = 0; j < k.r.size && same && k.copy; j++) same = byte(k.r.base, j) == k.copy[j];
    if (!same) lose("it changed memory through a pointer that it had kept");
  }
  static uint8_t *marks[MAX_REGIONS];
  for (int i = 0; i < g_nnew; i++) marks[i] = content(g_region[g_new[i]]);

  put("%s@%d= ", g_id, g_call);
  if (g_lost) put("lost %s", g_lost);
  else {
    put("answer %s %s>%s %s%s %d", f.name, f.arguments, f.results, thrown ? "t:_ZTI" : "r", thrown ? thrown : "", count);
    for (int i = 0; i < count; i++)
      if (f.results[i] != 'p') put(" i %llx", static_cast<unsigned long long>(cut(result[i], f.results[i])));
      else if (values[i] < 0) put(" n");
      else put_place(values[i], at[i]);
    int writes = 0, released = 0;
    for (int i = 0; i < g_nsnap; i++) {
      writes += put_writes(i, false);
      released += gone[i];
    }
    put(" 0 %d", writes);
    for (int i = 0; i < g_nsnap; i++) put_writes(i, true);
    put(" %d", g_nnew);
    for (int i = 0; i < g_nnew; i++) {
      const Region &r = g_region[g_new[i]];
      put(" %c 16 %zu", r.made, r.size);
      put_marked(r.base, marks[i], 0, r.size);
    }
    put(" %d", released);
    for (int i = 0; i < g_nsnap; i++)
      if (gone[i]) put_place(i, 0);
  }
  put("\n");
  if (!g_out->overflow) g_calls->done = g_calls->used;

  g_call++;
  leave_call();
}

/// The case already has this answer, so only note that the call got one.
static void given(int row) {
  const LxOutside &f = lx_outside[row];
  put("%s@%d= answer %s %s>%s given\n", g_id, g_call, f.name, f.arguments, f.results);
  if (!g_out->overflow) g_calls->done = g_calls->used;
  g_call++;
  leave_call();
}

void lx_after(int row, const uint64_t *result) {
  recording(true);
  if (lx_outside[row].chosen) given(row);
  else answer(row, result, nullptr);
  recording(false);
}

void lx_threw(int row) {
  recording(true);
  const std::type_info *t = abi::__cxa_current_exception_type();
  answer(row, nullptr, t ? t->name() : "unknown");
  recording(false);
}
#endif
