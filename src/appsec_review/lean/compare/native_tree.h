// The functions behind std::map and std::set that only exist in the shared library of libstdc++.
//
// No sanitizer sees what that library does. So the memory build runs the functions below in its place. The
// address build runs both on the same nodes: first these, which report a bad access, and then those of the
// library, which have to give the same result and leave the same links and colors.
//
// The end of a tree has no element. What lies behind it belongs to the map or to the object around it, so no
// sanitizer reports a program that reads an element there. Both builds check for it, here and in the header
// that `run.TREE_HEADER_TEXT` puts in front of the one of the library.
//
// Included by native_runtime.cpp. StdTree.lean describes the nodes and does the same steps in the same order.

namespace tree {

enum LxSide { LX_LEFT, LX_RIGHT };
static const int32_t LX_RED = 0, LX_BLACK = 1;

static LxSide other(LxSide d) { return d == LX_LEFT ? LX_RIGHT : LX_LEFT; }

/// Stop as at a report of AddressSanitizer, which does not look at the alignment.
[[noreturn]] RAW static void fault(const char *why) {
  g_active = false;
  static const char text[] = "==1==ERROR: AddressSanitizer: ";
  if (write(2, text, sizeof text - 1) < 0 || write(2, why, strlen(why)) < 0 || write(2, "\n", 1) < 0) _exit(76);
  __sanitizer_print_stack_trace();
  _exit(77);
}

template <class T> static T *member(void *x, size_t at) {
  if (!x) fault("null pointer used as a tree node");
  const uintptr_t p = reinterpret_cast<uintptr_t>(x) + at;
  if (p % alignof(T)) fault("misaligned address of a tree node");
  return reinterpret_cast<T *>(p);
}

template <class T> static T get(void *x, size_t at) {
  T *p = member<T>(x, at);
#if LX_MEMORY
  loaded(p, sizeof(T), nullptr);
#endif
  return *p;
}

// ---- what a call changed

struct LxChange {
  void *at;
  uint64_t value;  // before the change, and after it once `both` has undone it
  uint32_t size;
};
static LxChange g_changes[4096];
static size_t g_nchanges;  // can exceed the number that is kept, in a tree whose links form a circle

RAW static uint64_t raw_value(const void *p, size_t n) {
  uint64_t v = 0;
  for (size_t i = 0; i < n; i++) reinterpret_cast<uint8_t *>(&v)[i] = static_cast<const volatile uint8_t *>(p)[i];
  return v;
}

template <class T> static void set(void *x, size_t at, T v) {
  T *p = member<T>(x, at);
#if !LX_MEMORY
  if (g_nchanges++ < sizeof g_changes / sizeof *g_changes)
    g_changes[g_nchanges - 1] = {p, raw_value(p, sizeof v), sizeof v};
#endif
  *p = v;
}

/// The result of `mine`, after the function of the library has done the same.
template <class Mine, class Library> static void *both(Mine mine, Library library) {
  g_nchanges = 0;
  void *out = mine();
#if !LX_MEMORY
  const size_t n = g_nchanges;
  if (n > sizeof g_changes / sizeof *g_changes) lx_bad("a call changed too many links of a tree");
  for (size_t i = n; i-- > 0;) {
    LxChange &c = g_changes[i];
    const uint64_t now = raw_value(c.at, c.size);
    memcpy(c.at, &c.value, c.size);
    c.value = now;
  }
  if (library() != out) lx_bad("the library gives another tree node");
  for (size_t i = 0; i < n; i++) {
    bool last = true;
    for (size_t k = i + 1; k < n; k++) last = last && g_changes[k].at != g_changes[i].at;
    if (last && raw_value(g_changes[i].at, g_changes[i].size) != g_changes[i].value)
      lx_bad("the library leaves another tree");
  }
#endif
  return out;
}

// ---- the members of a node

static int32_t color(void *x) { return get<int32_t>(x, 0); }
static void set_color(void *x, int32_t c) { set<int32_t>(x, 0, c); }
static void *parent(void *x) { return get<void *>(x, 8); }
static void set_parent(void *x, void *v) { set<void *>(x, 8, v); }
static void *child(LxSide d, void *x) { return get<void *>(x, d == LX_LEFT ? 16 : 24); }
static void set_child(LxSide d, void *x, void *v) { set<void *>(x, d == LX_LEFT ? 16 : 24, v); }
static bool is_black(void *x) { return !x || color(x) == LX_BLACK; }

// ---- walking

static void *furthest(LxSide d, void *x) {
  while (void *c = child(d, x)) x = c;
  return x;
}

static void *climb(LxSide d, void *&x) {
  void *y = parent(x);
  while (x == child(d, y)) {
    x = y;
    y = parent(x);
  }
  return y;
}

static void *increment(void *x) {
  if (void *r = child(LX_RIGHT, x)) return furthest(LX_LEFT, r);
  void *y = climb(LX_RIGHT, x);
  return child(LX_RIGHT, x) == y ? x : y;
}

static void *decrement(void *x) {
  if (color(x) == LX_RED && parent(parent(x)) == x) return child(LX_RIGHT, x);
  if (void *l = child(LX_LEFT, x)) return furthest(LX_RIGHT, l);
  return climb(LX_LEFT, x);
}

// ---- the end of a tree, as in StdTree.lean

static const char LX_NO_ELEMENT[] = "no element at this end of a tree";

/// Whether the program may read the `n` bytes at `p`, and has given them a value.
RAW static bool known(const char *p, size_t n) {
  const uintptr_t at = reinterpret_cast<uintptr_t>(p);
  if (at < 4096 || at >> 47 || at % n) return false;
#if LX_MEMORY
  return __msan_test_shadow(p, n) < 0;
#else
  return !__asan_region_is_poisoned(const_cast<char *>(p), n);
#endif
}

RAW static const char *link(const char *p) { return reinterpret_cast<const char *>(raw_value(p, 8)); }

RAW static bool is_header(const char *x) {
  if (__sanitizer_get_allocated_begin(x) == x) return false;  // A header never starts a block: the comparison object lies before it.
  if (!known(x, 4) || raw_value(x, 4) != LX_RED || !known(x + 8, 8)) return false;
  const char *root = link(x + 8), *back = root ? root + 8 : x + 16;
  return known(back, 8) && link(back) == x;
}

RAW static bool is_first(const char *x) {
  if (is_header(x) || !known(x + 16, 8) || link(x + 16)) return false;
  for (size_t steps = 0; steps < 1 << 20; steps++) {
    if (!known(x + 8, 8)) return false;
    const char *y = link(x + 8);
    if (!known(y + 16, 8)) return false;
    if (link(y + 16) != x) return is_header(x) || is_header(y);
    x = y;
  }
  return false;
}

static void check_element(const void *x) {
  if (is_header(static_cast<const char *>(x))) fault(LX_NO_ELEMENT);
}

static void check_previous(const void *x) {
  if (is_first(static_cast<const char *>(x))) fault(LX_NO_ELEMENT);
}

/// Every use of the element of a node adds this to its address.
extern "C" long lx_tree_element(const void *x) noexcept {
  check_element(x);
  return 0;
}

// ---- changing

static void replace(LxSide d, void *x, void *y, void *header) {
  if (x == parent(header)) {
    set_parent(header, y);
    return;
  }
  void *p = parent(x);
  set_child(x == child(d, p) ? d : other(d), p, y);
}

static void rotate(LxSide d, void *x, void *header) {
  void *y = child(other(d), x);
  set_child(other(d), x, child(d, y));
  if (void *c = child(d, y)) set_parent(c, x);
  set_parent(y, parent(x));
  replace(d, x, y, header);
  set_child(d, y, x);
  set_parent(x, y);
}

static void insert(bool left, void *x, void *p, void *header) {
  set_parent(x, p);
  set_child(LX_LEFT, x, nullptr);
  set_child(LX_RIGHT, x, nullptr);
  set_color(x, LX_RED);
  if (left) {
    set_child(LX_LEFT, p, x);
    if (p == header) {
      set_parent(header, x);
      set_child(LX_RIGHT, header, x);
    } else if (p == child(LX_LEFT, header)) {
      set_child(LX_LEFT, header, x);
    }
  } else {
    set_child(LX_RIGHT, p, x);
    if (p == child(LX_RIGHT, header)) set_child(LX_RIGHT, header, x);
  }
  while (x != parent(header)) {
    p = parent(x);
    if (color(p) != LX_RED) break;
    void *g = parent(p);
    const LxSide d = p == child(LX_LEFT, g) ? LX_LEFT : LX_RIGHT;
    void *u = child(other(d), g);
    if (u && color(u) == LX_RED) {
      set_color(p, LX_BLACK);
      set_color(u, LX_BLACK);
      set_color(g, LX_RED);
      x = g;
      continue;
    }
    if (x == child(other(d), p)) {
      x = p;
      rotate(d, x, header);
    }
    set_color(parent(x), LX_BLACK);
    set_color(g, LX_RED);
    rotate(other(d), g, header);
  }
  set_color(parent(header), LX_BLACK);
}

/// Take `z` out. The result is the node that took its place, possibly none, and `p` becomes its parent.
static void *take_out(void *z, void *header, void *&p) {
  void *l = child(LX_LEFT, z), *r = child(LX_RIGHT, z);
  if (!l || !r) {
    void *x = l ? l : r;
    p = parent(z);
    if (x) set_parent(x, p);
    replace(LX_LEFT, z, x, header);
    if (child(LX_LEFT, header) == z) {
      set_child(LX_LEFT, header, child(LX_RIGHT, z) ? furthest(LX_LEFT, x) : parent(z));
    }
    if (child(LX_RIGHT, header) == z) {
      set_child(LX_RIGHT, header, child(LX_LEFT, z) ? furthest(LX_RIGHT, x) : parent(z));
    }
    return x;
  }
  void *y = furthest(LX_LEFT, r);
  void *x = child(LX_RIGHT, y);
  set_parent(l, y);
  set_child(LX_LEFT, y, child(LX_LEFT, z));
  p = y;
  if (y != child(LX_RIGHT, z)) {
    p = parent(y);
    if (x) set_parent(x, parent(y));
    set_child(LX_LEFT, parent(y), x);
    set_child(LX_RIGHT, y, child(LX_RIGHT, z));
    set_parent(child(LX_RIGHT, z), y);
  }
  replace(LX_LEFT, z, y, header);
  set_parent(y, parent(z));
  const int32_t c = color(y);
  set_color(y, color(z));
  set_color(z, c);
  return x;
}

static void refill(void *x, void *p, void *header) {
  while (x != parent(header) && is_black(x)) {
    const LxSide d = x == child(LX_LEFT, p) ? LX_LEFT : LX_RIGHT;
    void *w = child(other(d), p);
    if (color(w) == LX_RED) {
      set_color(w, LX_BLACK);
      set_color(p, LX_RED);
      rotate(d, p, header);
      w = child(other(d), p);
    }
    const bool near = is_black(child(d, w)), far = is_black(child(other(d), w));
    if (near && far) {
      set_color(w, LX_RED);
      x = p;
      p = parent(p);
      continue;
    }
    if (far) {
      set_color(child(d, w), LX_BLACK);
      set_color(w, LX_RED);
      rotate(other(d), w, header);
      w = child(other(d), p);
    }
    set_color(w, color(p));
    set_color(p, LX_BLACK);
    if (void *o = child(other(d), w)) set_color(o, LX_BLACK);
    rotate(d, p, header);
    break;
  }
  if (x) set_color(x, LX_BLACK);
}

static void *erase(void *z, void *header) {
  void *p;
  void *x = take_out(z, header, p);
  if (color(z) != LX_RED) refill(x, p, header);
  return z;
}

// ---- in place of the library

#define LX_WALK(name, step, check)                                             \
  extern "C" void *__real_##name(void *);                                      \
  extern "C" void *__wrap_##name(void *x) {                                    \
    check(x);                                                                  \
    return both([&] { return step(x); }, [&] { return __real_##name(x); });    \
  }
LX_WALK(_ZSt18_Rb_tree_incrementPSt18_Rb_tree_node_base, increment, check_element)
LX_WALK(_ZSt18_Rb_tree_incrementPKSt18_Rb_tree_node_base, increment, check_element)
LX_WALK(_ZSt18_Rb_tree_decrementPSt18_Rb_tree_node_base, decrement, check_previous)
LX_WALK(_ZSt18_Rb_tree_decrementPKSt18_Rb_tree_node_base, decrement, check_previous)

extern "C" void __real__ZSt29_Rb_tree_insert_and_rebalancebPSt18_Rb_tree_node_baseS0_RS_(bool, void *, void *, void *);
extern "C" void __wrap__ZSt29_Rb_tree_insert_and_rebalancebPSt18_Rb_tree_node_baseS0_RS_(
    bool left, void *x, void *p, void *header) {
  both([&] { return insert(left, x, p, header), nullptr; },
       [&] { return __real__ZSt29_Rb_tree_insert_and_rebalancebPSt18_Rb_tree_node_baseS0_RS_(left, x, p, header), nullptr; });
}

extern "C" void *__real__ZSt28_Rb_tree_rebalance_for_erasePSt18_Rb_tree_node_baseRS_(void *, void *);
extern "C" void *__wrap__ZSt28_Rb_tree_rebalance_for_erasePSt18_Rb_tree_node_baseRS_(void *z, void *header) {
  check_element(z);
  return both([&] { return erase(z, header); },
              [&] { return __real__ZSt28_Rb_tree_rebalance_for_erasePSt18_Rb_tree_node_baseRS_(z, header); });
}

}  // namespace tree
