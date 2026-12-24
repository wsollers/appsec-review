"""The tree functions of the comparison against those of the C++ library on this machine."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

from appsec_review.lean.compare import run

HERE = Path(run.__file__).parent

HOST = r"""
#include <bits/stl_tree.h>
#include <csetjmp>
#include <csignal>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <sys/time.h>
#include <unistd.h>

// A call that cannot finish: 1 if it uses a null pointer, 2 if it never ends.
static sigjmp_buf g_back;
static bool g_guarded;
static void stop(int signal) { siglongjmp(g_back, signal == SIGVTALRM ? 2 : 1); }
[[noreturn]] static void leave(int code) {
  if (g_guarded) stop(SIGSEGV);
  _exit(code);
}
static ssize_t say(int to, const void *text, size_t n) { return g_guarded ? n : write(to, text, n); }
#define _exit leave
#define write say

#define RAW
static bool g_active;
static size_t g_loads;
static void loaded(const void *, size_t, void *) {
  if (++g_loads > 20000 && g_guarded) stop(SIGVTALRM);
}
static void __sanitizer_print_stack_trace() {}
static void *__asan_region_is_poisoned(void *, size_t) { return nullptr; }
static intptr_t __msan_test_shadow(const void *, size_t) { return -1; }
static const void *__sanitizer_get_allocated_begin(const void *) { return nullptr; }
[[noreturn]] static void lx_bad(const char *why) { puts(why); exit(3); }
#include "native_tree.h"

using Node = std::_Rb_tree_node_base;
static const int N = 24;
static Node nodes[N], header;
static bool in[N];

static void reset() {
  header._M_color = std::_S_red;
  header._M_parent = nullptr;
  header._M_left = header._M_right = &header;
  memset(in, 0, sizeof in);
}

static void add(int k) {
  Node *at = header._M_parent, *p = &header;
  bool left = true;
  while (at) {
    p = at;
    left = k < at - nodes;
    at = left ? at->_M_left : at->_M_right;
  }
  std::_Rb_tree_insert_and_rebalance(left, &nodes[k], p, header);
}

/// Whether the two checks at the ends of a tree hold for this node, of which `first` is the first one.
static bool ends(const Node *x, const Node *first) {
  const char *p = reinterpret_cast<const char *>(x);
  return tree::is_header(p) == (x == &header) && tree::is_first(p) == (x == first && x != &header);
}

static bool walks() {
  Node *at = header._M_left;
  for (int k = 0; k < N; k++)
    if (in[k] && !ends(&nodes[k], at)) return false;
  if (!ends(&header, at)) return false;
  for (int k = 0; k < N; k++) {
    if (!in[k]) continue;
    if (at != &nodes[k]) return false;
    at = std::_Rb_tree_increment(at);
  }
  if (at != &header) return false;
  const Node *back = &header;
  for (int k = N; k-- > 0;)
    if (in[k] && (back = std::_Rb_tree_decrement(back)) != &nodes[k]) return false;
  return true;
}

// ---- nodes with arbitrary links

static void limit(long microseconds) {
  const itimerval t{{0, 0}, {0, microseconds}};
  setitimer(ITIMER_VIRTUAL, &t, nullptr);
}

template <class F> static int attempt(F f) {
  g_loads = 0;
  if (const int how = sigsetjmp(g_back, 1)) return how;
  f();
  return 0;
}

static Node *any(Node *g, int n) { return rand() % 4 ? &g[rand() % n] : nullptr; }

static int links() {
  struct sigaction act = {};
  act.sa_handler = stop;
  act.sa_flags = SA_NODEFER;
  sigaction(SIGSEGV, &act, nullptr);
  sigaction(SIGVTALRM, &act, nullptr);
  g_guarded = true;
  static Node g[9], start[9], mine[9];
  static int seen[3];
  for (int round = 0; round < 60000; round++) {
    int n = 2 + rand() % 4;
    memset(g, 0, sizeof g);
    if (round % 2) {  // a tree with a few wrong links
      n = 5 + rand() % 5;
      g[0]._M_left = g[0]._M_right = &g[0];
      for (int k = 1; k < n; k++) {
        Node *at = g[0]._M_parent, *p = &g[0];
        bool left = true;
        while (at) p = at, left = rand() % 2, at = left ? at->_M_left : at->_M_right;
        tree::__real__ZSt29_Rb_tree_insert_and_rebalancebPSt18_Rb_tree_node_baseS0_RS_(left, &g[k], p, &g[0]);
      }
    }
    for (int k = round % 2 ? 1 + rand() % 3 : 4 * n; k-- > 0;) {
      Node &x = g[round % 2 ? rand() % n : k / 4];
      switch (round % 2 ? rand() % 4 : k % 4) {
        case 0: x._M_color = std::_Rb_tree_color(rand() % 2); break;
        case 1: x._M_parent = any(g, n); break;
        case 2: x._M_left = any(g, n); break;
        default: x._M_right = any(g, n);
      }
    }
    memcpy(start, g, sizeof g);
    const bool erase = rand() % 2, left = rand() % 2;
    Node *x = &g[rand() % n], *p = &g[rand() % n];
    const int how = attempt([&] { erase ? (void)tree::erase(x, g) : tree::insert(left, x, p, g); });
    seen[how]++;
    if (how == 2 && seen[2] > 40) continue;  // each of them costs the library its time
    memcpy(mine, g, sizeof g);
    memcpy(g, start, sizeof g);
    limit(how == 2 ? 10000 : 500000);
    const int library = attempt([&] {
      if (erase) tree::__real__ZSt28_Rb_tree_rebalance_for_erasePSt18_Rb_tree_node_baseRS_(x, g);
      else tree::__real__ZSt29_Rb_tree_insert_and_rebalancebPSt18_Rb_tree_node_baseS0_RS_(left, x, p, g);
    });
    limit(0);
    if (how != library || (!how && memcmp(mine, g, sizeof g))) {
      printf("round %d %s: %d, library %d\n", round, erase ? "erase" : "insert", how, library);
      return 4;
    }
  }
  return seen[0] < 5000 || seen[1] < 5000 || seen[2] < 40 ? 5 : 0;
}

int main(int argc, char **argv) {
  if (argc > 1 && *argv[1] == 'a') return links();
  if (argc > 2) {  // a step past an end of a tree with so many nodes
    reset();
    for (int k = 0; k < atoi(argv[2]); k++) add(k);
    if (*argv[1] == 'e') return std::_Rb_tree_increment(&header) != nullptr;
    if (*argv[1] == 'r') return std::_Rb_tree_rebalance_for_erase(&header, header) != nullptr;
    if (*argv[1] == 'u') return tree::lx_tree_element(&header) != 0;
    return std::_Rb_tree_decrement(header._M_left) != nullptr;
  }
  if (argc > 1) {  // a node with a bad link
    reset();
    add(0);
    header._M_parent = *argv[1] == 'n' ? nullptr : reinterpret_cast<Node *>(reinterpret_cast<char *>(&nodes[0]) + 1);
    nodes[0]._M_parent = header._M_parent;
    nodes[0]._M_right = nullptr;
    return std::_Rb_tree_increment(&nodes[0]) != nullptr;
  }
  srand(1);
  for (int round = 0; round < 300; round++) {
    reset();
    for (int step = 0; step < 100; step++) {
      const int k = rand() % N;
      if (!in[k]) add(k);
      else if (std::_Rb_tree_rebalance_for_erase(&nodes[k], header) != &nodes[k]) return 1;
      in[k] = !in[k];
      if (!walks()) return 2;
    }
  }
  return 0;
}
"""


def build(folder: Path, memory: int) -> Path:
    compiler = shutil.which("g++")
    if compiler is None:
        pytest.skip("g++ is not on this machine")
    shutil.copyfile(HERE / "native_tree.h", folder / "native_tree.h")
    (folder / "host.cpp").write_text(HOST)
    wrap = ["-Wl," + ",".join(f"--wrap={name}" for name in run.TREES)]
    done = subprocess.run(
        [compiler, "-std=gnu++17", "-O1", f"-DLX_MEMORY={memory}", "host.cpp", *wrap, "-o", "host"],
        cwd=folder, capture_output=True, text=True, check=False,
    )  # fmt: skip
    assert not done.returncode, done.stderr
    return folder / "host"


@pytest.fixture(scope="module")
def program(tmp_path_factory: pytest.TempPathFactory) -> Path:
    return build(tmp_path_factory.mktemp("tree"), 0)


def test_the_trees_of_the_comparison_are_those_of_the_library(program: Path) -> None:
    done = subprocess.run([program], capture_output=True, text=True, check=False)
    assert (done.returncode, done.stdout) == (0, "")


def test_wrong_links_lead_both_to_the_same_nodes(tmp_path: Path) -> None:
    """The steps after a change have to load a link again if the library does."""
    done = subprocess.run([build(tmp_path, 1), "any"], capture_output=True, text=True, check=False)
    assert (done.returncode, done.stdout) == (0, "")


@pytest.mark.parametrize(("link", "text"), [("null", "null pointer"), ("odd", "misaligned address")])
def test_a_bad_link_is_reported(program: Path, link: str, text: str) -> None:
    done = subprocess.run([program, link], capture_output=True, text=True, check=False)
    assert done.returncode == 77 and done.stderr.startswith(f"==1==ERROR: AddressSanitizer: {text}")


@pytest.mark.parametrize("nodes", [0, 1, 2, 7])
@pytest.mark.parametrize("use", ["element", "remove", "use", "before"])
def test_the_end_of_a_tree_is_no_node(program: Path, use: str, nodes: int) -> None:
    done = subprocess.run([program, use, str(nodes)], capture_output=True, text=True, check=False)
    text = "null pointer used as a tree node" if (use, nodes) == ("before", 0) else "no element at this end of a tree"
    assert done.returncode == 77 and done.stderr.startswith(f"==1==ERROR: AddressSanitizer: {text}")
