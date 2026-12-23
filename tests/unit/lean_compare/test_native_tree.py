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
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <unistd.h>

#define RAW
#define LX_MEMORY 0
static bool g_active;
static void __sanitizer_print_stack_trace() {}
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

static bool walks() {
  Node *at = header._M_left;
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

int main(int argc, char **argv) {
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


@pytest.fixture(scope="module")
def program(tmp_path_factory: pytest.TempPathFactory) -> Path:
    compiler = shutil.which("g++")
    if compiler is None:
        pytest.skip("g++ is not on this machine")
    folder = tmp_path_factory.mktemp("tree")
    shutil.copyfile(HERE / "native_tree.h", folder / "native_tree.h")
    (folder / "host.cpp").write_text(HOST)
    wrap = ["-Wl," + ",".join(f"--wrap={name}" for name in run.TREES)]
    done = subprocess.run(
        [compiler, "-std=gnu++17", "-O1", "host.cpp", *wrap, "-o", "host"], cwd=folder, capture_output=True, text=True, check=False
    )
    assert not done.returncode, done.stderr
    return folder / "host"


def test_the_trees_of_the_comparison_are_those_of_the_library(program: Path) -> None:
    done = subprocess.run([program], capture_output=True, text=True, check=False)
    assert (done.returncode, done.stdout) == (0, "")


@pytest.mark.parametrize(("link", "text"), [("null", "null pointer"), ("odd", "misaligned address")])
def test_a_bad_link_is_reported(program: Path, link: str, text: str) -> None:
    done = subprocess.run([program, link], capture_output=True, text=True, check=False)
    assert done.returncode == 77 and done.stderr.startswith(f"==1==ERROR: AddressSanitizer: {text}")
