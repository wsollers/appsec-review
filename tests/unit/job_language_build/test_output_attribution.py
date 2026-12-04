from __future__ import annotations

from typing import Any

from appsec_review.jobs.job_language_build.native_layout import (
    DEPENDENCY_BOOKKEEPING, DEPENDENCY_OUTPUT, DEPENDENCY_SOURCE, Preexisting,
)
from appsec_review.jobs.job_language_build.output_attribution import (
    CAPTURE_INCOMPLETE_GAP, attribute, created_writers, dependency_outputs, is_fetcher,
)


class _Events:
    def __init__(self) -> None:
        self.events: list[dict[str, Any]] = []
        self._ordinal = 0

    def _add(self, **event: Any) -> None:
        self._ordinal += 1
        self.events.append({"timestamp_ns": self._ordinal, "ordinal": self._ordinal, **event})

    def exec(self, pid: int, executable: str, *argv: str) -> None:
        self._add(kind="process_exec", pid=pid, executable=executable,
                  argv=[executable.rsplit("/", 1)[-1], *argv], result=0)

    def fork(self, pid: int, child: int) -> None:
        self._add(kind="process_fork", pid=pid, child_pid=child)

    def create(self, pid: int, path: str) -> None:
        self._add(kind="file_open", pid=pid, access="write", creates=True, path=path, result=3)


def _row(inputs: list[str], outputs: list[str], origin: str = "execution-capture:command-002") -> dict[str, Any]:
    return {"inputs": [{"workspace_path": path} for path in inputs],
            "outputs": [{"workspace_path": path} for path in outputs], "origin": origin}


def test_fetcher_images_are_download_and_unpack_tools_not_compilers() -> None:
    assert is_fetcher("/usr/bin/git", ["git", "clone"])
    assert is_fetcher("/usr/lib/git-core/git-remote-https", ["git-remote-https"])
    assert is_fetcher("/usr/bin/cmake", ["cmake", "-E", "tar", "xzf", "fmt.tar.gz"])
    assert is_fetcher("/usr/bin/cmake", ["cmake", "-P", "fmt-subbuild/download.cmake"])
    assert is_fetcher("/usr/bin/python3", ["python3", "/usr/bin/meson", "subprojects", "download"])
    assert not is_fetcher("/usr/bin/cmake", ["cmake", "--build", "build"])
    assert not is_fetcher("/usr/bin/cc", ["cc", "-c", "a.c"])
    assert not is_fetcher("/usr/bin/python3", ["python3", "/usr/bin/meson", "setup", "build"])


def _fetchcontent_capture() -> _Events:
    events = _Events()
    events.exec(10, "/usr/bin/cmake", "-S", ".", "-B", "build")
    events.create(10, "/workspace/build/CMakeCache.txt")
    events.create(10, "/workspace/build/_deps/fmt-subbuild/CMakeLists.txt")
    events.fork(10, 11)
    events.exec(11, "/usr/bin/git", "clone", "fmt")
    for name in ("CMakeLists.txt", "include/fmt/core.h", "src/format.cc", "test/CMakeLists.txt"):
        events.create(11, f"/workspace/build/_deps/fmt-src/{name}")
    events.fork(10, 12)
    events.exec(12, "/usr/bin/cmake", "-E", "touch", "x")
    events.create(12, "/workspace/build/_deps/fmt-src/.stamp")
    return events


def test_git_written_tree_with_its_own_build_file_is_a_fetched_root() -> None:
    preexisting = Preexisting(["CMakeLists.txt", "main.cc"])

    result = attribute([_fetchcontent_capture().events], [], capture_complete=True, preexisting=preexisting,
                       initial_directory="/workspace", build_dir="build", dependency_sources={},
                       evidence_ref="execution-capture:command-001")

    assert [(root.root, root.role, root.basis, root.confidence, root.name) for root in result.roots] == [
        ("build/_deps/fmt-src", DEPENDENCY_SOURCE, "execution-capture", "high", "fmt")]
    assert "4 of 5 created files written by a fetcher" in result.roots[0].reason
    assert result.gaps == []


def test_cmake_tar_extraction_is_a_fetcher_and_writer_follows_exec_not_argv0() -> None:
    events = _Events()
    events.exec(20, "/usr/bin/cmake", "-E", "tar", "xzf", "zlib.tgz")
    events.create(20, "/workspace/deps/zlib/CMakeLists.txt")
    events.create(20, "/workspace/deps/zlib/zlib.h")
    events.exec(21, "/usr/bin/cc", "-c", "zlib.c")
    events.create(21, "/workspace/deps/zlib/CMakeLists.txt.bak")

    writers = created_writers([events.events], initial_directory="/workspace", preexisting=Preexisting([]))

    assert writers == {"deps/zlib/CMakeLists.txt": True, "deps/zlib/zlib.h": True,
                       "deps/zlib/CMakeLists.txt.bak": False}


def test_a_tree_mostly_written_by_the_compiler_is_not_fetched() -> None:
    events = _Events()
    events.exec(30, "/usr/bin/git", "clone")
    events.create(30, "/workspace/gen/CMakeLists.txt")
    events.exec(31, "/usr/bin/cc")
    for index in range(3):
        events.create(31, f"/workspace/gen/o{index}.o")

    result = attribute([events.events], [], capture_complete=True, preexisting=Preexisting([]),
                       initial_directory="/workspace", build_dir="build", dependency_sources={})

    assert result.roots == []


def test_committed_tree_is_never_fetched_even_when_git_rewrites_it() -> None:
    events = _Events()
    events.exec(40, "/usr/bin/git", "checkout")
    events.create(40, "/workspace/third_party/foo/CMakeLists.txt")
    events.create(40, "/workspace/third_party/foo/foo.c")

    result = attribute([events.events], [], capture_complete=True,
                       preexisting=Preexisting(["third_party/foo/README"]),
                       initial_directory="/workspace", build_dir="build", dependency_sources={})

    assert result.roots == []


def test_external_project_layout_registers_build_stamp_and_tmp() -> None:
    events = _Events()
    events.exec(50, "/usr/bin/curl")
    events.create(50, "/workspace/build/zlib-prefix/src/zlib.tar.gz")
    events.exec(51, "/usr/bin/tar", "xf")
    events.create(51, "/workspace/build/zlib-prefix/src/zlib/CMakeLists.txt")
    events.create(51, "/workspace/build/zlib-prefix/src/zlib/zlib.c")
    events.exec(52, "/usr/bin/cmake", "-E", "touch")
    events.create(52, "/workspace/build/zlib-prefix/src/zlib-stamp/zlib-download")
    events.create(52, "/workspace/build/zlib-prefix/tmp/zlib-cfgcmd.txt")
    events.exec(53, "/usr/bin/cc")
    events.create(53, "/workspace/build/zlib-prefix/src/zlib-build/libz.a")

    result = attribute([events.events], [], capture_complete=True, preexisting=Preexisting(["CMakeLists.txt"]),
                       initial_directory="/workspace", build_dir="build", dependency_sources={})

    assert {(root.root, root.role, root.name) for root in result.roots} == {
        ("build/zlib-prefix/src/zlib", DEPENDENCY_SOURCE, "zlib"),
        ("build/zlib-prefix/src/zlib-build", DEPENDENCY_OUTPUT, "zlib"),
        ("build/zlib-prefix/src/zlib-stamp", DEPENDENCY_BOOKKEEPING, "zlib"),
        ("build/zlib-prefix/tmp", DEPENDENCY_BOOKKEEPING, "zlib")}


def test_compiler_output_from_dependency_sources_gives_a_dependency_output_root() -> None:
    rows = [
        _row(["build/_deps/fmt-src/src/format.cc"], ["build/_deps/fmt-build/CMakeFiles/fmt.dir/src/format.cc.o"]),
        _row(["build/_deps/fmt-build/CMakeFiles/fmt.dir/src/format.cc.o"], ["build/_deps/fmt-build/libfmt.a"]),
        _row(["main.cc"], ["build/CMakeFiles/app.dir/main.cc.o"]),
        _row(["build/CMakeFiles/app.dir/main.cc.o"], ["build/app"]),
    ]

    roots, tagged = dependency_outputs(rows, {"build/_deps/fmt-src": "fmt"}, build_dir="build",
                                       preexisting=Preexisting(["main.cc", "CMakeLists.txt"]))

    assert [(root.root, root.role, root.basis, root.confidence, root.name, root.evidence_ref) for root in roots] == [
        ("build/_deps/fmt-build", DEPENDENCY_OUTPUT, "execution-capture", "fact", "fmt",
         "execution-capture:command-002")]
    assert tagged == ()


def test_mixed_directory_is_not_reclassified_and_dependency_outputs_are_tagged() -> None:
    rows = [
        _row(["deps/fmt/format.cc"], ["build/format.o"]),
        _row(["build/format.o"], ["build/libfmt.so"]),
        _row(["main.cc"], ["build/main.o"]),
        _row(["build/main.o"], ["build/app"]),
    ]

    roots, tagged = dependency_outputs(rows, {"deps/fmt": "fmt"}, build_dir="build",
                                       preexisting=Preexisting(["main.cc"]))

    assert roots == []
    assert tagged == ("build/format.o", "build/libfmt.so")


def test_output_mixing_target_and_dependency_inputs_stays_target() -> None:
    rows = [_row(["deps/fmt/format.cc"], ["out/dep/format.o"]),
            _row(["out/dep/format.o", "main.o"], ["out/dep/app"])]

    roots, tagged = dependency_outputs(rows, {"deps/fmt": "fmt"}, build_dir="out",
                                       preexisting=Preexisting(["main.o"]))

    assert roots == [] and tagged == ("out/dep/format.o",)


def test_dependency_built_inside_its_own_source_root_needs_no_output_root() -> None:
    rows = [_row(["subprojects/z/z.c"], ["subprojects/z/z.o"])]

    assert dependency_outputs(rows, {"subprojects/z": "z"}, build_dir="build",
                              preexisting=Preexisting([])) == ([], ())


def test_incomplete_capture_disables_classification_with_a_named_gap() -> None:
    result = attribute([_fetchcontent_capture().events],
                       [_row(["build/_deps/fmt-src/a.cc"], ["build/_deps/fmt-build/a.o"])],
                       capture_complete=False, preexisting=Preexisting([]), initial_directory="/workspace",
                       build_dir="build", dependency_sources={"build/_deps/fmt-src": "fmt"})

    assert result.roots == [] and result.tagged_outputs == ()
    assert len(result.gaps) == 1 and result.gaps[0].startswith(CAPTURE_INCOMPLETE_GAP + ": ")


def test_fetched_roots_seed_the_dependency_output_pass() -> None:
    rows = [_row(["build/_deps/fmt-src/src/format.cc"], ["build/_deps/fmt-build/format.o"])]

    result = attribute([_fetchcontent_capture().events], rows, capture_complete=True,
                       preexisting=Preexisting(["CMakeLists.txt"]), initial_directory="/workspace",
                       build_dir="build", dependency_sources={})

    assert {(root.root, root.role) for root in result.roots} == {
        ("build/_deps/fmt-src", DEPENDENCY_SOURCE), ("build/_deps/fmt-build", DEPENDENCY_OUTPUT)}


class _InspectionCounter:
    def __init__(self) -> None:
        self.count = 0


class _TrackedPath(str):
    """Real ``str`` path that counts hash and equality inspections during graph walks."""

    __slots__ = ("_counter",)

    def __new__(cls, value: str, counter: _InspectionCounter) -> _TrackedPath:
        instance = super().__new__(cls, value)
        instance._counter = counter
        return instance

    def __hash__(self) -> int:
        self._counter.count += 1
        return super().__hash__()

    def __eq__(self, other: object) -> bool:
        self._counter.count += 1
        return super().__eq__(other)


def _reference_dependency_outputs(
    rows: list[dict[str, Any]],
    sources: dict[str, str],
    *,
    build_dir: str,
    preexisting: Preexisting,
) -> tuple[list[tuple[str, str, str, str, str, str]], tuple[str, ...]]:
    """Small exhaustive specification of dependency_outputs for oracle comparison."""
    import posixpath
    from appsec_review.jobs.job_language_build.native_layout import collapse, LayoutRoot

    def under(path: str, root: str) -> bool:
        return path == root or path.startswith(root + "/")

    def extract(items: Any) -> list[str]:
        return [
            str(item["workspace_path"] if isinstance(item, dict) else item)
            for item in (items if isinstance(items, list) else [])
            if isinstance(item["workspace_path"] if isinstance(item, dict) else item, str)
            and (item["workspace_path"] if isinstance(item, dict) else item)
        ]

    edges = [
        (extract(r.get("outputs")), extract(r.get("inputs")), str(r.get("origin") or "execution-capture"))
        for r in rows
    ]
    source_roots = sorted(sources)

    def source_of(path: str) -> str | None:
        return next((root for root in source_roots if under(path, root)), None)

    dep: dict[str, str] = {}
    changed = True
    while changed:
        changed = False
        for outs, ins, origin in edges:
            if not outs or not ins or all(o in dep for o in outs):
                continue
            if all(source_of(i) is not None or i in dep for i in ins):
                for o in outs:
                    dep.setdefault(o, origin)
                changed = True

    target_outs = sorted({o for outs, _, _ in edges for o in outs if o not in dep})
    target_ins = sorted({i for _, ins, _ in edges for i in ins if source_of(i) is None and i not in dep})

    def eligible(d: str) -> bool:
        return (bool(d) and d != build_dir and preexisting.created(d)
                and not any(under(p, d) for p in target_outs)
                and not any(under(p, d) for p in target_ins)
                and not any(under(r, d) for r in source_roots))

    def name_of(out: str) -> str:
        stack, seen, names = [out], set(), set()
        while stack:
            cur = stack.pop()
            if cur in seen:
                continue
            seen.add(cur)
            root = source_of(cur)
            if root is not None:
                names.add(sources[root])
            for outs, ins, _ in edges:
                if cur in outs:
                    stack.extend(ins)
        return names.pop() if len(names) == 1 else ""

    found: dict[str, tuple[str, str]] = {}
    tagged: list[str] = []
    for out, origin in sorted(dep.items()):
        if source_of(out) is not None:
            continue
        d, best = posixpath.dirname(out), None
        while eligible(d):
            best = d
            d = posixpath.dirname(d)
        if best is None:
            tagged.append(out)
            continue
        cur = found.get(best)
        nm = name_of(out)
        found[best] = (origin if cur is None else cur[0], nm if cur is None or cur[1] == nm else "")

    roots = collapse([
        LayoutRoot(r, DEPENDENCY_OUTPUT, "execution-capture", "fact", nm or posixpath.basename(r),
                   "every captured compile and link output under it has only dependency-source inputs", orig)
        for r, (orig, nm) in found.items()
    ])
    return ([(r.root, r.role, r.basis, r.confidence, r.name, r.evidence_ref) for r in roots], tuple(tagged))


def _complex_attribution_fixture(
    chain_len: int,
    counter: _InspectionCounter | None = None,
) -> tuple[list[dict[str, Any]], dict[str, str], Preexisting]:
    def wrap(path: str) -> str:
        return _TrackedPath(path, counter) if counter is not None else path

    def edge(inputs: list[str], outputs: list[str], origin: str) -> dict[str, Any]:
        return {
            "inputs": [{"workspace_path": wrap(path)} for path in inputs],
            "outputs": [{"workspace_path": wrap(path)} for path in outputs],
            "origin": origin,
        }

    rows: list[dict[str, Any]] = []
    # 1. Reversed dependency chain in an eligible output directory (tests both propagation & ancestry).
    for idx in range(chain_len - 1, 0, -1):
        rows.append(edge([f"build/chain_dep/s_{idx:03d}.o"], [f"build/chain_dep/s_{idx + 1:03d}.o"],
                         "execution-capture:chain-step"))
    rows.append(edge(["deps/chainlib/s_000.c"], ["build/chain_dep/s_001.o"], "execution-capture:chain-seed"))

    # 2. Reversed dependency chain sharing a directory with target outputs (isolates tagged propagation).
    for idx in range(chain_len - 1, 0, -1):
        rows.append(edge([f"build/mixed/m_{idx:03d}.o"], [f"build/mixed/m_{idx + 1:03d}.o"],
                         "execution-capture:mixed-step"))
    rows.append(edge(["deps/chainlib/m_000.c"], ["build/mixed/m_001.o"], "execution-capture:mixed-seed"))
    rows.append(edge(["src/main.c"], ["build/mixed/main.o"], "execution-capture:target-compile"))

    # 3. Single-dependency diamond (unanimous name) & multi-dependency diamond (competing names).
    rows.extend([
        edge(["deps/zlib/adler.c"], ["build/diamond_one/left.o"], "execution-capture:d1-left"),
        edge(["deps/zlib/crc.c"], ["build/diamond_one/right.o"], "execution-capture:d1-right"),
        edge(["build/diamond_one/left.o", "build/diamond_one/right.o"], ["build/diamond_one/a_libz.a"],
             "execution-capture:d1-link"),
        edge(["deps/zlib/z.c"], ["build/diamond_two/z.o"], "execution-capture:d2-z"),
        edge(["deps/fmt/f.cc"], ["build/diamond_two/f.o"], "execution-capture:d2-f"),
        edge(["build/diamond_two/z.o", "build/diamond_two/f.o"], ["build/diamond_two/a_combined.a"],
             "execution-capture:d2-link"),
    ])

    # 4. Mixed target + dependency inputs (all-inputs eligibility must reject target contamination).
    rows.append(edge(["build/diamond_one/a_libz.a", "build/mixed/main.o"], ["build/mixed/app"],
                     "execution-capture:target-link"))

    # 5. Cycle with no seed (must never self-justify as dependency output).
    rows.extend([
        edge(["build/unseeded_cycle/a.o"], ["build/unseeded_cycle/b.o"], "execution-capture:cyc-1"),
        edge(["build/unseeded_cycle/b.o"], ["build/unseeded_cycle/a.o"], "execution-capture:cyc-2"),
        edge(["build/unseeded_cycle/b.o"], ["build/unseeded_cycle/c.o"], "execution-capture:cyc-3"),
    ])

    # 6. Seeded cycle reaching two distinct dependency sources across the SCC.
    rows.extend([
        edge(["deps/fmt/seed.cc"], ["build/seeded_cycle/x.o"], "execution-capture:scyc-seed1"),
        edge(["build/seeded_cycle/y.o"], ["build/seeded_cycle/x.o"], "execution-capture:scyc-back"),
        edge(["build/seeded_cycle/x.o"], ["build/seeded_cycle/y.o"], "execution-capture:scyc-fwd"),
        edge(["deps/zlib/seed2.c"], ["build/seeded_cycle/y.o"], "execution-capture:scyc-seed2"),
    ])

    # 7. Alternatives producing the same path & competing origins (same-pass order vs pass-readiness order).
    rows.extend([
        edge(["deps/fmt/alt1.cc"], ["build/alt_same_pass/out.o"], "execution-capture:first"),
        edge(["deps/fmt/alt2.cc"], ["build/alt_same_pass/out.o"], "execution-capture:second"),
        edge(["build/alt_pass_order/z_mid.o"], ["build/alt_pass_order/a_out.o"], "execution-capture:delayed"),
        edge(["deps/fmt/direct.cc"], ["build/alt_pass_order/a_out.o"], "execution-capture:immediate"),
        edge(["deps/fmt/mid.cc"], ["build/alt_pass_order/z_mid.o"], "execution-capture:mid"),
        edge(["src/fallback.c"], ["build/alt_target_and_dep/obj.o"], "execution-capture:ineligible-alt"),
        edge(["deps/zlib/real.c"], ["build/alt_target_and_dep/obj.o"], "execution-capture:eligible-alt"),
    ])

    sources = {
        "deps/chainlib": "chainlib",
        "deps/fmt": "fmt",
        "deps/zlib": "zlib",
    }
    preexisting = Preexisting(["src/main.c", "src/fallback.c", "CMakeLists.txt"])
    return rows, sources, preexisting


def test_reversed_chain_diamond_cycles_and_competing_origins_match_oracle_in_linear_work() -> None:
    inspections: dict[int, int] = {}
    for chain_len in (40, 80):
        plain_rows, sources, preexisting = _complex_attribution_fixture(chain_len)
        expected_roots, expected_tagged = _reference_dependency_outputs(
            plain_rows, sources, build_dir="build", preexisting=preexisting,
        )

        counter = _InspectionCounter()
        tracked_rows, sources, preexisting = _complex_attribution_fixture(chain_len, counter=counter)
        counter.count = 0
        roots, tagged = dependency_outputs(
            tracked_rows, sources, build_dir="build", preexisting=preexisting,
        )
        inspections[chain_len] = counter.count

        actual_roots = [(r.root, r.role, r.basis, r.confidence, r.name, r.evidence_ref) for r in roots]
        assert actual_roots == expected_roots == [
            ("build/alt_pass_order", DEPENDENCY_OUTPUT, "execution-capture", "fact",
             "fmt", "execution-capture:immediate"),
            ("build/alt_same_pass", DEPENDENCY_OUTPUT, "execution-capture", "fact",
             "fmt", "execution-capture:first"),
            ("build/alt_target_and_dep", DEPENDENCY_OUTPUT, "execution-capture", "fact",
             "zlib", "execution-capture:eligible-alt"),
            ("build/chain_dep", DEPENDENCY_OUTPUT, "execution-capture", "fact",
             "chainlib", "execution-capture:chain-seed"),
            ("build/diamond_one", DEPENDENCY_OUTPUT, "execution-capture", "fact",
             "zlib", "execution-capture:d1-link"),
            ("build/diamond_two", DEPENDENCY_OUTPUT, "execution-capture", "fact",
             "diamond_two", "execution-capture:d2-link"),
            ("build/seeded_cycle", DEPENDENCY_OUTPUT, "execution-capture", "fact",
             "seeded_cycle", "execution-capture:scyc-seed1"),
        ]
        expected_chain_tags = tuple(f"build/mixed/m_{idx:03d}.o" for idx in range(1, chain_len + 1))
        assert tagged == expected_tagged == expected_chain_tags

    propagation_only: dict[int, int] = {}
    for chain_len in (40, 80):
        counter = _InspectionCounter()
        mixed_rows = [
            {
                "inputs": [{"workspace_path": _TrackedPath(f"build/s_{idx:03d}.o", counter)}],
                "outputs": [{"workspace_path": _TrackedPath(f"build/s_{idx + 1:03d}.o", counter)}],
                "origin": "execution-capture:step",
            }
            for idx in range(chain_len - 1, 0, -1)
        ] + [
            {
                "inputs": [{"workspace_path": _TrackedPath("deps/lib/s_000.c", counter)}],
                "outputs": [{"workspace_path": _TrackedPath("build/s_001.o", counter)}],
                "origin": "execution-capture:seed",
            },
            {
                "inputs": [{"workspace_path": _TrackedPath("main.c", counter)}],
                "outputs": [{"workspace_path": _TrackedPath("build/main.o", counter)}],
                "origin": "execution-capture:target",
            },
        ]
        counter.count = 0
        m_roots, m_tagged = dependency_outputs(
            mixed_rows, {"deps/lib": "lib"}, build_dir="build", preexisting=Preexisting(["main.c"]),
        )
        propagation_only[chain_len] = counter.count
        assert m_roots == []
        assert m_tagged == tuple(f"build/s_{idx:03d}.o" for idx in range(1, chain_len + 1))

    prop_ratio = propagation_only[80] / propagation_only[40]
    full_ratio = inspections[80] / inspections[40]
    assert prop_ratio < 2.5 and full_ratio < 2.5, (
        f"Doubling reversed chain from 40 to 80 scaled inspections non-linearly: "
        f"propagation={prop_ratio:.2f}x ({propagation_only[40]} -> {propagation_only[80]}), "
        f"propagation+ancestry={full_ratio:.2f}x ({inspections[40]} -> {inspections[80]})"
    )
