"""Seed selection shares a limit across the program instead of spending it on the first folders by name."""

from __future__ import annotations

from collections import Counter
import random

from appsec_review import seeding
from appsec_review.jobs.job_codeql_analysis.job import select_codeql_seeds
from appsec_review.seeding.selection import MAX_FOLDER_ROWS, OTHER_FOLDERS, is_scanner_blind_spot


def _seeds(folder: str, count: int, rank: int = 1) -> list[seeding.Seed]:
    return [seeding.Seed(f"{folder}/file{index:03}.cpp", 10, 10, (), rank=rank) for index in range(count)]


def _tops(seeds: tuple[seeding.Seed, ...], depth: int = 1) -> Counter[str]:
    return Counter("/".join(seed.path.split("/")[:depth]) for seed in seeds)


def test_equal_severity_seeds_share_the_limit_across_folders_in_any_input_order() -> None:
    seeds = [*_seeds("alpha", 300), *_seeds("beta", 300), *_seeds("small", 3), *_seeds("zeta/game", 300)]
    kept, dropped = select_codeql_seeds(seeds, seed_limit=90)
    assert _tops(kept) == {"alpha": 29, "beta": 29, "small": 3, "zeta": 29}
    assert dropped == len(seeds) - 90
    random.Random(7).shuffle(seeds)
    assert select_codeql_seeds(seeds, seed_limit=90) == (kept, dropped)


def test_sharing_reaches_below_a_common_root_and_never_overrides_severity() -> None:
    seeds = [*_seeds("src/a", 50), *_seeds("src/z", 50), *_seeds("src/a", 5, rank=0)]
    kept, _ = select_codeql_seeds(seeds, seed_limit=25)
    assert sum(seed.rank == 0 for seed in kept) == 5
    assert _tops(tuple(seed for seed in kept if seed.rank == 1), 2) == {"src/a": 10, "src/z": 10}


def test_one_noisy_file_cannot_crowd_out_its_neighbours() -> None:
    noisy = [seeding.Seed("src/a.cpp", line, line, (), rank=1) for line in range(1, 200)]
    kept, _ = select_codeql_seeds([*noisy, *_seeds("src", 5)], seed_limit=10)
    assert Counter(seed.path for seed in kept)["src/a.cpp"] == 5


def test_folder_counts_start_where_paths_diverge_and_stay_bounded() -> None:
    assert seeding.folder_counts(
        ["src/a/x.c", "src/a/y.c", "src/b/z.c"], ["src/b/z.c"]) == (("src/a", 2, 0), ("src/b", 1, 1))
    paths = [f"d{index:03}/x.c" for index in range(MAX_FOLDER_ROWS + 5)]
    rows = seeding.folder_counts(paths, paths[:3])
    assert len(rows) == MAX_FOLDER_ROWS and rows[-1] == (OTHER_FOLDERS, 6, 0)
    assert sum(row[1] for row in rows) == len(paths)


def test_only_cppcheck_blind_spots_are_demoted() -> None:
    assert is_scanner_blind_spot("tool-cppcheck", "unknownMacro")
    assert is_scanner_blind_spot("cppcheck", "cppcheck-internalAstError")
    assert is_scanner_blind_spot("cppcheck", "missingReturn")
    assert not is_scanner_blind_spot("cppcheck", "nullPointer")
    assert not is_scanner_blind_spot("semgrep", "syntaxError")
