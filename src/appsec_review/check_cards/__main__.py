"""Command line: ``check`` loads the release and prints its counts, ``pin`` renews the card hashes after an edit."""
from __future__ import annotations

import argparse
from pathlib import Path

from appsec_review.application_paths import application_root

from .library import DIRECTORY, load_library, pin


def main(arguments: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m appsec_review.check_cards", description=__doc__)
    parser.add_argument("command", choices=("check", "pin"))
    parser.add_argument("--directory", type=Path, default=application_root(DIRECTORY / "release.toml") / DIRECTORY)
    options = parser.parse_args(arguments)
    if options.command == "pin":
        print(f"{pin(options.directory)} hashes renewed")
    library = load_library(options.directory)
    print(f"{library.release_id} {library.sha256}: {len(library.cards)} cards, {len(library.items)} items, "
          f"{len(set(library.homes) & library.reference.cwes)} CWEs of the crosswalk with a card, "
          f"{len(library.left_out)} left out")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
