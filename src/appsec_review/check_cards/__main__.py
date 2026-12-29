"""Command line: ``check`` loads the release and prints its counts, ``pin`` renews the card hashes after an edit,
``controls`` prints which OWASP controls no item asks about."""
from __future__ import annotations

import argparse
import json

from appsec_review.application_paths import application_root

from .library import DIRECTORY, load_library, pin
from .mapping import control_report, load_mapping, render_controls


def main(arguments: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m appsec_review.check_cards", description=__doc__)
    parser.add_argument("command", choices=("check", "pin", "controls"))
    parser.add_argument("--json", action="store_true", help="the controls report as JSON")
    options = parser.parse_args(arguments)
    if options.command == "pin":
        print(f"{pin(application_root(DIRECTORY / 'release.toml') / DIRECTORY)} hashes renewed")
    library = load_library()
    mapping = load_mapping(library)
    if options.command == "controls":
        report = control_report(library)
        print(json.dumps(report, indent=2) if options.json else render_controls(report))
        return 0
    print(f"{library.release_id} {library.sha256}: {len(library.cards)} cards, {len(library.items)} items, "
          f"{len(set(library.homes) & library.reference.cwes)} CWEs of the crosswalk with a card, "
          f"{len(library.left_out)} left out; {len(mapping.procedures)} procedures and "
          f"{len(mapping.templates)} threat templates mapped")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
