"""Command line: ``check`` loads the release and prints its counts, ``pin`` renews the card hashes after an edit,
``controls`` prints which OWASP controls no item asks about, ``settings`` prints what different settings would cost."""
from __future__ import annotations

import argparse
import json
from pathlib import Path

from appsec_review.application_paths import application_root

from .library import DIRECTORY, load_library, pin
from .mapping import control_report, load_mapping, render_controls
from .settings_table import table_from


def main(arguments: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m appsec_review.check_cards", description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("check")
    commands.add_parser("pin")
    controls = commands.add_parser("controls")
    controls.add_argument("--json", action="store_true", help="the report as JSON")
    controls.add_argument("--level", type=int, choices=(1, 2, 3), default=2, help="the ASVS level of the review")
    settings = commands.add_parser("settings")
    settings.add_argument("file", type=Path, help='JSON with "places", or with "counts" and "components"')
    settings.add_argument("--source-tokens", type=int, default=800, help="source read again for one place")
    settings.add_argument("--only", nargs="*", default=(), metavar="FACT", help="count only places with one of these")
    options = parser.parse_args(arguments)
    if options.command == "pin":
        print(f"{pin(application_root(DIRECTORY / 'release.toml') / DIRECTORY)} hashes renewed")
    library = load_library()
    if options.command == "settings":
        data = json.loads(options.file.read_text(encoding="utf-8"))
        print(table_from(library, data, source_tokens=options.source_tokens, only=options.only))
        return 0
    mapping = load_mapping(library)
    if options.command == "controls":
        report = control_report(library, options.level)
        print(json.dumps(report, indent=2) if options.json else render_controls(report))
        return 0
    print(f"{library.release_id} {library.sha256}: {len(library.cards)} cards, {len(library.items)} items, "
          f"{len(set(library.homes) & library.reference.cwes)} CWEs of the crosswalk with a card "
          f"({len(library.partial_cwes)} of them asked only in part), "
          f"{len(library.left_out)} left out; {len(mapping.procedures)} procedures and "
          f"{len(mapping.templates)} threat templates mapped")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
