"""Command line: ``check`` loads the release and prints its counts, ``pin`` renews the card hashes after an edit,
``controls`` prints which OWASP controls no item asks about, ``settings`` prints what different settings would cost,
``estimate`` prints what the cards would cost in the OWASP assessment of a finished run, ``compare`` prints what they
changed between two attempts. None of them calls a model, and a run is only read."""
from __future__ import annotations

import argparse
import json
from pathlib import Path

from appsec_review.application_paths import application_root
from appsec_review.storage import run_folder

from .library import DIRECTORY, load_library, pin
from .mapping import control_report, load_mapping, render_controls
from .settings_table import table_from


def _read_runs(options: argparse.Namespace, parser: argparse.ArgumentParser) -> int:
    from appsec_review.jobs.job_owasp_control_assessment import card_offline  # only these two need the job

    given = vars(options)
    try:
        if options.command == "estimate":
            report = card_offline.estimate_run(options.run, repository_root=application_root(DIRECTORY / "release.toml"),
                                               attempt=options.attempt, max_places=options.max_places)
            text = card_offline.render_estimate(report)
        else:
            report = card_offline.compare(
                given["without"], given["with"], attempts=(options.attempt_without, options.attempt_with),
                judged=json.loads(options.judged.read_text(encoding="utf-8")) if options.judged else None)
            text = card_offline.render_comparison(report)
    except ValueError as error:
        parser.error(str(error))
    print(json.dumps(report, indent=2) if options.json else text)
    return 0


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
    cost = commands.add_parser("estimate")
    cost.add_argument("run", type=run_folder, help="the folder of a run whose OWASP assessment finished")
    cost.add_argument("--attempt", help="e.g. attempt_0002; default: the newest one with reviewed answers")
    cost.add_argument("--max-places", type=int, default=0, help="the limit to try; 0 is no limit")
    compare = commands.add_parser("compare")
    for name in ("without", "with"):
        compare.add_argument(name, type=run_folder, metavar=f"{name.upper()}_CARDS", help=f"run folder {name} the cards")
        compare.add_argument(f"--attempt-{name}", help="default: the newest one with reviewed answers")
    compare.add_argument("--judged", type=Path, help='JSON {"<component> <control>": "real" | "false_alarm"}')
    for command in (cost, compare):
        command.add_argument("--json", action="store_true", help="the report as JSON")
    options = parser.parse_args(arguments)
    if options.command in {"estimate", "compare"}:
        return _read_runs(options, parser)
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
