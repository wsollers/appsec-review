"""A small index in the tool's schema, and a program that stands for the tool."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import sys

from tests.reachability.test_binary_index import Export

_TOOL = """#!{python}
import json, os, pathlib, shutil, sys, time
here = pathlib.Path(__file__).parent
plan = json.loads((here / "plan.json").read_text())
if sys.argv[1:] == ["--version"]:
    print(json.dumps(plan["version"]))
    sys.exit(0)
(here / "asked.json").write_text(json.dumps([sys.argv[1:], dict(os.environ)]))
output = pathlib.Path(sys.argv[sys.argv.index("--output") + 1])
if plan["index"]:
    shutil.copytree(plan["index"], output)
print(plan["says"], file=sys.stderr)
time.sleep(plan["sleeps"])
sys.exit(plan["exit"])
"""


def sha256(content: bytes) -> str:
    return hashlib.sha256(content).hexdigest()


class Tool:
    """``change`` says what the program does; its hash stays the same."""

    def __init__(self, folder: Path) -> None:
        self.folder = folder
        folder.mkdir()
        self.path = folder / "peelf-index"
        self.path.write_text(_TOOL.format(python=sys.executable))
        self.path.chmod(0o755)
        self.sha256 = sha256(self.path.read_bytes())
        self.plan = {"version": {"schema_version": 3, "version": "1.0", "commit": "c1"}, "index": None, "says": "done", "sleeps": 0, "exit": 0}
        self.change()

    def change(self, **plan: object) -> None:
        self.plan.update(plan)
        (self.folder / "plan.json").write_text(json.dumps(self.plan))

    @property
    def asked(self) -> tuple[list[str], dict[str, str]] | None:
        path = self.folder / "asked.json"
        return tuple(json.loads(path.read_text())) if path.exists() else None


def small_index(folder: Path, binary: str, symbols: str, **manifest: object) -> Path:
    """An index of a binary in which ``main`` calls ``run`` through a pointer, with a check that allows only ``run``."""
    folder.mkdir()
    export = Export(folder, inputs=[{"id": "image-1", "sha256": binary, "debug_sha256": symbols}], **manifest)
    export.db.execute("UPDATE image SET sha256=?", (binary,))
    export.function(0x1000, "main", 3)
    export.function(0x2000, "run", 9)
    export.call(0x1004, "main", 4, 0x2000)
    export.db.close()
    return export.folder
