"""Stands in for the client folder of the server fleet, so no container runs anywhere."""
from __future__ import annotations

import json
from pathlib import Path

# Stands in for the real client folder: it records the call and answers as the test asks.
CLIENT = '''
import json, pathlib, time
HERE = pathlib.Path(__file__).parent

class FleetError(RuntimeError):
    pass

def run(argv, mounts, **options):
    print("client chatter")
    (HERE / "call.json").write_text(json.dumps({"argv": argv, "mounts": mounts, "options": options}))
    plan = json.loads((HERE / "plan.json").read_text())
    if plan.get("raises"):
        raise FleetError(plan["raises"])
    if plan.get("hangs"):
        try:
            time.sleep(60)
        except SystemExit:
            (HERE / "cancelled").touch()
            raise
    applied = {
        "image_id": options["image"], "user": "1000:1000", "network": "none", "read_only_root": True,
        "cap_drop": ["ALL"], "security_opt": ["no-new-privileges"], "memory_bytes": options["memory_mb"] * 2 ** 20,
        "memory_swap_bytes": options["memory_mb"] * 2 ** 20, "cpus": options["cpus"], "pids": options["pids"],
        "tmpfs": {"/tmp": options["tmp"]}, "file_size_bytes": options["file_size_bytes"],
        "mounts": [{"dst": target, "writable": mode == "rw"} for _, target, mode in mounts],
    }
    applied = None if plan.get("applied", {}) is None else {**applied, **plan.get("applied", {})}
    return {"id": "run-1", "status": "ok", "exit_code": 0, "stdout": "", "stderr": "", "box": "server", "attempts": 1,
            "seconds": 1.5, **plan.get("result", {}), "applied": applied}
'''


class Fleet:
    def __init__(self, folder: Path) -> None:
        self.folder = folder
        folder.mkdir()
        (folder / "fleet.py").write_text(CLIENT, encoding="utf-8")
        self.plan()

    def plan(self, **plan: object) -> None:
        (self.folder / "plan.json").write_text(json.dumps(plan), encoding="utf-8")

    @property
    def call(self) -> dict:
        return json.loads((self.folder / "call.json").read_text(encoding="utf-8"))
