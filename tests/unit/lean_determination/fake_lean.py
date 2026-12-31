"""Stands in for the Lean image in tests of what the host decides."""
from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from contextlib import nullcontext
import json
from pathlib import Path

import pytest

from appsec_review.container_runtime.executor import Mount
from appsec_review.lean.determination import checker as C
from appsec_review.lean.determination.environment_export import Terms, read_export
from appsec_review.lean.determination.proposition import LeanStatement
from appsec_review.lean.runner import LeanCommandOutcome

from .examples import ROOT, Target, claim, freeze, sha
from .tiny_environment import THEOREM, proved, reference

FROZEN = LeanStatement("Frozen.V1", "Frozen.V1.statement", ("Model.t.parse",), "def statement : Prop := True")
SOURCE = "theorem Proof.holds : Frozen.V1.statement := trivial\n"


class FakeLean:
    """Stands in for the container runner. It leaves what a test says each step left.

    ``status`` and ``printed`` are given for a step, or for compiling one module as ``compile <module>``.
    """

    memory = memory_swap = "4g"
    lean_memory_mb, lean_max_heartbeats = 3072, 200000

    def __init__(self, root: Path) -> None:
        self.root = root
        self.exports = {C.PROOF_MODULE: proved().export(THEOREM), "Frozen.V1": reference()}
        self.status: dict[str, str] = {}
        self.printed: dict[str, str] = {}
        self.images: dict[str, str] = {}
        self.compiled: list[str] = []
        self.replayed: list[bytes] = []
        #: Each step, and the compiled modules it could read from each mounted folder.
        self.steps: list[tuple[str, dict[str, list[str]]]] = []
        self.compiling: Callable[[], None] = lambda: None
        self.compiling_with: Callable[[Sequence[Mount]], None] = lambda _: None

    def execute(self, argv: Sequence[str], *, target_mount_dir: Path, scratch_dir: Path, extra_mounts: Sequence[Mount],
                environment: Mapping[str, str]) -> LeanCommandOutcome:
        argv = argv[4:]
        step = {"bash": "export", "leanchecker.real": "lean", "nanoda_bin": "nanoda"}.get(
            Path(argv[0]).name, "version" if "--version" in argv else "axioms" if "--run" in argv else "compile")
        assert all(mount.read_only for mount in extra_mounts)
        assert environment["LEAN_PATH"].split(":")[0] == C.TOOLCHAIN
        status, name = "succeeded", step
        if step == "compile":
            name = f"compile {argv[-1].removeprefix('/scratch/').removesuffix('.lean').replace('/', '.')}"
            self.compiling()
            self.compiling_with(extra_mounts)
            self.compiled += [path.read_text() for path in scratch_dir.rglob("*.lean")]
            (scratch_dir / C.COMPILED_FILE).write_bytes(b"compiled")
        self.steps.append((name, {mount.target: sorted(path.stem for path in mount.source.rglob("*.olean"))
                                  for mount in extra_mounts}))
        if step == "export":
            (scratch_dir / C.EXPORT_FILE).write_bytes(self.exports[argv[4]])
        if step in C.KERNELS:
            data = (target_mount_dir / C.EXPORT_FILE).read_bytes()
            self.replayed.append(data)
            if read_export(data, Terms()).find((f"{C.PROOF_MODULE}Control",)):
                step = name = f"{step}_control"
                status = "nonzero_exit"
        status = self.status.get(name, self.status.get(step, status))
        receipt = scratch_dir / "receipt.json"
        receipt.write_text(json.dumps({"image_id": self.images.get(step, "sha256:one")}))
        ran = status not in ("execution_error", "image_unavailable")
        return LeanCommandOutcome(status == "succeeded", status, {"succeeded": 0, "nonzero_exit": 1}.get(status),
                                  self.printed.get(name, self.printed.get(step, "Lean (version 4.37.1)")), "",
                                  receipt if ran else None, None if status == "succeeded" else status)


def fake_checker(root: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[FakeLean, C.ProofChecker]:
    monkeypatch.setattr(C, "lean_lock", nullcontext)
    checker, fake = C.ProofChecker(ROOT, root), FakeLean(root)
    monkeypatch.setattr(checker, "_runner", fake)
    return fake, checker


def question(root: Path, statement: LeanStatement = FROZEN, target: Target | None = None) -> C.Question:
    """A frozen statement about ``target``, as ``prepare`` returns it, in a folder of its own."""
    target = target or Target()
    folder = root / f"statement-{sha(statement.source)[:8]}"
    folder.mkdir(exist_ok=True)
    return C.Question(freeze(target, claim(target), statement=statement), C.CompiledModel(target.manifest, root),
                      folder, reference())
