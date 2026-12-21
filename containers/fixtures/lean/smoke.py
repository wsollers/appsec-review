"""Deterministic functional smoke checks for tool-lean: valid proof, sorryAx rejection, and counterexample."""

from __future__ import annotations

from collections.abc import Callable
import json
from pathlib import Path
import re
import subprocess
from typing import Any


FORBIDDEN_AXIOMS: frozenset[str] = frozenset({
    "sorryAx",
    "Lean.ofReduceBool",
    "Lean.trustCompiler",
})
ALLOWED_AXIOMS: frozenset[str] = frozenset({
    "propext",
    "Classical.choice",
    "Quot.sound",
})

_AXIOMS_RE = re.compile(r"^'(?P<decl>[^']+)'\s+depends\s+on\s+axioms:\s*\[(?P<axioms>[^\]]*)\]\s*$")
_NO_AXIOMS_RE = re.compile(r"^'(?P<decl>[^']+)'\s+does\s+not\s+depend\s+on\s+any\s+axioms\s*$")

VALID_PROOF_LEAN = """\
def clampIndex (idx bound : Nat) : Nat :=
  if idx < bound then idx else 0

theorem clampIndex_lt_bound (idx bound : Nat) (h : 0 < bound) :
    clampIndex idx bound < bound := by
  unfold clampIndex
  split
  · assumption
  · exact h

#print axioms clampIndex_lt_bound
"""

SORRY_PROOF_LEAN = """\
theorem unsound_claim (x : Nat) : x + 1 = x := by
  sorry

#print axioms unsound_claim
"""

VALID_COUNTEREXAMPLE_LEAN = """\
def buggyCheck (x : UInt8) : Bool :=
  x + 1 > x

def Admitted (_x : UInt8) : Prop := True
def MeetsSpec (x : UInt8) : Prop := buggyCheck x = true

theorem buggyCheck_counterexample_255 :
    Admitted (255 : UInt8) ∧ ¬ MeetsSpec (255 : UInt8) := by
  decide

theorem buggyCheck_exists_counterexample :
    ∃ x : UInt8, Admitted x ∧ ¬ MeetsSpec x :=
  ⟨255, buggyCheck_counterexample_255⟩

#print axioms buggyCheck_exists_counterexample
"""

INVALID_COUNTEREXAMPLE_LEAN = """\
theorem invalid_counterexample : (2 : Nat) + 2 = 5 := by
  decide
"""


def parse_axioms(output: str) -> dict[str, tuple[str, ...]]:
    """Parse ``#print axioms`` output lines into ``{declaration: (axiom, ...)}``."""
    parsed: dict[str, tuple[str, ...]] = {}
    for raw_line in output.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        no_ax = _NO_AXIOMS_RE.match(line)
        if no_ax is not None:
            parsed[no_ax.group("decl")] = ()
            continue
        with_ax = _AXIOMS_RE.match(line)
        if with_ax is not None:
            axioms = tuple(item.strip() for item in with_ax.group("axioms").split(",") if item.strip())
            parsed[with_ax.group("decl")] = axioms
    return parsed


def _assert_sound_axioms(axioms: tuple[str, ...], *, decl: str) -> None:
    forbidden = sorted(set(axioms) & FORBIDDEN_AXIOMS)
    if forbidden:
        raise RuntimeError(f"{decl} depends on forbidden axioms: {forbidden}")
    nonstandard = sorted(set(axioms) - ALLOWED_AXIOMS)
    if nonstandard:
        raise RuntimeError(f"{decl} depends on non-standard axioms: {nonstandard}")


def check_valid_proof(
    completed: subprocess.CompletedProcess[str],
    *,
    theorem_name: str = "clampIndex_lt_bound",
) -> None:
    """Require exit 0, explicit ``#print axioms`` output, and zero forbidden/non-standard axioms."""
    if completed.returncode != 0:
        raise RuntimeError(f"Lean valid proof exited {completed.returncode}: {completed.stderr or completed.stdout}")
    combined = f"{completed.stdout}\n{completed.stderr}"
    if "declaration uses 'sorry'" in combined:
        raise RuntimeError("Lean valid proof emitted a sorry diagnostic")
    axioms_by_decl = parse_axioms(completed.stdout)
    if theorem_name not in axioms_by_decl:
        raise RuntimeError(f"missing #print axioms record for {theorem_name!r}")
    _assert_sound_axioms(axioms_by_decl[theorem_name], decl=theorem_name)


def check_sorry_rejected(
    completed: subprocess.CompletedProcess[str],
    *,
    theorem_name: str = "unsound_claim",
) -> None:
    """Verify a ``sorry`` proof is either rejected by ``-DwarningAsError=true`` or flagged via ``sorryAx``."""
    axioms_by_decl = parse_axioms(completed.stdout)
    recorded_axioms = axioms_by_decl.get(theorem_name, ())
    combined = f"{completed.stdout}\n{completed.stderr}"
    if completed.returncode != 0 and ("sorry" in combined or "sorryAx" in combined):
        return
    if "sorryAx" in recorded_axioms:
        return
    raise RuntimeError(
        f"Lean failed to reject or flag sorry proof {theorem_name!r} "
        f"(exit={completed.returncode}, axioms={recorded_axioms})"
    )


def check_counterexample(
    completed: subprocess.CompletedProcess[str],
    *,
    witness_decl: str = "buggyCheck_exists_counterexample",
    expected_valid: bool = True,
) -> None:
    """Validate a concrete counterexample witness (or kernel rejection of a false witness)."""
    if not expected_valid:
        if completed.returncode == 0:
            raise RuntimeError("Lean unexpectedly accepted an invalid counterexample obligation")
        return
    if completed.returncode != 0:
        raise RuntimeError(
            f"Lean valid counterexample exited {completed.returncode}: {completed.stderr or completed.stdout}"
        )
    combined = f"{completed.stdout}\n{completed.stderr}"
    if "declaration uses 'sorry'" in combined:
        raise RuntimeError("Lean counterexample witness used sorry")
    axioms_by_decl = parse_axioms(completed.stdout)
    if witness_decl not in axioms_by_decl:
        raise RuntimeError(f"missing #print axioms record for counterexample {witness_decl!r}")
    _assert_sound_axioms(axioms_by_decl[witness_decl], decl=witness_decl)


def run_smoke(
    *,
    workdir: Path | None = None,
    lean_bin: str = "/opt/lean/bin/lean",
    leanchecker_bin: str = "/opt/lean/bin/leanchecker",
    runner: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
) -> dict[str, Any]:
    """Execute the deterministic Lean proof, sorry-rejection, and counterexample checks."""
    out_dir = (workdir or Path.cwd()).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    common_flags = ["-DwarningAsError=true", "-M", "3072", "-T", "200000"]

    cases = (
        ("valid_proof.lean", VALID_PROOF_LEAN),
        ("sorry_proof.lean", SORRY_PROOF_LEAN),
        ("counterexample_valid.lean", VALID_COUNTEREXAMPLE_LEAN),
        ("counterexample_invalid.lean", INVALID_COUNTEREXAMPLE_LEAN),
    )
    outputs: dict[str, dict[str, Any]] = {}
    for filename, content in cases:
        lean_file = out_dir / filename
        lean_file.write_text(content, encoding="utf-8")
        completed = runner(
            [lean_bin, *common_flags, str(lean_file)],
            capture_output=True,
            text=True,
            check=False,
            timeout=60,
        )
        outputs[filename] = {
            "returncode": completed.returncode,
            "stdout": completed.stdout,
            "stderr": completed.stderr,
        }
        if filename == "valid_proof.lean":
            check_valid_proof(completed)
        elif filename == "sorry_proof.lean":
            check_sorry_rejected(completed)
        elif filename == "counterexample_valid.lean":
            check_counterexample(completed, expected_valid=True)
        else:
            check_counterexample(completed, expected_valid=False)

    checker_probe = runner(
        [leanchecker_bin, "--version"],
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )
    if checker_probe.returncode != 0:
        raise RuntimeError(f"leanchecker --version exited {checker_probe.returncode}: {checker_probe.stderr}")

    summary = {
        "status": "passed",
        "checks": list(outputs),
        "leanchecker_version": checker_probe.stdout.strip(),
    }
    (out_dir / "smoke-summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    return summary


def main() -> None:
    run_smoke()
    print("Lean functional smoke passed")


if __name__ == "__main__":
    main()
