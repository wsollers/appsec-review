"""Print models with everything they call, and compile them in the Lean image.

Each module is stamped with a digest of its text, the stamps of its imports, the Lean image and the
Lean options. A module whose stamp still matches is not compiled again.
"""

from __future__ import annotations

import fcntl
import hashlib
import os
import re
import subprocess
import time
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import IO

from appsec_review.lean.runner import LeanCommandOutcome, LeanContainerRunner
from appsec_review.runtime.oom_guard import sample_memory_telemetry

from .indirect import Table, Targets, build_table, print_closed
from .leanprint import LeanModule, Printer, function_name, print_function, unit_name
from .recursion import find_cycles, print_cycle
from .statics import Storage
from .translate import Project, Refused, Translated

SUPPORT = Path(__file__).resolve().parent / "support"
#: Whoever starts a Lean container on this host holds this file or a further one: ``appsec-lean-container-2.lock``.
LOCK = Path("/tmp/appsec-lean-container.lock")  # noqa: S108
CONTAINERS_ENVIRONMENT = "APPSEC_REVIEW_LEAN_CONTAINERS"
DEFAULT_CONTAINERS = 2
#: The memory that must be available before a file other than ``LOCK`` is taken. A container may use 4 GB.
SPARE_BYTES = 6 * 1024**3
#: On a host set up by ``scripts/configure-wsl-slices.sh``, all tool containers share the memory of this group.
CONTAINER_GROUP = Path("/sys/fs/cgroup/appsecreview.slice/appsecreview-actions.slice")
POLL_SECONDS = 1.0
COMMAND_SECONDS = 180
#: How long commands that share a turn may keep it. A group of native runs has the same limit.
TURN_SECONDS = 540
IMPORT = re.compile(r"^import (\S+)$", re.M)

Key = tuple[str, str]


class LeanBuildError(RuntimeError):
    """The Lean image could not be used, as opposed to Lean rejecting a module."""


def lean_containers() -> int:
    """How many Lean containers may run at once on this host."""
    raw = os.environ.get(CONTAINERS_ENVIRONMENT, "").strip()
    if not raw:
        return DEFAULT_CONTAINERS
    if not raw.isdecimal() or int(raw) < 1:
        raise ValueError(f"{CONTAINERS_ENVIRONMENT} must be a positive integer, not {raw!r}")
    return int(raw)


@contextmanager
def lean_lock() -> Iterator[None]:
    """The right to run one Lean container. It ends with the process at the latest."""
    further = [LOCK.with_name(f"{LOCK.stem}-{n}{LOCK.suffix}") for n in range(2, lean_containers() + 1)]
    with ExitStack() as opened:
        take_slot(opened.enter_context(LOCK.open("a")), [opened.enter_context(path.open("a")) for path in further])
        yield


def take_slot(first: IO[str], further: Sequence[IO[str]]) -> None:
    """Lock one of the files, and wait until that is possible."""
    if not further:
        fcntl.flock(first, fcntl.LOCK_EX)
        return
    if _locked(first) or _locked_with_spare_memory(further):
        return
    # The kernel gives ``first`` to those that wait for it in turn. Trying again now and then would
    # lose to every script that waits. The child waits on our open file, so the lock it gets is ours.
    # It has no output: if we are killed, nobody who reads our output should wait for it to end.
    queued = subprocess.Popen(["flock", str(first.fileno())], pass_fds=[first.fileno()], stdin=subprocess.DEVNULL,
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        while not _locked_with_spare_memory(further):
            try:
                code = queued.wait(POLL_SECONDS)
            except subprocess.TimeoutExpired:
                continue
            if code:
                raise LeanBuildError(f"waiting for {first.name} ended with status {code}")
            return
    finally:
        queued.kill()
        queued.wait()
    fcntl.flock(first, fcntl.LOCK_UN)  # The child may have got it in the meantime.


def _locked(file: IO[str]) -> bool:
    try:
        fcntl.flock(file, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        return False
    return True


def _locked_with_spare_memory(files: Iterable[IO[str]]) -> bool:
    return _has_spare_memory() and any(map(_locked, files))


def _has_spare_memory() -> bool:
    available = sample_memory_telemetry().mem_available_bytes
    if available is None or available < SPARE_BYTES:
        return False
    left = _left_in(CONTAINER_GROUP)
    return left is None or left >= SPARE_BYTES


def _left_in(group: Path) -> int | None:
    """What the group may still use, where file cache counts as free. None if it has no limit or can't be read."""
    try:
        limit, used = (int((group / name).read_text()) for name in ("memory.max", "memory.current"))
        parts = dict(line.split() for line in (group / "memory.stat").read_text().splitlines())
        return limit - used + int(parts["inactive_file"]) + int(parts["active_file"])
    except (OSError, ValueError, KeyError):
        return None


def short_name(translated: Translated, project: Project) -> str:
    unit = project.units[translated.unit]
    sub = unit.module.di(translated.function.dbg) or {}
    return str(sub.get("name") or translated.symbol)


@dataclass
class Library:
    """Lean modules for functions of a project, printed on demand.

    ``canonical`` maps a definition to the one that stands for it, so that an inline function
    compiled into many units is printed once.

    ``given`` names functions and constants that the memory a caller of the function hands over can
    refer to, for example the handler in a callback or the virtual functions of an object. The names
    are those that models use for addresses (``Statics.place``). Calls through such a pointer reach
    these functions, and calls to any other function stay outside the model.
    """

    project: Project
    canonical: Callable[[Key], Key] = lambda key: key  # noqa: E731
    modules: dict[Key, LeanModule] = field(default_factory=dict)
    given: Callable[[Key], Iterable[str]] = lambda key: ()  # noqa: E731
    tables: dict[Key, Table | None] = field(default_factory=dict)
    closed: dict[Key, LeanModule] = field(default_factory=dict)
    _cycles: dict[Key, tuple[Key, ...]] = field(default_factory=dict)
    _names: dict[str, Key] = field(default_factory=dict)

    def __post_init__(self) -> None:
        self.targets = Targets(self)

    def translated(self, key: Key) -> Translated | Refused:
        return self.project.translate(*key)

    def name(self, key: Key) -> str:
        """The module's name. A function that many units have is named after its file, not after one of them."""
        key = self.canonical(key)
        t = self.project.done[key]
        assert isinstance(t, Translated)
        home = unit_name(self.project.written_in.get(key, key[0]))
        name = f"Model.{home}.{function_name(short_name(t, self.project), key[1])}"
        if (other := self._names.setdefault(name, key)) != key:
            raise ValueError(f"{key[1]} in {key[0]} and {other[1]} in {other[0]} would both be named {name}")
        return name

    def module(self, key: Key) -> LeanModule:
        key = self.canonical(key)
        if key not in self.modules:
            t = self.translated(key)
            if isinstance(t, Refused):
                raise KeyError(f"{key[1]} is not modeled")
            if cycle := self.cycle(key):
                self.modules |= print_cycle(self.members(cycle), self.canonical, self.module)
            else:
                self.modules[key] = print_function(t, self.name(key), self.module)
        return self.modules[key]

    def callees(self, key: Key) -> list[Key]:
        t = self.translated(key)
        assert isinstance(t, Translated)
        return [self.canonical(c) for c in t.callees]

    def cycle(self, key: Key) -> tuple[Key, ...]:
        """The functions that ``key`` calls and that call it, with itself. Empty if it can't call itself."""
        key = self.canonical(key)
        if key not in self._cycles:
            find_cycles(key, self.callees, self._cycles)
        return self._cycles[key]

    def members(self, cycle: Iterable[Key]) -> dict[Key, tuple[Translated, str]]:
        found = {k: self.translated(k) for k in cycle}
        return {k: (t, self.name(k)) for k, t in found.items() if isinstance(t, Translated)}

    def variant(self, key: Key, suffix: str, printer: Printer) -> LeanModule:
        """The function's own module printed with other rules. Everything it calls is unchanged."""
        key = self.canonical(key)
        t = self.translated(key)
        assert isinstance(t, Translated)
        if cycle := self.cycle(key):
            return print_cycle(self.members(cycle), self.canonical, self.module, (key, suffix, printer))[key]
        return print_function(t, self.name(key) + suffix, self.module, printer)

    def table(self, key: Key) -> Table | None:
        """The functions that its calls through pointers can lead to, or None if it makes no such call."""
        key = self.canonical(key)
        if key not in self.tables:
            self.tables[key] = build_table(self, self.targets, key)
        return self.tables[key]

    def entry(self, key: Key) -> LeanModule:
        """The module whose ``run`` stands for the whole function: its own, or the closed form that also
        holds the functions behind its pointers."""
        key = self.canonical(key)
        table = self.table(key)
        if table is None:
            return self.module(key)
        if key not in self.closed:
            self.closed[key] = print_closed(self, key, table)
        return self.closed[key]

    def texts(self, key: Key) -> dict[str, str]:
        """The text of every generated module that ``entry(key)`` needs, by name."""
        modules = [self.entry(key), *(self.module(k) for k in self.closure(key))]
        return {m.name: m.text for m in modules}

    def state(self, key: Key) -> dict[str, Storage]:
        """The variables that ``entry(key)`` needs in memory, by name."""
        t, table = self.translated(key), self.table(key)
        assert isinstance(t, Translated)
        return t.state | (table.state if table else {})

    def closure(self, key: Key) -> list[Key]:
        """The function and every modeled function it can call, also through pointers."""
        table = self.table(key)
        roots = [*(table.functions if table else ()), self.canonical(key)]
        return list(dict.fromkeys(k for root in roots for k in self.direct(root)))

    def direct(self, key: Key) -> list[Key]:
        """The function and every modeled function it can call by name, callees first."""
        order: list[Key] = []
        seen: set[Key] = set()

        def visit(k: Key) -> None:
            k = self.canonical(k)
            if k in seen:
                return
            seen.add(k)
            t = self.translated(k)
            assert isinstance(t, Translated)
            for c in t.callees:
                visit(c)
            order.append(k)

        visit(key)
        return order

    def behind(self, key: Key, type_: str) -> list[Key]:
        """The modeled functions of a type that a pointer can lead to while ``key`` runs."""
        table = self.table(key)
        return [e.key for e in table.entries if e.key and self.targets[e.name].signature == type_] if table else []

    def recursive(self, key: Key) -> list[Key]:
        """The functions in its closure that can call themselves, directly or through others.

        A call through a pointer counts as a call of every function in the table that has its type."""
        closure, table = self.closure(key), self.table(key)
        behind = [(self.targets[e.name].signature, e.key) for e in table.entries if e.key] if table else []
        if not behind:
            return [k for k in closure if self.cycle(k)]
        calls = {k: [*self.callees(k), *(f for ty, f in behind if ty in self._through(k))] for k in closure}
        cycles: dict[Key, tuple[Key, ...]] = {}
        for k in closure:
            if k not in cycles:
                find_cycles(k, calls.__getitem__, cycles)
        return [k for k in closure if cycles[k]]

    def _through(self, key: Key) -> set[str]:
        t = self.translated(key)
        assert isinstance(t, Translated)
        return t.through

    def externals(self, key: Key) -> dict[str, tuple[str, ...]]:
        """Functions without a body that the model can call only through a named assumption, with
        the types they are called with."""
        table = self.table(key)
        out = self.direct_externals(key)
        for name, (_, text) in table.outside.items() if table else ():
            out[name] = tuple(dict.fromkeys((*out.get(name, ()), text)))
        return out

    def direct_externals(self, key: Key) -> dict[str, tuple[str, ...]]:
        """Those that it, or a function behind one of its pointers, calls by name."""
        out: dict[str, tuple[str, ...]] = {}
        for k in self.closure(key):
            t = self.translated(k)
            assert isinstance(t, Translated)
            for symbol, types in t.externals.items():
                out[symbol] = tuple(dict.fromkeys((*out.get(symbol, ()), *types)))
        return out

    def contracts(self, key: Key) -> set[str]:
        """Library functions the model describes with the support library's own rules."""
        table = self.table(key)
        out = {symbol for _, symbol in table.contracts} if table else set()
        for k in self.closure(key):
            t = self.translated(k)
            assert isinstance(t, Translated)
            out |= set(t.contracts)
        return out

    def replaced(self, key: Key) -> set[str]:
        """Functions that can run natively without being part of the model: those with a rule, and compiled
        ones that only code outside the model calls, such as a template that libstdc++ itself uses."""
        closure = self.closure(key)
        own = {k[1] for k in closure}
        compiled = {s for unit in {k[0] for k in closure} for s in self.project.units[unit].module.defines}
        out = self.contracts(key) | (compiled - own)
        return out | ({_COMPLETE.sub("2", s) for s in out} - own)


#: In the name of a constructor or destructor: the variant for a complete object. Without virtual bases the
#: compiler uses variant 2, for a base class, instead, and that is the name a native report has.
_COMPLETE = re.compile(r"(?<=[CD])1(?=[EI])")


def support_modules() -> dict[str, str]:
    """Module name to source text of the support library."""
    return {
        ".".join(p.relative_to(SUPPORT).with_suffix("").parts): p.read_text()
        for p in sorted(SUPPORT.rglob("*.lean"))
    }


def support_digest(modules: Mapping[str, str] | None = None) -> str:
    h = hashlib.sha256()
    for name, text in sorted((modules or support_modules()).items()):
        h.update(f"{name}\0{hashlib.sha256(text.encode()).hexdigest()}\n".encode())
    return h.hexdigest()


BUILD = r"""
cd /scratch || exit 2
export LEAN_PATH=/scratch/out
one() {
  p=$1
  mkdir -p "out/$(dirname "$p")"
  rm -f "out/$p.failed"
  if /opt/lean/bin/lean $LEAN_FLAGS -R . -o "out/$p.olean" -i "out/$p.ilean" "$p.lean" > "out/$p.log" 2>&1; then
    # The digest guards against a file that a crash or a full disk left damaged.
    { cat "out/$p.want"; echo; sha256sum < "out/$p.olean" | cut -c1-64; } > "out/$p.new"
    mv "out/$p.new" "out/$p.stamp"
  else
    touch "out/$p.failed"
  fi
}
export -f one
export LEAN_FLAGS
for level in build/level-*; do
  xargs -r -P 2 -I{} bash -c 'one {}' < "$level"
done
"""


class LeanBuild:
    """A folder of Lean modules and what has been compiled from it.

    Do not give it Lean text that an AI wrote. Compiling Lean can run code, and every command here can
    write to the whole folder, which this class then reads and writes by path and reuses. It is for
    models, and for statements that ``determination/render.py`` prints. ``ProofChecker`` compiles
    AI-written proofs.
    """

    def __init__(self, runner: LeanContainerRunner, folder: Path) -> None:
        self.runner, self.folder = runner, folder
        self.texts: dict[str, str] = {}
        self.stamps: dict[str, str] = {}
        self.checked: dict[str, list[str]] = {}
        self._turn: ExitStack | None = None
        self._turn_ends: float | None = None
        folder.mkdir(parents=True, exist_ok=True)
        (folder / "target").mkdir(exist_ok=True)
        self.add(support_modules())

    @property
    def options(self) -> str:
        return " ".join(self.runner.lean_flags())

    def path(self, name: str) -> str:
        return name.replace(".", "/")

    def add(self, modules: Mapping[str, str]) -> None:
        for name, text in modules.items():
            if self.texts.get(name) == text:
                continue
            self.texts[name] = text
            file = self.folder / (self.path(name) + ".lean")
            file.parent.mkdir(parents=True, exist_ok=True)
            if not file.is_file() or file.read_text() != text:
                file.write_text(text)
        self.stamps.clear()

    def imports(self, name: str) -> list[str]:
        return [i for i in IMPORT.findall(self.texts[name]) if i in self.texts]

    def stamp(self, name: str) -> str:
        if name not in self.stamps:
            h = hashlib.sha256(f"{self.options}\0{self.runner.tool_id}\0".encode())
            h.update(self.texts[name].encode())
            for i in self.imports(name):
                h.update(f"\0{i}={self.stamp(i)}".encode())
            self.stamps[name] = h.hexdigest()
        return self.stamps[name]

    def ready(self, name: str) -> bool:
        """Whether the compiled module is present, undamaged and up to date."""
        base = self.folder / "out" / self.path(name)
        stamp, compiled = (base.with_name(base.name + s) for s in (".stamp", ".olean"))
        if not stamp.is_file() or not compiled.is_file():
            return False
        said = stamp.read_text().split()
        if said[:1] != [self.stamp(name)]:
            return False
        if self.checked.get(name) != said:
            if [hashlib.sha256(compiled.read_bytes()).hexdigest()] != said[1:]:
                return False
            self.checked[name] = said
        return True

    @contextmanager
    def one_turn(self) -> Iterator[None]:
        """Let the commands inside share the right to run a container, instead of waiting for it each.

        The first command waits for it, so nothing is held before. A command that could still run after
        `TURN_SECONDS` gives the turn back and waits for the next one. It does not fail for that.
        """
        with ExitStack() as turn:
            self._turn, self._turn_ends = turn, None
            try:
                yield
            finally:
                self._turn = None

    @contextmanager
    def _allowed(self) -> Iterator[None]:
        if self._turn is None:
            with lean_lock():
                yield
            return
        if self._turn_ends is not None and time.monotonic() + COMMAND_SECONDS > self._turn_ends:
            self._turn_ends = None
            self._turn.close()
        if self._turn_ends is None:
            self._turn.enter_context(lean_lock())
            self._turn_ends = time.monotonic() + TURN_SECONDS
        yield

    def run(self, argv: Sequence[str]) -> LeanCommandOutcome:
        """One command in the Lean image, limited to `COMMAND_SECONDS`, with this folder as /scratch."""
        with self._allowed():
            out = self.runner.execute(
                ["/usr/bin/timeout", str(COMMAND_SECONDS), *argv],
                target_mount_dir=self.folder / "target",
                scratch_dir=self.folder,
                environment={"LEAN_PATH": "/scratch/out", "LEAN_FLAGS": self.options},
            )
        if out.status in ("image_unavailable", "execution_error"):
            raise LeanBuildError(f"{out.status}: {out.error_detail}")
        return out

    def compile(self, names: Iterable[str]) -> dict[str, str]:
        """Compile the named modules and their imports. Returns the errors of rejected modules."""
        needed: dict[str, int] = {}

        def level(name: str) -> int:
            if name not in needed:
                needed[name] = 1 + max((level(i) for i in self.imports(name)), default=-1)
            return needed[name]

        for n in names:
            level(n)
        failed: dict[str, str] = {}
        while True:
            for n in sorted(needed, key=lambda n: (needed[n], n)):
                bad = next((i for i in self.imports(n) if i in failed), None)
                if bad and n not in failed:
                    failed[n] = f"imports {bad}, which Lean rejected"
            todo = [n for n in needed if n not in failed and not self.ready(n)]
            if not todo:
                return failed
            self._batch(todo, needed)
            progress = [n for n in todo if self.ready(n)]
            for n in todo:
                base = self.folder / "out" / self.path(n)
                if base.with_name(base.name + ".failed").is_file():
                    failed[n] = base.with_name(base.name + ".log").read_text()[:4000]
                    progress.append(n)
            if not progress:
                raise LeanBuildError(f"no module compiled within {COMMAND_SECONDS} s: {todo[:3]}")

    def _batch(self, todo: list[str], level: Mapping[str, int]) -> None:
        plan = self.folder / "build"
        plan.mkdir(exist_ok=True)
        for old in plan.glob("level-*"):
            old.unlink()
        for n in todo:
            base = self.folder / "out" / self.path(n)
            base.parent.mkdir(parents=True, exist_ok=True)
            for suffix in (".failed", ".stamp"):
                base.with_name(base.name + suffix).unlink(missing_ok=True)
            base.with_name(base.name + ".want").write_text(self.stamp(n))
        for k in sorted({level[n] for n in todo}):
            rows = sorted(self.path(n) for n in todo if level[n] == k)
            (plan / f"level-{k:04d}").write_text("\n".join(rows) + "\n")
        (plan / "build.sh").write_text(BUILD)
        self.run(["/bin/bash", "build/build.sh"])
