"""How many scoring questions a whole run asks, and the limit on them.

The first check over the leads, the club and every package of the review ask the scoring questions of one run, some of
them in different jobs and in many threads. ``ScoringTotal`` counts them in one file of the run. A question stands there
under what is asked and not under who asks, so a restart, or another job that asks the same, doesn't count it again.

A second conversation about an issue is known only once the first rating is there. Until then it counts as one that may
follow, so the number is what the run asks at most for the leads and claims it knows so far. The claims of a package are
known only after its hunt. Repeats after an unusable answer, reachability questions and the severity triage don't count.

Without a limit the count is only information. If its file can't be used then, the number is unknown and the work goes on.
It stays unknown for the rest of the run (``MARK``): what was asked meanwhile is missing in the file, so a later count would
be too low. The same holds for a file that was deleted or replaced, which its name next to it shows (``WITNESS``).
"""
from __future__ import annotations

from collections.abc import Callable, Iterable, Iterator, Mapping
from contextlib import closing, contextmanager
from pathlib import Path
import sqlite3
import threading
import uuid

from appsec_review.config.limits import ALL, CountLimit
from appsec_review.review.lead_first_check import SCORE_LANE, ScoringLimitError
from appsec_review.storage import atomic_json
from appsec_review.storage.atomic import atomic_bytes

FILE = "data/scoring/questions.sqlite"
WITNESS = "data/scoring/questions.id"       # the random name that the file got when it was made
MARK = "data/scoring/incomplete.json"       # questions were asked that the file doesn't have
WAIT_SECONDS = 60           # for the other threads and jobs that count at the same moment
LANES = {SCORE_LANE: "leads of the tools", "hunt": "claims of the hunt", "lead": "claims about leads",
         "club": "claims of the club"}
FAILED_EVENT = "SCORING_QUESTION_COUNT_FAILED"
#: The files that failed in this process without a limit. No other thread or package waits for them again.
_UNUSABLE: set[Path] = set()
_FIRST_FAILURE = threading.Lock()


class _Incomplete(Exception):
    """The run asked questions that the file doesn't have."""


class ScoringTotal:
    """The scoring questions of one run. ``limit`` is the setting ``first_check.max_questions``.

    ``log`` gets the event ``FAILED_EVENT`` with its details when the file can't be used and there is no limit.
    """

    def __init__(self, run_root: Path, limit: CountLimit, log: Callable[..., None] | None = None) -> None:
        self.path = Path(run_root) / FILE
        self.witness = Path(run_root) / WITNESS
        self.mark = Path(run_root) / MARK
        self.limit = limit
        self._log = log

    def add(self, lane: str, questions: Mapping[str, bool], *, asks: bool) -> int | None:
        """Count ``questions`` and return how many the run now asks at most, or None if that is unknown.

        ``questions`` says for each whether a second one may follow, ``asks`` whether any of them still has to be asked.
        Raises ``ScoringLimitError`` when that would go over the limit, or when there is one and the file can't be used
        or is incomplete. Then none of them may be asked.
        """
        return self._counted(lambda: self._add(lane, questions, asks))

    def _add(self, lane: str, questions: Mapping[str, bool], asks: bool) -> int:
        with self._change() as rows:
            rows.executemany("INSERT OR IGNORE INTO questions VALUES (?, ?, ?)",
                             ((question, lane, int(more)) for question, more in questions.items()))
            lanes = dict(rows.execute("SELECT lane, COUNT(*) + SUM(may_follow) FROM questions GROUP BY lane"))
            total = sum(lanes.values())
            if asks and self.limit != ALL and total > self.limit:
                parts = "; ".join(f"{LANES.get(name, name)}: {count:,}" for name, count in sorted(lanes.items()))
                raise ScoringLimitError(
                    f"scoring stopped before it asked more: this run would ask up to {total:,} scoring questions "
                    f"({parts}), and first_check.max_questions allows {self.limit:,}. The answers so far are stored and "
                    f'are not asked for again. Restart with a higher number, or with "{ALL}".')
        return total

    def settle(self, questions: Iterable[str]) -> None:
        """No second question follows any more, except those that ``add`` counts after this."""
        asked = [(question,) for question in questions]

        def change() -> None:
            with self._change() as rows:
                rows.executemany("UPDATE questions SET may_follow = 0 WHERE question = ?", asked)

        self._counted(change)

    def _counted(self, count: Callable[[], int | None]) -> int | None:
        if self.limit == ALL and self.path in _UNUSABLE:
            return None
        try:
            if self.path in _UNUSABLE or self.mark.exists():
                raise _Incomplete(f"it couldn't be used at some point of this run, see {self.mark}")
            return count()
        except (sqlite3.Error, OSError, _Incomplete) as error:
            # Another process may hold the file, or it is read-only. That passes, but nothing repairs a damaged one.
            passes = isinstance(error, (sqlite3.OperationalError, OSError))
            if self.limit == ALL:
                self._unknown(error)
                return None
            if passes:
                raise ScoringLimitError(
                    f"scoring stopped because the questions of this run can't be counted, and first_check.max_questions allows "
                    f"only {self.limit:,}: {self.path} can't be used ({error}). Check that it can be written to and that no "
                    "other process holds it. Then restart: no stored answer is asked for again. Or set "
                    f'first_check.max_questions to "{ALL}".') from error
            if not isinstance(error, _Incomplete):
                self._leave_mark(error)
            raise ScoringLimitError(
                f"scoring stopped because the count of this run's questions is incomplete, and first_check.max_questions "
                f"allows only {self.limit:,}: {self.path} doesn't have all of them ({error}). No limit can be kept in this run "
                f'any more, also not after deleting the file. Set first_check.max_questions to "{ALL}" to go on with this run: '
                "no stored answer is asked for again. Or start a new run with the limit.") from error

    def _unknown(self, error: Exception) -> None:
        """The number is unknown from here on, in this process and, with the mark, in every later one."""
        with _FIRST_FAILURE:
            if self.path in _UNUSABLE:
                return
            _UNUSABLE.add(self.path)
            unmarked = self._leave_mark(error)
        if self._log is not None:
            self._log(FAILED_EVENT, file=self.path.as_posix(), error=f"{type(error).__name__}: {error}",
                      effect="how many scoring questions the run asks is unknown from here on" if unmarked is None else
                             "how many scoring questions the run asks is unknown in this process. A later one may count too "
                             f"few, because this can't be noted in {self.mark.as_posix()}: {unmarked}")

    def _leave_mark(self, error: Exception) -> OSError | None:
        """Returns why the mark can't be written."""
        try:
            if not self.mark.exists():
                atomic_json(self.mark, {"schema": "appsec-review/scoring-count-incomplete/1", "file": self.path.name,
                                        "error": f"{type(error).__name__}: {error}"})
        except OSError as failed:
            return failed
        return None

    @contextmanager
    def _change(self) -> Iterator[sqlite3.Connection]:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with closing(sqlite3.connect(self.path, timeout=WAIT_SECONDS, isolation_level=None)) as rows:
            rows.execute("BEGIN IMMEDIATE")         # a failure before COMMIT leaves the file as it was
            rows.execute("CREATE TABLE IF NOT EXISTS questions "
                         "(question TEXT PRIMARY KEY, lane TEXT NOT NULL, may_follow INTEGER NOT NULL) WITHOUT ROWID")
            rows.execute("CREATE TABLE IF NOT EXISTS made (name TEXT PRIMARY KEY) WITHOUT ROWID")
            named, = rows.execute("SELECT MAX(name) FROM made").fetchone()
            seen = self.witness.read_bytes() if self.witness.exists() else None
            if seen is not None and seen != (named or "").encode():
                raise _Incomplete("it was deleted or replaced after questions had been counted")
            if named is None:                   # a new file, or one from before files had a name
                named = uuid.uuid4().hex
                rows.execute("INSERT INTO made VALUES (?)", (named,))
            yield rows
            rows.execute("COMMIT")
        if seen is None:
            atomic_bytes(self.witness, named.encode())
