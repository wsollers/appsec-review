"""How many scoring questions a whole run asks, and the limit on them.

The first check over the leads, the club and every package of the review ask the scoring questions of one run, some of
them in different jobs and in many threads. ``ScoringTotal`` counts them in one file of the run. A question stands there
under what is asked and not under who asks, so a restart, or another job that asks the same, doesn't count it again.

A second conversation about an issue is known only once the first rating is there. Until then it counts as one that may
follow, so the number is what the run asks at most for the leads and claims it knows so far. The claims of a package are
known only after its hunt. Repeats after an unusable answer, reachability questions and the severity triage don't count.
"""
from __future__ import annotations

from collections.abc import Iterable, Iterator, Mapping
from contextlib import closing, contextmanager
from pathlib import Path
import sqlite3

from appsec_review.config.limits import ALL, CountLimit
from appsec_review.review.lead_first_check import SCORE_LANE, ScoringLimitError

FILE = "data/scoring/questions.sqlite"
WAIT_SECONDS = 60           # for the other threads and jobs that count at the same moment
LANES = {SCORE_LANE: "leads of the tools", "hunt": "claims of the hunt", "lead": "claims about leads",
         "club": "claims of the club"}


class ScoringTotal:
    """The scoring questions of one run. ``limit`` is the setting ``first_check.max_questions``."""

    def __init__(self, run_root: Path, limit: CountLimit) -> None:
        self.path = Path(run_root) / FILE
        self.limit = limit

    def add(self, lane: str, questions: Mapping[str, bool], *, asks: bool) -> int:
        """Count ``questions`` and return how many the run now asks at most.

        ``questions`` says for each whether a second one may follow, ``asks`` whether any of them still has to be asked.
        Raises ``ScoringLimitError`` when that would go over the limit. Then none of them is counted.
        """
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
        with self._change() as rows:
            rows.executemany("UPDATE questions SET may_follow = 0 WHERE question = ?",
                             ((question,) for question in questions))

    @contextmanager
    def _change(self) -> Iterator[sqlite3.Connection]:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with closing(sqlite3.connect(self.path, timeout=WAIT_SECONDS, isolation_level=None)) as rows:
            rows.execute("BEGIN IMMEDIATE")         # a failure before COMMIT leaves the file as it was
            rows.execute("CREATE TABLE IF NOT EXISTS questions "
                         "(question TEXT PRIMARY KEY, lane TEXT NOT NULL, may_follow INTEGER NOT NULL) WITHOUT ROWID")
            yield rows
            rows.execute("COMMIT")
