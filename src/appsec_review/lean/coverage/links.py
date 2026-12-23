"""The identities other indexes already gave to source files and symbols, read from those indexes."""
from __future__ import annotations

from collections import defaultdict
from contextlib import closing
import re

from appsec_review.jobs.artifacts import DECLARATION_SYMBOLS, SOURCE_FILES

from .placement import Wanted
from .records import Inputs


class Links:
    def __init__(self, inputs: Inputs) -> None:
        self.files: dict[str, str] = {}
        self._symbols: dict[str, list[tuple[int, int, str, str]]] = defaultdict(list)
        query = ("SELECT e.identity, e.name, l.path, l.start_line, l.end_line FROM entities e "
                 "JOIN locations l ON l.entity_id = e.identity WHERE e.kind = ? ORDER BY e.identity")
        steps = ((SOURCE_FILES, "source_file", "rows are not linked to the index of source files"),
                 (DECLARATION_SYMBOLS, "symbol", "rows are not linked to the index of declared symbols"))
        for artifact, kind, missing in steps:
            for item, source in inputs.files(artifact, missing):
                try:
                    with closing(item.connect_sqlite()) as database:
                        rows = [tuple(row) for row in database.execute(query, (kind,))]
                except Exception as error:  # noqa: BLE001 - a missing link must not cost the row
                    inputs.unreadable(source, error)
                    continue
                for identity, name, path, start, end in rows:
                    if kind == "source_file":
                        self.files[path] = identity
                    else:
                        self._symbols[path].append((start, end, name, identity))

    def symbols(self, wanted: Wanted) -> list[str]:
        """Declared symbols in the function's file, on its lines, whose name ends its qualified name."""
        if wanted.path is None or wanted.start is None:
            return []
        last = wanted.end or wanted.start
        return [identity for start, end, name, identity in self._symbols.get(wanted.path, ())
                if start <= last and end >= wanted.start
                and re.search(rf"(?:^|::){re.escape(name)}(?:[<(\[].*)?$", wanted.qualified_name)]
