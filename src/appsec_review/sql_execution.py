"""The C and C++ calls that execute or prepare an SQL text, by what the source shows of the call.

The names of the database client functions say enough. A name such as ``execute`` belongs to every kind of class, so it
counts only if the object or the namespace it is written with says that it is a database. The callee is the text before
the arguments, for example ``connection.statement()->execute`` or ``sqltools::ExecuteUpdate``.
"""
from __future__ import annotations

from collections.abc import Mapping
import re
from types import MappingProxyType

# Client functions with the position of the query argument.
SQL_FUNCTIONS: Mapping[str, int] = MappingProxyType({
    "sqlite3_exec": 1, "sqlite3_prepare": 1, "sqlite3_prepare_v2": 1, "PQexec": 1, "mysql_query": 1,
    "mysql_real_query": 1, "mysql_stmt_prepare": 1,
    **{name + suffix: 1 for name in ("SQLExecDirect", "SQLPrepare") for suffix in ("", "A", "W")},
})
# Method names that only database libraries use. The query is their first argument.
SQL_METHODS = frozenset({"executeQuery", "executeUpdate", "prepareStatement", "prepareCall"})
# Names that need a database as the object or namespace.
_HELPERS = frozenset({"execute", "executequery", "executeupdate", "preparestatement", "queryrow", "raw"})
_DB_HELPERS = frozenset({"query", "exec", "raw"})
SQL_CALL_NAMES = _HELPERS | _DB_HELPERS | {name.lower() for name in (*SQL_FUNCTIONS, *SQL_METHODS)}

DATABASE_WORDS = frozenset({
    "database", "db", "dbh", "jdbc", "mysql", "mysqli", "odbc", "oracle", "pdo", "pgsql", "postgres", "postgresql",
    "pqxx", "psql", "soci", "sql", "sqlite", "sqlite3"})
_STATEMENT_WORDS = frozenset({"statement", "stmt"})
# A string literal that begins like a statement.
SQL_TEXT = re.compile(
    r"\s*(?:L|u8|u|U)?(?:R\"[^(\"]*\(|\")\s*(?:SELECT\b|WITH\s|INSERT\s+(?:\w+\s+)*INTO\b|REPLACE\s+INTO\b|DELETE\s+FROM\b"
    r"|UPDATE\s+\S+\s+SET\b|(?:CREATE|ALTER|DROP|TRUNCATE)\s+(?:\w+\s+)*(?:TABLE|INDEX|VIEW|TRIGGER)\b"
    r"|BEGIN\b|COMMIT\b|ROLLBACK\b|PRAGMA\s)", re.IGNORECASE)
WORD = re.compile(r"[A-Z]+(?![a-z])\d*|[A-Z]?[a-z]+\d*|\d+")
_GROUPS = re.compile(r"<[^<>]*>|\([^()]*\)")


def call_receiver(callee: str) -> tuple[str, ...]:
    """The last object the method is called on, with the scopes it is written with."""
    parts = re.split(r"\.|->", _GROUPS.sub("", callee))
    return tuple(scope for scope in (parts[-2].split("::") if len(parts) > 1 else parts[-1].split("::")[:-1]) if scope)


def call_name(callee: str) -> str:
    return re.split(r"\.|->|::", _GROUPS.sub("", callee))[-1]


def receiver_words(callee: str) -> frozenset[str]:
    return frozenset(word.lower() for scope in call_receiver(callee) for word in WORD.findall(scope))


def names_database(words: frozenset[str]) -> bool:
    return any(word.startswith("sql") for word in words) or not words.isdisjoint(DATABASE_WORDS)


def is_sql_execution(callee: str) -> bool:
    """Whether a C or C++ call executes or prepares an SQL text."""
    name, member = call_name(callee), "." in callee or "->" in callee
    if name.lower() not in SQL_CALL_NAMES:
        return False
    if not member and name in SQL_FUNCTIONS or member and name in SQL_METHODS:
        return True
    words = receiver_words(callee)
    if name == "execute" and not words.isdisjoint(_STATEMENT_WORDS):
        return True  # The database libraries write it in lower case.
    return name.lower() in _HELPERS and names_database(words) or name.lower() in _DB_HELPERS and "db" in words


def query_position(callee: str) -> int | None:
    """The argument that holds the query, or None for a helper, whose parameters the call does not show."""
    name = call_name(callee)
    if "." not in callee and "->" not in callee:
        return SQL_FUNCTIONS.get(name)
    if name in SQL_METHODS or name == "execute" and not receiver_words(callee).isdisjoint(_STATEMENT_WORDS):
        return 0
    return None
