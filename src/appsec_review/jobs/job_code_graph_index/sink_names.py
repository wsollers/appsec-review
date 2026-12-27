"""Which calls are sinks by what the syntax tree shows of them: the written callee and the language.

Names such as ``Execute``, ``Start`` and ``Get`` belong to every kind of class. They are sinks only if the receiver
says so: a database for SQL, a process for a command, an HTTP client for a request. A call without that is left out
and counted. Where a compiler or CodeQL knows the receiver's type, their facts add the sink.
"""
from __future__ import annotations

from collections.abc import Callable
import re

from appsec_review.process_launch import WINDOWS_PROCESS_LAUNCHES

_SCRIPTS = frozenset({"javascript", "php", "python", "ruby"})
_DATABASE = frozenset({
    "database", "db", "dbh", "jdbc", "mysql", "mysqli", "odbc", "oracle", "pdo", "pgsql", "postgres", "postgresql",
    "pqxx", "psql", "soci", "sql", "sqlite", "sqlite3"})
# Of these, C and C++ programs have many that are no part of a database.
_DATABASE_HANDLE = _DATABASE | {"conn", "connection", "cur", "cursor", "statement", "stmt"}
_WORD = re.compile(r"[A-Z]+(?![a-z])\d*|[A-Z]?[a-z]+\d*|\d+")
_HTTP_CLIENT = re.compile(r"(?:^|_)(?:https?|ssl)_?client_?$|^httplib$|(?:^|_)Https?Client$", re.IGNORECASE)


def _receiver(callee: str) -> tuple[str, ...]:
    """The last object the method is called on, with the scopes it is written with."""
    parts = re.split(r"\.|->", re.sub(r"<[^<>]*>|\([^()]*\)", "", callee))
    return (*(scope for scope in parts[-2].split("::") if scope),) if len(parts) > 1 else tuple(
        scope for scope in parts[-1].split("::")[:-1] if scope)


def _last(callee: str) -> str:
    return re.split(r"\.|->|::", callee)[-1]


def _is_database(callee: str, language: str) -> bool:
    words = {word.lower() for scope in _receiver(callee) for word in _WORD.findall(scope)}
    if any(word.startswith("sql") for word in words):
        return True
    if language == "cpp" and _last(callee) == "execute" and not words.isdisjoint({"statement", "stmt"}):
        return True  # The database libraries write it in lower case.
    return not words.isdisjoint(_DATABASE if language == "cpp" else _DATABASE_HANDLE | (
        {"session", "engine"} if language == "python" else set()))


def _is_database_method(callee: str, language: str) -> bool:
    return language == "java" or language == "cpp" and ("." in callee or "->" in callee)


def _is_process(callee: str, language: str) -> bool:
    if language == "cpp":
        return "QProcess" in _receiver(callee)
    words = [word.lower() for scope in _receiver(callee)[-1:] for word in _WORD.findall(scope)]
    return words[-1:] in (["process"], ["proc"]) or words[-2:] == ["process", "builder"]


def _is_http_client(callee: str, _language: str) -> bool:
    return any(_HTTP_CLIENT.search(scope) for scope in _receiver(callee))


def _is_c_function(callee: str, language: str) -> bool:
    return language != "cpp" or "." not in callee and "->" not in callee and _receiver(callee) in ((), ("std",))


def _in(*languages: str) -> Callable[[str, str], bool]:
    return lambda _callee, language: not language or language in languages


def _is_global(callee: str, language: str) -> bool:
    return (language in {"", "javascript"}
            and not set(_receiver(callee)) - {"globalThis", "self", "window"} and "." not in callee[:1])


def _names(names: str, flags: int = 0) -> re.Pattern[str]:
    return re.compile(rf"(?:^|[.:>])(?:{names})(?:<.*>)?$", flags)


# These names say enough by themselves.
_CERTAIN: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("command_injection", re.compile(
        r"(?:^|[.:>])(?:_popen|posix_spawnp?|fexecve|execSync|spawnSync|shell_exec|passthru|proc_open|capture3|Popen)$"
        r"|\bRuntime\.getRuntime\(\)\.exec|\bos\.(?:system|popen|execl|execle|execlp|execlpe|execv|execve|execvp|execvpe)"
        r"|\bsubprocess\.(?:run|call|check_call|check_output|Popen)|\bchild_process\.(?:exec|execSync|spawn)"
        r"|\bexec\.Command(?:Context)?")),
    ("sql_injection", _names("executemany|createNativeQuery|ExecuteSqlRaw|FromSqlRaw|mysqli_query|pg_query|sql_query")),
    ("memory_safety", _names(
        "memcpy|memmove|strcpy|strncpy|strcat|strncat|sprintf|vsprintf|gets|copy_nonoverlapping|write_unaligned")),
    ("deserialization", re.compile(
        r"\bpickle\.loads|\byaml\.(?:load|unsafe_load)|\bMarshal\.load|\bunserialize\b|\bBinaryFormatter\.Deserialize"
        r"|\bJsonConvert\.DeserializeObject\b")),
    ("path_traversal", re.compile(
        r"(?:^|[.:>])(?:fopen|readFile|readFileSync|writeFile|writeFileSync|ReadAllText|ReadAllBytes|WriteAllText|"
        r"read_to_string|file_get_contents|file_put_contents|send_file)$"
        r"|\bos\.(?:Open|ReadFile|WriteFile)|\bFile\.(?:Open|ReadAllText)")),
    ("ssrf", re.compile(
        r"\burllib\.request\.(?:urlopen|urlretrieve)|\b(?:HTTPConnection|HTTPSConnection)\.request"
        r"|\bcurl_easy_(?:setopt|perform)|\bcpr::(?:Get|Post|Put|Delete|Patch)|\baxios\.(?:get|post|request)"
        r"|\bcurl_exec\b")),
    ("crypto_misuse", re.compile(
        r"(?:^|[.:>])(?:EVP_(?:md5|md4|mdc2|sha1|rc4|rc2_cbc|des_ecb|des_cbc|des_ede3?|bf_cbc)|"
        r"MD5(?:_Init|_Update|_Final)?|SHA1(?:_Init|_Update|_Final)?|RC4(?:_set_key)?|"
        r"DES_(?:set_key|ecb_encrypt|ncbc_encrypt|cbc_encrypt|ede3_cbc_encrypt)|mt19937|mt19937_64)$"
        r"|\bhashlib\.(?:md5|sha1)|\bhmac\.new")),
    ("xss_or_template", re.compile(r"render_template_string|mark_safe|Html\.Raw|dangerouslySetInnerHTML")),
)

# These need the evidence that the second value looks for.
_WITH_EVIDENCE: tuple[tuple[str, re.Pattern[str], Callable[[str, str], bool]], ...] = (
    ("command_injection", _names("system|popen|execv|execve|execvp|execvpe|execl|execle|execlp", re.IGNORECASE),
     lambda callee, language: _is_c_function(callee, language) and (language == "php" or _last(callee).islower())),
    ("command_injection", _names("|".join(sorted(WINDOWS_PROCESS_LAUNCHES))), _is_c_function),
    ("command_injection", _names("start", re.IGNORECASE), _is_process),
    ("command_injection", _names("Command::new", re.IGNORECASE), _in("rust")),
    ("sql_injection", _names("executeQuery|executeUpdate|prepareStatement|prepareCall"), _is_database_method),
    ("sql_injection", _names("QueryRow"), _in("go")),
    ("sql_injection", _names("execute|executeQuery|executeUpdate|QueryRow|Raw", re.IGNORECASE), _is_database),
    ("deserialization", _names("readObject"), _in("java")),
    ("deserialization", _names("DeserializeObject"), _in("csharp")),
    ("deserialization", _names("eval"), _in(*_SCRIPTS)),
    ("ssrf", re.compile(r"client(?:\([^()]*\))?(?:\.|->|::)(?:Get|Post|Put|Delete|Patch|Head|Options|Send)"
                        r"(?:String|Stream|ByteArray|AsJson|FromJson)?(?:Async)?$",
                        re.IGNORECASE), _is_http_client),
    ("ssrf", re.compile(r"\b(?:requests|httpx)\.(?:get|post|put|delete|patch|head|options|request)$"), _in("python")),
    ("ssrf", re.compile(r"\bhttp\.(?:Get|Post|PostForm|Head|Do)$"), _in("go")),
    ("ssrf", _names("fetch"), _is_global),
    ("crypto_misuse", _names("rand|rand_r|srand"), _is_c_function),
    ("crypto_misuse", re.compile(r"\brandom\.(?:random|randint|randrange|choice|choices|getrandbits|seed)$"),
     _in("python")),
)
_QUERY = re.compile(r"(?:\.|->|::)(?:query|exec|raw)$", re.IGNORECASE)


def sink_by_name(callee: str, language: str) -> tuple[str | None, bool]:
    """The class of sink that this call is, and if it only has the name of one."""
    for sink_class, pattern in _CERTAIN:
        if pattern.search(callee):
            return sink_class, False
    named = False
    for sink_class, pattern, evidence in _WITH_EVIDENCE:
        if pattern.search(callee):
            if evidence(callee, language):
                return sink_class, False
            named = True
    if _QUERY.search(callee) and "db" in {word.lower() for scope in _receiver(callee) for word in _WORD.findall(scope)}:
        return "sql_injection", False
    return None, named


__all__ = ["sink_by_name"]
