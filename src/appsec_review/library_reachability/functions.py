"""Which function an advisory is about, and whether this copy of the library has it, has it switched on, or was patched."""
from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import tarfile
import zipfile

from appsec_review.machine_faults import raise_machine_fault

from .fix_commits import CANDIDATES, function_hash
from .inventory import Copy
from .names import same_function, short
from .source_graph import COMPILED_SUFFIXES, SOURCE_SUFFIXES, Capture, read_definitions

FUNCTION, FILE, LIBRARY = "function", "file", "library"
FIX_COMMIT = "fix_commit"
_WORD = re.compile(r"[A-Za-z_][A-Za-z0-9_]{2,}(?:::[A-Za-z_~][A-Za-z0-9_]*)*")
_FILE = re.compile(r"(?<![\w/])((?:[\w.+-]+/)*[\w+-]+\.(?:c|cc|cpp|cxx|h|hpp|hh|inl))\b")
_BEFORE = re.compile(r"(?:\bfunctions?|\bmethod|\bmacro|\broutine)[ ,:`'\"]*$", re.IGNORECASE)
_AFTER = re.compile(r"^[`'\"]*(?:\(|\s+(?:and\s+\w+\s+)?(?:functions?|method|macro|routine)\b)", re.IGNORECASE)
_LIST = re.compile(r"((?:[A-Za-z_]\w+(?:\(\))?,?\s+(?:and|or)?\s*){1,10})functions?\b")
_IN_FILE = re.compile(r"^[`'\"]*\s+(?:in|at|of)\s+(?:the\s+)?(?:file\s+)?(?:[\w.+-]+/)*[\w+-]+\.(?:c|cc|cpp|cxx|h|hpp|hh|inl)\b")
_IN_WORD = re.compile(r"\b(?:in|via|by|from|within)\s+(?:the\s+)?[`'\"]*$", re.IGNORECASE)
_ONLY = re.compile(r"(?i)\b(?:only|affecting) (?:applications?|programs?|callers?|those) (?:that |which )?(?:call|use|invoke)s? (?:the )?`?([A-Za-z_]\w+)")
_VIA = re.compile(r"\bvia ((?:(?:, |,? (?:and|or) )?[A-Za-z_]\w+\(\))+)")
_RELEASES = re.compile(r"(?:^|_)(?:free|destroy|delete|release|unref|cleanup)(?:_|$)|(?<=[a-z])(?:Free|Destroy|Delete|Release)(?![a-z])")
_THEN = re.compile(r"\b(?:goes on to|then|subsequently|later) calls? (?:the )?`?([A-Za-z_]\w+)")
RELEASE_LIMIT = 256 * 1024 * 1024


def named_in(text: str) -> tuple[list[tuple[str, str]], list[str]]:
    """Words of a description that may be functions, each with how it was written, and source files it names."""
    files = sorted({match.group(1) for match in _FILE.finditer(text)})
    in_file = {part for name in files for part in re.split(r"[/.]", name)}
    listed = {word for match in _LIST.finditer(text) for word in _WORD.findall(match.group(1))}
    found: dict[str, str] = {}
    for match in _WORD.finditer(text):
        word = match.group()
        called = bool(_AFTER.match(text[match.end():match.end() + 40]) or _BEFORE.search(text[max(0, match.start() - 40):match.start()])
                      or _IN_FILE.match(text[match.end():match.end() + 80]))
        if called or word in listed and ("_" in word or re.search(r"[a-z][A-Z]", word)):
            found[word] = "named as a function"
        elif ("_" in word.strip("_") or re.search(r"[a-z][A-Z]", word)) and word not in in_file:
            certain = "_" in word and re.search("[a-z]", word) and _IN_WORD.search(text[max(0, match.start() - 30):match.start()])
            found.setdefault(word, "named as a function" if certain else "spelled like an identifier")
    return sorted(found.items()), files


def vulnerable(entry: Mapping, exists: Callable[[str], bool], file_functions: Callable[[str], list[str]],
               reviewed: Sequence[Mapping] = (), fix: Mapping | None = None, *, complete: bool = True) -> dict:
    """The best level of detail that the advisory and its fix commit support for this library.

    A function that only the fix commit points at has ``basis`` ``fix_commit``. It is a candidate: the fix changed it, which
    doesn't say that the fault was in it.

    ``complete`` says that ``exists`` knows every function of this copy, so that a missing one really is missing.
    ``only_if_called`` names functions that a program must also call to be affected; the call tree starts at them.
    ``also_named`` holds functions that the text mentions without blaming them, such as those that only release memory or
    that a program calls afterwards. Nearly every program calls them, so they must not stand for the faulty function.
    """
    text = entry["description"]
    words, files = named_in(text)
    functions: dict[str, dict] = {}
    unverified: list[str] = []
    for row in reviewed:
        for name in row.get("functions", ()):
            if exists(name):
                functions[name] = {"name": name, "source": f"reviewed: {row['source']}", "confidence": "high"}
            else:
                unverified.append(name)
    for item in entry["osv_symbols"]:
        name = item["name"].rsplit("::", 1)[-1].rsplit(".", 1)[-1]
        if exists(name):
            functions[name] = {"name": name, "source": f"osv:{item['advisory']}", "confidence": "high"}
        else:
            unverified.append(name)
    for word, how in words:
        name = word.rsplit("::", 1)[-1]
        if exists(name):
            functions.setdefault(name, {"name": name, "source": "description", "confidence": "high" if how == "named as a function" else "medium"})
        elif how == "named as a function" and ("_" in word or re.search(r"[a-z][A-Z]", word)):
            unverified.append(word)
    later = {match.group(1) for match in _THEN.finditer(text)}
    harmless = {name for name, row in functions.items() if row["source"] == "description" and (name in later or _RELEASES.search(name))}
    also = harmless if len(harmless) < len(functions) else set()
    for name in also:
        functions.pop(name)
    functions, beside, changed = _with_fix(functions, exists, fix)
    also = sorted(also | beside)
    more = {"also_named": also, "also_changed_by_fix": changed, "fix": _fix_summary(fix, exists, complete=complete)}
    conditions = {match.group(1) for match in _ONLY.finditer(text)} | {name for match in _VIA.finditer(text) for name in re.findall(r"(\w+)\(", match.group(1))}
    required = sorted(name for name in conditions if exists(name))
    missing = sorted(conditions - set(required))
    if functions:
        if required and len(functions) > len(required):
            for name in required:
                functions.pop(name, None)
        return {"level": FUNCTION, "functions": sorted(functions.values(), key=lambda row: row["name"]), "files": files,
                "only_if_called": required, "only_if_called_not_found": missing, "names_not_found": sorted(set(unverified)), **more}
    members = sorted({name for path in files for name in file_functions(path)})
    if members:
        return {"level": FILE, "functions": [{"name": name, "source": "description_file", "confidence": "low"} for name in members],
                "files": files, "only_if_called": required, "only_if_called_not_found": missing, "names_not_found": sorted(set(unverified)), **more}
    return {"level": LIBRARY, "functions": [], "files": files, "only_if_called": required, "only_if_called_not_found": missing,
            "names_not_found": sorted(set(unverified)), **more}


def _with_fix(functions: dict[str, dict], exists: Callable[[str], bool], fix: Mapping | None) -> tuple[dict[str, dict], set[str], list[str]]:
    """The functions after a look at the fix, those named beside them, and further functions that the fix changed.

    A name that a person reviewed or that OSV gives stays. A word of the description stays if the fix changed it as well, or if
    the text plainly calls it a function; otherwise the functions that the fix changed say more.
    """
    if not fix or fix["state"] != CANDIDATES:
        return functions, set(), []
    found_by = {f"{item['repository']}@{item['commit'][:12]}": item["found_by"] for item in fix["commits"]}
    fixed = {}
    for item in fix["functions"]:
        if exists(item["name"]):
            direct = any({"reference", "commit_message"}.intersection(found_by.get(commit, ())) for commit in item["commits"])
            fixed[item["name"]] = {"name": item["name"], "source": FIX_COMMIT, "basis": FIX_COMMIT, "role": "candidate_vulnerable_function",
                                   "confidence": "medium" if direct else "low", "commits": item["commits"]}
    if not fixed or any(row["source"] != "description" for row in functions.values()):
        return functions, set(), sorted(set(fixed) - set(functions))
    both = {short(name): name for name in fixed if short(name) in functions}
    if both:
        kept = {name: {**functions[name], "source": "description and fix_commit", "confidence": "high", "commits": fixed[full]["commits"]}
                for name, full in both.items()}
        return kept, set(functions) - set(kept), sorted(set(fixed) - set(both.values()))
    if any(row["confidence"] == "high" for row in functions.values()):
        return functions, set(), sorted(fixed)
    return fixed, set(functions), []


def _fix_summary(fix: Mapping | None, exists: Callable[[str], bool], *, complete: bool) -> dict:
    if fix is None:
        return {"state": "not_looked_up", "reason": "", "commits": [], "functions": [], "not_found": [], "all_names_known": complete}
    names = [item["name"] for item in fix["functions"]]
    absent = [name for name in names if not exists(name)]
    reason = fix["reason"]
    if fix["state"] == CANDIDATES and len(absent) == len(names):
        reason = "none of the functions that the fix changes is in this copy" if complete else (
            "the functions that the fix changes can't be looked up: this binary's symbols don't list the inner functions of the library")
    return {"state": fix["state"], "reason": reason, "commits": [f"{item['repository']}@{item['commit']}" for item in fix["commits"]],
            "functions": names[:40], "not_found": absent[:40], "all_names_known": complete}


def compare_with_fix(fix: Mapping, copy: Copy | None, capture: Capture | None, definitions: Callable[[str], list[str]]) -> dict | None:
    """Does the compiled source hold the code from before the fix or from after it? ``None`` if hashes can't tell.

    ``definitions`` gives the files of this copy that define a function. One function in its state before the fix shows that the
    fix isn't in; for "fixed", every function that the fix changed must be there in its new state.
    """
    if fix["state"] != CANDIDATES or copy is None or capture is None or not copy.compiled:
        return None
    old, new, unknown = [], [], []
    texts: dict[str, str] = {}
    for item in fix["functions"]:
        before, after = set(item["before"]) - set(item["after"]), set(item["after"]) - set(item["before"])
        paths = definitions(item["name"])
        missing = [path for path in paths if path not in texts]
        texts.update((path, data.decode("utf-8", "replace")) for path, data in capture.read_many(missing))
        now = {(path, row.line, function_hash(texts[path][row.start:row.end])) for path in paths for row in read_definitions(texts.get(path, ""))
               if row.kind == "function" and same_function(row.qualified, item["name"])}
        hashes = {value for *_at, value in now}
        rows = [{"function": item["name"], "path": path, "line": line} for path, line, _value in sorted(now)]
        if hashes & before and not hashes & after:
            old += rows
        elif hashes and hashes <= after:
            new += rows
        else:
            unknown.append(item["name"])
    if old and not new:
        return {"state": "present", "reason": "the compiled source holds the function exactly as it was before the fix", "at": old,
                "commits": sorted({commit for item in fix["functions"] for commit in item["commits"]})}
    if new and not old and not unknown:
        return {"state": "fixed_pattern", "reason": "every function that the fix changes is in the compiled source exactly as the fix left it", "at": new,
                "commits": sorted({commit for item in fix["functions"] for commit in item["commits"]})}
    return None


def load_patterns(extra: Path | None = None) -> dict[str, list[dict]]:
    """Reviewed descriptions of the code that an advisory is about, by CVE."""
    found: dict[str, list[dict]] = {}
    for path in (Path(__file__).with_name("code_patterns.json"), extra):
        if path is None:
            continue
        document = json.loads(path.read_text(encoding="utf-8"))
        if document.get("schema") != "appsec-review/library-code-patterns/1":
            raise ValueError(f"{path.name} is not a code pattern table")
        for row in document["patterns"]:
            if not row.get("source") or not (row.get("functions") or row.get("file") and row.get("vulnerable")):
                raise ValueError(f"{path.name}: {row.get('cve_id')} needs a source and functions or a file with a pattern")
            re.compile(row.get("vulnerable", ""))
            found.setdefault(row["cve_id"], []).append(row)
    return found


def code_check(cve: str, copy: Copy | None, capture: Capture | None, patterns: Mapping[str, list[dict]], details: Mapping) -> dict:
    """Is the code that the advisory describes in this copy at all? ``state`` is present, absent, fixed_pattern or not_checked."""
    if copy is None or capture is None or not copy.compiled:
        return {"state": "not_checked", "reason": "no compiled source of this copy"}
    rules = [row for row in patterns.get(cve, ()) if row["library"] == copy.library and row.get("vulnerable")]
    if rules:
        searched, hits, fixes = [], [], []
        for rule in rules:
            wanted = [path for path in copy.files if PurePosixPath(path).name.casefold() == rule["file"].casefold()]
            for path, data in capture.read_many(wanted):
                text = data.decode("utf-8", "replace")
                searched.append({"path": path, "sha256": hashlib.sha256(data).hexdigest()})
                bodies = [(item.line, text[item.start:item.end]) for item in read_definitions(text)
                          if not rule.get("function") or item.name == rule["function"]]
                for line, body in bodies:
                    match = re.search(rule["vulnerable"], body, re.DOTALL)
                    if match:
                        hits.append({"path": path, "line": line + body.count("\n", 0, match.start())})
                    if rule.get("fixed") and re.search(rule["fixed"], body, re.DOTALL):
                        fixes.append({"path": path, "line": line})
        if fixes:
            return {"state": "fixed_pattern", "reason": "the reviewed pattern of the fix is in the compiled source", "at": fixes, "searched": searched}
        if hits:
            return {"state": "present", "reason": "the reviewed pattern of the vulnerable code is in the compiled source", "at": hits, "searched": searched}
        return {"state": "absent", "reason": "the reviewed pattern of the vulnerable code isn't in the compiled source" if searched
                else "the file with the vulnerable code wasn't compiled: " + ", ".join(sorted({row["file"] for row in rules})), "searched": searched,
                "patterns": [row["vulnerable"] for row in rules]}
    named = [name for name in details["names_not_found"] if "_" in name or re.search(r"[a-z][A-Z]", name)]
    needed = [] if details["only_if_called"] else details["only_if_called_not_found"]
    if needed or details["level"] == LIBRARY and named:
        named = needed or named
        if not any(name.encode() in data for _path, data in capture.read_many(copy.files) for name in named):
            return {"state": "absent", "reason": "only programs that call this are affected, and the compiled source of this copy doesn't have it: "
                    + ", ".join(needed) if needed else "no function that the advisory names occurs in the compiled source of this copy",
                    "names": named, "files_searched": len(copy.files), "searched_key": capture.key(copy.files)}
    return {"state": "not_checked", "reason": "no reviewed code pattern for this CVE"}


# --- comparison with the official release ---------------------------------------------------------------------

def _digest(data: bytes) -> str:
    return hashlib.sha256(data.replace(b"\r\n", b"\n").replace(b"\r", b"\n").rstrip()).hexdigest()


def _release_files(folder: Path) -> dict[str, str]:
    """Digest by path of a release kept as a folder or as archives. Only source files count."""
    found: dict[str, str] = {}
    listing = os.walk(folder, onerror=raise_machine_fault)  # ``rglob`` leaves out a folder that it can't read
    for path in sorted(item for parent, _, names in listing for name in names if (item := Path(parent, name)).is_file()):
        relative = path.relative_to(folder).as_posix()
        if path.name.endswith((".tar.gz", ".tgz", ".tar.bz2", ".tar.xz", ".tar")):
            with tarfile.open(path) as archive:
                for member in archive:
                    if member.isfile() and member.size <= RELEASE_LIMIT and member.name.lower().endswith(SOURCE_SUFFIXES):
                        found[member.name.lstrip("./")] = _digest(archive.extractfile(member).read())
        elif path.suffix == ".zip":
            with zipfile.ZipFile(path) as archive:
                for info in archive.infolist():
                    if info.file_size <= RELEASE_LIMIT and info.filename.lower().endswith(SOURCE_SUFFIXES):
                        found[info.filename] = _digest(archive.read(info))
        elif relative.lower().endswith(SOURCE_SUFFIXES):
            found[relative] = _digest(path.read_bytes())
    return found


def compare_release(copy: Copy, capture: Capture, releases: Path | None) -> dict:
    """Has the copy been changed against the official release? Line endings don't count."""
    folder = releases / copy.library / copy.version if releases is not None and copy.version else None
    if folder is None or not folder.is_dir():
        return {"state": "unknown", "reason": "the official release is not on this machine", "changed": [], "added": []}
    official = _release_files(folder)
    if not official:
        return {"state": "unknown", "reason": "the release folder holds no source files", "changed": [], "added": []}
    by_name: dict[str, list[str]] = {}
    for path in official:
        by_name.setdefault(PurePosixPath(path).name.casefold(), []).append(path)
    changed, added, same = [], [], 0
    for path, data in capture.read_many(copy.files):
        inside = path[len(copy.root) + 1:]
        candidates = by_name.get(PurePosixPath(path).name.casefold(), [])
        if not candidates:
            added.append(path)
            continue
        digest = _digest(data)
        near = [item for item in candidates if item.casefold().endswith("/" + inside.casefold()) or item.casefold() == inside.casefold()]
        if any(official[item] == digest for item in near or candidates):
            same += 1
        else:
            changed.append(path)
    compiled = [path for path in (*changed, *added) if path.lower().endswith(COMPILED_SUFFIXES)]
    state = "modified" if changed or compiled else "unmodified"
    return {"state": state, "reason": f"{same} of {len(copy.files)} files equal the official release", "changed": sorted(changed), "added": sorted(added)}
