"""What a question about reachability shows: what decides it, what an answer says is missing, and one too long for a request."""
from __future__ import annotations

from collections import Counter
import json
from pathlib import Path

import pytest

from appsec_review.config.inference_review import ModelProfileSettings
from appsec_review.inference import ModelResult
from appsec_review.jobs.job_inference_security_review.schemas import SchemaSet
from appsec_review.reachability import Builder, Edge, Function, Root
from appsec_review.review.lead_triage import TriageGuidance
from appsec_review.review.reach_judgment_estimate import FolderSources
from appsec_review.review.reach_judgment_evidence import MACRO, Place, Places, is_local, words
from appsec_review.review.reach_judgment_settings import ReachJudgmentSettings
from appsec_review.review.reach_judgments import judge_reachability

SCHEMAS = SchemaSet(Path(__file__).parents[3] / "docs/schemas/inference-security-review")
KEPT, JUDGED, ASIDE = ("goes_on", "unknown"), ("goes_on", "model_judged"), ("set_aside", "set_aside_by_model")
NOTHING_NAMED = "Nothing shows it."

SINK = """\
static const CSink *own_sink = nullptr;
static const CSink *shared_sink = nullptr;

void set_shared_sink(const CSink *sink)
{
	shared_sink = sink;
}

const CSink *current_sink()
{
	return own_sink ? own_sink : shared_sink;
}
"""
THREAD = """\
static void run_thread(void *data)
{
	CRun *run = (CRun *)data;
	run->entry(run->data);
}

void start_thread(void (*entry)(void *), void *data)
{
	CRun *run = new CRun;
	run->entry = entry;
	create(run_thread, run);
}
"""
SERVER = """\
void worker(void *data)
{
	use(data);
}

void listen()
{
	receive();
	start_thread(worker, nullptr);
}
"""
PARSE = """\
int parse(CPacket *packet)
{
	return packet->m_Size;
}
"""
MAIN = """\
int main()
{
	listen();
	parse(current_sink());
}
"""
FILES = {"src/sink.cpp": SINK, "src/thread.cpp": THREAD, "src/server.cpp": SERVER, "src/parse.cpp": PARSE, "src/main.cpp": MAIN,
         "src/packet.cpp": "void fill(CPacket *packet)\n{\n\tpacket->m_Size = 4;\n}\n",
         "docs/packet.md": "m_Size is the size.\n"}
LIMITED = {**FILES, "src/parse.cpp": PARSE.replace("m_Size;", "m_Size < max_size;"), "src/limit.cpp": "int max_size = 4;\n",
           "docs/packet.md": "max_size is the limit.\n"}
FUNCTIONS = {"set_shared_sink": ("src/sink.cpp", 4, 7), "current_sink": ("src/sink.cpp", 9, 12), "run_thread": ("src/thread.cpp", 1, 5),
             "start_thread": ("src/thread.cpp", 7, 12), "worker": ("src/server.cpp", 1, 4), "listen": ("src/server.cpp", 6, 10),
             "parse": ("src/parse.cpp", 1, 4), "main": ("src/main.cpp", 1, 5), "fill": ("src/packet.cpp", 1, 4)}
THREAD_START = [("main", "listen", "direct_call", 3), ("listen", "start_thread", "direct_call", 9),
                ("listen", "worker", "callback", 9), ("start_thread", "run_thread", "address_taken", 11)]
HANDED_BACK = [("main", "current_sink", "direct_call", 4), ("main", "parse", "direct_call", 4)]


def folder(tmp_path, files):
    for path, text in files.items():
        place = tmp_path / "source" / path
        place.parent.mkdir(parents=True, exist_ok=True)
        place.write_text(text)
    return tmp_path / "source"


def store(path, edges, reader, functions=FUNCTIONS, *, build="server", spelled=str, bodyless=(), virtual=(),
          readers=(), gaps=(), build_files=(), unresolved=(), starts=("main",)):
    used = sorted({end for edge in edges for end in edge[:2]})
    with Builder(path, build=build, producer="test") as builder:
        builder.add_functions([Function(name, name, spelled(functions[name][0]), *functions[name][1:], name not in bodyless, name in virtual)
                               for name in used])
        builder.add_edges([Edge(source, target, kind, spelled(functions[source][0]), *line) for source, target, kind, *line in edges])
        builder.add_unresolved(unresolved)
        builder.add_roots([*(Root(one, "main") for one in starts), *(Root(one, "untrusted_input", source="network", detail="recv") for one in (reader, *readers))])
        builder.add_gaps(gaps)
        builder.add_build_files(build_files)
        builder.finish(complete=True)
    return path


class Model:
    """Answers by ``rule(finding, lines by path, how often this function was asked about)``: an answer, or that and a reason."""

    def __init__(self, rule):
        self.rule = rule
        self.requests = []
        self.shown: list[tuple[dict, dict[str, dict[int, str]]]] = []
        self.count: Counter[str] = Counter()

    def __call__(self, request, *, timeout_seconds):
        self.requests.append(request)
        items = []
        for finding in request.task_input["findings"]:
            lines: dict[str, dict[int, str]] = {}
            for source in (request.task_input["sources"][label] for label in finding["sources"]):
                rows = (row.partition("|") for row in source["lines"])
                lines.setdefault(source["path"], {}).update({int(number): text for number, _, text in rows})
            self.shown.append((finding, lines))
            self.count[finding["lead_id"]] += 1
            said = self.rule(finding, lines, self.count[finding["lead_id"]])
            answer, reason = said if isinstance(said, tuple) else (said, "The line shows it.")
            first = request.task_input["sources"][finding["sources"][0]]["first_line"]
            items.append({"lead_id": finding["lead_id"], "answer": answer, "through": None, "reason": reason,
                          "evidence": [] if answer == "cannot_tell" else [{"source": finding["sources"][0], "line": first}]})
        return ModelResult({"schema": "appsec-review/reach-judgment-result/1", "items": items}, input_tokens=100, output_tokens=10)


def judge(tmp_path, stores, model, *items, files=FILES, sources=None, room=64_000, **options):
    output = tmp_path / "decisions.jsonl"
    profile = ModelProfileSettings("copilot-sdk", "claude-haiku-5.5", "low", room, 4_000, 0, 2, 60)
    summary = judge_reachability(
        stores if isinstance(stores, list) else [stores], [{"item": item, "function": item} for item in items], output,
        settings=ReachJudgmentSettings(enabled=True), profile=profile, infer=model, guidance=TriageGuidance({"sha256": "a" * 64}, "Answer."),
        schemas=SCHEMAS, sources=sources or FolderSources(folder(tmp_path, files)), slots=lambda *_: 1, not_reachable_is_proof=True,
        **options)
    rows = {row["item"]: row for row in map(json.loads, output.read_text().splitlines())}
    return {item: (row["decision"], row["state"]) for item, row in rows.items()}, rows, summary


def records(tmp_path):
    return {row["kind"]: row for row in map(json.loads, (tmp_path / "decisions.judgments.jsonl").read_text().splitlines())}


def also_shown(finding):
    return [one["name"] for one in finding.get("also_shown", ())]


# -- what decides a question is shown at once ----------------------------------------------------------
def test_a_hand_back_question_shows_the_variables_that_the_function_uses_and_what_sets_them(tmp_path):
    model = Model(lambda *_: "yes")
    decided, _, _ = judge(tmp_path, store(tmp_path / "a.sqlite", HANDED_BACK, "current_sink"), model, "parse")
    finding, lines = model.shown[0]
    assert (finding["question"], finding["function"]["name"]) == ("hand_back", "current_sink") and decided == {"parse": JUDGED}
    assert also_shown(finding) == ["own_sink", "shared_sink"]
    assert lines["src/sink.cpp"][6] == " \tshared_sink = sink;" and {1, 2, 4, 11} <= set(lines["src/sink.cpp"])


def test_a_variable_is_named_as_shown_whole_when_the_source_for_another_one_has_its_lines(tmp_path):
    source = SINK.replace("\tshared_sink = sink;", "\tshared_sink = sink;\n\town_sink = shared_sink;")
    functions = {**FUNCTIONS, "set_shared_sink": ("src/sink.cpp", 4, 8), "current_sink": ("src/sink.cpp", 10, 13)}
    model = Model(lambda *_: "yes")
    judge(tmp_path, store(tmp_path / "a.sqlite", HANDED_BACK, "current_sink", functions), model, "parse",
          files={**FILES, "src/sink.cpp": source})
    finding, lines = model.shown[0]
    assert also_shown(finding) == ["own_sink", "shared_sink"] and {1, 2, 6, 7, 12} <= set(lines["src/sink.cpp"])


@pytest.mark.parametrize("last", [7, 40], ids=["as in the source", "longer than the source"])
def test_a_function_that_ends_after_its_file_does_not_stop_the_judge(tmp_path, last):
    """The store can describe another version of a file, for example one with generated lines."""
    source = "\n".join([*SINK.splitlines()[:2], *SINK.splitlines()[8:], "", *SINK.splitlines()[3:7], ""])
    functions = {**FUNCTIONS, "current_sink": ("src/sink.cpp", 3, 6), "set_shared_sink": ("src/sink.cpp", 8, 11 - 7 + last)}
    edges = [*HANDED_BACK, ("main", "set_shared_sink", "direct_call", 3)]
    model = Model(lambda *_: "no")
    decided, _, _ = judge(tmp_path, store(tmp_path / "a.sqlite", edges, "current_sink", functions), model, "parse",
                          files={**FILES, "src/sink.cpp": source})
    finding, _ = model.shown[0]
    if last == 7:
        assert also_shown(finding) == ["own_sink", "shared_sink"] and decided == {"parse": ASIDE}
    else:       # What can't be shown whole is named, and then a no doesn't count.
        assert also_shown(finding) == ["own_sink"] and "shared_sink" in json.dumps(finding["used_but_not_shown"])
        assert decided == {"parse": KEPT}


def test_a_call_question_shows_the_function_that_gets_the_pointer_and_where_it_calls_it(tmp_path):
    model = Model(lambda *_: "yes")
    judge(tmp_path, store(tmp_path / "a.sqlite", THREAD_START, "listen"), model, "worker")
    finding, lines = model.shown[0]
    assert (finding["question"], finding["target"]["name"]) == ("call", "worker")
    assert also_shown(finding) == ["start_thread"]
    assert set(lines["src/thread.cpp"]) == {*range(1, 6), *range(7, 13)}        # also run_thread, which calls the pointer


def test_what_is_added_does_not_depend_on_how_a_windows_build_spells_the_path(tmp_path):
    shown = []
    for number, spelled in enumerate((str, lambda path: path.replace("src/", "SRC/").replace(".cpp", ".CPP"))):
        model = Model(lambda *_: "yes")
        place = tmp_path / str(number)
        place.mkdir()
        judge(place, store(place / "a.sqlite", THREAD_START, "listen", spelled=spelled), model, "worker",
              sources=FolderSources(folder(tmp_path, FILES)))
        shown.append((also_shown(model.shown[0][0]), model.shown[0][1]))
    assert shown[0] == shown[1] and shown[0][0] == ["start_thread"]


# -- a cannot_tell that names what is missing ----------------------------------------------------------
def missing(name, then):
    """Can't tell until the name is among what was added."""
    return lambda finding, _lines, _count: then if name in also_shown(finding) else ("cannot_tell", f"Where `{name}` is set isn't shown.")


def item_question(then):
    return lambda finding, *_: "no" if finding["question"] == "hand_back" else then(finding, *_)


def test_a_question_is_asked_again_with_what_the_answer_says_is_missing(tmp_path):
    place = store(tmp_path / "a.sqlite", HANDED_BACK, "current_sink")
    model = Model(item_question(missing("max_size", "yes")))
    decided, _, summary = judge(tmp_path, place, model, "parse", files=LIMITED)
    asked = [lines for finding, lines in model.shown if finding["question"] == "item"]
    assert decided == {"parse": JUDGED} and len(asked) == 2 and summary["asked_again_with_more"] == 1
    assert "src/limit.cpp" not in asked[0] and asked[1]["src/limit.cpp"][1] == " int max_size = 4;"
    assert "docs/packet.md" not in asked[1]
    record = records(tmp_path)["item"]
    assert record["looked_up"] == ["max_size"] and [look["answer"] for look in record["looks"]] == ["cannot_tell", "yes"]

    decided, rows, summary = judge(tmp_path, place, Model(item_question(missing("max_size", "no"))), "parse", files=LIMITED)
    assert decided == {"parse": ASIDE} and summary["second_looks"] == 2           # still two separate noes, both with citations
    proof = next(one for one in rows["parse"]["ruled_out_by"] if one["kind"] == "item")
    assert [answer["answer"] for answer in proof["answers"]] == ["no", "no"] and all(answer["evidence"] for answer in proof["answers"])


def test_a_question_that_must_be_whole_is_not_asked_again_with_the_lines_of_a_member(tmp_path):
    """Code can also set it with the whole object, so no answer would be whole."""
    model = Model(item_question(missing("m_Size", "no")))
    decided, _, summary = judge(tmp_path, store(tmp_path / "a.sqlite", HANDED_BACK, "current_sink"), model, "parse")
    assert decided == {"parse": KEPT} and summary["asked_again_with_more"] == 0
    assert records(tmp_path)["item"]["not_shown"].keys() == {"m_Size"}


def test_there_is_no_second_question_without_new_source(tmp_path):
    place = store(tmp_path / "a.sqlite", HANDED_BACK, "current_sink")
    for reason, not_shown in ((NOTHING_NAMED, None), ("`packet` and `parse()` aren't clear.", None),
                              ("The body of `ExternalRead()` is missing.", {"ExternalRead": "not named in the source"})):
        model = Model(item_question(lambda *_, reason=reason: ("cannot_tell", reason)))
        decided, _, summary = judge(tmp_path, place, model, "parse")
        assert decided == {"parse": KEPT} and summary["asked_again_with_more"] == 0, reason
        assert sum(finding["question"] == "item" for finding, _ in model.shown) == 1
        assert ("not_shown" in records(tmp_path)["item"]) == (not_shown is not None)
        if not_shown:
            assert list(records(tmp_path)["item"]["not_shown"]) == list(not_shown)


def test_it_ends_when_the_answers_name_nothing_new(tmp_path):
    model = Model(item_question(lambda *_: ("cannot_tell", "Where `max_size` is set isn't shown.")))
    decided, _, summary = judge(tmp_path, store(tmp_path / "a.sqlite", HANDED_BACK, "current_sink"), model, "parse", files=LIMITED)
    assert decided == {"parse": KEPT} and summary["asked_again_with_more"] == 1


class Unsure(FolderSources):
    """Can't say whether it saw every file with the name."""

    def naming(self, word):
        return super().naming(word)[0], word not in ("m_Size", "max_size")


def test_an_incomplete_search_never_leads_to_a_no(tmp_path):
    source = folder(tmp_path, LIMITED)
    place = store(tmp_path / "a.sqlite", HANDED_BACK, "current_sink")
    model = Model(item_question(missing("max_size", "no")))
    decided, _, _ = judge(tmp_path, place, model, "parse", sources=Unsure(source))
    assert decided == {"parse": KEPT} and records(tmp_path)["item"]["not_shown"].keys() == {"max_size"}

    # The step can still turn out to be possible, so it is asked again with what there is. A no then doesn't count.
    for then, state in (("no", KEPT), ("yes", JUDGED)):
        def rule(finding, *_, then=then):
            if finding["question"] == "hand_back":
                return then if "fill" in also_shown(finding) else ("cannot_tell", "`m_Size` and `fill()` aren't shown.")
            return "cannot_tell", NOTHING_NAMED
        functions = [*HANDED_BACK, ("main", "fill", "direct_call", 4)]
        place = store(tmp_path / f"{then}.sqlite", functions, "current_sink")
        decided, _, _ = judge(tmp_path, place, Model(rule), "parse", sources=Unsure(source))
        assert decided == {"parse": state}
        record = records(tmp_path)["hand_back"]
        assert record["status"] == ("evidence_shortened" if then == "no" else None)
        assert "fill" in record["looked_up"] and "m_Size" in record["not_shown"]


def test_a_restart_makes_the_same_requests(tmp_path):
    source = FolderSources(folder(tmp_path, LIMITED))
    place = store(tmp_path / "a.sqlite", [*HANDED_BACK, *THREAD_START], "current_sink")
    first, second = (Model(item_question(missing("max_size", "no"))) for _ in range(2))
    for model in (first, second):
        judge(tmp_path, place, model, "parse", "worker", sources=source)
    assert [request.task_input for request in first.requests] == [request.task_input for request in second.requests]
    assert [request.cell_id for request in first.requests] == [request.cell_id for request in second.requests]


# -- a source that is too long for one request ---------------------------------------------------------
LONG = 9_000


def long_source(length=LONG):
    lines = ["int parse(CPacket *packet)", "{", *(f"\tstep({number}, packet->m_Data, packet->m_Size);" for number in range(3, length)), "}"]
    return {**FILES, "src/parse.cpp": "\n".join(lines) + "\n"}, {**FUNCTIONS, "parse": ("src/parse.cpp", 1, length)}


def ask_long(tmp_path, answer, *, length=LONG, room=64_000, **options):
    """``answer(part, parts shown before)`` for the question about the long function; the hand-back is ruled out."""
    files, functions = long_source(length)
    model = Model(item_question(lambda finding, lines, _count: answer(finding, lines)))
    decided, rows, summary = judge(tmp_path, store(tmp_path / "a.sqlite", HANDED_BACK, "current_sink", functions), model, "parse",
                                   files=files, room=room, **options)
    return model, decided["parse"], rows["parse"], summary


def test_a_function_of_many_lines_is_shown_whole_if_it_fits(tmp_path):
    model, state, _, summary = ask_long(tmp_path, lambda *_: "no", length=1_500)
    assert state == ASIDE and summary["questions_in_parts"] == 0
    assert set(model.shown[-1][1]["src/parse.cpp"]) == set(range(1, 1_501))


def test_noes_count_for_a_function_in_parts_only_if_they_cover_all_of_it(tmp_path):
    model, state, row, summary = ask_long(tmp_path, lambda *_: "no")
    shown = [(finding, lines) for finding, lines in model.shown if finding["question"] == "item"]
    parts = {finding["lead_id"] for finding, _ in shown}
    assert state == ASIDE and summary["questions_in_parts"] == 1 and len(parts) >= 3
    assert set().union(*(lines.get("src/parse.cpp", {}) for _, lines in shown)) == set(range(1, LONG + 1))
    assert all(1 in lines["src/parse.cpp"] for _, lines in shown)                       # every part shows how it begins
    assert any("src/main.cpp" in lines for _, lines in shown)                           # and one the caller
    assert all(finding["only_about"]["note"] for finding, _ in shown)
    proof = [one for one in row["ruled_out_by"] if one["kind"] == "item"]
    assert {one["part"] for one in proof} == parts
    assert all([answer["answer"] for answer in one["answers"]] == ["no", "no"] for one in proof)


@pytest.mark.parametrize(("other", "state"), [("cannot_tell", KEPT), ("yes", JUDGED)])
def test_one_part_that_is_no_no_decides(tmp_path, other, state):
    def answer(_finding, lines):
        return (other, NOTHING_NAMED) if LONG in lines["src/parse.cpp"] else "no"

    model, found, row, _ = ask_long(tmp_path, answer)
    assert found == state and "ruled_out_by" not in row
    record = records(tmp_path)["item"]
    assert (record["effect"], record["status"]) == (("yes", None) if other == "yes" else ("none", "cannot_tell"))


def test_the_other_parts_are_not_asked_about_once_one_settles_it(tmp_path):
    model, state, _, _ = ask_long(tmp_path, lambda *_: "yes")
    assert state == JUDGED and sum(finding["question"] == "item" for finding, _ in model.shown) == 1
    assert {part["status"] for part in records(tmp_path)["item"]["parts"]} == {None, "not_asked"}


def test_a_caller_that_no_part_can_show_leaves_it_unasked(tmp_path):
    lines = MAIN.splitlines()
    files = {**FILES, "src/main.cpp": "\n".join([*lines[:4], *(f"\tstep({number}, 1, 2, 3, 4);" for number in range(LONG)), "}"])}
    functions = {**FUNCTIONS, "main": ("src/main.cpp", 1, 5 + LONG)}
    model = Model(item_question(lambda *_: "no"))
    decided, rows, _ = judge(tmp_path, store(tmp_path / "a.sqlite", HANDED_BACK, "current_sink", functions), model, "parse", files=files)
    assert decided == {"parse": KEPT} and {one["status"] for one in rows["parse"]["open"]} == {"evidence_shortened"}
    assert all(finding["question"] != "item" for finding, _ in model.shown)


def test_a_no_about_a_call_in_a_caller_that_is_too_long_does_not_count(tmp_path):
    lines = SERVER.splitlines()
    long = [*lines[:8], *(f"\tstep({number}, 1, 2, 3, 4);" for number in range(LONG)), *lines[8:]]
    functions = {**FUNCTIONS, "listen": ("src/server.cpp", 6, 10 + LONG)}
    edges = [(source, target, kind, line + LONG if source == "listen" else line) for source, target, kind, line in THREAD_START]
    for answer, state in (("no", KEPT), ("yes", JUDGED)):
        model = Model(lambda *_, answer=answer: answer)
        place = store(tmp_path / f"{answer}.sqlite", edges, "listen", functions)
        decided, _, _ = judge(tmp_path, place, model, "worker", files={**FILES, "src/server.cpp": "\n".join(long) + "\n"})
        assert decided == {"worker": state}
        assert 9 + LONG in model.shown[0][1]["src/server.cpp"]                         # the lines around the call


def test_the_estimate_counts_every_part(tmp_path):
    lines = SINK.splitlines()
    long = [*lines[:10], *(f"\tstep({number}, 1, 2, 3, 4);" for number in range(LONG)), *lines[10:]]
    place = store(tmp_path / "a.sqlite", HANDED_BACK, "current_sink", {**FUNCTIONS, "current_sink": ("src/sink.cpp", 9, 12 + LONG)})
    _, _, summary = judge(tmp_path, place, None, "parse", files={**FILES, "src/sink.cpp": "\n".join(long) + "\n"}, estimate_only=True)
    estimate = summary["estimate"]
    assert estimate["level_1_questions"]["hand_back"] == 1 == estimate["level_1_questions_in_parts"]
    assert estimate["level_1_requests"] > 1 and estimate["level_1_calls"] > 1


def test_builds_that_share_the_source_share_the_parts(tmp_path):
    files, functions = long_source()
    stores = [store(tmp_path / f"{build}.sqlite", HANDED_BACK, "current_sink", functions, build=build) for build in ("client", "server")]
    model = Model(lambda *_: "no")
    decided, _, _ = judge(tmp_path, stores, model, "parse", files=files)
    assert decided == {"parse": ASIDE} and set(model.count.values()) == {2}


# -- names ---------------------------------------------------------------------------------------------
def test_the_names_in_an_answer():
    assert words("CStore::Open() isn't shown, nor who fills m_Paths or pInfo->m_Address, and `size` is unclear.") == [
        "CStore::Open", "m_Paths", "m_Address", "size"]
    assert words("Nothing in the source shows that untrusted input gets there.") == []


def test_a_parameter_or_local_variable_is_not_looked_up():
    lines = ["bool read(const CPacket *packet, int size = 4)", "{", "\tstd::vector<int> rows;", "\tfor(int row = 0; row < size; row++)",
             "\t\ttotal = rows[row];", "\treturn found;"]
    assert [name for name in ("packet", "size", "rows", "row", "total", "found") if is_local(name, lines)] == ["packet", "size", "rows", "row"]


def test_a_name_that_defines_a_type_or_macro_is_shown_as_that(tmp_path):
    files = {"a.h": "#define LIMIT(x) \\\n\tcheck(x)\n\nstruct CItem\n{\n\tint size;\n};\n", "b.cpp": "CItem item;\nint n = LIMIT(4);\n"}
    places = Places(FolderSources(folder(tmp_path, files)), lambda *_: None, 64_000)
    assert places.of("LIMIT") == ((Place("a.h", 1, 2),), True, True, {MACRO})
    assert places.of("CItem").places == (Place("a.h", 3, 7),)
    assert places.of("size").places == (Place("a.h", 2, 7),) and not places.of("size").definition


def test_a_name_in_more_places_than_a_request_holds_is_not_shown_in_part(tmp_path):
    files = {"a.cpp": "use(m_Everywhere);\n" * 40}
    places = Places(FolderSources(folder(tmp_path, files)), lambda *_: None, 8 * 20)
    assert places.of("m_Everywhere") == ((), False, False, frozenset())
