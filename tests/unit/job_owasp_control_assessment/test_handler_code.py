"""Which questions the body of a declared handler raises, and where a detected problem is only logged."""
from __future__ import annotations

import time

import pytest

from appsec_review.owasp_workbench import c_subjects, handler_code as h


def raised(body: str, *, name: str = "ChangeMsg::Execute", in_sequence: bool = False, asked=()) -> dict[str, list[int]]:
    text = f"void {name}(const Link& link) const {{\n{body}}}\n"
    found = h.questions(c_subjects.blank_excerpt(text), name, message_class=True, in_sequence=in_sequence, asked=asked)
    return {control: [text.count("\n", 0, offset) + 1 for offset in offsets] for control, offsets in found.items()}


def logged(body: str) -> list[int]:
    text = f"void Shop::Run(Item* item) {{\n{body}}}\n"
    return [text.count("\n", 0, offset) + 1 for offset in h.rule_breaks(text, c_subjects.blank_excerpt(text))]


@pytest.mark.parametrize("body, control, lines", [
    ("  AddCoins(link, coinAmount);\n", h.AMOUNT, [2]),
    ("  MoveItems(boxId, targetId);\n", h.RELATED, [2, 2]),
    ("  if (user->ItemLimit() > 3) {\n    AddItem(boxId);\n  }\n", h.LIMIT, [2]),
    ("  RemoveCoins(user);\n  GiveItem(user);\n", h.TRANSACTION, [2, 3]),
    ("  ClaimReward(user);\n  SetState(user);\n", h.ONCE, [2]),
    ("  box->owner = ownerName;\n  box->label = labelText;\n", h.FIELDS, [2, 3]),
    ("  StartJob(link);\n", h.OPERATION, [2]),
    ("  RemoveBox(boxId);\n", h.OBJECT, [2]),
])
def test_each_question_names_the_lines_that_raise_it(body, control, lines) -> None:
    assert raised(body).get(control) == lines


def test_the_order_question_is_for_the_messages_of_a_sequence() -> None:
    body = "  StopTrade(link);\n"
    assert h.ORDER not in raised(body) and raised(body, in_sequence=True)[h.ORDER] == [2]


def test_an_access_question_that_is_asked_already_is_not_asked_again() -> None:
    assert not {h.OBJECT, h.OPERATION}.intersection(raised("  RemoveBox(boxId);\n", asked=(h.OBJECT,)))


@pytest.mark.parametrize("body", ["", "  LOG_INFO(\"got it\");\n", "  UNUSED(link);\n"], ids=["empty", "log", "unused"])
def test_a_handler_that_does_nothing_raises_no_question(body) -> None:
    assert raised(body, in_sequence=True) == {}


@pytest.mark.parametrize("body, lines", [
    ("  if (item->count < 0) {\n    LOG_ERROR(\"invalid count\");\n  }\n  Store(item);\n", [2]),
    ("  if (item->count < 0)\n    LogWarning(\"invalid count\");\n  Store(item);\n", [2]),
    ("  if (item->ok) {\n    Prepare(item);\n  } else {\n    LOG_ERROR(\"bad item\");\n  }\n  Store(item);\n", [4]),
    ("  for (;;) {\n    if (!item->ok) {\n      LOG_ERROR(\"bad item\");\n    }\n    Store(item);\n  }\n", [3]),
    ("  if (item->count < 0) {\n    LOG(ERROR) << \"count \" << item->count;\n  }\n  Store(item);\n", [2]),
    ("  if (item->count < 0)\n    std::cerr << \"count\";\n  Store(item);\n", [2]),
    ("  if (item->count < 0) {\n    syslog(LOG_ERR, \"count %d\", item->count);\n  }\n  Store(item);\n", [2]),
    ("  if (item->count < 0) {\n    fprintf(stderr, \"count\");\n  }\n  Store(item);\n", [2]),
    ("  if (item->count < 0) {\n    LOG_ERROR(\"count\");\n  }\n  RETURN_IF_ERROR(Store(item));\n", [2]),
], ids=["block", "single", "else", "loop", "stream", "cerr", "syslog", "stderr", "conditional-return"])
def test_a_problem_that_is_only_logged_is_found(body, lines) -> None:
    assert logged(body) == lines


@pytest.mark.parametrize("body", [
    "  if (item->count < 0) {\n    LOG_ERROR(\"invalid count\");\n    return;\n  }\n  Store(item);\n",
    "  if (item->count < 0) {\n    LOG_ERROR(\"invalid count\");\n    item->count = 0;\n  }\n  Store(item);\n",
    "  if (item->count < 0) {\n    LOG_ERROR(\"invalid count\");\n  }\n",
    "  if (item->count < 0) {\n    LOG_ERROR(\"invalid count\");\n  }\n  return;\n",
    "  if (item->count < 0) {\n    LOG_ERROR(\"invalid count\");\n  } else {\n    Store(item);\n  }\n",
    # What runs only in the other branches does not go on after this one.
    "  if (a) {\n    if (!item->ok) {\n      LOG_ERROR(\"bad item\");\n    }\n  } else if (b) {\n    Store(item);\n  }\n",
    "  if (item->count > 9) {\n    LOG_DEBUG(\"not small\");\n  }\n  Store(item);\n",
    "  if (item->count > 9) {\n    LOG_INFO(\"many items\");\n  }\n  Store(item);\n",
    "  if (item->count > 9) {\n    LOG(INFO) << \"many items\";\n  }\n  Store(item);\n",
    "  if (item->count > 9) {\n    fprintf(out, \"wrong\");\n  }\n  Store(item);\n",
    "  if (item->count < 0) {\n    fprintf(stderr, \"count\");\n  }\n  fprintf(stderr, \"done\");\n",
    # These may end the function or the program.
    "  if (item->count < 0) {\n    LOG_FATAL(\"invalid count\");\n  }\n  Store(item);\n",
    "  if (item->count < 0) {\n    LOG(FATAL) << \"invalid count\";\n  }\n  Store(item);\n",
    "  if (item->count < 0) {\n    LOG_ERROR_AND_RETURN(\"invalid count\");\n  }\n  Store(item);\n",
], ids=["returns", "corrects", "last", "leaves", "else-goes-on", "other-branch", "debug", "remark", "stream-remark",
        "file", "only-logs-on", "fatal", "stream-fatal", "and-return"])
def test_a_problem_that_is_dealt_with_or_a_remark_is_not(body) -> None:
    assert logged(body) == []


def test_queued_work_is_followed_by_the_values_that_name_it() -> None:
    sender = "void StopMsg::Execute(const Link& link) const {\n  if (state == Mode::kIdle) return;\n" \
             "  worker.Enqueue(Command::kStop, link);\n}\n"
    assert h.queued_values(c_subjects.blank_excerpt(sender)) == {"Command::kStop"}
    assert h.queued_values(sender.replace("Enqueue", "Compare")) == frozenset()
    keys = {"Command::kStop"}
    for text, expected in (("switch (next.kind) { case Command::kStop: Stop(); }", keys),
                           ("if (next.type == Command::kStop) Stop();", keys),
                           ("if (colour == Command::kStop) Stop();", set())):
        assert h.handled_values(text, keys, str) == expected


@pytest.mark.parametrize("piece", ["if (a) { LOG_ERROR(x); } ", "if (a) { ", "SetItem(itemId, ", "if (a) LOG(ERROR) << b "],
                         ids=["branches", "nested", "calls", "unended"])
def test_a_body_of_many_pieces_is_read_once_and_not_once_per_piece(piece) -> None:
    body = f"  {piece * 6000}\n"
    started = time.process_time()
    logged(body), raised(body)
    assert time.process_time() - started < 5
