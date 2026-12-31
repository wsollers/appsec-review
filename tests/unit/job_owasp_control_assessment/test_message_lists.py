"""The handlers of remote messages come from what the program declares, whatever their code looks like."""
from __future__ import annotations

import pytest

from appsec_review.owasp_workbench import c_subjects
from appsec_review.owasp_workbench.message_lists import CLIENT, SERVICE, UNSAID, MessageLists, partners, side_of


def read(files: dict[str, str]) -> tuple[MessageLists, list]:
    lists, texts = MessageLists(), list(files.items())
    for number, (path, text) in enumerate(texts):
        lists.read(number, path, text)
        for item in c_subjects.scan(text).functions:
            if item.kind != "type":
                lists.define(number, item.name, item.first, item.last)

    def head(item) -> str:
        return "\n".join(texts[item.file][1].splitlines()[item.first - 1:item.last]).split("{", 1)[0]

    return lists, lists.handlers(head)


def names(files: dict[str, str]) -> list[str]:
    return [item.definition.name for item in read(files)[1]]


def methods(*classes: str, method: str = "Execute", scope: str = "") -> str:
    return "".join(f"void {scope}{name}::{method}(const Link& link) const {{\n  Apply(link, id);\n}}\n" for name in classes)


@pytest.mark.parametrize("macro, side", [
    ("MSG_TO_SERVER", SERVICE), ("MSG_TO_CLIENT", CLIENT), ("DECLARE_C2S", SERVICE), ("DECLARE_S2C", CLIENT),
    ("SERVER_RPC", SERVICE), ("PACKET_FROM_CLIENT", SERVICE), ("DECLARE_PACKET", UNSAID), ("DECLARE_WIDGET", None)])
def test_the_name_of_the_macro_says_where_a_message_goes(macro, side) -> None:
    assert side_of(macro) == side


def test_every_message_of_a_list_leads_to_its_handler() -> None:
    lists, handlers = read({
        "list.inl": "MSG_TO_SERVER(BuyMsg)\nMSG_TO_SERVER(shop, SellMsg) // comment\nMSG_TO_SERVER(LostMsg)\n"
                    "MSG_TO_SERVER(MoveMsg);\nMSG_TO_CLIENT(NoticeMsg)\n",
        "shop.cpp": methods("BuyMsg", "MoveMsg", "NoticeMsg", "UnlistedMsg") + methods("SellMsg", scope="shop::")})
    assert [(item.definition.name, item.messages, item.declared) for item in handlers] == [
        ("BuyMsg::Execute", ["BuyMsg"], [("list.inl", 1)]), ("MoveMsg::Execute", ["MoveMsg"], [("list.inl", 4)]),
        ("shop::SellMsg::Execute", ["SellMsg"], [("list.inl", 2)])]
    assert all(item.of_list for item in handlers)
    # What runs on the other side is counted, and a message without a handler is named.
    assert lists.to_client == 1 and lists.undefined == [("LostMsg", "list.inl", 3)]


def test_the_scope_in_a_list_chooses_between_classes_of_one_name() -> None:
    files = {"list.inl": "MSG_TO_SERVER(shop, BuyMsg)\nMSG_TO_SERVER(MoveMsg)\nMSG_TO_SERVER(StopMsg)\n",
             "a.cpp": methods("BuyMsg", scope="shop::") + methods("BuyMsg", scope="club::") + methods("MoveMsg", "StopMsg")}
    assert "club::BuyMsg::Execute" not in names(files) and "shop::BuyMsg::Execute" in names(files)


def test_members_that_a_constructor_fills_are_no_list() -> None:
    files = {"a.cpp": "NetMessage::NetMessage() :\n  mNetMessageId(BuyMsg),\n  mNetMessageKind(MoveMsg),\n"
                      "  mNetMessageSize(StopMsg)\n{\n}\n", "b.cpp": "int x;\n"}
    assert names(files) == []


@pytest.mark.parametrize("registration, handler, expected", [
    ("  registry.Register(3, &Shop::OnBuy);\n", "void Shop::OnBuy(ClientSession& session, int id) {\n  Apply(id);\n}\n", True),
    ("  RegisterPacketHandler(3, HandleBuy);\n", "static void HandleBuy(int id) {\n  Apply(id);\n}\n", True),
    ("  switch (kind) {\n  case PACKET_BUY: HandleBuy(data); break;\n  }\n", "static void HandleBuy(int id) {\n  Apply(id);\n}\n",
     True),
    # A program registers handlers of its own events as well: nothing here says that somebody else sent this one.
    ("  registry.Register(3, &Shop::OnBuy);\n", "void Shop::OnBuy(Window& window, int id) {\n  Apply(id);\n}\n", False),
    ("  // registry.Register(3, &Shop::OnBuy);\n", "void Shop::OnBuy(ClientSession& session, int id) {\n  Apply(id);\n}\n",
     False),
], ids=["method", "function", "switch", "own-event", "commented-out"])
def test_a_registered_function_counts_if_something_says_that_the_message_is_remote(registration, handler, expected) -> None:
    text = handler + "void Shop::Setup() {\n" + registration + "}\n"
    assert len(names({"shop.cpp": text})) == expected


def test_messages_of_one_subject_are_partners() -> None:
    found = partners(["BeginTradeRequest", "EndTradeRequest", "ConfirmOrder", "MoveBox", "CreateNote"])
    assert found == {"BeginTradeRequest": ["EndTradeRequest"], "EndTradeRequest": ["BeginTradeRequest"], "ConfirmOrder": []}
