"""The handlers of remote messages come from what the program declares, whatever their code looks like."""
from __future__ import annotations

import time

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


LIST = "MSG_TO_SERVER(BuyMsg)\nMSG_TO_SERVER(SellMsg)\nMSG_TO_SERVER(MoveMsg)\nMSG_TO_SERVER(bets, ConfirmMsg)\n"
KNOWN = methods("BuyMsg", "SellMsg", "MoveMsg")
BASE = "class BetMsg : public Msg {\npublic:\n  void Execute(const Link& link) const;\n};\n"


@pytest.mark.parametrize("declared, files, handler, why", [
    ("class ConfirmMsg final : public BetMsg {\n  bool Check() const;\n};\n", BASE + methods("BetMsg"), "BetMsg::Execute", None),
    ("class ConfirmMsg : public Middle<int, Link> {\n};\ntemplate <class A, class B> struct Middle : BetMsg {\n};\n",
     BASE + methods("BetMsg"), "BetMsg::Execute", None),
    # Two classes of that name, two bases with a handler, a handler that is named and not found, and one a macro writes.
    ("class ConfirmMsg : public BetMsg {\n};\nclass ConfirmMsg : public Other {\n};\n", BASE + methods("BetMsg"), None,
     "may be inherited from BetMsg, Other"),
    ("class ConfirmMsg : public BetMsg, private Other {\n};\nclass Other {\n};\n", BASE + methods("BetMsg", "Other"), None,
     "may be inherited from BetMsg, Other"),
    ("class ConfirmMsg : public BetMsg {\n  void Execute(const Link& link) const;\n};\n", BASE + methods("BetMsg"), None,
     "may be inherited from BetMsg"),
    ("class ConfirmMsg : public BetMsg {\n};\nIMPLEMENT_TRAP_EXECUTE(ConfirmMsg)\n", BASE + methods("BetMsg"), None,
     "the macro IMPLEMENT_TRAP_EXECUTE seems to write its handler at bets.cpp:3"),
    ("class ConfirmMsg : public BetMsg {\n};\n", "class BetMsg : public ConfirmMsg {\n};\n", None, "may be inherited from BetMsg"),
    ("class ConfirmMsg : public BetMsg {\n};\n", "", None, "may be inherited from BetMsg"),
    ("class ConfirmMsg {\n};\n", "", None, None),
], ids=["base", "through-a-template", "two-classes", "two-handlers", "declares-its-own", "macro", "cycle", "unknown-base", "none"])
def test_a_message_without_a_handler_has_the_one_of_its_base_class_if_only_one_fits(declared, files, handler, why) -> None:
    lists, handlers = read({"list.inl": LIST, "known.cpp": KNOWN, "bets.cpp": "namespace bets { " + declared + "}\n",
                             "base.cpp": "namespace bets { " + files + "}\n"})
    inherited = [item for item in handlers if "ConfirmMsg" in item.messages]
    assert [item.definition.name for item in inherited] == ([handler] if handler else [])
    assert [item[0] for item in lists.undefined] == ([] if handler else ["ConfirmMsg"])
    assert why in lists.instead["ConfirmMsg"] if why else lists.instead == {}


BUY = "void Bank::handle_buy(int id) {\n  Apply(id);\n}\n"


def in_space(space: str, text: str) -> str:
    return f"namespace {space} {{\n{text}}}\n"


ASK = "class ConfirmMsg : public BetMsg {\n};\n"
BETS = BASE + methods("BetMsg")
OPEN = "it has no handler of its own in the reviewed source; it may be inherited from "


@pytest.mark.parametrize("files, base", [
    ({"a.cpp": in_space("bets", ASK), "b.cpp": in_space("bets", BETS), "c.cpp": in_space("club", BASE)}, "b.cpp"),
    ({"a.cpp": in_space("club", ASK), "b.cpp": in_space("bets", BETS), "c.cpp": in_space("club", BETS)}, "c.cpp"),
    ({"a.cpp": in_space("bets::live", ASK), "b.cpp": in_space("bets", BETS), "c.cpp": BETS}, "b.cpp"),
    ({"a.cpp": in_space("bets", in_space("live", ASK)), "b.cpp": in_space("bets", BETS),
      "c.cpp": in_space("bets::live", BETS)}, "c.cpp"),
    ({"a.cpp": ASK, "b.cpp": BETS, "c.cpp": in_space("bets", BETS)}, "b.cpp"),
    ({"a.cpp": in_space("bets", ASK.replace("BetMsg", "::BetMsg")), "b.cpp": BETS, "c.cpp": in_space("bets", BETS)}, "b.cpp"),
    ({"a.cpp": ASK.replace("BetMsg", "bets::BetMsg"), "b.cpp": in_space("bets", BASE) + methods("BetMsg", scope="bets::"),
      "c.cpp": BETS}, "b.cpp"),
    ({"a.cpp": "using namespace bets;\n" + ASK, "b.cpp": in_space("bets", BETS), "c.cpp": in_space("club", BETS)}, "b.cpp"),
    ({"a.cpp": "using bets::BetMsg;\n" + ASK, "b.cpp": in_space("bets", BETS), "c.cpp": in_space("club", BETS)}, "b.cpp"),
    ({"a.cpp": "namespace b = bets;\nusing Base = b::BetMsg;\n" + ASK.replace("BetMsg", "Base"),
      "b.cpp": in_space("bets", BETS), "c.cpp": in_space("club", BETS)}, "b.cpp"),
    ({"a.cpp": ASK, "all.h": "using namespace bets;\n", "b.cpp": in_space("bets", BETS)}, "b.cpp"),
    ({"a.cpp": in_space("", BETS) + ASK, "c.cpp": in_space("", BETS)}, "a.cpp"),
    ({"a.cpp": in_space("bets", "NET_IMPLEMENT_NAMESPACED(bets, ConfirmMsg);\nLIVE_NAMESPACE::Kind kind;\n" + ASK),
      "b.cpp": in_space("bets", BETS)}, "b.cpp"),
], ids=["own-namespace", "other-namespace", "outwards", "innermost", "global", "from-global", "qualified", "using-namespace",
        "using-name", "aliases", "using-in-a-header", "unnamed", "macros-of-names"])
def test_a_base_class_is_the_one_that_its_name_means_where_it_is_written(files, base) -> None:
    lists, handlers = read({"list.inl": LIST.replace("bets, ", ""), "known.cpp": KNOWN, **files})
    paths = ["list.inl", "known.cpp", *files]
    assert [paths[item.definition.file] for item in handlers if "ConfirmMsg" in item.messages] == [base]
    assert lists.undefined == [] and lists.instead == {}


SHOP = {"b.cpp": in_space("bets", BETS), "c.cpp": in_space("club", BASE)}


@pytest.mark.parametrize("files", [
    {"a.cpp": in_space("shop", ASK), **SHOP},
    {"a.cpp": in_space("shop", ASK), "b.cpp": in_space("bets", BETS)},
    {"a.cpp": in_space("club", ASK), **SHOP},
    {"a.cpp": "using namespace bets;\nusing namespace club;\n" + ASK, **SHOP},
    {"a.cpp": in_space("shop", ASK), "all.h": "using namespace bets;\n", **SHOP},
    {"a.cpp": in_space("shop", ASK), "all.cpp": "using namespace bets;\n", "b.cpp": in_space("bets", BETS)},
    {"a.cpp": in_space("shop", ASK), "all.h": in_space("shop", "using namespace live;\nnamespace live {\n" + BASE + "}\n"),
     "b.cpp": BETS},
    {"a.cpp": "using BetMsg = Pick<int>;\n" + ASK, **SHOP},
    {"a.cpp": in_space("shop", "class BetMsg;\n" + ASK), "b.cpp": BETS},
    {"a.cpp": "template <class BetMsg> " + ASK, "b.cpp": BETS},
    {"a.cpp": "template <class BetMsg> struct Outer {\n" + ASK + "};\n", "b.cpp": BETS},
    {"a.cpp": "struct Outer : Parent {\n" + ASK + "};\n", "p.h": "struct Parent {\n" + BASE + "};\n", "b.cpp": BETS},
    {"a.cpp": "SHOP_NAMESPACE_BEGIN\n" + ASK + "SHOP_NAMESPACE_END\n", "b.cpp": BETS},
    {"a.cpp": in_space("bets", ASK), "b.cpp": "#if A\nnamespace bets {\n#else\nnamespace club {\n#endif\n" + BETS + "}\n"},
    {"a.cpp": ASK, "b.cpp": BASE + in_space("bets", BETS)},
    {"a.cpp": in_space("bets", ASK) + in_space("club", ASK), "b.cpp": in_space("bets", BETS)},
], ids=["two-others", "one-other", "no-body-here", "two-usings", "using-in-a-header", "using-in-another-source",
        "namespace-of-a-header", "alias", "forward", "parameter", "outer-parameter", "from-the-base-of-the-outer", "macro",
        "two-readings", "function-of-the-other", "two-messages"])
def test_a_base_class_that_may_be_another_one_gives_no_handler(files) -> None:
    lists, handlers = read({"list.inl": LIST.replace("bets, ", ""), "known.cpp": KNOWN, **files})
    assert not [item for item in handlers if "ConfirmMsg" in item.messages]
    assert [item[0] for item in lists.undefined] == ["ConfirmMsg"] and OPEN in lists.instead["ConfirmMsg"]


@pytest.mark.parametrize("text, message", [
    (BUY + "static const Entry kTable[] = {\n  {OP_BUY, &Bank::handle_buy},\n};\n", "OP_BUY"),
    (BUY + "void Bank::Setup() {\n  handlers[OP_BUY] = &Bank::handle_buy;\n}\n", "OP_BUY"),
    (BUY + "void Bank::Run(int op) {\n  switch (op) {\n  case CMSG_BUY: handle_buy(id); break;\n  }\n}\n", "CMSG_BUY"),
    ("grpc::Status Bank::Buy(grpc::ServerContext* context, const BuyRequest* request, BuyReply* reply) {\n  Apply(request);\n"
     "  return grpc::Status::OK;\n}\n", "Buy"),
], ids=["table", "array", "switch", "remote-call"])
def test_other_forms_that_name_a_message_and_its_handler_are_recognised(text, message) -> None:
    lists, handlers = read({"bank.cpp": text.replace("(int id)", "(Session& session, int id)")})
    assert [item.messages for item in handlers] == [[message]] and lists.unsure == []


def test_what_an_interpreter_or_a_client_does_is_no_remote_handler() -> None:
    lists, handlers = read({
        "vm.cpp": "void Vm::Run(int op) {\n  switch (op) {\n  case OP_ADD: a += b; break;\n  case OP_SUB: a -= b; break;\n"
                  "  case OP_MUL: a *= b; break;\n  }\n}\nstatic const Key kKeys[] = { {KEY_A, &Vm::Run} };\n",
        "names.cpp": 'const char* Name(int op) {\n  switch (op) {\n  case CMSG_BUY: return "buy";\n  case CMSG_SELL: return "sell";\n'
                     '  case CMSG_MOVE: return "move";\n  }\n}\n',
        "client.cpp": "void Client::on_sold(Session& session) {\n  Apply(session);\n}\n"
                      "void Client::Setup() {\n  handlers[SMSG_SOLD] = &Client::on_sold;\n}\n"})
    assert handlers == [] and lists.unsure == []


@pytest.mark.parametrize("files, expected", [
    ({"a.cpp": "static const Entry kTable[] = {\n  {OP_BUY, &Bank::buy},\n};\n"}, [("OP_BUY", 2)]),
    ({"a.cpp": "void Setup() {\n  router.register_handler(OP_BUY, [](Session& session) { Apply(session); });\n}\n"}, [("OP_BUY", 2)]),
    ({"a.cpp": "void Setup() {\n  handlers[CMSG_BUY] = [this](auto& data) { Apply(data); };\n}\n"}, [("CMSG_BUY", 2)]),
    ({"a.cpp": "void Run(int op) {\n  switch (op) {\n  case CMSG_BUY: buy(data); break;\n  case CMSG_SELL: { n = 1; break; }\n"
               "  case CMSG_MOVE:\n    move(data);\n  }\n}\n"}, [("CMSG_BUY", 3), ("CMSG_SELL", 4), ("CMSG_MOVE", 5)]),
    ({"a.cpp": "DECLARE_PACKET(Buy)\nDECLARE_PACKET(Sell)\nDECLARE_PACKET(Move)\n"}, [("Buy", 1), ("Sell", 2), ("Move", 3)]),
    ({"a.inl": "DECLARE_PACKET(Buy)\nDECLARE_PACKET(Sell)\nDECLARE_PACKET(Move)\n", "b.cpp": methods("Buy")},
     [("Buy", 1), ("Sell", 2), ("Move", 3)]),
], ids=["unknown-function", "lambda", "stored-lambda", "switch", "list", "list-with-one-handler"])
def test_what_may_be_a_remote_handler_is_named(files, expected) -> None:
    lists, handlers = read(files)
    assert handlers == [] and sorted((item[3], item[2]) for item in lists.unsure) == sorted(
        (name.replace("OP_BUY", "Bank::buy") if "kTable" in files.get("a.cpp", "") else name, line) for name, line in expected)


def test_a_short_list_to_the_service_keeps_its_known_handlers() -> None:
    lists, handlers = read({"list.inl": "MSG_TO_SERVER(BuyMsg)\nMSG_TO_SERVER(SellMsg)\nMSG_TO_SERVER(LostMsg)\n",
                            "a.cpp": methods("BuyMsg", "SellMsg")})
    assert [item.messages for item in handlers] == [["BuyMsg"], ["SellMsg"]]
    assert [item[0] for item in lists.undefined] == ["LostMsg"] and lists.unsure == []


def test_a_class_that_names_its_message_again_is_no_second_unclear_list() -> None:
    files = {"list.inl": "MSG_TO_SERVER(BuyMsg)\nMSG_TO_SERVER(shop, SellMsg)\nMSG_TO_SERVER(MoveMsg)\n",
             "shop.h": "class BuyMsg : public Msg {\n  IMPLEMENT_MSG(BuyMsg)\n};\nclass SellMsg : public Msg {\n"
                       "  IMPLEMENT_MSG(shop, SellMsg)\n};\nclass StopMsg : public Msg {\n  IMPLEMENT_MSG(StopMsg)\n};\n"
                       "class SellMsg : public Msg {\n  IMPLEMENT_MSG(club, SellMsg)\n};\n",
             "a.cpp": methods("BuyMsg", "MoveMsg") + methods("SellMsg", scope="shop::")}
    lists, handlers = read(files)
    assert sorted(item.messages for item in handlers) == [["BuyMsg"], ["MoveMsg"], ["SellMsg"]]
    # What the list doesn't declare stays named, and so does the same name in another scope.
    assert [(item[3], item[2]) for item in lists.unsure] == [("StopMsg", 8), ("SellMsg", 11)]


@pytest.mark.parametrize("text", [
    "a" * 200_000, "{" * 60_000, "[" * 60_000, "f(" * 60_000, "a::" * 60_000, "{OP_A, " * 30_000, "case OP_A: " * 30_000,
    "[](int a) " * 20_000, "class A : B<" * 20_000, "&A::b, " * 30_000, "MSG_TO_SERVER(A)\n" * 20_000, "x[" + "a" * 200_000,
    "register" * 20_000, "case " + "a::" * 60_000, " " * 200_000, "&" + " " * 200_000, "subscribe(" * 20_000, "[]" * 60_000,
    "namespace " * 20_000, "namespace a {" * 20_000, "using a::b;" * 20_000, "using namespace " * 20_000, "typedef a " * 20_000,
    "class A {" * 20_000, "{class A {" * 20_000, "extern " * 30_000, "#\\\n" * 60_000, "A_" * 60_000,
    "namespace a { class A : B {}; }" * 6_000,
], ids=lambda text: f"{text[:12].strip()}-{len(text)}")
def test_odd_source_never_stalls_the_reading(text) -> None:
    began = time.process_time()
    lists = MessageLists()
    lists.read(0, "odd.cpp", text)
    lists.handlers(lambda item: "")
    assert time.process_time() - began < 4
