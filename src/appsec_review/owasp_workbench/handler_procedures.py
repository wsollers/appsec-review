"""Reviewed proof procedures for the handlers of the messages a program declares.

A handler comes from the program's own message list or from a registration (``message_lists``), so nothing here depends
on how the handler is written. Each procedure sits under a control whose text covers its question. The catalogue
binding is the one of ``c_procedures``. These procedures are asked in a question set of their own
(``obligations.set_procedures``), beside the C/C++ procedure of the same control where there is one.
"""
from __future__ import annotations

from typing import Any, Mapping

from .c_procedures import _procedure


REMOTE_MESSAGE = "c_remote_message/1"
RULE_BREAK = "c_rule_break/1"
QUESTION_LABELS = {REMOTE_MESSAGE: "remote message", RULE_BREAK: "rule break"}

_PREREQUISITES = (
    "Treat every value of the message as chosen by the sender, who may use a changed client, send any value the type can "
    "hold, and send any message at any time, in any order and as often as wanted.",
    "Resolve what runs between the arrival of the message and this function, such as a validation method of the message "
    "class, and what it guarantees about each value and about the sender's state.",
    "Follow the values into the functions that this function calls or queues work for, up to the place where they take "
    "effect. The deciding check, or the missing one, is often there.",
)
_LIMITS = (
    "The function is asked about because the program declares or registers it as the handler of a message that another "
    "machine sends. That says nothing about whether its checks are missing.",
    "The questions name what to look at first. Another way in which the sender can break the named control here counts "
    "as well.",
)
_BOTH_CITED = (
    "The line where the value or message comes in, the line where it takes effect and the place where the check "
    "belongs are cited. If a called function decides it, that function is shown.",
)
_OPEN = ("A called or queued function that could hold the deciding check and is not shown leaves the question open; name it.",)


HANDLER_PROCEDURE_FIELDS: tuple[Mapping[str, Any], ...] = (
    _procedure(
        "V2.2.1",
        "Verify that input is validated to enforce business or functional expectations for that input. This should "
        "either use positive validation against an allow list of values, patterns, and ranges, or be based on "
        "comparing the input to an expected structure and logical limits according to predefined rules. For L1, "
        "this can focus on input which is used to make specific business or security decisions. For L2 and up, "
        "this should apply to all input.",
        REMOTE_MESSAGE,
        invariant="Every amount and other value that the sender puts into this message is held to its logical limits "
                  "before it takes effect.",
        subject_scope="One complete handler of a declared remote message that uses an amount, count, price or similar "
                      "value.",
        prerequisites=_PREREQUISITES,
        questions=(
            "Which values can the sender give, by their type: negative, zero, very large, not a number?",
            "What does each of them do where it is used: in a calculation, a comparison, a loop, an index or a stored "
            "state? Can a product, a sum, a difference or a conversion wrap, change its sign or lose digits?",
            "Is the amount compared with what the sender, the object or the stock really has at that moment, and does "
            "the code use the checked value afterwards?",
            "Is there another value of the message on which the service acts without a limit?",
        ),
        support="Each value is limited, or compared with what is really there, before its first effect on every path.",
        contradiction="A resolved path lets a value outside its logical limits take effect, for example a negative or "
                      "zero amount, more than is there, or a total that wrapped.",
        satisfied=("Cited source shows for each value the limit or comparison and that it comes before every use.",
                   "Calculations with these values cannot wrap or change sign within the shown limits."),
        not_satisfied=("Cited source shows a value that the sender can choose, its use, and what goes wrong with it.",
                       *_BOTH_CITED),
        cannot_verify=_OPEN, static_limits=_LIMITS,
    ),
    _procedure(
        "V2.2.3",
        "Verify that the application ensures that combinations of related data items are reasonable according to the "
        "pre-defined rules.",
        REMOTE_MESSAGE,
        invariant="The values of this message that belong together are checked against each other and against the state "
                  "of the service.",
        subject_scope="One complete handler of a declared remote message that uses several related values.",
        prerequisites=_PREREQUISITES,
        questions=(
            "Which values of the message belong together, for example an object and its owner, container, amount, price "
            "or total, or a source and a target?",
            "Can the sender combine values that are each valid but do not fit together, and what happens then? Consider "
            "the same object named twice, or a source that is also the target.",
            "Does the service compute the related value itself, or compare the sender's with its own state?",
        ),
        support="The service derives the related values itself or checks that they fit together before any effect.",
        contradiction="A resolved path acts on a combination of values that contradict each other or the state of the "
                      "service.",
        satisfied=("Cited source shows the check or the derivation for each group of related values.",
                   "It comes before every effect that uses the combination."),
        not_satisfied=("Cited source shows a combination the sender can choose and the effect it has.", *_BOTH_CITED),
        cannot_verify=_OPEN, static_limits=_LIMITS,
    ),
    _procedure(
        "V2.3.1",
        "Verify that the application will only process business logic flows for the same user in the expected "
        "sequential step order and without skipping steps.",
        REMOTE_MESSAGE,
        invariant="The step that this message stands for is carried out only when it is the sender's turn for it.",
        subject_scope="One complete handler of a declared remote message that begins, continues or ends something, or "
                      "that has a partner message.",
        prerequisites=(*_PREREQUISITES,
                       "`subject.sites.partner_messages` names the messages of the same list that look like the other "
                       "steps. Resolve what their handlers set and clear."),
        questions=(
            "What happens if this message arrives without its partner, before it, after the end of the operation, or "
            "twice in a row?",
            "Which stored state says that the step is allowed now, does it belong to this sender, and is it checked "
            "before the effect?",
            "Does the step leave behind anything, such as a held object, a counter, a right or a saved copy, that a "
            "repeated or left-out step can multiply, lose or keep?",
        ),
        support="The current state of this sender is checked before the effect, and the step changes it, so that a "
                "message out of turn has no effect.",
        contradiction="A resolved path carries out the step although an earlier one is missing, or carries it out again "
                      "after it was done.",
        satisfied=("Cited source shows the state, the check before the effect and the change of the state.",
                   "The missing, the early and the repeated message are each covered."),
        not_satisfied=("Cited source shows a sequence of messages that the sender can choose and its wrong effect.",
                       *_BOTH_CITED),
        cannot_verify=_OPEN, static_limits=_LIMITS,
    ),
    _procedure(
        "V2.3.2",
        "Verify that business logic limits are implemented per the application's documentation to avoid business "
        "logic flaws being exploited.",
        REMOTE_MESSAGE,
        invariant="A limit that applies to the operation of this message holds however often and with whatever values the "
                  "message is sent.",
        subject_scope="One complete handler of a declared remote message that uses a limit, budget, quota or waiting time.",
        prerequisites=(*_PREREQUISITES,
                       "A limit that the code, a setting or its comments state counts as the documented one."),
        questions=(
            "Which limit applies, and does the service check it from its own state before the effect?",
            "Is the use counted in the same step as the effect, and on every path that has the effect?",
            "Can the limit be passed by many small or simultaneous messages, by another message with the same effect, or "
            "by a value that makes the count or the sum wrap or shrink?",
        ),
        support="The service checks the limit from its own state and counts the use on every path with the effect.",
        contradiction="A resolved path has the effect without the check or without counting the use.",
        satisfied=("Cited source shows the limit, its check before the effect and the counting of the use.",),
        not_satisfied=("Cited source shows how the sender gets past the limit.", *_BOTH_CITED),
        cannot_verify=("If no limit is shown to exist, name what the operation gives and leave the question open.", *_OPEN),
        static_limits=_LIMITS,
    ),
    _procedure(
        "V2.3.3",
        "Verify that transactions are being used at the business logic level such that either a business logic "
        "operation succeeds in its entirety or it is rolled back to the previous correct state.",
        REMOTE_MESSAGE,
        invariant="What this message takes and what it gives happen together or not at all.",
        subject_scope="One complete handler of a declared remote message that takes something in one place and gives "
                      "something in another.",
        prerequisites=(*_PREREQUISITES,
                       "Resolve the result of each called function that takes, gives, moves or pays, and what the "
                       "function does when one of them fails."),
        questions=(
            "In which order are things taken and given, and what stays if a later step fails, is refused or is cut off?",
            "Is the result of each step checked, and is an earlier one undone when a later one fails?",
            "Can the sender cause the failure in between on purpose, for example by a full container, a missing object, "
            "leaving or a second message?",
        ),
        support="All steps are checked before the first effect, or a failed step undoes the earlier ones.",
        contradiction="A resolved path leaves one side of the operation done and the other not.",
        satisfied=("Cited source shows for each step that can fail what keeps or restores the earlier state.",),
        not_satisfied=("Cited source shows the failing step, how it can come about, and what stays done.", *_BOTH_CITED),
        cannot_verify=_OPEN, static_limits=_LIMITS,
    ),
    _procedure(
        "V2.3.4",
        "Verify that business logic level locking mechanisms are used to ensure that limited quantity resources "
        "(such as theater seats or delivery slots) cannot be double-booked by manipulating the application's logic.",
        REMOTE_MESSAGE,
        invariant="A thing that exists once, or in a limited number, is given to one sender once.",
        subject_scope="One complete handler of a declared remote message that claims, reserves, buys, accepts or collects "
                      "something.",
        prerequisites=(*_PREREQUISITES,
                       "Resolve where the service records that the thing is taken, and what can run between the check and "
                       "that record, such as a queue, a callback, another thread or another service."),
        questions=(
            "Is the thing marked as taken in the same step as the check, before any answer or other work?",
            "What happens if two senders, or the same sender twice, send the message at nearly the same time or while "
            "the first request is still open?",
            "Can the thing be changed, moved, sold or returned by another message while this one holds it?",
        ),
        support="The check and the record that the thing is taken are one step that a second request cannot come between.",
        contradiction="A resolved path gives the same thing twice or to two senders.",
        satisfied=("Cited source shows the record, the check of it before the effect, and why nothing comes in between.",),
        not_satisfied=("Cited source shows the two requests and how both succeed.", *_BOTH_CITED),
        cannot_verify=_OPEN, static_limits=_LIMITS,
    ),
    _procedure(
        "V8.2.3",
        "Verify that the application ensures that field-level access is restricted to consumers with explicit "
        "permissions to specific fields to mitigate broken object property level authorization (BOPLA).",
        REMOTE_MESSAGE,
        invariant="The sender can change only those fields of an object that senders of this kind may change.",
        subject_scope="One complete handler of a declared remote message that writes received values into the fields of an "
                      "object.",
        prerequisites=_PREREQUISITES,
        questions=(
            "Which fields of which object does the message set, and may this sender set each of them?",
            "Is a whole received structure copied or merged, so that fields come along that only the service should set?",
            "Is there a field, such as an owner, a role, a price, a level or a state, that the service should compute itself?",
        ),
        support="Only the fields that this sender may set are taken from the message, and the others keep the value of "
                "the service.",
        contradiction="A resolved path writes a received value into a field that this sender may not set.",
        satisfied=("Cited source shows each field taken from the message and why the sender may set it.",),
        not_satisfied=("Cited source shows the received value, the field it is written to, and why that field is not the "
                       "sender's to set.", *_BOTH_CITED),
        cannot_verify=_OPEN, static_limits=_LIMITS,
    ),
    _procedure(
        "V16.5.3",
        "Verify that the application fails gracefully and securely, including when an exception occurs, "
        "preventing fail-open conditions such as processing a transaction despite errors resulting from "
        "validation logic.",
        RULE_BREAK,
        invariant="A broken rule that the named function detects stops the operation it guards.",
        subject_scope="One complete function that handles a remote message, is called by its handler or does the work it "
                      "queued, and in which a failed condition leads to a log entry only.",
        prerequisites=(*_PREREQUISITES,
                       "`subject.sites.recognised_lines` names the conditions after which the function only logs. Resolve "
                       "what the condition means and what still runs after it."),
        questions=(
            "Is the detected condition a broken rule, or only a remark for the operator?",
            "What does the function still do after it, and which effect does the sender get although the rule is broken?",
            "Does another check, before or after, stop the same case? Is a refusal that a called function reports "
            "taken into account?",
        ),
        support="The condition is no broken rule, or the operation stops or is undone after it.",
        contradiction="A resolved path detects the broken rule, only logs or ignores it, and carries out the operation.",
        satisfied=("Cited source shows for each named condition that the operation does not go on, that another check "
                   "stops the same case, or that no rule is broken.",),
        not_satisfied=("Cited source shows the failed check, that processing goes on, and the effect that follows.",
                       "The condition can be brought about by what a remote sender does."),
        cannot_verify=_OPEN, static_limits=_LIMITS,
    ),
)