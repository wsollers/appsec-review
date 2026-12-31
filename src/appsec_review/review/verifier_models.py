"""Which models the independent verifiers run on, and which model may stand in for one of them."""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Collection, Iterable, Mapping

_FAMILY_PREFIXES = (("gemini", "google"), ("claude", "anthropic"), ("gpt", "openai"), ("chatgpt", "openai"),
                    ("grok", "xai"))

ONE_VERIFIER = "one verifier checked this claim"
UNCHECKED = "confirmed_without_machine_check"      # the joint result, and the label of the finding package
UNCHECKED_WORDS = "confirmed by all verifiers, machine check missing"
DISAGREES = "not confirmed: the verifier disagrees"          # the end of a claim whose only verifier rejects it
UNREAD_WORDS = "confirmed, but code where the value comes in was not read"
RESULT_WORDS = {"confirm": "confirms", "reject": "rejects", "undecided": "cannot tell", "missing": "no answer"}


@dataclass(frozen=True, slots=True)
class VerifierSlot:
    """One configured verifier: the name of its model profile and the model it should run on."""

    name: str
    provider: str
    model: str


def normalized_model(model: str) -> str:
    """One spelling per model: providers write the same version with a dot or a dash."""
    return model.strip().lower().replace(".", "-")


def model_family(model: str) -> str:
    """The maker of a model, from its name; an unknown name is its own family."""
    name = normalized_model(model).rsplit("/", 1)[-1]
    for prefix, family in _FAMILY_PREFIXES:
        if name.startswith(prefix):
            return family
    if re.match(r"o\d", name):
        return "openai"
    return name.split("-", 1)[0]


def same_model(first: str, second: str) -> bool:
    return normalized_model(first) == normalized_model(second)


def stand_in_allowed(model: str, other_models: Iterable[str]) -> bool:
    """Whether ``model`` may answer in place of a verifier that works beside ``other_models``."""
    return all(not same_model(model, other) and model_family(model) != model_family(other) for other in other_models)


def allowed_stand_ins(candidates: Iterable[str], other_models: Collection[str]) -> tuple[str, ...]:
    """The fallback models, in their configured order, that keep the verifiers in different families."""
    return tuple(model for model in candidates if stand_in_allowed(model, other_models))


def panel_slots(settings: Any) -> tuple[VerifierSlot, ...]:
    """The configured verifiers when every claim needs several of them, else empty."""
    if len(getattr(getattr(settings, "verification", None), "independent_verifiers", ())) < 2:
        return ()
    return tuple(settings.verifier_slots())


def models_beside(slots: Iterable[VerifierSlot], name: str) -> tuple[str, ...]:
    """The models of the other verifiers."""
    return tuple(slot.model for slot in slots if slot.name != name)


def stand_ins_for(slots: Iterable[VerifierSlot], name: str, candidates: Collection[str]) -> tuple[str, ...]:
    """The fallback models of verifier ``name``: one maker for each verifier, its own when that is offered.

    So when several verifiers are refused, they never pick stand-ins that would not count beside each other.
    """
    slots, taken = tuple(slots), ()
    for slot in slots:
        own = allowed_stand_ins(candidates, (*models_beside(slots, slot.name), *taken))
        makers = [model_family(model) for model in own]
        maker = model_family(slot.model) if model_family(slot.model) in makers else next(iter(makers), None)
        own = tuple(model for model in own if model_family(model) == maker)
        if slot.name == name:
            return own
        taken += own
    raise ValueError(f"not a configured verifier: {name}")


def machine_check_missing(panel: Mapping[str, Any] | None) -> bool:
    """Whether every verifier confirmed the claim and no machine check could judge its missing bound."""
    return panel is not None and panel["outcome"] == UNCHECKED


def unchecked_count(backlog: Collection[Mapping[str, Any]]) -> str | None:
    """How many backlog findings every verifier confirmed without a machine check; ``None`` without any."""
    count = sum(item.get("label") == UNCHECKED for item in backlog)
    return (f"{count} of {len(backlog)} backlog findings: {UNCHECKED_WORDS}. They need a human decision before "
            "shipping." if count else None)


def package_label(state: str, panel: Mapping[str, Any] | None) -> str:
    """The label of a finding package; ``panel`` is the verifier record of its adjudication, if it has one."""
    if state == "confirmed":
        return "confirmed"
    return UNCHECKED if machine_check_missing(panel) else "not_independently_confirmed"


def finding_words(independence: Mapping[str, Any]) -> str:
    """Who checked one finding: every verifier with its result, or that there was only one."""
    rows = independence.get("verifiers")
    if not rows:
        return ONE_VERIFIER
    return ", ".join(f"{row['model'] or row['verifier']}{' (stand-in)' if row['stand_in'] else ''} "
                     f"{RESULT_WORDS[row['result']]}{f' ({why})' if (why := row.get('reason')) else ''}" for row in rows)
