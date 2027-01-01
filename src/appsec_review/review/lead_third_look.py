"""A third look at the leads that stay undecided after the second one (``review.lead_first_check``).

The first two looks show what the pipeline thinks belongs to the lead. Here the model names what is missing, and gets it:
each reply either rates the lead or names the missing fact with up to ``third_look_reads`` lookups, by place or by
name. The next round shows what they found. ``third_look_rounds`` bounds the rounds, and the last one offers no lookups.
The lookups read the accepted source of the run, as ``read_source`` does for the review teams.

Every round is a request of its own that holds everything shown so far. So each answer is stored like those of the other
looks, and an interrupted step asks only the rounds that have none. Refusals, retries, the outage model and a second
opinion are those of the first check too. A call without an answer is a failure with its cause. Only a model that
answered can leave a lead undecided, and then its row names the missing fact (``missing``).
"""
from __future__ import annotations

from dataclasses import replace
import re
from typing import Any, Mapping, Sequence

from appsec_review.review.identity import sha256_hex
from appsec_review.review.lead_first_check import ANSWER_CONTEXT, _Check, _Entry, _short, read_answers
from appsec_review.review.lead_first_check_sources import without_repeats
from appsec_review.review.lead_triage import (
    TriageGuidance, estimated_tokens, load_triage_guidance, profile_record, run_queue,
)

RULE = "appsec-review/lead-third-look/1"
RESULT_SCHEMA = "appsec-review/lead-third-look-result/1"
OBJECT_SCHEMA = "appsec-review/lead-third-look-object/1"
RESULT_SCHEMA_NAME = "lead-third-look-result"
CACHE_NAMESPACE = "lead-third-look"
GUIDANCE_ROLE = "lead_third_looker"
TASK = "lead_third_look"
MAX_MISSING_CHARS = 300
_STAGE = re.compile(r"third_look_(\d+)_of_(\d+)")


def load_third_look_guidance(root: Any) -> TriageGuidance:
    return load_triage_guidance(root, role=GUIDANCE_ROLE, task_id=TASK)


class ThirdLook(_Check):
    """The rounds of the third look. Its settings are the first check's with the third look's model and batch size."""

    rule = RULE
    result_schema = RESULT_SCHEMA
    object_schema = OBJECT_SCHEMA
    namespace = CACHE_NAMESPACE
    labels = {"task_id": TASK}

    def _fingerprint(self, evidence_sha256: str, profile: Any) -> str:
        return sha256_hex({"asked": _Check._fingerprint(self, evidence_sha256, profile),
                           "reads": self.settings.third_look_reads})

    def stage(self, number: int | None = None) -> str:
        rounds = self.settings.third_look_rounds
        return f"third_look_{number or rounds}_of_{rounds}"

    def batch_prefix(self, stage: str) -> str:
        return (f"opinion-{self.opinion}-" if self.opinion else "") + stage.replace("_", "-")

    def batch_size(self, stage: str) -> int:
        return self.settings.batch_size

    def request(self, entries: Sequence[_Entry], stage: str, batch_id: str, **repair: Any) -> Any:
        request = _Check.request(self, entries, stage, batch_id, **repair)
        number, rounds = map(int, _STAGE.fullmatch(stage).groups())
        answer = {**request.task_input["answer"], "schema": RESULT_SCHEMA,
                  "reads_per_lead": self.settings.third_look_reads if number < rounds else 0}
        return replace(request, schema=RESULT_SCHEMA, task_input={
            **request.task_input, "task": TASK, "rounds_left": rounds - number, "answer": answer})

    def read(self, proposal: Any, entries: Sequence[_Entry], problems: dict[str, str]
             ) -> tuple[list[dict[str, Any] | None] | None, list[str]]:
        def more(lead_id: str, item: Mapping[str, Any], answer: dict[str, Any]) -> tuple[dict[str, Any] | None, str]:
            if item["answer"] != ANSWER_CONTEXT:
                return {**answer, "missing": None, "reads": []}, ""
            missing = " ".join(str(item["missing"] or "").split())[:MAX_MISSING_CHARS]
            if not missing:
                problems[lead_id] = "invalid_item"
                return None, f"missing is empty for lead {_short(lead_id, 80)}; name the fact that would decide it"
            return {**answer, "missing": missing, "reads": item["reads"][:self.settings.third_look_reads]}, ""

        return read_answers(proposal, entries, schemas=self.schemas, problems=problems, vetting=self.vetting,
                            schema=RESULT_SCHEMA, schema_name=RESULT_SCHEMA_NAME, more=more)

    def look(self, held: Sequence[_Entry]) -> dict[str, _Entry]:
        """The last entry of each lead in ``held``, which are entries of an earlier look: an answer or a cause."""
        found: dict[str, _Entry] = {}
        todo = [(entry.lead, replace(entry.look, open_question=(
            entry.answer["reason"] if entry.answer is not None else entry.detail) or None)) for entry in held]
        for number in range(1, self.settings.third_look_rounds + 1):
            stage = self.stage(number)
            base = estimated_tokens(self.request((), stage, "size"))
            entries = [self._entry(lead, look, stage, base) for lead, look in todo]
            found.update((entry.lead.observation_id, entry) for entry in entries)
            self.ask(entries, stage, size=self.batch_size(stage))
            asking = [entry for entry in entries if entry.answer is not None and entry.answer["reads"]]
            if number == self.settings.third_look_rounds or not asking:
                break
            shown = dict(run_queue(lambda entry: (entry.lead.observation_id, self._shown(entry)), asking,
                                   slots=self.slots, name="lead-third-look-source"))
            todo = [(entry.lead, shown[entry.lead.observation_id]) for entry in asking]
        return found

    def record(self) -> dict[str, Any]:
        """What the first check's document says of this look."""
        return {"model_profile": profile_record(self.settings.model_profile, self.profiles[0]),
                "guidance": {"role": GUIDANCE_ROLE, "task": TASK, "bundle_sha256": self.guidance.bundle_sha256,
                             "prompt_sha256": self.guidance.prompt_sha256, "result_schema": RESULT_SCHEMA},
                "settings": {"batch_size": self.settings.batch_size,
                             **{name: getattr(self.settings, f"third_look_{name}")
                                for name in ("rounds", "reads", "bytes", "undecided")}},
                "model_switch": self.switch}

    def _shown(self, entry: _Entry) -> Any:
        """The lead's look with what its last answer asked for."""
        look, answer = entry.look, entry.answer
        read = getattr(self.sources, "read", None)
        blocks, notes = (read(answer["reads"], max_bytes=self.settings.third_look_bytes) if read is not None
                         else ((), ("source lookups are not available",)))
        return replace(look, blocks=(*look.blocks, *without_repeats(look.blocks, blocks)),
                       lookups=(*look.lookups, *notes), open_question=answer["missing"])


__all__ = ["CACHE_NAMESPACE", "GUIDANCE_ROLE", "RESULT_SCHEMA", "RULE", "TASK", "ThirdLook", "load_third_look_guidance"]
