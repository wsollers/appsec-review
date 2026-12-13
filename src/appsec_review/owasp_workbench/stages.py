"""Role-local, public work products for one bounded OWASP assessment part."""
from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any

from appsec_review.config.owasp import OwaspSettings
from .standards import digest


STAGE_SCHEMA = "appsec-review/owasp-review-stage/1"


class Stage(StrEnum):
    CONSIDER = "consider"
    ELABORATE = "elaborate"
    GATHER = "gather_evidence"
    ASSESS = "assess"
    CONCLUDE = "conclude"


_PRODUCTS = {
    Stage.CONSIDER: {"questions": {"<row_id>": "One bounded control question for the named obligations."}},
    Stage.ELABORATE: {
        "criteria": {"<row_id>": "Observable evidence that would settle the question or leave it unresolved."},
        "requests": [{"source_identity": "an allowed expansion identity", "locator": None}],
    },
    Stage.ASSESS: {"assessments": {"<row_id>": {"<supported obligation_id>": {
        "outcome": "satisfied|not_satisfied|cannot_verify", "basis": "One observable fact or specific evidence gap.",
        "evidence_ids": ["ID of a supplied or gathered record for this row"]}}}},
}


def obligation_scope(view: Mapping[str, Any]) -> dict[str, list[str]]:
    return {row["row_id"]: [item["obligation_id"] for item in row["proof_obligations"] if item.get("supported")]
            for row in view["packages"] if "row_id" in row}


def question_view(view: Mapping[str, Any]) -> dict[str, Any]:
    """Framing needs the control and subjects, not another copy of source excerpts or graph context."""
    return {"packages": [
        {"row_id": row["row_id"], "component": row["component"], "control": row["control"],
         "proof_obligations": [{"obligation_id": item["obligation_id"], "subject_id": item["subject_id"]}
                               for item in row["proof_obligations"] if item.get("supported")]}
        for row in view["packages"]]}


def stage_contract(stage: Stage, expected: Mapping[str, list[str]], settings: OwaspSettings) -> dict[str, Any]:
    contract = {
        "instruction": "Return exactly the response shape, replacing placeholders. Cover the supplied scope exactly. "
                       "Report only public work products, not a reasoning transcript.",
        "scope": expected, "max_field_chars": min(512, settings.max_text_chars),
        "response": {"schema": STAGE_SCHEMA, "action": stage.value, **_PRODUCTS[stage]},
    }
    if stage is Stage.ELABORATE:
        contract["read_rule"] = "Use [] if supplied evidence suffices; otherwise request one bounded batch."
    if stage is Stage.ASSESS:
        contract["citation_rule"] = ("Use only evidence_ids for this row in the gather_evidence work product. "
                                     "A decisive assessment needs evidence. Missing evidence is cannot_verify.")
    return contract


def _exact(value: object, keys: set[str], label: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping) or set(value) != keys:
        raise ValueError(f"OWASP {label} must contain exactly the expected keys")
    return value


@dataclass
class StagedReview:
    scope: dict[str, list[str]]
    stage: Stage = Stage.CONSIDER
    products: list[dict[str, Any]] = field(default_factory=list)
    references: dict[str, dict[str, Any]] = field(default_factory=dict)
    assessments: dict[str, Any] = field(default_factory=dict)

    def validate(self, proposal: Mapping[str, Any], settings: OwaspSettings) -> None:
        fields = _PRODUCTS[self.stage]
        _exact(proposal, {"schema", "action", *fields}, self.stage)
        if proposal["schema"] != STAGE_SCHEMA or proposal["action"] != self.stage:
            raise ValueError(f"OWASP expected {self.stage} work product")

        def statement(text: object) -> None:
            if not isinstance(text, str) or not text.strip() or len(text) > min(512, settings.max_text_chars):
                raise ValueError(f"OWASP {self.stage} requires a short nonempty public statement")

        if self.stage in (Stage.CONSIDER, Stage.ELABORATE):
            field_name = "questions" if self.stage is Stage.CONSIDER else "criteria"
            for text in _exact(proposal[field_name], set(self.scope), field_name).values():
                statement(text)
            return
        rows = _exact(proposal["assessments"], set(self.scope), "assessment rows")
        for rid, obligation_ids in self.scope.items():
            for item in _exact(rows[rid], set(obligation_ids), "assessed obligations").values():
                _exact(item, {"outcome", "basis", "evidence_ids"}, "obligation assessment")
                statement(item["basis"])
                ids = item["evidence_ids"]
                if (not isinstance(ids, list) or len(ids) > settings.max_citations
                        or any(not isinstance(i, str) or i not in self.references[rid] for i in ids)
                        or len(set(ids)) != len(ids)):
                    raise ValueError("OWASP assessment must name gathered evidence IDs for this row")
                if item["outcome"] not in ("satisfied", "not_satisfied", "cannot_verify") or (
                        item["outcome"] != "cannot_verify" and not ids):
                    raise ValueError("OWASP decisive assessment requires gathered evidence")

    def advance(self, proposal: Mapping[str, Any]) -> None:
        if self.stage is Stage.CONSIDER:
            self.products.append({**proposal, "scope": self.scope})
            self.stage = Stage.ELABORATE
        elif self.stage is Stage.ELABORATE:
            # Keep the read plan inspectable without publishing model-supplied nested locator data.
            self.products.append({**proposal, "requests": [
                {"source_identity": read["source_identity"], "locator_sha256": digest(read["locator"])}
                for read in proposal["requests"]]})
            self.stage = Stage.GATHER
        elif self.stage is Stage.ASSESS:
            self.products.append(dict(proposal))
            self.assessments = proposal["assessments"]
            self.stage = Stage.CONCLUDE
        else:
            raise ValueError(f"unexpected OWASP model transition from {self.stage}")

    def gather(self, view: Mapping[str, Any], requests: Sequence[Mapping[str, Any]],
               responses: Sequence[Mapping[str, Any]]) -> None:
        """Only records actually supplied by the application become available for the assessment."""
        if self.stage is not Stage.GATHER:
            raise ValueError("OWASP evidence gathering requires an accepted plan")
        reads = []
        for query, answer in zip(requests, responses, strict=True):
            reads.append({"source_identity": query["source_identity"], **(
                {"evidence_id": answer["evidence_id"], "reference": answer["reference"]} if "reference" in answer else
                {"gap": answer["denied"] if "denied" in answer else answer["gap"]})})
        for row in view["packages"]:
            supplied = {i: view["evidence"][i] for i in row["evidence_ids"]}
            refs = {i: record["reference"] for i, record in supplied.items() if not record.get("excerpt_omitted")}
            allowed = {*row.get("expansion_identities", ()), *(r["reference"]["source_identity"] for r in supplied.values())}
            for answer in responses:
                ref = answer.get("reference")
                if ref and ref["component_id"] == row["component"]["component_id"] and ref["source_identity"] in allowed:
                    refs[answer["evidence_id"]] = ref
            self.references[row["row_id"]] = refs
        self.products.append({"schema": STAGE_SCHEMA, "action": self.stage.value,
                              "evidence_ids": {rid: list(refs) for rid, refs in self.references.items()},
                              "reads": reads})
        self.stage = Stage.ASSESS

    def check_conclusion(self, final: Mapping[str, Any]) -> None:
        """A conclusion may become uncertain; it cannot invent evidence or promote the assessment."""
        if self.stage is not Stage.CONCLUDE:
            raise ValueError("OWASP conclusion requires an accepted assessment")
        for row in final["results"]:
            rid = row["row_id"]
            for item in row["obligations"]:
                assessed = self.assessments[rid][item["obligation_id"]]
                if item["outcome"] not in (assessed["outcome"], "cannot_verify"):
                    raise ValueError("OWASP conclusion differs from its evidence-backed assessment")
                admitted = {digest(self.references[rid][i]) for i in assessed["evidence_ids"]}
                if any(digest(ref) not in admitted for ref in (*item["supporting"], *item["contradictory"])):
                    raise ValueError("OWASP conclusion cited evidence outside its obligation assessment")
                if (item["outcome"] == "satisfied" and not item["supporting"]
                        or item["outcome"] == "not_satisfied" and not item["contradictory"]):
                    raise ValueError("OWASP decisive conclusion must cite its assessed evidence")
