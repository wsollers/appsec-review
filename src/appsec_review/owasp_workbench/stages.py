"""Role-local, public work products for one bounded OWASP assessment part."""
from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any

from appsec_review.config.owasp import OwaspSettings
from .follow_up import merged_assessments
from . import unmet_condition
from .observations import NOT_APPLICABLE, NOT_APPLICABLE_RULE
from .standards import digest


STAGE_SCHEMA = "appsec-review/owasp-review-stage/1"
REBINDABLE_FIELDS = frozenset({
    "publication", "retrieval_manifest", "package_id", "evidence_id", "evidence_ids", "guidance", "guidance_by_role",
})
_REQUIRED_CITATIONS = {"satisfied": "supporting", "not_satisfied": "contradictory", NOT_APPLICABLE: "supporting"}
CONCLUSION_CITATION_RULE = (
    "Copy complete typed references only from the evidence assessed for this obligation. "
    + " ".join(f"{outcome} requires a non-empty {field} array." for outcome, field in _REQUIRED_CITATIONS.items())
    + " If the required evidence is absent, use cannot_verify; both arrays may then be empty."
)


def reference_identity(reference: Mapping[str, Any]) -> str:
    """Ignore only replaceable envelope metadata, never fields inside the locator or its custody."""
    return digest({key: value for key, value in reference.items() if key not in REBINDABLE_FIELDS})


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
        "outcome": "satisfied|not_satisfied|not_applicable|cannot_verify", "basis": "One observable fact or specific evidence gap.",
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
        "instruction": "Return only the keys in response, without a wrapper. Cover every row in scope. "
                       "Replace placeholders with the exact row IDs and, for assess, their listed obligation IDs. "
                       "Report only public work products, not a reasoning transcript.",
        "scope": expected, "max_field_chars": settings.max_text_chars,
        "response": {"schema": STAGE_SCHEMA, "action": stage.value, **_PRODUCTS[stage]},
    }
    if stage is Stage.ELABORATE:
        contract["read_rule"] = ("Always include requests. Use [] if supplied evidence suffices; "
                                 "otherwise request one bounded batch.")
    if stage is Stage.ASSESS:
        contract["citation_rule"] = ("Use only evidence_ids for this row in the gather_evidence work product. "
                                     "A decisive assessment needs evidence. Missing evidence is cannot_verify.")
        contract["last_round"] = ("No more source can be asked for. Judge every obligation from the evidence gathered, "
                                  "and use cannot_verify only where that evidence does not decide the question.")
        contract["not_applicable"] = NOT_APPLICABLE_RULE
        contract["unshown_condition"] = unmet_condition.RULE.format(field="basis")
    return contract


def _exact(value: object, keys: set[str], label: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise ValueError(f"OWASP {label} must be a JSON object with exactly the expected keys")
    if set(value) != keys:
        missing = keys - value.keys()
        extra = value.keys() - keys
        details = []
        if missing:
            details.append(f"missing {len(missing)} key(s), first: {min(missing)}")
        if extra:
            details.append(f"remove {len(extra)} unexpected key(s); expected: {', '.join(sorted(keys))}")
        raise ValueError(f"OWASP {label} must contain exactly the expected keys: {'; '.join(details)}")
    return value


@dataclass
class StagedReview:
    scope: dict[str, list[str]]
    stage: Stage = Stage.CONSIDER
    products: list[dict[str, Any]] = field(default_factory=list)
    references: dict[str, dict[str, Any]] = field(default_factory=dict)
    assessments: dict[str, Any] = field(default_factory=dict)
    held: dict[str, Any] | None = None  # The assessment that named readable source as missing.
    # The held failures that the second assessment does not share, with the note about it.
    disputed: dict[tuple[str, str], tuple[Mapping[str, Any], str]] = field(default_factory=dict)

    @property
    def rereading(self) -> bool:
        """Whether the assessment after the second reading is still to come."""
        return self.held is not None and self.stage is not Stage.CONCLUDE

    def assessed(self) -> dict[str, Any]:
        """The accepted assessment in the shape of a final answer."""
        return {"results": [{"row_id": rid, "obligations": [
            {"obligation_id": oid, "outcome": item["outcome"], "rationale": item["basis"],
             "evidence_requests": [], "limitations": []} for oid, item in row.items()]}
            for rid, row in self.assessments.items()]}

    def read_again(self) -> None:
        """Hold the accepted assessment back for one more batch of reads and one more assessment."""
        if self.stage is not Stage.CONCLUDE or self.held is not None:
            raise ValueError("OWASP evidence can be gathered again only once, after an accepted assessment")
        self.held = self.assessments
        self.stage = Stage.GATHER

    def keep_held(self) -> None:
        if not self.rereading:
            raise ValueError("OWASP review holds no assessment back")
        self.assessments = self.held
        self.stage = Stage.CONCLUDE

    def validate(self, proposal: Mapping[str, Any], settings: OwaspSettings) -> None:
        fields = _PRODUCTS[self.stage]
        _exact(proposal, {"schema", "action", *fields}, self.stage)
        if proposal["schema"] != STAGE_SCHEMA or proposal["action"] != self.stage:
            raise ValueError(f"OWASP expected {self.stage} work product")

        def statement(text: object, field_name: str) -> None:
            if not isinstance(text, str) or not text.strip():
                raise ValueError(f"OWASP {self.stage} {field_name} requires a nonempty public statement")
            if len(text) > settings.max_text_chars:
                raise ValueError(f"OWASP {self.stage} statement length {len(text)} exceeds "
                                 f"max_text_chars={settings.max_text_chars} for {field_name}")

        if self.stage in (Stage.CONSIDER, Stage.ELABORATE):
            field_name = "questions" if self.stage is Stage.CONSIDER else "criteria"
            for rid, text in _exact(proposal[field_name], set(self.scope), field_name).items():
                statement(text, f"{field_name}[{rid}]")
            return
        rows = _exact(proposal["assessments"], set(self.scope), "assessment rows")
        for rid, obligation_ids in self.scope.items():
            for oid, item in _exact(rows[rid], set(obligation_ids), f"assessed obligations for {rid}").items():
                _exact(item, {"outcome", "basis", "evidence_ids"}, "obligation assessment")
                statement(item["basis"], f"basis for {oid}")
                ids = item["evidence_ids"]
                if (not isinstance(ids, list) or len(ids) > settings.max_citations
                        or any(not isinstance(i, str) or i not in self.references[rid] for i in ids)
                        or len(set(ids)) != len(ids)):
                    raise ValueError("OWASP assessment must name gathered evidence IDs for this row")
                if item["outcome"] not in (*_REQUIRED_CITATIONS, "cannot_verify") or (
                        item["outcome"] != "cannot_verify" and not ids):
                    raise ValueError("OWASP decisive assessment requires gathered evidence")

    def advance(self, proposal: Mapping[str, Any], *, max_chars: int) -> None:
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
            self.assessments = proposal["assessments"]
            if self.held is not None:
                self.assessments, self.disputed = merged_assessments(
                    self.held, self.assessments, max_chars=max_chars)
            self.products.append({**proposal, "assessments": self.assessments})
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
            # A second reading adds to what the row already had.
            self.references[row["row_id"]] = {**self.references.get(row["row_id"], {}), **refs}
        self.products.append({"schema": STAGE_SCHEMA, "action": self.stage.value,
                              "evidence_ids": {rid: list(refs) for rid, refs in self.references.items()},
                              "reads": reads})
        self.stage = Stage.ASSESS

    def check_conclusion(self, final: Mapping[str, Any]) -> dict[str, Any]:
        """Bind the final to the obligation's assessed records without reading a model-supplied locator."""
        if self.stage is not Stage.CONCLUDE:
            raise ValueError("OWASP conclusion requires an accepted assessment")
        results = []
        for row in final["results"]:
            rid = row["row_id"]
            obligations = []
            for item in row["obligations"]:
                oid, outcome = item["obligation_id"], item["outcome"]
                assessed = self.assessments[rid][oid]
                if outcome not in (assessed["outcome"], "cannot_verify"):
                    raise ValueError("OWASP conclusion differs from its evidence-backed assessment")
                required = _REQUIRED_CITATIONS.get(outcome)
                if required and not item[required]:
                    raise ValueError(f"OWASP {outcome} requires non-empty {required} with assessed references "
                                     f"or narrow to cannot_verify (row {rid}, obligation {oid})")
                admitted = {}
                for evidence_id in assessed["evidence_ids"]:
                    ref = self.references[rid][evidence_id]
                    if admitted.setdefault(reference_identity(ref), ref) != ref:
                        raise ValueError("OWASP assessed citation has ambiguous publication bindings")
                bound = dict(item)
                for field_name in ("supporting", "contradictory"):
                    citations = []
                    for citation in item[field_name]:
                        canonical = admitted.get(reference_identity(citation))
                        if canonical is None:
                            raise ValueError("OWASP conclusion cited evidence outside its obligation assessment "
                                             f"({field_name}, row {rid}, obligation {oid})")
                        citations.append(canonical)
                    bound[field_name] = citations
                obligations.append(bound)
            results.append({**row, "obligations": obligations})
        return {**final, "results": results}
