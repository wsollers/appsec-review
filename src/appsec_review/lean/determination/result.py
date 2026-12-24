"""Determination results and the evidence each outcome requires."""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, replace
from typing import Any, ClassVar

from appsec_review.storage.atomic import canonical_json_sha256

from ..contracts import ALLOWED_STANDARD_AXIOMS
from ._fields import MODEL_DEPENDENCY_LIMIT, MODEL_LIST_LIMIT, Document, Fields, optional_field, plain, unique_by
from .component import BuildDifference
from .identity import (
    Cost,
    Dependency,
    DocumentRef,
    NamedValue,
    SnapshotRef,
    SourceLocation,
    Tool,
    read_cost,
    read_dependencies,
    read_ref,
    read_tool,
)
from .inventory import CodeLines
from .libraries import ThirdPartyCode
from .source_lists import SourceList, left_out, read_source_lists, rules_out_yes
from .vocabulary import (
    SHOWN_BY_SOURCE,
    AssumptionKind,
    AssumptionSupport,
    CheckAnswer,
    CheckSubject,
    ClaimSourceKind,
    CorrespondenceLevel,
    DecisionBasis,
    ModelErrorKind,
    Outcome,
    RemainingEffect,
    ReproductionLevel,
    RunEnding,
    SourceListKind,
    StandingAssumption,
    UndecidedReason,
    VariantKind,
)

DETERMINATION_RESULT_SCHEMA = "appsec-review/lean-determination-result/1"


@dataclass(frozen=True, slots=True)
class ProofPart:
    """One module of a proof, by the digest of its text."""

    module: str
    sha256: str

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> ProofPart:
        read = Fields(raw, where)
        result = cls(read.lean_name("module"), read.sha256("sha256"))
        read.done()
        return result


@dataclass(frozen=True, slots=True)
class ProofEvidence:
    """What the checker read from the compiled environment, never from the proof's source text.

    ``modules`` are all the modules the proof consists of, in the order they were compiled; the last one
    has the theorem. ``library_sha256`` is the digest of the lemma library, or null when none of them
    imports it.
    """

    proposition_sha256: str
    theorem: str
    modules: tuple[ProofPart, ...]
    library_sha256: str | None
    type_is_frozen_statement: bool
    kernel_replayed: bool
    axioms: tuple[str, ...]
    checker: Tool
    log_sha256: str

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> ProofEvidence:
        read = Fields(raw, where)
        result = cls(read.sha256("proposition_sha256"), read.lean_name("theorem"),
                     read.items("modules", ProofPart.from_mapping, minimum=1),
                     read.optional("library_sha256", read.sha256), read.boolean("type_is_frozen_statement"),
                     read.boolean("kernel_replayed"),
                     read.scalars("axioms", "lean_name"), read_tool(read, "checker"), read.sha256("log_sha256"))
        read.done()
        unique_by(result.modules, lambda row: row.module, f"{where}.modules")
        return result

    @property
    def source_sha256s(self) -> tuple[str, ...]:
        """The texts that are needed to check the proof again."""
        return tuple(row.sha256 for row in self.modules)

    def problems(self, statement_sha256: str, checker: Tool, library_sha256: str | None = None) -> tuple[str, ...]:
        """Why this is not a proof of that frozen statement by the current checker.

        ``library_sha256`` is the current lemma library. Without it no proof that used the library counts.
        """
        extra = sorted(set(self.axioms) - ALLOWED_STANDARD_AXIOMS)
        found = {
            "the proof is not of the frozen statement":
                self.proposition_sha256 != statement_sha256 or not self.type_is_frozen_statement,
            "the proof was not replayed by the kernel": not self.kernel_replayed,
            "the proof was checked by a different checker": self.checker != checker,
            "the proof uses a lemma library that is not the current one":
                self.library_sha256 not in (None, library_sha256),
            f"the proof uses axioms that are not allowed: {extra}": bool(extra),
        }
        return tuple(text for text, wrong in found.items() if wrong)


@dataclass(frozen=True, slots=True)
class ScriptedAnswer:
    """One answer of a stand-in for a function outside the target, as the search chose it.

    The contract's assumption about that function allows the answer. That does not show that the
    real function ever gives it, so the independent check is asked. ``arguments``, ``result`` and
    ``writes`` are the call in words, with the values of that run.
    """

    symbol: str
    arguments: tuple[str, ...]
    result: str
    writes: tuple[str, ...]

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> ScriptedAnswer:
        read = Fields(raw, where)
        result = cls(read.symbol("symbol"), read.scalars("arguments", "text", limit=64, unique=False),
                     read.text("result"), read.scalars("writes", "text", limit=256, unique=False))
        read.done()
        return result

    @property
    def content_sha256(self) -> str:
        return canonical_json_sha256({"outside_answer": plain(self)})

    @property
    def answer_id(self) -> str:
        return f"{self.symbol}:{self.content_sha256[:16]}"


@dataclass(frozen=True, slots=True)
class NativeReproduction:
    """One run of the compiled code.

    ``started_at`` is the contract function that was called, or for ``program`` the outside
    interface the input came through. ``setup`` names the contract assumptions about state and
    configuration that the run put in place itself. Which calls come first is a question of the input
    limits. ``reproduced`` also means that the inputs met the preconditions of the function the run
    started at. ``scripted`` lists what stand-ins for outside functions answered in this run. A run of
    the whole program has none.

    ``map_keys_ascending`` says whether every ``std::map`` that the run started with had its keys in order, as in
    any program. It is false when one did not, and null when that is not known for a map in the conditions of
    ``started_at``, or when they name none.

    ``unproven_state`` names the variables that the run started with and that may hold a library object as no
    program has it, each with that object. It is null when nothing checked them.
    """

    level: ReproductionLevel
    started_at: str
    setup: tuple[str, ...]
    reproduced: bool
    observation: str
    binary_sha256: str
    log_sha256: str
    scripted: tuple[ScriptedAnswer, ...] = ()
    map_keys_ascending: bool | None = optional_field(None)
    unproven_state: tuple[str, ...] | None = optional_field(None)

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> NativeReproduction:
        read = Fields(raw, where)
        result = cls(read.enum("level", ReproductionLevel), read.identifier("started_at"),
                     read.scalars("setup", "identifier"), read.boolean("reproduced"), read.text("observation"),
                     read.sha256("binary_sha256"), read.sha256("log_sha256"),
                     read.items("scripted", ScriptedAnswer.from_mapping),
                     read.optional("map_keys_ascending", read.boolean),
                     read.optional("unproven_state", lambda name: read.scalars(name, "text")))
        read.done()
        unique_by(result.scripted, lambda row: row.content_sha256, f"{where}.scripted")
        if result.scripted and result.level is ReproductionLevel.PROGRAM:
            raise ValueError(f"{where} is a run of the whole program, so nothing in it can be a stand-in")
        if result.map_keys_ascending is not None and result.level is ReproductionLevel.PROGRAM:
            raise ValueError(f"{where} is a run of the whole program, which builds its maps itself")
        if result.unproven_state is not None and result.level is ReproductionLevel.PROGRAM:
            raise ValueError(f"{where} is a run of the whole program, which sets its variables up itself")
        return result


def _check_ending(failed: Counterexample | SensitivityCheck, where: str) -> None:
    if failed.ending is not None and failed.model_error is not None:
        raise ValueError(f"{where} names a fault and another ending, but a run stops at the first of them")


@dataclass(frozen=True, slots=True)
class RunUse:
    """What a decision owes to where its native run started, besides the statement itself.

    ``thrown_from`` is that function if an exception left it, because it depends on the rest of the program
    whether that ends it.
    """

    entry: str | None = None
    setup: tuple[str, ...] = ()
    program: bool = False
    scripted: tuple[ScriptedAnswer, ...] = ()
    thrown_from: str | None = None

    @classmethod
    def of(cls, example: Counterexample | None) -> RunUse:
        native = None if example is None else example.native
        if example is None or native is None or native.level is ReproductionLevel.FUNCTION_HARNESS:
            return cls()
        program = native.level is ReproductionLevel.PROGRAM
        return cls(None if program else native.started_at, tuple(sorted(native.setup)), program,
                   tuple(sorted(native.scripted, key=lambda row: row.answer_id)),
                   native.started_at if example.ending is RunEnding.THROWS else None)


@dataclass(frozen=True, slots=True)
class Counterexample:
    """Inputs on which the frozen statement is false.

    ``model_error`` is the fault of the model, and ``ending`` how the call ended if it did not return
    although nothing was wrong before that. When both are null, only the property fails.

    ``site`` is the innermost place in target code. A fault inside a system header is recorded at
    the target line that called into it, because that is the line a finding can name. For an exception
    it is the whole function that the exception leaves, because nothing records where it was thrown.

    ``satisfies_limits`` says whether the native run started with inputs that also keep to the
    ``confirms_only`` preconditions of the function it started in. It is null when there are none
    to keep to. ``version`` names the other compiled version that failed,
    and is null for the statement's own function.
    """

    proposition_sha256: str
    inputs: tuple[NamedValue, ...]
    satisfies_preconditions: bool
    model_error: ModelErrorKind | None
    site: SourceLocation | None
    log_sha256: str
    native: NativeReproduction | None
    satisfies_limits: bool | None = None
    version: str | None = None
    ending: RunEnding | None = optional_field(None)

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> Counterexample:
        read = Fields(raw, where)
        result = cls(
            read.sha256("proposition_sha256"), read.items("inputs", NamedValue.from_mapping, limit=256),
            read.boolean("satisfies_preconditions"),
            read.optional("model_error", lambda name: read.enum(name, ModelErrorKind)),
            read.optional("site", lambda name: SourceLocation.from_mapping(read.take(name), f"{where}.{name}")),
            read.sha256("log_sha256"),
            read.optional("native", lambda name: NativeReproduction.from_mapping(
                read.take(name), f"{where}.{name}")),
            read.optional("satisfies_limits", read.boolean), read.optional("version", read.identifier),
            read.optional("ending", lambda name: read.enum(name, RunEnding)),
        )
        read.done()
        _check_ending(result, where)
        return result


@dataclass(frozen=True, slots=True)
class SatisfiabilityCheck:
    """Inputs that show the statement is not vacuous.

    ``satisfiable`` says that one meets every precondition and hypothesis. ``exercised`` says that
    such an input also reaches the situation the statement is about, for example the guarded effect.
    """

    proposition_sha256: str
    satisfiable: bool
    exercised: bool
    inputs: tuple[NamedValue, ...]
    log_sha256: str

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> SatisfiabilityCheck:
        read = Fields(raw, where)
        result = cls(read.sha256("proposition_sha256"), read.boolean("satisfiable"), read.boolean("exercised"),
                     read.items("inputs", NamedValue.from_mapping, limit=256), read.sha256("log_sha256"))
        read.done()
        if result.exercised and not result.satisfiable:
            raise ValueError(f"{where} cannot reach the situation without an input that is allowed")
        return result


@dataclass(frozen=True, slots=True)
class SensitivityCheck:
    """The same statement failing on code where the claimed issue is real.

    ``ending`` says how the call ended if it did not return and nothing was wrong before that. With
    ``never_ends`` the original code ended within the step limit, and the variant did not, neither in the
    model nor in the native run within its time limit. That does not prove that the variant never ends,
    only that the search could tell the two apart.
    """

    statement_sha256: str
    variant: VariantKind
    variant_snapshot: SnapshotRef | None
    description: str
    variant_model_sha256: str
    statement_fails: bool
    model_error: ModelErrorKind | None
    native: NativeReproduction
    log_sha256: str
    ending: RunEnding | None = optional_field(None)

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> SensitivityCheck:
        read = Fields(raw, where)
        result = cls(
            read.sha256("statement_sha256"), read.enum("variant", VariantKind),
            read.optional("variant_snapshot", lambda name: SnapshotRef.from_mapping(
                read.take(name), f"{where}.{name}")),
            read.text("description"), read.sha256("variant_model_sha256"), read.boolean("statement_fails"),
            read.optional("model_error", lambda name: read.enum(name, ModelErrorKind)),
            NativeReproduction.from_mapping(read.take("native"), f"{where}.native"), read.sha256("log_sha256"),
            read.optional("ending", lambda name: read.enum(name, RunEnding)),
        )
        read.done()
        _check_ending(result, where)
        if result.ending is not None and not result.statement_fails:
            raise ValueError(f"{where} did not return, so the statement has to fail")
        return result


@dataclass(frozen=True, slots=True)
class VersionEvidence:
    """Satisfiability and sensitivity for another compiled version that the statement also covers."""

    function_id: str
    satisfiability: SatisfiabilityCheck | None
    sensitivity: SensitivityCheck | None

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> VersionEvidence:
        read = Fields(raw, where)
        result = cls(read.identifier("function_id"),
                     read.optional("satisfiability", lambda name: SatisfiabilityCheck.from_mapping(
                         read.take(name), f"{where}.{name}")),
                     read.optional("sensitivity", lambda name: SensitivityCheck.from_mapping(
                         read.take(name), f"{where}.{name}")))
        read.done()
        return result


@dataclass(frozen=True, slots=True)
class RecordedCalls:
    """What recorded calls of the real function say about a description, in every contract of the run.

    ``checked`` counts the calls that fit or contradict it, and ``undecided`` those that could not be
    judged. ``contradictions`` and ``not_run`` keep at most 20 texts each. ``missing`` counts the
    compared functions whose tests of it are gone. All of it empty means that no compared function calls it.
    ``unchecked`` has the clauses that none of the checked calls could contradict. It is null without such calls,
    and when a comparison didn't record it. ``unsettled`` says which calls broke an earlier text while nothing shows
    that this one allows them, at most 20 texts.
    """

    checked: int
    undecided: int
    contradictions: tuple[str, ...]
    not_run: tuple[str, ...]
    missing: int
    unchecked: tuple[str, ...] | None = optional_field(None)
    unsettled: tuple[str, ...] = optional_field(())

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> RecordedCalls:
        read = Fields(raw, where)
        result = cls(read.integer("checked"), read.integer("undecided"), read.scalars("contradictions", "text", limit=20),
                     read.scalars("not_run", "text", limit=20), read.integer("missing"),
                     read.optional("unchecked", lambda name: read.scalars(name, "text")),
                     read.optional("unsettled", lambda name: read.scalars(name, "text", limit=20)) or ())
        read.done()
        return result


@dataclass(frozen=True, slots=True)
class AssumptionUse:
    """An assumption by ID and content, and what stands behind it besides its text.

    ``callers`` are the functions of the target that call what the assumption is about. Any of them
    could break a ``judged`` one, and only the independent check in ``checks`` read them. ``calls`` is
    null for an assumption that no recorded call can contradict, and while nobody looked at the calls.
    ``untried`` has what the comparisons behind the decision don't show about the calls that this describes, each
    with the compared functions: that no agreed input makes one, or a clause that no chosen answer used.
    ``third_party`` are the libraries that do what a ``searched`` one rules out for the project's own code.
    The decision assumes that they work as documented.
    """

    assumption_id: str
    content_sha256: str
    support: AssumptionSupport
    callers: tuple[str, ...]
    calls: RecordedCalls | None = optional_field(None)
    untried: tuple[str, ...] = optional_field(())
    third_party: tuple[ThirdPartyCode, ...] = optional_field(())

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> AssumptionUse:
        read = Fields(raw, where)
        result = cls(read.identifier("assumption_id"), read.sha256("content_sha256"),
                     read.enum("support", AssumptionSupport), read.keys("callers"),
                     read.optional("calls", lambda name: RecordedCalls.from_mapping(read.take(name), f"{where}.{name}")),
                     read.optional("untried", lambda name: read.scalars(name, "text")) or (),
                     read.optional("third_party", lambda name: read.items(name, ThirdPartyCode.from_mapping)) or ())
        read.done()
        if result.callers and result.support is not AssumptionSupport.JUDGED:
            raise ValueError(f"{where} names callers, so it is judged")
        return result


@dataclass(frozen=True, slots=True)
class FactUse:
    """One thing that has to be proved for a fact about an object, and what is missing.

    ``function_id`` is null when the problem is about the fact as a whole. ``problem`` is null exactly
    when ``proof`` proves it.
    """

    fact: str
    function_id: str | None
    proof: DocumentRef | None
    problem: str | None

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> FactUse:
        read = Fields(raw, where)
        result = cls(read.identifier("fact"), read.optional("function_id", read.identifier),
                     read.optional("proof", lambda name: read_ref(read, name)),
                     read.optional("problem", lambda name: read.text(name, 20_000)))
        read.done()
        if result.problem is None and None in (result.proof, result.function_id):
            raise ValueError(f"{where} requires a proof about a function, or the reason why there is none")
        return result


@dataclass(frozen=True, slots=True)
class UnchangingMember:
    """A member of an object's class that a fact needs no proof for, because it cannot change the object.

    ``key`` is its inventory key. The compiled code of every program of the contract was followed: the
    function never runs there, or it writes no byte the fact speaks of and releases none. Functions of the
    target that it calls were followed too and count for themselves. What a function outside the build
    changes comes from a written rule, which nobody proved.
    """

    fact: str
    key: str
    name: str

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> UnchangingMember:
        read = Fields(raw, where)
        result = cls(read.identifier("fact"), read.text("key", 5000), read.text("name", 5000))
        read.done()
        return result


@dataclass(frozen=True, slots=True)
class BuildUse:
    """The build a decision is about, and how the deployed program differs from it.

    ``rests_on`` names the differences that touch code or assumptions this decision uses. A
    refutation that has any does not carry over to the deployed program. ``programs`` names the
    listed programs of the target that contain the claimed code. ``project`` is the folder of the analysed
    project, and ``.`` stands for the top folder.
    """

    build_profile: str
    differences: tuple[BuildDifference, ...]
    rests_on: tuple[str, ...]
    programs: tuple[str, ...]
    project: str | None = optional_field(None)

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> BuildUse:
        read = Fields(raw, where)
        result = cls(read.identifier("build_profile"),
                     read.items("differences", BuildDifference.from_mapping, limit=64),
                     read.scalars("rests_on", "identifier"), read.scalars("programs", "identifier"),
                     read.optional("project", lambda name: read.text(name, 512)))
        read.done()
        if not set(result.rests_on) <= {row.difference_id for row in result.differences}:
            raise ValueError(f"{where} rests on a difference it does not list")
        return result


@dataclass(frozen=True, slots=True)
class CheckUse:
    """The independent answer about one subject, or none when it was not asked.

    It is the judgement of the model named in ``record``, never a person's approval. Input limits
    have the answer ``cannot_tell`` without a record when nothing is known to call the function.

    ``missing`` has the source that the model was not shown, with only the lists that lacked something.
    ``passes_on`` is its answer whether a direct caller hands on something the condition depends on. It is
    there only for a condition about the direct callers, and a yes needs a no there.
    """

    subject: CheckSubject
    subject_id: str
    answer: CheckAnswer | None
    record: DocumentRef | None
    missing: tuple[SourceList, ...] = optional_field(())
    passes_on: CheckAnswer | None = optional_field(None)

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> CheckUse:
        read = Fields(raw, where)
        result = cls(read.enum("subject", CheckSubject), read.text("subject_id"),
                     read.optional("answer", lambda name: read.enum(name, CheckAnswer)),
                     read.optional("record", lambda name: read_ref(read, name)),
                     read.optional("missing", lambda name: read_source_lists(read, name)) or (),
                     read.optional("passes_on", lambda name: read.enum(name, CheckAnswer)))
        read.done()
        by_rule = result.subject is CheckSubject.INPUT_LIMITS and result.answer is CheckAnswer.CANNOT_TELL
        if (result.answer is None) != (result.record is None) and not by_rule:
            raise ValueError(f"{where} requires answer and record together")
        if result.missing != left_out(result.missing) or result.missing and result.record is None:
            raise ValueError(f"{where}.missing is only for lists of an answer that lacked something")
        if result.answer is CheckAnswer.YES and rules_out_yes(result.missing):
            raise ValueError(f"{where}.answer cannot be yes when source that decides it was missing")
        if result.passes_on is not None and (result.subject is not CheckSubject.ASSUMPTION or result.record is None):
            raise ValueError(f"{where}.passes_on is only for an answer about an assumption")
        if result.answer is CheckAnswer.YES and result.passes_on not in (None, CheckAnswer.NO):
            raise ValueError(f"{where}.answer cannot be yes when a direct caller may hand on what it was given")
        return result

    @property
    def caller_without_source(self) -> bool:
        """Whether this stays open because code without source calls the function directly."""
        return self.answer is CheckAnswer.CANNOT_TELL and any(
            row.kind is SourceListKind.CALLER_WITHOUT_SOURCE for row in self.missing)


@dataclass(frozen=True, slots=True)
class RuledOutInput:
    """A condition of the contract that leaves out the reported input, and the two answers that allowed it.

    ``assumption_check`` says that the condition is true. ``input_check`` says that the source shows
    the reported input never arrives. The code may well fail on that input: the finding is not real
    only because no caller passes it.
    """

    assumption_id: str
    kind: AssumptionKind
    assumption_check: DocumentRef
    input_check: DocumentRef

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> RuledOutInput:
        read = Fields(raw, where)
        result = cls(read.identifier("assumption_id"), read.enum("kind", AssumptionKind),
                     read_ref(read, "assumption_check"), read_ref(read, "input_check"))
        read.done()
        if result.kind not in SHOWN_BY_SOURCE:
            raise ValueError(f"{where} rests on a {result.kind.value}, which source cannot show")
        return result

    @property
    def answers(self) -> tuple[CheckUse, CheckUse]:
        """How ``checks`` lists the two answers, apart from the source that was missing."""
        yes = CheckAnswer.YES
        return (CheckUse(CheckSubject.ASSUMPTION, self.assumption_id, yes, self.assumption_check),
                CheckUse(CheckSubject.REPORTED_INPUT, self.assumption_id, yes, self.input_check))


@dataclass(frozen=True, slots=True)
class EndedDisagreement:
    """An input on which the compiled code and an earlier model differed, and the comparison that ended this.

    ``disagreement`` is the digest of the ``ModelDisagreement``. ``record`` can be a comparison of an earlier
    round. The bundle then lists it under ``kept_clearances``.
    """

    disagreement: str
    record: DocumentRef

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> EndedDisagreement:
        read = Fields(raw, where)
        result = cls(read.sha256("disagreement"), read_ref(read, "record"))
        read.done()
        return result


def _code_lines(read: Fields, name: str) -> tuple[CodeLines, ...]:
    rows = read.items(name, CodeLines.from_mapping, limit=MODEL_LIST_LIMIT)
    if list(rows) != sorted(set(rows), key=lambda row: (row.source_path, row.start_line, row.end_line)):
        raise read.fail(name, "must be sorted, each range once")
    return rows


@dataclass(frozen=True, slots=True)
class ComparedLines:
    """The code of a function that its comparison left out, by lines of the current source.

    No agreed input ran any of ``not_reached``, and of ``partly_reached`` only a part ran. A range goes on across lines
    without code. Code of the files in ``unplaced`` was recorded in an earlier snapshot, and nobody knows on which
    lines it is now. ``returned`` counts the agreed inputs on which the function returned.
    """

    not_reached: tuple[CodeLines, ...]
    partly_reached: tuple[CodeLines, ...]
    unplaced: tuple[str, ...]
    returned: int | None

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> ComparedLines:
        read = Fields(raw, where)
        result = cls(_code_lines(read, "not_reached"), _code_lines(read, "partly_reached"),
                     read.scalars("unplaced", "path"), read.optional("returned", read.integer))
        read.done()
        return result


@dataclass(frozen=True, slots=True)
class ClaimedLines:
    """Claimed lines about which the comparisons behind a refutation say nothing.

    For ``no_code`` no comparison recorded any code: there is none, or it only runs while an exception passes through.
    """

    no_code: tuple[CodeLines, ...]

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> ClaimedLines:
        read = Fields(raw, where)
        result = cls(_code_lines(read, "no_code"))
        read.done()
        if not result.no_code:
            raise ValueError(f"{where} names no line")
        return result


@dataclass(frozen=True, slots=True)
class CorrespondenceUse:
    """How well the model of a function was compared. ``ended`` are earlier disagreements that don't count now.

    ``lines`` has the code that the comparison left out. It is None if no level holds or nobody recorded which code ran.
    """

    function_id: str
    level: CorrespondenceLevel
    record: DocumentRef | None
    ended: tuple[EndedDisagreement, ...] = optional_field(())
    lines: ComparedLines | None = optional_field(None)

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> CorrespondenceUse:
        read = Fields(raw, where)
        result = cls(read.identifier("function_id"), read.enum("level", CorrespondenceLevel),
                     read.optional("record", lambda name: read_ref(read, name)),
                     read.optional("ended", lambda name: read.items(
                         name, EndedDisagreement.from_mapping, limit=100_000)) or (),
                     read.optional("lines", lambda name: ComparedLines.from_mapping(read.take(name), f"{where}.{name}")))
        read.done()
        unique_by(result.ended, lambda row: row.disagreement, f"{where}.ended")
        if result.lines is not None and result.level is CorrespondenceLevel.NONE:
            raise ValueError(f"{where} says what a comparison ran that doesn't count")
        if result.record is None and result.level is not CorrespondenceLevel.NONE:
            raise ValueError(f"{where} claims a level without a record")
        return result


@dataclass(frozen=True, slots=True)
class RemovalEvidence:
    """Why the claimed code is no longer in the target.

    ``definitions_in_source`` counts definitions of the same name anywhere in the source tree,
    compiled or not. ``former_callers`` still exist and ``successors`` are the new functions they
    call. The removed behaviour may live on in either, so a reader has to be shown them.
    """

    previous_inventory: DocumentRef
    inventory: DocumentRef
    functions: tuple[str, ...]
    former_callers: tuple[str, ...]
    successors: tuple[str, ...]
    definitions_in_source: int
    search_log_sha256: str

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> RemovalEvidence:
        read = Fields(raw, where)
        result = cls(read_ref(read, "previous_inventory"), read_ref(read, "inventory"), read.keys("functions"),
                     read.keys("former_callers"), read.keys("successors"), read.integer("definitions_in_source"),
                     read.sha256("search_log_sha256"))
        read.done()
        if not result.functions or result.definitions_in_source:
            raise ValueError(f"{where} requires the removed functions and no remaining definition")
        return result


@dataclass(frozen=True, slots=True)
class EarlierDecision:
    """A decision from an earlier round. ``round_id`` is the round that produced it."""

    result: DocumentRef
    outcome: Outcome
    snapshot: SnapshotRef | None
    round_id: str

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> EarlierDecision:
        read = Fields(raw, where)
        result = cls(read_ref(read, "result"), read.enum("outcome", Outcome),
                     read.optional("snapshot", lambda name: SnapshotRef.from_mapping(
                         read.take(name), f"{where}.{name}")), read.identifier("round_id"))
        read.done()
        return result

    @classmethod
    def of(cls, result: DeterminationResult, round_id: str) -> EarlierDecision:
        return cls(result.ref, result.outcome, result.snapshot, round_id)


@dataclass(frozen=True, slots=True)
class SharedPart:
    """What a decision rests on in another contract, because functions there keep the same facts.

    ``facts`` is what had to be proved for those functions, and the rest is what the proofs rely on.
    ``rests_on`` names the differences to the deployed program that touch any of it. ``unchanging`` are
    the members for which the facts need no proof there.
    """

    contract: DocumentRef
    model: DocumentRef
    facts: tuple[FactUse, ...]
    assumptions: tuple[AssumptionUse, ...]
    correspondence: tuple[CorrespondenceUse, ...]
    checks: tuple[CheckUse, ...]
    rests_on: tuple[str, ...]
    unchanging: tuple[UnchangingMember, ...] = optional_field(())

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> SharedPart:
        read = Fields(raw, where)
        result = cls(
            read_ref(read, "contract"), read_ref(read, "model"),
            read.items("facts", FactUse.from_mapping, limit=10_000),
            read.items("assumptions", AssumptionUse.from_mapping, limit=MODEL_LIST_LIMIT),
            read.items("correspondence", CorrespondenceUse.from_mapping, limit=100_000),
            read.items("checks", CheckUse.from_mapping, limit=MODEL_LIST_LIMIT),
            read.scalars("rests_on", "identifier"), _unchanging(read))
        read.done()
        _check_uses(result, where)
        return result


def _unchanging(read: Fields) -> tuple[UnchangingMember, ...]:
    return read.optional("unchanging", lambda name: read.items(name, UnchangingMember.from_mapping, limit=100_000)) or ()


def _check_uses(row: SharedPart | DeterminationResult, where: str) -> None:
    unique_by(row.facts, lambda item: f"{item.fact}:{item.function_id}:{item.problem}", f"{where}.facts")
    unique_by(row.assumptions, lambda item: item.assumption_id, f"{where}.assumptions")
    unique_by(row.correspondence, lambda item: item.function_id, f"{where}.correspondence")
    unique_by(row.checks, lambda item: f"{item.subject.value}:{item.subject_id}", f"{where}.checks")
    unique_by(row.unchanging, lambda item: f"{item.fact}:{item.key}", f"{where}.unchanging")


def _check_ruled_out(row: DeterminationResult, inputs: tuple[RuledOutInput, ...]) -> None:
    unique_by(inputs, lambda item: item.assumption_id, "result.ruled_out_inputs")
    allowed = {answer for item in inputs for answer in item.answers}
    given = {replace(check, missing=()) for check in row.checks}
    asked = {check for check in given if check.subject is CheckSubject.REPORTED_INPUT}
    if not allowed <= given or row.outcome is Outcome.REFUTED and not asked <= allowed:
        raise ValueError("a refutation names every condition that leaves out the reported input, with the yes to that "
                         "condition and the yes that the input never arrives")
    if unknown := {item.assumption_id for item in inputs} - {item.assumption_id for item in row.assumptions}:
        raise ValueError(f"result.ruled_out_inputs names {min(unknown)}, which is not among its assumptions")


def decision_basis(outcome: Outcome, previous: EarlierDecision | None, *, reused: bool,
                   ran_again: bool) -> DecisionBasis:
    """The only basis a decision may report, given the previous one and what was done this time."""
    if previous is None:
        return DecisionBasis.FRESH
    if reused:
        return DecisionBasis.RECHECKED if ran_again else DecisionBasis.CARRIED_OVER
    dropped = {Outcome.CODE_REMOVED: previous.outcome is not Outcome.CODE_REMOVED,
               Outcome.UNDECIDED: previous.outcome in (Outcome.CONFIRMED, Outcome.REFUTED)}
    return DecisionBasis.WITHDRAWN if dropped.get(outcome) else DecisionBasis.REDONE


@dataclass(frozen=True, slots=True)
class DeterminationResult(Document):
    """The decision for one claim. Every claim gets one, including claims nothing could examine.

    ``previous`` is the latest earlier decision for the claim. ``evidence_from`` is the decision
    whose evidence was kept or run again; it is older than ``previous`` when code was restored.

    Every outcome is a machine decision. ``checks`` lists what the independent check said, also when
    the claim stays undecided.

    ``facts`` lists what had to be proved about the component's own objects. ``remaining_effects``
    are what a refutation still allows to happen in place of the claimed failure. With
    ``may_abort`` the program may stop, a possible denial of service: that is never shown as safe.
    ``other_versions`` has the evidence for further compiled versions of the function. ``shared`` has
    one entry for each other contract whose functions keep a fact that this decision relies on.
    ``ruled_out_inputs`` has every condition a refutation needs because it leaves out the reported
    input. Every refutation says so, and none needed is an empty list. Other outcomes have ``None``.
    ``standing_assumptions`` is what a refutation takes for granted because it relies on ``facts`` or
    on those under ``shared``. Nobody checks it. A confirmed result relies on no fact.
    ``unchanging`` are the members of the objects' classes for which ``facts`` needs no proof, although the
    contract does not mention them. ``claimed_lines`` is what a refutation's comparisons leave open at the claimed
    place itself.
    """

    SCHEMA: ClassVar[str] = DETERMINATION_RESULT_SCHEMA

    result_id: str
    claim: DocumentRef
    source_kind: ClaimSourceKind
    snapshot: SnapshotRef | None
    outcome: Outcome
    undecided_reason: UndecidedReason | None
    undecided_subject: str | None
    explanation: str
    contract: DocumentRef | None
    model: DocumentRef | None
    proposition: DocumentRef | None
    assumptions: tuple[AssumptionUse, ...]
    correspondence: tuple[CorrespondenceUse, ...]
    checks: tuple[CheckUse, ...]
    satisfiability: SatisfiabilityCheck | None
    proof: ProofEvidence | None
    sensitivity: SensitivityCheck | None
    counterexample: Counterexample | None
    removal: RemovalEvidence | None
    depends_on: tuple[Dependency, ...]
    basis: DecisionBasis
    basis_reason: str
    previous: EarlierDecision | None
    evidence_from: EarlierDecision | None
    cost: Cost
    facts: tuple[FactUse, ...] = ()
    build: BuildUse | None = None
    remaining_effects: tuple[RemainingEffect, ...] = ()
    other_versions: tuple[VersionEvidence, ...] = ()
    shared: tuple[SharedPart, ...] = ()
    ruled_out_inputs: tuple[RuledOutInput, ...] | None = optional_field(None)
    standing_assumptions: tuple[StandingAssumption, ...] = optional_field(())
    unchanging: tuple[UnchangingMember, ...] = optional_field(())
    claimed_lines: ClaimedLines | None = optional_field(None)

    @classmethod
    def from_mapping(cls, raw: Mapping[str, Any]) -> DeterminationResult:
        read = Fields(raw, "result")
        read.schema(cls.SCHEMA)

        def part(name: str, kind: Any) -> Any:
            return read.optional(name, lambda key: kind.from_mapping(read.take(key), f"result.{key}"))

        result = cls(
            read.identifier("result_id"), read_ref(read, "claim"), read.enum("source_kind", ClaimSourceKind),
            part("snapshot", SnapshotRef),
            read.enum("outcome", Outcome),
            read.optional("undecided_reason", lambda name: read.enum(name, UndecidedReason)),
            read.optional("undecided_subject", lambda name: read.text(name, 5000)),
            read.text("explanation", 20_000), part("contract", DocumentRef), part("model", DocumentRef),
            part("proposition", DocumentRef),
            read.items("assumptions", AssumptionUse.from_mapping, limit=MODEL_LIST_LIMIT),
            read.items("correspondence", CorrespondenceUse.from_mapping, limit=100_000),
            read.items("checks", CheckUse.from_mapping, limit=MODEL_LIST_LIMIT),
            part("satisfiability", SatisfiabilityCheck), part("proof", ProofEvidence),
            part("sensitivity", SensitivityCheck), part("counterexample", Counterexample),
            part("removal", RemovalEvidence),
            read_dependencies(read, "depends_on", 1, limit=MODEL_DEPENDENCY_LIMIT), read.enum("basis", DecisionBasis),
            read.text("basis_reason"), part("previous", EarlierDecision), part("evidence_from", EarlierDecision),
            read_cost(read), read.items("facts", FactUse.from_mapping, limit=10_000), part("build", BuildUse),
            read.enums("remaining_effects", RemainingEffect),
            read.items("other_versions", VersionEvidence.from_mapping, limit=64),
            read.optional("shared", lambda name: read.items(name, SharedPart.from_mapping, limit=64)) or (),
            read.optional("ruled_out_inputs", lambda name: read.items(
                name, RuledOutInput.from_mapping, limit=64)),
            read.optional("standing_assumptions", lambda name: read.enums(name, StandingAssumption)) or (),
            _unchanging(read), part("claimed_lines", ClaimedLines),
        )
        read.done()
        _check_uses(result, "result")
        unique_by(result.other_versions, lambda row: row.function_id, "result.other_versions")
        unique_by(result.shared, lambda row: row.contract.id, "result.shared")
        if result.shared and (result.contract is None or result.contract.id in {
                row.contract.id for row in result.shared}):
            raise ValueError("result.shared lists other contracts than the one the decision is about")
        result._check_basis()
        if (result.outcome is Outcome.UNDECIDED) != (result.undecided_reason is not None):
            raise ValueError("result requires undecided_reason exactly when it is undecided")
        if result.undecided_reason is UndecidedReason.WAITING_FOR_RECHECK and result.previous is None:
            raise ValueError("a claim that was never decided cannot be waiting to be checked again")
        if (result.outcome is Outcome.CODE_REMOVED) != (result.removal is not None):
            raise ValueError("result requires removal evidence exactly when its code was removed")
        if result.outcome is Outcome.CODE_REMOVED and (result.snapshot is None or any(
                item is not None for item in (result.contract, result.model, result.proposition, result.proof,
                                              result.counterexample))):
            raise ValueError("a code_removed result requires a snapshot and decides nothing about the issue")
        if result.outcome in (Outcome.CONFIRMED, Outcome.REFUTED) and None in (
                result.snapshot, result.contract, result.model, result.proposition):
            raise ValueError("a decided result requires a snapshot, contract, model and proposition")
        if result.outcome is Outcome.REFUTED and (
                None in (result.proof, result.satisfiability, result.sensitivity)
                or result.counterexample is not None):
            raise ValueError("a refuted result requires proof, satisfiability and sensitivity evidence, "
                             "and no counterexample")
        if result.remaining_effects and result.outcome is not Outcome.REFUTED:
            raise ValueError("only a refutation leaves remaining effects")
        if (result.ruled_out_inputs is None) == (result.outcome is Outcome.REFUTED):
            raise ValueError("a refutation, and nothing else, says which conditions leave out the reported input")
        _check_ruled_out(result, result.ruled_out_inputs or ())
        if result.claimed_lines is not None and result.outcome is not Outcome.REFUTED:
            raise ValueError("only a refutation says what its comparisons leave open at the claimed place")
        relies = result.outcome is Outcome.REFUTED and bool(result.facts or result.shared)
        if bool(result.standing_assumptions) != relies:
            raise ValueError("a refutation that relies on a fact about an object, and nothing else, says what that "
                             "takes for granted")
        if (result.build is None) != (result.proposition is None):
            raise ValueError("result requires the analysed build exactly when it has a proposition")
        if result.outcome is Outcome.CONFIRMED and (result.counterexample is None or result.proof is not None):
            raise ValueError("a confirmed result requires a counterexample and no proof")
        return result

    def _check_basis(self) -> None:
        reused = self.evidence_from is not None
        expected = decision_basis(self.outcome, self.previous, reused=reused, ran_again=self.cost.ran)
        if self.basis is not expected or reused and self.previous is None:
            raise ValueError(f"result basis must be {expected.value} for its earlier decision and cost")
        decided = self.outcome in (Outcome.CONFIRMED, Outcome.REFUTED)
        if decided and self.basis is not DecisionBasis.CARRIED_OVER and not self.cost.ran:
            raise ValueError("a decision that was not carried over must record the container time its "
                             "evidence took")
        if self.evidence_from is None:
            return
        if self.evidence_from.outcome is not self.outcome:
            raise ValueError("a result that keeps earlier evidence must keep its outcome")
        if self.outcome is Outcome.CODE_REMOVED:
            raise ValueError("a removal has to be searched for again in every snapshot")
        if self.basis is DecisionBasis.CARRIED_OVER and (
                self.evidence_from != self.previous or self.cost.model_calls):
            raise ValueError("a carried result must repeat the previous decision at no cost")
        if self.basis is DecisionBasis.RECHECKED and self.outcome is Outcome.UNDECIDED:
            raise ValueError("an undecided result has no evidence to recheck")

    @property
    def run_use(self) -> RunUse:
        """Empty unless the decision rests on a native run, so a refutation never depends on input limits."""
        used = RunUse.of(self.counterexample)
        if used == RunUse() and self.undecided_reason is UndecidedReason.INPUT_LIMITS_NOT_ACCEPTED:
            return RunUse(entry=self.undecided_subject)
        return used

    @property
    def judged(self) -> tuple[AssumptionUse, ...]:
        """What this decision believes about code in the target without a proof, in any contract."""
        return tuple(row for part in (self, *self.shared) for row in part.assumptions
                     if row.support is AssumptionSupport.JUDGED)

    @property
    def carries_over(self) -> bool:
        """Whether no stated difference between the builds touches what this decision rests on."""
        return self.build is not None and not self.build.rests_on and not any(row.rests_on for row in self.shared)

    @property
    def level(self) -> CorrespondenceLevel:
        """The weakest correspondence among the functions the decision covers."""
        return min((row.level for part in (self, *self.shared) for row in part.correspondence),
                   key=lambda level: level.rank, default=CorrespondenceLevel.NONE)

    @property
    def ref(self) -> DocumentRef:
        return DocumentRef.of(self.result_id, self)
