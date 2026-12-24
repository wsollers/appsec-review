"""Closed vocabularies for contracts, generated models, correspondence and determinations."""
from __future__ import annotations

from enum import StrEnum


class AssumptionKind(StrEnum):
    CALLER_OBLIGATION = "caller_obligation"
    LIBRARY_BEHAVIOR = "library_behavior"
    TOOLCHAIN_BEHAVIOR = "toolchain_behavior"
    ENVIRONMENT = "environment"
    CONCURRENCY = "concurrency"
    DATA_INVARIANT = "data_invariant"
    MODEL_ABSTRACTION = "model_abstraction"
    PROGRAM_CODE = "program_code"


# What callers pass, what the component stores and what a library does can be read. The order of threads,
# the environment and the compiler can always do what a finding says.
SHOWN_BY_SOURCE = frozenset({
    AssumptionKind.CALLER_OBLIGATION, AssumptionKind.DATA_INVARIANT, AssumptionKind.LIBRARY_BEHAVIOR})


class Guarantor(StrEnum):
    CALLER = "caller"
    COMPONENT_OWNER = "component_owner"
    LIBRARY = "library"
    TOOLCHAIN = "toolchain"
    OPERATING_SYSTEM = "operating_system"
    DEPLOYMENT = "deployment"
    TRANSLATOR = "translator"


class FormalRole(StrEnum):
    """Whether an assumption is a hypothesis of the proposition or only relied on around it."""

    HYPOTHESIS = "hypothesis"
    AMBIENT = "ambient"


class CheckSubject(StrEnum):
    """What the independent check asks about, one question at a time."""

    LEAN_STATEMENT = "lean_statement"
    ASSUMPTION = "assumption"
    ASSUMPTION_KIND = "assumption_kind"
    REPORTED_INPUT = "reported_input"
    HARNESS = "harness"
    HARNESS_CONDITION = "harness_condition"
    INPUT_LIMITS = "input_limits"
    HARNESS_LIMITS = "harness_limits"
    HARNESS_SETUP = "harness_setup"
    OUTSIDE_ANSWER = "outside_answer"
    FAILURE_CLASS = "failure_class"


class SourceListKind(StrEnum):
    """Which part of the source a question needs to show. The first three have to be complete for a yes."""

    MAY_CHANGE = "may_change"
    CAN_CALL = "can_call"
    CALLER_WITHOUT_SOURCE = "caller_without_source"
    IS_CALLED = "is_called"
    CALLS_CALLER = "calls_caller"
    OTHER_WRITES = "other_writes"
    OTHER_THREADS = "other_threads"
    OTHER = "other"


class FactPart(StrEnum):
    """What a function does for a fact about an object: makes it true, or leaves it true."""

    ESTABLISHED = "established"
    KEPT = "kept"


class AssumptionSupport(StrEnum):
    """What a decision has for an assumption besides its text.

    ``proved`` is a kernel-checked proof about the generated models. ``searched`` means that a search
    of every program found that the project's own code doesn't use what nothing may use. Uses in
    third-party code are listed next to it. ``judged`` means that code in the target could break it and
    only the independent check read that code. ``assumed`` is about something outside the target.
    """

    ASSUMED = "assumed"
    JUDGED = "judged"
    SEARCHED = "searched"
    PROVED = "proved"


class ThirdPartyKind(StrEnum):
    """Where the third-party code is: in a file that the build links, or in a copy in the target's repository."""

    LINKED = "linked"
    BUNDLED = "bundled"


class RemainingEffect(StrEnum):
    """What a refuted claim's proof still allows to happen instead of the claimed failure."""

    MAY_THROW = "may_throw"
    MAY_ABORT = "may_abort"


class StandingAssumption(StrEnum):
    """What code adds to everything that relies on a proof of a certain kind. No author states it and nobody checks it.

    It blocks nothing, but whoever reads the decision has to see it.
    """

    NO_EARLIER_MEMORY_ERROR = "no_earlier_memory_error"

    @property
    def text(self) -> str:
        return ("No memory error happened earlier in the same run of the program. A write that leaves another object, "
                "or goes through a dead pointer, could change an object whose functions all keep the fact about it. "
                "Such an error is a finding of its own.")


class CheckAnswer(StrEnum):
    """Only ``yes`` lets a decision stand."""

    YES = "yes"
    NO = "no"
    CANNOT_TELL = "cannot_tell"


class HarnessEngine(StrEnum):
    """``native`` runs the compiled code on chosen inputs, so it can show a failure and never rule one out."""

    CBMC = "cbmc"
    ESBMC = "esbmc"
    NATIVE = "native"


class AuthorKind(StrEnum):
    DETERMINISTIC = "deterministic"
    MODEL = "model"
    HUMAN = "human"


class FunctionRole(StrEnum):
    ENTRY = "entry"
    INTERNAL = "internal"


class TypeForm(StrEnum):
    """How a library's type behaves. An object is made and destroyed and can own memory."""

    OBJECT = "object"
    VALUE = "value"


class AnswerKind(StrEnum):
    """What a question about a library's object is answered with. A number has no upper limit."""

    TRUTH = "truth"
    NUMBER = "number"
    POINTER = "pointer"
    BITS = "bits64"
    DOUBLE = "double"


class BoundarySource(StrEnum):
    """What says that an assumption describes a compiled function instead of a model."""

    CONTRACT = "contract"
    SETTING = "setting"


class ReturnKind(StrEnum):
    """Why the compiled code of a function is not known to end the program. Only the first two say that it can return."""

    RETURNS = "returns"
    RUNS_OFF_END = "runs_off_end"
    ENDLESS_LOOP = "endless_loop"
    THROWS = "throws"
    JUMPS = "jumps"
    UNKNOWN = "unknown"


class UncaughtKind(StrEnum):
    """Why an exception that leaves a function is not known to end the program at once.

    With ``ends_late`` the program does end, but destructors further down the stack run first.
    """

    HANDLER = "handler"
    ENDS_LATE = "ends_late"
    UNKNOWN_CALLER = "unknown_caller"
    NOT_CALLED = "not_called"
    UNREAD = "unread"
    CALLERS_NOT_CHECKED = "callers_not_checked"
    TERMINATE_HANDLER = "terminate_handler"


class ModelGeneration(StrEnum):
    MECHANICAL = "mechanical"
    AUTHORED = "authored"


class RepresentationKind(StrEnum):
    LLVM_IR = "llvm_ir"
    CLANG_AST = "clang_ast"
    GOTO_PROGRAM = "goto_program"


class RunEnding(StrEnum):
    """How a call can end without undefined behaviour and without returning."""

    NEVER_ENDS = "never_ends"
    ABORTS = "aborts"
    THROWS = "throws"


class ModelErrorKind(StrEnum):
    """Undefined behaviour the generated model returns explicitly."""

    OUT_OF_BOUNDS_READ = "out_of_bounds_read"
    OUT_OF_BOUNDS_WRITE = "out_of_bounds_write"
    NULL_DEREFERENCE = "null_dereference"
    DANGLING_POINTER = "dangling_pointer"
    INVALID_FREE = "invalid_free"
    UNINITIALIZED_READ = "uninitialized_read"
    MISALIGNED_ACCESS = "misaligned_access"
    SIGNED_OVERFLOW = "signed_overflow"
    DIVISION_BY_ZERO = "division_by_zero"
    INVALID_SHIFT = "invalid_shift"
    INVALID_CONVERSION = "invalid_conversion"
    INVALID_POINTER_ARITHMETIC = "invalid_pointer_arithmetic"
    UNREACHABLE_EXECUTED = "unreachable_executed"
    CALLEE_PRECONDITION = "callee_precondition"


class ModelLimitKind(StrEnum):
    """The model stopped without an answer. A proposition never holds on these outcomes."""

    STEP_LIMIT = "step_limit"
    UNSUPPORTED_OPERATION = "unsupported_operation"
    RESOURCE_LIMIT = "resource_limit"


class FunctionModelStatus(StrEnum):
    MODELED = "modeled"
    NOT_MODELED = "not_modeled"


class LimitAccess(StrEnum):
    """What a function does at a place where the model may not notice that a part of an object ends.

    ``address`` goes from a pointer to a member of what it points to, and reads and writes nothing.
    """

    READ = "read"
    WRITE = "write"
    LIBRARY_CALL = "library_call"
    OUTSIDE_CALL = "outside_call"
    ADDRESS = "address"


class NotModeledReason(StrEnum):
    UNSUPPORTED_INSTRUCTION = "unsupported_instruction"
    UNSUPPORTED_TYPE = "unsupported_type"
    UNSUPPORTED_CALL = "unsupported_call"
    INDIRECT_CALL = "indirect_call"
    EXCEPTION_HANDLING = "exception_handling"
    CONCURRENCY = "concurrency"
    FLOATING_POINT = "floating_point"
    INLINE_ASSEMBLY = "inline_assembly"
    UNBOUNDED_RECURSION = "unbounded_recursion"
    SIZE_LIMIT = "size_limit"
    SOURCE_UNAVAILABLE = "source_unavailable"
    DEPENDS_ON_UNMODELED = "depends_on_unmodeled"
    TRANSLATOR_FAILURE = "translator_failure"


class CorrespondenceLevel(StrEnum):
    NONE = "none"
    TESTED = "tested"
    BOUNDED = "bounded"
    PROVEN = "proven"

    @property
    def rank(self) -> int:
        return tuple(CorrespondenceLevel).index(self)


class PropertyTemplate(StrEnum):
    """What the frozen proposition says.

    Each also requires a normal return, or allows an exception or a stop of the program if it says so.
    """

    NO_UNDEFINED_BEHAVIOR = "no_undefined_behavior"
    POSTCONDITION = "postcondition"
    GUARDED_EFFECT = "guarded_effect"
    BOUNDED_OUTPUT = "bounded_output"


class VariantKind(StrEnum):
    KNOWN_VULNERABLE_SNAPSHOT = "known_vulnerable_snapshot"
    GUARD_REMOVED = "guard_removed"
    SEEDED_FAULT = "seeded_fault"


class ReproductionLevel(StrEnum):
    """Where a native run let its input in.

    ``function_harness`` calls any function directly. ``component_entry`` is test code that calls a
    contract function with the entry role, which includes every test executable linked to the
    target. ``program`` is the target's own program, unmodified except for compiler and sanitizer
    flags, with configuration inside the contract's assumptions and input arriving only through an
    outside interface that the contract names.
    """

    FUNCTION_HARNESS = "function_harness"
    COMPONENT_ENTRY = "component_entry"
    PROGRAM = "program"


class FailureClass(StrEnum):
    """What goes wrong, as a finding's text says it. Asked for when neither its rule nor its CWE says so.

    ``failures.py`` says what each one means and which statements would notice it.
    """

    # A statement can cover these.
    OUT_OF_BOUNDS = "out_of_bounds"
    NULL_POINTER = "null_pointer"
    RELEASED_MEMORY = "released_memory"
    UNSET_DATA = "unset_data"
    UNDEFINED_OPERATION = "undefined_operation"
    INVALID_CALL = "invalid_call"
    ENDLESS_LOOP = "endless_loop"
    PROGRAM_STOPS = "program_stops"
    WRONG_VALUE = "wrong_value"
    CHECK_BYPASSED = "check_bypassed"
    OVER_LIMIT = "over_limit"
    # No statement covers these.
    RESOURCE_NOT_RELEASED = "resource_not_released"
    CONCURRENCY = "concurrency"
    EXHAUSTION = "exhaustion"
    INJECTION = "injection"
    ACCESS_POLICY = "access_policy"
    WEAK_PROTECTION = "weak_protection"
    DISCLOSURE = "disclosure"
    SEVERAL_CALLS = "several_calls"
    OTHER = "other"


class Outcome(StrEnum):
    """``code_removed`` says only that the named code is gone, never that the issue was not real."""

    CONFIRMED = "confirmed"
    REFUTED = "refuted"
    UNDECIDED = "undecided"
    CODE_REMOVED = "code_removed"


class DecisionBasis(StrEnum):
    """How a decision relates to the previous one for the same claim."""

    FRESH = "fresh"
    RECHECKED = "rechecked"
    REDONE = "redone"
    CARRIED_OVER = "carried_over"
    WITHDRAWN = "withdrawn"


class UndecidedReason(StrEnum):
    INCOMPLETE_CLAIM = "incomplete_claim"
    NO_CLAIMED_FAILURE = "no_claimed_failure"
    RULE_NOT_MAPPED = "rule_not_mapped"
    NO_COMPONENT_CONTRACT = "no_component_contract"
    SNAPSHOT_MISMATCH = "snapshot_mismatch"
    CODE_NOT_TRACEABLE = "code_not_traceable"
    FUNCTION_NOT_IN_SCOPE = "function_not_in_scope"
    NO_ANSWERING_CONTRACT = "no_answering_contract"
    FUNCTION_NOT_MODELED = "function_not_modeled"
    PROPERTY_NOT_EXPRESSIBLE = "property_not_expressible"
    STOP_NOT_ACCEPTED = "stop_not_accepted"
    UNSET_DATA_NOT_COVERED = "unset_data_not_covered"
    STACK_USE_NOT_MODELED = "stack_use_not_modeled"
    RELEASE_NOT_MODELED = "release_not_modeled"
    CONCURRENCY_NOT_MODELED = "concurrency_not_modeled"
    COST_NOT_MODELED = "cost_not_modeled"
    FAILURE_NOT_COVERED = "failure_not_covered"
    FAILURE_CLASS_NOT_CONFIRMED = "failure_class_not_confirmed"
    MEMBER_BOUNDS_NOT_CHECKED = "member_bounds_not_checked"
    ELEMENT_BOUNDS_NOT_CHECKED = "element_bounds_not_checked"
    USED_PART_NOT_CHECKED = "used_part_not_checked"
    ABSENT_ELEMENT_NOT_CHECKED = "absent_element_not_checked"
    DISPUTED_ASSUMPTION = "disputed_assumption"
    INPUT_NOT_RULED_OUT = "input_not_ruled_out"
    ASSUMPTIONS_NOT_SATISFIABLE = "assumptions_not_satisfiable"
    CORRESPONDENCE_MISSING = "correspondence_missing"
    CORRESPONDENCE_DISAGREES = "correspondence_disagrees"
    CLAIMED_PLACE_NOT_COMPARED = "claimed_place_not_compared"
    NO_PROOF_OR_COUNTEREXAMPLE = "no_proof_or_counterexample"
    RESOURCE_LIMIT = "resource_limit"
    NOT_REACHED = "not_reached"
    STATEMENT_NOT_BOUND = "statement_not_bound"
    STATEMENT_NOT_ACCEPTED = "statement_not_accepted"
    ASSUMPTION_NOT_SUPPORTED = "assumption_not_supported"
    CALLER_WITHOUT_SOURCE = "caller_without_source"
    ASSUMPTION_UNCONFIRMED = "assumption_unconfirmed"
    DESCRIPTION_CONTRADICTED = "description_contradicted"
    DESCRIPTION_TESTS_MISSING = "description_tests_missing"
    MODEL_CONTRADICTED = "model_contradicted"
    NATIVE_RESULT_NOT_MODELED = "native_result_not_modeled"
    INPUTS_NOT_COMPARED = "inputs_not_compared"
    OBJECT_STATE_ASSUMED = "object_state_assumed"
    INTERNAL_FACT_NOT_PROVED = "internal_fact_not_proved"
    CALLERS_NOT_COVERED = "callers_not_covered"
    OTHER_BUILD_NOT_COVERED = "other_build_not_covered"
    OUTSIDE_ANSWER_NOT_SUPPORTED = "outside_answer_not_supported"
    WAITING_FOR_RECHECK = "waiting_for_recheck"
    AXIOM_NOT_ALLOWED = "axiom_not_allowed"
    SENSITIVITY_NOT_SHOWN = "sensitivity_not_shown"
    COUNTEREXAMPLE_NOT_REPRODUCED = "counterexample_not_reproduced"
    COUNTEREXAMPLE_NOT_FROM_ENTRY = "counterexample_not_from_entry"
    MAP_ORDER_NOT_CHECKED = "map_order_not_checked"
    LIBRARY_STATE_NOT_CHECKED = "library_state_not_checked"
    EXCEPTION_MAY_BE_CAUGHT = "exception_may_be_caught"
    INPUT_LIMITS_NOT_ACCEPTED = "input_limits_not_accepted"
    COUNTEREXAMPLE_OUTSIDE_CLAIM = "counterexample_outside_claim"
    CONFLICTING_EVIDENCE = "conflicting_evidence"
    TOOL_FAILURE = "tool_failure"


class BuildComparisonResult(StrEnum):
    """Whether another project of the target makes the same code from a file as the analysed build."""

    SAME = "same"
    DIFFERENT = "different"
    NOT_COMPARED = "not_compared"


class ContainerCheck(StrEnum):
    """A wrong use of a standard container that the models of a manifest report, although the memory is there.

    ``tree_end``: the end of a std::map, multimap, set or multiset is used as an element. That is its value read,
    written or formed a reference to, ``++``, ``erase`` and ``extract`` at the end, and ``--`` at the first element.
    It is reported as invalid pointer arithmetic, or as a null pointer for ``--`` in an empty tree.
    """

    TREE_END = "tree_end"


class DisagreementKind(StrEnum):
    """How the compiled code did something that the model of a function does not do on the same input.

    ``differs``: the model has one run for the input, and the code did something else.
    ``no_matching_run``: the language leaves the result open, and the code did what no tried run of the model did.
    """

    DIFFERS = "differs"
    NO_MATCHING_RUN = "no_matching_run"


class DependencyKind(StrEnum):
    """What a record was derived from. A changed or unknown digest makes the record stale."""

    CLAIM = "claim"
    CONTRACT_FUNCTION = "contract_function"
    ASSUMPTION_TEXT = "assumption_text"
    ASSUMPTION = "assumption"
    MODEL = "model"
    FUNCTION_CLOSURE = "function_closure"
    CLAIMED_CODE = "claimed_code"
    DIRECT_CALLERS = "direct_callers"
    TRANSITIVE_CALLERS = "transitive_callers"
    PROGRAM = "program"
    LIBRARY = "library"
    ENVIRONMENT = "environment"
    TRANSLATOR = "translator"
    SUPPORT_LIBRARY = "support_library"
    LEAN_TOOLCHAIN = "lean_toolchain"
    CORRESPONDENCE = "correspondence"
    STATEMENT = "statement"
    STATEMENT_CHECK = "statement_check"
    FACT_PROOF = "fact_proof"
    CALLER_COVERAGE = "caller_coverage"
    UNCAUGHT_EXCEPTIONS = "uncaught_exceptions"
    OTHER_BUILDS = "other_builds"
    CALLBACKS = "callbacks"
    DESCRIPTION_TESTS = "description_tests"
    MODEL_DISAGREEMENT = "model_disagreement"
    SHARED_FACTS = "shared_facts"
    CHECKER = "checker"
    SETTINGS = "settings"


class DependencyChangeKind(StrEnum):
    ADDED = "added"
    REMOVED = "removed"
    CHANGED = "changed"
    UNKNOWN = "unknown"


class FunctionChangeKind(StrEnum):
    ADDED = "added"
    REMOVED = "removed"
    CHANGED = "changed"
    AFFECTED = "affected"
    UNCHANGED = "unchanged"


class TraceStatus(StrEnum):
    """Where a function of one snapshot is in a later one."""

    PRESENT = "present"
    MOVED = "moved"
    REMOVED = "removed"
    UNKNOWN = "unknown"


class ChangeCause(StrEnum):
    REPRESENTATION = "representation"
    TYPES = "types"
    BUILD = "build"
    CALLEE = "callee"
    DIRECT_CALLERS = "direct_callers"
    INVENTORY_INCOMPLETE = "inventory_incomplete"
    NORMALIZATION = "normalization"
    SOURCE_TEXT_ONLY = "source_text_only"


class ItemKind(StrEnum):
    MODEL = "model"
    CORRESPONDENCE = "correspondence"
    ASSUMPTION = "assumption"
    PROPOSITION = "proposition"
    STATEMENT_CHECK = "statement_check"
    FACT = "fact"
    EVIDENCE = "evidence"
    DECISION = "decision"


class Disposition(StrEnum):
    """``untraceable`` means it could not be shown whether the code is still there."""

    REUSED = "reused"
    GENERATED = "generated"
    REGENERATED = "regenerated"
    INVALIDATED = "invalidated"
    UNTRACEABLE = "untraceable"
    RETIRED = "retired"


class ClaimEndReason(StrEnum):
    """Why a claim has no decision in a round. A source that stops reporting it does not end it."""

    WITHDRAWN_BY_SOURCE = "withdrawn_by_source"
    MERGED = "merged"


class MoveReason(StrEnum):
    """Why a claim is with another component contract than in the previous run, or with none."""

    CONTRACT_ADDED = "contract_added"
    CONTRACT_REMOVED = "contract_removed"
    NO_MODEL = "no_model"
    COVERAGE_CHANGED = "coverage_changed"


class ClaimSourceKind(StrEnum):
    VULNERABILITY_LIST = "vulnerability_list"
    REVIEW_RUN = "review_run"
    SARIF = "sarif"
    HISTORY = "history"


class ClaimGap(StrEnum):
    """Something the source did not supply. A gap never removes the claim."""

    NO_SNAPSHOT = "no_snapshot"
    NO_LOCATION = "no_location"
    NO_FUNCTION = "no_function"
    NO_STATEMENT = "no_statement"
    LOCATION_NOT_IN_SNAPSHOT = "location_not_in_snapshot"
    RULE_NOT_MAPPED = "rule_not_mapped"
    SOURCE_VERSION_NOT_CONFIRMED = "source_version_not_confirmed"  # only a remark: it stops no decision


class ExclusionReason(StrEnum):
    """Why a source record is not a claim. Every excluded record is listed."""

    NOT_A_FINDING = "not_a_finding"
    ABSENT_IN_BASELINE = "absent_in_baseline"
    STATE_NOT_ELIGIBLE = "state_not_eligible"
    UNREADABLE = "unreadable"
