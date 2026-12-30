"""Reviewed C/C++ proof procedures for the ASVS chapters a network service admits (T-5013).

Each procedure binds one pinned ASVS 5.0.0 control (exact upstream text) to one recogniser family of
``c_subjects``. The subject is a complete function (or named type) with the entry and sink lines the
family found; the worker is asked to establish the control's invariant for that function only, citing
the complete function excerpt and any resolved caller/callee excerpts. Recognition is lexical and a
review question, never a verdict, and no procedure here applies to another language.
"""
from __future__ import annotations

from typing import Any, Mapping

from . import c_subjects as c


LANGUAGE = c.LANGUAGE
_ASVS_COMMIT = "5cf9b032440be53ce345ab3c130fda46ba1ce7a2"
_UNKNOWN = (
    "Missing, truncated, redacted, ambiguous, declaration-only or non-resolving evidence cannot "
    "establish a decisive outcome.",
    "An unresolved prerequisite, effective control or alternate path requires cannot_verify only if it could "
    "change the answer: name it and what depends on it. Never assume compliance or infer a failure from absence.",
)
_C_LIMITS = (
    "Recognition is lexical over the complete function: a call is a name followed by a parenthesis, "
    "macro bodies are not scanned and K&R definitions are not recognised; it is not taint analysis.",
    "The complete function is the subject; callers, callees, the compiler, platform libraries and "
    "build flags are context to resolve from accepted evidence, never assumed.",
)
_INPUT_PREREQUISITES = (
    "Resolve where the function's input bytes come from (socket, file, environment, argv, caller) and "
    "which consumer can influence them.",
    "Resolve the length, encoding and termination assumptions the function makes about that input.",
    "Resolve the callers and the guards they apply before this function is reached.",
)
_INPUT_QUESTIONS = (
    "Is every externally influenced value checked against an explicit bound or allowlist before the "
    "named sink uses it?",
    "Can a caller, an alternate verb or an error path reach the sink with an unchecked value?",
    "Does a guard elsewhere (caller, wrapper, compiler hardening) actually dominate the named sink, "
    "or is it only nearby?",
)
_SESSION_PREREQUISITES = (
    "Resolve how the session or token value is created, where it is stored and which operations read, "
    "reset or destroy it.",
    "Resolve the lifetime of the state: creation, use, timeout, termination and reuse after termination.",
    "Resolve whether the value is a secret the client presents or server-side state keyed by connection.",
)
_SESSION_QUESTIONS = (
    "Is the token or identifier dynamically generated per session with a cryptographically secure source, "
    "or static, predictable or derived from client input?",
    "After termination or reset, can the old state or buffer still be reached by the same or another "
    "connection?",
    "Is a timeout or lifetime bound enforced by code, by documentation only, or not at all?",
)
_SIGN_IN_PREREQUISITES = (
    "Resolve which credential, ticket or token the function handles, who issued it and which party can choose it.",
    "Resolve where that credential is verified and whether the result decides what happens next.",
    "Resolve whether the code runs in the client, which its user controls, or in a trusted backend service.",
)
_REQUEST_PREREQUISITES = (
    "Resolve where the message or request comes from and which of its values the sender can choose.",
    "Resolve how the function knows who the sender is: from the authenticated connection, or from the message.",
    "Resolve the checks that dominate the change: in this function, in the functions it calls and in its callers.",
    "Resolve whether the function runs in the trusted service or in the client, which its user controls.",
)
_REQUEST_LIMITS = (
    "A function is recognised by a parameter that says who sent a message, by the names around it and by a call that "
    "changes something. A handler that gets its sender from a global or a member is not recognised.",
    "Which rights the operation needs is a decision of the product; only what the source shows about it counts.",
)
_LOGIN_LIMITS = (
    "A function is recognised by its name and by the names it uses. A check with neutral names, or one that a "
    "platform service makes, is not recognised.",
)
_CRYPTO_PREREQUISITES = (
    "Resolve what the operation protects and against whom. An operation that protects nothing is no failure.",
    "Resolve where the key, the nonce, the salt or the random value comes from, and who can know or choose it.",
    "Resolve which algorithm, mode and parameters are really selected, including a value that a caller passes.",
)
_CRYPTO_LIMITS = (
    "Calls are recognised by the names of widely used libraries and system interfaces. The implementation of the "
    "library, its build options and its version are not shown.",
    "Text that looks like a secret is hidden in the source shown, so a hidden value does not tell whether it is fixed.",
)
_LOG_PREREQUISITES = (
    "Resolve what the function writes, to which stream or facility, and which values of the message "
    "are client-controlled.",
    "Resolve the format string and the arguments bound to it at the named call.",
    "Resolve the callers that route client input into this function.",
)
_LOG_QUESTIONS = (
    "Is the format string a literal, and is client-controlled text encoded or bounded before it reaches "
    "the log?",
    "Does the log entry carry the metadata the control names (when, where, who, what) or only the "
    "message?",
    "Does the function write credentials, tokens or payload bytes that the data's protection level "
    "forbids?",
)
_SILENT_LOG = (
    "A log macro that writes nothing in a build logs nothing there. If no log line of the function writes anything in any "
    "reviewed build, the answer is not_applicable and not satisfied, whatever its arguments are. If a line does write in one "
    "of the builds, judge the lines that do: the question applies.",
)
_SILENT_ERROR = (
    "Internal detail can reach a consumer only if the function hands some out. If no error exit gives out text, an error "
    "object or other data about the error, not by return value, output parameter, message, stored state or exception, but "
    "only a fixed status such as false, a null pointer or a constant code, there is nothing to expose: the answer is "
    "not_applicable and not satisfied, and what callers do with the status does not matter. A log line or assert that only "
    "the operator of the process reads does not change this. If an error exit gives out such data, or passes on what a called "
    "function gives it and that is not shown, judge where it goes: the question applies.",
)
_LOGGED_DATA_PREREQUISITES = (
    "Resolve every value that each log line writes, including what a logged object or context holds. Its name, type and "
    "source are enough where they show what kind of data it is.",
    "Resolve for each value whether it is sensitive in the sense of `static_limits`, and, only if it is, what hides it "
    "before the write.",
)
_LOGGED_DATA_QUESTIONS = (
    "Does a log line write a credential, a key, a token or payment data in clear?",
    "Does it write personal data, such as an account name or an e-mail address, and is a rule of the product known that "
    "forbids this?",
    "Does it write text whose content only a caller or another system decides, or the raw bytes of a packet or payload, and "
    "can that hold such a value?",
)
_LOGGED_DATA_LIMITS = (
    "Sensitive are: credentials (passwords, private or secret keys, one-time codes) and payment data, which must not be "
    "logged; session and access tokens, which may be logged only hashed or masked; and data that a rule of the product "
    "shown in the evidence protects. No other rule is needed, except for personal data.",
    "Not sensitive by themselves are identifiers of objects inside the program, counts, sizes, positions, indexes, flags, "
    "states, result codes, pointers, fixed text, names of files, functions, settings and content of the product, versions, "
    "build data, call stacks, durations and names a user chose for display. They need no masking, and that no classification of "
    "them or masking after the write is shown is no reason for cannot_verify.",
    "The name or identifier of a user's account, an e-mail or network address is personal data. Written in clear without a "
    "shown rule that forbids or allows it, it is no failure of this control and leaves it open: name the value and its line in "
    "the rationale and answer cannot_verify, unless another value makes the control fail.",
    *_SILENT_LOG,
)
_ERROR_PREREQUISITES = (
    "Resolve each error exit of the function: what is returned, what is released, what state is left.",
    "Resolve what the caller does with the error value and what the client is told.",
    "Resolve the failure modes of the external resources the function uses (files, pipes, sockets, "
    "allocations).",
)
_ERROR_QUESTIONS = (
    "Does an error path release what it acquired, or leak, double-release or keep using it?",
    "Is the client-visible message generic, or does it expose internal paths, errno text or memory "
    "contents?",
    "Can an error be ignored so that processing continues as if validation had passed?",
)


def _procedure(control: str, control_text: str, recognizer: str, *, invariant: str, subject_scope: str,
               prerequisites: tuple[str, ...], questions: tuple[str, ...], support: str, contradiction: str,
               satisfied: tuple[str, ...], not_satisfied: tuple[str, ...], cannot_verify: tuple[str, ...] = (),
               static_limits: tuple[str, ...] = ()) -> dict[str, Any]:
    return {
        "family": "ASVS", "version": "5.0.0", "control": control, "control_text": control_text,
        "upstream_commit": _ASVS_COMMIT, "invariant": invariant, "recognizer": recognizer,
        "subject_scope": subject_scope, "prerequisites": prerequisites, "support": support,
        "contradiction": contradiction, "effective_control_questions": questions, "satisfied": satisfied,
        "not_satisfied": not_satisfied, "cannot_verify": _UNKNOWN + cannot_verify,
        "static_limits": _C_LIMITS + static_limits, "language": LANGUAGE,
    }


C_PROCEDURE_FIELDS: tuple[Mapping[str, Any], ...] = (
    _procedure(
        "V1.2.5",
        "Verify that the application protects against OS command injection and that operating system "
        "calls use parameterized OS queries or use contextual command line output encoding.",
        c.COMMAND_SINK,
        invariant="The named function's operating-system command call cannot carry client-influenced text "
                  "into command structure.",
        subject_scope="One complete function containing popen/system/exec*-family, posix_spawn or Windows "
                      "CreateProcess/ShellExecute/WinExec calls; not every process launch in the component.",
        prerequisites=_INPUT_PREREQUISITES,
        questions=_INPUT_QUESTIONS + (
            "Is the command built from a literal and an exec*-style argument vector, or by formatting client "
            "text into a shell string?",),
        support="The command is a fixed literal or an argument vector whose client-influenced elements are "
                "allowlisted or escaped for the shell context, on every path to the call.",
        contradiction="A resolved path formats or concatenates client-influenced text into a string handed to "
                      "a shell interpreter without an effective allowlist or escaping.",
        satisfied=("Cited construction shows a literal command or an exec-style vector with every untrusted "
                   "element bounded by a demonstrated allowlist or escaping at the named call.",
                   "Material callers and alternate paths to this call are resolved."),
        not_satisfied=("Cited source traces a concrete client-influenced value into a shell command string at "
                       "this call.",
                       "The resolved caller path applies no effective allowlist or escaping; the call name alone "
                       "is insufficient."),
        cannot_verify=("An unresolved command buffer or an unknown caller cannot establish separation or injection.",),
    ),
    _procedure(
        "V1.3.3",
        "Verify that data being passed to a potentially dangerous context is sanitized beforehand to enforce "
        "safety measures, such as only allowing characters which are safe for this context and trimming input "
        "which is too long.",
        c.INPUT_ENTRY,
        invariant="The named input-reading function bounds and sanitizes what it reads before handing it to a "
                  "dangerous context.",
        subject_scope="One complete function that reads external input (socket, file, environment, argv); the "
                      "sinks it feeds are named by their own procedures.",
        prerequisites=_INPUT_PREREQUISITES,
        questions=_INPUT_QUESTIONS,
        support="The function bounds the length, terminates the buffer and restricts the characters of what it "
                "reads before any dangerous use on every path.",
        contradiction="A resolved path passes the raw input, or an over-long or unterminated copy of it, to a "
                      "dangerous context without the sanitization the control names.",
        satisfied=("Cited source shows the bound, termination and character restriction applied to the input "
                   "before each dangerous use reachable from this function.",
                   "Material dangerous uses reachable from this function are resolved, not assumed benign."),
        not_satisfied=("Cited source traces raw or over-long input from this function into a dangerous context "
                       "with no effective sanitization on that path.",
                       "The dangerous use and the missing bound are both cited; an input call alone is insufficient."),
    ),
    _procedure(
        "V1.3.10",
        "Verify that format strings which might resolve in an unexpected or malicious way when used are "
        "sanitized before being processed.",
        c.FORMAT_SINK,
        invariant="The named function never lets client-influenced text act as a printf-family format string.",
        subject_scope="One complete function with a printf-family call whose format argument is not a string "
                      "literal.",
        prerequisites=_INPUT_PREREQUISITES + ("Resolve the provenance of the non-literal format argument.",),
        questions=("Is the non-literal format a trusted constant (table, macro, translation) or can a client "
                   "influence it?",
                   "Is the value passed as a format or as a %s argument to a literal format?") + _INPUT_QUESTIONS[1:],
        support="The non-literal format argument is a trusted constant on every path, or client text is passed "
                "only as data to a literal format.",
        contradiction="A resolved path lets client-influenced text reach the format argument of a printf-family "
                      "call.",
        satisfied=("Cited source resolves the format argument to trusted constant text on every path to the "
                   "named call.",
                   "Material callers that could supply the format are resolved."),
        not_satisfied=("Cited source traces client-influenced text into the format argument at the named call.",
                       "The resolved path applies no sanitization; a variable format alone is insufficient without "
                       "its provenance."),
    ),
    _procedure(
        "V1.4.1",
        "Verify that the application uses memory-safe string, safer memory copy and pointer arithmetic to "
        "detect or prevent stack, buffer, or heap overflows.",
        c.COPY_SINK,
        invariant="Every string or memory copy in the named function is bounded by the destination's actual "
                  "capacity.",
        subject_scope="One complete function with strcpy/strcat/sprintf/memcpy/memmove-family copies; not the "
                      "component's memory safety.",
        prerequisites=("Resolve the destination buffer's declaration and capacity for each copy.",
                       "Resolve the length argument or the source's maximum length and where it is checked.",
                       "Resolve callers that choose the length or the source."),
        questions=("Does the copied length derive from the destination capacity, or from the source or client?",
                   "Is the bound checked on the path that reaches the copy (dominating), or only elsewhere?",
                   "Does the copy leave room for the terminator the later code expects?"),
        support="Each copy's length is derived from or checked against the destination capacity on the path to "
                "the copy, including the terminator.",
        contradiction="A resolved path copies a source- or client-chosen length into a destination of smaller or "
                      "unchecked capacity.",
        satisfied=("Cited declarations and control flow bound every copy in the function by the destination "
                   "capacity.",
                   "Material callers that supply lengths or sources are resolved."),
        not_satisfied=("Cited source shows a concrete copy whose length can exceed the destination capacity on a "
                       "resolved path.",
                       "The destination capacity and the unbounded length are both cited; the call name alone is "
                       "insufficient."),
    ),
    _procedure(
        "V1.4.2",
        "Verify that sign, range, and input validation techniques are used to prevent integer overflows.",
        c.ALLOCATION_SIZE,
        invariant="Every computed allocation size in the named function is range-checked before it can wrap.",
        subject_scope="One complete function with a malloc/calloc/realloc/alloca/new[] size that is computed "
                      "rather than constant.",
        prerequisites=("Resolve the integer types and widths of the operands of the size expression.",
                       "Resolve where each operand comes from and whether a client influences it.",
                       "Resolve how the allocation's later uses rely on the computed size."),
        questions=("Can the multiplication or addition wrap in the operand type before the allocation?",
                   "Is a range check applied before the arithmetic, with the right signedness and width?",
                   "Do later copies trust the unwrapped size while the allocation received the wrapped one?"),
        support="The size expression is range-checked or uses overflow-safe arithmetic before the allocation on "
                "every path, and the later uses rely on the same checked size.",
        contradiction="A resolved path lets client-influenced operands wrap the size expression before the "
                      "allocation, with later uses trusting the unwrapped value.",
        satisfied=("Cited source shows the range check or overflow-safe arithmetic dominating the named "
                   "allocation.",
                   "Material operand provenance is resolved."),
        not_satisfied=("Cited source shows a concrete wrap of the size expression reachable with client-influenced "
                       "operands.",
                       "The operand types and the missing check are both cited."),
    ),
    _procedure(
        "V1.4.3",
        "Verify that dynamically allocated memory and resources are released, and that references or pointers "
        "to freed memory are removed or set to null to prevent dangling pointers and use-after-free "
        "vulnerabilities.",
        c.MEMORY_RELEASE,
        invariant="After each release in the named function no path reads, writes or re-releases the freed "
                  "object through a stale pointer.",
        subject_scope="One complete function with free/delete calls; not the component's ownership model.",
        prerequisites=("Resolve the ownership of each pointer the function releases and who else holds it.",
                       "Resolve every use of the pointer after the release within the function and its callers.",
                       "Resolve whether the pointer is reassigned or nulled after the release."),
        questions=("Is the freed pointer used before it is reassigned, including through aliases or struct "
                   "fields?",
                   "Can the function be entered again with the same object after it was released?",
                   "Does an error path release an object the caller also releases?"),
        support="Every release is followed on every path by reassignment or no further use, and no other owner "
                "releases the same object.",
        contradiction="A resolved path uses or re-releases the object after the named release.",
        satisfied=("Cited control flow shows each released pointer reassigned or unused afterwards on every path "
                   "in the function.",
                   "Material aliases and co-owners are resolved."),
        not_satisfied=("Cited source shows a concrete use or second release of the freed object after the named "
                       "release.",
                       "The release and the stale use are both cited."),
    ),
    _procedure(
        "V2.2.1",
        "Verify that input is validated to enforce business or functional expectations for that input. This "
        "should either use positive validation against an allow list of values, patterns, and ranges, or be "
        "based on comparing the input to an expected structure and logical limits according to predefined "
        "rules. For L1, this can focus on input which is used to make specific business or security decisions. "
        "For L2 and up, this should apply to all input.",
        c.INPUT_ENTRY,
        invariant="The named input-reading function validates what it reads against an explicit structure, "
                  "allowlist or range before acting on it.",
        subject_scope="One complete function that reads external input (socket, file, environment, argv).",
        prerequisites=_INPUT_PREREQUISITES,
        questions=_INPUT_QUESTIONS + (
            "Is validation positive (allowlist, structure, range) or only a denylist or a length check?",),
        support="Each externally influenced value is positively validated against an explicit expectation before "
                "the function or its callees act on it.",
        contradiction="A resolved path acts on an externally influenced value with no positive validation.",
        satisfied=("Cited source shows positive validation of each input value before use on every path from "
                   "this function.",
                   "Material uses in callees are resolved, not assumed validated."),
        not_satisfied=("Cited source traces an unvalidated input value from this function into a decision or "
                       "sink.",
                       "The use and the absence of validation on that path are both cited."),
    ),
    _procedure(
        "V5.3.2",
        "Verify that when the application creates file paths for file operations, instead of user-submitted "
        "filenames, it uses internally generated or trusted data, or if user-submitted filenames or file "
        "metadata must be used, strict validation and sanitization must be applied. This is to protect against "
        "path traversal, local or remote file inclusion (LFI, RFI), and server-side request forgery (SSRF) "
        "attacks.",
        c.FILE_PATH,
        invariant="The named function's file paths are trusted or strictly validated before the path operation "
                  "uses them.",
        subject_scope="One complete function with fopen/open/realpath/stat/unlink-family calls on a non-literal "
                      "path.",
        prerequisites=_INPUT_PREREQUISITES + (
            "Resolve how the path is composed and whether canonicalisation precedes the containment check.",),
        questions=("Is the client-supplied component validated (allowlist, no separators or dot segments) or "
                   "canonicalised and checked against the root before the operation?",
                   "Does the containment check compare the canonical path, with a trailing separator, against the "
                   "intended root?",
                   "Does any other path call in the function skip the check that one call applies?"),
        support="Every path operation in the function uses trusted data or a path validated or canonicalised and "
                "contained before the call.",
        contradiction="A resolved path hands a client-influenced path to a file operation without the validation or "
                      "containment the control names.",
        satisfied=("Cited source shows the validation or canonicalisation-and-containment dominating each path "
                   "operation in the function.",
                   "Material callers that supply the path are resolved."),
        not_satisfied=("Cited source traces a client-influenced path into a file operation in this function with "
                       "no effective validation.",
                       "The operation and the missing check are both cited."),
    ),
    _procedure(
        "V7.2.1",
        "Verify that the application performs all session token verification using a trusted, backend service.",
        c.SIGN_IN,
        invariant="The token or credential the named function checks is verified by a trusted backend "
                  "service.",
        subject_scope="One complete function that checks a token, ticket or credential or admits a connection by "
                      "one.",
        prerequisites=_SIGN_IN_PREREQUISITES,
        questions=(
            "Is the token's validity decided by a trusted backend service, or by code its holder controls?",
            "Does the function check the value itself, or only that some value is present?",
            "Can a missing, malformed or rejected token still reach the authenticated path?",
        ),
        support="A trusted backend service verifies the token before the authenticated path is taken.",
        contradiction="A resolved path accepts a token on a client-side or presence-only check, or goes on after "
                      "verification failed.",
        satisfied=("Cited source shows the verification by a trusted backend service and its result deciding the "
                   "path.",
                   "Material paths that skip the verification are resolved."),
        not_satisfied=("Cited source shows an authenticated path taken without that verification.",
                       "The missing or untrusted check and the path are both cited."),
    ),
    _procedure(
        "V7.2.4",
        "Verify that the application generates a new session token on user authentication, including "
        "re-authentication, and terminates the current session token.",
        c.SIGN_IN,
        invariant="The named sign-in ends with a new session token and the previous one no longer works.",
        subject_scope="One complete function that signs a user in, requests a login ticket or token, or takes over "
                      "the session token of a login answer.",
        prerequisites=_SIGN_IN_PREREQUISITES,
        questions=(
            "Is a new session token generated or received on every sign-in and re-authentication?",
            "Is the previous session token terminated where it is accepted, not only replaced in memory?",
            "Can a caller choose or keep the session token across the sign-in?",
        ),
        support="Every sign-in yields a new session token and the previous one is terminated.",
        contradiction="A resolved sign-in keeps the existing session token, or leaves the previous one usable.",
        satisfied=("Cited source shows the new token and the termination of the previous one on the named path.",
                   "Material re-authentication paths are resolved."),
        not_satisfied=("Cited source shows a sign-in that keeps the session token or leaves the previous one "
                       "usable.",
                       "The sign-in and the kept or surviving token are both cited."),
    ),
    _procedure(
        "V7.2.2",
        "Verify that the application uses either self-contained or reference tokens that are dynamically "
        "generated for session management, i.e. not using static API secrets and keys.",
        c.SESSION_STATE,
        invariant="The named session state is identified by a dynamically generated token, not a static value.",
        subject_scope="One complete function or named type that creates, looks up, resets or expires session, "
                      "token or cookie state.",
        prerequisites=_SESSION_PREREQUISITES,
        questions=_SESSION_QUESTIONS,
        support="The session identifier is generated per session at creation and no static key or constant "
                "identifies a session.",
        contradiction="A resolved path identifies the session by a constant, a client-chosen value or a static "
                      "secret.",
        satisfied=("Cited source shows per-session generation of the identifier at the named creation path.",
                   "Material lookup and reset paths are resolved."),
        not_satisfied=("Cited source shows a constant or client-chosen session identifier at the named path.",
                       "The identifier and its static or client origin are both cited."),
        cannot_verify=("A connection-scoped structure with no identifier at all is not a token; the control may "
                       "not apply to it, and that is a scope question, not a failure.",),
    ),
    _procedure(
        "V7.2.3",
        "Verify that if reference tokens are used to represent user sessions, they are unique and generated "
        "using a cryptographically secure pseudo-random number generator (CSPRNG) and possess at least 128 "
        "bits of entropy.",
        c.SESSION_STATE,
        invariant="Any reference token the named session code generates comes from a CSPRNG with at least 128 "
                  "bits of entropy and is unique.",
        subject_scope="One complete function or named type that creates or looks up session, token or cookie "
                      "state.",
        prerequisites=_SESSION_PREREQUISITES,
        questions=_SESSION_QUESTIONS,
        support="The token is drawn from a resolved CSPRNG with at least 128 bits of entropy and checked or "
                "structured for uniqueness.",
        contradiction="A resolved path derives the token from rand()/time/counters/client input or fewer than 128 "
                      "bits.",
        satisfied=("Cited source resolves the generator and width of the token at the named creation path.",
                   "Material alternate creation paths are resolved."),
        not_satisfied=("Cited source shows a weak or predictable token source at the named path.",
                       "The generator call and its width are both cited."),
        cannot_verify=("If no reference token exists the control's premise is unmet; record that, not a failure.",),
    ),
    _procedure(
        "V7.3.1",
        "Verify that there is an inactivity timeout such that re-authentication is enforced according to risk "
        "analysis and documented security decisions.",
        c.SESSION_STATE,
        invariant="The named session state carries and enforces an inactivity timeout.",
        subject_scope="One complete function or named type holding or touching session state.",
        prerequisites=_SESSION_PREREQUISITES,
        questions=_SESSION_QUESTIONS,
        support="Session state records last activity and an inactivity bound is enforced before use.",
        contradiction="Session state has no inactivity record or bound and remains usable indefinitely.",
        satisfied=("Cited source shows the activity timestamp and the enforced bound on the named path.",
                   "Material use paths that bypass the check are resolved."),
        not_satisfied=("Cited source shows session state used with no inactivity bound anywhere on the resolved "
                       "paths.",
                       "The state definition and its uses are both cited."),
    ),
    _procedure(
        "V7.3.2",
        "Verify that there is an absolute maximum session lifetime such that re-authentication is enforced "
        "according to risk analysis and documented security decisions.",
        c.SESSION_STATE,
        invariant="The named session state carries and enforces an absolute lifetime bound.",
        subject_scope="One complete function or named type holding or touching session state.",
        prerequisites=_SESSION_PREREQUISITES,
        questions=_SESSION_QUESTIONS,
        support="Session state records creation time and an absolute lifetime is enforced before use.",
        contradiction="Session state has no creation record or lifetime bound and remains usable indefinitely.",
        satisfied=("Cited source shows the creation timestamp and the enforced bound on the named path.",
                   "Material use paths that bypass the check are resolved."),
        not_satisfied=("Cited source shows session state used with no lifetime bound anywhere on the resolved "
                       "paths.",
                       "The state definition and its uses are both cited."),
    ),
    _procedure(
        "V7.4.1",
        "Verify that when session termination is triggered (such as logout or expiration), the application "
        "disallows any further use of the session. For reference tokens or stateful sessions, this means "
        "invalidating the session data at the application backend. Applications using self-contained tokens "
        "will need a solution such as maintaining a list of terminated tokens, disallowing tokens produced "
        "before a per-user date and time or rotating a per-user signing key.",
        c.SESSION_STATE,
        invariant="After the named termination or reset, the session's data cannot be used again.",
        subject_scope="One complete function or named type that terminates, resets or closes session state.",
        prerequisites=_SESSION_PREREQUISITES,
        questions=_SESSION_QUESTIONS + (
            "Between release and reallocation of session buffers, is the released memory written or read?",),
        support="Termination invalidates the backend state and no path uses the state or its buffers afterwards.",
        contradiction="A resolved path uses, writes or re-releases session data or buffers after termination or "
                      "reset.",
        satisfied=("Cited control flow shows invalidation followed by no further use on every path.",
                   "Material callers that hold the session after termination are resolved."),
        not_satisfied=("Cited source shows a concrete use of session data or buffers after the named termination "
                       "or reset.",
                       "The termination and the later use are both cited."),
    ),
    _procedure(
        "V16.2.1",
        "Verify that each log entry includes necessary metadata (such as when, where, who, what) that would "
        "allow for a detailed investigation of the timeline when an event happens.",
        c.LOG_SINK,
        invariant="Each log entry the named function writes carries the metadata an investigation needs.",
        subject_scope="One complete logging function or a function that calls one.",
        prerequisites=_LOG_PREREQUISITES,
        questions=_LOG_QUESTIONS,
        support="The entry records time, origin, actor and event, directly or through the resolved logging "
                "facility.",
        contradiction="The entry is the bare message with no time, origin, actor or event metadata, and the "
                      "facility adds none.",
        satisfied=("Cited source or the resolved facility shows the metadata attached to each entry written by "
                   "the function.",
                   "The facility's behaviour is resolved from accepted evidence, not assumed."),
        not_satisfied=("Cited source shows a bare message written with no metadata and a facility that adds "
                       "none.",
                       "Both the write and the facility are cited."),
        static_limits=_SILENT_LOG,
    ),
    _procedure(
        "V16.2.5",
        "Verify that when logging sensitive data, the application enforces logging based on the data's "
        "protection level. For example, it may not be allowed to log certain data, such as credentials or "
        "payment details. Other data, such as session tokens, may only be logged by being hashed or masked, "
        "either in full or partially.",
        c.LOG_SINK,
        invariant="The named function writes no credential or payment data to the log, and a token only hashed or "
                  "masked.",
        subject_scope="One complete logging function or a function that calls one.",
        prerequisites=_LOGGED_DATA_PREREQUISITES,
        questions=_LOGGED_DATA_QUESTIONS,
        support="Every value the function logs is of a kind that is neither sensitive nor personal data, or is hashed or "
                "masked before the write, or is personal data that a shown rule of the product allows.",
        contradiction="A log line writes a credential, payment data or an unmasked token.",
        satisfied=("Each logged value is named with the kind of data it is, as its cited name, type or source shows, "
                   "and none is sensitive or personal data, or the cited code hashes or masks it, or a cited rule of the "
                   "product allows this personal data.",),
        not_satisfied=("Cited source shows a credential, payment data or an unmasked token written by the named log "
                       "line.",
                       "Both what the value is and the write are cited."),
        cannot_verify=("A value that its name, type or source allows to be sensitive, such as text that a caller passes in or "
                       "the raw bytes of a packet: name the value and what it can hold.",
                       "Personal data in clear without a shown rule of the product that forbids or allows it: name the value "
                       "and its line.",
                       "Nothing else leaves this open."),
        static_limits=_LOGGED_DATA_LIMITS,
    ),
    _procedure(
        "V16.3.1",
        "Verify that all authentication operations are logged, including successful and unsuccessful attempts. "
        "Additional metadata, such as the type of authentication or factors used, should also be collected.",
        c.SIGN_IN,
        invariant="The named authentication operation is logged whether it succeeds or fails.",
        subject_scope="One complete function that signs a user in, admits a connection or checks a credential; not "
                      "the log itself.",
        prerequisites=_SIGN_IN_PREREQUISITES + (
            "Resolve whether the function, its callers or its completion handler writes the log entry.",),
        questions=(
            "Is a successful attempt logged, with who and by which type of authentication?",
            "Is every failed attempt logged, including early returns, exceptions and rejected credentials?",
            "Is the log written where the person signing in cannot suppress it?",
        ),
        support="Both outcomes of the named operation reach a resolved log write with that metadata.",
        contradiction="A resolved success or failure path of the operation ends without any log entry.",
        satisfied=("Cited source shows the log write for success and for each failure path.",
                   "Material callers and completion handlers are resolved."),
        not_satisfied=("Cited source shows an authentication outcome that no resolved code logs.",
                       "The outcome and the path without a log write are both cited."),
    ),
    _procedure(
        "V16.3.4",
        "Verify that the application logs unexpected errors and security control failures such as backend TLS "
        "failures.",
        c.ERROR_PATH,
        invariant="Each unexpected error exit of the named function is logged.",
        subject_scope="One complete function with error exits (error returns, aborts, exceptions).",
        prerequisites=_ERROR_PREREQUISITES,
        questions=_ERROR_QUESTIONS + (
            "Is each unexpected error path recorded by a log call, or returned silently to the caller?",),
        support="Every unexpected error exit in the function records the failure through a resolved logging "
                "facility, directly or in the resolved caller.",
        contradiction="A resolved unexpected error exit is silent in the function and in every resolved caller.",
        satisfied=("Cited source shows the log call on each unexpected error path or in its resolved caller.",),
        not_satisfied=("Cited source shows an unexpected error path with no log call in the function or its "
                       "resolved callers.",
                       "The error exit and the callers are both cited."),
    ),
    _procedure(
        "V16.4.1",
        "Verify that all logging components appropriately encode data to prevent log injection.",
        c.LOG_SINK,
        invariant="Client-influenced text reaches the log only through a literal format and after encoding or "
                  "bounding.",
        subject_scope="One complete logging function or a function that calls one.",
        prerequisites=_LOG_PREREQUISITES,
        questions=_LOG_QUESTIONS,
        support="The log call uses a literal format, and client text is encoded (newlines, control characters) "
                "or bounded before the write.",
        contradiction="A resolved path writes client-influenced text as the format or unencoded into the log.",
        satisfied=("Cited source shows the literal format and the encoding or bound on each client-influenced "
                   "value at the named write.",),
        not_satisfied=("Cited source traces unencoded client text, or client text as the format, into the named "
                       "write.",
                       "The provenance and the write are both cited."),
        static_limits=_SILENT_LOG,
    ),
    _procedure(
        "V16.5.1",
        "Verify that a generic message is returned to the consumer when an unexpected or security-sensitive "
        "error occurs, ensuring no exposure of sensitive internal system data such as stack traces, queries, "
        "secret keys, and tokens.",
        c.ERROR_PATH,
        invariant="The named function's error exits expose no internal detail to the consumer.",
        subject_scope="One complete function with error exits.",
        prerequisites=_ERROR_PREREQUISITES,
        questions=_ERROR_QUESTIONS,
        support="Each error exit returns or sends a generic status and no internal path, errno text, buffer "
                "contents or secret.",
        contradiction="A resolved error path sends internal detail (paths, errno text, memory contents, secrets) "
                      "to the consumer.",
        satisfied=("Cited source shows each error exit's consumer-visible output to be generic.",
                   "Material callers that translate the error for the consumer are resolved."),
        not_satisfied=("Cited source shows internal detail sent to the consumer on a resolved error path.",
                       "The error exit and the send are both cited."),
        static_limits=_SILENT_ERROR,
    ),
    _procedure(
        "V16.5.3",
        "Verify that the application fails gracefully and securely, including when an exception occurs, "
        "preventing fail-open conditions such as processing a transaction despite errors resulting from "
        "validation logic.",
        c.ERROR_PATH,
        invariant="Each error exit of the named function stops the operation and leaves no acquired resource or "
                  "partial state behind.",
        subject_scope="One complete function with error exits.",
        prerequisites=_ERROR_PREREQUISITES,
        questions=_ERROR_QUESTIONS,
        support="Every error exit releases what the function acquired and the caller does not continue the "
                "operation on the error value.",
        contradiction="A resolved error path leaks or corrupts state, or the caller proceeds as if the operation "
                      "succeeded.",
        satisfied=("Cited control flow shows release and a stopping error value on each error path, and the "
                   "resolved caller honours it.",),
        not_satisfied=("Cited source shows a fail-open continuation or a leaked/corrupted resource on a resolved "
                       "error path.",
                       "The error exit and the continuation are both cited."),
    ),
    _procedure(
        "V1.2.4",
        "Verify that data selection or database queries (e.g., SQL, HQL, NoSQL, Cypher) use parameterized "
        "queries, ORMs, entity frameworks, or are otherwise protected from SQL Injection and other database "
        "injection attacks. This is also relevant when writing stored procedures.",
        c.SQL_SINK,
        invariant="Each SQL text that the named function executes or prepares has a structure that no externally "
                  "influenced value can change.",
        subject_scope="One complete function with calls that execute or prepare an SQL text which is not visibly "
                      "constant. Calls with a constant text and the execution of an already prepared statement are "
                      "not listed.",
        prerequisites=_INPUT_PREREQUISITES + (
            "Resolve how the query argument of each named call is built in this function: constant text, "
            "concatenation, a format call, a stream, or a value that the caller or another function supplies. "
            "query_lines, where given, are lines that declare, assign or extend a variable of that argument; they "
            "are a reading aid and can be incomplete.",
            "Resolve what a helper does with its arguments: whether it binds them or inserts them into the text.",
        ),
        questions=_INPUT_QUESTIONS + (
            "Does any value reach the text by concatenation, a format call or a stream, or do all values go "
            "through placeholders and bound parameters?",
            "If a table, column or sort name is variable, does it come from a fixed allowlist?",
            "If a value is escaped instead of bound, does the escaping fit the connection's character set and is "
            "the value inside quotes?",
        ),
        support="The text is made only of constants, allowlisted names and values whose type cannot carry SQL, and "
                "every other value is bound or correctly escaped, on every path to the call.",
        contradiction="A resolved path puts externally influenced text into the SQL text without binding, an "
                      "allowlist or fitting escaping.",
        satisfied=("Cited construction shows the complete text of each named call and that no external value is "
                   "part of its structure.",
                   "Material callers and helpers that supply or change the text are resolved."),
        not_satisfied=("Cited source traces a concrete externally influenced value into the SQL text of a named "
                       "call.",
                       "The resolved path has no effective binding, allowlist or escaping; concatenation alone is "
                       "insufficient."),
        cannot_verify=("A text that comes from an unresolved caller, helper, member or macro cannot establish "
                       "separation or injection.",),
        static_limits=("SQL calls are recognised by client function name, by database method name, or by an object "
                       "or namespace whose name says database. Other wrappers, and statement objects that take "
                       "the text in a constructor, are not recognised.",),
    ),
    _procedure(
        "V8.2.1",
        "Verify that the application ensures that function-level access is restricted to consumers with explicit "
        "permissions.",
        c.REMOTE_REQUEST,
        invariant="The named function carries out its operation only for a sender who is allowed to use it.",
        subject_scope="One complete function that carries out an operation for a remote sender.",
        prerequisites=_REQUEST_PREREQUISITES,
        questions=(
            "Is the operation meant for every signed-in sender, or only for some role, state or relation?",
            "Is that right decided from state the service holds, before the operation has an effect?",
            "Can a sender reach the operation without that right, for example before sign-in or in another state?",
        ),
        support="A check on state the service holds decides whether this sender may use the operation, before any "
                "effect.",
        contradiction="A resolved path carries out a restricted operation for a sender whose right to it is not "
                      "checked.",
        satisfied=("Cited source shows the check, what it is based on, and that it dominates the operation's effect.",
                   "The source shows which senders are allowed, or that the operation is open to every sender."),
        not_satisfied=("Cited source shows that the operation is restricted and that a sender without the right "
                       "reaches its effect.",
                       "The callers and called functions that could hold the check are resolved."),
        static_limits=_REQUEST_LIMITS,
    ),
    _procedure(
        "V8.2.2",
        "Verify that the application ensures that data-specific access is restricted to consumers with explicit "
        "permissions to specific data items to mitigate insecure direct object reference (IDOR) and broken object "
        "level authorization (BOLA).",
        c.REMOTE_REQUEST,
        invariant="The named function acts on an object that the sender names only if the sender has a right to that "
                  "object.",
        subject_scope="One complete function that acts, for a remote sender, on an object that the sender names by an "
                      "identifier, handle or index.",
        prerequisites=_REQUEST_PREREQUISITES,
        questions=(
            "Which object does the sender's identifier select, and whose objects can it select?",
            "Is the object looked up among the sender's own objects, or is its owner or access right compared with "
            "the sender before it is used?",
            "Can another sender's object be read, changed, moved or destroyed with a chosen identifier?",
        ),
        support="The selected object is tied to the sender by its lookup or by an ownership or access check before "
                "it is used.",
        contradiction="A resolved path uses an object that the sender selected without tying it to the sender.",
        satisfied=("Cited source shows the lookup or check that ties the object to the sender and dominates its use.",
                   "Every identifier of the message that the function uses is covered."),
        not_satisfied=("Cited source shows the sender's identifier selecting an object that is used without such a "
                       "lookup or check.",
                       "The callers and called functions that could hold the check are resolved, and the object can "
                       "belong to somebody else."),
        cannot_verify=("If the lookup is in a function that is not shown, whether it is limited to the sender's own "
                       "objects is unknown.",),
        static_limits=_REQUEST_LIMITS,
    ),
    _procedure(
        "V8.3.1",
        "Verify that the application enforces authorization rules at a trusted service layer and doesn't rely on "
        "controls that an untrusted consumer could manipulate, such as client-side JavaScript.",
        c.REMOTE_REQUEST,
        invariant="The named function does not rely on a value that the sender claims where the service must decide.",
        subject_scope="One complete function that acts, for a remote sender, on a claimed value such as an amount, a "
                      "price, a position, an owner or a role.",
        prerequisites=_REQUEST_PREREQUISITES,
        questions=(
            "Which values of the message decide what the sender gets, pays, reaches or may do?",
            "Does the service compute or check each of them from its own state, or does it take the sender's word?",
            "Is there a check that exists only in the client that sends the message?",
        ),
        support="The service computes or checks the claimed value from its own state before it has an effect.",
        contradiction="A resolved path lets a value that the sender claims decide a right, a cost or a result without "
                      "a check by the service.",
        satisfied=("Cited source shows the service's own check or computation, and that it dominates the effect.",
                   "Every claimed value that has an effect is covered."),
        not_satisfied=("Cited source shows the claimed value reaching its effect without a check by the service.",
                       "The callers and called functions that could hold the check are resolved."),
        static_limits=_REQUEST_LIMITS,
    ),
    _procedure(
        "V6.3.1",
        "Verify that controls to prevent attacks such as credential stuffing and password brute force are "
        "implemented according to the application's security documentation.",
        c.LOGIN_CHECK,
        invariant="Somebody who tries many passwords or codes at the named check is slowed down or stopped.",
        subject_scope="One complete function that decides whether a password, a passcode or a one-time code is right.",
        prerequisites=_SIGN_IN_PREREQUISITES,
        questions=(
            "Can a remote party reach this check again and again with other values?",
            "Which code counts failed tries for the account or the sender, and what happens at the limit?",
            "Can the counter be avoided, for example with a new connection or another account name?",
        ),
        support="Failed tries are counted by the service and a limit, a delay or a lock applies before the next check.",
        contradiction="A resolved path lets a remote party repeat the check without a limit.",
        satisfied=("Cited source shows the count of failed tries and the limit that dominates the check.",
                   "The paths that reach the check are resolved."),
        not_satisfied=("Cited source shows that a remote party can repeat the check.",
                       "The callers and called functions that could hold the limit are resolved and have none."),
        cannot_verify=("If the limit could be in a caller or in a service that is not shown, it is unknown.",),
        static_limits=_LOGIN_LIMITS,
    ),
    _procedure(
        "V6.3.2",
        "Verify that default user accounts (e.g., \"root\", \"admin\", or \"sa\") are not present in the "
        "application or are disabled.",
        c.LOGIN_CHECK,
        invariant="The named sign-in accepts no account that is built into the program.",
        subject_scope="One complete function of a sign-in that uses a fixed, well-known user name.",
        prerequisites=_SIGN_IN_PREREQUISITES,
        questions=(
            "Is the fixed name used to sign in, or only to refuse, display or describe an account?",
            "Is it accepted with a fixed or an empty password, or without any check?",
            "Is this code part of the reviewed builds, and which setting enables it?",
        ),
        support="The fixed name gives no access: it is refused, disabled or only a label.",
        contradiction="A resolved path signs somebody in under the built-in account.",
        satisfied=("Cited source shows that the fixed name cannot be used to sign in.",),
        not_satisfied=("Cited source shows the sign-in with the built-in account and what enables it.",),
        static_limits=_LOGIN_LIMITS,
    ),
    _procedure(
        "V6.3.4",
        "Verify that, if the application includes multiple authentication pathways, there are no undocumented"
        " pathways and that security controls and authentication strength are enforced consistently.",
        c.LOGIN_CHECK,
        invariant="No path of the named sign-in admits somebody with less proof than the normal path asks for.",
        subject_scope="One complete function that signs somebody in and names a way around the normal check, such as a "
                      "guest, offline, debug or fake sign-in.",
        prerequisites=_SIGN_IN_PREREQUISITES,
        questions=(
            "What selects the other path: a build option, a setting, a command line or something the remote party sends?",
            "Which proof of identity does the normal path need that the other one does not?",
            "Can the other path be reached in the reviewed builds, and what may somebody do who used it?",
        ),
        support="The other path needs the same proof, or it cannot be reached in the reviewed builds, or it gives no "
                "more than an unknown user has.",
        contradiction="A resolved path signs somebody in with less proof than the normal path needs.",
        satisfied=("Cited source shows what each path needs and that the weaker one cannot be reached or gives nothing.",),
        not_satisfied=("Cited source shows the weaker path, what selects it, and that it can be reached.",
                       "What the path gives to the user is cited."),
        cannot_verify=("If a setting or a build option that is not shown selects the path, whether it can be reached is "
                       "unknown.",),
        static_limits=_LOGIN_LIMITS,
    ),
    _procedure(
        "V6.8.1",
        "Verify that, if the application supports multiple identity providers (IdPs), the user's identity "
        "cannot be spoofed via another supported identity provider (eg. by using the same user identifier). "
        "The standard mitigation would be for the application to register and identify the user using a "
        "combination of the IdP ID (serving as a namespace) and the user's ID in the IdP.",
        c.LOGIN_CHECK,
        invariant="Users of two identity providers with the same user id are never taken for the same user.",
        subject_scope="One complete function that names, looks up or signs in a user by a user id and an identity "
                      "provider or platform.",
        prerequisites=_SIGN_IN_PREREQUISITES,
        questions=(
            "Is the user looked up by provider and user id together, or by the user id alone?",
            "Who chooses the provider value: the sender, or the service that checked the proof of identity?",
            "Does the check of the proof use the same provider value as the lookup?",
        ),
        support="Provider and user id together identify the user, and the provider is the one that vouched for the user.",
        contradiction="A resolved path identifies the user by the user id alone or by a provider that the sender claims.",
        satisfied=("Cited source shows the combined identity at the lookup and where the provider value comes from.",),
        not_satisfied=("Cited source shows a lookup without the provider, or with a provider that was not checked.",
                       "The source shows that more than one provider is supported."),
        cannot_verify=("If the service that maps the user is not shown, how it uses the provider is unknown.",),
        static_limits=_LOGIN_LIMITS,
    ),
    _procedure(
        "V6.8.2",
        "Verify that the presence and integrity of digital signatures on authentication assertions (for "
        "example on JWTs or SAML assertions) are always validated, rejecting any assertions that are unsigned"
        " or have invalid signatures.",
        c.LOGIN_CHECK,
        invariant="The named function trusts nothing in a ticket or token before its signature is found valid.",
        subject_scope="One complete function that reads, decodes or checks a login ticket, an identity token or another "
                      "signed proof of identity.",
        prerequisites=_SIGN_IN_PREREQUISITES,
        questions=(
            "Is the signature or the authentication tag checked, with a key of the issuer and a fixed algorithm?",
            "Is a value from the ticket used before that check, or although the check failed?",
            "Is a ticket without a signature, or one that is out of date, refused?",
        ),
        support="The signature is checked with the issuer's key before any value of the ticket is used, and failure ends "
                "the sign-in.",
        contradiction="A resolved path uses values of a ticket whose signature is missing, not checked or wrong.",
        satisfied=("Cited source shows the check and that it dominates every use of the ticket.",
                   "The path of a failed check is cited."),
        not_satisfied=("Cited source shows a use of the ticket without a check, or after a failed one.",
                       "The callers and called functions that could hold the check are resolved."),
        cannot_verify=("If a platform service that is not shown checks the ticket, the result is unknown.",),
        static_limits=_LOGIN_LIMITS,
    ),
    _procedure(
        "V11.2.1",
        "Verify that industry-validated implementations (including libraries and hardware-accelerated "
        "implementations) are used for cryptographic operations.",
        c.CRYPTOGRAPHY,
        invariant="Data that needs protection is not protected by a cipher the program made itself.",
        subject_scope="One complete function that changes data with a cipher or an obfuscation of its own.",
        prerequisites=_CRYPTO_PREREQUISITES,
        questions=(
            "Which data goes through this function, and does its secrecy or integrity matter to anybody?",
            "Is it a known algorithm in a well-tested implementation, or one written for this program?",
            "Does another, approved protection apply to the same data?",
        ),
        support="The data needs no protection, or an approved implementation protects it as well.",
        contradiction="A resolved path relies on the home-made cipher to protect a secret or a decision.",
        satisfied=("Cited source shows what the data is and that nothing relies on this function to protect it.",),
        not_satisfied=("Cited source shows the home-made cipher and the secret or decision that relies on it.",),
        cannot_verify=("If the data that goes through the function is not known, whether it needs protection is unknown.",),
        static_limits=_CRYPTO_LIMITS,
    ),
    _procedure(
        "V11.2.4",
        "Verify that all cryptographic operations are constant-time, with no 'short-circuit' operations in "
        "comparisons, calculations, or returns, to avoid leaking information.",
        c.CRYPTOGRAPHY,
        invariant="The time of the named comparison does not tell how much of a secret value was right.",
        subject_scope="One complete function that compares a secret, a message authentication code or a signature.",
        prerequisites=_CRYPTO_PREREQUISITES,
        questions=(
            "Does the comparison stop at the first difference, as memcmp and strcmp do?",
            "Can a remote party send chosen values to it many times and measure the answer?",
            "Is the compared value secret, and does it stay the same between tries?",
        ),
        support="The comparison takes the same time for every value, or its time tells nothing useful.",
        contradiction="A comparison that stops early decides about a secret that a remote party can try repeatedly.",
        satisfied=("Cited source shows a comparison in constant time, or why its time tells nothing.",),
        not_satisfied=("Cited source shows the early end, the secret value and how a remote party reaches it.",),
        static_limits=_CRYPTO_LIMITS,
    ),
    _procedure(
        "V11.3.1",
        "Verify that insecure block modes (e.g., ECB) and weak padding schemes (e.g., PKCS#1 v1.5) are not "
        "used.",
        c.CRYPTOGRAPHY,
        invariant="The named function does not encrypt with the block mode ECB or the padding of PKCS#1 v1.5.",
        subject_scope="One complete function that names the block mode ECB or the encryption padding of PKCS#1 v1.5.",
        prerequisites=_CRYPTO_PREREQUISITES,
        questions=(
            "Is the mode or padding used for encryption here, or only compared, listed or refused?",
            "Does it encrypt more than one block of data that somebody can choose or see?",
            "Is it the building block of an approved mode, such as counter mode?",
        ),
        support="The weak mode or padding is not used for encryption, or is only a part of an approved mode.",
        contradiction="A resolved path encrypts data with the weak mode or padding.",
        satisfied=("Cited source shows the mode or padding really used and that it is approved.",),
        not_satisfied=("Cited source shows data encrypted with the weak mode or padding, and what the data is.",),
        static_limits=_CRYPTO_LIMITS,
    ),
    _procedure(
        "V11.3.2",
        "Verify that only approved ciphers and modes such as AES with GCM are used.",
        c.CRYPTOGRAPHY,
        invariant="The named function encrypts with an approved cipher and mode, a secret key and a nonce that is never "
                  "used twice.",
        subject_scope="One complete function that encrypts data with a library or system interface.",
        prerequisites=_CRYPTO_PREREQUISITES,
        questions=(
            "Which cipher, mode and key length are used, and who selects them?",
            "Is the key fixed in the program or the same for everybody?",
            "Is the nonce or initialization vector new for each message under the same key?",
        ),
        support="The cipher and mode are approved, the key is not fixed in the program and the nonce does not repeat.",
        contradiction="A resolved path encrypts with a weak cipher, a fixed key or a repeated nonce.",
        satisfied=("Cited source shows the cipher and mode, where the key comes from and how the nonce is made.",),
        not_satisfied=("Cited source shows the weak cipher, the fixed key or the repeated nonce at the named call.",),
        cannot_verify=("If a caller selects the cipher or gives the key or nonce and is not shown, they are unknown.",),
        static_limits=_CRYPTO_LIMITS,
    ),
    _procedure(
        "V11.3.3",
        "Verify that encrypted data is protected against unauthorized modification preferably by using an "
        "approved authenticated encryption method or by combining an approved encryption method with an "
        "approved MAC algorithm.",
        c.CRYPTOGRAPHY,
        invariant="The named function gives out decrypted data only after it is known to be unchanged.",
        subject_scope="One complete function that decrypts data with a library or system interface.",
        prerequisites=_CRYPTO_PREREQUISITES,
        questions=(
            "Is the data authenticated, by the mode itself or by a message authentication code or signature?",
            "Is that check made before the decrypted data is used, and does a failure stop its use?",
            "Can somebody else change the encrypted data between its writer and this function?",
        ),
        support="The authentication is checked before the data is used, and a failure is an error for the caller.",
        contradiction="A resolved path uses decrypted data that was not authenticated or whose check failed.",
        satisfied=("Cited source shows the authentication check and what happens when it fails.",),
        not_satisfied=("Cited source shows decrypted data that is used without the check or after its failure.",
                       "The source shows that somebody else can change the encrypted data."),
        cannot_verify=("If a caller could authenticate the data and is not shown, the protection is unknown.",),
        static_limits=_CRYPTO_LIMITS,
    ),
    _procedure(
        "V11.4.1",
        "Verify that only approved hash functions are used for general cryptographic use cases, including "
        "digital signatures, HMAC, KDF, and random bit generation. Disallowed hash functions, such as MD5, "
        "must not be used for any cryptographic purpose.",
        c.CRYPTOGRAPHY,
        invariant="The named function protects a value with an approved hash function.",
        subject_scope="One complete function that hashes with a key, or hashes a secret, a token or data to be signed.",
        prerequisites=_CRYPTO_PREREQUISITES,
        questions=(
            "Which hash function is used, and who selects it?",
            "Does something rely on it: a signature, a message authentication code, a key or a token?",
            "If a key is mixed in, is it done as an approved HMAC, and where does the key come from?",
        ),
        support="An approved hash function is used, or nothing relies on the hash for protection.",
        contradiction="A resolved path relies on MD5, SHA-1 or a hash of its own to protect something.",
        satisfied=("Cited source shows the hash function used and what relies on it.",),
        not_satisfied=("Cited source shows the disallowed hash function and the protection that relies on it.",),
        static_limits=_CRYPTO_LIMITS,
    ),
    _procedure(
        "V11.4.2",
        "Verify that passwords are stored using an approved, computationally intensive, key derivation "
        "function (also known as a \"password hashing function\"), with parameter settings configured based on "
        "current guidance. The settings should balance security and performance to make brute-force attacks "
        "sufficiently challenging for the required level of security.",
        c.CRYPTOGRAPHY,
        invariant="A stored password is hashed so slowly that guessing it is not practical.",
        subject_scope="One complete function that hashes a password.",
        prerequisites=_CRYPTO_PREREQUISITES,
        questions=(
            "Is the result stored or compared with a stored value, or is it used for something else?",
            "Is the function a password hash such as Argon2, scrypt, bcrypt or PBKDF2, with which work factor?",
            "Is there a salt of its own for each password?",
        ),
        support="A password hash with a sufficient work factor and a salt for each password is used.",
        contradiction="A resolved path stores or checks a password with a fast hash, or without a salt.",
        satisfied=("Cited source shows the password hash, its work factor and the salt.",),
        not_satisfied=("Cited source shows the fast or unsalted hash and that its result is stored or checked.",),
        static_limits=_CRYPTO_LIMITS,
    ),
    _procedure(
        "V11.4.4",
        "Verify that the application uses approved key derivation functions with key stretching parameters "
        "when deriving secret keys from passwords. The parameters in use must balance security and "
        "performance to prevent brute-force attacks from compromising the resulting cryptographic key.",
        c.CRYPTOGRAPHY,
        invariant="A key made from a password costs so much work that guessing the password is not practical.",
        subject_scope="One complete function that derives a key from a password.",
        prerequisites=_CRYPTO_PREREQUISITES,
        questions=(
            "Which derivation function, hash and number of rounds are used?",
            "Is there a salt, and is it different for each password?",
            "Is the password chosen by a person, or a random value that cannot be guessed?",
        ),
        support="An approved derivation function with a salt and enough rounds is used.",
        contradiction="A resolved path derives a key from a password with too little work or a fixed salt.",
        satisfied=("Cited source shows the derivation function, the rounds and the salt.",),
        not_satisfied=("Cited source shows the weak derivation and what the key protects.",),
        static_limits=_CRYPTO_LIMITS,
    ),
    _procedure(
        "V11.5.1",
        "Verify that all random numbers and strings which are intended to be non-guessable must be generated "
        "using a cryptographically secure pseudo-random number generator (CSPRNG) and have at least 128 bits "
        "of entropy. Note that UUIDs do not respect this condition.",
        c.CRYPTOGRAPHY,
        invariant="Nobody can guess the secret value that the named function makes.",
        subject_scope="One complete function that makes a key, a token, a session id, a nonce, a salt or another secret "
                      "from a random source.",
        prerequisites=_CRYPTO_PREREQUISITES,
        questions=(
            "Is the source a cryptographically secure generator, or one such as rand, mt19937 or a time value?",
            "How many random bits does the value have, and does a conversion or a small range reduce them?",
            "Must the value be secret: what does somebody gain who guesses it?",
        ),
        support="The value comes from a cryptographically secure generator and has at least 128 random bits.",
        contradiction="A resolved path uses a value from a predictable generator, or a short one, as a secret.",
        satisfied=("Cited source shows the generator and the number of random bits.",),
        not_satisfied=("Cited source shows the predictable or short value and what relies on it as a secret.",),
        cannot_verify=("If the generator is behind a function that is not shown, whether it is secure is unknown.",
                       "If the use of the value is not shown, whether it must be secret is unknown."),
        static_limits=_CRYPTO_LIMITS,
    ),
    _procedure(
        "V11.6.1",
        "Verify that only approved cryptographic algorithms and modes of operation are used for key "
        "generation and seeding, and digital signature generation and verification. Key generation algorithms"
        " must not generate insecure keys vulnerable to known attacks, for example, RSA keys which are "
        "vulnerable to Fermat factorization.",
        c.CRYPTOGRAPHY,
        invariant="Key pairs and digital signatures are made and checked with approved algorithms, and a wrong signature "
                  "is refused.",
        subject_scope="One complete function that makes a key pair, or makes or checks a digital signature.",
        prerequisites=_CRYPTO_PREREQUISITES,
        questions=(
            "Which algorithm, key size or curve, hash and padding are used, and who selects them?",
            "When a signature is checked, is every result other than valid refused, errors included?",
            "Whose public key is used, and how is it known to be the right one?",
        ),
        support="The algorithm and key size are approved, and only a valid signature is accepted.",
        contradiction="A resolved path uses a weak algorithm or key, or goes on after a signature that is not valid.",
        satisfied=("Cited source shows the algorithm and key size, and the handling of every result of a check.",),
        not_satisfied=("Cited source shows the weak algorithm or key, or the accepted wrong signature.",),
        static_limits=_CRYPTO_LIMITS,
    ),
    _procedure(
        "V12.3.2",
        "Verify that TLS clients validate certificates received before communicating with a TLS server.",
        c.CRYPTOGRAPHY,
        invariant="The named function does not let a connection go on with a server whose certificate is not valid.",
        subject_scope="One complete function that turns a certificate check off, replaces it or decides its result.",
        prerequisites=(
            "Resolve which connections the setting applies to and what is sent over them.",
            "Resolve what enables it: a build option, a setting, a command line, or nothing.",
            "Resolve whether another check, such as a pinned certificate, takes its place.",
        ),
        questions=(
            "Is the check of the certificate chain or of the host name off, and in which reviewed builds?",
            "If a callback decides, does it accept a certificate that the library refused?",
            "Can somebody between the two sides use this to read or change the traffic?",
        ),
        support="The certificate and the host name are checked, or an equal check of its own takes their place.",
        contradiction="A resolved path connects without the check of the certificate or of the host name.",
        satisfied=("Cited source shows the check that applies and that its failure ends the connection.",),
        not_satisfied=("Cited source shows the check turned off or its failure ignored, and that the path can be "
                       "reached.",),
        cannot_verify=("If a setting that is not shown turns the check off, its value in use is unknown.",),
        static_limits=_CRYPTO_LIMITS[:1],
    ),
)

C_CONTROL_FAMILIES: Mapping[str, str] = {item["control"]: item["recognizer"] for item in C_PROCEDURE_FIELDS}
