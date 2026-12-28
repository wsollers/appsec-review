/**
 * @name Program calls
 * @description Every call edge except resolved function pointers. One row per possible target; a
 *              call through a pointer is `unresolved` here and may get targets in `pointer_calls`.
 * @kind table
 * @id appsec-review/program-calls/cpp/calls
 */

import cpp
import Program

/** What the code at `at` runs or hands on. `candidates` is the number of possible targets of this one place. */
predicate target(Expr at, Function callee, string kind, int candidates) {
  exists(FunctionCall call | at = call |
    not call.isVirtual() and
    callee = call.getTarget() and
    candidates = 1 and
    if callee instanceof Constructor
    then kind = "constructor"
    else
      if callee instanceof Destructor
      then kind = "destructor"
      else
        if callee.getDeclaringType() instanceof Closure
        then kind = "lambda"
        else kind = "direct"
    or
    callee = Program::virtualTarget(call) and
    kind = "virtual" and
    candidates = count(Program::virtualTarget(call))
  )
  or
  callee = at.(NewOrNewArrayExpr).getAllocator() and kind = "direct" and candidates = 1
  or
  callee = at.(DeleteOrDeleteArrayExpr).getDeallocator() and kind = "direct" and candidates = 1
  or
  exists(Expr routine | Program::threadStart(at, routine) |
    callee = Program::named(routine) and kind = "thread_start" and candidates = 1
  )
  or
  callee = Program::handedOn(at) and kind = "address_taken" and candidates = 1
}

predicate edge(Function caller, Function callee, string kind, Element at) {
  // Code outside the source root can call an override that no visible call names, such as the
  // body std::thread runs or a COM interface method.
  exists(MemberFunction base, Class c |
    base.isVirtual() and
    not Program::inSource(base.getFile()) and
    callee.(MemberFunction).getAnOverriddenFunction+() = base and
    c = callee.getDeclaringType() and
    caller = c.getAConstructor() and
    at = caller and
    kind = "library_callback"
  )
  or
  // `Sorter<compare>`: any function of this instance can call `compare`.
  exists(Expr e |
    callee = Program::handedOn(e) and
    caller = Program::instanceFor(e) and
    at = caller and
    kind = "address_taken"
  )
}

/** What the code at `at` runs, where nothing names the function. */
predicate open(Expr at, string kind, string text) {
  kind = "unresolved_pointer" and text = at.(ExprCall).getExpr().toString()
  or
  kind = "unresolved_virtual" and
  at.(FunctionCall).isVirtual() and
  not exists(Program::virtualTarget(at)) and
  text = Program::name(at.(FunctionCall).getTarget())
  or
  kind = "unresolved_thread" and
  exists(Expr routine | Program::threadStart(at, routine) |
    not exists(Expr other |
      Program::threadStart(at, other) and exists(Program::named(other))
    )
  ) and
  text = Program::name(at.(FunctionCall).getTarget())
  or
  kind = "unresolved_template" and
  Program::owner(at).isFromUninstantiatedTemplate(_) and
  not at instanceof FunctionCall and
  not at instanceof ExprCall and
  at instanceof Call and
  text = at.toString()
}

bindingset[at]
predicate place(Element at, string path, int line, int column) {
  path = Program::path(at.getFile()) and
  line = at.getLocation().getStartLine() and
  column = at.getLocation().getStartColumn()
}

query predicate calls(
  string caller_key, string callee_key, string kind, int candidates, string path, int line,
  int column, string text
) {
  exists(Function callee, Element at |
    target(at, callee, kind, candidates) and
    not CompileTime::neverRuns(at) and
    caller_key = Program::ownerKey(at)
    or
    exists(Function caller |
      edge(caller, callee, kind, at) and
      Program::inProgram(caller) and
      (Program::inProgram(callee) or Program::namedTemplate(callee)) and
      caller_key = Program::key(caller) and
      candidates = 1
    )
  |
    callee_key = Program::key(callee) and
    place(at, path, line, column) and
    text = ""
  )
  or
  exists(Location body |
    caller_key = Program::key(Program::sharing(body)) and
    callee_key = Program::sharedKey(body) and
    kind = "shared_code" and
    candidates = 1 and
    path = Program::path(body.getFile()) and
    line = body.getStartLine() and
    column = body.getStartColumn() and
    text = ""
  )
  or
  exists(Expr at |
    open(at, kind, text) and
    not CompileTime::neverRuns(at) and
    caller_key = Program::ownerKey(at) and
    callee_key = "" and
    candidates = 0 and
    place(at, path, line, column)
  )
}

/** A row that code writes which the compiler evaluates. */
private predicate compiled(
  Expr at, string caller_key, string callee_key, string kind, string path, int line, int column
) {
  exists(CompileTime::contextOf(at)) and
  caller_key = Program::ownerKey(at) and
  place(at, path, line, column) and
  (
    exists(Function callee | target(at, callee, kind, _) and callee_key = Program::key(callee))
    or
    open(at, kind, _) and callee_key = ""
  )
}

/**
 * The number of rows that `calls` doesn't have because no program evaluates the code, and of those it has although the
 * compiler evaluates the code, because the program may do so too. Each row counts once, under one context.
 */
query predicate compile_time(string context, string kind, string left_out, int rows) {
  rows =
    strictcount(string caller_key, string callee_key, string path, int line, int column |
      context =
        min(string c, Expr at |
          compiled(at, caller_key, callee_key, kind, path, line, column) and
          c = CompileTime::contextOf(at)
        |
          c order by CompileTime::rankOf(c)
        ) and
      if calls(caller_key, callee_key, kind, _, path, line, column, _)
      then left_out = "false"
      else left_out = "true"
    )
}
