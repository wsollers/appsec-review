/**
 * @name Program calls
 * @description Every call edge except resolved function pointers. One row per possible target; a
 *              call through a pointer is `unresolved` here and may get targets in `pointer_calls`.
 * @kind table
 * @id appsec-review/program-calls/cpp/calls
 */

import cpp
import Program

/** `candidates` is the number of possible targets of this one place. */
predicate edge(Function caller, Function callee, string kind, int candidates, Element at) {
  exists(FunctionCall call | at = call and caller = Program::owner(call) |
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
  exists(NewOrNewArrayExpr e | at = e and caller = Program::owner(e) |
    callee = e.getAllocator() and kind = "direct" and candidates = 1
  )
  or
  exists(DeleteOrDeleteArrayExpr e | at = e and caller = Program::owner(e) |
    callee = e.getDeallocator() and kind = "direct" and candidates = 1
  )
  or
  exists(FunctionCall call, Expr routine |
    Program::threadStart(call, routine) and at = call and caller = Program::owner(call)
  |
    callee = Program::named(routine) and kind = "thread_start" and candidates = 1
  )
  or
  exists(FunctionAccess a | at = a and caller = Program::owner(a) |
    callee = a.getTarget() and kind = "address_taken" and candidates = 1
  )
  or
  exists(LambdaExpression e | at = e and caller = Program::owner(e) |
    callee = e.getLambdaFunction() and kind = "address_taken" and candidates = 1
  )
  or
  // Code outside the source root can call an override that no visible call names, such as the
  // body std::thread runs or a COM interface method.
  exists(MemberFunction base, Class c |
    base.isVirtual() and
    not Program::inSource(base.getFile()) and
    callee.(MemberFunction).getAnOverriddenFunction+() = base and
    c = callee.getDeclaringType() and
    caller = c.getAConstructor() and
    at = caller and
    kind = "library_callback" and
    candidates = 1
  )
}

query predicate calls(
  string caller_key, string callee_key, string kind, int candidates, string path, int line,
  int column, string text
) {
  exists(Function caller, Function callee, Element at |
    edge(caller, callee, kind, candidates, at) and
    Program::inProgram(caller) and
    caller_key = Program::key(caller) and
    callee_key = Program::key(callee) and
    path = Program::path(at.getFile()) and
    line = at.getLocation().getStartLine() and
    column = at.getLocation().getStartColumn() and
    text = ""
  )
  or
  exists(Function caller, Expr at |
    caller = Program::owner(at) and
    Program::inProgram(caller) and
    caller_key = Program::key(caller) and
    callee_key = "" and
    candidates = 0 and
    path = Program::path(at.getFile()) and
    line = at.getLocation().getStartLine() and
    column = at.getLocation().getStartColumn()
  |
    kind = "unresolved_pointer" and text = at.(ExprCall).getExpr().toString()
    or
    kind = "unresolved_virtual" and
    at.(FunctionCall).isVirtual() and
    not exists(Program::virtualTarget(at)) and
    text = at.(FunctionCall).getTarget().getQualifiedName()
    or
    kind = "unresolved_thread" and
    exists(Expr routine | Program::threadStart(at, routine) |
      not exists(Expr other |
        Program::threadStart(at, other) and exists(Program::named(other))
      )
    ) and
    text = at.(FunctionCall).getTarget().getQualifiedName()
    or
    kind = "unresolved_template" and
    caller.isFromUninstantiatedTemplate(_) and
    not at instanceof FunctionCall and
    not at instanceof ExprCall and
    at instanceof Call and
    text = at.toString()
  )
}
