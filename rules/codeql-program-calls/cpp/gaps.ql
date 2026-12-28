/**
 * @name Program gaps
 * @description Files the extractor reported errors for, files in the database, and code outside
 *              every function body that no static initialiser explains.
 * @kind table
 * @id appsec-review/program-calls/cpp/gaps
 */

import cpp
import Program

/** Code that neither a function nor a static initialiser contains. */
private predicate unexplained(Expr e) {
  not exists(Program::owner(e)) and
  not exists(Program::sharedCode(e)) and
  not Program::staticInitialiser(e, _)
}

/** Code without a function that hands `f` on or, where it can run, calls it, and that no row of `calls` covers. */
private predicate uses(Expr e, Function f) {
  unexplained(e) and
  (
    // `Sorter<compare>` outside all functions: the functions of this instance hand `compare` on, if it has any.
    f = Program::handedOn(e) and not exists(Program::instanceFor(e))
    or
    Program::lost(e) and
    (
      f = e.(Call).getTarget() or
      f = Program::virtualTarget(e) or
      f = e.(NewOrNewArrayExpr).getAllocator() or
      f = e.(DeleteOrDeleteArrayExpr).getDeallocator()
    )
  )
}

/** Lost code that runs a function which nothing names: through a pointer, a virtual call or a new thread. */
private predicate open(Call call) {
  Program::lost(call) and
  (
    not exists(call.getTarget())
    or
    call instanceof ExprCall
    or
    call.(FunctionCall).isVirtual() and not exists(Program::virtualTarget(call))
    or
    Program::threadStart(call, _) and
    not exists(Expr routine | Program::threadStart(call, routine) and exists(Program::named(routine)))
  )
}

/** The file with this error. The compiler also reports one without a place: that is about the file it compiled. */
private string failed(Diagnostic d) {
  result = Program::path(d.getFile()) and result != ""
  or
  not Program::path(d.getFile()) != "" and
  (
    result = Program::path(d.getCompilation().getAFileCompiled())
    or
    not exists(d.getCompilation().getAFileCompiled()) and result = ""
  )
}

query predicate gaps(string kind, string path, int line, string detail) {
  exists(Compilation c, File f | f = c.getAFileCompiled() and not c.normalTermination() |
    kind = "compilation_failed" and path = Program::path(f) and line = 0 and detail = ""
  )
  or
  exists(Diagnostic d |
    (
      d instanceof CompilerDiscretionaryError or
      d instanceof CompilerError or
      d instanceof CompilerCatastrophe
    ) and
    kind = "compile_error" and
    line = d.getLocation().getStartLine() and
    detail = d.getMessage() and
    path = failed(d)
  )
  or
  exists(Call call |
    unexplained(call) and
    not Program::lost(call) and
    // `static_assert`, `requires`, `noexcept`: evaluated by the compiler, never by the program.
    kind = "compile_time_call" and
    path = Program::path(call.getFile()) and
    line = call.getLocation().getStartLine() and
    detail = call.toString()
  )
  or
  exists(Function f, Location at |
    kind = "code_without_function" and
    detail = Program::key(f) and
    at =
      min(Expr e |
        uses(e, f)
      |
        e.getLocation() as l order by Program::path(l.getFile()), l.getStartLine(), l.getStartColumn()
      ) and
    path = Program::path(at.getFile()) and
    line = at.getStartLine()
  )
  or
  // Without a name in `detail` any function can be the one that this code runs.
  exists(Call call |
    open(call) and
    kind = "code_without_function" and
    detail = "" and
    path = Program::path(call.getFile()) and
    line = call.getLocation().getStartLine()
  )
}

query predicate files(string path, string compiled, string in_source) {
  exists(File f |
    path = Program::path(f) and
    (if exists(Compilation c | c.getAFileCompiled() = f) then compiled = "true" else compiled = "false") and
    (if Program::inSource(f) then in_source = "true" else in_source = "false")
  )
}
