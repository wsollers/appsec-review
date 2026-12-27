/**
 * @name Program gaps
 * @description Files the extractor reported errors for, files in the database, and calls outside
 *              every function body that no static initialiser explains.
 * @kind table
 * @id appsec-review/program-calls/cpp/gaps
 */

import cpp
import Program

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
    path = Program::path(d.getFile())
  )
  or
  exists(Call call |
    not exists(Program::owner(call)) and
    not Program::staticInitialiser(call, _) and
    // `static_assert`, `requires`, `noexcept`: evaluated by the compiler, never by the program.
    kind = "compile_time_call" and
    path = Program::path(call.getFile()) and
    line = call.getLocation().getStartLine() and
    detail = call.toString()
  )
}

query predicate files(string path, string compiled, string in_source) {
  exists(File f |
    path = Program::path(f) and
    (if exists(Compilation c | c.getAFileCompiled() = f) then compiled = "true" else compiled = "false") and
    (if Program::inSource(f) then in_source = "true" else in_source = "false")
  )
}
