/**
 * @name Program inputs
 * @description Every place where outside data enters the program, with the function that holds it.
 * @kind table
 * @id appsec-review/program-calls/cpp/inputs
 */

import cpp
import Inputs
import Program

query predicate inputs(
  string function_key, string kind, string api, string output, string path, int line
) {
  exists(Function f, Element at |
    Inputs::input(f, at, api, output, kind) and
    Program::inProgram(f) and
    function_key = Program::key(f) and
    path = Program::path(at.getFile()) and
    line = at.getLocation().getStartLine()
  )
}
