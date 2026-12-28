/**
 * @name Program inputs
 * @description Every place where outside data enters the program, with the function that holds it
 *              or the code that several functions share. An empty key: nothing tells the function.
 * @kind table
 * @id appsec-review/program-calls/cpp/inputs
 */

import cpp
import Inputs
import Program

query predicate inputs(
  string function_key, string kind, string api, string output, string path, int line
) {
  exists(Element at |
    Inputs::input(at, api, output, kind) and
    function_key = Inputs::inputKey(at) and
    path = Program::path(at.getFile()) and
    line = at.getLocation().getStartLine()
  )
}
