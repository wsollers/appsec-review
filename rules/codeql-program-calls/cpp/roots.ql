/**
 * @name Program roots
 * @description Functions something outside the visible calls runs: entry points, exports, static
 *              initialisers and functions whose address is in global data.
 * @kind table
 * @id appsec-review/program-calls/cpp/roots
 */

import cpp
import Program

predicate root(Function f, string kind, Element at) {
  at = f and
  exists(f.getBlock()) and
  (
    f.hasGlobalName(["main", "wmain", "SDL_main", "android_main"]) and kind = "main"
    or
    f.hasGlobalName(["WinMain", "wWinMain"]) and kind = "winmain"
    or
    f.hasGlobalName(["DllMain", "_DllMainCRTStartup"]) and kind = "dllmain"
    or
    f.getAnAttribute().getName() = ["dllexport", "constructor", "destructor", "used"] and kind = "export"
    or
    f.getADeclarationEntry().getASpecifier() = "dllexport" and kind = "export"
    or
    f.getName().matches("Java\\_%") and kind = "export"
    or
    f.hasGlobalName(["LLVMFuzzerTestOneInput", "LLVMFuzzerInitialize"]) and kind = "main"
  )
  or
  exists(Expr e, Variable v | Program::staticInitialiser(e, v) and at = e |
    f = e.(FunctionCall).getTarget() and kind = "static_initializer"
    or
    f = Program::virtualTarget(e) and kind = "static_initializer"
    or
    f = e.(FunctionAccess).getTarget() and kind = "address_in_global_data"
    or
    f = e.(LambdaExpression).getLambdaFunction() and kind = "address_in_global_data"
  )
  or
  exists(GlobalOrNamespaceVariable v | at = v |
    f = v.getUnspecifiedType().(Class).getDestructor() and kind = "static_initializer"
  )
  or
  exists(FunctionCall call, Expr routine | Program::threadStart(call, routine) and at = call |
    f = Program::named(routine) and kind = "thread_start"
  )
}

query predicate roots(string function_key, string kind, string path, int line) {
  exists(Function f, Element at |
    root(f, kind, at) and
    Program::inProgram(f) and
    function_key = Program::key(f) and
    path = Program::path(at.getFile()) and
    line = at.getLocation().getStartLine()
  )
}
