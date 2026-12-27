/**
 * @name Program pointer calls
 * @description Functions whose address flows to the callee of a call through a pointer.
 * @kind table
 * @id appsec-review/program-calls/cpp/pointer-calls
 */

import cpp
import semmle.code.cpp.ir.dataflow.DataFlow
import Program

module PointerConfig implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node n) {
    n.asExpr() instanceof FunctionAccess or n.asExpr() instanceof LambdaExpression
  }

  predicate isSink(DataFlow::Node n) { exists(ExprCall c | n.asExpr() = c.getExpr()) }
}

module PointerFlow = DataFlow::Global<PointerConfig>;

Function target(ExprCall call) {
  exists(DataFlow::Node source, DataFlow::Node sink |
    PointerFlow::flow(source, sink) and
    sink.asExpr() = call.getExpr() and
    result = Program::named(source.asExpr())
  )
}

query predicate pointer_calls(
  string caller_key, string callee_key, string kind, int candidates, string path, int line,
  int column, string text
) {
  exists(Function caller, Function callee, ExprCall call |
    callee = target(call) and
    caller = Program::owner(call) and
    Program::inProgram(caller) and
    caller_key = Program::key(caller) and
    callee_key = Program::key(callee) and
    kind = "function_pointer" and
    candidates = count(target(call)) and
    path = Program::path(call.getFile()) and
    line = call.getLocation().getStartLine() and
    column = call.getLocation().getStartColumn() and
    text = call.getExpr().toString()
  )
}
