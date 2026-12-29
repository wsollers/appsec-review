/**
 * @name Functions that receive untrusted input
 * @description Every project function with untrusted data in a parameter, in the result of a call it
 *              makes or in a member it reads.
 * @kind table
 * @id appsec-review/program-calls/input-parameters
 */

import cpp
import semmle.code.cpp.ir.dataflow.DataFlow
import semmle.code.cpp.ir.dataflow.TaintTracking
import semmle.code.cpp.ir.dataflow.internal.DataFlowPrivate as Private
import Inputs
import Page
import Program

/** Untrusted data in `n` means that `f` handles it, because it arrives there in `place`. */
predicate arrives(DataFlow::Node n, Function f, string place) {
  f = n.getFunction() and
  Page::has(f) and
  Program::inSource(f.getFile()) and
  (
    exists(Parameter p |
      (n.asParameter() = p or n.asParameter(_) = p) and
      place = p.getIndex().toString()
    )
    or
    exists(DataFlow::FieldContent content |
      Private::readStep(_, content, n) and
      place = "field " + content.getAField().getName()
    )
  )
}

module ArrivesConfig implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node n) { Inputs::untrustedNode(n, _, _) }

  predicate isSink(DataFlow::Node n) { arrives(n, _, _) }

  predicate isBarrier(DataFlow::Node n) { Inputs::systemData(n) }
}

module Arrives = TaintTracking::Global<ArrivesConfig>;

query predicate input_parameters(string function_key, string parameter, string kind) {
  exists(DataFlow::Node source, DataFlow::Node sink, Function f |
    Arrives::flow(source, sink) and
    Inputs::untrustedNode(source, _, kind) and
    arrives(sink, f, parameter) and
    function_key = Program::key(f)
  )
}
