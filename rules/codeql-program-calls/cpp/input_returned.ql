/**
 * @name Functions that hand untrusted input back
 * @description Every project function that gives untrusted data to each of its callers: as return
 *              value, through a pointer or reference parameter, or in a member of its object.
 * @kind table
 * @id appsec-review/program-calls/input-returned
 */

import cpp
import semmle.code.cpp.ir.dataflow.DataFlow
import semmle.code.cpp.ir.dataflow.TaintTracking
import semmle.code.cpp.ir.dataflow.internal.DataFlowImplCommon as Common
import semmle.code.cpp.ir.dataflow.internal.DataFlowPrivate as Private
import Inputs
import Page
import Program

/** `n` is a value that `f` hands back in `output`. */
predicate handedBack(DataFlow::Node n, Function f, string output) {
  exists(Private::ReturnKind kind |
    kind = n.(Private::ReturnNode).getKind() and
    f = n.getFunction() and
    Page::has(f) and
    Program::inSource(f.getFile())
  |
    kind.isNormalReturn() and output = "return"
    or
    exists(int i | kind.isIndirectReturn(i) |
      i >= 0 and output = i.toString()
      or
      i = -1 and output = "this"
    )
  )
}

/**
 * `f` returns a pointer or reference to an object. Untrusted data in some member of that object does
 * not mean that the caller uses it, so such a row is only a possibility.
 */
predicate returnsObject(Function f) {
  exists(Type t | t = f.getUnspecifiedType() |
    t.(DerivedType).getBaseType+().getUnspecifiedType() instanceof Class
    or
    t.(Class).getName().regexpMatch("(unique|shared|weak)_ptr<.*")
  )
}

newtype TPart =
  TValue() or
  TMember()

/**
 * An object with untrusted data in one member is handed back as a whole. From the assignment to a member on, the
 * object is followed as `TMember`. `allowImplicitRead` for every member would do the same, but it needs a row for
 * each pair of a returned value and a member of any class.
 */
module HandedBackConfig implements DataFlow::StateConfigSig {
  class FlowState = TPart;

  predicate isSource(DataFlow::Node n, FlowState part) {
    Inputs::untrustedNode(n, _, _) and part = TValue()
  }

  /** A method's own object is left out: every method up to `main` would then hand input back. */
  predicate isSink(DataFlow::Node n, FlowState part) {
    exists(string output | handedBack(n, _, output) | part = TValue() or part = TMember() and output != "this")
  }

  /** `storeSet` also has members that a call fills through their address, such as `recv(s, o.text, …)`. */
  predicate isAdditionalFlowStep(DataFlow::Node member, FlowState before, DataFlow::Node object, FlowState after) {
    Common::storeSet(member, _, object, _, _) and exists(before) and after = TMember()
  }

  predicate isBarrier(DataFlow::Node n) { Inputs::systemData(n) }

  /** What one caller passes in says nothing about the others. */
  DataFlow::FlowFeature getAFeature() { result instanceof DataFlow::FeatureHasSinkCallContext }
}

module HandedBack = TaintTracking::GlobalWithState<HandedBackConfig>;

query predicate input_returned(
  string function_key, string output, string kind, string certain, string path, int line
) {
  exists(DataFlow::Node source, DataFlow::Node sink, Function f, Element at |
    HandedBack::flow(source, sink) and
    Inputs::untrustedNode(source, at, kind) and
    handedBack(sink, f, output) and
    function_key = Program::key(f) and
    path = Program::path(at.getFile()) and
    line = at.getLocation().getStartLine() and
    if output = "return" and returnsObject(f) then certain = "no" else certain = "yes"
  )
}
