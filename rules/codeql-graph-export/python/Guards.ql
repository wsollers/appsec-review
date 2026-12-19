/**
 * @name Code-graph export: guards at sinks
 * @description For each sink candidate, every condition block that controls the sink's basic
 *              block (with polarity), relevant conditions that do not control it or only follow
 *              it, and an explicit `none` row when no condition controls the sink.
 * @kind table
 * @id appsec-review/graph-export/python/guards
 */

// LIVE-UNVERIFIED (see GraphExport.qll). Column contract: ../columns.json `guards`.
//
// A guard is a `ConditionBlock` (a basic block ending in a branch on a condition) in the sink's
// scope. States: `dominating` = the condition controls the sink block (`controls(block,
// polarity)`); `post_dominating_only` = the sink block strictly dominates the condition (a check
// after the use); `non_dominating` = any other condition in the scope that mentions a variable of
// the operand; `none` = one row per sink with no controlling condition (condition columns empty).
// Python has no macros: `in_macro` is always "false".
//
// Operands: a single-operator comparison (`a < b`, `a in b`, `a is not b`) also reports its two
// operands (`lhs_*`, `rhs_*`: location, closed kind, integer literal value). Operand text is never
// exported; the normalizer slices it from the accepted source bytes. Python has no fixed-size
// destination objects: `destination_object_bytes` is always -1.
import python
import semmle.python.dataflow.new.DataFlow
import semmle.python.Concepts
import semmle.python.Frameworks
import GraphExport

/** Catalog API sink call and operand, matching `GraphExport::sink(sinkNode, operandNode, argumentIndex, _, _)` without all-pairs `argumentIndex`. */
private predicate apiSinkCandidate(DataFlow::CallCfgNode call, DataFlow::Node operand, int arg) {
  exists(string mod, string api |
    GraphExport::apiCallName(call, mod, api) and
    GraphExport::apiSinkArgument(mod, api, arg)
  |
    arg >= 0 and operand = call.getArg(arg)
    or
    arg = -1 and operand = call
  )
}

private predicate isApiSinkCall(DataFlow::Node n) { apiSinkCandidate(n, _, _) }

/** Concepts model sink candidate, matching `GraphExport::modelSink`. */
private predicate modelSinkCandidate(DataFlow::Node sinkNode, DataFlow::Node operand) {
  exists(SqlExecution e | sinkNode = e and operand = e.getSql())
  or
  exists(SystemCommandExecution e | sinkNode = e and operand = e.getCommand())
  or
  exists(FileSystemAccess e | sinkNode = e and operand = e.getAPathArgument())
  or
  exists(Http::Client::Request e | sinkNode = e and operand = e.getAUrlPart())
  or
  exists(Decoding e | e.mayExecuteInput() and sinkNode = e and operand = e.getAnInput())
  or
  exists(CodeExecution e | sinkNode = e and operand = e.getCode())
  or
  exists(Ldap::LdapExecution e | sinkNode = e and operand = e.getFilter())
  or
  exists(XML::XPathExecution e | sinkNode = e and operand = e.getXPath())
  or
  exists(XML::XmlParsing e | e.vulnerableTo(_) and sinkNode = e and operand = e.getAnInput())
  or
  exists(TemplateConstruction e | sinkNode = e and operand = e.getSourceArg())
  or
  exists(Http::Server::HttpRedirectResponse e |
    sinkNode = e and operand = e.getRedirectLocation()
  )
  or
  exists(Http::Server::ResponseHeaderWrite e | sinkNode = e and operand = e.getValueArg())
  or
  exists(RegexExecution e | sinkNode = e and operand = e.getRegex())
  or
  exists(Logging e | sinkNode = e and operand = e.getAnInput())
  or
  exists(Http::Server::HttpResponse e | sinkNode = e and operand = e.getBody())
  or
  exists(NoSqlExecution e | sinkNode = e and operand = e.getQuery())
}

/** Bound positional argument index of `operand` in `sinkNode`, else -1 (never evaluated unanchored). */
bindingset[sinkNode, operand]
pragma[inline]
private int boundArgumentIndex(DataFlow::Node sinkNode, DataFlow::Node operand) {
  if operand = sinkNode.(DataFlow::CallCfgNode).getArg(_)
  then result = min(int i | operand = sinkNode.(DataFlow::CallCfgNode).getArg(i))
  else result = -1
}

/** Exported sink node, operand node, and positional argument index. */
predicate exportedSinkNode(DataFlow::Node sinkNode, DataFlow::Node operandNode, int argumentIndex) {
  GraphExport::nodeInSource(sinkNode) and
  GraphExport::exportedNode(sinkNode) and
  (
    apiSinkCandidate(sinkNode, operandNode, argumentIndex)
    or
    not isApiSinkCall(sinkNode) and
    modelSinkCandidate(sinkNode, operandNode) and
    argumentIndex = boundArgumentIndex(sinkNode, operandNode)
  )
}

/** Exported sink candidate with an AST expression operand. */
predicate exportedSinkOperand(DataFlow::Node sinkNode, Expr operand, int argumentIndex) {
  exists(DataFlow::Node operandNode |
    exportedSinkNode(sinkNode, operandNode, argumentIndex) and
    operand = operandNode.asExpr()
  )
}

/** A scope that contains at least one exported sink candidate. */
Scope exportedSinkScope() {
  exists(DataFlow::Node sinkNode |
    exportedSinkNode(sinkNode, _, _) and
    result = sinkNode.getScope()
  )
}

/** The branch condition of the condition block `guard` in an exported sink scope. */
Expr conditionOf(ConditionBlock guard) {
  guard.getScope() = exportedSinkScope() and
  result = guard.getLastNode().getNode()
}

/** Root test expression of an `If`, `IfExp`, `While`, or `ConditionBlock` in `scope`. */
Expr guardTestRoot(Scope scope) {
  scope = exportedSinkScope() and
  (
    exists(If i | i.getScope() = scope and result = i.getTest())
    or
    exists(IfExp ie | ie.getScope() = scope and result = ie.getTest())
    or
    exists(While w | w.getScope() = scope and result = w.getTest())
    or
    exists(ConditionBlock guard | guard.getScope() = scope and result = conditionOf(guard))
  )
}

/** Sub-expression of a branch guard test in `scope` (`If.getTest().getASubExpression*()`, `IfExp.getTest().getASubExpression*()`, etc.). */
predicate guardTestSubExpr(Scope scope, Expr sub) {
  exists(Expr root | root = guardTestRoot(scope) |
    sub = root.getASubExpression*() and
    sub.getScope() = scope
  )
}

/** A single-operator comparison condition in a guard test. */
Compare comparison(ConditionBlock guard) {
  result = conditionOf(guard) and
  guardTestSubExpr(guard.getScope(), result) and
  count(result.getAComparator()) = 1
}

/** Sub-expression of an exported sink operand (`operand` itself included) in `scope`. */
predicate sinkOperandSubExpr(Scope scope, Expr operand, Expr sub) {
  exists(DataFlow::Node sinkNode |
    exportedSinkOperand(sinkNode, operand, _) and
    scope = sinkNode.getScope() and
    sub = operand.getASubExpression*() and
    sub.getScope() = scope
  )
}

/** Sub-expression of `guard`'s branch condition in `guard`'s scope. */
predicate guardConditionSubExpr(ConditionBlock guard, Expr sub) {
  exists(Expr cond | cond = conditionOf(guard) |
    guardTestSubExpr(guard.getScope(), sub) and
    sub = cond.getASubExpression*()
  )
}

/** A variable read anywhere inside the exported sink `operand`. */
Variable mentionedInOperand(Scope scope, Expr operand) {
  exists(Name n |
    sinkOperandSubExpr(scope, operand, n) and
    n.isUse() and
    result = n.getVariable()
  )
}

/** A variable read anywhere inside `guard`'s branch condition. */
Variable mentionedInGuard(ConditionBlock guard) {
  exists(Name n |
    guardConditionSubExpr(guard, n) and
    n.isUse() and
    result = n.getVariable()
  )
}

/** A variable read anywhere inside `arm` of a single-operator guard comparison `c`. */
pragma[inline]
Variable mentionedInCompareArm(Compare c, Expr arm) {
  c = comparison(_) and
  arm = [c.getLeft(), c.getComparator(0)] and
  exists(Name n | n = arm.getASubExpression*() and n.isUse() and result = n.getVariable())
}

/** `guard` is evaluated against `operand` of a sink candidate. */
predicate sinkGuardOperand(ConditionBlock guard, Expr operand) {
  exists(DataFlow::Node sinkNode |
    exportedSinkOperand(sinkNode, operand, _) and
    guardState(sinkNode, operand, guard, _, _)
  )
}

/** Anchored dataflow node of a comparison operand in `guard`. */
predicate guardComparisonNode(ConditionBlock guard, Expr operand, DataFlow::Node guardNode) {
  sinkGuardOperand(guard, operand) and
  exists(Compare c, Expr compared |
    c = comparison(guard) and
    compared = [c.getLeft(), c.getComparator(0)] and
    guardTestSubExpr(guard.getScope(), compared) and
    guardNode.asExpr() = compared and
    guardNode.getScope() = guard.getScope()
  )
}

/** Anchored dataflow node of a sub-expression of the sink `operand` evaluated against `guard`. */
predicate sinkOperandFlowNode(ConditionBlock guard, Expr operand, DataFlow::Node operandSubNode) {
  sinkGuardOperand(guard, operand) and
  exists(Expr sub |
    sinkOperandSubExpr(guard.getScope(), operand, sub) and
    operandSubNode.asExpr() = sub and
    operandSubNode.getScope() = guard.getScope()
  )
}

/** Intraprocedural local dataflow anchored to scopes containing an exported sink. */
pragma[inline]
predicate anchoredLocalFlow(DataFlow::Node fromNode, DataFlow::Node toNode) {
  fromNode.getScope() = exportedSinkScope() and
  fromNode.getScope() = toNode.getScope() and
  DataFlow::localFlow(fromNode, toNode)
}

/** `guard` compares an expression the operand's value locally flows from/to or shares a variable with. */
predicate comparesOperand(ConditionBlock guard, Expr operand) {
  sinkGuardOperand(guard, operand) and
  (
    exists(Compare c, Expr compared, Variable v, Expr sub |
      c = comparison(guard) and
      compared = [c.getLeft(), c.getComparator(0)] and
      compared.(Name).getVariable() = v and
      sinkOperandSubExpr(guard.getScope(), operand, sub) and
      sub.(Name).getVariable() = v
    )
    or
    exists(DataFlow::Node fromNode, DataFlow::Node toNode |
      (
        guardComparisonNode(guard, operand, fromNode) and
        sinkOperandFlowNode(guard, operand, toNode)
        or
        sinkOperandFlowNode(guard, operand, fromNode) and
        guardComparisonNode(guard, operand, toNode)
      ) and
      anchoredLocalFlow(fromNode, toNode)
    )
  )
}

string constrains(ConditionBlock guard, Expr operand) {
  sinkGuardOperand(guard, operand) and
  if comparesOperand(guard, operand)
  then result = "true"
  else
    if mentionedInOperand(guard.getScope(), operand) = mentionedInGuard(guard)
    then result = "unknown"
    else result = "false"
}

string operatorOf(ConditionBlock guard) {
  sinkGuardOperand(guard, _) and
  (
    result = comparison(guard).getOp(0).getSymbol()
    or
    not exists(comparison(guard)) and result = ""
  )
}

string boundDisplay(ConditionBlock guard, Expr operand) {
  sinkGuardOperand(guard, operand) and
  (
    exists(Compare c | c = comparison(guard) |
      if mentionedInCompareArm(c, c.getLeft()) = mentionedInOperand(guard.getScope(), operand)
      then result = c.getComparator(0).toString()
      else
        if mentionedInCompareArm(c, c.getComparator(0)) = mentionedInOperand(guard.getScope(), operand)
        then result = c.getLeft().toString()
        else result = c.getComparator(0).toString()
    )
    or
    not exists(comparison(guard)) and result = ""
  )
}

/** The closed kind of a compared operand: constant | field | variable | call | other. */
string operandKind(Expr e) {
  if e instanceof ImmutableLiteral
  then result = "constant"
  else
    if e instanceof Attribute
    then result = "field"
    else
      if e instanceof Name
      then result = "variable"
      else
        if e instanceof Call
        then result = "call"
        else result = "other"
}

/** The decimal value of an integer literal `e`, else "". */
string operandValue(Expr e) {
  result = e.(IntegerLiteral).getValue().toString()
  or
  not e instanceof IntegerLiteral and result = ""
}

/** The `role` ("lhs" or "rhs") operand of a comparison guard. */
Expr operandAt(ConditionBlock guard, string role) {
  role = "lhs" and result = comparison(guard).getLeft()
  or
  role = "rhs" and result = comparison(guard).getComparator(0)
}

/**
 * The location and kind columns of the `role` operand of `guard`. A guard that is not a
 * single-operator comparison has no operands: empty path, zero positions, kind "other", value "".
 */
predicate operandColumns(
  ConditionBlock guard, string role, string path, int startLine, int startColumn, int endLine,
  int endColumn, string kind, string value
) {
  sinkGuardOperand(guard, _) and
  (
    exists(Expr e | e = operandAt(guard, role) |
      GraphExport::locationColumns(e.getLocation(), path, startLine, startColumn, endLine,
        endColumn) and
      kind = operandKind(e) and
      value = operandValue(e)
    )
    or
    not exists(comparison(guard)) and
    role = ["lhs", "rhs"] and
    path = "" and
    startLine = 0 and
    startColumn = 0 and
    endLine = 0 and
    endColumn = 0 and
    kind = "other" and
    value = ""
  )
}

BasicBlock sinkBlock(DataFlow::Node sinkNode) {
  exportedSinkNode(sinkNode, _, _) and
  result = sinkNode.asCfgNode().getBasicBlock()
}

predicate guardState(
  DataFlow::Node sinkNode, Expr operand, ConditionBlock guard, string state, string polarity
) {
  exportedSinkOperand(sinkNode, operand, _) and
  guard.getScope() = sinkNode.getScope() and
  (
    exists(boolean testIsTrue | guard.controls(sinkBlock(sinkNode), testIsTrue) |
      state = "dominating" and
      (testIsTrue = true and polarity = "true_branch" or testIsTrue = false and polarity = "false_branch")
    )
    or
    not guard.controls(sinkBlock(sinkNode), _) and
    mentionedInOperand(sinkNode.getScope(), operand) = mentionedInGuard(guard) and
    polarity = "unknown" and
    (
      if sinkBlock(sinkNode).strictlyDominates(guard)
      then state = "post_dominating_only"
      else state = "non_dominating"
    )
  )
}

query predicate guards(
  string sink_path, int sink_start_line, int sink_start_column, int sink_end_line,
  int sink_end_column, int argument_index, string guard_state, string polarity,
  string condition_path, int condition_start_line, int condition_start_column,
  int condition_end_line, int condition_end_column, string condition_display, string in_macro,
  string constrains_sink_operand, string comparison_operator, string bound_display,
  string lhs_path, int lhs_start_line, int lhs_start_column, int lhs_end_line,
  int lhs_end_column, string lhs_kind, string lhs_value, string rhs_path, int rhs_start_line,
  int rhs_start_column, int rhs_end_line, int rhs_end_column, string rhs_kind, string rhs_value,
  int destination_object_bytes
) {
  exists(DataFlow::Node sinkNode, DataFlow::Node operandNode |
    exportedSinkNode(sinkNode, operandNode, argument_index) and
    GraphExport::locationColumns(sinkNode.getLocation(), sink_path, sink_start_line,
      sink_start_column, sink_end_line, sink_end_column) and
    destination_object_bytes = -1
  |
    exists(Expr operand, ConditionBlock guard |
      operand = operandNode.asExpr() and
      guardState(sinkNode, operand, guard, guard_state, polarity)
    |
      GraphExport::locationColumns(conditionOf(guard).getLocation(), condition_path,
        condition_start_line, condition_start_column, condition_end_line, condition_end_column) and
      condition_display = conditionOf(guard).toString() and
      in_macro = "false" and
      constrains_sink_operand = constrains(guard, operand) and
      comparison_operator = operatorOf(guard) and
      bound_display = boundDisplay(guard, operand) and
      operandColumns(guard, "lhs", lhs_path, lhs_start_line, lhs_start_column, lhs_end_line,
        lhs_end_column, lhs_kind, lhs_value) and
      operandColumns(guard, "rhs", rhs_path, rhs_start_line, rhs_start_column, rhs_end_line,
        rhs_end_column, rhs_kind, rhs_value)
    )
    or
    (
      not exists(operandNode.asExpr())
      or
      not exists(ConditionBlock guard |
        guard.getScope() = sinkNode.getScope() and
        guard.controls(sinkBlock(sinkNode), _)
      )
    ) and
    guard_state = "none" and
    polarity = "unknown" and
    condition_path = "" and
    condition_start_line = 0 and
    condition_start_column = 0 and
    condition_end_line = 0 and
    condition_end_column = 0 and
    condition_display = "" and
    in_macro = "false" and
    constrains_sink_operand = "false" and
    comparison_operator = "" and
    bound_display = "" and
    lhs_path = "" and
    lhs_start_line = 0 and
    lhs_start_column = 0 and
    lhs_end_line = 0 and
    lhs_end_column = 0 and
    lhs_kind = "other" and
    lhs_value = "" and
    rhs_path = "" and
    rhs_start_line = 0 and
    rhs_start_column = 0 and
    rhs_end_line = 0 and
    rhs_end_column = 0 and
    rhs_kind = "other" and
    rhs_value = ""
  )
}
