/**
 * @name Code-graph export: guards at sinks
 * @description For each sink candidate, every condition that controls the sink's basic block
 *              (with polarity), relevant conditions that do not control it or only follow it, and
 *              an explicit `none` row when no condition controls the sink.
 * @kind table
 * @id appsec-review/graph-export/ruby/guards
 */

// LIVE-UNVERIFIED (see GraphExport.qll). Column contract: ../columns.json `guards`.
//
// Guards are the conditions of `if`, `unless`, `elsif`, the ternary operator and the `if`/`unless`
// modifiers, in the sink's method. States: `dominating` = the condition's outgoing true or false
// edge dominates the sink's basic block (this also covers `return unless ok` before the sink);
// `post_dominating_only` = the sink block strictly dominates the condition (a check after the use);
// `non_dominating` = any other condition in the method that reads a variable of the operand;
// `none` = one row per sink with no controlling condition (condition columns are empty).
// Ruby has no macros, so in_macro is always "false"; it has no fixed-size destination objects, so
// destination_object_bytes is always -1. Operand kinds never include "sizeof".
import codeql.ruby.AST
import codeql.ruby.CFG
import codeql.ruby.DataFlow
import GraphExport

/** A branch condition. */
class GuardCondition extends Expr {
  GuardCondition() { this = any(ConditionalExpr c).getCondition() }

  /** The condition's outgoing `branch` edge dominates the basic block of `n`. */
  predicate controls(AstNode n, boolean branch) {
    exists(
      CfgNodes::AstCfgNode condition, CfgNodes::AstCfgNode target, BooleanSuccessor s
    |
      condition.getAstNode() = this and
      target.getAstNode() = n and
      condition = condition.getBasicBlock().getLastNode() and
      condition.getBasicBlock().edgeDominates(target.getBasicBlock(), s) and
      branch = s.getValue()
    )
  }
}

/** A variable read anywhere inside `e`. */
Variable mentioned(Expr e) { e.getAChild*() = result.getAnAccess() }

/** `guard` is evaluated against `operand` of a sink candidate. */
predicate sinkGuardOperand(GuardCondition guard, Expr operand) {
  exists(Expr sinkExpr |
    GraphExport::sink(sinkExpr, operand, _, _, _) and
    guardState(sinkExpr, operand, guard, _, _)
  )
}

/** `guard` compares an expression the operand's value locally flows from or is equal to. */
predicate comparesOperand(GuardCondition guard, Expr operand) {
  sinkGuardOperand(guard, operand) and
  exists(Expr compared |
    compared = guard.(ComparisonOperation).getLeftOperand() or
    compared = guard.(ComparisonOperation).getRightOperand()
  |
    exists(Variable v | operand = v.getAnAccess() and compared = v.getAnAccess())
    or
    exists(DataFlow::Node a, DataFlow::Node b |
      a.asExpr().getExpr() = compared and
      b.asExpr().getExpr() = operand and
      DataFlow::localFlow(a, b)
    )
  )
}

string constrains(GuardCondition guard, Expr operand) {
  sinkGuardOperand(guard, operand) and
  if comparesOperand(guard, operand)
  then result = "true"
  else
    if mentioned(operand) = mentioned(guard)
    then result = "unknown"
    else result = "false"
}

string operatorOf(GuardCondition guard) {
  sinkGuardOperand(guard, _) and
  (
    result = guard.(ComparisonOperation).getOperator()
    or
    not guard instanceof ComparisonOperation and result = ""
  )
}

string boundDisplay(GuardCondition guard, Expr operand) {
  sinkGuardOperand(guard, operand) and
  (
    exists(ComparisonOperation c | c = guard |
      if exists(Variable v | operand = v.getAnAccess() and c.getLeftOperand() = v.getAnAccess())
      then result = c.getRightOperand().toString()
      else
        if exists(Variable v | operand = v.getAnAccess() and c.getRightOperand() = v.getAnAccess())
        then result = c.getLeftOperand().toString()
        else result = c.getRightOperand().toString()
    )
    or
    not guard instanceof ComparisonOperation and result = ""
  )
}

/** The closed kind of a compared operand: constant | field | variable | call | other. */
string operandKind(AstNode e) {
  if e instanceof Literal or e instanceof ConstantReadAccess
  then result = "constant"
  else
    if e instanceof InstanceVariableAccess or e instanceof ClassVariableAccess
    then result = "field"
    else
      if e instanceof VariableAccess
      then result = "variable"
      else
        if e instanceof MethodCall
        then result = "call"
        else result = "other"
}

/** The decimal value of an integer literal `e`, else "". */
string operandValue(AstNode e) {
  result = e.(IntegerLiteral).getValue().toString()
  or
  not exists(e.(IntegerLiteral).getValue()) and result = ""
}

/** The `role` ("lhs" or "rhs") operand of a comparison guard. */
AstNode operandAt(GuardCondition guard, string role) {
  role = "lhs" and result = guard.(ComparisonOperation).getLeftOperand()
  or
  role = "rhs" and result = guard.(ComparisonOperation).getRightOperand()
}

/**
 * The location and kind columns of the `role` operand of `guard`. A guard that is not a
 * comparison has no operands: empty path, zero positions, kind "other", value "". The operand
 * text is never exported; the normalizer slices it from the accepted source bytes.
 */
predicate operandColumns(
  GuardCondition guard, string role, string path, int startLine, int startColumn, int endLine,
  int endColumn, string kind, string value
) {
  sinkGuardOperand(guard, _) and
  (
    exists(AstNode e | e = operandAt(guard, role) |
      GraphExport::locationColumns(e.getLocation(), path, startLine, startColumn, endLine,
        endColumn) and
      kind = operandKind(e) and
      value = operandValue(e)
    )
    or
    not guard instanceof ComparisonOperation and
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

/** `a`'s basic block strictly dominates `b`'s basic block. */
predicate blockStrictlyDominates(AstNode a, AstNode b) {
  exists(CfgNodes::AstCfgNode x, CfgNodes::AstCfgNode y |
    x.getAstNode() = a and
    y.getAstNode() = b and
    x.getBasicBlock().strictlyDominates(y.getBasicBlock())
  )
}

predicate guardState(
  Expr sinkExpr, Expr operand, GuardCondition guard, string state, string polarity
) {
  guard.getEnclosingMethod() = sinkExpr.getEnclosingMethod() and
  (
    exists(boolean branch | guard.controls(sinkExpr, branch) |
      state = "dominating" and
      (
        branch = true and polarity = "true_branch"
        or
        branch = false and polarity = "false_branch"
      )
    )
    or
    not guard.controls(sinkExpr, _) and
    mentioned(operand) = mentioned(guard) and
    polarity = "unknown" and
    (
      if blockStrictlyDominates(sinkExpr, guard)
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
  exists(Expr sinkExpr, Expr operand |
    GraphExport::sink(sinkExpr, operand, argument_index, _, _) and
    GraphExport::locationColumns(sinkExpr.getLocation(), sink_path, sink_start_line,
      sink_start_column, sink_end_line, sink_end_column) and
    destination_object_bytes = -1 and
    in_macro = "false"
  |
    exists(GuardCondition guard | guardState(sinkExpr, operand, guard, guard_state, polarity) |
      GraphExport::locationColumns(guard.getLocation(), condition_path, condition_start_line,
        condition_start_column, condition_end_line, condition_end_column) and
      condition_display = guard.toString() and
      constrains_sink_operand = constrains(guard, operand) and
      comparison_operator = operatorOf(guard) and
      bound_display = boundDisplay(guard, operand) and
      operandColumns(guard, "lhs", lhs_path, lhs_start_line, lhs_start_column, lhs_end_line,
        lhs_end_column, lhs_kind, lhs_value) and
      operandColumns(guard, "rhs", rhs_path, rhs_start_line, rhs_start_column, rhs_end_line,
        rhs_end_column, rhs_kind, rhs_value)
    )
    or
    not exists(GuardCondition guard |
      guard.getEnclosingMethod() = sinkExpr.getEnclosingMethod() and guard.controls(sinkExpr, _)
    ) and
    guard_state = "none" and
    polarity = "unknown" and
    condition_path = "" and
    condition_start_line = 0 and
    condition_start_column = 0 and
    condition_end_line = 0 and
    condition_end_column = 0 and
    condition_display = "" and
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
