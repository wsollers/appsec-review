/**
 * @name Macro facts
 * @description Which definitions of a macro the compiler front end expanded at the asked lines, and what they generated.
 * @kind table
 * @id appsec-review/macro-facts/cpp/macros
 */

import cpp
private import semmle.code.cpp.internal.ResolveClass

/**
 * The asked places, from `--external=askedPlaces=places.csv`: `path` in lower case, relative to the source root or absolute.
 * `python -m appsec_review.codeql.macro_facts places` writes the file. Line 0 with the name `#` asks only for the branches of a file.
 */
external predicate askedPlaces(string path, int line, string name);

private predicate inSource(File f) { exists(f.getRelativePath()) and f.getRelativePath() != "" }

/** The path relative to the source root, or the absolute path of a file outside it. Empty for a macro of the command line. */
private string pathOf(File f) {
  if inSource(f) then result = f.getRelativePath() else result = f.getAbsolutePath()
}

pragma[nomagic]
private predicate askedFile(File f, string lowered) {
  askedPlaces(lowered, _, _) and
  lowered = pathOf(f).toLowerCase()
}

pragma[nomagic]
private predicate askedLine(File f, int line, string name) {
  exists(string lowered | askedFile(f, lowered) and askedPlaces(lowered, line, name))
}

/** The first and last line of a macro use in an asked file, in the text where the use is: that can be another `#define`. */
pragma[nomagic]
private predicate inAskedFile(MacroAccess m, File f, int first, int last) {
  exists(Location l |
    l = m.getActualLocation() and
    f = l.getFile() and
    askedFile(f, _) and
    first = l.getStartLine() and
    last = l.getEndLine()
  )
}

/** The name of the macro is in this asked line. */
pragma[nomagic]
private predicate askedUse(MacroAccess m, File f, int line) {
  inAskedFile(m, f, line, _) and
  askedLine(f, line, m.getMacroName())
}

bindingset[inner, outer]
pragma[inline_late]
private predicate inside(Location inner, Location outer) {
  inner.getFile() = outer.getFile() and
  (
    inner.getStartLine() > outer.getStartLine()
    or
    inner.getStartLine() = outer.getStartLine() and inner.getStartColumn() >= outer.getStartColumn()
  ) and
  (
    inner.getEndLine() < outer.getEndLine()
    or
    inner.getEndLine() = outer.getEndLine() and inner.getEndColumn() <= outer.getEndColumn()
  )
}

private class AskedInvocation extends MacroInvocation {
  AskedInvocation() { askedUse(this, _, _) }

  /** The name is in the text of another macro, not in its argument. */
  predicate inDefinition() {
    exists(this.getParentInvocation()) and not inside(this.getActualLocation(), this.getLocation())
  }
}

/**
 * `n` was expanded in the expansion of `m`, `depth` levels deeper. The macros that are built into the compiler, as `__LINE__`, are
 * left out: the extractor records them without a name, and only in some of the equal records of a place.
 */
private predicate nested(AskedInvocation m, MacroInvocation n, int depth) {
  n.getParentInvocation() = m and n.getMacroName() != "" and depth = 1
  or
  exists(MacroInvocation between |
    nested(m, between, depth - 1) and
    n.getParentInvocation() = between and
    n.getMacroName() != ""
  )
}

private predicate relevant(Macro d) {
  askedPlaces(_, _, d.getName())
  or
  exists(MacroInvocation n | nested(_, n, _) and d = n.getMacro())
}

private string whereDefined(Macro d) {
  relevant(d) and
  exists(Location l | l = d.getLocation() |
    result = pathOf(l.getFile()) + ":" + l.getStartLine() + ":" + l.getStartColumn() + ":" + d.getName()
  )
}

/** The name of a definition. Definitions without a file, as from the command line, have one place and differ only in the text. */
private string definitionId(Macro d) {
  exists(string position, int number |
    position = whereDefined(d) and
    d.toString() = rank[number](string text | exists(Macro o | whereDefined(o) = position and text = o.toString())) and
    if number = 1 then result = position else result = position + "#" + number
  )
}

/** One place in the text, whatever the translation unit. */
private string placeOf(AskedInvocation m) {
  exists(Location l | l = m.getActualLocation() |
    result =
      pathOf(l.getFile()) + "|" + l.getStartLine() + "|" + l.getStartColumn() + "|" + l.getEndLine() + "|" + l.getEndColumn()
  )
}

/** `top` stands for the records with the same place and definition. */
private predicate sameTop(AskedInvocation m, string top) { top = placeOf(m) + "|" + definitionId(m.getMacro()) }

private predicate nestedDefinition(AskedInvocation m, string definition) {
  exists(MacroInvocation n | nested(m, n, _) and definition = definitionId(n.getMacro()))
}

private predicate usedInside(string top, string definition, int records) {
  exists(AskedInvocation one | sameTop(one, top) and nestedDefinition(one, definition)) and
  records = count(AskedInvocation m | sameTop(m, top) and nestedDefinition(m, definition))
}

/**
 * `definition` was expanded inside some, but not all records of `top`: the units disagree about a nested macro. In a `#define`
 * that is normal, as the arguments there differ from use to use.
 */
private predicate varies(string top, string definition) {
  exists(AskedInvocation m | sameTop(m, top) and not m.inDefinition()) and
  exists(int records |
    usedInside(top, definition, records) and
    records < count(AskedInvocation m | sameTop(m, top))
  )
}

private string variantOf(AskedInvocation m) {
  exists(string top | sameTop(m, top) |
    result =
      concat(string definition |
        varies(top, definition) and nestedDefinition(m, definition)
      |
        definition, "\n" order by definition
      )
  )
}

private string keyOf(AskedInvocation m) {
  exists(string top | sameTop(m, top) and result = top + "|" + variantOf(m))
}

private predicate numbered(string key, int number) { key = rank[number](string each | each = keyOf(_)) }

/** The number of the records that say the same: one place, one definition and the same nested definitions. */
private int expansionOf(AskedInvocation m) { numbered(keyOf(m), result) }

/**
 * `e` was made from the text of the macro. The uses of a macro in the text of another one are too many, and don't belong to one
 * place.
 */
pragma[nomagic]
private predicate inExpansion(AskedInvocation m, Locatable e) {
  not m.inDefinition() and
  inmacroexpansion(unresolveElement(e), underlyingElement(m)) and
  not e instanceof MacroAccess
}

/**
 * The macro is at least a part of what is at `l`: `BEGIN` for `if (x) {` leaves half a statement. Line 0 is the unknown place that
 * the compiler's own elements of the whole program share.
 */
pragma[nomagic]
private predicate boundTo(AskedInvocation m, Location l) {
  not m.inDefinition() and
  macrolocationbind(underlyingElement(m), l) and
  l.getStartLine() > 0
}

pragma[nomagic]
private predicate partlyFromMacro(Location l, Locatable e) {
  boundTo(_, l) and
  l = e.getLocation() and
  not e instanceof MacroAccess
}

/**
 * The macro left something. With `inFunction` this is `getAnAffectedElement`, but not for all macros of the program, and by
 * location: with thousands of records at one place, the pairs of a macro and an element would be a billion.
 */
private predicate leavesSomething(AskedInvocation m) {
  inExpansion(m, _)
  or
  exists(Location l | boundTo(m, l) and partlyFromMacro(l, _))
}

/** A call of what the macro declares is missing in the expansion: `Logger logger` for `DECLARE(1);`, or `for (int x :`. */
private predicate partOfCall(int expansion) {
  exists(AskedInvocation m, Variable v |
    expansionOf(m) = expansion and
    inExpansion(m, [v.(Locatable), v.getADeclarationEntry()])
  |
    exists(ConstructorCall call | call = v.getInitializer().getExpr() and not inExpansion(m, call))
    or
    exists(RangeBasedForStmt loop | loop.getVariable() = v and not inExpansion(m, loop) and not madeStatement(m, loop))
  )
}

private Function functionOf(Locatable e) {
  (inExpansion(_, e) or partlyFromMacro(_, e) or madeStatement(_, e)) and
  (result = e.(Expr).getEnclosingFunction() or result = e.(Stmt).getEnclosingFunction())
}

private predicate boundPlace(int expansion, Location l) {
  exists(AskedInvocation m | expansionOf(m) = expansion and boundTo(m, l))
}

private predicate functionAt(Location l, Function f) { exists(Locatable e | partlyFromMacro(l, e) and f = functionOf(e)) }

/** `f` has something that the macro left. */
private predicate inFunction(int expansion, Function f) {
  exists(AskedInvocation m, Locatable e | expansionOf(m) = expansion and inExpansion(m, e) and f = functionOf(e))
  or
  exists(Location l | boundPlace(expansion, l) and functionAt(l, f))
}

/** A statement of the macro, up to a semicolon behind it. */
private predicate madeStatement(AskedInvocation m, Stmt s) { not m.inDefinition() and s.getGeneratingMacro() = m }

/** What a macro left in the program as a whole. */
private predicate generated(AskedInvocation m, Locatable e) {
  (inExpansion(m, e) or madeStatement(m, e)) and
  (e instanceof Expr or e instanceof Stmt or e instanceof Declaration or e instanceof DeclarationEntry) and
  not templateText(functionOf(e))
}

/** The definition of `f` starts here, in an asked file. */
private predicate definedAt(Function f, File file, int line, int column) {
  exists(FunctionDeclarationEntry d, Location l |
    d = f.getADeclarationEntry() and
    d.isDefinition() and
    l = d.getLocation() and
    file = l.getFile() and
    askedFile(file, _) and
    line = l.getStartLine() and
    column = l.getStartColumn()
  )
}

/** `f` itself and the classes and functions around it. */
private Element scopeOf(Function f) {
  (f = functionOf(_) or definedAt(f, _, _, _)) and result = f
  or
  exists(Element e | e = scopeOf(f) |
    result = e.(Function).getDeclaringType() or
    result = e.(UserType).getDeclaringType() or
    result = e.(UserType).getEnclosingFunction()
  )
}

/** `f` is the text of a template, not code of the program: that is in the instances. */
private predicate templateText(Function f) {
  exists(Element e | e = scopeOf(f) |
    e instanceof TemplateFunction or
    e instanceof TemplateClass or
    e instanceof PartialClassTemplateSpecialization
  )
}

/** All that is left of the macro is in the text of templates, and in no instance: the program may have none. */
private predicate onlyTemplate(int expansion) {
  exists(Function f | inFunction(expansion, f) and templateText(f)) and
  not exists(Function f | inFunction(expansion, f) and not templateText(f))
}

private predicate unrecorded(AskedInvocation m, File f, int line, int column) {
  not m.inDefinition() and
  not leavesSomething(m) and
  not generated(m, _) and
  exists(Location l | l = m.getActualLocation() |
    f = l.getFile() and line = l.getStartLine() and column = l.getStartColumn()
  )
}

/** The last function that is defined before the macro is the text of a template, whose body the extractor left out. */
private predicate inUnusedTemplate(AskedInvocation m) {
  exists(File f, int line, int column, int start, int at |
    unrecorded(m, f, line, column) and
    start = max(int each | definedAt(_, f, each, _) and each <= line) and
    at = max(int each | definedAt(_, f, start, each) and (start < line or each <= column)) and
    exists(Function g | definedAt(g, f, start, at) and templateText(g)) and
    not exists(Function g | definedAt(g, f, start, at) and exists(g.getBlock()))
  )
}

/** No text is left: the macro is empty, or it is only another macro that leaves nothing. */
private predicate empty(MacroInvocation m) {
  (m instanceof AskedInvocation or nested(_, m, _)) and
  exists(string body | body = m.getMacro().getBody().regexpReplaceAll("(?s)/\\*.*?\\*/|//.*", " ") |
    body.regexpMatch("(?s)\\s*")
    or
    exists(MacroInvocation n |
      n.getParentInvocation() = m and
      empty(n) and
      (
        body.regexpMatch("(?s)\\s*" + n.getMacroName() + "\\s*(\\([^()]*\\))?\\s*")
        or
        // `LEVEL_ ## x(y)`, if the name of the inner macro can't come from an argument.
        n.getMacroName()
            .matches(body.regexpCapture("(?s)\\s*(\\w+)\\s*##\\s*\\w+\\s*(\\([^()]*\\))?\\s*", 1).replaceAll("_", "\\_") + "%") and
        not m.getUnexpandedArgument(_).matches("%" + n.getMacroName().replaceAll("_", "\\_") + "%")
      )
    )
  )
}

/** The macro is in an `#if` or another directive, which leaves no code. */
private predicate inDirective(AskedInvocation m) {
  exists(PreprocessorDirective d, File f, int line |
    askedUse(m, f, line) and
    f = d.getFile() and
    line in [d.getLocation().getStartLine() .. d.getLocation().getEndLine()] and
    not d instanceof Macro
  )
}

private predicate counted(AskedInvocation m, string kind, Locatable e) {
  generated(m, e) and
  (
    kind = "statement" and e instanceof Stmt and not e.(Stmt).isCompilerGenerated()
    or
    kind = "expression" and e instanceof Expr and not e instanceof Conversion and not e.(Expr).isCompilerGenerated()
  )
}

/** How many elements the expansion generated: the largest number of a unit and an instance of a template. */
private int amount(int expansion, string kind) {
  numbered(_, expansion) and
  kind = ["statement", "expression"] and
  result =
    max(int each |
      each = 0
      or
      exists(AskedInvocation m | expansionOf(m) = expansion |
        exists(Function owner | each = strictcount(Locatable e | counted(m, kind, e) and owner = functionOf(e)))
        or
        each = strictcount(Locatable e | counted(m, kind, e) and not exists(functionOf(e)))
      )
    )
}

/** All that is left of this record is in the text of a template: this unit has no such code. */
private predicate onlyText(AskedInvocation m) {
  exists(Locatable e | inExpansion(m, e) and templateText(functionOf(e))) and
  not exists(Locatable e | inExpansion(m, e) and not templateText(functionOf(e)))
}

private predicate accounted(AskedInvocation m) { generated(m, _) or empty(m) or inDirective(m) or onlyText(m) }

/** Why `amount` and `calls` don't tell what was generated, or `yes` if they do. */
private string told(int expansion) {
  if expansion = expansionOf(any(AskedInvocation m | m.inDefinition()))
  then result = "in_text_of_another_macro"
  else
    if
      onlyTemplate(expansion)
      or
      expansion = expansionOf(any(AskedInvocation m | inUnusedTemplate(m) and not empty(m))) and
      not exists(AskedInvocation m | expansionOf(m) = expansion and generated(m, _))
    then result = "uninstantiated_template"
    else
      if exists(AskedInvocation m | expansionOf(m) = expansion and accounted(m))
      then
        if exists(AskedInvocation m | expansionOf(m) = expansion and not accounted(m))
        then result = "partly_recorded"
        else
          if kindOf(expansion, _, _, _, _) = "unsure"
          then result = "label_in_dead_code"
          else
            if callsDiffer(expansion)
            then result = "calls_differ"
            else
              if partOfCall(expansion)
              then result = "part_of_call"
              else result = "yes"
      else (
        numbered(_, expansion) and
        if exists(AskedInvocation m | expansionOf(m) = expansion and leavesSomething(m))
        then result = "part_of_code"
        else result = "nothing_recorded"
      )
}

/**
 * What was expanded at the asked places. Each row is a different result: rows with the same place are the results of different
 * translation units, or of an argument that a macro uses twice. `records` counts the records of the extractor, which can be
 * fewer than the units: equal ones of a header are merged.
 */
query predicate expansions(
  int expansion, string path, int line, int column, string name, string definition, string told, int statements,
  int expressions, int records
) {
  exists(AskedInvocation m, Location l |
    expansion = expansionOf(m) and
    l = m.getActualLocation() and
    path = pathOf(l.getFile()) and
    line = l.getStartLine() and
    column = l.getStartColumn() and
    name = m.getMacroName() and
    definition = definitionId(m.getMacro()) and
    told = told(expansion) and
    statements = amount(expansion, "statement") and
    expressions = amount(expansion, "expression") and
    records = count(AskedInvocation o | expansionOf(o) = expansion)
  )
}

/** The macros that were expanded inside an expansion. `depth` is 1 for those in the text or the arguments of the asked macro. */
query predicate nested_expansions(int expansion, string definition, int depth) {
  definition = definitionId(_) and
  depth =
    min(AskedInvocation m, MacroInvocation n, int each |
      expansion = expansionOf(m) and
      nested(m, n, each) and
      definition = definitionId(n.getMacro())
    |
      each
    )
}

/** The names that `-D` or `/D` defines. */
private predicate commandLine(string name) {
  exists(Compilation c, int i, string argument | argument = c.getExpandedArgument(i) |
    name = argument.regexpCapture("(?s)[-/]D\\s*(\\w+).*", 1)
    or
    argument = ["-D", "/D"] and name = c.getExpandedArgument(i + 1).regexpCapture("(?s)(\\w+).*", 1)
  )
}

/**
 * All definitions that the build processed of the asked macros and of those that the expansions used. A definition that `#if`
 * switched off isn't one of them. The place and text of one outside the source root, in the system or a library, are left out.
 */
query predicate definitions(
  string definition, string name, string origin, string path, int line, string head, string body
) {
  exists(Macro d, Location l |
    relevant(d) and
    l = d.getLocation() and
    definition = definitionId(d) and
    name = d.getName() and
    if inSource(l.getFile())
    then (
      origin = "file" and path = pathOf(l.getFile()) and line = l.getStartLine() and head = d.getHead() and body = d.getBody()
    ) else (
      path = "" and
      line = 0 and
      if pathOf(l.getFile()) = ""
      then (
        head = d.getHead() and
        body = d.getBody() and
        if commandLine(name) then origin = "command_line" else origin = "compiler"
      ) else (
        origin = "outside_source" and head = "" and body = ""
      )
    )
  )
}

private predicate generatedCall(AskedInvocation m, Call call) { generated(m, call) }

/** The statement that has the code of `e`, which for the code of a lambda is the statement with the lambda. */
private Stmt outwards(Stmt s) {
  result = s.getParentStmt()
  or
  result = s.getParent().(Expr).getEnclosingStmt()
  or
  exists(LambdaExpression l | l.getLambdaFunction().getBlock() = s and result = l.getEnclosingStmt())
}

private Element codeAround(Call call) {
  generatedCall(_, call) and result = call
  or
  exists(Element e | e = codeAround(call) |
    result = e.(Expr).getParent() or
    result = e.(Expr).getEnclosingStmt() or
    result = e.(Stmt).getParent() or
    result.(Expr).getAnImplicitDestructorCall() = e or
    result.(Stmt).getAnImplicitDestructorCall() = e or
    result.(LambdaExpression).getLambdaFunction().getBlock() = e
  )
}

/** A condition around a generated call, or a part of one. */
private predicate tested(Expr e) {
  exists(Element a | a = codeAround(_) |
    e = a.(IfStmt).getCondition() or
    e = a.(ConstexprIfStmt).getCondition() or
    e = a.(WhileStmt).getCondition() or
    e = a.(ForStmt).getCondition() or
    e = a.(ConditionalExpr).getCondition() or
    e = a.(BinaryLogicalOperation).getLeftOperand()
  )
  or
  exists(Expr o | tested(o) | e = o.(BinaryLogicalOperation).getAnOperand() or e = o.(NotExpr).getOperand())
}

/** The number that the condition always is, after its casts: `(int)0.5` is 0. The value of a text isn't its truth. */
private float constant(Expr e) {
  tested(e) and
  not e instanceof StringLiteral and
  (e.getUnspecifiedType() instanceof ArithmeticType or e.getUnspecifiedType() instanceof Enum) and
  result = e.getFullyConverted().getValue().toFloat()
}

private predicate isFalse(Expr e) {
  constant(e) = 0
  or
  tested(e) and
  (
    isFalse(e.(LogicalAndExpr).getAnOperand())
    or
    isFalse(e.(LogicalOrExpr).getLeftOperand()) and isFalse(e.(LogicalOrExpr).getRightOperand())
    or
    isTrue(e.(NotExpr).getOperand())
  )
}

private predicate isTrue(Expr e) {
  constant(e) != 0
  or
  tested(e) and
  (
    isTrue(e.(LogicalOrExpr).getAnOperand())
    or
    isTrue(e.(LogicalAndExpr).getLeftOperand()) and isTrue(e.(LogicalAndExpr).getRightOperand())
    or
    isFalse(e.(NotExpr).getOperand())
  )
}

/** A constant condition skips `e`. `within` is the statement that a jump would have to enter to run it all the same. */
private predicate skipped(Element e, Element within) {
  exists(IfStmt i | isFalse(i.getCondition()) and e = i.getThen() or isTrue(i.getCondition()) and e = i.getElse()) and within = e
  or
  exists(ConstexprIfStmt i | isFalse(i.getCondition()) and e = i.getThen() or isTrue(i.getCondition()) and e = i.getElse()) and
  within = e
  or
  exists(ConditionalExpr c | isFalse(c.getCondition()) and e = c.getThen() or isTrue(c.getCondition()) and e = c.getElse()) and
  within = e
  or
  exists(LogicalAndExpr a | isFalse(a.getLeftOperand()) and e = a.getRightOperand()) and within = e
  or
  exists(LogicalOrExpr o | isTrue(o.getLeftOperand()) and e = o.getRightOperand()) and within = e
  or
  exists(WhileStmt w | isFalse(w.getCondition()) and e = w.getStmt()) and within = e
  or
  exists(ForStmt f | isFalse(f.getCondition()) and e = [f.getStmt().(Element), f.getUpdate()] and within = f.getStmt())
}

/** `s` is a label, or a `case` of a `switch` outside `around`: a jump to it enters `around`. */
private predicate labelIn(Stmt s, Stmt around) {
  (s instanceof LabelStmt or s instanceof SwitchCase) and
  s.getEnclosingFunction() = any(Stmt within | skipped(_, within)).getEnclosingFunction() and
  around = s
  or
  exists(Stmt inner | labelIn(s, inner) and around = inner.getParentStmt()) and
  not around = s.(SwitchCase).getSwitchStmt()
}

private predicate neverRuns(Call call) {
  exists(Element e | e = codeAround(call) |
    e.(Expr).isUnevaluated()
    or
    exists(Element within | skipped(e, within) and not labelIn(_, within))
  )
}

private predicate behindLabel(Call call) {
  not neverRuns(call) and
  exists(Element within | skipped(codeAround(call), within) and labelIn(_, within))
}

/** The call is written in an argument of the macro, not in the text of a macro. */
private predicate inArgument(AskedInvocation m, Call call) {
  generatedCall(m, call) and
  exists(Location inner, Location around | inner = call.getLocation() and around = m.getLocation() |
    inside(inner, around) and not inside(around, inner)
  )
}

private Stmt statementOf(Locatable e) {
  generated(_, e) and
  (result = e or result = e.(Expr).getEnclosingStmt())
}

private Stmt around(Stmt s) {
  s = statementOf(_) and result = s
  or
  result = outwards(around(s))
}

/**
 * One body of a function with code of this record. The instances of a template have one each. A lambda belongs to the body around
 * it, and the functions that the compiler adds to it don't count.
 */
private predicate instance(int expansion, AskedInvocation m, Element body) {
  expansion = expansionOf(m) and
  exists(Locatable e | generated(m, e) and body = bodyOf(e) and not functionOf(e).isCompilerGenerated())
}

private Element bodyOf(Locatable e) {
  exists(Stmt last | last = around(statementOf(e)) and not exists(outwards(last)) |
    if last = any(LambdaExpression l).getLambdaFunction().getBlock()
    then exists(LambdaExpression l | l.getLambdaFunction().getBlock() = last and result = withoutStatement(l))
    else result = last
  )
  or
  generated(_, e) and
  e instanceof Expr and
  not exists(statementOf(e)) and
  if hasBody(functionOf(e), _) then hasBody(functionOf(e), result) else result = withoutStatement(e)
}

/** Where an expression is that belongs to no statement, as in `decltype` or in the initializer of a global variable or a field. */
private Element withoutStatement(Expr e) {
  if exists(e.getEnclosingFunction()) then result = e.getEnclosingFunction() else result = e.getFile()
}

/** Generated statements of `f` are in this body. */
private predicate hasBody(Function f, Stmt body) {
  exists(Locatable e | f = functionOf(e) and body = around(statementOf(e)) and not exists(outwards(body)))
}

/** A function of a class in a function, as of a lambda, has only its own name. */
private string targetOf(Call call) {
  generatedCall(_, call) and
  if exists(call.getTarget().getQualifiedName())
  then result = call.getTarget().getQualifiedName()
  else
    if exists(call.getTarget())
    then result = call.getTarget().getName()
    else result = ""
}

/**
 * How a call in this instance runs: `never_runs` in `sizeof` or behind a constant condition, `unsure` behind one that a jump can
 * go around, `argument` if it is written in the argument of the macro, and otherwise `macro`.
 */
private string kindOf(int expansion, AskedInvocation m, Element body, string target, Call call) {
  generatedCall(m, call) and
  expansion = expansionOf(m) and
  body = bodyOf(call) and
  target = targetOf(call) and
  if neverRuns(call)
  then result = "never_runs"
  else
    if behindLabel(call)
    then result = "unsure"
    else
      if inArgument(m, call)
      then result = "argument"
      else result = "macro"
}

private predicate runsIn(int expansion, AskedInvocation m, Element body, string target) {
  kindOf(expansion, m, body, target, _) = ["argument", "macro"]
}

private predicate fromText(int expansion, AskedInvocation m, Element body, string target) {
  exists(Call call | exists(kindOf(expansion, m, body, target, call)) and not inArgument(m, call))
}

/** Units or instances of a template disagree: a call runs only in some, or the text of the macro calls something only in some. */
private predicate callsDiffer(int expansion) {
  exists(string target, AskedInvocation m, Element body |
    runsIn(expansion, _, _, target) and
    kindOf(expansion, m, body, target, _) = "never_runs" and
    not runsIn(expansion, m, body, target)
  )
  or
  exists(string target |
    strictcount(AskedInvocation m, Element body | fromText(expansion, m, body, target)) <
      strictcount(AskedInvocation m, Element body | instance(expansion, m, body))
  )
}

/**
 * The functions that the generated code calls, by their qualified names if they have one. `target` is empty for a call through a
 * pointer. A call that runs somewhere isn't also listed as `never_runs`. `virtual` is 1 if the object decides which function it
 * is.
 */
query predicate calls(int expansion, string target, string kind, int virtual) {
  exists(Call call |
    kind = kindOf(expansion, _, _, target, call) and
    (if call.(FunctionCall).isVirtual() then virtual = 1 else virtual = 0) and
    not (kind = "never_runs" and runsIn(expansion, _, _, target))
  )
}

/** `#ifdef NAME` and the like at an asked line: the macro is looked up there, not expanded. */
query predicate lookups(string path, int line, string name) {
  exists(MacroAccess m, File f |
    askedUse(m, f, line) and
    not m instanceof MacroInvocation and
    name = m.getMacroName() and
    path = pathOf(f)
  )
}

pragma[nomagic]
private Location onAskedLine(File f, int line) {
  askedLine(f, line, _) and
  f = result.getFile() and
  line = result.getStartLine()
}

pragma[nomagic]
private predicate codeOnAskedLine(Locatable e, File f, int line) { e.getLocation() = onAskedLine(f, line) }

pragma[nomagic]
private predicate named(Locatable e, File f, int line, string name) {
  codeOnAskedLine(e, f, line) and
  (
    name = e.(Call).getTarget().getName() or
    name = e.(Access).getTarget().getName() or
    name = e.(DeclarationEntry).getName() or
    name = e.(TypeTemplateParameter).getName() or
    name = e.(TypeMention).getMentionedType().getName()
  ) and
  askedLine(f, line, name)
}

/** The code is from the text of a macro, not written in its argument. */
private predicate fromMacroText(Locatable e) {
  named(e, _, _, _) and
  exists(MacroInvocation m |
    inmacroexpansion(unresolveElement(e), underlyingElement(m)) and
    e.getLocation() = [m.getLocation(), m.getActualLocation()]
  )
}

/** The asked name is a function, a variable, a type or a parameter of a template in this line, for at least one unit. */
query predicate plain_uses(string path, int line, string name) {
  exists(Locatable e, File f |
    named(e, f, line, name) and
    not fromMacroText(e) and
    path = pathOf(f)
  )
}

/** `m` is in this asked line, and has the asked name as a word in an argument, outside of texts. */
private predicate hasInArgument(MacroInvocation m, File f, int line, string name) {
  exists(int first, int last |
    inAskedFile(m, f, first, last) and
    askedLine(f, line, name) and
    line in [first .. last] and
    m.getUnexpandedArgument(_)
        .regexpReplaceAll("\"(\\\\.|[^\"\\\\])*\"", "\"\"")
        .regexpMatch("(?s)(.*\\W)?" + name + "(\\W.*)?")
  )
}

private MacroInvocation outer(AskedInvocation o) {
  result = o.getParentInvocation() or result = outer(o).getParentInvocation()
}

private predicate expandedUnder(MacroInvocation m, File f, int line, string name, int column) {
  exists(AskedInvocation o |
    m = outer(o) and
    askedUse(o, f, line) and
    name = o.getMacroName() and
    column = o.getActualLocation().getStartColumn()
  )
}

/**
 * Another macro has the asked name in its argument, from the start to the end that are given. `expanded` lists the columns of the
 * line where the name was expanded for that macro: if a place isn't there, this unit drops, joins or quotes that argument, or the
 * name isn't a macro in it.
 */
query predicate unexpanded_arguments(
  string path, int line, string name, int start_line, int start_column, int end_line, int end_column, string expanded
) {
  exists(MacroInvocation m, File f, Location l |
    hasInArgument(m, f, line, name) and
    l = m.getActualLocation() and
    path = pathOf(f) and
    start_line = l.getStartLine() and
    start_column = l.getStartColumn() and
    end_line = l.getEndLine() and
    end_column = l.getEndColumn() and
    expanded = concat(int column | expandedUnder(m, f, line, name, column) | column.toString(), " " order by column)
  )
}

private File includer(File f) {
  askedFile(f, _) and result = f
  or
  exists(Include i | i.getIncludedFile() = includer(f) and result = i.getFile())
}

private string baseName(File f) { result = f.getBaseName().toLowerCase() }

/** The base name of a file that an option includes before the text of the unit. */
private string forcedInclude(Compilation c) {
  exists(int i, string argument | argument = c.getExpandedArgument(i) |
    result = argument.regexpCapture("(?i)[-/]FI\\s*\"?(?:.*[/\\\\])?([^/\\\\\"]+)\"?", 1).toLowerCase()
    or
    argument = ["-include", "-imacros", "-include-pch", "--include", "/FI", "-FI"] and
    result = c.getExpandedArgument(i + 1).regexpCapture("(?:.*[/\\\\])?([^/\\\\]+)", 1).toLowerCase()
  )
}

/** The extractor recorded only that the options come from a file or a pipe, so an option can include files that nothing shows. */
private predicate hiddenOptions(Compilation c) { c.getExpandedArgument(_).matches("@%") }

/** The files that a compilation starts from: its text, those of its options, and those of its precompiled header. */
private File startOf(Compilation c) {
  result = c.getAFileCompiled()
  or
  forcedInclude(c) = baseName(result)
  or
  exists(@pch p, Compilation creator | pch_creations(p, creator, _) and pch_uses(p, c, _) and result = startOf(creator))
}

/** The compilation can have read the file. */
private predicate reads(Compilation c, File f) { startOf(c) = includer(f) }

private predicate error(Diagnostic d, Compilation c) { d.getSeverity() >= 3 and c = d.getCompilation() }

private predicate stopped(Compilation c) {
  not c.normalTermination() or exists(Diagnostic d | error(d, c) and d.getSeverity() = 5)
}

private predicate failed(Compilation c) { error(_, c) or stopped(c) }

/** An error in another file, or one without a place. The extractor adds one without a place to each compilation with errors. */
private predicate failedOutside(Compilation c, File f) {
  askedFile(f, _) and
  failed(c) and
  (
    exists(Diagnostic d | error(d, c) and d.getFile() != f and d.getFile().getAbsolutePath() != "")
    or
    not exists(Diagnostic d | error(d, c) and d.getFile() = f)
  )
}

/**
 * The asked files that the build read. `compiled` counts the compilations of the file itself: 0 for a header. `units` counts
 * those that can have read it, `failed` those of them with an error outside this file, and `elsewhere` the other compilations
 * with errors.
 */
query predicate files(string path, int compiled, int units, int failed, int elsewhere) {
  exists(File f |
    askedFile(f, _) and
    path = pathOf(f) and
    compiled = count(Compilation c, int i | c.getFileCompiled(i) = f) and
    units = count(Compilation c, int i | reads(c, f) and exists(c.getFileCompiled(i))) and
    failed = count(Compilation c | reads(c, f) and failedOutside(c, f)) and
    elsewhere = count(Compilation c | failed(c) and not reads(c, f))
  )
}

/** The errors in the asked files, and those in other files of the units that can have read them. */
query predicate errors(string path, string error_path, int line, int compilations) {
  exists(File f, File g |
    askedFile(f, _) and
    path = pathOf(f) and
    error_path = pathOf(g) and
    compilations =
      strictcount(Compilation c |
        (reads(c, f) or f = g) and
        exists(Diagnostic d | error(d, c) and g = d.getFile() and line = d.getLocation().getStartLine())
      )
  )
}

/** The build as a whole: compilations, those that stopped at an error, and those whose options aren't known. */
query predicate compilations(int compilations, int stopped, int hidden) {
  compilations = count(Compilation c) and
  stopped = count(Compilation c | stopped(c)) and
  hidden = count(Compilation c | hiddenOptions(c))
}

/** All files that the build compiled, which tell this database from another one. */
query predicate compiled_files(string path) { path = pathOf(any(Compilation c).getAFileCompiled()) }

/** The files that the compilations of `path` start from. With `includes`, that gives all files that they can have read. */
query predicate starts(string path, string start) {
  exists(Compilation c | path = pathOf(c.getAFileCompiled()) and start = pathOf(startOf(c)))
}

/** Which file includes which one, in at least one compilation. */
query predicate includes(string path, string included) {
  exists(Include i | path = pathOf(i.getFile()) and included = pathOf(i.getIncludedFile()))
}

/** The asked places as the query read them. */
query predicate asked_places(string path, int line, string name) { askedPlaces(path, line, name) }

/** The lines `first` to `last` belong to the `#if`, `#elif` or `#else` in line `directive`. */
private predicate section(PreprocessorBranchDirective d, File f, int directive, int first, int last) {
  f = d.getFile() and
  askedFile(f, _) and
  directive = d.getLocation().getStartLine() and
  first = d.getLocation().getEndLine() + 1 and
  last = d.getNext().getLocation().getStartLine() - 1
}

private predicate compiledSection(PreprocessorBranchDirective d) {
  d.(PreprocessorBranch).wasTaken()
  or
  d instanceof PreprocessorElse and
  exists(PreprocessorBranch before | before.getNext() = d and before.wasNotTaken())
}

private predicate skippedSection(PreprocessorBranchDirective d) {
  d.(PreprocessorBranch).wasNotTaken()
  or
  exists(PreprocessorBranch before |
    before.getIf() = d.getIf() and
    before.getLocation().getStartLine() < d.getLocation().getStartLine() and
    before.wasTaken()
  )
}

/**
 * An include guard also skips the lines, but only in a unit that already has them. The name must have no other definition, and
 * the file must not be compiled itself: a second time could be with other options.
 */
private predicate guard(PreprocessorIfndef d) {
  exists(Macro g, int first |
    section(d, g.getFile(), _, first, _) and
    g.getName() = d.getHead() and
    g.getLocation().getStartLine() in [first .. first + 2] and
    count(Macro other | other.getName() = g.getName()) = 1 and
    not commandLine(g.getName()) and
    not g.getFile() = any(Compilation c).getAFileCompiled()
  )
}

/** At least one compilation read this section. */
private predicate compiledAt(File f, int directive) {
  exists(PreprocessorBranchDirective d | section(d, f, directive, _, _) and compiledSection(d))
}

/**
 * The lines that each `#if`, `#elif` and `#else` of an asked file decides on, and whether the compilations took them: `yes`, `no`,
 * `both`, or `unknown` without a record. The front end records nothing inside of a branch that it skips.
 */
query predicate branches(string path, int directive, int first, int last, string taken) {
  exists(File f |
    section(_, f, directive, first, last) and
    first <= last and
    path = pathOf(f) and
    if exists(PreprocessorBranchDirective d | section(d, f, directive, _, _) and skippedSection(d))
    then if compiledAt(f, directive) then taken = "both" else taken = "no"
    else
      if compiledAt(f, directive) then taken = "yes" else taken = "unknown"
  )
}

/** The asked lines that `#if` switched off: `never` compiled in this build, or only `sometimes`. */
query predicate switched_off(string path, int line, int directive, string compiled) {
  exists(PreprocessorBranchDirective d, File f, int first, int last |
    section(d, f, directive, first, last) and
    skippedSection(d) and
    not guard(d) and
    askedLine(f, line, _) and
    line in [first .. last] and
    path = pathOf(f) and
    if compiledAt(f, directive) then compiled = "sometimes" else compiled = "never"
  )
}

/** The number of rows of each other result set, so that a cut one is found. */
query predicate row_counts(string result_set, int rows) {
  result_set = "asked_places" and
  rows = count(string a, int b, string c | asked_places(a, b, c))
  or
  result_set = "branches" and
  rows = count(string a, int b, int c, int d, string e | branches(a, b, c, d, e))
  or
  result_set = "calls" and
  rows = count(int a, string b, string c, int d | calls(a, b, c, d))
  or
  result_set = "compilations" and
  rows = count(int a, int b, int c | compilations(a, b, c))
  or
  result_set = "compiled_files" and
  rows = count(string a | compiled_files(a))
  or
  result_set = "definitions" and
  rows = count(string a, string b, string c, string d, int e, string f, string g | definitions(a, b, c, d, e, f, g))
  or
  result_set = "errors" and
  rows = count(string a, string b, int c, int d | errors(a, b, c, d))
  or
  result_set = "expansions" and
  rows =
    count(int a, string b, int c, int d, string e, string f, string g, int h, int i, int j |
      expansions(a, b, c, d, e, f, g, h, i, j)
    )
  or
  result_set = "files" and
  rows = count(string a, int b, int c, int d, int e | files(a, b, c, d, e))
  or
  result_set = "includes" and
  rows = count(string a, string b | includes(a, b))
  or
  result_set = "lookups" and
  rows = count(string a, int b, string c | lookups(a, b, c))
  or
  result_set = "nested_expansions" and
  rows = count(int a, string b, int c | nested_expansions(a, b, c))
  or
  result_set = "plain_uses" and
  rows = count(string a, int b, string c | plain_uses(a, b, c))
  or
  result_set = "starts" and
  rows = count(string a, string b | starts(a, b))
  or
  result_set = "switched_off" and
  rows = count(string a, int b, int c, string d | switched_off(a, b, c, d))
  or
  result_set = "unexpanded_arguments" and
  rows = count(string a, int b, string c, int d, int e, int f, int g, string h | unexpanded_arguments(a, b, c, d, e, f, g, h))
}
