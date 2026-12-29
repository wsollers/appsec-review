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
 * `python -m appsec_review.codeql.macro_facts places` writes the file.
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

/** The macro is at least a part of what is at `l`: `BEGIN` for `if (x) {` leaves half a statement. */
pragma[nomagic]
private predicate boundTo(AskedInvocation m, Location l) {
  not m.inDefinition() and
  macrolocationbind(underlyingElement(m), l)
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
        n.getMacroName().matches(body.regexpCapture("(?s)\\s*(\\w+)\\s*##\\s*\\w+\\s*(\\([^()]*\\))?\\s*", 1).replaceAll("_", "\\_") + "%") and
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
      if
        exists(AskedInvocation m | expansionOf(m) = expansion and generated(m, _))
        or
        forex(AskedInvocation m | expansionOf(m) = expansion | empty(m) or inDirective(m))
      then result = "yes"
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

private Element codeAround(Call call) {
  generatedCall(_, call) and result = call
  or
  result = codeAround(call).(Expr).getParent()
  or
  result = codeAround(call).(Stmt).getParent()
}

/** A constant condition keeps the program from ever running `e`. */
private predicate switchedOff(Element e) {
  exists(IfStmt i | i.getCondition().getValue() = "0" and e = i.getThen())
  or
  exists(IfStmt i | i.getCondition().getValue() != "0" and e = i.getElse())
  or
  exists(ConstexprIfStmt i | i.getCondition().getValue() = "0" and e = i.getThen())
  or
  exists(ConstexprIfStmt i | i.getCondition().getValue() != "0" and e = i.getElse())
  or
  exists(ConditionalExpr c | c.getCondition().getValue() = "0" and e = c.getThen())
  or
  exists(ConditionalExpr c | c.getCondition().getValue() != "0" and e = c.getElse())
  or
  exists(LogicalAndExpr a | a.getLeftOperand().getValue() = "0" and e = a.getRightOperand())
  or
  exists(LogicalOrExpr o | o.getLeftOperand().getValue() != "0" and e = o.getRightOperand())
  or
  exists(WhileStmt w | w.getCondition().getValue() = "0" and e = w.getStmt())
}

/** The call is written in an argument of the macro, not in the text of a macro. */
private predicate inArgument(AskedInvocation m, Call call) {
  generatedCall(m, call) and
  exists(Location inner, Location around | inner = call.getLocation() and around = m.getLocation() |
    inside(inner, around) and not inside(around, inner)
  )
}

/**
 * The functions that the generated code calls, by their qualified names. `target` is empty for a call through a pointer. `kind` is
 * `never_runs` for a call in `sizeof` or behind a constant condition, `argument` for one that is written in the argument of the
 * macro, and otherwise `macro`.
 */
query predicate calls(int expansion, string target, string kind) {
  exists(Call call, AskedInvocation m |
    generatedCall(m, call) and
    expansion = expansionOf(m) and
    (if exists(call.getTarget()) then target = call.getTarget().getQualifiedName() else target = "") and
    if call.isUnevaluated() or switchedOff(codeAround(call))
    then kind = "never_runs"
    else
      if inArgument(m, call)
      then kind = "argument"
      else kind = "macro"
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

/** The asked name is a function, a variable or a parameter of a template in this line, for at least one unit. */
query predicate plain_uses(string path, int line, string name) {
  exists(Locatable e, File f |
    codeOnAskedLine(e, f, line) and
    (
      name = e.(Call).getTarget().getName() or
      name = e.(Access).getTarget().getName() or
      name = e.(DeclarationEntry).getName() or
      name = e.(TypeTemplateParameter).getName()
    ) and
    askedLine(f, line, name) and
    not e.isInMacroExpansion() and
    path = pathOf(f)
  )
}

/** An asked macro without an expansion is a word in the argument of another macro, which drops, joins or quotes the word. */
query predicate unexpanded_arguments(string path, int line, string name) {
  exists(MacroInvocation m, File f, int first, int last |
    inAskedFile(m, f, first, last) and
    askedLine(f, line, name) and
    line in [first .. last] and
    not exists(AskedInvocation o | askedUse(o, f, line) and o.getMacroName() = name) and
    m.getUnexpandedArgument(_).regexpMatch("(?s)(.*\\W)?" + name + "(\\W.*)?") and
    path = pathOf(f)
  )
}

private File includer(File f) {
  askedFile(f, _) and result = f
  or
  exists(Include i | i.getIncludedFile() = includer(f) and result = i.getFile())
}

/**
 * The asked files that the build read. `compiled` counts the compilations of the file itself, `finished` those that ended
 * normally: 0 for a header. `units` is the largest number of compilations that can have read the file, also by `#include`.
 */
query predicate files(string path, int compiled, int finished, int units) {
  exists(File f |
    askedFile(f, _) and
    path = pathOf(f) and
    compiled = count(Compilation c | c.getAFileCompiled() = f) and
    finished = count(Compilation c | c.getAFileCompiled() = f and c.normalTermination()) and
    units = count(Compilation c | c.getAFileCompiled() = includer(f))
  )
}

/** Errors in the asked files. In line 0: a compilation of the file that stopped at an error somewhere. */
query predicate errors(string path, int line, int severity) {
  exists(Diagnostic d, File f |
    askedFile(f, _) and
    path = pathOf(f) and
    severity = d.getSeverity() and
    severity >= 3
  |
    f = d.getLocation().getFile() and line = d.getLocation().getStartLine()
    or
    severity = 5 and f = d.getCompilation().getAFileCompiled() and line = 0
  )
}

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

/** An include guard also skips the lines, but only in a unit that already has them. */
private predicate guard(PreprocessorIfndef d) {
  exists(Macro g, int first |
    section(d, g.getFile(), _, first, _) and
    g.getName() = d.getHead() and
    g.getLocation().getStartLine() in [first .. first + 2]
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
    if exists(PreprocessorBranchDirective o | section(o, f, directive, _, _) and compiledSection(o))
    then compiled = "sometimes"
    else compiled = "never"
  )
}
