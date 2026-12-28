/** What compile errors do to the code of a database. */

import cpp
import Program

module Damage {
  /** The extractor stops after this many errors in one file. */
  private int errorLimit() { result = 1000 }

  private predicate anyError() { exists(Diagnostic d | Program::isError(d)) }

  private predicate placed(Diagnostic d) { Program::isError(d) and Program::path(d.getFile()) != "" }

  /** Every error of this compilation has a place, except the summary "There was an error during this compilation". */
  predicate located(Compilation c) {
    c.normalTermination() and
    not exists(Diagnostic d | d.getCompilation() = c and d instanceof CompilerCatastrophe) and
    strictcount(Diagnostic d | placed(d) and d.getCompilation() = c) < errorLimit() and
    // The summary is the only message without a place. A second one would be an error that nothing here shows.
    count(Diagnostic d | Program::isError(d) and not placed(d) and d.getCompilation() = c) <= 1
    or
    c.normalTermination() and
    not exists(Diagnostic d | Program::isError(d) and d.getCompilation() = c)
  }

  private predicate erroneous(Type t) {
    t instanceof ErroneousType or
    erroneous(t.(DerivedType).getBaseType()) or
    erroneous(t.(TypedefType).getBaseType()) or
    erroneous(t.(Decltype).getBaseType()) or
    erroneous(t.(RoutineType).getReturnType()) or
    erroneous(t.(RoutineType).getAParameterType()) or
    erroneous(t.(PointerToMemberType).getBaseType()) or
    erroneous(t.(Class).getATemplateArgument()) or
    t.(Class).getATemplateArgument() instanceof ErrorExpr
  }

  private string templateName(Class c) { result = Program::className(c).regexpReplaceAll("<.*", "") }

  /** A template that no file defines is empty too: its instances have no code. */
  private predicate empty(Class c) {
    not exists(c.getABaseClass()) and
    not exists(Declaration member | member = c.getAMember() | not member.(Function).isCompilerGenerated())
  }

  /**
   * `Checked<sizeof(Failed<false>)>` with `template <int> struct Checked {};`: the error only makes a type, and no other
   * type in its place would have any code. Where a declaration has the type, that is a place of its own.
   */
  private predicate argumentOfEmptyClass(ErrorExpr e) {
    not exists(e.getParent()) and
    not exists(e.getEnclosingFunction()) and
    not function_template_argument_value(_, _, e) and
    not variable_template_argument_value(_, _, e) and
    not alias_template_argument_value(_, _, e) and
    not template_template_argument_value(_, _, e) and
    not concept_template_argument_value(_, _, e) and
    not fun_decl_noexcept(_, e) and
    not explicit_specifier_exprs(_, e) and
    not decltypes(_, e, _, _, _) and
    not attribute_arg_constant(_, e) and
    not attribute_arg_expr(_, e) and
    exists(Class c | c.getATemplateArgument() = e) and
    forall(Class c, Class any_instance |
      c.getATemplateArgument() = e and templateName(any_instance) = templateName(c)
    |
      empty(any_instance)
    )
  }

  /** The database gives this argument of every call of an allocator as an error. */
  private predicate allocatorArgument(Expr e) {
    e = any(NewOrNewArrayExpr n).getAllocatorCall().getArgument(0)
  }

  private predicate instanceForFaultyClass(Function f) {
    exists(Type t |
      f.isFromTemplateInstantiation(_) and
      (t = f.getATemplateArgument() or t = f.getDeclaringType().getATemplateArgument()) and
      Program::faulty(t.stripType())
    )
  }

  /** A branch that the compiler dropped for a class with errors. It may have the wrong value for the condition. */
  private predicate droppedBranch(ConstexprIfStmt s) {
    instanceForFaultyClass(s.getEnclosingFunction()) and
    (
      // The database has an empty statement in its place.
      s.getThen() instanceof EmptyStmt
      or
      s.getElse() instanceof EmptyStmt
      or
      not exists(s.getElse()) and
      exists(ConstexprIfStmt other |
        other.getEnclosingFunction().isFromUninstantiatedTemplate(_) and
        other.getLocation() = s.getLocation() and
        exists(other.getElse())
      )
    )
  }

  private newtype TRegion =
    TFunction(Function f) { functionLines(f, _, _, _, _) } or
    TClass(Class c) { Program::path(c.getDefinitionLocation().getFile()) != "" } or
    TItem(Location l) {
      exists(DeclarationEntry d | l = d.getLocation() and Program::path(l.getFile()) != "")
    }

  private predicate functionLines(Function f, File file, int first, int column, int last) {
    exists(Location name, Location body |
      name = f.getDefinitionLocation() and
      body = f.getBlock().getLocation() and
      not f.isCompilerGenerated() and
      file = name.getFile() and
      Program::path(file) != "" and
      file = body.getFile() and
      first = name.getStartLine() and
      column = name.getStartColumn() and
      last = body.getEndLine() and
      last >= first
    )
  }

  /** Complete source text around a place: a function, a class, or a declaration outside both. */
  class Region extends TRegion {
    string kind() {
      this = TFunction(_) and result = "function"
      or
      this = TClass(_) and result = "class"
      or
      this = TItem(_) and result = "declaration"
    }

    /** `last` is 0 if the database doesn't have the end. */
    predicate lines(File file, int first, int column, int last) {
      exists(Function f | this = TFunction(f) and functionLines(f, file, first, column, last))
      or
      exists(Location l |
        this = TClass(any(Class c | l = c.getDefinitionLocation())) or
        this = TItem(l)
      |
        file = l.getFile() and first = l.getStartLine() and column = l.getStartColumn() and last = 0
      )
    }

    string toString() { result = this.kind() }
  }

  private Region regionOfFunction(Function f) {
    result = TFunction(f)
    or
    not functionLines(f, _, _, _, _) and
    result = regionOfClass(f.getDeclaringType())
  }

  /** The class of a lambda has no place of its own. */
  private Region regionOfClass(Class c) {
    result = TClass(c)
    or
    not exists(TClass(c)) and
    result = regionOfFunction(c.(Closure).getLambdaExpression().getEnclosingFunction())
  }

  private Region regionOfEntry(DeclarationEntry d) {
    exists(Declaration of | of = d.getDeclaration() |
      result = regionOfFunction(of.(LocalScopeVariable).getFunction())
      or
      result = regionOfFunction(of.(UserType).getEnclosingFunction())
      or
      result = regionOfClass(of.(Field).getDeclaringType())
      or
      result = regionOfClass(of.(MemberFunction).getDeclaringType())
      or
      result = TFunction(of)
      or
      not of instanceof LocalScopeVariable and
      not exists(of.(UserType).getEnclosingFunction()) and
      not of.isMember() and
      not exists(TFunction(of)) and
      result = TItem(d.getLocation())
    )
    or
    // A parameter of a function without a body.
    exists(Function f |
      f = d.getDeclaration().(Parameter).getFunction() and
      not exists(regionOfFunction(f)) and
      result = TItem(f.getADeclarationLocation())
    )
  }

  private predicate faultyExpression(Expr e) {
    (
      e instanceof ErrorExpr and
      not allocatorArgument(e) and
      not argumentOfEmptyClass(e)
      or
      // With the wrong type, a call around it can go to another overload.
      not e instanceof ErrorExpr and
      erroneous(e.getType())
    ) and
    // A template without an instance never runs.
    not e.isFromUninstantiatedTemplate(_)
  }

  /** `e` is an error, or the error is a part of it. */
  private predicate around(Element e) {
    faultyExpression(e)
    or
    exists(Expr part | around(part) and e = part.getParent())
  }

  /** The variable with the initialiser that `e` is a part of. */
  private Variable initialised(Expr e) {
    around(e) and
    (
      result = e.getParent().(Initializer).getDeclaration()
      or
      result = initialised(e.getParent())
    )
  }

  private Region regionOfExpression(Expr e) {
    result = regionOfFunction(e.getEnclosingFunction())
    or
    not exists(e.getEnclosingFunction()) and
    exists(Variable v | v = initialised(e) |
      result = regionOfClass(v.(Field).getDeclaringType())
      or
      not v instanceof Field and result = TItem(v.getDefinitionLocation())
    )
  }

  /** The nearest code around `e` with a place. The error itself often has none. */
  private Location near(Element e) {
    around(e) and
    (
      result = e.getLocation() and Program::path(result.getFile()) != ""
      or
      not Program::path(e.getLocation().getFile()) != "" and result = near(e.(Expr).getParent())
    )
  }

  private predicate faultyEntry(DeclarationEntry d) {
    erroneous(d.getType()) or
    erroneous(d.(FunctionDeclarationEntry).getAParameterDeclarationEntry().getType())
  }

  /** A base of `c` is made from something with an error, so the database can miss what that base has. */
  private predicate faultyBase(Class c) {
    exists(Class base | base = c.getABaseClass+() |
      erroneous(base) or erroneous(base.getDeclaringType())
    ) and
    not erroneous(c)
  }

  /**
   * A place where the database shows that something is wrong, other than an error message. The compiler gives no message for
   * a use of something that has an error, but the expression around the use is an `ErrorExpr`, in any file.
   * The code from line `lost_first` to line `lost_last` is lost. After a `signature` or a `base`, the database can also miss
   * which functions override others.
   */
  predicate place(string kind, Region region, int lost_first, int lost_last) {
    anyError() and
    (
      exists(DeclarationEntry d |
        faultyEntry(d) and
        (if d instanceof FunctionDeclarationEntry then kind = "signature" else kind = "declaration") and
        region = regionOfEntry(d) and
        lost_first = d.getLocation().getStartLine() and
        lost_last = d.getLocation().getEndLine()
      )
      or
      exists(Class c |
        faultyBase(c) and
        kind = "base" and
        region = regionOfClass(c) and
        lost_first = c.getLocation().getStartLine() and
        lost_last = lost_first
      )
      or
      exists(Expr e | faultyExpression(e) and kind = "expression" and region = regionOfExpression(e) |
        lost_first = near(e).getStartLine() and lost_last = near(e).getEndLine()
        or
        not exists(near(e)) and region.lines(_, lost_first, _, lost_last)
      )
      or
      exists(ConstexprIfStmt s |
        droppedBranch(s) and
        kind = "branch" and
        region = regionOfFunction(s.getEnclosingFunction()) and
        lost_first = s.getLocation().getStartLine() and
        lost_last = s.getLocation().getEndLine()
      )
    )
  }

  /** Something is wrong in `file`, and nothing tells which code is around it. */
  predicate placeWithoutRegion(string kind, File file, int line) {
    anyError() and
    (
      exists(DeclarationEntry d |
        faultyEntry(d) and
        not exists(regionOfEntry(d)) and
        kind = "declaration" and
        file = d.getFile() and
        line = d.getLocation().getStartLine()
      )
      or
      exists(Expr e | faultyExpression(e) and not exists(regionOfExpression(e)) and kind = "expression" |
        file = near(e).getFile() and line = near(e).getStartLine()
        or
        not exists(near(e)) and
        line = 0 and
        (
          file = e.getEnclosingFunction().getFile()
          or
          not exists(e.getEnclosingFunction()) and file = any(Compilation c).getAFileCompiled()
        )
      )
    )
  }

  /** The error message `d` is about this code: the function around its line, or a declaration in its line that has an error. */
  Region regionOfMessage(Diagnostic d) {
    placed(d) and
    (
      exists(Function f, File file, int first, int column, int last, int line, int at |
        result = TFunction(f) and
        file = d.getFile() and
        functionLines(f, file, first, column, last) and
        line = d.getLocation().getStartLine() and
        at = d.getLocation().getStartColumn() and
        line in [first .. last] and
        // The rest of the line can be the head of its class, or another function.
        (line = first implies at >= column) and
        (line = last implies at <= f.getBlock().getLocation().getEndColumn())
      )
      or
      exists(DeclarationEntry entry |
        faultyEntry(entry) and
        result = regionOfEntry(entry) and
        entry.getFile() = d.getFile() and
        entry.getLocation().getStartLine() = d.getLocation().getStartLine()
      )
    )
  }

  bindingset[name]
  private string word(string name) { result = name.regexpCapture("(~?\\w+)(<.*)?", 1) }

  private Class classOf(Type t) { result = t.stripType().getUnspecifiedType().stripType() }

  /** Code with the name can make, copy or destroy an object of the class, or use an operator of it, without naming it. */
  predicate namedType(string name, string class_name) {
    anyError() and
    exists(Class c | class_name = Program::className(c) |
      exists(Variable v | name = word(v.getName()) and c = classOf(v.getType()))
      or
      exists(Function f | name = word(f.getName()) |
        c = classOf(f.getType()) or c = classOf(f.getAParameter().getType())
      )
      or
      exists(TypedefType t | name = word(t.getName()) and c = classOf(t))
      or
      name = word(c.getName())
    )
  }

  /** An object of the class can have one of the part in it: a base, a member, or a template argument. */
  predicate classPart(string class_name, string part) {
    anyError() and
    exists(Class c, Class other | class_name = Program::className(c) and part = Program::className(other) and c != other |
      other = c.getABaseClass() or
      other = classOf(c.getAField().getType()) or
      other = classOf(c.getATemplateArgument())
    )
  }

  /** The initialiser of `v` calls `f`. */
  private predicate initialiserCalls(Variable v, Function f) {
    exists(Call call | call.getParent*() = v.getInitializer().getExpr() |
      f = call.getTarget() or f = Program::virtualTarget(call)
    )
  }

  /** Code that calls a function with the name can call `f`, for a parameter that the call doesn't give. */
  predicate defaultCall(string name, Function f) {
    anyError() and
    exists(Parameter p | name = word(p.getFunction().getName()) and initialiserCalls(p, f))
  }

  private string operatorToken(Function f) {
    result = f.getName().regexpCapture("operator\\s*(new|delete|[^\\w\\s]+).*", 1) and
    not f instanceof ConversionOperator
  }

  /** Code can call `f` for an object of the class without its name. `token` is the operator that it needs, or empty. */
  predicate classFunction(string class_name, Function f, string token) {
    anyError() and
    exists(Class c | class_name = Program::className(c) |
      f.getDeclaringType() = c and
      token = "" and
      (f instanceof Constructor or f instanceof Destructor or f instanceof ConversionOperator)
      or
      (f.getDeclaringType() = c or c = classOf(f.getAParameter().getType())) and
      token = operatorToken(f)
      or
      initialiserCalls(c.getAMemberVariable(), f) and token = ""
      or
      // `delete base`, and an operator of a base.
      exists(VirtualFunction base | base.getDeclaringType() = c and f = base.getAnOverridingFunction+() |
        base instanceof Destructor and token = "" or token = operatorToken(base)
      )
    )
    or
    // An operator for an `enum`, for any type, or for a literal.
    class_name = "" and
    not f.isMember() and
    not exists(classOf(f.getAParameter().getType())) and
    token = operatorToken(f)
  }

  predicate commandMacro(string text) {
    anyError() and
    exists(Compilation c, int i, string argument | argument = c.getArgument(i) |
      text = argument.regexpCapture("[-/]D(.+)", 1)
      or
      argument.regexpMatch("[-/]D") and text = c.getArgument(i + 1)
    )
  }
}
