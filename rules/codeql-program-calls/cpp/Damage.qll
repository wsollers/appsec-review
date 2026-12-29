/** What compile errors do to the code of a database. */

import cpp
import Program

module Damage {
  /** The extractor stops after this many errors in one file. */
  private int errorLimit() { result = 1000 }

  /** The name of a type with a size that the program computes. A name that `typedef` gives to it isn't followed. */
  private predicate computedSize(Type t) {
    t.(ArrayType).isVla() or
    computedSize(t.(DerivedType).getBaseType()) or
    computedSize(t.(TypeofType).getBaseType()) or
    computedSize(t.(Decltype).getBaseType())
  }

  /** `sizeof(int[count()])` or `(int(*)[count()])p`. The database only has the type here, without the call of `count`. */
  predicate sizeNotRecorded(Expr e) {
    not e.isFromUninstantiatedTemplate(_) and
    not CompileTime::neverRuns(e) and
    (
      computedSize(e.(SizeofTypeOperator).getTypeOperand())
      or
      computedSize(e.(BuiltInVarArg).getType())
      or
      computedSize(e.getType()) and exists(Cast c | c = e and not c.isImplicit())
    )
  }

  /** The database doesn't have all code. */
  private predicate anyError() { exists(Diagnostic d | Program::isError(d)) or sizeNotRecorded(_) }

  private predicate placed(Diagnostic d) { Program::isError(d) and Program::path(d.getFile()) != "" }

  /** After this message the compiler may have skipped any code, or have taken it for something else. */
  predicate skipsCode(Diagnostic d) {
    Program::isError(d) and
    d.getMessage()
        .toLowerCase()
        .regexpMatch("(?s)(expected |unexpected |unrecognized |missing closing|extra |#|the #|this pragma|cannot open|static assertion failed).*")
  }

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
      damaged(t.stripType())
    )
  }

  /** An error in this file isn't bound to the code around it. */
  private predicate unbound(string path) {
    exists(Diagnostic d | Program::isError(d) and path = Program::failed(d) |
      skipsCode(d)
      or
      placed(d) and not exists(regionOfMessage(d))
      or
      not located(d.getCompilation())
    )
  }

  private predicate hasPlace(Region r) { faultyPlace(_, r, _, _) or r = regionOfMessage(_) }

  /**
   * The database may have the class with a wrong base, member or signature, so a condition about it may have a wrong value.
   * An error in the body of a member function changes nothing in the class, unless the compiler evaluates the function.
   */
  private predicate damaged(Class c) {
    erroneous(c)
    or
    exists(Class other | other.getDefinitionLocation() = c.getDefinitionLocation() |
      hasPlace(TClass(other))
      or
      exists(MemberFunction f, Diagnostic d |
        f.getDeclaringType() = other and
        regionOfMessage(d) = TFunction(f) and
        (f.isConstexpr() or d.getLocation().getStartLine() <= f.getBlock().getLocation().getStartLine())
      )
    )
    or
    hasPlace(TFunction(c.getEnclosingFunction()))
    or
    hasPlace(TFunction(c.(Closure).getLambdaExpression().getEnclosingFunction()))
    or
    unbound(Program::path(c.getADeclarationEntry().getFile()))
    or
    damaged(c.getABaseClass())
    or
    damaged(valueType(c.getAField().getType()))
    or
    damaged(classOf(c.getATemplateArgument()))
  }

  private Type valueType(Type t) {
    exists(Type u | u = t.getUnspecifiedType() |
      not u instanceof ArrayType and result = u
      or
      result = valueType(u.(ArrayType).getBaseType())
    )
  }

  /** A branch that the compiler dropped for a class with errors. It may have the wrong value for the condition. */
  private predicate droppedBranch(ConstexprIfStmt s, Region region) {
    instanceForFaultyClass(s.getEnclosingFunction()) and
    region = regionOfFunction(s.getEnclosingFunction()) and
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

    /** A function whose code belongs to this text, also a lambda or a member of a class in it. */
    Function getAFunction() { this = regionOfFunction(result) }

    /** The classes that this code is in. */
    Class around() {
      this = TClass(result)
      or
      exists(Function f | this = TFunction(f) and result = f.getDeclaringType())
      or
      exists(DeclarationEntry d | this = TItem(d.getLocation()) and result = d.getDeclaration().getDeclaringType())
      or
      result = this.around().getDeclaringType()
      or
      result = this.around().getEnclosingFunction().getDeclaringType()
      or
      result = this.around().(Closure).getLambdaExpression().getEnclosingFunction().getDeclaringType()
    }

    /** A class in the arguments of a template that this code is an instance of. The text only has the name of the parameter. */
    Operand argument() {
      result = usedClass(this.getAFunction().getATemplateArgument())
      or
      exists(DeclarationEntry d |
        this = TItem(d.getLocation()) and result = usedClass(d.getDeclaration().getATemplateArgument())
      )
      or
      result = usedClass(this.around().getATemplateArgument())
      or
      result = usedClass(this.around().getEnclosingFunction().getATemplateArgument())
      or
      result = usedClass(this.around().(Closure).getLambdaExpression().getEnclosingFunction().getATemplateArgument())
    }

    /** A class that a `return` in this code makes. */
    Operand returned() { result = usedClass(this.getAFunction().getType()) }

    string toString() { result = this.kind() }
  }

  private Function aroundLambda(Function f) {
    result = f.getDeclaringType().(Closure).getLambdaExpression().getEnclosingFunction()
  }

  private Function outermost(Function f) {
    result = aroundLambda*(f) and
    functionLines(result, _, _, _, _) and
    not functionLines(aroundLambda+(result), _, _, _, _)
  }

  /** A lambda can use what is around it, so all of that belongs to its text. */
  private Region regionOfFunction(Function f) {
    result = TFunction(outermost(f))
    or
    not exists(outermost(f)) and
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

  /** A place of an error, see `place`. */
  private predicate faultyPlace(string kind, Region region, int lost_first, int lost_last) {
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
    )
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
      faultyPlace(kind, region, lost_first, lost_last)
      or
      exists(ConstexprIfStmt s |
        droppedBranch(s, region) and
        kind = "branch" and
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

  /** The first letter and the others can be from any alphabet. An operator has no word, and a name in brackets isn't one. */
  bindingset[name]
  private string word(string name) {
    result = name.regexpCapture("(~?[\\w$\\u0080-\\uffff]+)(<.*)?", 1)
  }

  /** A type that can have operators. */
  private class Operand extends UserType {
    Operand() { this instanceof Class or this instanceof Enum }
  }

  private Operand classOf(Type t) { result = t.stripType().getUnspecifiedType().stripType() }

  private string plainName(Operand c) {
    result = min(string n | n = c.getQualifiedName() or not exists(c.getQualifiedName()) and n = c.getName())
  }

  /** The database gives the arguments of a template without the classes and namespaces that they are in. */
  private string withArguments(Operand c) {
    result =
      plainName(c) + "{" +
        concat(string n | n = plainName(usedClass(c.getDeclaringType*().getATemplateArgument())) | n, "," order by n) + "}"
  }

  /**
   * A name for `c` that other classes don't have: after the qualified name, `{}` has the arguments of its templates, and
   * the place of a class without a name. Two classes with one name count as one.
   */
  cached
  string nameOf(Operand c) {
    anyError() and
    exists(string arguments |
      arguments =
        concat(string n | n = withArguments(usedClass(c.getDeclaringType*().getATemplateArgument())) | n, "," order by n)
    |
      if plainName(c).regexpMatch("(.*::)?(\\(|lambda).*")
      then
        result =
          plainName(c) + "{" + arguments + "@" +
            min(Location l | l = c.getLocation() |
              Program::path(l.getFile()) + ":" + l.getStartLine() + ":" + l.getStartColumn()
            ) + "}"
      else
        if arguments = "" then result = plainName(c) else result = plainName(c) + "{" + arguments + "}"
    )
  }

  /** The members of a class without a name belong to the class around it. */
  private Class scopeOf(Declaration d) {
    exists(Class c | c = d.getDeclaringType() |
      if c.getName().matches("(unnamed%") then result = scopeOf(c) else result = c
    )
  }

  /** Also what a function that `t` points to takes and returns. */
  private Operand usedClass(Type t) {
    result = classOf(t)
    or
    exists(RoutineType r | r = t.stripType().getUnspecifiedType().stripType() |
      result = classOf(r.getReturnType()) or result = classOf(r.getAParameterType())
    )
  }

  /** The class or namespace that `d` is a member of. */
  private string scopeName(Declaration d) {
    result = nameOf(scopeOf(d))
    or
    not exists(scopeOf(d)) and
    (
      result = "namespace " + spaceName(spaceOf(d))
      or
      not exists(spaceName(spaceOf(d))) and result = ""
    )
  }

  private Namespace spaceOf(Declaration d) {
    result = d.getNamespace()
    or
    not exists(d.getNamespace()) and result = d.(EnumConstant).getDeclaringEnum().getNamespace()
  }

  /** The global namespace has none. */
  private string spaceName(Namespace n) {
    not n instanceof GlobalNamespace and
    not n.getParentNamespace() = any(Namespace p | not p instanceof GlobalNamespace) and
    result = n.getName()
    or
    result = spaceName(n.getParentNamespace()) + "::" + n.getName()
  }

  /** `using` in this file only counts for the file itself. */
  private predicate onlyItself(File f) {
    f = any(Compilation c).getAFileCompiled() and not f = any(Include i).getIncludedFile()
  }

  /** The extractor adds this for each namespace that is inline or has no name. */
  private predicate isImplicit(UsingDirectiveEntry u) {
    exists(NamespaceDeclarationEntry entry, Namespace n, Location at, Location l |
      n = u.getNamespace() and
      (n.isInline() or n.isAnonymous()) and
      entry.getNamespace() = n and
      at = entry.getLocation() and
      l = u.getLocation() and
      at.getFile() = l.getFile() and
      at.getStartLine() = l.getStartLine()
    )
  }

  /**
   * Which names code can use without their namespace:
   * - `in`: code in this file can be in the namespace. Every namespace also has such a row without a path.
   * - `here`: this file has `using namespace`, and no other file includes it.
   * - `used`: another file has `using namespace`, so that it can count for any code.
   * - `inline`: the names in it, or in a namespace without a name, also belong to the one around it.
   * - `name`: a name that a `using` declaration gives to other code, or that a function of C has in all namespaces.
   */
  predicate namespaceName(string path, string name, string kind) {
    anyError() and
    (
      exists(Namespace n | name = spaceName(n) |
        path = "" and kind = "in"
        or
        path = "" and kind = "inline" and (n.isInline() or n.isAnonymous())
        or
        path = Program::path(n.getADeclarationEntry().getFile()) and kind = "in"
        or
        exists(UsingDirectiveEntry u |
          u.getNamespace() = n and not isImplicit(u) and path = Program::path(u.getFile())
        |
          if onlyItself(u.getFile()) then kind = "here" else kind = "used"
        )
      )
      or
      path = "" and
      kind = "name" and
      exists(Declaration d | name = word(d.getName()) |
        d = any(UsingDeclarationEntry u).getDeclaration() or
        d = any(UsingEnumDeclarationEntry u).getEnum().getAnEnumConstant() or
        d.(Function).hasCLinkage() and exists(spaceName(d.getNamespace()))
      )
    )
  }

  /** An error of this compilation can have cost code of any file that it compiled, also if the error is in a header. */
  private predicate failedWith(File f) {
    exists(Compilation c | f = c.getAFileCompiled() |
      not located(c) or exists(Diagnostic d | Program::isError(d) and d.getCompilation() = c)
    )
  }

  /** Code is missing in this file, or can be. */
  predicate hasLostCode(string path) {
    Program::hasErrors(path)
    or
    exists(File f | path = Program::path(f) |
      failedWith(f) or
      placeWithoutRegion(_, f, _) or
      f = any(Expr e | sizeNotRecorded(e)).getFile()
    )
    or
    exists(Region r, File f | faultyPlace(_, r, _, _) or droppedBranch(_, r) |
      r.lines(f, _, _, _) and path = Program::path(f)
    )
  }

  /** `d` is in a function, so only the code of that function can name it. */
  private predicate isLocal(Declaration d) {
    d instanceof LocalScopeVariable or
    d instanceof LocalTypedefType or
    d instanceof LocalClass or
    d instanceof LocalEnum
  }

  /** The type of `d`, or of its parameter `i`. */
  private Type typeIn(Declaration d, int i) {
    i = -1 and
    (
      result = d.(Variable).getType() and not d instanceof LocalScopeVariable
      or
      result = d.(Function).getType()
      or
      result = d.(TypedefType).getBaseType()
      or
      result = d.(EnumConstant).getDeclaringEnum()
    )
    or
    result = d.(Function).getParameter(i).getType()
  }

  /** The declaration in a template that `d` was made from. */
  private Declaration inTemplate(Declaration d) {
    d.(Function).isConstructedFrom(result)
    or
    exists(Class made, Class template |
      made = d.getDeclaringType() and
      made.isConstructedFrom(template) and
      result.getDeclaringType() = template and
      result.getName() = d.getName() and
      result.getLocation() = d.getLocation()
    )
  }

  /** The template only has a parameter here. Its argument is a part of the class or function that `d` belongs to. */
  private predicate isArgument(Declaration d, int i) {
    typeIn(inTemplate(d), i).getUnspecifiedType().stripType() instanceof TypeTemplateParameter
  }

  /** The classes in the arguments of an instance, separated by tabs. */
  private string argumentsOf(Declaration d) {
    result =
      concat(string name |
        name = nameOf(usedClass(d.getATemplateArgument()))
      |
        name, "\t" order by name
      )
  }

  /**
   * Code with the name can make, copy or destroy an object of the class, or use an operator of it, without naming it.
   * Only code around `line` of `path` can use a parameter, or what is declared in a function. Otherwise `path` is empty.
   * Code can only use a member of the class `scope` with an object of that class, or in it, and a member of
   * `namespace scope` where `namespaceName` lets it. Only code that has
   * all classes in `needs` can use this instance of a template. An `enum` counts as a class here.
   */
  predicate namedType(string name, string class_name, string path, int line, string scope, string needs) {
    anyError() and
    scope = "" and
    needs = "" and
    exists(Declaration v |
      isLocal(v) and
      name = word(v.getName()) and
      (
        class_name = nameOf(usedClass(v.(LocalScopeVariable).getType())) or
        class_name = nameOf(usedClass(v.(TypedefType).getBaseType())) or
        class_name = nameOf(v)
      ) and
      path = Program::path(v.getLocation().getFile()) and
      line = v.getLocation().getStartLine() and
      (hasLostCode(path) or path = "")
    )
    or
    anyError() and
    path = "" and
    line = 0 and
    exists(Declaration d, Operand c |
      not isLocal(d) and
      name = word(d.getName()) and
      class_name = nameOf(c) and
      needs = argumentsOf(d) and
      scope = scopeName(d)
    |
      c = d
      or
      exists(int i | c = usedClass(typeIn(d, i)) and not isArgument(d, i))
    )
  }

  /**
   * `part` is a `base` or a template `argument` of the class, or `around` it, or objects of the class have one as a `member`.
   */
  predicate classPart(string class_name, string part, string kind) {
    anyError() and
    exists(Class c, Operand other | class_name = nameOf(c) and part = nameOf(other) and c != other |
      other = c.getABaseClass() and kind = "base"
      or
      other = valueType(c.getAField().getType()) and kind = "member"
      or
      other = usedClass(c.getATemplateArgument()) and kind = "argument"
      or
      other = c.getDeclaringType() and kind = "around"
    )
  }

  /** What code can call for an object of a class without a name, or for a parameter, gives an object of this class. */
  predicate resultType(Function f, string class_name) {
    (classFunction(_, f, _) or defaultCall(_, _, f)) and class_name = nameOf(usedClass(f.getType()))
    or
    defaultCall(_, _, f) and f instanceof Constructor and class_name = nameOf(f.getDeclaringType())
  }

  /**
   * A call of `f` can make an object of this class from another value, for a parameter. `f` is a function that code can call
   * without its name; `namedType` has the parameters of the others.
   */
  predicate parameterType(Function f, string class_name) {
    classFunction(_, f, _) and
    exists(Type t | t = f.getAParameter().getType().getUnspecifiedType() |
      class_name = nameOf(valueType(t)) or
      class_name = nameOf(valueType(t.(ReferenceType).getBaseType()))
    )
  }

  /** The class of the template is declared here. The code before it can name default arguments. */
  predicate templateHead(string class_name, File file, int line) {
    anyError() and
    exists(TemplateClass c, Location l |
      class_name = nameOf(c) and
      l = c.getADeclarationEntry().getLocation() and
      file = l.getFile() and
      line = l.getStartLine()
    )
  }

  /** The initialiser of `v` calls `f`. */
  private predicate initialiserCalls(Variable v, Function f) {
    exists(Call call | call.getParent*() = v.getInitializer().getExpr() |
      f = call.getTarget() or f = Program::virtualTarget(call)
    )
  }

  /**
   * A call of `caller` can call `f`, for a parameter that the call doesn't give. `name` is the word that code uses for
   * `caller`; an operator has none.
   */
  predicate defaultCall(string name, Function caller, Function f) {
    anyError() and
    exists(Parameter p |
      (p.getFunction() = caller or p.getFunction() = inTemplate(caller)) and
      initialiserCalls(p, f) and
      if exists(word(caller.getName())) then name = word(caller.getName()) else name = ""
    )
  }

  /** What follows `operator` in the name. An instance of a template can have its arguments after that. */
  private string operatorName(Function f) {
    result = f.getName().regexpCapture("operator\\s*([^\\w\\s].*|(new|delete|co_await)\\b.*)", 1) and
    not f instanceof ConversionOperator
  }

  private string operatorToken(Function f) {
    result = "\"\"" + operatorName(f).regexpCapture("\"\"\\s*([\\w$\\u0080-\\uffff]+).*", 1)
    or
    result = operatorName(f).regexpCapture("(new|delete|co_await)\\b.*", 1)
    or
    // `operator<<` also gives `<`, because `<` can start the arguments. That only adds a function.
    result =
      [
        "+", "-", "*", "/", "%", "^", "&", "|", "~", "!", "=", "<", ">", "+=", "-=", "*=", "/=", "%=", "^=", "&=", "|=", "<<",
        ">>", ">>=", "<<=", "==", "!=", "<=", ">=", "<=>", "&&", "||", "++", "--", ",", "->*", "->", "()", "[]"
      ] and
    exists(string rest | operatorName(f) = result + rest | rest = "" or rest.regexpMatch("\\s*<.*"))
  }

  /**
   * Code can call `f` for an object of the class without its name. `token` is the operator that it needs, or `conversion`,
   * or two quotation marks and the suffix of a literal.
   * It is empty for what makes or destroys an object, which also runs for an object that has this one in it.
   */
  predicate classFunction(string class_name, Function f, string token) {
    anyError() and
    exists(Operand c | class_name = nameOf(c) |
      f.getDeclaringType() = c and
      (
        (f instanceof Constructor or f instanceof Destructor) and token = ""
        or
        f instanceof ConversionOperator and token = "conversion"
      )
      or
      (f.getDeclaringType() = c or not f.isMember() and c = classOf(f.getAParameter().getType())) and
      token = operatorToken(f)
      or
      initialiserCalls(c.(Class).getAMemberVariable(), f) and token = ""
      or
      // `delete base`, and an operator of a base.
      exists(VirtualFunction base | base.getDeclaringType() = c and f = base.getAnOverridingFunction+() |
        base instanceof Destructor and token = "" or token = operatorToken(base)
      )
    )
    or
    // An operator for any type, or for a literal.
    class_name = "" and
    not f.isMember() and
    not exists(classOf(f.getAParameter().getType())) and
    token = operatorToken(f)
  }

  /**
   * `text` is a macro of a command line, or `@` and an argument that can have macros which the database doesn't show, such as the
   * name of a file with more arguments.
   */
  predicate commandMacro(string text) {
    anyError() and
    exists(Compilation c, int i, string argument | argument = c.getArgument(i) |
      text = argument.regexpCapture("(?s)[-/]D(.+)", 1)
      or
      argument.regexpMatch("[-/]D") and text = c.getArgument(i + 1)
      or
      argument.regexpMatch("(?s)@.*|--def.*|-Wp,.*|[-/]clang:.*|--config.*") and
      text = "@" + argument
    )
  }
}
