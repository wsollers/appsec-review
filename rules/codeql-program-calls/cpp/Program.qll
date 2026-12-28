/** Function keys and edges shared by the whole-program tables. */

import cpp
import CompileTime

module Program {
  /** The path relative to the source root, or the absolute path of a file outside it. */
  string path(File f) {
    result = f.getRelativePath() and result != ""
    or
    not (exists(f.getRelativePath()) and f.getRelativePath() != "") and
    result = f.getAbsolutePath()
  }

  predicate inSource(File f) {
    exists(f.getRelativePath()) and f.getRelativePath() != ""
  }

  /** The first definition of `f`: one entity can be defined in several programs of one build. */
  private Location definition(Function f) {
    result =
      min(Location l |
        l = f.getDefinitionLocation() and exists(f.getBlock())
      |
        l order by path(l.getFile()), l.getStartLine(), l.getStartColumn()
      )
  }

  /** The type that `t` is a form of: `T` for `T*`, `T const` and `T[2]`; and what a typedef stands for. */
  private Type part(Type t) {
    result = t.(TypedefType).getBaseType() or
    result = t.(Decltype).getBaseType() or
    result = t.(TypeofType).getBaseType() or
    result = t.(IntrinsicTransformedType).getBaseType() or
    result = t.(DerivedType).getBaseType() or
    result = t.(PointerToMemberType).getBaseType()
  }

  private string suffix(Type t) {
    if t instanceof SpecifiedType
    then
      result =
        concat(string word |
          // A member type also carries `public` or `private`, which isn't part of the type.
          word = t.(SpecifiedType).getASpecifier().getName() and word = ["const", "volatile"]
        |
          " " + word order by word
        )
    else
      if t instanceof PointerType
      then result = "*"
      else
        if t instanceof LValueReferenceType
        then result = "&"
        else
          if t instanceof RValueReferenceType
          then result = "&&"
          else
            if t instanceof ArrayType
            then result = "[" + concat(t.(ArrayType).getArraySize().toString()) + "]"
            else
              if t instanceof FunctionPointerType
              then result = "(*)"
              else
                if t instanceof FunctionReferenceType
                then result = "(&)"
                else
                  if t instanceof DerivedType
                  then result = " " + t.toString()
                  else
                    if t instanceof PointerToMemberType
                    then result = " " + min(t.(PointerToMemberType).getClass().toString()) + "::*"
                    else result = ""
  }

  /** The type at position `i` in the text of `t`: a template argument, or a parameter of a function type. */
  private Type typeAt(Type t, int i) {
    result = min(Type a | a = t.(Class).getTemplateArgument(i) | a order by a.toString())
    or
    result = t.(RoutineType).getParameterType(i)
  }

  private string valueAt(Declaration d, int i) {
    exists(Expr e | e = d.getTemplateArgument(i) |
      if exists(named(e).getQualifiedName())
      then result = min(named(e).getQualifiedName())
      else
        if exists(e.getValue())
        then result = min(e.getValue())
        else result = e.toString()
    )
  }

  private predicate spelled(Type t) {
    t = any(Function f).getAParameter().getType() or
    t = any(Declaration d).getATemplateArgument() or
    exists(Type outer | spelled(outer) |
      t = part(outer) or t = typeAt(outer, _) or t = outer.(RoutineType).getReturnType()
    )
  }

  /** The template arguments of the function around a lambda or local type: every instance has its own. */
  private string instance(Class c) {
    exists(Function f |
      f = c.getEnclosingFunction()
      or
      not exists(c.getEnclosingFunction()) and f = owner(c.(Closure).getLambdaExpression())
    |
      result =
        " in " + concat(f.getDeclaringType().getName() + "::") + f.getName() + "<" +
          concat(int i | | min(f.getTemplateArgument(i).toString()), ", " order by i) + ">"
    )
  }

  /** CodeQL names the type of a lambda by its line in the preprocessed file, so differently in every file. */
  bindingset[name]
  private string withoutLines(string name) {
    if name.matches("% type at line %")
    then result = name.regexpReplaceAll(" type at line [0-9]+, col\\. [0-9]+", "")
    else result = name
  }

  private Location home(UserType t) {
    if t instanceof Closure
    then result = t.(Closure).getLambdaExpression().getLocation()
    else result = t.getLocation()
  }

  /** The name of `t` without template arguments. A name that several files can use for their own type gets a place. */
  private string plain(UserType t) {
    exists(string full, string name, string open |
      full = min(string n | n = t.getQualifiedName() or not exists(t.getQualifiedName()) and n = t.getName()) and
      name = t.getName() and
      if
        t.(Class).getATemplateArgument() = any(Element e) and
        full.suffix(full.length() - name.length()) = name
      then open = full.prefix(full.length() - name.length()) + t.(Class).getSimpleName()
      else open = full
    |
      if
        t instanceof Closure or
        exists(t.(Class).getEnclosingFunction()) or
        full.matches("%(unnamed namespace)%")
      then
        result = open + "@" + min(placed(home(t))) + concat(string i | i = instance(t) | i)
      else result = open
    )
  }

  /** With the arguments spelled out. Not for very long names, which would grow further: there CodeQL's name must do. */
  private predicate hasItems(Type t) {
    spelled(t) and
    (
      t instanceof RoutineType
      or
      exists(t.(Class).getATemplateArgument()) and t.(Class).getName().length() < 1000
    )
  }

  private predicate position(Type t, int i) {
    hasItems(t) and (exists(typeAt(t, i)) or exists(valueAt(t.(Class), i)))
  }

  private string item(Type t, int rank_) {
    exists(int i | i = rank[rank_](int j | position(t, j)) |
      result = spelling(typeAt(t, i))
      or
      not exists(typeAt(t, i)) and result = min(valueAt(t.(Class), i))
    )
  }

  /** The first `n` arguments or parameters of `t`. */
  private string items(Type t, int n) {
    hasItems(t) and n = 0 and result = ""
    or
    n = 1 and result = item(t, 1)
    or
    n > 1 and result = items(t, n - 1) + ", " + item(t, n)
  }

  private string allItems(Type t) { result = items(t, count(int i | position(t, i))) }

  /** `a::B<c::D, 3> const*`, without typedefs. */
  private string spelling(Type t) {
    spelled(t) and
    (
      result = spelling(part(t)) + suffix(t)
      or
      not exists(part(t)) and
      not hasItems(t) and
      (
        result = plain(t)
        or
        not t instanceof UserType and result = t.toString()
      )
      or
      result = plain(t) + "<" + allItems(t) + ">"
      or
      result = spelling(t.(RoutineType).getReturnType()) + " (" + allItems(t) + ")"
    )
  }

  private string text(Type t) {
    result = withoutLines(min(spelling(t)))
    or
    spelled(t) and not exists(spelling(t)) and result = withoutLines(t.toString())
  }

  private string argument(Declaration d, int i) {
    result = min(text(d.getTemplateArgument(i)))
    or
    result = valueAt(d, i)
  }

  private string arguments(Declaration d) {
    if exists(d.getATemplateArgument())
    then result = "<" + concat(int i | | argument(d, i), ", " order by i) + ">"
    else result = ""
  }

  private Class classOf(Function f) {
    result = f.getDeclaringType() or result = classOf(f).getDeclaringType()
  }

  /** The function around `f`, which is a lambda or a member of a class that is local to that function. */
  Function enclosing(Function f) {
    result = classOf(f).getEnclosingFunction()
    or
    not exists(classOf(f).getEnclosingFunction()) and
    result = owner(classOf(f).(Closure).getLambdaExpression())
  }

  private predicate unnamed(Function f) {
    exists(enclosing(f)) or classOf(f) instanceof Closure or not exists(f.getQualifiedName())
  }

  private int startLine(Function f) {
    result = definition(f).getStartLine()
    or
    not exists(definition(f)) and result = min(f.getLocation().getStartLine())
  }

  /** The classes around a member of a local class, up to the function around them. */
  private string classes(Class c) {
    c = classOf(any(Function f | unnamed(f))) and
    exists(string outer |
      outer = classes(c.getDeclaringType())
      or
      not exists(c.getDeclaringType()) and outer = ""
    |
      if c instanceof Closure
      then result = outer + "lambda_" + startLine(c.(Closure).getLambdaFunction()) + "::"
      else result = outer + c.getName() + "::"
    )
  }

  private string localName(Function f) {
    unnamed(f) and
    if f = any(Closure c).getLambdaFunction()
    then result = "lambda_" + startLine(f)
    else
      if exists(f.getDeclaringType())
      then result = classes(f.getDeclaringType()) + f.getName()
      else result = f.getName()
  }

  private string fullName(Function f) {
    not unnamed(f) and result = f.getQualifiedName()
    or
    result = fullName(enclosing(f)) + "::" + localName(f)
    or
    not exists(enclosing(f)) and result = localName(f)
  }

  /**
   * `a::run`; `a::run::lambda_12` for the lambda in line 12 of it; `a::run::Local::start` for a member of a
   * class in it. CodeQL has no qualified name for the last two.
   */
  cached
  string name(Function f) { result = withoutLines(min(fullName(f))) }

  /** `a::run<int>(char const*) const` */
  cached
  string signature(Function f) {
    result =
      name(f) + arguments(f) + "(" + concat(int i | | text(f.getParameter(i).getType()), ", " order by i) +
        ending(f)
  }

  private string ending(Function f) {
    exists(string more | if f.isVarargs() then more = "..." else more = "" |
      result =
        more + ")" +
          concat(string word |
            word = ["const", "volatile", "&", "&&"] and f.hasSpecifier(word)
          |
            " " + word order by word
          )
    )
  }

  private string scopes(Class c) {
    c = classOf(_) and
    exists(string outer |
      outer = scopes(c.getDeclaringType())
      or
      not exists(c.getDeclaringType()) and outer = ""
    |
      result = outer + arguments(c)
    )
  }

  /** The signature, with what tells the instances of one template apart. */
  private string identity(Function f) {
    exists(string own |
      own =
        signature(f) +
          concat(string scope | scope = min(scopes(f.getDeclaringType())) and scope != "" | " in " + scope)
    |
      result = own + " in " + identity(enclosing(f))
      or
      not exists(enclosing(f)) and result = own
    )
  }

  bindingset[l]
  private string placed(Location l) {
    result = path(l.getFile()) + ":" + l.getStartLine() + ":" + l.getStartColumn() + ":"
  }

  /**
   * One key per function, the same in every query and for every file that uses the function. `k2` is the version:
   * the converter refuses results with other keys. Change it, and `KEY_VERSION` in tables.py, with the text of a key.
   */
  cached
  string key(Function f) {
    exists(string place | place = placed(definition(f)) or not exists(definition(f)) and place = "" |
      result = "k2|" + place + min(identity(f))
    )
  }

  /** The type of a parameter without its own `const`: `f(int const)` defines the function that `f(int)` declares. */
  private string passed(Type t) { result = text(t).regexpReplaceAll("( (const|volatile))+$", "") }

  /** What two entities of one C++ function have in common. Not for functions that only one file or function knows. */
  private string common(Function f, string c) {
    inProgram(f) and
    not unnamed(f) and
    not name(f).matches("%(unnamed namespace)%") and
    (f instanceof MemberFunction or not f.isStatic()) and
    (if f.hasCLinkage() then c = "C" else c = "C++") and
    result =
      name(f) + arguments(f) + "(" + concat(int i | | passed(f.getParameter(i).getType()), ", " order by i) +
        ending(f) + concat(string scope | scope = min(scopes(f.getDeclaringType())) | " in " + scope)
  }

  private predicate commonWithBody(Function f, string text, string c) {
    text = common(f, c) and exists(f.getBlock())
  }

  /** `f` has no body, and `result` has one and the same text. */
  private Function sameText(Function f) {
    exists(string text, string c |
      text = common(f, c) and not exists(f.getBlock()) and commonWithBody(result, text, c)
    )
  }

  /** The full mangled names say that these are two functions, such as those of two templates with the same text. */
  private predicate namedApart(Function f, Function g) {
    g = sameText(f) and
    exists(@mangledname n | mangled_name(unresolveElement(f), n, true)) and
    exists(@mangledname n | mangled_name(unresolveElement(g), n, true)) and
    not exists(@mangledname n |
      mangled_name(unresolveElement(f), n, true) and mangled_name(unresolveElement(g), n, true)
    )
  }

  /**
   * `f` has no body, and `result` is the same function with its body.
   *
   * CodeQL joins the two by their mangled name, but only if the database has the complete one. Without it, `f` is a
   * function of its own, and the calls from every file that only sees the declaration go to it.
   */
  cached
  Function defined(Function f) {
    result = sameText(f) and
    not namedApart(f, result) and
    strictcount(string key | key = key(sameText(f))) = 1
  }

  /** `f` with its body, if that is another entity: the one that has a row of its own. */
  private Function withBody(Function f) { if exists(defined(f)) then result = defined(f) else result = f }

  /** A function that directly overrides `f`. The database links overriders to one entity of a function only. */
  MemberFunction overrider(MemberFunction f) {
    exists(MemberFunction same | withBody(same) = withBody(f) | result = same.getAnOverridingFunction())
  }

  /** The body of a template that has instantiations stands for no code of its own. */
  predicate inProgram(Function f) {
    not (f.isFromUninstantiatedTemplate(_) and exists(instantiated(f)))
  }

  private Function instantiated(Function template) {
    result.isConstructedFrom(template)
    or
    exists(Class instance |
      instance.isConstructedFrom(template.getDeclaringType()) and
      result = instance.getAMemberFunction() and
      result.getLocation() = template.getLocation()
    )
  }

  /** Code that calls something or hands a function on. */
  private predicate runs(Expr e) {
    e instanceof Call or
    e instanceof FunctionAccess or
    e instanceof LambdaExpression or
    e instanceof NewOrNewArrayExpr or
    e instanceof DeleteOrDeleteArrayExpr
  }

  private Function linked(Element e) {
    result = e.(Stmt).getEnclosingFunction() or result = e.(Expr).getEnclosingFunction()
  }

  /**
   * A statement that belongs to no function. CodeQL 2.27.0 leaves the body of a range-based loop over structured
   * bindings this way, once for each instance of a template: `for(auto &[key, value] : map) { ... }`.
   */
  private predicate loose(Stmt s) { not exists(s.getParent()) and not exists(linked(s)) }

  private predicate inBinding(Expr e, LocalVariable v) {
    v.isStructuredBinding() and e = v.getInitializer().getExpr()
    or
    exists(Expr outer | inBinding(outer, v) |
      outer = e.getParent() or outer = e.(Conversion).getExpr() or e = outer.(Conversion).getExpr()
    )
  }

  /** The unnamed variable that the structured binding `v` is a part of. */
  private LocalVariable whole(LocalVariable v) {
    result = any(VariableAccess a | inBinding(a, v)).getTarget() and result != v
  }

  private Element declaration(LocalVariable v) {
    result.(DeclStmt).getADeclaration() = v or result.(ConditionDeclExpr).getVariable() = v
  }

  /** What contains `e`, for code without a function. */
  private Element around(Element e) {
    not exists(linked(e)) and
    (
      result = e.(Stmt).getParent()
      or
      result = e.(Expr).getParent()
      or
      result = e.(Conversion).getExpr()
      or
      result.(Initializer).getExpr() = e
      or
      result = declaration(e.(Initializer).getDeclaration())
      or
      result = declaration(whole(e.(Initializer).getDeclaration()))
      or
      result.(Stmt).getAnImplicitDestructorCall() = e
      or
      expr_ancestor(unresolveElement(e.(Expr)), unresolveElement(result))
      or
      exists(DeclarationEntry d |
        expr_ancestor(unresolveElement(e.(Expr)), unresolveElement(d)) and
        result.(DeclStmt).getADeclarationEntry() = d
      )
    )
  }

  private Stmt looseAround(Element e) {
    loose(e) and result = e
    or
    result = looseAround(around(e))
  }

  private Function linkedAround(Element e) {
    result = linked(around(e)) or result = linkedAround(around(e))
  }

  /** A function whose variables `s` uses. In a lambda it can also be the function around the lambda. */
  private Function usedIn(Stmt s) {
    exists(VariableAccess a | s = looseAround(a) and result = holder(a.getTarget()))
  }

  private Function holder(LocalScopeVariable v) {
    result = v.getFunction()
    or
    result = holder(whole(v))
    or
    result = usedIn(looseAround(declaration(v)))
  }

  /** The class whose member functions `s` belongs to. */
  private Class classIn(Stmt s) {
    exists(ThisExpr e | s = looseAround(e) |
      result = e.getUnspecifiedType().(PointerType).getBaseType().getUnspecifiedType()
    )
  }

  /** A default member initializer runs in every constructor, but a generated copy takes the member from the original. */
  private Constructor initialises(Expr e) {
    exists(Field field |
      e.getEnclosingDeclaration() = field and
      result = field.getDeclaringType().getAConstructor() and
      not generatedCopy(result)
    )
  }

  private predicate generatedCopy(Constructor c) {
    (c instanceof CopyConstructor or c instanceof MoveConstructor) and
    (c.isCompilerGenerated() or c.isDefaulted())
  }

  /** Code for which only its position tells the function, such as `run` in `start<run>()`. */
  private predicate rootless(Expr e) {
    runs(e) and
    not exists(linked(e)) and
    not exists(looseAround(e)) and
    not exists(linkedAround(e)) and
    not exists(initialises(e)) and
    not exists(Variable v | v = e.getEnclosingDeclaration() and not v instanceof LocalScopeVariable)
  }

  /** Code without a position, such as what the compiler adds, would match all generated functions. */
  private predicate position(File file, int line, int column) {
    exists(Element e, Location l | (loose(e) or rootless(e)) and l = e.getLocation() |
      file = l.getFile() and line = l.getStartLine() and column = l.getStartColumn() and line > 0
    )
  }

  private predicate hasBody(Function f, Location body) {
    inProgram(f) and body = f.getBlock().getLocation() and body.getStartLine() > 0
  }

  /** Functions with one `body` are instances of a template, or come from one macro. */
  private predicate bodyIn(Location body, File file, int start, int end) {
    hasBody(_, body) and
    file = body.getFile() and
    exists(File used | position(used, _, _) and used = file) and
    start = body.getStartLine() and
    end = body.getEndLine()
  }

  pragma[nomagic]
  private predicate bodyLine(Location body, File file, int line) {
    exists(int start, int end | bodyIn(body, file, start, end) and line in [start .. end])
  }

  /** The innermost function body around a position. */
  private Location bodyAround(File file, int line, int column) {
    position(file, line, column) and
    result =
      max(Location body |
        bodyLine(body, file, line) and
        (line > body.getStartLine() or column >= body.getStartColumn()) and
        (line < body.getEndLine() or column <= body.getEndColumn())
      |
        body
        order by
          body.getStartLine(), body.getStartColumn(), -body.getEndLine(), -body.getEndColumn()
      )
  }

  private Location bodyOf(Element e) {
    (loose(e) or rootless(e)) and
    exists(Location l | l = e.getLocation() |
      result = bodyAround(l.getFile(), l.getStartLine(), l.getStartColumn())
    )
  }

  private Function only(Location body) {
    strictcount(Function f | hasBody(f, body)) = 1 and hasBody(result, body)
  }

  private Function proven(Stmt s) {
    loose(s) and
    result = usedIn(s) and
    (hasBody(result, bodyOf(s)) or not exists(bodyOf(s)))
  }

  private Function memberFor(Stmt s) {
    loose(s) and result.getDeclaringType() = classIn(s) and hasBody(result, bodyOf(s))
  }

  private Function looseOwner(Stmt s) {
    result = proven(s)
    or
    not exists(proven(s)) and
    (
      result = only(bodyOf(s))
      or
      not exists(only(bodyOf(s))) and strictcount(memberFor(s)) = 1 and result = memberFor(s)
    )
  }

  /** The functions whose code contains `e`. See `sharedCode` for the code that this can't decide. */
  cached
  Function owner(Expr e) {
    result = linked(e)
    or
    runs(e) and
    (
      result = linkedAround(e)
      or
      result = looseOwner(looseAround(e))
      or
      not exists(linked(e)) and not exists(looseAround(e)) and result = initialises(e)
      or
      rootless(e) and result = only(bodyOf(e))
    )
  }

  /**
   * `e` belongs to one of the functions with this body, and nothing tells to which one. A row for each pair would be
   * a product, so such code is a function of its own that all of them can run.
   */
  cached
  Location sharedCode(Expr e) {
    runs(e) and
    (
      exists(Stmt s | s = looseAround(e) and not exists(looseOwner(s)) and result = bodyOf(s))
      or
      rootless(e) and not exists(only(bodyOf(e))) and result = bodyOf(e)
    )
  }

  /** Code that can run and whose function nothing tells: the body of a loop, or code without a position. */
  predicate lost(Expr e) {
    runs(e) and
    not exists(owner(e)) and
    not exists(sharedCode(e)) and
    not staticInitialiser(e, _) and
    not CompileTime::neverRuns(e) and
    (exists(looseAround(e)) or not e.getLocation().getStartLine() > 0)
  }

  /** The functions that `sharedCode` can belong to. */
  Function sharing(Location body) { body = sharedCode(_) and hasBody(result, body) }

  string sharedName(Location body) { result = min(name(sharing(body))) + "::shared_code" }

  string sharedKey(Location body) { result = "k2|" + placed(body) + sharedName(body) + "()" }

  /** The key of what runs `e`. */
  string ownerKey(Expr e) {
    exists(Function f | f = owner(e) and inProgram(f) and result = key(f))
    or
    result = sharedKey(sharedCode(e))
  }

  private predicate inArgument(Expr e, Declaration instance) {
    e = instance.getATemplateArgument() or
    inArgument(e.getParent(), instance) or
    inArgument(e.(Conversion).getExpr(), instance) or
    exists(Expr inner | inArgument(inner, instance) and e = inner.(Conversion).getExpr())
  }

  /** The functions of the template instance that has `e` as an argument. A class without functions has no result. */
  Function instanceFor(Expr e) {
    inProgram(result) and
    exists(Declaration instance | inArgument(e, instance) |
      result = instance or
      classOf(result) = instance
    )
  }

  /** An expression evaluated while the program or library loads. */
  predicate staticInitialiser(Expr e, Variable v) {
    not exists(owner(e)) and
    not exists(sharedCode(e)) and
    not exists(looseAround(e)) and
    v = e.getEnclosingDeclaration() and
    not v instanceof Parameter
  }

  /** Several entities can stand for one class. They have the same name, and sometimes other classes have it too. */
  string className(Class c) {
    result = min(string n | n = c.getQualifiedName() or not exists(c.getQualifiedName()) and n = c.getName())
  }

  private predicate inherits(string derived, string base) {
    exists(Class c | derived = className(c) and base = className(c.getABaseClass()))
  }

  predicate isError(Diagnostic d) {
    d instanceof CompilerDiscretionaryError or
    d instanceof CompilerError or
    d instanceof CompilerCatastrophe
  }

  /** The file with this error. The compiler also reports one without a place: that is about the file it compiled. */
  string failed(Diagnostic d) {
    result = path(d.getFile()) and result != ""
    or
    not path(d.getFile()) != "" and
    (
      result = path(d.getCompilation().getAFileCompiled())
      or
      not exists(d.getCompilation().getAFileCompiled()) and result = ""
    )
  }

  /** A compilation that failed, and no error says in which file. */
  private predicate failedAnywhere(Compilation c) {
    (not c.normalTermination() or exists(Diagnostic d | isError(d) and d.getCompilation() = c)) and
    not exists(Diagnostic d | isError(d) and d.getCompilation() = c and path(d.getFile()) != "")
  }

  private predicate hasErrors(string path) {
    exists(Diagnostic d | isError(d) and path = failed(d))
    or
    exists(Compilation c, File f |
      failedAnywhere(c) and f = c.getAFileCompiled().getAnIncludedFile*() and path = path(f)
    )
  }

  /** `path` is a file with a definition of the class `c` in `line` or, if there is none, with a declaration of it. */
  private predicate classIn(string c, string path, int line) {
    exists(Class each, Location l |
      c = className(each) and
      path = path(l.getFile()) and
      line = l.getStartLine() and
      if exists(each.getDefinitionLocation())
      then l = each.getDefinitionLocation()
      else l = each.getADeclarationLocation()
    )
  }

  /**
   * The class `c` or one of its bases is in `line` of `path`, a file with errors. Then the database can miss a base of it, and
   * doesn't show what the functions of `c` override.
   */
  private predicate faultyClass(string c, string path, int line) {
    classIn(c, path, line) and hasErrors(path)
    or
    exists(string base | inherits(c, base) and faultyClass(base, path, line))
  }

  /** `path`, a file with errors, declares the class of `f` or a base of it in `line`. */
  predicate inFaultyClass(MemberFunction f, string path, int line) {
    inProgram(f) and faultyClass(className(f.getDeclaringType()), path, line)
  }

  /** `c` or a base of it is declared in a file with errors. */
  predicate faulty(Class c) { faultyClass(className(c), _, _) }

  private predicate isOrInherits(string derived, string base) {
    derived = className(_) and base = derived or inherits+(derived, base)
  }

  /** The object of a call as the code writes it: with the outermost cast, if it has one. */
  private Expr object(FunctionCall call) {
    exists(Expr e | call.isVirtual() and e = call.getQualifier() |
      if exists(cast(e)) then result = cast(e) and not exists(cast(result)) else result = e
    )
  }

  private Cast cast(Expr e) { result = e.getConversion+() and not result.isImplicit() }

  private Class classAt(Type t) {
    exists(Type u | u = t.getUnspecifiedType() |
      result = u or
      result = u.(PointerType).getBaseType() or
      result = u.(ReferenceType).getBaseType()
    )
  }

  /**
   * The object of `call` has the type that the code gives, and not one derived from it: it is a variable, or the
   * object whose constructor or destructor makes the call. Then the call runs the function that it names.
   */
  private predicate exactObject(FunctionCall call) {
    exists(Expr e | e = object(call) |
      e.(VariableAccess).getTarget().getUnspecifiedType() instanceof Class
      or
      e instanceof ThisExpr and
      exists(Function f | f = call.getEnclosingFunction() | f instanceof Constructor or f instanceof Destructor)
    )
  }

  /** The number of parameters stands for the types: they can be written in several ways. */
  private predicate memberNamed(string c, string name, MemberFunction f) {
    inProgram(f) and
    c = className(f.getDeclaringType()) and
    if f instanceof Destructor then name = "~" else name = f.getName() + "/" + f.getNumberOfParameters()
  }

  private predicate calledIn(string c, string name) {
    memberNamed(c, name, any(FunctionCall call | call.isVirtual()).getTarget())
  }

  /** A member of a class below `c` that can override `name` in `c`, although the database doesn't link it to anything. */
  pragma[nomagic]
  private MemberFunction unlinkedOverrider(string c, string name) {
    exists(string below |
      calledIn(c, name) and
      inherits+(below, c) and
      memberNamed(below, name, result) and
      not exists(result.getAnOverriddenFunction())
    )
  }

  /** What a call of `declared` runs, for an object of any class. */
  private MemberFunction dispatched(MemberFunction declared) {
    declared = any(FunctionCall call | call.isVirtual()).getTarget() and
    (
      result = declared and not declared instanceof PureVirtualFunction
      or
      result = overrider+(declared)
      or
      // A class overrides a function once. If the database has that function, another with this name is an overload.
      exists(string c, string name | memberNamed(c, name, declared) and result = unlinkedOverrider(c, name)) and
      not overrider+(declared).getDeclaringType() = result.getDeclaringType()
    )
  }

  private predicate callFor(MemberFunction declared, string object) {
    exists(FunctionCall call | declared = call.getTarget() and object = className(classAt(object(call).getType())))
  }

  /**
   * What a call of `declared` runs for an object that the code knows as an `object`: the functions of the classes
   * that a class derived from `object` has or inherits.
   */
  private MemberFunction dispatchedFor(MemberFunction declared, string object) {
    callFor(declared, object) and
    result = dispatched(declared) and
    exists(string whole |
      isOrInherits(whole, object) and isOrInherits(whole, className(result.getDeclaringType()))
    )
  }

  /**
   * What `call` can run. If the program has no function for it, this is the declaration: then another program or
   * library implements it.
   */
  cached
  Function virtualTarget(FunctionCall call) {
    call.isVirtual() and
    exists(MemberFunction declared, MemberFunction each | declared = call.getTarget() and result = withBody(each) |
      if exactObject(call)
      then each = declared
      else
        if exists(dispatchedFor(declared, className(classAt(object(call).getType()))))
        then each = dispatchedFor(declared, className(classAt(object(call).getType())))
        else
          if exists(dispatched(declared))
          then each = dispatched(declared)
          else each = declared
    )
  }

  /** A template that has instances, and that code names which stays a template itself. */
  predicate namedTemplate(Function f) {
    not inProgram(f) and
    exists(Expr e | inProgram(owner(e)) or not exists(owner(e)) |
      f = e.(Call).getTarget() or
      f = virtualTarget(e) or
      f = handedOn(e) or
      f = e.(NewOrNewArrayExpr).getAllocator() or
      f = e.(DeleteOrDeleteArrayExpr).getDeallocator()
    )
  }

  /** The function an argument names directly: `f`, `&f`, `&C::m` or a lambda. */
  Function named(Expr e) {
    result = e.(FunctionAccess).getTarget()
    or
    result = e.(LambdaExpression).getLambdaFunction()
    or
    result = named(e.(AddressOfExpr).getOperand())
    or
    result = named(e.(Conversion).getExpr())
    or
    result = named(e.(ConstructorCall).getArgument(0))
    or
    result = named(e.(ReferenceToExpr).getExpr())
  }

  /** The function whose address `e` is. */
  Function handedOn(Expr e) {
    result = e.(FunctionAccess).getTarget() or
    result = e.(LambdaExpression).getLambdaFunction()
  }

  /** Calls that start a thread, and the argument holding its first function. */
  predicate threadStart(FunctionCall call, Expr routine) {
    exists(string name, int i |
      call.getTarget().hasGlobalOrStdName(name) and routine = call.getArgument(i)
    |
      name = "pthread_create" and i = 2
      or
      name = ["CreateThread", "_beginthreadex", "CreateFiberEx"] and i = 2
      or
      name = "CreateRemoteThread" and i = 3
      or
      name = "CreateRemoteThreadEx" and i = 3
      or
      name = ["_beginthread", "thrd_create", "SDL_CreateThread", "QueueUserWorkItem", "CreateFiber",
          "CreateThreadpoolWork", "TrySubmitThreadpoolCallback", "RegisterWaitForSingleObject"] and
      i = [0, 1, 2]
      or
      name = "async" and i = [0, 1]
    )
    or
    exists(Class c | c = call.getTarget().(Constructor).getDeclaringType() |
      c.hasQualifiedName("std", ["thread", "jthread"]) and
      routine = call.getArgument(0) and
      not call.getTarget() instanceof MoveConstructor
    )
  }
}
