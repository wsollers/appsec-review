/**
 * @name Program gaps
 * @description Files the extractor reported errors for, files in the database, and code outside
 *              every function body that no static initialiser explains.
 * @kind table
 * @id appsec-review/program-calls/cpp/gaps
 */

import cpp
import Program
import Damage

/** Code that neither a function nor a static initialiser contains. */
private predicate unexplained(Expr e) {
  not exists(Program::owner(e)) and
  not exists(Program::sharedCode(e)) and
  not Program::staticInitialiser(e, _)
}

/** Code without a function that hands `f` on or, where it can run, calls it, and that no row of `calls` covers. */
private predicate uses(Expr e, Function f) {
  unexplained(e) and
  not CompileTime::neverRuns(e) and
  (
    // `Sorter<compare>` outside all functions: the functions of this instance hand `compare` on, if it has any.
    f = Program::handedOn(e) and not exists(Program::instanceFor(e))
    or
    Program::lost(e) and
    (
      f = e.(Call).getTarget() or
      f = Program::virtualTarget(e) or
      f = e.(NewOrNewArrayExpr).getAllocator() or
      f = e.(DeleteOrDeleteArrayExpr).getDeallocator()
    )
  )
}

/** Lost code that runs a function which nothing names: through a pointer or a new thread. */
private predicate open(Call call) {
  Program::lost(call) and
  (
    not exists(call.getTarget())
    or
    call instanceof ExprCall
    or
    Program::threadStart(call, _) and
    not exists(Expr routine | Program::threadStart(call, routine) and exists(Program::named(routine)))
  )
}

/** A call that the compiler evaluates, never the program: `static_assert`, `requires`, `noexcept`. */
private predicate compileTimeCall(Call call) { unexplained(call) and not Program::lost(call) }

query predicate gaps(string kind, string path, int line, string detail) {
  exists(Compilation c, File f | f = c.getAFileCompiled() and not c.normalTermination() |
    kind = "compilation_failed" and path = Program::path(f) and line = 0 and detail = ""
  )
  or
  exists(Diagnostic d |
    Program::isError(d) and
    kind = "compile_error" and
    line = d.getLocation().getStartLine() and
    detail = d.getMessage() and
    path = Program::failed(d)
  )
  or
  exists(Expr e |
    Damage::sizeNotRecorded(e) and
    kind = "size_not_recorded" and
    path = Program::path(e.getFile()) and
    line = e.getLocation().getStartLine() and
    detail = e.toString()
  )
  or
  exists(Call call |
    compileTimeCall(call) and
    kind = "compile_time_call" and
    path = Program::path(call.getFile()) and
    line = call.getLocation().getStartLine() and
    detail = call.toString()
  )
  or
  exists(Function f, Location at |
    kind = "code_without_function" and
    detail = Program::key(f) and
    at =
      min(Expr e |
        uses(e, f)
      |
        e.getLocation() as l order by Program::path(l.getFile()), l.getStartLine(), l.getStartColumn()
      ) and
    path = Program::path(at.getFile()) and
    line = at.getStartLine()
  )
  or
  // Without a name in `detail` any function can be the one that this code runs.
  exists(Call call |
    open(call) and
    kind = "code_without_function" and
    detail = "" and
    path = Program::path(call.getFile()) and
    line = call.getLocation().getStartLine()
  )
}

query predicate files(string path, string compiled, string in_source) {
  exists(File f |
    path = Program::path(f) and
    // The program that the linker made is no source file.
    not f = any(LinkTarget t).getBinary() and
    (if exists(Compilation c | c.getAFileCompiled() = f) then compiled = "true" else compiled = "false") and
    (if Program::inSource(f) then in_source = "true" else in_source = "false")
  )
}

/**
 * The members of a class that is declared in a file with errors, or that has a base there: each such file, and the line of
 * the class in it.
 */
query predicate faulty_classes(string function_key, string path, int line) {
  exists(MemberFunction f |
    function_key = Program::key(f) and
    Program::inFaultyClass(f, path, line)
  )
}

/**
 * Where a compile error can have cost code, and the complete source text around it: its kind, its first line and column,
 * and its last line or 0. Empty if nothing tells it. The lost code itself is in the lines `lost_first` to `lost_last`.
 * After a `skipped` error the compiler can have lost any code after it.
 */
query predicate damage(
  string kind, string path, string region, int first, int column, int last, int lost_first, int lost_last, string detail, string compiled
) {
  // `compiled` is each file whose compilation has the error. An error without a place, or that ended the compilation, or a
  // compilation with so many errors that the compiler stopped to report them, says nothing about where code is missing.
  exists(Diagnostic d, Compilation c |
    Program::isError(d) and
    c = d.getCompilation() and
    Damage::located(c) and
    (if Damage::skipsCode(d) then kind = "skipped" else kind = "error") and
    path = Program::path(d.getFile()) and
    path != "" and
    lost_first = d.getLocation().getStartLine() and
    lost_last = lost_first and
    detail = d.getMessage() and
    compiled = Program::path(c.getAFileCompiled())
  |
    exists(Damage::Region r | r = Damage::regionOfMessage(d) |
      region = r.kind() and r.lines(d.getFile(), first, column, last)
    )
    or
    not exists(Damage::regionOfMessage(d)) and region = "" and first = 0 and column = 0 and last = 0
  )
  or
  exists(Compilation c |
    not Damage::located(c) and
    kind = "nowhere" and
    path = Program::path(c.getAFileCompiled()) and
    compiled = path and
    region = "" and
    detail = "" and
    first = 0 and
    column = 0 and
    last = 0 and
    lost_first = 0 and
    lost_last = 0
  )
  or
  exists(Damage::Region r, File f |
    Damage::place(kind, r, lost_first, lost_last) and
    region = r.kind() and
    r.lines(f, first, column, last) and
    path = Program::path(f) and
    detail = "" and
    compiled = ""
  )
  or
  exists(File f |
    Damage::placeWithoutRegion(kind, f, lost_first) and
    path = Program::path(f) and
    lost_last = lost_first and
    region = "" and
    detail = "" and
    compiled = "" and
    first = 0 and
    column = 0 and
    last = 0
  )
}

/**
 * Classes that the code of a region can use without naming them. `kind` is `around` for a class that the code is in,
 * `argument` for one in the arguments of a template, and `result` for what a function in the region returns. All regions in the
 * files where code can be missing have rows, because all the code of such a file can count as lost.
 */
query predicate place_classes(string path, int first, int column, string class_name, string kind) {
  exists(Damage::Region r, File f |
    r.lines(f, first, column, _) and
    path = Program::path(f) and
    Damage::hasLostCode(path)
  |
    class_name = Damage::nameOf(r.around()) and kind = "around"
    or
    class_name = Damage::nameOf(r.argument()) and kind = "argument"
    or
    class_name = Damage::nameOf(r.returned()) and kind = "result"
  )
}

/**
 * The classes that a name stands for or gives: a class, the type of a variable or parameter, what a function returns, a
 * `typedef`. Only if there are errors: lost code can use the operators, constructors and destructors of these.
 * `path` and `line` are the place of a local variable or a parameter, which only the code around it can use.
 * `scope` is the class with this member, or `namespace` and the name of one. An `enum` counts as a class. `Damage::nameOf`
 * gives the names of all these sets. `needs` has the classes in the template arguments, separated by tabs.
 */
query predicate named_types(string name, string class_name, string path, int line, string scope, string needs) {
  Damage::namedType(name, class_name, path, line, scope, needs)
}

/** Which names code can use without their namespace, see `Damage::namespaceName`, if there are errors. */
query predicate namespaces(string path, string name, string kind) { Damage::namespaceName(path, name, kind) }

/** The classes of what a function of `class_functions` or `default_calls` gives, if there are errors. */
query predicate result_types(string function_key, string class_name) {
  exists(Function f |
    Program::inProgram(f) and Damage::resultType(f, class_name) and function_key = Program::key(f)
  )
}

/** The classes that a call of a function of `class_functions` can make for its parameters, if there are errors. */
query predicate parameter_types(string function_key, string class_name) {
  exists(Function f |
    Program::inProgram(f) and Damage::parameterType(f, class_name) and function_key = Program::key(f)
  )
}

/** Where class templates are declared, if there are errors. */
query predicate template_heads(string class_name, string path, int line) {
  exists(File f | Damage::templateHead(class_name, f, line) and path = Program::path(f))
}

/**
 * The bases (`base`) and template arguments (`argument`) of a class, the class `around` it, and what its objects have in
 * them (`member`), if there are errors.
 */
query predicate class_parts(string class_name, string part, string kind) { Damage::classPart(class_name, part, kind) }

/** The functions that code can call for an object of a class without their name, if there are errors. */
query predicate class_functions(string class_name, string function_key, string token) {
  exists(Function f |
    Program::inProgram(f) and
    Damage::classFunction(class_name, f, token) and
    function_key = Program::key(f)
  )
}

/**
 * A call of the function `function_key`, for which code uses the word `name`, can call the function `called_key` for a
 * parameter that the call doesn't give, if there are errors. An operator has no word, and a template with instances no key.
 */
query predicate default_calls(string name, string function_key, string called_key) {
  exists(Function caller, Function f |
    Program::inProgram(f) and
    Damage::defaultCall(name, caller, f) and
    called_key = Program::key(f) and
    if Program::inProgram(caller) then function_key = Program::key(caller) else function_key = ""
  )
}

/**
 * The macros that a command line defines, such as `-DNAME=value`, if there are errors. A `text` that starts with `@` is an
 * argument whose macros nobody knows, such as the name of a file with more arguments.
 */
query predicate command_macros(string text) { Damage::commandMacro(text) }

/** Which file includes which other one. */
query predicate includes(string path, string included) {
  exists(Include i | path = Program::path(i.getFile()) and included = Program::path(i.getIncludedFile()))
}

/**
 * Files with a declaration that `functions` doesn't tell. For a function without a body, all files if there are several:
 * `functions` has only one of them. For one with a body, all but the file with the body, also if it is only declared as a friend.
 */
query predicate declared_in(string function_key, string path) {
  exists(Function f, File file |
    Program::inProgram(f) and
    function_key = Program::key(f) and
    path = Program::path(file)
  |
    exists(f.getBlock()) and
    file != f.getDefinitionLocation().getFile() and
    (
      file = f.getADeclarationLocation().getFile()
      or
      // An instance has no declaration of its own: its template has it.
      exists(Function template |
        f.isConstructedFrom(template) and
        file = template.getADeclarationLocation().getFile()
      )
      or
      exists(FriendDecl friend |
        friend.getFriend() = f and
        file = friend.getADeclarationLocation().getFile()
      )
    )
    or
    not exists(f.getBlock()) and
    file = f.getADeclarationLocation().getFile() and
    strictcount(File each | each = f.getADeclarationLocation().getFile()) > 1
  )
}

/**
 * The name of `f` without template arguments, and a place of it. An instance has the places of its template. So has an explicit
 * specialization without a body, as the place of its definition, but it can't use the body there.
 */
private predicate placed(Function f, string name, Location l) {
  (
    l = f.getADeclarationLocation()
    or
    l = f.getDefinitionLocation() and not f instanceof FunctionTemplateSpecialization
  ) and
  if f instanceof ConversionOperator
  then name = "operator"
  else name = f.getName().regexpReplaceAll("(?<!<)<[^<=>].*$", "")
}

/**
 * `f` has a body, also if the database doesn't have the code in it. It has none for a template that nothing instantiates. Then a
 * member with its body inside the class has no definition either, but it is inline.
 */
private predicate hasCode(Function f) {
  exists(f.getBlock()) or
  f.hasDefinition() or
  (f.isFromUninstantiatedTemplate(_) and f.isInline())
}

private predicate placeOfBody(string name, Location l) {
  exists(Function f | placed(f, name, l) and hasCode(f))
}

/**
 * Every file with a declaration of a function whose body is in no file of the database, also if nothing uses it. A template has
 * its body even if an instance doesn't. A pure virtual function needs none, except a destructor: every derived object runs it. And a
 * class can forbid copying with a private declaration.
 */
query predicate undefined(string path, string signature) {
  exists(Function f |
    not hasCode(f) and
    not exists(Program::defined(f)) and
    not f.isCompilerGenerated() and
    not f.isDefaulted() and
    not f.isDeleted() and
    not (f instanceof PureVirtualFunction and not f instanceof Destructor) and
    not (
      f.hasSpecifier("private") and
      (
        f instanceof CopyConstructor or
        f instanceof MoveConstructor or
        f instanceof CopyAssignmentOperator or
        f instanceof MoveAssignmentOperator
      )
    ) and
    not exists(string name, Location l | placed(f, name, l) and placeOfBody(name, l)) and
    path = Program::path(f.getADeclarationLocation().getFile()) and
    signature = Program::signature(f)
  )
}

/**
 * Functions that can't be the same one as others with their name: `internal` has a body that only one file knows, and `c` is
 * the declaration of a C function, whose body the database doesn't have.
 */
query predicate linkages(string function_key, string kind) {
  exists(Function f |
    Program::inProgram(f) and
    function_key = Program::key(f)
  |
    kind = "internal" and
    exists(f.getBlock()) and
    (
      f.isStatic() and not f instanceof MemberFunction
      or
      Program::name(f).matches("%(unnamed namespace)%")
    )
    or
    kind = "c" and
    not exists(f.getBlock()) and
    not f instanceof MemberFunction and
    (f.hasCLinkage() or f.getADeclarationLocation().getFile().compiledAsC())
  )
}

/** Every file that declares a class or an enum with this name. The instances of a template have the name of the template. */
query predicate class_declarations(string class_name, string path) {
  exists(UserType t, string name |
    (t instanceof Class or t instanceof Enum) and
    not t instanceof Closure and
    name = t.getQualifiedName() and
    not name.matches("%(unnamed%") and
    class_name = name.regexpReplaceAll("<.*", "") and
    class_name != "" and
    path = Program::path(t.getADeclarationEntry().getFile())
  )
}

/** The header `path` has a class, and the body of a member function of it is in `source`. Templates and their instances don't count. */
query predicate member_definitions(string path, string source) {
  exists(MemberFunction f, File header, File file |
    exists(f.getBlock()) and
    not f.isFromUninstantiatedTemplate(_) and
    not f.isFromTemplateInstantiation(_) and
    not exists(f.getATemplateArgument()) and
    not Program::className(f.getDeclaringType()).matches("%<%") and
    header = f.getDeclaringType().getDefinitionLocation().getFile() and
    file = f.getDefinitionLocation().getFile() and
    file != header and
    path = Program::path(header) and
    source = Program::path(file)
  )
}

/** The number of calls behind `compile_time_call`, by what they are a part of. */
query predicate compile_time(string context, int calls) {
  calls =
    strictcount(Call call |
      compileTimeCall(call) and
      (
        context = CompileTime::contextOf(call)
        or
        not exists(CompileTime::contextOf(call)) and context = "other"
      )
    )
}
