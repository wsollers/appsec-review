/**
 * @name Program shapes
 * @description What tells apart the functions that code without a known call can reach: their number of
 *              parameters, their linkage, and the virtual functions that only a library can call.
 *              Without this table every such call may reach every function whose address is taken.
 * @kind table
 * @id appsec-review/program-calls/cpp/shapes
 */

import cpp
import Program

/**
 * A pointer to `f` is converted to a pointer that takes another number of arguments, such as
 * `g_list_foreach(list, (GFunc)g_free, 0)`, or to something that isn't a function pointer.
 */
private predicate converted(Function f) {
  exists(FunctionAccess a, Expr e, Cast c |
    a.getTarget() = f and
    (e = a or e.(AddressOfExpr).getOperand() = a) and
    c = e.getConversion+() and
    not c.getUnspecifiedType().(FunctionPointerIshType).getNumberOfParameters() = f.getNumberOfParameters()
  )
}

/** `c` for a function of a C file, `extern_c` for a function that C++ code offers under its plain name. */
private string linkage(Function f) {
  if f instanceof MemberFunction or f.isStatic() or not exists(f.getBlock())
  then result = ""
  else
    if f.getDefinitionLocation().getFile().compiledAsC()
    then result = "c"
    else
      if f.hasCLinkage() or f.hasGlobalName(["operator new", "operator new[]", "operator delete", "operator delete[]"])
      then result = "extern_c"
      else result = ""
}

query predicate shapes(string function_key, int parameters, string variadic, string linkage) {
  exists(Function f |
    Program::inProgram(f) and
    function_key = Program::key(f) and
    (if converted(f) then parameters = -1 else parameters = f.getNumberOfParameters()) and
    (if f.isVarargs() then variadic = "true" else variadic = "false") and
    linkage = linkage(f)
  )
}

/** A function pointer that the program only reads. The library that defines it also fills it. */
private predicate libraryPointer(Expr e) {
  libraryPointer(e.(PointerDereferenceExpr).getOperand())
  or
  exists(Variable v | v = e.(VariableAccess).getTarget() |
    (v instanceof GlobalOrNamespaceVariable or v.(MemberVariable).isStatic()) and
    not v.getADeclarationEntry().isDefinition() and
    not exists(v.getAnAssignedValue()) and
    not v.getAnAccess().isUsedAsLValue()
  )
}

/**
 * The calls without a known target, with the number of arguments. `absent` says why such a call
 * can't reach the program: it is in a template that nobody instantiates, or it goes to a library.
 */
query predicate unresolved(
  string caller_key, string path, int line, int column, int arguments, string absent
) {
  exists(Function caller, Call at |
    caller = Program::owner(at) and
    Program::inProgram(caller) and
    (at instanceof ExprCall or caller.isFromUninstantiatedTemplate(_)) and
    caller_key = Program::key(caller) and
    path = Program::path(at.getFile()) and
    line = at.getLocation().getStartLine() and
    column = at.getLocation().getStartColumn() and
    (if at instanceof ExprCall then arguments = at.(ExprCall).getNumberOfArguments() else arguments = -1) and
    if caller.isFromUninstantiatedTemplate(_)
    then absent = "template_without_instance"
    else
      if libraryPointer(at.(ExprCall).getExpr())
      then absent = "library_pointer"
      else absent = ""
  )
}

/** Part of the class is defined outside the database, so a library implements it. */
private predicate outsideClass(Class c) {
  not Program::inSource(c.getFile())
  or
  exists(MemberFunction m | m = c.getAMemberFunction() |
    not exists(m.getBlock()) and
    not m instanceof PureVirtualFunction and
    not m.isCompilerGenerated() and
    not m.isDeleted() and
    not m.isDefaulted() and
    not m.isFromUninstantiatedTemplate(_)
  )
}

private predicate calledHere(MemberFunction f) {
  exists(FunctionCall call | f = Program::virtualTarget(call) and not call.isFromUninstantiatedTemplate(_))
}

/** A virtual function that code outside the database may call: no visible call names it, or a library knows its base. */
private predicate calledOutside(MemberFunction f) {
  (f.isVirtual() or exists(f.getAnOverriddenFunction())) and
  exists(f.getBlock()) and
  Program::inProgram(f) and
  not f.isFromUninstantiatedTemplate(_) and
  (
    not calledHere(f)
    or
    outsideClass(f.getAnOverriddenFunction+().getDeclaringType())
  )
}

/** An object can be handed over once a constructor ran. `caller_key` is empty for a class without one. */
query predicate callbacks(string caller_key, string callee_key, string path, int line) {
  exists(MemberFunction f, Location at |
    calledOutside(f) and
    callee_key = Program::key(f) and
    path = Program::path(at.getFile()) and
    line = at.getStartLine()
  |
    exists(Constructor c | c = f.getDeclaringType().getAConstructor() and Program::inProgram(c) |
      caller_key = Program::key(c) and at = c.getLocation()
    )
    or
    not exists(Constructor c | c = f.getDeclaringType().getAConstructor() and Program::inProgram(c)) and
    caller_key = "" and
    at = f.getDefinitionLocation()
  )
}

/** `#pragma comment(linker, "/EXPORT:...")`; with `__FUNCTION__` in it, it exports the function around it. */
query predicate exports(string path, int line, string text, string function_key) {
  exists(PreprocessorPragma p |
    text = p.getHead() and
    text.regexpMatch("(?is).*\\bcomment\\s*\\(\\s*linker\\b.*[/-]export:.*") and
    path = Program::path(p.getFile()) and
    line = p.getLocation().getStartLine() and
    if text.regexpMatch("(?s).*__FUNC(TION|DNAME|SIG)?_*\\b.*")
    then
      exists(Function f, BlockStmt b |
        b = f.getBlock() and
        b.getFile() = p.getFile() and
        line in [b.getLocation().getStartLine() .. b.getLocation().getEndLine()] and
        function_key = Program::key(f)
      )
    else function_key = ""
  )
}
