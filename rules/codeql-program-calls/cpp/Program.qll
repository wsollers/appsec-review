/** Function keys and edges shared by the whole-program tables. */

import cpp
import semmle.code.cpp.Print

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

  /** The full signature, which also tells the instances of one template apart. */
  private string signature(Function f) {
    result = min(getIdentityString(f))
    or
    not exists(getIdentityString(f)) and
    result = f.getQualifiedName() + "(" + f.getParameterString() + ")"
  }

  cached
  string key(Function f) {
    exists(Location l | l = definition(f) |
      result =
        path(l.getFile()) + ":" + l.getStartLine().toString() + ":" + l.getStartColumn().toString() +
          ":" + signature(f)
    )
    or
    not exists(definition(f)) and result = signature(f)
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

  /**
   * An expression the database links to no function. CodeQL 2.27.0 does this to the whole body of a
   * range-based loop over structured bindings: `for(auto &[key, value] : map) { ... }`.
   */
  private predicate unlinked(Expr e, File file, int line) {
    (
      e instanceof Call or
      e instanceof FunctionAccess or
      e instanceof LambdaExpression or
      e instanceof NewOrNewArrayExpr or
      e instanceof DeleteOrDeleteArrayExpr
    ) and
    not exists(e.getEnclosingFunction()) and
    file = e.getFile() and
    line = e.getLocation().getStartLine()
  }

  private predicate body(Function f, File file, int start, int end) {
    exists(BlockStmt b | b = f.getBlock() and file = b.getFile() and exists(File x | unlinked(_, x, _) and x = file) |
      start = b.getLocation().getStartLine() and end = b.getLocation().getEndLine()
    )
  }

  /** The start line of the innermost function body around an unlinked expression. */
  private int around(File file, int line) {
    unlinked(_, file, line) and
    result = max(int start, int end | body(_, file, start, end) and line in [start .. end] | start)
  }

  private Function byPosition(Expr e) {
    exists(File file, int line, int start, int end |
      unlinked(e, file, line) and
      start = around(file, line) and
      body(result, file, start, end) and
      line <= end
    )
  }

  /** The functions whose code contains `e`; a default member initializer runs in every constructor. */
  cached
  Function owner(Expr e) {
    result = e.getEnclosingFunction()
    or
    result = byPosition(e)
    or
    not exists(e.getEnclosingFunction()) and
    not exists(byPosition(e)) and
    exists(Field field |
      e.getEnclosingDeclaration() = field and
      result = field.getDeclaringType().getAConstructor() and
      not result instanceof CopyConstructor and
      not result instanceof MoveConstructor
    )
  }

  /** An expression evaluated while the program or library loads. */
  predicate staticInitialiser(Expr e, Variable v) {
    not exists(owner(e)) and
    v = e.getEnclosingDeclaration() and
    not v instanceof Parameter
  }

  Function virtualTarget(FunctionCall call) {
    call.isVirtual() and
    exists(MemberFunction declared | declared = call.getTarget() |
      result = declared and not declared instanceof PureVirtualFunction
      or
      result = declared.getAnOverridingFunction+()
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
