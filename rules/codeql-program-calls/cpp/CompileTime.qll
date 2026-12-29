/** Expressions that only the compiler evaluates. */

import cpp

module CompileTime {
  /** A type that needs a value of the running program, or of which that isn't certain: a variable length array. */
  private predicate runTimeSize(Type t) {
    t.(ArrayType).isVla()
    or
    t instanceof ArrayType and not t.(ArrayType).hasArraySize()
    or
    runTimeSize(t.(DerivedType).getBaseType())
    or
    runTimeSize(t.(TypedefType).getBaseType())
    or
    runTimeSize(t.(Decltype).getBaseType())
    or
    runTimeSize(t.(TypeofType).getBaseType())
  }

  private Type typeOf(Expr e) { result = [e, e.getFullyConverted()].getType() }

  /** `typeid` looks at the object itself if its class is polymorphic. */
  private predicate mayBePolymorphic(Expr e) {
    exists(Type t | t = typeOf(e) |
      t.involvesTemplateParameter() or
      t instanceof UnknownType or
      t.stripType() instanceof UnknownType or
      exists(Class c | c = t.stripType() | c.isPolymorphic() or not c.hasDefinition())
    )
  }

  private predicate isConstraint(Expr e) {
    e = any(Concept c).getExpr() or
    fun_requires(_, _, unresolveElement(e)) or
    var_requires(_, unresolveElement(e)) or
    type_requires(_, unresolveElement(e)) or
    type_template_type_constraint(_, unresolveElement(e)) or
    concept_template_argument_value(_, _, unresolveElement(e))
  }

  /** `e` is a whole operand that the language never evaluates in a running program. */
  private predicate operand(Expr e, string context) {
    static_asserts(_, unresolveElement(e), _, _, _) and context = "static_assert"
    or
    // Also `typeof`, which evaluates a variable length array.
    decltypes(_, unresolveElement(e), _, _, _) and
    not runTimeSize(typeOf(e)) and
    context = "decltype"
    or
    exists(Expr of |
      of instanceof SizeofOperator or of instanceof AlignofOperator or of instanceof DatasizeofOperator
    |
      e = of.getChild(0) and not runTimeSize(typeOf(e)) and context = "sizeof"
    )
    or
    e = any(NoExceptExpr o).getExpr() and context = "noexcept_operator"
    or
    fun_decl_noexcept(_, unresolveElement(e)) and context = "noexcept_specifier"
    or
    e = any(TypeidOperator o).getExpr() and not mayBePolymorphic(e) and context = "typeid"
    or
    (
      isConstraint(e) or
      e.getParent() instanceof RequiresExpr or
      e.getParent() instanceof ConceptIdExpr
    ) and
    context = "requires"
  }

  private predicate wholeOperand(Expr e, string context) {
    operand(e, context)
    or
    exists(Expr form | wholeOperand(form, context) |
      form = e.(Conversion).getExpr() or e = form.(Conversion).getExpr()
    )
  }

  /** What an operand is a part of. */
  private predicate holdsOperand(Element e) {
    e instanceof SizeofOperator or
    e instanceof AlignofOperator or
    e instanceof DatasizeofOperator or
    e instanceof NoExceptExpr or
    e instanceof TypeidOperator or
    e instanceof RequiresExpr or
    e instanceof ConceptIdExpr or
    e instanceof Concept or
    e instanceof StaticAssert
  }

  /** `e` is a direct part of `outer`. A statement in between ends it: the body of a lambda is a function of its own. */
  bindingset[outer]
  pragma[inline]
  private predicate part(Expr e, Expr outer) {
    outer = e.getParent() or
    outer = e.(Conversion).getExpr() or
    e = outer.(Conversion).getExpr() or
    e = outer.getAnImplicitDestructorCall() or
    expr_ancestor(unresolveElement(e), unresolveElement(outer))
  }

  private predicate inOperand(Expr e, string context) {
    wholeOperand(e, context)
    or
    exists(Expr outer | inOperand(outer, context) and part(e, outer))
  }

  /** `e` is also a part of something that isn't in such an operand. The database may give an expression several parents. */
  private predicate alsoElsewhere(Expr e) {
    inOperand(e, _) and
    exists(Element outer |
      outer = e.getParent() and not (wholeOperand(e, _) and holdsOperand(outer))
      or
      outer.(Expr).getAnImplicitDestructorCall() = e
      or
      outer.(Stmt).getAnImplicitDestructorCall() = e
      or
      outer.(ReuseExpr).getReusedExpr() = e
      or
      expr_ancestor(unresolveElement(e), unresolveElement(outer)) and not wholeOperand(e, _)
    |
      not inOperand(outer, _)
    )
    or
    exists(Expr outer | alsoElsewhere(outer) and part(e, outer))
  }

  /**
   * No program evaluates `e`. A lambda is left out, because its body can still run: `decltype([] { ... }) f; f();`.
   */
  predicate neverRuns(Expr e) {
    inOperand(e, _) and not alsoElsewhere(e) and not e instanceof LambdaExpression
  }

  /** The compiler evaluates `e`, and nothing here shows that the program doesn't evaluate it too. */
  private predicate mayRun(Expr e, string context) {
    e = any(Declaration instance).getATemplateArgument() and context = "template_argument"
    or
    e = any(ConstexprIfStmt s).getCondition() and context = "if_constexpr"
    or
    e = any(Variable v | v.isConstexpr()).getInitializer().getExpr() and context = "constexpr_variable"
    or
    exists(Expr outer | mayRun(outer, context) and part(e, outer))
  }

  /** What `e` is a part of: one name for each expression. */
  string contextOf(Expr e) {
    neverRuns(e) and result = min(string context | inOperand(e, context) | context order by rankOf(context))
    or
    not neverRuns(e) and result = min(string context | mayRun(e, context) | context order by rankOf(context))
  }

  int rankOf(string context) {
    context =
      rank[result](string name, int i |
        name =
          "static_assert,decltype,sizeof,noexcept_operator,noexcept_specifier,typeid,requires,template_argument,if_constexpr,constexpr_variable"
              .splitAt(",", i)
      |
        name order by i
      )
  }
}
