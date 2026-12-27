/**
 * @name Program functions
 * @description Every function of the database, with or without a body.
 * @kind table
 * @id appsec-review/program-calls/cpp/functions
 */

import cpp
import Program

string form(Function f) {
  if f.isFromUninstantiatedTemplate(_)
  then result = "template_without_instance"
  else
    if f.isFromTemplateInstantiation(_)
    then result = "template_instance"
    else
      if f.isCompilerGenerated()
      then result = "compiler_generated"
      else result = "function"
}

query predicate functions(
  string function_key, string name, string path, int start_line, int end_line, string has_body,
  string is_virtual, string kind, string in_source
) {
  exists(Function f, Location l |
    Program::inProgram(f) and
    function_key = Program::key(f) and
    name = f.getQualifiedName() and
    kind = form(f) and
    (
      if f.(MemberFunction).isVirtual() or exists(f.(MemberFunction).getAnOverriddenFunction())
      then is_virtual = "true"
      else is_virtual = "false"
    ) and
    if exists(f.getBlock())
    then (
      l = f.getDefinitionLocation() and
      has_body = "true" and
      end_line =
        max(int n |
          n = l.getStartLine()
          or
          exists(BlockStmt b | b = f.getBlock() and b.getFile() = l.getFile() |
            n = b.getLocation().getEndLine()
          )
        )
    ) else (
      l = min(Location x | x = f.getLocation() | x order by x.toString()) and
      has_body = "false" and
      end_line = l.getStartLine()
    )
  |
    path = Program::path(l.getFile()) and
    start_line = l.getStartLine() and
    if Program::inSource(l.getFile()) then in_source = "true" else in_source = "false"
  )
}
