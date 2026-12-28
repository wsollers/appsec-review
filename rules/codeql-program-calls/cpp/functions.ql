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

/** The last line of the body that belongs to the definition at `l`. Two local classes can be one entity. */
int end(Function f, Location l) {
  l = f.getDefinitionLocation() and
  exists(string at, int line, int column | l.hasLocationInfo(at, line, column, _, _) |
    result =
      min(Location body, int start, int startColumn |
        body = f.getBlock().getLocation() and
        body.hasLocationInfo(at, start, startColumn, _, _) and
        (start > line or start = line and startColumn >= column)
      |
        body order by start, startColumn
      ).getEndLine()
  )
}

/** The instances have the body of a named template, so its row has none. */
predicate listed(Function f, string kind, string has_body) {
  Program::inProgram(f) and
  kind = form(f) and
  if exists(f.getBlock()) then has_body = "true" else has_body = "false"
  or
  Program::namedTemplate(f) and kind = "template" and has_body = "false"
}

query predicate functions(
  string function_key, string name, string path, int start_line, int end_line, string has_body,
  string is_virtual, string kind, string in_source, string signature
) {
  exists(Function f, Location l |
    listed(f, kind, has_body) and
    function_key = Program::key(f) and
    name = Program::name(f) and
    signature = Program::signature(f) and
    (
      if
        exists(MemberFunction m | m = f or Program::defined(m) = f |
          m.isVirtual() or exists(m.getAnOverriddenFunction())
        )
      then is_virtual = "true"
      else is_virtual = "false"
    ) and
    if has_body = "true"
    then (
      l = f.getDefinitionLocation() and
      if end(f, l) >= l.getStartLine()
      then end_line = end(f, l)
      else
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
      end_line = l.getStartLine()
    )
  |
    path = Program::path(l.getFile()) and
    start_line = l.getStartLine() and
    if Program::inSource(l.getFile()) then in_source = "true" else in_source = "false"
  )
  or
  exists(Location body |
    exists(Program::sharing(body)) and
    function_key = Program::sharedKey(body) and
    name = Program::sharedName(body) and
    signature = name + "()" and
    kind = "shared_code" and
    path = Program::path(body.getFile()) and
    start_line = body.getStartLine() and
    end_line = body.getEndLine() and
    has_body = "false" and
    is_virtual = "false" and
    if Program::inSource(body.getFile()) then in_source = "true" else in_source = "false"
  )
}

/** The keys of a function that CodeQL has twice: as declared, without a body, and with its body. See `defined`. */
query predicate same_function(string declaration_key, string function_key) {
  exists(Function f, Function defined |
    defined = Program::defined(f) and
    declaration_key = Program::key(f) and
    function_key = Program::key(defined)
  )
}
