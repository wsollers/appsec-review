/**
 * A part of the program, for a query that needs too much memory or time for the whole of it. A run by hand answers for the
 * whole program. ``job_program_reachability`` puts its numbers into its own copy of this file and joins the answers.
 */

import cpp

module Page {
  private int part() { result = 0 }

  private int parts() { result = 1 }

  /**
   * `e` belongs to this part. Every element is in at least one part. A query may only leave out its own rows by this, and
   * what flows to them: a part that knew fewer sources or calls would give other answers.
   */
  bindingset[e]
  predicate has(Element e) {
    exists(int line | line = e.getLocation().getStartLine() | line % parts() = part())
    or
    part() = 0 and not exists(e.getLocation())
  }
}
