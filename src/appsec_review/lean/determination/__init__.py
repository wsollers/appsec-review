"""Deciding, with generated Lean models, whether reported vulnerabilities are real.

The design is docs/plans/lean-vulnerability-determination.md. Two modules run containers:
``checker`` checks a proof in Lean, and ``counterexample`` runs a statement in Lean and the native
build. The rest is record types and the rules that accept them, and runs nothing. No module here
calls an AI model.
"""
