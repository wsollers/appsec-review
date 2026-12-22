"""Deciding, with generated Lean models, whether reported vulnerabilities are real.

The design is docs/plans/lean-vulnerability-determination.md. Most of this package is record types
and the rules that accept them, and runs nothing. ``checker`` is the exception: it checks a proof by
running Lean in its container. No module here calls an AI model.
"""
