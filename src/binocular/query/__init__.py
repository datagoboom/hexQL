"""Query engine. Phase 0 is a hardcoded `function.*` filter; Phase 2 replaces this
module with the Lark grammar + AST + evaluator (DESIGN_V2 §4). The result contract is
stable across that change.
"""

from binocular.query.engine import QueryError, explain_query, run_query

__all__ = ["QueryError", "explain_query", "run_query"]
