"""Grammar validation (DESIGN_V2 §4.2). Parse-only — the evaluator lands in Phase 2.

Locks in two findings from the 2026-12-01 validation:
  1. the grammar compiles (one terminal per line);
  2. it MUST be parsed with LALR — under Earley's dynamic lexer, hex values silently
     misparse (`function.addr:0x401000` -> INT('0') + bare `x401000`).
"""

from __future__ import annotations

from importlib.resources import files

import pytest
from lark import Lark
from lark.exceptions import LarkError


def _parser() -> Lark:
    grammar = files("binocular.query").joinpath("grammar.lark").read_text()
    return Lark(grammar, parser="lalr")


# Every example from §4.3, §4.5, and §5.
EXAMPLES = [
    "import.dangerous order_by import.callsites desc",
    "section.is_rwx",
    "sink.category:MEM_COPY sink.reachable",
    "sink.category:MEM_COPY sink.function.reached_by:*recv*",
    "function.canary:false function.maxbuf>256 function.calls:recv",
    "function.indirect_calls>0 function.reachable order_by function.complexity desc",
    "const.class:syscall_no",
    "chain (source.category:NETWORK) -> (sink.category:MEM_COPY) maxhops 5",
    "sink group_by sink.category",
    "sink.confidence:high",
    "sink.category:CMD_EXEC sink.arg[1].const:false",
    "sink.category:MEM_COPY sink.arg[3].origin:param",
    "sink.category:MEM_COPY sink.arg[3].tainted:tainted",
    "sink.category:MEM_COPY sink.arg[3].tainted:undetermined",
    "sink.category:MEM_COPY sink.arg[3].tainted:tainted not sink.barriers",
    "function.stackframe > 512",
    "instruction.mnemonic in {call,jmp,cjmp}",
    "instruction.addr in 0x401000..0x402000",
    "section.perms:rwx",
    "function.addr:0x401000",
    "function.loc:>500",
    'string.value:"/bin/sh"',
    "const.value:'0'",
    'function.name~"parse.*"',
    'function.name=~"^parse"',
    "function.name:sub_*",
    "sink.category:MEM_COPY and sink.reachable",
    "(sink.reachable or sink.tainted) and not sink.barriers",
    "function.canary:false limit 20",
    "function",
    "canary:false",
    "chain (source.category:NETWORK) -> (sink.category:CMD_EXEC) maxhops 8 limit 3",
    "chain (function.name:main) -> (sink.category:CODE_EXEC) order_by hops",
]

MALFORMED = [
    "function..name",            # empty path segment
    "sink.arg[].const",          # empty index
    "(sink.reachable",           # unbalanced paren
    "chain (source) ->",         # missing second selector
    "order_by",                  # clause needs a path
]


@pytest.mark.parametrize("q", EXAMPLES)
def test_examples_parse(q):
    _parser().parse(q)


@pytest.mark.parametrize("q", MALFORMED)
def test_malformed_rejected(q):
    with pytest.raises(LarkError):
        _parser().parse(q)


def test_hex_value_not_split():
    """Regression for the Earley ambiguity: hex must be one HEX token under LALR."""
    tree = _parser().parse("function.addr:0x401000")
    toks = [(t.type, str(t)) for t in tree.scan_values(lambda v: hasattr(v, "type"))]
    assert ("HEX", "0x401000") in toks
    assert not any(ty == "NAME" and val == "x401000" for ty, val in toks)
