"""AST for the query DSL + a Lark transformer that builds it (DESIGN_V2 §4).

Parse with LALR (see grammar.lark header). The transformer turns Lark's tree into these
dataclasses; the evaluator (evaluator.py) walks them.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from lark import Lark, Token, Transformer
from lark.exceptions import LarkError

from importlib.resources import files


# ---- value ------------------------------------------------------------------


@dataclass(frozen=True)
class Value:
    kind: str           # "string" | "int" | "bareword"
    raw: str            # original text (for glob/enum/substring matching)
    num: int | None = None

    @property
    def is_glob(self) -> bool:
        return self.kind == "bareword" and ("*" in self.raw or "?" in self.raw)


# ---- paths ------------------------------------------------------------------


@dataclass(frozen=True)
class Field:
    name: str


@dataclass(frozen=True)
class Index:
    i: int              # 1-based


Seg = Field | Index


@dataclass(frozen=True)
class Path:
    root: str | None            # None = bare (bind to default entity)
    segs: tuple[Seg, ...]


# ---- matchers ---------------------------------------------------------------


@dataclass(frozen=True)
class Colon:
    op: str | None      # optional compare op after ':'  (e.g. :>500)
    value: Value


@dataclass(frozen=True)
class Op:
    op: str
    value: Value


@dataclass(frozen=True)
class InSet:
    values: tuple[Value, ...]


@dataclass(frozen=True)
class InRange:
    lo: int
    hi: int


Matcher = Colon | Op | InSet | InRange


# ---- expressions ------------------------------------------------------------


@dataclass(frozen=True)
class Qualifier:
    path: Path
    matcher: Matcher | None     # None = boolean flag


@dataclass(frozen=True)
class And:
    terms: tuple["Expr", ...]


@dataclass(frozen=True)
class Or:
    terms: tuple["Expr", ...]


@dataclass(frozen=True)
class Not:
    term: "Expr"


Expr = Qualifier | And | Or | Not


# ---- clauses ----------------------------------------------------------------


@dataclass(frozen=True)
class OrderBy:
    path: Path
    order: str          # "asc" | "desc"


@dataclass(frozen=True)
class Limit:
    n: int


@dataclass(frozen=True)
class GroupBy:
    path: Path


@dataclass(frozen=True)
class Ignore:
    name: str           # a layer to suppress — "annotations" (facts-only mode, §9e)


@dataclass(frozen=True)
class Maxhops:
    n: int


@dataclass(frozen=True)
class Avoiding:
    """A chain clause (§12): exclude call-graph paths that cross any function pinned by
    `expr` (e.g. `avoiding (guard.kind:authz)` = paths crossing no authz check)."""
    expr: "Expr"


Clause = OrderBy | Limit | GroupBy | Ignore


# ---- top level --------------------------------------------------------------


@dataclass(frozen=True)
class FilterQuery:
    expr: Expr | None
    clauses: tuple[Clause, ...]


@dataclass(frozen=True)
class ChainQuery:
    src: Expr
    dst: Expr
    clauses: tuple[Clause | Maxhops | Avoiding, ...]


Query = FilterQuery | ChainQuery

_MARKERS = {"ORDERBY", "LIMITKW", "GROUPBY", "MAXHOPS", "CHAIN", "ARROW", "AVOIDING"}


def _tok(children):
    """Drop constant marker tokens; keep meaningful tokens and nodes."""
    return [c for c in children if not (isinstance(c, Token) and c.type in _MARKERS)]


class _Build(Transformer):
    # value terminals
    def dstr(self, c):
        return Value("string", bytes(c[0][1:-1], "utf-8").decode("unicode_escape"))

    def sstr(self, c):
        return Value("string", str(c[0])[1:-1])

    def hexval(self, c):
        return Value("int", str(c[0]), int(str(c[0]), 16))

    def intval(self, c):
        return Value("int", str(c[0]), int(str(c[0])))

    def floatval(self, c):
        return Value("num", str(c[0]))   # raw "4.5"; _fnum parses it for num-kind fields

    def bare_val(self, c):
        return Value("bareword", str(c[0]))

    # paths
    def field(self, c):
        return Field(str(c[0]))

    def index(self, c):
        return Index(int(str(c[0])))

    def rooted(self, c):
        root = str(c[0])
        return Path(root=root, segs=tuple(c[1:]))

    def bare(self, c):
        return Path(root=None, segs=(Field(str(c[0])), *c[1:]))

    # matchers
    def colon(self, c):
        c = _tok(c)
        if len(c) == 2:           # OP + value
            return Colon(op=str(c[0]), value=c[1])
        return Colon(op=None, value=c[0])

    def op(self, c):
        return Op(op=str(c[0]), value=c[1])

    def has_(self, c):
        return Colon(op=None, value=c[0])   # list membership == bare-colon on a list field

    def set(self, c):
        return tuple(c)

    def in_set(self, c):
        return InSet(values=c[0])

    def in_range(self, c):
        lo, _, hi = str(c[0]).partition("..")
        return InRange(lo=int(lo, 0), hi=int(hi, 0))

    def qualifier(self, c):
        return Qualifier(path=c[0], matcher=(c[1] if len(c) > 1 else None))

    # expressions
    def and_(self, c):
        return c[0] if len(c) == 1 else And(tuple(c))

    def or_(self, c):
        return c[0] if len(c) == 1 else Or(tuple(c))

    def not_(self, c):
        return Not(c[0])

    # clauses
    def order_by(self, c):
        c = _tok(c)
        order = str(c[1]) if len(c) > 1 else "asc"
        return OrderBy(path=c[0], order=order)

    def limit(self, c):
        return Limit(int(str(_tok(c)[0])))

    def group_by(self, c):
        return GroupBy(_tok(c)[0])

    def ignore(self, c):
        return Ignore(str(_tok(c)[-1]))

    def maxhops(self, c):
        return Maxhops(int(str(_tok(c)[0])))

    def avoiding(self, c):
        return Avoiding(_tok(c)[0])

    def selector(self, c):
        return c[0]

    def filter_query(self, c):
        expr = None
        clauses = []
        for ch in c:
            if isinstance(ch, (OrderBy, Limit, GroupBy, Ignore)):
                clauses.append(ch)
            else:
                expr = ch
        return FilterQuery(expr=expr, clauses=tuple(clauses))

    def chain_query(self, c):
        c = _tok(c)
        src, dst = c[0], c[1]
        return ChainQuery(src=src, dst=dst, clauses=tuple(c[2:]))

    def start(self, c):
        return c[0]


_parser: Lark | None = None


def _get_parser() -> Lark:
    global _parser
    if _parser is None:
        grammar = files("hexql.query").joinpath("grammar.lark").read_text()
        _parser = Lark(grammar, parser="lalr")
    return _parser


class ParseError(ValueError):
    pass


def parse(q: str) -> Query:
    try:
        tree = _get_parser().parse(q)
    except LarkError as e:
        raise ParseError(str(e).splitlines()[0]) from e
    return _Build().transform(tree)
