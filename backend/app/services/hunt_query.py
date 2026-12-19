"""Hunting query language for GET /events?hq= (docs/dashboard-design-system.md §4c).

    type:api_request AND NOT allowlisted:true
    (type:file_write OR type:git_operation) AND path:.github/workflows/*
    session:session-100 "curl"

Terms are `field:value` or bare text; `AND` is implicit between terms; `OR`, `NOT` and parentheses
work as usual. Values may be quoted. `*` in a value is a wildcard; without one, path-like fields match
by substring and identifier fields match exactly. Everything compiles to bound SQL parameters, never
string-built SQL.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass

from sqlalchemy import String, and_, cast, exists, func, not_, or_, true
from sqlalchemy.sql.elements import ColumnElement

from app.models import AlertEvent, Event

MAX_TOKENS = 64
MAX_DEPTH = 12
MAX_VALUE = 200


class HuntQueryError(ValueError):
    pass


def _escape_like(v: str) -> str:
    return v.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _pattern(value: str, substring: bool) -> tuple[str, bool]:
    """Returns (LIKE pattern, is_pattern). Exact match when there is no wildcard and substring is False."""
    if "*" in value:
        return "".join("%" if ch == "*" else _escape_like(ch) for ch in value), True
    if substring:
        return f"%{_escape_like(value)}%", True
    return value, False


def _match(col, value: str, *, substring: bool = False, ci: bool = True) -> ColumnElement[bool]:
    pat, is_pat = _pattern(value, substring)
    if is_pat:
        return col.ilike(pat, escape="\\") if ci else col.like(pat, escape="\\")
    return func.lower(col) == value.lower() if ci else col == value


def _json(*path: str):
    expr = Event.normalized
    for p in path:
        expr = expr[p]
    return expr.as_string()


def _details_text():
    return cast(Event.normalized["details"], String)


def _text(value: str) -> ColumnElement[bool]:
    pat, _ = _pattern(value, True)
    return or_(Event.resource_path.ilike(pat, escape="\\"), _details_text().ilike(pat, escape="\\"),
               Event.event_id == value)


def _bool(value: str) -> bool:
    v = value.lower()
    if v in ("true", "yes", "1"):
        return True
    if v in ("false", "no", "0"):
        return False
    raise HuntQueryError(f"expected true or false, got {value!r}")


def _has(value: str) -> ColumnElement[bool]:
    v = value.lower()
    if v == "alert":
        return exists().where(AlertEvent.event_id == Event.event_id)
    if v in ("secret", "fingerprint"):
        col = cast(Event.normalized["details"]["secret_fingerprints"], String)
        return and_(col.is_not(None), col != "[]", col != "null")
    raise HuntQueryError("has: supports 'alert' or 'secret'")


def _allowlisted(value: str) -> ColumnElement[bool]:
    col = cast(Event.normalized["enrichment"]["destination_allowlisted"], String)
    return col.in_(("1", "true")) if _bool(value) else col.in_(("0", "false"))


FIELDS: dict[str, Callable[[str], ColumnElement[bool]]] = {
    "id": lambda v: Event.event_id == v,
    "agent": lambda v: _match(Event.agent_id, v),
    "user": lambda v: _match(Event.user_id, v),
    "session": lambda v: _match(Event.session_id, v),
    "repo": lambda v: _match(Event.repository, v),
    "type": lambda v: _match(Event.event_type, v),
    "action": lambda v: _match(Event.action, v),
    "sensitivity": lambda v: _match(Event.sensitivity, v),
    "result": lambda v: _match(Event.result, v),
    "path": lambda v: _match(Event.resource_path, v, substring=True),
    "host": lambda v: _match(_json("enrichment", "destination_host"), v, substring=False),
    "allowlisted": _allowlisted,
    "source": lambda v: _match(_json("context", "instruction_source"), v),
    "command": lambda v: _match(_json("details", "command"), v, substring=True),
    "registry": lambda v: _match(_json("details", "registry"), v, substring=True),
    "package": lambda v: _match(_json("details", "package"), v),
    "fingerprint": lambda v: _details_text().ilike(f"%{_escape_like(v)}%", escape="\\"),
    "has": _has,
    "text": _text,
}
ALIASES = {"agent_id": "agent", "user_id": "user", "session_id": "session", "repository": "repo",
           "event_type": "type", "resource": "path", "resource_path": "path", "destination": "host",
           "instruction_source": "source", "fp": "fingerprint", "event_id": "id", "q": "text"}

TOKEN = re.compile(
    r'\s*(?:(?P<lp>\()|(?P<rp>\))|(?P<field>[A-Za-z_]+):(?:"(?P<fq>(?:[^"\\]|\\.)*)"|(?P<fv>[^\s()"]+))'
    r'|"(?P<q>(?:[^"\\]|\\.)*)"|(?P<word>[^\s()"]+))'
)


@dataclass
class Tok:
    kind: str  # lp rp term op
    field: str | None = None
    value: str | None = None


def tokenize(query: str) -> list[Tok]:
    pos, out = 0, []
    query = query.strip()
    while pos < len(query):
        m = TOKEN.match(query, pos)
        if not m or m.end() == pos:
            raise HuntQueryError(f"cannot parse near position {pos}: {query[pos:pos + 20]!r}")
        pos = m.end()
        if m["lp"]:
            out.append(Tok("lp"))
        elif m["rp"]:
            out.append(Tok("rp"))
        elif m["field"]:
            value = m["fq"] if m["fq"] is not None else m["fv"]
            out.append(Tok("term", m["field"].lower(), value.replace('\\"', '"')))
        elif m["q"] is not None:
            out.append(Tok("term", None, m["q"].replace('\\"', '"')))
        else:
            word = m["word"]
            if re.fullmatch(r"[A-Za-z_]+:", word):
                raise HuntQueryError(f"missing value after '{word}'")
            if word in ("AND", "OR", "NOT"):
                out.append(Tok("op", value=word))
            else:
                out.append(Tok("term", None, word))
        if len(out) > MAX_TOKENS:
            raise HuntQueryError(f"query is too long (max {MAX_TOKENS} terms)")
    return out


class _Parser:
    def __init__(self, toks: list[Tok]):
        self.toks, self.i = toks, 0

    def peek(self) -> Tok | None:
        return self.toks[self.i] if self.i < len(self.toks) else None

    def take(self) -> Tok:
        tok = self.toks[self.i]
        self.i += 1
        return tok

    def parse(self) -> ColumnElement[bool]:
        expr = self.or_(0)
        if self.peek() is not None:
            raise HuntQueryError("unexpected ')'" if self.peek().kind == "rp" else "unexpected token")
        return expr

    def or_(self, depth: int):
        parts = [self.and_(depth)]
        while (t := self.peek()) and t.kind == "op" and t.value == "OR":
            self.take()
            parts.append(self.and_(depth))
        return parts[0] if len(parts) == 1 else or_(*parts)

    def and_(self, depth: int):
        parts = [self.not_(depth)]
        while (t := self.peek()) and (t.kind in ("term", "lp") or (t.kind == "op" and t.value in ("AND", "NOT"))):
            if t.kind == "op" and t.value == "AND":
                self.take()
            parts.append(self.not_(depth))
        return parts[0] if len(parts) == 1 else and_(*parts)

    def not_(self, depth: int):
        t = self.peek()
        if t and t.kind == "op" and t.value == "NOT":
            self.take()
            return not_(self.not_(depth))
        return self.atom(depth)

    def atom(self, depth: int):
        t = self.peek()
        if t is None:
            raise HuntQueryError("query ends unexpectedly")
        if t.kind == "lp":
            if depth >= MAX_DEPTH:
                raise HuntQueryError("too many nested parentheses")
            self.take()
            inner = self.or_(depth + 1)
            if not (self.peek() and self.peek().kind == "rp"):
                raise HuntQueryError("missing ')'")
            self.take()
            return inner
        if t.kind != "term":
            raise HuntQueryError(f"unexpected {t.value or ')'}")
        self.take()
        return term(t.field, t.value or "")


def term(field: str | None, value: str) -> ColumnElement[bool]:
    if len(value) > MAX_VALUE:
        raise HuntQueryError(f"value is too long (max {MAX_VALUE} characters)")
    if not value:
        raise HuntQueryError("empty value")
    if field is None:
        return _text(value)
    name = ALIASES.get(field, field)
    if name not in FIELDS:
        raise HuntQueryError(f"unknown field '{field}'. Fields: {', '.join(sorted(FIELDS))}")
    return FIELDS[name](value)


def compile_query(query: str | None) -> ColumnElement[bool]:
    if not query or not query.strip():
        return true()
    toks = tokenize(query)
    if not toks:
        return true()
    return _Parser(toks).parse()


__all__ = ["HuntQueryError", "compile_query", "FIELDS"]
