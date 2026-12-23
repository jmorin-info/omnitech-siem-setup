"""Offline evaluator for the `when` clause of versioned pipeline rules (objets-graylog/regles/*.rule).

It reads the real rule text, so a test exercises the condition that is shipped, not a copy of it. Only the
subset of the rule language used by the allowlist rules is implemented; anything else raises, so an
unsupported construct can never silently evaluate to "no match".

    rule = load_rule("objets-graylog/regles/omni-fp-26-example.rule")
    rule.matches({"alert_tag": "powershell_suspect", ...}, lookups={"omni-fp-example-hosts": {"ws-01": "x"}})
    rule.actions   -> list of the statements of the `then` clause (text)

Semantics copied from the pipeline engine: string comparison is exact, `contains` / `starts_with` /
`ends_with` take an optional case-insensitive flag, `to_string` of a missing field is the empty string,
`regex(...).matches` is a Java `find()` (so rules anchor their patterns explicitly).
"""
from __future__ import annotations

import re
from pathlib import Path

_TOKEN = re.compile(r'''\s*(?:
    (?P<str>"(?:\\.|[^"\\])*")
  | (?P<field>\$message\.[A-Za-z0-9_@\-]+)
  | (?P<num>-?\d+)
  | (?P<op>==|!=|\(|\)|,|\.)
  | (?P<name>[A-Za-z_][A-Za-z0-9_]*)
)''', re.X)


def _unescape(raw: str) -> str:
    body, out, i = raw[1:-1], [], 0
    while i < len(body):
        if body[i] == "\\" and i + 1 < len(body):
            out.append({"n": "\n", "t": "\t"}.get(body[i + 1], body[i + 1]))
            i += 2
        else:
            out.append(body[i])
            i += 1
    return "".join(out)


def _strip_comments(text: str) -> str:
    out = []
    for line in text.splitlines():
        in_str, esc, cut = False, False, len(line)
        for i, ch in enumerate(line):
            if esc:
                esc = False
            elif ch == "\\" and in_str:
                esc = True
            elif ch == '"':
                in_str = not in_str
            elif ch == "/" and not in_str and line[i:i + 2] == "//":
                cut = i
                break
        out.append(line[:cut])
    return "\n".join(out)


def _tokens(text: str):
    pos, res = 0, []
    text = text.strip()
    while pos < len(text):
        m = _TOKEN.match(text, pos)
        if not m or m.end() == pos:
            raise ValueError("unsupported rule syntax near: " + text[pos:pos + 40])
        pos = m.end()
        kind = m.lastgroup
        res.append((kind, m.group(kind)))
    return res


class _Parser:
    def __init__(self, toks):
        self.t, self.i = toks, 0

    def peek(self):
        return self.t[self.i] if self.i < len(self.t) else (None, None)

    def take(self, want=None):
        tok = self.peek()
        if want is not None and tok[1] != want:
            raise ValueError("expected %r, got %r" % (want, tok))
        self.i += 1
        return tok

    def parse(self):
        node = self.or_()
        if self.i != len(self.t):
            raise ValueError("trailing tokens: %r" % (self.t[self.i:self.i + 3],))
        return node

    def or_(self):
        node = self.and_()
        while self.peek() == ("name", "OR"):
            self.take()
            node = ("or", node, self.and_())
        return node

    def and_(self):
        node = self.not_()
        while self.peek() == ("name", "AND"):
            self.take()
            node = ("and", node, self.not_())
        return node

    def not_(self):
        if self.peek() == ("name", "NOT"):
            self.take()
            return ("not", self.not_())
        return self.cmp_()

    def cmp_(self):
        left = self.atom()
        if self.peek()[1] in ("==", "!="):
            op = self.take()[1]
            return ("cmp", op, left, self.atom())
        return left

    def atom(self):
        kind, val = self.take()
        if kind == "str":
            node = ("lit", _unescape(val))
        elif kind == "num":
            node = ("lit", int(val))
        elif kind == "field":
            node = ("field", val[len("$message."):])
        elif kind == "op" and val == "(":
            node = self.or_()
            self.take(")")
        elif kind == "name" and val in ("true", "false"):
            node = ("lit", val == "true")
        elif kind == "name":
            self.take("(")
            args = []
            if self.peek()[1] != ")":
                args.append(self.or_())
                while self.peek()[1] == ",":
                    self.take()
                    args.append(self.or_())
            self.take(")")
            node = ("call", val, args)
        else:
            raise ValueError("unexpected token %r" % ((kind, val),))
        while self.peek()[1] == ".":
            self.take()
            node = ("attr", node, self.take()[1])
        return node


def _s(v) -> str:
    return "" if v is None else str(v)


def _ev(node, msg, lookups):
    kind = node[0]
    if kind == "lit":
        return node[1]
    if kind == "field":
        return msg.get(node[1])
    if kind == "and":
        return bool(_ev(node[1], msg, lookups)) and bool(_ev(node[2], msg, lookups))
    if kind == "or":
        return bool(_ev(node[1], msg, lookups)) or bool(_ev(node[2], msg, lookups))
    if kind == "not":
        return not bool(_ev(node[1], msg, lookups))
    if kind == "cmp":
        a, b = _ev(node[2], msg, lookups), _ev(node[3], msg, lookups)
        return (a == b) if node[1] == "==" else (a != b)
    if kind == "attr":
        if node[2] != "matches":
            raise ValueError("unsupported attribute " + node[2])
        return _ev(node[1], msg, lookups)["matches"]
    name, args = node[1], [_ev(a, msg, lookups) for a in node[2]]
    if name == "to_string":
        return _s(args[0]) if args[0] is not None else (_s(args[1]) if len(args) > 1 else "")
    if name == "lowercase":
        return _s(args[0]).lower()
    if name in ("contains", "starts_with", "ends_with"):
        a, b = _s(args[0]), _s(args[1])
        if len(args) > 2 and args[2]:
            a, b = a.lower(), b.lower()
        return {"contains": b in a, "starts_with": a.startswith(b), "ends_with": a.endswith(b)}[name]
    if name == "regex":
        return {"matches": re.search(_s(args[0]), _s(args[1])) is not None}
    if name == "has_field":
        return _s(args[0]) in msg and msg[_s(args[0])] is not None
    if name == "is_not_null":
        return args[0] is not None
    if name == "lookup_value":
        return lookups.get(_s(args[0]), {}).get(_s(args[1]))
    if name == "to_long":
        try:
            return int(args[0])
        except (TypeError, ValueError):
            return args[1] if len(args) > 1 else 0
    raise ValueError("unsupported function " + name)


class Rule:
    def __init__(self, text: str):
        body = _strip_comments(text)
        m = re.search(r'(?s)^\s*rule\s+"([^"]+)"\s*when\b(.*?)\bthen\b(.*?)\bend\b\s*$', body)
        if not m:
            raise ValueError("not a rule file")
        self.name = m.group(1)
        self.condition = _Parser(_tokens(m.group(2))).parse()
        self.actions = [a.strip() for a in m.group(3).split(";") if a.strip()]

    def matches(self, message: dict, lookups: dict | None = None) -> bool:
        return bool(_ev(self.condition, message, lookups or {}))


def load_rule(path) -> Rule:
    p = Path(path)
    if not p.is_absolute():
        p = Path(__file__).resolve().parents[1] / p
    return Rule(p.read_text(encoding="utf-8"))

def load_script_rule(script, title) -> Rule:
    """Rule defined by an `ensure_rule "<title>" <<'EOF' ... EOF` block of a provisioning script."""
    p = Path(script)
    if not p.is_absolute():
        p = Path(__file__).resolve().parents[1] / p
    text = p.read_text(encoding="utf-8")
    start = text.index('ensure_rule "%s" <<\'EOF\'\n' % title) + len('ensure_rule "%s" <<\'EOF\'\n' % title)
    return Rule(text[start:text.index("\nEOF\n", start)])

