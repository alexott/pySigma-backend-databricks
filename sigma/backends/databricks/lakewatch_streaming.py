"""Lakewatch streaming rules: the predicate allowlist check and small rendering helpers.

A streaming rule checks each new row of one table with a stateless row predicate. The server
accepts only a small set of operators and functions (docs "Streaming detection rules", checked on
lw-field 2026-11-26). ``check_predicate`` is the one place that knows that allowlist; it fails
closed, so anything it can't classify is rejected.
"""

import re
from typing import List, Mapping, Optional, Tuple

from sigma.backends.databricks.lakewatch_correlation import sql_string_literal

MAX_PREDICATE_CHARS = 32768

# Functions a streaming predicate may call (lower case).
STREAMING_FUNCTIONS = frozenset({
    "coalesce", "upper", "lower", "concat", "typeof", "endswith", "try_variant_get", "cast", "try_cast",
})
# Keywords that may be followed by "(" without being a function call.
_KEYWORDS = frozenset({
    "in", "and", "or", "not", "when", "then", "else", "is", "like", "ilike", "rlike", "as", "decimal",
    "case", "end", "null", "true", "false",
})
_CASTS = frozenset({"cast", "try_cast"})

_STRING = re.compile(r"'(?:[^'\\]|\\.)*'|\"(?:[^\"\\]|\\.)*\"")
_BACKTICK = re.compile(r"`[^`]*`")
_CALL = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*\(")
_PLACEHOLDER = re.compile(r"\{([^{}]*)\}")

# Checked before the function calls (LIKE ANY (...) would otherwise read as a call of any()).
_OPERATORS: Tuple[Tuple[str, str], ...] = (
    (r"\bBETWEEN\b", "BETWEEN is not supported in a streaming predicate"),
    (r"\b(?:I|R)?LIKE\s+(?:ANY|ALL|SOME)\b", "LIKE ANY/ALL/SOME is not supported in a streaming predicate"),
    (r"\|\|", "|| is not supported in a streaming predicate (use concat)"),
)
# Checked after the function calls (a lambda's -> belongs to a rejected function).
_UNSUPPORTED: Tuple[Tuple[str, str], ...] = (
    (r"[\w)\]]\s*\[", "array subscripts are not supported in a streaming predicate"),
    (r"::", "the :: cast is not supported in a streaming predicate (use CAST)"),
    (r"[-+*/%]", "arithmetic and unary minus are not supported in a streaming predicate"),
)


def _blank(expr: str) -> str:
    """Replace string literals by ``''`` and backtick identifiers by ``x``."""
    return _BACKTICK.sub("x", _STRING.sub("''", expr))


def _matching_paren(code: str, start: int) -> int:
    """Index of the parenthesis closing the one at ``start``, or -1."""
    depth = 0
    for i in range(start, len(code)):
        if code[i] == "(":
            depth += 1
        elif code[i] == ")":
            depth -= 1
            if depth == 0:
                return i
    return -1


def _non_predicate_root(code: str) -> bool:
    """Return True when the whole predicate is one column, literal or function call (NON_PREDICATE_ROOT)."""
    expr = code.strip()
    while expr.startswith("(") and _matching_paren(expr, 0) == len(expr) - 1:
        expr = expr[1:-1].strip()
    if re.fullmatch(r"[A-Za-z_][\w.:]*|''|\d+", expr):
        return True
    match = re.match(r"([A-Za-z_]\w*)\s*\(", expr)
    if match is None or match.group(1).lower() in _KEYWORDS:
        return False
    return _matching_paren(expr, match.end() - 1) == len(expr) - 1


def _path_outside_cast(code: str) -> bool:
    """Return True when a ``col:path`` VARIANT extraction appears outside CAST/TRY_CAST."""
    frames: List[bool] = []  # per open parenthesis: inside a cast?
    for i, ch in enumerate(code):
        if ch == "(":
            name = re.search(r"([A-Za-z_]\w*)\s*$", code[:i])
            frames.append(name is not None and name.group(1).lower() in _CASTS)
        elif ch == ")":
            if frames:
                frames.pop()
        elif ch == ":" and i > 0 and re.match(r"\w", code[i - 1]) and not any(frames):
            return True
    return False


def check_predicate(expr: str) -> Optional[str]:
    """Return ``None`` when ``expr`` fits the streaming predicate allowlist, else a one-line reason."""
    if not expr or not expr.strip():
        return "the streaming predicate is empty"
    if len(expr) > MAX_PREDICATE_CHARS:
        return (f"the predicate is {len(expr)} characters, over the streaming limit of "
                f"{MAX_PREDICATE_CHARS} characters")
    code = _blank(expr)
    if re.search(r"\bSELECT\b|\bFROM\b|\|>", code, re.I):
        return "a streaming predicate can't contain SELECT, FROM or a subquery"
    for pattern, reason in _OPERATORS:
        if re.search(pattern, code, re.I):
            return reason
    for name in _CALL.findall(code):
        lowered = name.lower()
        if lowered not in STREAMING_FUNCTIONS and lowered not in _KEYWORDS:
            return f"{lowered}() is not allowed in a streaming predicate"
    for pattern, reason in _UNSUPPORTED:
        if re.search(pattern, code, re.I):
            return reason
    if _path_outside_cast(code):
        return "a VARIANT path (col:path) must be inside CAST or TRY_CAST in a streaming predicate"
    if _non_predicate_root(code):
        return ("a streaming predicate must be a comparison or test, not a bare column, literal or "
                "function (NON_PREDICATE_ROOT)")
    return None


def like_literal(text: str, prefix: bool, suffix: bool) -> str:
    """Quote ``text`` as a LIKE pattern literal: the backslash, ``%`` and ``_`` escaped, ``%`` added as asked."""
    escaped = text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    return sql_string_literal(("%" if prefix else "") + escaped + ("%" if suffix else ""))


def qualify_table(table: str, catalog: str, schema: str) -> str:
    """Return ``table`` as ``catalog.schema.table``, filling the missing leading parts."""
    parts = table.split(".")
    if len(parts) == 1:
        return f"{catalog}.{schema}.{table}"
    if len(parts) == 2:
        return f"{catalog}.{table}"
    return table


def inline_placeholders(template: str, exprs: Mapping[str, str]) -> str:
    """Replace each ``{name}`` whose name (case-insensitive) is in ``exprs`` by ``{expression}``."""
    lowered = {k.lower(): v for k, v in exprs.items()}

    def replace(match: "re.Match[str]") -> str:
        name = match.group(1).strip().lower()
        return "{" + lowered[name] + "}" if name in lowered else match.group(0)

    return _PLACEHOLDER.sub(replace, template)


class StreamingMismatchError(Exception):
    """The current rule doesn't fit a streaming rule; ``auto`` converts it again as a batch rule."""

    def __init__(self, reason: str) -> None:
        """Keep ``reason`` apart from the message (pySigma appends rule context to ``args[0]``)."""
        super().__init__(reason)
        self.reason = reason
