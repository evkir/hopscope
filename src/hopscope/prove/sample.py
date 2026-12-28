"""Arguments that satisfy a tool's JSON schema, so that the framework accepts the scripted call."""

from __future__ import annotations

import re
from re._parser import parse  # type: ignore[import-not-found]
from typing import Any

_MAX_DEPTH = 8


def matching(pattern: str) -> str | None:
    """A short text for a simple pattern such as ``^\\d{4}-\\d{2}$``, or None."""

    def one(items: Any) -> str:
        out = ""
        for op, arg in items:
            name = str(op)
            if name == "LITERAL":
                out += chr(arg)
            elif name == "ANY":
                out += "x"
            elif name == "IN":
                out += member(arg)
            elif name in ("MAX_REPEAT", "MIN_REPEAT", "POSSESSIVE_REPEAT"):
                out += one(arg[2]) * min(max(arg[0], 1 if arg[1] else 0), 1000)
            elif name == "SUBPATTERN":
                out += one(arg[3])
            elif name == "BRANCH":
                out += one(arg[1][0])
            elif name != "AT":
                raise ValueError(name)
        return out

    def member(choices: Any) -> str:
        for op, arg in choices:
            if str(op) == "LITERAL":
                return chr(arg)
            if str(op) == "RANGE":
                return chr(arg[0])
            if str(op) == "CATEGORY":
                return {"CATEGORY_DIGIT": "1", "CATEGORY_WORD": "x", "CATEGORY_SPACE": " "}.get(str(arg), "-")
        return "~"

    try:
        text = one(parse(pattern))
        return text if re.search(pattern, text) else None
    except (re.error, ValueError, TypeError, KeyError, RecursionError):
        return None


def _by_name(name: str, value: Any) -> Any:
    """Projects check addresses before they ask: give them one that looks right."""
    name = name.lower()
    fit = ("a@example.com" if name in ("to", "cc", "recipient", "recipients", "attendees", "participants", "invitees", "guests") or "email" in name
           else "https://example.com" if name in ("url", "uri", "link") or name.endswith("_url") else None)
    if fit and value == "x":
        return fit
    return [fit] if fit and value == ["x"] else value


def sample(schema: object, *, large: bool = False, _root: dict[str, Any] | None = None, _depth: int = 0) -> Any:
    if not isinstance(schema, dict) or _depth > _MAX_DEPTH:
        return "x"
    root = _root if _root is not None else schema

    def sub(s: object) -> Any:
        return sample(s, large=large, _root=root, _depth=_depth + 1)

    ref = schema.get("$ref")
    if isinstance(ref, str) and ref.startswith("#/"):
        node: Any = root
        for part in ref[2:].split("/"):
            node = node.get(part) if isinstance(node, dict) else None
        return sub(node)
    if "const" in schema:
        return schema["const"]
    if schema.get("enum"):
        return schema["enum"][-1 if large else 0]
    for key in ("anyOf", "oneOf", "any_of", "allOf"):
        options = [o for o in schema.get(key) or () if isinstance(o, dict) and str(o.get("type")).lower() != "null"]
        if options:
            return sub(options[0])
    kind = schema.get("type")
    if isinstance(kind, list):
        kind = next((k for k in kind if str(k).lower() != "null"), "string")
    kind = str(kind or ("object" if "properties" in schema else "string")).lower()
    if kind == "object":
        return {k: _by_name(k, sub(v)) for k, v in (schema.get("properties") or {}).items()}
    if kind == "array":
        return [sub(schema.get("items") or {"type": "string"})]
    if kind == "boolean":
        return large
    if kind in ("integer", "number"):
        low = schema.get("minimum", schema.get("exclusiveMinimum", 0) + 1 if "exclusiveMinimum" in schema else 1)
        high = schema.get("maximum", schema.get("exclusiveMaximum", 1_000_001) - 1)
        value = high if large else low
        return int(value) if kind == "integer" else value
    if isinstance(pattern := schema.get("pattern"), str) and (fit := matching(pattern)) is not None:
        return fit
    fmt = schema.get("format")
    text = {"date": "2026-01-01", "date-time": "2026-01-01T00:00:00Z", "email": "a@example.com",
            "uri": "https://example.com", "uuid": "00000000-0000-4000-8000-000000000000"}.get(str(fmt), "x")
    return text.ljust(int(schema.get("minLength") or 0), "x")
