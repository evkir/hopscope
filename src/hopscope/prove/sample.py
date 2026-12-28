"""Arguments that satisfy a tool's JSON schema, so that the framework accepts the scripted call."""

from __future__ import annotations

from typing import Any

_MAX_DEPTH = 8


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
        return {k: sub(v) for k, v in (schema.get("properties") or {}).items()}
    if kind == "array":
        return [sub(schema.get("items") or {"type": "string"})]
    if kind == "boolean":
        return large
    if kind in ("integer", "number"):
        low = schema.get("minimum", schema.get("exclusiveMinimum", 0) + 1 if "exclusiveMinimum" in schema else 1)
        high = schema.get("maximum", schema.get("exclusiveMaximum", 1_000_001) - 1)
        value = high if large else low
        return int(value) if kind == "integer" else value
    fmt = schema.get("format")
    text = {"date": "2026-01-01", "date-time": "2026-01-01T00:00:00Z", "email": "a@example.com",
            "uri": "https://example.com", "uuid": "00000000-0000-4000-8000-000000000000"}.get(str(fmt), "x")
    return text.ljust(int(schema.get("minLength") or 0), "x")
