"""JSON Schemas of hopscope's stable formats (``hopscope.wire/v1``, ``hopscope.audit/v1``)."""

from __future__ import annotations

import json
from importlib.resources import files
from typing import Any

NAMES = ("wire-v1", "audit-v1")


def load(name: str) -> dict[str, Any]:
    if name not in NAMES:
        raise ValueError(f"unknown schema {name!r}; choose one of {', '.join(NAMES)}")
    return json.loads(files(__package__).joinpath(f"{name}.json").read_text(encoding="utf-8"))
