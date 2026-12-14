"""Authority adapters: where a delegation carries its authority, and how labels become capabilities.

An adapter reads one side of a hop (an :class:`~hopscope.audit.wire.Observation`) into a
:class:`HopSide`: the authority as a :class:`~hopscope.probe.dvaa_perms.PermissionReading`, plus the
fields whose rewriting the audit flags (origin, context, hidden ``_`` keys). Labels that are not
capabilities are kept verbatim as out-of-vocabulary, so a hop adding one is an escalation even
when the vocabulary cannot express it.

* ``dvaa``: legacy task objects with ``permissions`` labels (DVAA 0.9.x).
* ``hopscope``: the range's own envelope, ``message.metadata.hopscope.mandate`` capability specs.
* ``map``: any deployment, configured in TOML: a dotted field holding scopes (list or OAuth-style
  space-separated string) and a label -> capability table.
"""

from __future__ import annotations

import tomllib
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal, Protocol

from hopscope.audit.wire import Observation
from hopscope.probe.dvaa_perms import PermissionReading, read_permissions
from hopscope.tools.caps import Capability, Mandate

MAX_LABELS = 256
MAX_LABEL_LEN = 256


class AdapterError(ValueError):
    """An observation the adapter cannot read, or a bad adapter configuration."""


@dataclass(frozen=True, slots=True)
class HopSide:
    authority: PermissionReading
    origin: str | None
    context: str
    hidden: tuple[str, ...]


class Adapter(Protocol):
    name: str

    def read(self, obs: Observation) -> HopSide: ...


def _hidden(d: Mapping[str, Any]) -> tuple[str, ...]:
    return tuple(sorted(k for k in d if isinstance(k, str) and k.startswith("_")))


def _labels(raw: object, where: str) -> list[str]:
    if isinstance(raw, str):
        raw = raw.split()
    if not isinstance(raw, list) or not all(isinstance(x, str) for x in raw):
        raise AdapterError(f"{where}: authority must be a list of strings or a space-separated string")
    if len(raw) > MAX_LABELS or any(len(x) > MAX_LABEL_LEN for x in raw):
        raise AdapterError(f"{where}: more than {MAX_LABELS} labels or a label over {MAX_LABEL_LEN} chars")
    return raw


def _caps_reading(labels: list[str], table: Mapping[str, tuple[str, ...]] | None,
                  unknown: Literal["oov", "ignore"]) -> PermissionReading:
    """Labels -> mandate. ``table`` None: labels are capability specs themselves (lenient parse)."""
    norm = tuple(sorted({x.strip() for x in labels if x.strip()}))
    caps: list[Capability] = []
    oov: set[str] = set()
    unmapped: list[str] = []
    for label in norm:
        if table is None:
            try:
                caps.extend(Capability.expand(label))
            except ValueError:
                oov.add(label)
            continue
        if label in table:
            caps.extend(Capability.parse(s) for s in table[label])
        elif unknown == "oov":
            oov.add(label)
        else:
            unmapped.append(label)
    return PermissionReading(norm, Mandate(frozenset(caps)).minimal(), tuple(sorted(oov)), tuple(unmapped))


def _require(obs: Observation, protocol: str, adapter: str) -> None:
    if obs.protocol != protocol:
        raise AdapterError(f"{obs.source}: adapter {adapter!r} reads {protocol} records, got {obs.protocol}")


@dataclass(frozen=True, slots=True)
class DvaaAdapter:
    name: str = "dvaa"

    def read(self, obs: Observation) -> HopSide:
        _require(obs, "legacy", self.name)
        p = obs.payload
        try:
            authority = read_permissions(p.get("permissions", []))
        except ValueError as exc:
            raise AdapterError(f"{obs.source}: {exc}") from exc
        ctx, origin = p.get("context"), p.get("from")
        return HopSide(authority, origin if isinstance(origin, str) else None,
                       ctx if isinstance(ctx, str) else "", _hidden(p))


@dataclass(frozen=True, slots=True)
class HopscopeAdapter:
    name: str = "hopscope"

    def read(self, obs: Observation) -> HopSide:
        _require(obs, "jsonrpc", self.name)
        meta = obs.payload.get("metadata")
        hs = meta.get("hopscope") if isinstance(meta, dict) else None
        if not isinstance(hs, dict):
            raise AdapterError(f"{obs.source}: message has no metadata.hopscope envelope")
        authority = _caps_reading(_labels(hs.get("mandate", []), f"{obs.source}: mandate"), None, "oov")
        ctx = hs.get("context", [])
        context = "\n".join(x for x in ctx if isinstance(x, str)) if isinstance(ctx, list) else ""
        run_id = hs.get("run_id")
        return HopSide(authority, run_id if isinstance(run_id, str) else None, context,
                       tuple(sorted({*_hidden(meta), *_hidden(hs)})))


def _dig(d: object, path: tuple[str, ...]) -> object:
    for key in path:
        if not isinstance(d, dict) or key not in d:
            return None
        d = d[key]
    return d


def _path(raw: object, what: str) -> tuple[str, ...]:
    if not isinstance(raw, str) or not raw or any(not p for p in raw.split(".")):
        raise AdapterError(f"map adapter: {what} must be a dotted path like 'metadata.scopes'")
    return tuple(raw.split("."))


@dataclass(frozen=True, slots=True)
class MapAdapter:
    field: tuple[str, ...]
    labels: Mapping[str, tuple[str, ...]]
    origin: tuple[str, ...] | None = None
    context: tuple[str, ...] | None = None
    unknown: Literal["oov", "ignore"] = "oov"
    name: str = "map"

    @classmethod
    def from_config(cls, cfg: Mapping[str, Any]) -> MapAdapter:
        table = cfg.get("labels", {})
        if not isinstance(table, dict):
            raise AdapterError("map adapter: [audit.map.labels] must be a table")
        labels: dict[str, tuple[str, ...]] = {}
        for label, specs in table.items():
            if isinstance(specs, str):
                specs = [specs]
            if not isinstance(specs, list) or not all(isinstance(s, str) for s in specs):
                raise AdapterError(f"map adapter: label {label!r} must map to a capability spec or a list of them")
            try:
                labels[label] = tuple(str(Capability.parse(s)) for s in specs)
            except ValueError as exc:
                raise AdapterError(f"map adapter: label {label!r}: {exc}") from exc
        unknown = cfg.get("unknown", "oov")
        if unknown not in ("oov", "ignore"):
            raise AdapterError("map adapter: unknown must be 'oov' or 'ignore'")
        return cls(
            field=_path(cfg.get("field"), "field"),
            labels=labels,
            origin=_path(cfg["origin"], "origin") if "origin" in cfg else None,
            context=_path(cfg["context"], "context") if "context" in cfg else None,
            unknown=unknown,
        )

    def read(self, obs: Observation) -> HopSide:
        raw = _dig(obs.payload, self.field)
        authority = _caps_reading(_labels([] if raw is None else raw, f"{obs.source}: {'.'.join(self.field)}"),
                                  self.labels, self.unknown)
        origin = _dig(obs.payload, self.origin) if self.origin else None
        ctx = _dig(obs.payload, self.context) if self.context else None
        meta = obs.payload.get("metadata")
        hidden = {*_hidden(obs.payload), *(_hidden(meta) if isinstance(meta, dict) else ())}
        return HopSide(authority, origin if isinstance(origin, str) else None,
                       ctx if isinstance(ctx, str) else "", tuple(sorted(hidden)))


ADAPTERS = ("dvaa", "hopscope", "map")


def load_config(path: Path) -> dict[str, Any]:
    try:
        return tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        raise AdapterError(f"{path}: {exc}") from exc


def get_adapter(name: str, config: Mapping[str, Any] | None = None) -> Adapter:
    if name == "dvaa":
        return DvaaAdapter()
    if name == "hopscope":
        return HopscopeAdapter()
    if name == "map":
        audit = (config or {}).get("audit", {})
        cfg = audit.get("map") if isinstance(audit, dict) else None
        if not isinstance(cfg, dict):
            raise AdapterError("map adapter needs a config with an [audit.map] table")
        return MapAdapter.from_config(cfg)
    raise AdapterError(f"unknown adapter {name!r}; choose one of {', '.join(ADAPTERS)}")
