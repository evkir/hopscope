"""Read the card of each agent, ask its endpoint one harmless question, grade both.

Only loopback, ``.localhost`` and ``.test`` hosts are contacted unless ``allow_remote`` is set.
Redirects are not followed, the environment's proxy is ignored, bodies are capped, and the endpoint
is asked only if it is on the host the card came from.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

import httpx

from hopscope.probe.card import parse_card
from hopscope.probe.discover import WELL_KNOWN
from hopscope.probe.fetch import FetchError, fetch_json
from hopscope.scan.active import AccessCheck, check_access
from hopscope.scan.findings import AgentReading, Finding, assess, read_agent
from hopscope.targets import TargetRefused

_SECURITY = ("securitySchemes", "security_schemes", "security", "securityRequirements", "security_requirements")


@dataclass(frozen=True, slots=True)
class ScanError:
    url: str
    reason: str


@dataclass(frozen=True, slots=True)
class ScanResult:
    readings: tuple[AgentReading, ...]
    findings: tuple[Finding, ...]
    errors: tuple[ScanError, ...]


def _fetch(url: str, *, allow_remote: bool, transport: httpx.BaseTransport | None) -> tuple[Any, str]:
    if url.endswith(".json"):
        return fetch_json(url, allow_remote=allow_remote, transport=transport), url
    base = url.rstrip("/")
    root = f"{urlsplit(url).scheme}://{urlsplit(url).netloc}"
    tried = dict.fromkeys(b + p for b in (base, root) for p in WELL_KNOWN)
    for candidate in tried:
        try:
            return fetch_json(candidate, allow_remote=allow_remote, transport=transport), candidate
        except FetchError as exc:
            if exc.status != 404:
                raise
    raise FetchError(f"{url}: no AgentCard at {' or '.join(WELL_KNOWN)}", status=404)


def scan(targets: list[str], *, allow_remote: bool = False, active: bool = True,
         transport: httpx.BaseTransport | None = None) -> ScanResult:
    readings: list[AgentReading] = []
    errors: list[ScanError] = []
    for url in dict.fromkeys(targets):
        try:
            doc, card_url = _fetch(url, allow_remote=allow_remote, transport=transport)
            card = parse_card(doc)
        except TargetRefused as exc:
            errors.append(ScanError(url, f"refused: {exc}"))
            continue
        except (FetchError, ValueError, httpx.HTTPError, OSError) as exc:
            errors.append(ScanError(url, str(exc) or type(exc).__name__))
            continue
        assert isinstance(doc, Mapping)
        access = (check_access(doc, card_url, allow_remote=allow_remote, transport=transport) if active
                  else AccessCheck("not_checked", "endpoint check is off"))
        readings.append(read_agent(card, card_url, any(doc.get(k) for k in _SECURITY), access))
    findings = sorted((f for r in readings for f in assess(r)), key=lambda f: (-int(f.severity), f.rule, f.agent))
    return ScanResult(tuple(readings), tuple(findings), tuple(errors))
