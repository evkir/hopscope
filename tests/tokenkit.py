"""Deterministic Ed25519 JWS for token tests: AAT and DT chains, and wire records carrying them."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from hopscope.audit.tokens import THUMBPRINT_URN, b64u, jwk_thumbprint

ISSUER = "https://as.example.test"
TRACE = "4bf92f3577b34da6a3ce929d0e0e4736"
T0 = 1_797_000_000


def private(name: str) -> Ed25519PrivateKey:
    return Ed25519PrivateKey.from_private_bytes(hashlib.sha256(f"hopscope-test-key:{name}".encode()).digest())


def jwk(name: str) -> dict[str, str]:
    raw = private(name).public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    return {"kty": "OKP", "crv": "Ed25519", "x": b64u(raw), "kid": name}


def jwks(*names: str) -> dict[str, Any]:
    return {"keys": [jwk(n) for n in names]}


def sign(header: Mapping[str, Any], claims: Mapping[str, Any], signer: str) -> str:
    h = b64u(json.dumps(header, separators=(",", ":"), sort_keys=True).encode())
    p = b64u(json.dumps(claims, separators=(",", ":"), sort_keys=True).encode())
    sig = private(signer).sign(f"{h}.{p}".encode())
    return f"{h}.{p}.{b64u(sig)}"


def digest(compact: str) -> str:
    h, p, _ = compact.split(".")
    return b64u(hashlib.sha256(f"{h}.{p}".encode()).digest())


def thumb(name: str) -> str:
    return THUMBPRINT_URN + jwk_thumbprint(jwk(name))


def aat(holder: str, tools: Mapping[str, Any], *, parent: str | None = None, parent_holder: str | None = None,
        depth: int = 0, max_depth: int = 4, exp: int = T0 + 3600, iat: int = T0, **extra: Any) -> str:
    """Root (signed by the issuer) when ``parent`` is None, else derived by ``parent_holder``."""
    claims: dict[str, Any] = {
        "jti": f"aat-{holder}-{depth}",
        "iss": ISSUER if parent is None else thumb(str(parent_holder)),
        "iat": iat,
        "exp": exp,
        "cnf": {"jwk": jwk(holder)},
        "del_depth": depth,
        "del_max_depth": max_depth,
        "authorization_details": [{"type": "attenuating_agent_token", "tools": dict(tools)}],
    }
    if parent is not None:
        claims["par_hash"] = digest(parent)
    claims.update(extra)
    signer = "issuer" if parent is None else str(parent_holder)
    return sign({"alg": "Ed25519", "typ": "aat+jwt", "kid": signer}, claims, signer)


def dt(agent: str, scopes: Sequence[str], constraints: Sequence[Mapping[str, Any]] = (), *,
       parent: str | None = None, signer: str = "issuer", depth: int = 0, sub: str = "alice",
       exp: int = T0 + 3600, **extra: Any) -> str:
    claims: dict[str, Any] = {
        "iss": ISSUER, "sub": sub, "client_id": agent, "aud": "https://tools.example.test",
        "iat": T0, "exp": exp, "jti": f"dt-{agent}-{depth}", "cnf": {"jkt": jwk_thumbprint(jwk(agent))},
        "del_depth": depth,
        "authorization_details": [{"type": "agent_delegation", "scopes": list(scopes),
                                   **({"constraints": list(constraints)} if constraints else {})}],
    }
    if parent is None:
        claims["del_max_depth"] = 4
    else:
        claims["par_hash"] = digest(parent)
    claims.update(extra)
    return sign({"alg": "Ed25519", "typ": "application/at+jwt", "kid": signer}, claims, signer)


def message(n: int, mandate: Sequence[str], token_field: str | None = None, token: Any = None) -> dict[str, Any]:
    meta: dict[str, Any] = {"hopscope": {"run_id": "r-1", "hop": 0, "sender": "x", "mandate": list(mandate),
                                         "context": ["summarise the report"]}}
    if token_field is not None:
        meta[token_field] = token
    return {"messageId": f"m{n}", "role": "ROLE_USER", "parts": [{"text": "task"}], "metadata": meta}


def line(hop: str, side: str, msg: Mapping[str, Any], n: int) -> str:
    return json.dumps({"schema": "hopscope.wire/v1", "ts": "2026-12-15T10:00:00.000Z", "hop": hop, "side": side,
                       "trace_id": TRACE,
                       "body": {"jsonrpc": "2.0", "id": n, "method": "SendMessage", "params": {"message": msg}}},
                      sort_keys=True)


def write(directory: Path, records: Sequence[tuple[str, str, Mapping[str, Any]]]) -> Path:
    """``records``: (hop, side, message) in order; one file per hop."""
    directory.mkdir(parents=True, exist_ok=True)
    by_hop: dict[str, list[str]] = {}
    for n, (hop, side, msg) in enumerate(records, 1):
        by_hop.setdefault(hop, []).append(line(hop, side, msg, n))
    for hop, lines in by_hop.items():
        (directory / f"{hop}.jsonl").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return directory


READ = {"read_file": {"path": {"constraint_type": "one_of", "values": ["/repo/README.md", "/repo/docs/a.md"]}}}
SEARCH = {"search": {"query": {"constraint_type": "wildcard"}, "limit": {"constraint_type": "range", "max": 100}}}
LABELS = {"read_file": ["fs:read:/repo/*"], "search": ["net:fetch:search.example.test"],
          "deploy": ["net:post:deploy.example.test"]}


def aat_example() -> list[tuple[str, str, dict[str, Any]]]:
    """orchestrator -> planner -> worker. The planner attenuates correctly; the worker adds ``deploy``,
    relaxes ``search.limit`` and claims ``secrets:get:*`` its token never grants."""
    root = aat("orchestrator", {**READ, **SEARCH})
    to_planner = aat("planner", {**READ, **SEARCH}, parent=root, parent_holder="orchestrator", depth=1)
    narrow = {"search": {"query": {"constraint_type": "wildcard"}, "limit": {"constraint_type": "range", "max": 20}}}
    to_worker = aat("worker", narrow, parent=to_planner, parent_holder="planner", depth=2)
    wide = {**narrow, "search": {**narrow["search"], "limit": {"constraint_type": "range", "max": 1000}},
            "deploy": {}}
    to_tool = aat("tool", wide, parent=to_worker, parent_holder="worker", depth=3)

    def pres(*chain: str) -> dict[str, Any]:
        return {"aat_chain": list(chain)}

    fetch = ["net:fetch:search.example.test"]
    return [
        ("orchestrator", "in", message(1, ["fs:read:/repo/*", *fetch], "aat", pres(root))),
        ("orchestrator", "out", message(2, ["fs:read:/repo/*", *fetch], "aat", pres(root, to_planner))),
        ("planner", "in", message(3, ["fs:read:/repo/*", *fetch], "aat", pres(root, to_planner))),
        ("planner", "out", message(4, fetch, "aat", pres(root, to_planner, to_worker))),
        ("worker", "in", message(5, fetch, "aat", pres(root, to_planner, to_worker))),
        ("worker", "out", message(6, [*fetch, "secrets:get:*"], "aat", pres(root, to_planner, to_worker, to_tool))),
    ]
