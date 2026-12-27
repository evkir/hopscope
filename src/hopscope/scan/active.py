"""One harmless question to the live endpoint: does it answer a caller with no credential?

The request asks for a task under a random id. It starts no work and reaches no model. An agent
that checks callers answers 401/403; one that does not looks the id up and says "task not found".
"""

from __future__ import annotations

import uuid
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Literal
from urllib.parse import urlsplit, urlunsplit

import httpx

from hopscope.probe.fetch import TIMEOUT_S
from hopscope.reach.proxy import origin
from hopscope.targets import TargetRefused, check_target

TASK_NOT_FOUND = -32001
MAX_BODY = 64 << 10
Access = Literal["open", "enforced", "unclear", "not_checked"]


@dataclass(frozen=True, slots=True)
class AccessCheck:
    access: Access
    why: str


def jsonrpc_endpoint(doc: Mapping[str, Any]) -> tuple[str, bool] | None:
    """(url, is A2A 1.x) of the card's JSON-RPC interface."""
    for key in ("supportedInterfaces", "supported_interfaces"):
        for i in doc.get(key) or ():
            if isinstance(i, Mapping) and isinstance(i.get("url"), str):
                binding = i.get("protocolBinding") or i.get("protocol_binding") or "JSONRPC"
                version = str(i.get("protocolVersion") or i.get("protocol_version") or "1.0")
                if binding == "JSONRPC":
                    return i["url"], not version.startswith("0.")
    transport = doc.get("preferredTransport") or doc.get("preferred_transport") or "JSONRPC"
    if isinstance(doc.get("url"), str) and transport == "JSONRPC":
        return doc["url"], False
    return None


def check_access(doc: Mapping[str, Any], card_url: str, *, allow_remote: bool,
                 transport: httpx.BaseTransport | None = None) -> AccessCheck:
    found = jsonrpc_endpoint(doc)
    if found is None:
        return AccessCheck("not_checked", "no JSON-RPC interface in the card")
    url, v1 = found
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https"):
        return AccessCheck("not_checked", "interface is not an http(s) URL")
    if origin(url) != origin(card_url):  # the card chose this host, not the person scanning
        return AccessCheck("not_checked", f"interface is on another host ({origin(url)})")
    if parts.hostname in ("0.0.0.0", "::"):
        url = urlunsplit(parts._replace(netloc=urlsplit(card_url).netloc))
    try:
        check_target(url, allow_remote=allow_remote)
    except TargetRefused:
        return AccessCheck("not_checked", "interface host is not allowed")
    body = {"jsonrpc": "2.0", "id": "hopscope", "method": "GetTask" if v1 else "tasks/get",
            "params": {"id": str(uuid.uuid4())}}
    headers = {"A2A-Version": "1.0"} if v1 else {}
    try:
        with httpx.Client(transport=transport, timeout=TIMEOUT_S, follow_redirects=False, trust_env=False) as client:
            with client.stream("POST", url, json=body, headers=headers) as resp:
                raw = bytearray()
                for chunk in resp.iter_bytes():
                    raw += chunk
                    if len(raw) > MAX_BODY:
                        return AccessCheck("unclear", "the answer was too large")
                status = resp.status_code
        doc_out = httpx.Response(200, content=bytes(raw)).json() if raw else None
    except httpx.HTTPError as exc:
        return AccessCheck("unclear", f"no answer from the interface ({type(exc).__name__})")
    except ValueError:
        doc_out = None
    if status in (401, 403):
        return AccessCheck("enforced", f"HTTP {status} without a credential")
    error = doc_out.get("error") if isinstance(doc_out, dict) else None
    code = error.get("code") if isinstance(error, dict) else None
    if code == TASK_NOT_FOUND:
        return AccessCheck("open", f"{body['method']} without a credential was looked up and answered 'task not found'")
    return AccessCheck("unclear", f"HTTP {status}" + (f", JSON-RPC error {code}" if code is not None else ""))
