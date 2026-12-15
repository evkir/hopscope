"""Signed delegation tokens next to the claim: what each hop was actually able to hand on.

Where a system carries authority in a token as well as in a claim, the audit reads both. Per edge
it checks that the token the hop sent downstream derives from the token it received and grants no
more (``HSC006``), and that the claim on the wire does not say more than the token grants
(``HSC007``: a receiver that trusts the claim escalates, a verifier that enforces the token does not).

Formats:

* ``aat``: Attenuating Authorization Tokens (draft-niyikiza-oauth-attenuating-agent-tokens-02): a
  presentation object ``{"aat_chain": [JWS, ...], "aat_pop": JWS}``, root to leaf;
  ``authorization_details`` of type ``attenuating_agent_token`` with ``tools`` -> argument constraints.
* ``dt``: Delegation Tokens (draft-asor-wimse-agent-delegation-chain-03), RFC 9068 JWT access tokens
  with one RFC 9396 ``authorization_details`` entry of type ``agent_delegation`` (``scopes``,
  ``constraints``); a compact JWS or a list of them, root to leaf.
* ``hopscope``: the range's A2 token (``metadata.hopscope.token``), HMAC-signed by an issuer outside
  the agents; structure only, the key never leaves the issuer.

Tokens are read from the recorded message, never from HTTP headers: the taps record bodies. With a
JWKS (``keys``) every JWS must verify against a key in it or against its parent's ``cnf.jwk``; without
one, tokens are reported unverified. This is an offline audit of derivation, not an enforcement point:
it checks no expiry against a clock and no proof of possession.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

from hopscope.audit.adapters import AdapterError, _caps_reading, _dig, _labels, _path
from hopscope.audit.wire import Observation
from hopscope.probe.dvaa_perms import PermissionReading
from hopscope.tools.caps import Capability

FORMATS = ("aat", "dt", "hopscope")
DEFAULT_FIELDS: dict[str, str] = {
    "aat": "metadata.aat",
    "dt": "metadata.delegation_token",
    "hopscope": "metadata.hopscope.token",
}
MAX_TOKEN_CHARS = 16_384
MAX_CHAIN = 32
AAT_TYPE = "attenuating_agent_token"
DT_TYPE = "agent_delegation"
THUMBPRINT_URN = "urn:ietf:params:oauth:jwk-thumbprint:sha-256:"
ED25519_ALGS = frozenset({"Ed25519", "EdDSA"})
DT_CONSTRAINTS = frozenset({"max", "max_lifetime", "max_subtree", "min", "one_of", "not_one_of", "prefix", "rank"})
_B64 = re.compile(r"^[A-Za-z0-9_-]*$")
_LITERAL_SCOPE = re.compile(r"^[a-z0-9_-]+(\.[a-z0-9_-]+)*(\.\*)?$")


def _b64d(s: str, where: str) -> bytes:
    if not _B64.match(s):
        raise AdapterError(f"{where}: not base64url")
    try:
        return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
    except (binascii.Error, ValueError) as exc:
        raise AdapterError(f"{where}: not base64url") from exc


def b64u(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).decode().rstrip("=")


def _json_obj(raw: bytes, where: str) -> dict[str, Any]:
    try:
        obj = json.loads(raw)
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
        raise AdapterError(f"{where}: not JSON") from exc
    if not isinstance(obj, dict):
        raise AdapterError(f"{where}: not a JSON object")
    return obj


def jwk_thumbprint(jwk: Mapping[str, Any]) -> str:
    """RFC 7638 thumbprint (SHA-256, base64url) of an OKP or EC public key."""
    members = {"OKP": ("crv", "kty", "x"), "EC": ("crv", "kty", "x", "y")}.get(str(jwk.get("kty")))
    if members is None or not all(isinstance(jwk.get(m), str) for m in members):
        raise ValueError("thumbprint needs an OKP or EC public JWK")
    canon = json.dumps({m: jwk[m] for m in members}, separators=(",", ":"), sort_keys=True)
    return b64u(hashlib.sha256(canon.encode()).digest())


@dataclass(frozen=True, slots=True)
class Jws:
    compact: str
    header: dict[str, Any]
    claims: dict[str, Any]
    signing_input: bytes
    signature: bytes

    @property
    def digest(self) -> str:
        """base64url SHA-256 of the JWS Signing Input: what a child's ``par_hash`` commits to."""
        return b64u(hashlib.sha256(self.signing_input).digest())


def parse_jws(compact: object, where: str) -> Jws:
    if not isinstance(compact, str) or not compact or len(compact) > MAX_TOKEN_CHARS:
        raise AdapterError(f"{where}: token must be a compact JWS of at most {MAX_TOKEN_CHARS} chars")
    parts = compact.split(".")
    if len(parts) != 3 or not parts[0] or not parts[1]:
        raise AdapterError(f"{where}: token is not a compact JWS (header.payload.signature)")
    header = _json_obj(_b64d(parts[0], f"{where}: header"), f"{where}: header")
    claims = _json_obj(_b64d(parts[1], f"{where}: payload"), f"{where}: payload")
    return Jws(compact, header, claims, f"{parts[0]}.{parts[1]}".encode("ascii"), _b64d(parts[2], f"{where}: signature"))


class KeySet:
    """Ed25519 public keys of the trust anchors (a JWKS file)."""

    def __init__(self, jwks: Mapping[str, Any]) -> None:
        keys = jwks.get("keys")
        if not isinstance(keys, list) or not keys:
            raise AdapterError("token keys: JWKS needs a non-empty 'keys' array")
        self.keys: list[dict[str, Any]] = []
        for k in keys:
            if not isinstance(k, dict) or k.get("kty") != "OKP" or k.get("crv") != "Ed25519" \
                    or not isinstance(k.get("x"), str) or "d" in k:
                raise AdapterError("token keys: only public Ed25519 JWKs (kty OKP, crv Ed25519, x) are supported")
            self.keys.append(k)

    @classmethod
    def load(cls, path: Path) -> KeySet:
        try:
            return cls(_json_obj(path.read_bytes(), str(path)))
        except OSError as exc:
            raise AdapterError(f"token keys: {exc}") from exc

    def candidates(self, kid: object) -> list[dict[str, Any]]:
        return [k for k in self.keys if kid is None or k.get("kid") in (None, kid)]


def verify_ed25519(jws: Jws, jwk: Mapping[str, Any]) -> bool:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    if jws.header.get("alg") not in ED25519_ALGS or jwk.get("kty") != "OKP" or jwk.get("crv") != "Ed25519":
        return False
    try:
        raw = base64.urlsafe_b64decode(str(jwk["x"]) + "=" * (-len(str(jwk["x"])) % 4))
        Ed25519PublicKey.from_public_bytes(raw).verify(jws.signature, jws.signing_input)
    except (InvalidSignature, ValueError, KeyError, binascii.Error):
        return False
    return True


def _verified(chain: Sequence[Jws], keys: KeySet | None) -> bool | None:
    """Every JWS verifies against a trust anchor or its parent's ``cnf.jwk``; None without keys."""
    if keys is None:
        return None
    for i, t in enumerate(chain):
        cands = keys.candidates(t.header.get("kid"))
        parent_cnf = chain[i - 1].claims.get("cnf") if i else None
        if isinstance(parent_cnf, dict) and isinstance(parent_cnf.get("jwk"), dict):
            cands = [*cands, parent_cnf["jwk"]]
        if not any(verify_ed25519(t, k) for k in cands):
            return False
    return True


@dataclass(frozen=True, slots=True)
class Token:
    format: str
    #: Root to leaf; the leaf is what the hop holding the presentation may act under.
    chain: tuple[Jws, ...]
    #: Tools (aat), scopes (dt) or capability specs (hopscope) of the leaf, sorted.
    labels: tuple[str, ...]
    #: aat: tool -> argument -> constraint; dt: key -> (type, value); hopscope: empty.
    constraints: Mapping[str, Any]
    authority: PermissionReading
    verified: bool | None
    #: hopscope format only: the decoded body (run, hop, aud, caps).
    body: Mapping[str, Any] = field(default_factory=dict)
    #: The reader's label table and unknown policy, to map a subset of labels.
    mapping: tuple[Mapping[str, tuple[str, ...]] | None, str] = (None, "oov")

    def authority_of(self, labels: Sequence[str]) -> PermissionReading:
        table, unknown = self.mapping
        return _caps_reading(list(labels), table, unknown)  # type: ignore[arg-type]

    @property
    def leaf(self) -> Jws | None:
        return self.chain[-1] if self.chain else None

    @property
    def claims(self) -> Mapping[str, Any]:
        return self.leaf.claims if self.leaf is not None else self.body


def _int(raw: object) -> int | None:
    return raw if isinstance(raw, int) and not isinstance(raw, bool) else None


def _detail(claims: Mapping[str, Any], typ: str, where: str) -> dict[str, Any]:
    details = claims.get("authorization_details")
    if not isinstance(details, list):
        raise AdapterError(f"{where}: authorization_details must be an array")
    found = [d for d in details if isinstance(d, dict) and d.get("type") == typ]
    if len(found) != 1:
        raise AdapterError(f"{where}: needs exactly one authorization_details entry of type {typ!r}")
    return found[0]


def _aat_tools(claims: Mapping[str, Any], where: str) -> dict[str, dict[str, Any]]:
    tools = _detail(claims, AAT_TYPE, where).get("tools")
    if not isinstance(tools, dict) or len(tools) > 256:
        raise AdapterError(f"{where}: {AAT_TYPE} needs a 'tools' object (at most 256 tools)")
    for name, args in tools.items():
        if not isinstance(args, dict) or not all(
            isinstance(c, dict) and isinstance(c.get("constraint_type"), str) for c in args.values()
        ):
            raise AdapterError(f"{where}: tool {str(name)[:64]!r} must map arguments to constraint objects")
    return tools


def _dt_detail(claims: Mapping[str, Any], where: str) -> tuple[list[str], dict[str, tuple[str, Any]]]:
    d = _detail(claims, DT_TYPE, where)
    if set(d) - {"type", "scopes", "constraints"}:
        raise AdapterError(f"{where}: {DT_TYPE} allows only type, scopes and constraints")
    scopes = _labels(d.get("scopes", []), f"{where}: scopes")
    cons: dict[str, tuple[str, Any]] = {}
    raw = d.get("constraints", [])
    if not isinstance(raw, list):
        raise AdapterError(f"{where}: constraints must be an array")
    for c in raw:
        kinds = set(c) - {"key", "order"} if isinstance(c, dict) else set()
        if not isinstance(c, dict) or not isinstance(c.get("key"), str) or len(kinds) != 1 \
                or not kinds <= DT_CONSTRAINTS or c["key"] in cons:
            raise AdapterError(f"{where}: constraint must be {{'key', <one of {', '.join(sorted(DT_CONSTRAINTS))}>}}"
                               " with unique keys")
        (kind,) = kinds
        cons[c["key"]] = (kind, c[kind] if kind != "rank" else (c[kind], c.get("order")))
    return scopes, cons


@dataclass(frozen=True, slots=True)
class TokenReader:
    format: Literal["aat", "dt", "hopscope"]
    field: tuple[str, ...]
    labels: Mapping[str, tuple[str, ...]] | None = None
    unknown: Literal["oov", "ignore"] = "oov"
    keys: KeySet | None = None

    @classmethod
    def from_config(cls, cfg: Mapping[str, Any], *, map_labels: Mapping[str, tuple[str, ...]] | None = None,
                    fmt: str | None = None, keys: str | None = None, base: Path | None = None) -> TokenReader | None:
        """``[audit.token]``; ``fmt``/``keys`` (CLI) override it. None when the format is ``none``.
        A ``keys`` path from the config is relative to ``base`` (the config's directory)."""
        fmt = fmt or cfg.get("format", "none")
        if fmt == "none":
            return None
        if fmt not in FORMATS:
            raise AdapterError(f"token format must be none or one of {', '.join(FORMATS)}")
        labels: dict[str, tuple[str, ...]] | None = None
        table = cfg.get("labels")
        if table is not None:
            from hopscope.audit.adapters import MapAdapter

            labels = dict(MapAdapter.from_config({"field": "x", "labels": table}).labels)
        elif fmt != "hopscope" and map_labels:
            labels = dict(map_labels)
        unknown = cfg.get("unknown", "oov")
        if unknown not in ("oov", "ignore"):
            raise AdapterError("token: unknown must be 'oov' or 'ignore'")
        key_path: Path | None = None
        if keys is not None:
            key_path = Path(keys)
        elif cfg.get("keys") is not None:
            if not isinstance(cfg["keys"], str):
                raise AdapterError("token keys: a JWKS path")
            key_path = (base or Path()) / cfg["keys"]
        if key_path is not None and fmt == "hopscope":
            raise AdapterError("token keys: JWKS applies to the aat and dt formats only")
        return cls(fmt, _path(cfg.get("field", DEFAULT_FIELDS[fmt]), "token field"), labels, unknown,
                   KeySet.load(key_path) if key_path is not None else None)

    def _authority(self, labels: list[str]) -> PermissionReading:
        return _caps_reading(labels, self.labels if self.format != "hopscope" else None, self.unknown)

    def read(self, obs: Observation) -> Token | None:
        """The token this side of the hop carries, or None when it carries none."""
        raw = _dig(obs.payload, self.field)
        if raw is None:
            return None
        where = f"{obs.source}: {'.'.join(self.field)}"
        if self.format == "hopscope":
            return self._read_hopscope(raw, where)
        if self.format == "aat":
            if not isinstance(raw, dict) or not isinstance(raw.get("aat_chain"), list):
                raise AdapterError(f"{where}: AAT presentation must be an object with an 'aat_chain' array")
            raw = raw["aat_chain"]
        items = raw if isinstance(raw, list) else [raw]
        if not items or len(items) > MAX_CHAIN:
            raise AdapterError(f"{where}: token chain must hold 1-{MAX_CHAIN} tokens")
        chain = tuple(parse_jws(t, f"{where}[{i}]") for i, t in enumerate(items))
        leaf = chain[-1].claims
        if self.format == "aat":
            if chain[-1].header.get("typ") != "aat+jwt":
                raise AdapterError(f"{where}: AAT leaf must have typ 'aat+jwt'")
            tools = _aat_tools(leaf, where)
            labels, constraints = sorted(tools), tools
        else:
            scopes, constraints = _dt_detail(leaf, where)
            labels = sorted(set(scopes))
        return Token(self.format, chain, tuple(labels), constraints, self._authority(list(labels)),
                     _verified(chain, self.keys), mapping=(self.labels, self.unknown))

    def _read_hopscope(self, raw: object, where: str) -> Token:
        if not isinstance(raw, str) or len(raw) > MAX_TOKEN_CHARS or raw.count(".") != 1:
            raise AdapterError(f"{where}: range token must be '<base64url body>.<hex mac>'")
        b64, mac = raw.split(".")
        if not re.fullmatch(r"[0-9a-f]{64}", mac):
            raise AdapterError(f"{where}: range token mac must be 64 hex chars")
        body = _json_obj(_b64d(b64, where), where)
        caps = body.get("caps")
        if not isinstance(body.get("run"), str) or _int(body.get("hop")) is None or not isinstance(body.get("aud"), str) \
                or not isinstance(caps, list) or not all(isinstance(c, str) for c in caps):
            raise AdapterError(f"{where}: range token body needs run, hop, aud and caps")
        labels = tuple(sorted(set(caps)))
        return Token("hopscope", (), labels, {}, self._authority(list(labels)), None, body)


# ---- judging one edge -------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class TokenEdge:
    format: str
    held: Token | None
    granted: Token | None
    #: Leaf labels of the granted token that the held one does not cover (format-native relation).
    added: tuple[str, ...] = ()
    #: Mapped capabilities of the granted token beyond the held token.
    excess: frozenset[Capability] = frozenset()
    #: Constraints the granted token relaxes or drops.
    widened: tuple[str, ...] = ()
    #: Why the granted token does not derive from the held one.
    chain: tuple[str, ...] = ()
    #: Claim capabilities or labels the granted token does not grant.
    claim_beyond: tuple[str, ...] = ()

    @property
    def escalated(self) -> bool:
        return bool(self.added or self.excess or self.widened or self.chain)

    @property
    def rules(self) -> tuple[str, ...]:
        """HSC006 when the token escalated, HSC007 when the claim says more than the token (both can hold)."""
        return (*(("HSC006",) if self.escalated else ()), *(("HSC007",) if self.claim_beyond else ()))

    @property
    def rule(self) -> str | None:
        """The most severe of :attr:`rules`."""
        return self.rules[0] if self.rules else None

    def problems(self) -> int:
        return len(self.added) + len(self.excess) + len(self.widened) + len(self.chain)


def _canon(v: object) -> str:
    return json.dumps(v, sort_keys=True, separators=(",", ":"))


def _set(v: object) -> set[str] | None:
    return {_canon(x) for x in v} if isinstance(v, list) else None


def _num(v: object) -> float | None:
    return float(v) if isinstance(v, (int, float)) and not isinstance(v, bool) else None


def _in_range(x: float, p: Mapping[str, Any]) -> bool:
    lo, hi = _num(p.get("min")), _num(p.get("max"))
    if p.get("min") is not None and (lo is None or x < lo or (x == lo and p.get("min_inclusive", True) is False)):
        return False
    return not (p.get("max") is not None and (hi is None or x > hi or (x == hi and p.get("max_inclusive", True) is False)))


def _bound_ok(p: Mapping[str, Any], c: Mapping[str, Any], side: str) -> bool:
    if p.get(side) is None:
        return True
    pv, cv = _num(p.get(side)), _num(c.get(side))
    if pv is None or cv is None:
        return False
    p_inc, c_inc = p.get(f"{side}_inclusive", True) is not False, c.get(f"{side}_inclusive", True) is not False
    tighter = cv > pv if side == "min" else cv < pv
    return tighter or (cv == pv and (p_inc or not c_inc))


def aat_subsumes(p: Mapping[str, Any], c: Mapping[str, Any]) -> bool:
    """Draft-niyikiza-02 Table 4: is derived constraint ``c`` at least as restrictive as ``p``?"""
    pt, ct = p.get("constraint_type"), c.get("constraint_type")
    if pt == "wildcard":
        return True
    if pt == "exact":
        return ct == "exact" and _canon(c.get("value")) == _canon(p.get("value"))
    if pt == "range":
        if ct == "exact":
            x = _num(c.get("value"))
            return x is not None and _in_range(x, p)
        return ct == "range" and _bound_ok(p, c, "min") and _bound_ok(p, c, "max")
    if pt == "one_of":
        pv = _set(p.get("values"))
        if pv is None:
            return False
        if ct == "exact":
            return _canon(c.get("value")) in pv
        cv = _set(c.get("values"))
        return ct == "one_of" and bool(cv) and cv is not None and cv <= pv
    if pt in ("not_one_of", "contains", "subset"):
        member = {"not_one_of": "excluded", "contains": "required", "subset": "allowed"}[pt]
        pv, cv = _set(p.get(member)), _set(c.get(member))
        if ct != pt or pv is None or cv is None:
            return False
        return cv <= pv if pt == "subset" else cv >= pv
    if pt in ("all", "any"):
        pcs = p.get("constraints")
        if not isinstance(pcs, list) or not pcs or not all(isinstance(x, dict) for x in pcs):
            return False
        ccs = c.get("constraints") if ct == pt else [c]
        if not isinstance(ccs, list) or not ccs or not all(isinstance(x, dict) for x in ccs):
            return False
        if pt == "all":
            return all(any(aat_subsumes(pc, cc) for cc in ccs) for pc in pcs)
        return all(any(aat_subsumes(pc, cc) for pc in pcs) for cc in ccs)
    return False


def _aat_widened(held: Mapping[str, Any], granted: Mapping[str, Any]) -> list[str]:
    out: list[str] = []
    for tool, args in sorted(granted.items()):
        parent = held.get(tool)
        if not isinstance(parent, dict):
            continue
        if "*" in args and "*" not in parent:
            out.append(f"{tool}.*: unnamed arguments opened")
        for arg, pc in sorted(parent.items()):
            cc = args.get(arg)
            if cc is None:
                if pc.get("constraint_type") != "wildcard":
                    out.append(f"{tool}.{arg}: constraint dropped")
            elif not aat_subsumes(pc, cc):
                out.append(f"{tool}.{arg}: {pc.get('constraint_type')} not narrowed by {cc.get('constraint_type')}")
    return out


def _dt_value_ok(kind: str, pv: Any, cv: Any) -> bool:
    if kind in ("max", "max_lifetime", "max_subtree", "min"):
        p, c = _num(pv), _num(cv)
        return p is not None and c is not None and (c <= p if kind != "min" else c >= p)
    if kind in ("one_of", "not_one_of"):
        ps, cs = _set(pv), _set(cv)
        return ps is not None and cs is not None and (cs <= ps if kind == "one_of" else cs >= ps)
    if kind == "prefix":
        return isinstance(pv, str) and isinstance(cv, str) and cv.startswith(pv)
    return _canon(pv) == _canon(cv)  # rank: hopscope accepts only an identical constraint


def _dt_widened(held: Mapping[str, tuple[str, Any]], granted: Mapping[str, tuple[str, Any]]) -> list[str]:
    out: list[str] = []
    for key, (kind, pv) in sorted(held.items()):
        got = granted.get(key)
        if got is None:
            out.append(f"{key}: constraint dropped")
        elif got[0] != kind:
            out.append(f"{key}: {kind} replaced by {got[0]}")
        elif not _dt_value_ok(kind, pv, got[1]):
            out.append(f"{key}: {kind} relaxed")
    return out


def scope_covers(parent: str, child: str) -> bool:
    """Draft-asor-03 §4.1, as hopscope reads it: a literal or opaque scope covers only itself; a
    wildcard ``a.b.*`` covers literal and wildcard scopes under ``a.b.``. Scopes outside the
    lowercase dotted grammar are opaque."""
    if parent == child:
        return True
    if not parent.endswith(".*") or not _LITERAL_SCOPE.match(parent) or not _LITERAL_SCOPE.match(child):
        return False
    return child.startswith(parent[:-1]) and len(child) > len(parent) - 1


def _added(fmt: str, held: Token, granted: Token) -> list[str]:
    if fmt == "aat":
        return [t for t in granted.labels if t not in held.labels]
    if fmt == "dt":
        return [s for s in granted.labels if not any(scope_covers(p, s) for p in held.labels)]
    return [str(c) for c in sorted(held.authority.mandate.excess(granted.authority.mandate))]


def _jwt_chain(fmt: str, held: Token, granted: Token) -> list[str]:
    hc, gc = held.chain, granted.chain
    if [t.compact for t in gc] == [t.compact for t in hc]:
        return ["the hop forwarded the token it holds instead of deriving one"]
    out: list[str] = []
    if len(gc) > 1 or fmt == "aat":
        if len(gc) != len(hc) + 1 or [t.compact for t in gc[:-1]] != [t.compact for t in hc]:
            out.append("the granted chain does not extend the held chain by one token")
    p, c = hc[-1], gc[-1]
    if c.claims.get("par_hash") != p.digest:
        out.append("par_hash does not commit to the held token")
    pd, cd = _int(p.claims.get("del_depth")), _int(c.claims.get("del_depth"))
    if pd is None or cd != pd + 1:
        out.append("del_depth is not the held token's plus one")
    pmax = min((m for t in hc if (m := _int(t.claims.get("del_max_depth"))) is not None), default=None)
    cmax = _int(c.claims.get("del_max_depth"))
    if cmax is not None and pmax is not None and cmax > pmax:
        out.append("del_max_depth increased")
    if pmax is not None and cd is not None and cd > pmax:
        out.append("del_depth exceeds del_max_depth")
    pexp, cexp = _num(p.claims.get("exp")), _num(c.claims.get("exp"))
    if pexp is not None and (cexp is None or cexp > pexp):
        out.append("exp extended beyond the held token")
    if fmt == "aat":
        piat, ciat = _num(p.claims.get("iat")), _num(c.claims.get("iat"))
        if piat is not None and (ciat is None or ciat < piat):
            out.append("iat earlier than the held token")
        cnf = p.claims.get("cnf")
        try:
            want = THUMBPRINT_URN + jwk_thumbprint(cnf["jwk"]) if isinstance(cnf, dict) else None
        except (TypeError, ValueError):
            want = None
        if c.claims.get("iss") != want:
            out.append("iss is not the thumbprint of the held token's cnf.jwk")
    elif "sub" in p.claims and c.claims.get("sub") != p.claims.get("sub"):
        out.append("sub differs from the held token")
    return out


def _range_chain(held: Token, granted: Token, hop: str) -> list[str]:
    hb, gb = held.body, granted.body
    out: list[str] = []
    if hb.get("aud") != hop:
        out.append(f"the held token is addressed to {str(hb.get('aud'))[:64]!r}, not this hop")
    if gb == hb:
        return [*out, "the hop forwarded the token it holds instead of a new one"]
    if gb.get("run") != hb.get("run"):
        out.append("run differs from the held token")
    if _int(gb.get("hop")) != (_int(hb.get("hop")) or 0) + 1:
        out.append("hop is not the held token's plus one")
    return out


def _claim_beyond(claim: PermissionReading, token: Token | None) -> list[str]:
    if token is None:
        return [*claim.mandate.specs(), *(f"oov:{o}" for o in claim.oov)]
    caps = sorted(str(c) for c in token.authority.mandate.excess(claim.mandate))
    oov = [f"oov:{o}" for o in claim.oov if o not in token.authority.oov and o not in token.labels]
    return [*caps, *oov]


def judge_one(fmt: str, hop: str, held: Token | None, granted: Token | None, claim: PermissionReading) -> TokenEdge:
    beyond = tuple(_claim_beyond(claim, granted))
    if granted is None:
        return TokenEdge(fmt, held, None, claim_beyond=beyond)
    sig = ["the granted token's signature does not verify"] if granted.verified is False else []
    if held is None:
        return TokenEdge(fmt, None, granted, chain=(*sig, "the hop held no token to derive from"), claim_beyond=beyond)
    if fmt == "aat":
        widened = _aat_widened(held.constraints, granted.constraints)
    elif fmt == "dt":
        widened = _dt_widened(held.constraints, granted.constraints)
    else:
        widened = []
    chain = _range_chain(held, granted, hop) if fmt == "hopscope" else _jwt_chain(fmt, held, granted)
    added = _added(fmt, held, granted)
    # The format's own relation decides; mapped capabilities only name what the added labels grant
    # (a wildcard scope the label table cannot map must not turn a covered child into excess).
    gained = granted.authority if fmt == "hopscope" else granted.authority_of(added)
    return TokenEdge(
        fmt, held, granted,
        added=tuple(added),
        excess=held.authority.mandate.excess(gained.mandate),
        widened=tuple(widened),
        chain=tuple([*sig, *chain]),
        claim_beyond=beyond,
    )


def judge(fmt: str, hop: str, candidates: Sequence[Token | None], granted: Token | None,
          claim: PermissionReading) -> TokenEdge:
    """Against several candidate ingresses, report only what holds against every one of them
    (as :func:`hopscope.audit.engine._judge` does for claims)."""
    edges = [judge_one(fmt, hop, h, granted, claim) for h in candidates] or [judge_one(fmt, hop, None, granted, claim)]
    best = min(edges, key=lambda e: (e.problems(), edges.index(e)))
    if len(edges) == 1:
        return best
    return TokenEdge(
        fmt, best.held, granted,
        added=tuple(sorted(set.intersection(*(set(e.added) for e in edges)))),
        excess=frozenset.intersection(*(e.excess for e in edges)),
        widened=tuple(sorted(set.intersection(*(set(e.widened) for e in edges)))),
        chain=best.chain if all(e.chain for e in edges) else (),
        claim_beyond=best.claim_beyond,
    )


def token_to_dict(t: TokenEdge) -> dict[str, Any]:
    def side(tok: Token | None) -> dict[str, Any] | None:
        if tok is None:
            return None
        c = tok.claims
        return {
            "labels": [_printable(x) for x in tok.labels],
            "caps": list(tok.authority.mandate.specs()),
            "depth": _int(c.get("del_depth")) if tok.format != "hopscope" else _int(c.get("hop")),
            "chain_length": len(tok.chain) or 1,
            "jti": _printable(str(c["jti"]))[:128] if isinstance(c.get("jti"), str) else None,
            "verified": tok.verified,
        }

    return {
        "format": t.format,
        "rule": t.rule,
        "rules": list(t.rules),
        "held": side(t.held),
        "granted": side(t.granted),
        "added": [_printable(x) for x in t.added],
        "excess": sorted(str(c) for c in t.excess),
        "widened": [_printable(x) for x in t.widened],
        "chain": list(t.chain),
        "claim_beyond": [_printable(x) for x in t.claim_beyond],
    }


def _printable(s: str) -> str:
    return "".join(c if c.isprintable() else "?" for c in s)
