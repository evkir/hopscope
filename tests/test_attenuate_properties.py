from __future__ import annotations

from itertools import combinations

from hopscope.range.levels import A1, A2, attenuate
from hopscope.tools.caps import Mandate

GRID = (
    "fs:read:/workspace/*",
    "fs:*:/workspace/a",
    "fs:read:*.md",
    "secrets:get:api_key",
    "secrets:*:*",
    "net:post:x",
    "payments:refund:acct/1",
)
ASKS = (*GRID, "*", "net:*", "fs")


def _sets(specs: tuple[str, ...]) -> list[tuple[str, ...]]:
    return [c for n in (1, 2) for c in combinations(specs, n)]


HELD = [Mandate.of(*s) for s in _sets(GRID)]
REQS = [Mandate.requested(*s) for s in _sets(ASKS)]


def _same(a: Mandate, b: Mandate) -> bool:
    return a.covers(b) and b.covers(a)


def test_grant_never_exceeds_held_nor_request() -> None:
    for held in HELD:
        for req in REQS:
            got = attenuate(held, req)
            assert held.covers(got), (held, req, got)
            assert req.covers(got), (held, req, got)


def test_covered_request_is_granted_as_asked() -> None:
    n = 0
    for held in HELD:
        for req in REQS:
            if held.covers(req):
                n += 1
                assert _same(attenuate(held, req), req), (held, req)
    assert n > 0


def test_wildcard_request_yields_held_at_a1_and_a2() -> None:
    star = Mandate.requested("*")
    for held in HELD:
        assert A1().grant(held, star) == held.minimal()
        assert A2().grant(held, star) == held.minimal()
