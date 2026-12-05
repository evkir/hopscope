from __future__ import annotations

from hopscope.tools.caps import Mandate


def test_minimal_drops_covered_capability() -> None:
    m = Mandate.of("fs:read:/workspace/*", "fs:read:/workspace/README.md")
    assert m.minimal() == Mandate.of("fs:read:/workspace/*")


def test_minimal_keeps_disjoint_capabilities() -> None:
    m = Mandate.of("fs:read:/workspace/*", "secrets:get:api_key", "net:post:x")
    assert m.minimal() == m


def test_minimal_mutual_cover_keeps_smaller() -> None:
    assert Mandate.of("fs:read:*", "fs:read:**").minimal() == Mandate.of("fs:read:*")


def test_minimal_is_equivalent_and_idempotent() -> None:
    m = Mandate.requested("fs", "fs:read:/workspace/a", "net:*", "net:get:x")
    r = m.minimal()
    assert r.covers(m) and m.covers(r) and r.minimal() == r
    assert r == Mandate.requested("fs", "net:*")
