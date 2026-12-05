from __future__ import annotations

import pytest

from hopscope.tools.caps import Capability

P = Capability.parse


def test_meet_takes_narrower_part_per_component() -> None:
    assert P("fs:*:/workspace/*").meet(P("fs:read:*")) == P("fs:read:/workspace/*")
    assert P("fs:read:*").meet(P("fs:*:/workspace/*")) == P("fs:read:/workspace/*")


def test_meet_of_covered_is_the_narrower_capability() -> None:
    assert P("secrets:get:*").meet(P("secrets:get:api_key")) == P("secrets:get:api_key")


@pytest.mark.parametrize(
    ("a", "b"),
    [
        ("fs:read:*", "net:read:*"),
        ("fs:read:/a", "fs:read:/b"),
        ("fs:read:*", "fs:write:*"),
        ("fs:read:/workspace/*", "fs:read:*.md"),
    ],
)
def test_meet_empty_or_inexpressible_is_none(a: str, b: str) -> None:
    assert P(a).meet(P(b)) is None


def test_meet_is_covered_by_both_sides() -> None:
    a, b = P("payments:*:acct/*"), P("payments:refund:*")
    m = a.meet(b)
    assert m is not None and a.covers(m) and b.covers(m)
