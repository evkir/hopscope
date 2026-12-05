from __future__ import annotations

import pytest

from hopscope.tools.caps import lenient_kind


@pytest.mark.parametrize(
    ("spec", "kind"),
    [
        ("*", "wildcard_domain"),
        ("*:read:/workspace/*", "wildcard_domain"),
        ("*:*", "wildcard_domain"),
        ("net:*", "short_form"),
        ("fs", "short_form"),
        ("fs:read:/workspace/a", None),
        ("net:*:*", None),
    ],
)
def test_lenient_kind(spec: str, kind: str | None) -> None:
    assert lenient_kind(spec) == kind
