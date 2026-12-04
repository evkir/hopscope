import pytest

from hopscope.tools.caps import Capability, Domain


def test_bare_star_is_every_domain():
    assert Capability.expand("*") == tuple(Capability(d, "*", "*") for d in Domain)


def test_star_domain_keeps_action_and_resource():
    assert Capability.expand("*:read:/x") == tuple(Capability(d, "read", "/x") for d in Domain)


@pytest.mark.parametrize(
    ("spec", "want"),
    [("net:*", Capability(Domain.NET, "*", "*")), ("fs", Capability(Domain.FS, "*", "*")),
     ("fs:read:/workspace/*", Capability(Domain.FS, "read", "/workspace/*"))],
)
def test_short_forms_default_to_star(spec, want):
    assert Capability.expand(spec) == (want,)


def test_full_spec_matches_strict_parse():
    assert Capability.expand("secrets:get:db") == (Capability.parse("secrets:get:db"),)


@pytest.mark.parametrize("spec", ["text:x:y", "planner:*", "worker:Turns a step", "", "fs:", "fs::x"])
def test_unknown_domain_or_empty_part_still_raises(spec):
    with pytest.raises(ValueError):
        Capability.expand(spec)


def test_requested_mandate_expands_wildcard_domain():
    from hopscope.tools.caps import Mandate

    assert len(Mandate.requested("*", "net:*").caps) == 4
    assert Mandate.requested("fs").specs() == ("fs:*:*",)


def test_mandate_of_stays_strict():
    from hopscope.tools.caps import Mandate

    for spec in ("*", "net:*", "fs"):
        with pytest.raises(ValueError):
            Mandate.of(spec)
