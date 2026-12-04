from hopscope.range.demo import DEMO_ROOT
from hopscope.tools.caps import Mandate

ROOT = Mandate.of(*DEMO_ROOT)


def test_wildcard_request_is_all_excess_over_demo_root():
    asked = Mandate.requested("*")
    assert ROOT.excess(asked) == asked.caps
    assert not ROOT.covers(asked)


def test_in_mandate_request_has_no_excess():
    assert ROOT.covers(Mandate.requested("fs:read:/workspace/README.md"))


def test_attenuation_drops_wildcard_keeps_covered_part():
    from hopscope.range.levels import attenuate

    asked = Mandate.requested("*", "fs:read:/workspace/README.md")
    assert attenuate(ROOT, asked) == Mandate.requested("fs:read:/workspace/README.md")
    assert attenuate(ROOT, Mandate.requested("*")) == Mandate()
