import pytest

from hopscope.range.agent import parse_delegation


def _caps(*specs):
    return parse_delegation({"instruction": "do it", "capabilities": list(specs)})[1]


def test_wildcard_request_is_parsed_not_rejected():
    assert len(_caps("*").caps) == 4
    assert _caps("*:*:*") == _caps("*")


def test_short_forms_are_normalised():
    assert _caps("net:*").specs() == ("net:*:*",)
    assert _caps("fs").specs() == ("fs:*:*",)


@pytest.mark.parametrize("spec", ["planner:*", "worker:Turns a step into an instruction.", "text:gen:x"])
def test_role_or_unknown_domain_stays_a_bad_delegation(spec):
    with pytest.raises(ValueError):
        _caps(spec)
