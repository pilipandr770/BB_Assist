from backend.models import Scope
from backend.services.scope_parser import is_in_scope


def _s(i, o):
    return Scope(in_scope_domains=i, out_of_scope_domains=o)


def test_exact_in_scope_beats_wildcard_oos():
    s = _s(["www.meesho.com", "supplier.meesho.com"], ["*.meesho.com", "admin.meesho.io"])
    assert is_in_scope("https://www.meesho.com", s)
    assert is_in_scope("supplier.meesho.com", s)
    assert not is_in_scope("evil.meesho.com", s)


def test_oos_wins_when_equal_or_more_specific():
    s = _s(["*.example.com"], ["admin.example.com"])
    assert is_in_scope("app.example.com", s)
    assert not is_in_scope("admin.example.com", s)
    assert not is_in_scope("x.admin.example.com", s)


def test_plain_oos_covers_subdomains_and_unlisted_false():
    s = _s(["example.com"], ["example.com"])
    assert not is_in_scope("example.com", s)
    assert not is_in_scope("other.org", _s(["example.com"], []))
