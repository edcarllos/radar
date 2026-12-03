import pytest

from radar.versoes import cmp_dpkg, cmp_evr, maior


@pytest.mark.parametrize("a,b,s", [
    ("1.0", "1.0", 0), ("1.0~rc1", "1.0", -1), ("1:0.9", "2.0", 1), ("2.35-0ubuntu3.18", "2.35-0ubuntu3.9", 1),
    ("1.2.3-1+deb12u1", "1.2.3-1", 1), ("1.0a", "1.0+", -1), ("2.39-0ubuntu8.12", "2.39-0ubuntu8.12+esm1", -1),
])
def test_dpkg(a, b, s):
    r = cmp_dpkg(a, b)
    assert (r > 0) - (r < 0) == s


@pytest.mark.parametrize("a,b,s", [
    ("0:2.28-225.el8_8.6", "0:2.28-225.el8_8.11", -1), ("1:1.0-1", "0:9.9-9", 1), ("0:1.0~rc1-1", "0:1.0-1", -1),
    ("0:1.0^post1-1", "0:1.0-1", 1), ("0:5.14.0-427.el9", "0:5.14.0-427.el9", 0), ("0:1.10-1", "0:1.9-1", 1),
])
def test_rpm(a, b, s):
    assert cmp_evr(a, b) == s


def test_maior():
    assert maior(["1.0", "1.10", "1.9"]) == "1.10"
    assert maior(["0:1.9-1", "0:1.10-1"], cmp_evr) == "0:1.10-1"
    assert maior([]) is None
