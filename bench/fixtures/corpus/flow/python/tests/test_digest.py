from ..digest import password_digest


def test_sha1_still_works():
    assert password_digest("x", "sha1")
