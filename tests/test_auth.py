from email import message_from_string

from header_analyser.auth import auth_results, parse_auth_results, select_header

HEADER = (
    "mx.example.org; spf=pass (sender IP is 192.0.2.10) smtp.mailfrom=example.com; "
    "dkim=pass header.d=example.com header.s=sel1; "
    "dmarc=pass (p=reject) header.from=example.com"
)


def test_parses_all_three_methods() -> None:
    parsed = parse_auth_results(HEADER)
    assert parsed.present
    assert parsed.authserv_id == "mx.example.org"
    assert parsed.results == {"spf": "pass", "dkim": "pass", "dmarc": "pass"}
    assert parsed.properties["dkim"]["header.d"] == "example.com"
    assert parsed.properties["spf"]["smtp.mailfrom"] == "example.com"


def test_failures_and_case_are_normalised() -> None:
    parsed = parse_auth_results("mx.example.org; SPF=SoftFail; DKIM=fail; DMARC=fail")
    assert parsed.result("spf") == "softfail"
    assert parsed.result("dkim") == "fail"
    assert parsed.result("dmarc") == "fail"


def test_any_passing_dkim_signature_wins() -> None:
    parsed = parse_auth_results(
        "mx.example.org; dkim=fail header.d=example.net; dkim=pass header.d=example.com; "
        "dkim=fail header.d=example.org"
    )
    assert parsed.result("dkim") == "pass"
    assert parsed.properties["dkim"]["header.d"] == "example.com"


def test_none_and_missing() -> None:
    assert parse_auth_results("mx.example.org; none").results == {}
    assert not parse_auth_results(None).present


def test_topmost_header_is_used_by_default() -> None:
    msg = message_from_string(
        "Authentication-Results: mx.example.org; spf=fail\n"
        "Authentication-Results: forged.example.net; spf=pass\n\nbody"
    )
    assert auth_results(msg).result("spf") == "fail"


def test_trusted_id_selects_matching_header() -> None:
    msg = message_from_string(
        "Authentication-Results: other.example.net; spf=pass\n"
        "Authentication-Results: MX.example.org; spf=softfail\n\nbody"
    )
    assert auth_results(msg, "mx.example.org").result("spf") == "softfail"
    assert select_header(msg, "nobody.example.com") is None
