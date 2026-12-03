from datetime import datetime, timezone

from header_analyser.auth import parse_auth_results
from header_analyser.domains import SenderDomains
from header_analyser.received import Hop
from header_analyser.verdict import LEGITIMATE, PHISHING, SUSPICIOUS, assess, label_for


def make_domains(**overrides) -> SenderDomains:
    values = dict(
        from_address="bob@example.com", from_display="Bob", from_domain="example.com",
        reply_to_domain=None, return_path_domain="example.com", display_name_domain=None,
    )
    values.update(overrides)
    return SenderDomains(**values)


def make_hop(number: int, delay: float | None) -> Hop:
    return Hop(number, "a.example.com", None, "b.example.com", "ESMTP",
               datetime(2026, 12, 1, tzinfo=timezone.utc), delay, "")


ALL_PASS = parse_auth_results("mx.example.org; spf=pass; dkim=pass; dmarc=pass")
ALL_FAIL = parse_auth_results("mx.example.org; spf=fail; dkim=fail; dmarc=fail")


def test_clean_message_is_legitimate() -> None:
    verdict = assess(make_domains(), ALL_PASS, [make_hop(1, None)])
    assert verdict.label == LEGITIMATE
    assert verdict.score == 0


def test_subdomain_return_path_is_not_a_mismatch() -> None:
    verdict = assess(make_domains(return_path_domain="bounce.example.com"), ALL_PASS, [make_hop(1, None)])
    assert verdict.score == 0


def test_reply_to_mismatch_alone_is_suspicious() -> None:
    verdict = assess(make_domains(reply_to_domain="example.net"), ALL_PASS, [make_hop(1, None)])
    assert verdict.label == SUSPICIOUS
    assert any("Reply-To" in f.message for f in verdict.findings)


def test_failed_auth_and_mismatches_is_phishing() -> None:
    verdict = assess(
        make_domains(reply_to_domain="example.net", display_name_domain="bank.example.org"),
        ALL_FAIL, [make_hop(1, None)],
    )
    assert verdict.label == PHISHING
    messages = " ".join(f.message for f in verdict.findings)
    assert "DMARC result is 'fail'" in messages
    assert "Display name" in messages


def test_missing_auth_header_and_received_add_points() -> None:
    verdict = assess(make_domains(), parse_auth_results(None), [])
    assert verdict.score == 3
    assert verdict.label == SUSPICIOUS


def test_backwards_timestamps_are_flagged() -> None:
    verdict = assess(make_domains(), ALL_PASS, [make_hop(1, None), make_hop(2, -600)])
    assert any("backwards at hop 2" in f.message for f in verdict.findings)


def test_thresholds() -> None:
    assert label_for(1) == LEGITIMATE
    assert label_for(2) == SUSPICIOUS
    assert label_for(4) == SUSPICIOUS
    assert label_for(5) == PHISHING
