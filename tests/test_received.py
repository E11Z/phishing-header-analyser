from email import message_from_string

from header_analyser.received import parse_received, received_chain

RAW = """\
Received: from mx.example.org (mx.example.org [198.51.100.7])
\tby inbox.example.org with ESMTPS id ABC123
\tfor <alice@example.org>; Tue, 01 Dec 2026 09:00:05 +0000
Received: from sender.example.com (sender.example.com [192.0.2.10])
\tby mx.example.org with ESMTP id XYZ789; Tue, 01 Dec 2026 09:00:02 +0000
From: Bob <bob@example.com>
Subject: hi

body
"""


def test_parse_received_extracts_fields() -> None:
    hop = parse_received(
        "from sender.example.com (sender.example.com [192.0.2.10]) "
        "by mx.example.org with ESMTP id XYZ; Tue, 01 Dec 2026 09:00:02 +0000"
    )
    assert hop["from_host"] == "sender.example.com"
    assert hop["from_ip"] == "192.0.2.10"
    assert hop["by_host"] == "mx.example.org"
    assert hop["protocol"] == "ESMTP"
    assert hop["timestamp"].hour == 9


def test_keywords_inside_comments_are_ignored() -> None:
    hop = parse_received(
        "from a.example.com (helo from by.example.net) by b.example.com; "
        "Tue, 01 Dec 2026 09:00:02 +0000"
    )
    assert hop["from_host"] == "a.example.com"
    assert hop["by_host"] == "b.example.com"


def test_missing_date_is_none() -> None:
    hop = parse_received("by localhost.example.com with LMTP")
    assert hop["by_host"] == "localhost.example.com"
    assert hop["timestamp"] is None


def test_chain_is_ordered_oldest_first_with_delays() -> None:
    hops = received_chain(message_from_string(RAW))
    assert [h.from_host for h in hops] == ["sender.example.com", "mx.example.org"]
    assert [h.number for h in hops] == [1, 2]
    assert hops[0].delay_seconds is None
    assert hops[1].delay_seconds == 3


def test_no_received_headers() -> None:
    assert received_chain(message_from_string("From: a@example.com\n\nx")) == []
