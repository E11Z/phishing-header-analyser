import json
from pathlib import Path

import pytest

from header_analyser.cli import main

EML = """\
Received: from relay.example.net (relay.example.net [203.0.113.5])
\tby mx.example.org with ESMTP; Tue, 01 Dec 2026 09:00:10 +0000
Received: from origin.example.net (origin.example.net [203.0.113.9])
\tby relay.example.net with ESMTP; Tue, 01 Dec 2026 09:00:20 +0000
Authentication-Results: mx.example.org; spf=fail; dkim=none; dmarc=fail
From: Example Bank <alerts@example.com>
Reply-To: collect@example.net
Subject: Verify your account

body
"""


@pytest.fixture
def eml(tmp_path: Path) -> Path:
    path = tmp_path / "test.eml"
    path.write_text(EML)
    return path


def test_text_report(eml: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert main([str(eml)]) == 0
    out = capsys.readouterr().out
    assert "1. origin.example.net [203.0.113.9] -> relay.example.net" in out
    assert "2. relay.example.net [203.0.113.5] -> mx.example.org" in out
    assert "(-10s)" in out
    assert "Verdict: LIKELY PHISHING" in out
    assert "Reply-To domain example.net differs" in out


def test_json_report(eml: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["--json", str(eml)]) == 0
    data = json.loads(capsys.readouterr().out)[0]
    assert data["verdict"]["label"] == "likely phishing"
    assert data["auth"]["results"]["dmarc"] == "fail"
    assert data["hops"][0]["timestamp"] == "2026-12-01T09:00:20+00:00"


def test_missing_file_returns_error(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert main([str(tmp_path / "nope.eml")]) == 2
    assert "not a file" in capsys.readouterr().err
