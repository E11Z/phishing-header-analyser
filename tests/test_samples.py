import re
from pathlib import Path

import pytest

from header_analyser.report import analyse_file
from header_analyser.verdict import LEGITIMATE, PHISHING, SUSPICIOUS
from make_samples import write_samples

SAFE_DOMAIN_RE = re.compile(r"(^|\.)example\.(com|net|org)$")
DOC_IP_RE = re.compile(r"^(192\.0\.2|198\.51\.100|203\.0\.113)\.\d{1,3}$")


@pytest.fixture(scope="module")
def samples(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Path]:
    # Generated fresh for every run; nothing is read from the repo
    out = tmp_path_factory.mktemp("samples")
    return {p.name: p for p in write_samples(out)}


@pytest.mark.parametrize(
    "name, expected",
    [("legitimate.eml", LEGITIMATE), ("suspicious.eml", SUSPICIOUS), ("phishing.eml", PHISHING)],
)
def test_sample_verdicts(samples: dict[str, Path], name: str, expected: str) -> None:
    assert analyse_file(samples[name]).verdict.label == expected


def test_phishing_sample_flags_every_category(samples: dict[str, Path]) -> None:
    messages = " ".join(f.message for f in analyse_file(samples["phishing.eml"]).verdict.findings)
    for expected in ("SPF", "DKIM", "DMARC", "Reply-To", "Return-Path", "Display name", "backwards"):
        assert expected in messages


def test_samples_use_only_reserved_domains_and_ips(samples: dict[str, Path]) -> None:
    for path in samples.values():
        text = path.read_text()
        for domain in re.findall(r"@([\w.-]+\w)", text):
            assert SAFE_DOMAIN_RE.search(domain), domain
        for ip in re.findall(r"\[([\d.]+)\]", text):
            assert DOC_IP_RE.match(ip), ip
