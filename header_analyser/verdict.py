"""Combine every check into a scored verdict with human-readable reasons."""
from __future__ import annotations

from dataclasses import dataclass, field

from .auth import METHODS, AuthResults
from .domains import SenderDomains, same_org
from .received import Hop

LEGITIMATE = "likely legitimate"
SUSPICIOUS = "suspicious"
PHISHING = "likely phishing"

# Points per result. DMARC weighs most because it already checks that the
# visible From domain lines up with a passing SPF or DKIM result.
_AUTH_POINTS = {
    "spf": {"fail": 2, "softfail": 1, "neutral": 1, "none": 1, "permerror": 1, "temperror": 0},
    "dkim": {"fail": 2, "neutral": 1, "none": 1, "policy": 1, "permerror": 1, "temperror": 0},
    "dmarc": {"fail": 3, "none": 1, "permerror": 1, "temperror": 0},
}
SUSPICIOUS_AT = 2
PHISHING_AT = 5


@dataclass
class Finding:
    points: int
    message: str


@dataclass
class Verdict:
    label: str
    score: int
    findings: list[Finding] = field(default_factory=list)


def auth_findings(auth: AuthResults) -> list[Finding]:
    if not auth.present:
        return [Finding(2, "No Authentication-Results header, so SPF, DKIM and DMARC cannot be confirmed")]

    findings = []
    for method in METHODS:
        outcome = auth.result(method)
        label = method.upper()
        if outcome is None:
            findings.append(Finding(1, f"{label} result missing from Authentication-Results"))
        elif outcome == "pass":
            findings.append(Finding(0, f"{label} passed"))
        else:
            points = _AUTH_POINTS[method].get(outcome, 1)
            findings.append(Finding(points, f"{label} result is '{outcome}'"))
    return findings


def domain_findings(domains: SenderDomains) -> list[Finding]:
    if domains.from_domain is None:
        return [Finding(2, "From header is missing or has no valid address")]

    findings = []
    if domains.reply_to_domain and not same_org(domains.from_domain, domains.reply_to_domain):
        # Replies go somewhere other than the apparent sender: classic lure
        findings.append(Finding(
            2, f"Reply-To domain {domains.reply_to_domain} differs from From domain {domains.from_domain}"
        ))
    if domains.return_path_domain and not same_org(domains.from_domain, domains.return_path_domain):
        # Mailing services legitimately use their own bounce domain, so this weighs less
        findings.append(Finding(
            1, f"Return-Path domain {domains.return_path_domain} differs from From domain {domains.from_domain}"
        ))
    if domains.display_name_domain and not same_org(domains.from_domain, domains.display_name_domain):
        findings.append(Finding(
            2, f"Display name shows {domains.display_name_domain} but the real address is at {domains.from_domain}"
        ))
    if not findings:
        findings.append(Finding(0, "From, Reply-To and Return-Path domains are consistent"))
    return findings


def received_findings(hops: list[Hop]) -> list[Finding]:
    if not hops:
        return [Finding(1, "No Received headers, so the delivery path cannot be traced")]
    backwards = [h.number for h in hops if h.delay_seconds is not None and h.delay_seconds < 0]
    if backwards:
        hop_list = ", ".join(str(n) for n in backwards)
        return [Finding(1, f"Received timestamps go backwards at hop {hop_list} (forged headers or clock skew)")]
    return []


def label_for(score: int) -> str:
    if score >= PHISHING_AT:
        return PHISHING
    if score >= SUSPICIOUS_AT:
        return SUSPICIOUS
    return LEGITIMATE


def assess(domains: SenderDomains, auth: AuthResults, hops: list[Hop]) -> Verdict:
    findings = auth_findings(auth) + domain_findings(domains) + received_findings(hops)
    score = sum(f.points for f in findings)
    return Verdict(label=label_for(score), score=score, findings=findings)
