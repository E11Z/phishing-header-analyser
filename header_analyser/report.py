"""Load an .eml file, run every check and format the result."""
from __future__ import annotations

from dataclasses import asdict, dataclass
from email import message_from_binary_file, policy
from pathlib import Path

from .auth import METHODS, AuthResults, auth_results
from .domains import SenderDomains, sender_domains
from .received import Hop, received_chain
from .verdict import Verdict, assess


@dataclass
class Analysis:
    path: str
    subject: str | None
    hops: list[Hop]
    domains: SenderDomains
    auth: AuthResults
    verdict: Verdict


def analyse_file(path: Path, trusted_id: str | None = None) -> Analysis:
    # compat32 is lenient with malformed headers, which phishing mail often has
    with path.open("rb") as handle:
        msg = message_from_binary_file(handle, policy=policy.compat32)

    hops = received_chain(msg)
    domains = sender_domains(msg)
    auth = auth_results(msg, trusted_id)
    subject = msg.get("Subject")
    return Analysis(
        path=str(path),
        subject=str(subject) if subject is not None else None,
        hops=hops,
        domains=domains,
        auth=auth,
        verdict=assess(domains, auth, hops),
    )


def _format_hop(hop: Hop) -> list[str]:
    source = hop.from_host or "(unknown)"
    if hop.from_ip:
        source += f" [{hop.from_ip}]"
    when = hop.timestamp.isoformat() if hop.timestamp else "no date"
    delay = f"  ({hop.delay_seconds:+.0f}s)" if hop.delay_seconds is not None else ""
    lines = [f"  {hop.number}. {source} -> {hop.by_host or '(unknown)'}"]
    lines.append(f"     via {hop.protocol or '?'} at {when}{delay}")
    return lines


def _section(title: str) -> list[str]:
    return ["", title, "-" * len(title)]


def format_report(analysis: Analysis) -> str:
    d, auth, verdict = analysis.domains, analysis.auth, analysis.verdict
    lines = [f"File:    {analysis.path}", f"Subject: {analysis.subject or '(none)'}"]

    lines += _section("Received chain (first hop to last)")
    if analysis.hops:
        for hop in analysis.hops:
            lines += _format_hop(hop)
    else:
        lines.append("  (no Received headers)")

    lines += _section("Sender domains")
    lines.append(f"  From:        {d.from_address or '(missing)'}  [{d.from_domain or '-'}]")
    if d.from_display:
        lines.append(f"  Display:     {d.from_display}")
    lines.append(f"  Reply-To:    {d.reply_to_domain or '(not set)'}")
    lines.append(f"  Return-Path: {d.return_path_domain or '(not set)'}")

    lines += _section("Authentication results")
    if auth.present:
        lines.append(f"  Reported by: {auth.authserv_id}")
        for method in METHODS:
            props = " ".join(f"{k}={v}" for k, v in auth.properties.get(method, {}).items())
            lines.append(f"  {method.upper():<6} {auth.result(method) or 'missing':<10} {props}".rstrip())
    else:
        lines.append("  (no Authentication-Results header)")

    lines += _section(f"Verdict: {verdict.label.upper()} (score {verdict.score})")
    for finding in verdict.findings:
        marker = f"+{finding.points}" if finding.points else " ok"
        lines.append(f"  [{marker}] {finding.message}")
    return "\n".join(lines)


def to_dict(analysis: Analysis) -> dict:
    data = asdict(analysis)
    for hop in data["hops"]:
        hop["timestamp"] = hop["timestamp"].isoformat() if hop["timestamp"] else None
    return data
