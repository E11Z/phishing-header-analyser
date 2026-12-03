"""Turn the Received headers into an ordered list of hops."""
from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime
from email.message import Message
from email.utils import parsedate_to_datetime

# Comments like "(mail.example.net [192.0.2.10])" can contain words such as
# "from" or "by", so keywords are matched only after comments are removed.
_COMMENT_RE = re.compile(r"\([^()]*\)")
_KEYWORD_RE = re.compile(r"\b(from|by|with|id|for)\s+(\S+)", re.IGNORECASE)
_IP_RE = re.compile(r"\[(?:IPv6:)?([0-9A-Fa-f:.]+)\]")


@dataclass
class Hop:
    number: int
    from_host: str | None
    from_ip: str | None
    by_host: str | None
    protocol: str | None
    timestamp: datetime | None
    delay_seconds: float | None
    raw: str


def _strip_comments(text: str) -> str:
    # Loop so nested comments collapse from the inside out
    previous = None
    while previous != text:
        previous, text = text, _COMMENT_RE.sub(" ", text)
    return text


def _parse_date(text: str) -> datetime | None:
    try:
        return parsedate_to_datetime(text.strip())
    except (TypeError, ValueError, IndexError):
        return None


def parse_received(value: str) -> dict:
    """Split one Received header into its from, by, with and date parts."""
    raw = " ".join(value.split())
    # The date always follows the last semicolon (RFC 5321 section 4.4)
    clauses, _, date_text = raw.rpartition(";")
    if not clauses:
        clauses, date_text = raw, ""

    fields: dict[str, str] = {}
    for key, word in _KEYWORD_RE.findall(_strip_comments(clauses)):
        fields.setdefault(key.lower(), word.strip("<>"))

    # The relaying IP sits in the comment right after the "from" host
    from_part = clauses.split(" by ", 1)[0]
    ip_match = _IP_RE.search(from_part)

    return {
        "from_host": fields.get("from"),
        "from_ip": ip_match.group(1) if ip_match else None,
        "by_host": fields.get("by"),
        "protocol": fields.get("with"),
        "timestamp": _parse_date(date_text) if date_text else None,
        "raw": raw,
    }


def _delay(previous: datetime | None, current: datetime | None) -> float | None:
    if previous is None or current is None:
        return None
    try:
        return (current - previous).total_seconds()
    except TypeError:
        # One date had no timezone, so the two cannot be compared
        return None


def received_chain(msg: Message) -> list[Hop]:
    """Return hops from the original sender to the final mailbox."""
    values = [str(v) for v in msg.get_all("Received", [])]
    # Each server prepends its header, so the bottom one is the first hop
    values.reverse()

    hops: list[Hop] = []
    previous_time: datetime | None = None
    for number, value in enumerate(values, start=1):
        parts = parse_received(value)
        hops.append(
            Hop(
                number=number,
                delay_seconds=_delay(previous_time, parts["timestamp"]),
                **parts,
            )
        )
        previous_time = parts["timestamp"]
    return hops
