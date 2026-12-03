"""Read SPF, DKIM and DMARC results from Authentication-Results (RFC 8601)."""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from email.message import Message

METHODS = ("spf", "dkim", "dmarc")
_COMMENT_RE = re.compile(r"\([^()]*\)")
_RESULT_RE = re.compile(r"^\s*(spf|dkim|dmarc)\s*=\s*([\w-]+)(.*)$", re.IGNORECASE)
_PROPERTY_RE = re.compile(r"\b([\w-]+\.[\w-]+)\s*=\s*([^\s;]+)")


@dataclass
class AuthResults:
    present: bool = False
    authserv_id: str | None = None
    results: dict[str, str] = field(default_factory=dict)
    # e.g. {"dkim": {"header.d": "example.com"}} so the report can show who signed
    properties: dict[str, dict[str, str]] = field(default_factory=dict)
    raw: str | None = None

    def result(self, method: str) -> str | None:
        return self.results.get(method)


def _strip_comments(text: str) -> str:
    previous = None
    while previous != text:
        previous, text = text, _COMMENT_RE.sub(" ", text)
    return text


def _authserv_id(value: str) -> str | None:
    first = _strip_comments(value).split(";", 1)[0].split()
    return first[0].lower() if first else None


def select_header(msg: Message, trusted_id: str | None = None) -> str | None:
    """Pick the Authentication-Results header we can actually trust.

    Anyone can write an Authentication-Results header into the message they
    send, so only the one added by our own receiving server counts. That
    server adds its header last, which puts it at the top of the message.
    """
    values = [" ".join(str(v).split()) for v in msg.get_all("Authentication-Results", [])]
    if trusted_id:
        values = [v for v in values if _authserv_id(v) == trusted_id.lower()]
    return values[0] if values else None


def _merge(results: dict[str, str], method: str, outcome: str) -> None:
    # A message can carry several DKIM signatures; one valid one is enough
    if results.get(method) != "pass":
        results[method] = outcome


def parse_auth_results(value: str | None) -> AuthResults:
    if value is None:
        return AuthResults()

    parsed = AuthResults(present=True, authserv_id=_authserv_id(value), raw=value)
    # The first segment is the server id; each following one is a method result
    for segment in _strip_comments(value).split(";")[1:]:
        match = _RESULT_RE.match(segment)
        if not match:
            continue
        method, outcome, rest = match.group(1).lower(), match.group(2).lower(), match.group(3)
        _merge(parsed.results, method, outcome)
        if parsed.results[method] == outcome:
            parsed.properties[method] = dict(_PROPERTY_RE.findall(rest))
    return parsed


def auth_results(msg: Message, trusted_id: str | None = None) -> AuthResults:
    return parse_auth_results(select_header(msg, trusted_id))
