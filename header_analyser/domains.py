"""Extract and compare the sender domains a recipient might trust."""
from __future__ import annotations

import re
from dataclasses import dataclass
from email.header import decode_header, make_header
from email.message import Message
from email.utils import parseaddr

# Without the full Public Suffix List (not in the standard library) we only
# know these common two-label suffixes. Anything else uses the last two labels.
_TWO_LABEL_SUFFIXES = {
    "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au",
    "co.nz", "co.jp", "co.in", "com.br", "com.cn", "co.za",
}
_EMBEDDED_ADDRESS_RE = re.compile(r"[\w.+-]+@([\w-]+(?:\.[\w-]+)+)")


@dataclass
class SenderDomains:
    from_address: str | None
    from_display: str | None
    from_domain: str | None
    reply_to_domain: str | None
    return_path_domain: str | None
    display_name_domain: str | None


def _decode(value: str) -> str:
    # Phishers often hide display names in =?utf-8?...?= encoded words
    try:
        return str(make_header(decode_header(value)))
    except (UnicodeDecodeError, LookupError, ValueError):
        return value


def domain_of(address: str | None) -> str | None:
    if not address or "@" not in address:
        return None
    domain = address.rsplit("@", 1)[1].strip().strip(">").rstrip(".").lower()
    return domain or None


def org_domain(domain: str | None) -> str | None:
    """Reduce mail.example.com to example.com so subdomains still match."""
    if not domain:
        return None
    labels = domain.split(".")
    keep = 3 if ".".join(labels[-2:]) in _TWO_LABEL_SUFFIXES else 2
    return ".".join(labels[-keep:])


def _address(msg: Message, header: str) -> tuple[str, str]:
    value = msg.get(header)
    if value is None:
        return "", ""
    # Decode after splitting: a decoded name may itself contain "<...>"
    display, address = parseaddr(str(value))
    return _decode(display), address


def sender_domains(msg: Message) -> SenderDomains:
    display, from_addr = _address(msg, "From")
    _, reply_to = _address(msg, "Reply-To")
    _, return_path = _address(msg, "Return-Path")

    # "PayPal <support@example.com>" style lures put a trusted-looking
    # address in the display name while the real address is elsewhere
    embedded = _EMBEDDED_ADDRESS_RE.search(display)

    return SenderDomains(
        from_address=from_addr or None,
        from_display=display or None,
        from_domain=domain_of(from_addr),
        reply_to_domain=domain_of(reply_to),
        return_path_domain=domain_of(return_path),
        display_name_domain=embedded.group(1).lower() if embedded else None,
    )


def same_org(a: str | None, b: str | None) -> bool:
    return org_domain(a) == org_domain(b)
