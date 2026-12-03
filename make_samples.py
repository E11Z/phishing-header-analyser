"""Generate fake sample .eml files for trying out the analyser.

Every name, domain and IP here is reserved for documentation: example.com,
example.net, example.org (RFC 2606) and 192.0.2.0/24, 198.51.100.0/24,
203.0.113.0/24 (RFC 5737). Nothing points at a real host or person.

Usage: python make_samples.py [OUTPUT_DIR]     (default: samples/)
"""
from __future__ import annotations

import sys
from email.message import EmailMessage
from pathlib import Path

RECIPIENT = "alice@example.org"
INBOUND_MX = "mx.example.org"


def _received(src_host: str, src_ip: str, by_host: str, when: str) -> str:
    return f"from {src_host} ({src_host} [{src_ip}]) by {by_host} with ESMTPS for <{RECIPIENT}>; {when}"


def _base(received: list[str], auth: str, headers: dict[str, str], body: str) -> EmailMessage:
    msg = EmailMessage()
    # Servers prepend Received headers, so the list is written newest first
    for value in received:
        msg["Received"] = value
    msg["Authentication-Results"] = f"{INBOUND_MX}; {auth}"
    for name, value in headers.items():
        msg[name] = value
    msg["To"] = RECIPIENT
    msg["Date"] = "Tue, 01 Dec 2026 09:00:00 +0000"
    msg.set_content(body)
    return msg


def build_legitimate() -> EmailMessage:
    return _base(
        received=[
            _received("out.example.com", "192.0.2.10", INBOUND_MX, "Tue, 01 Dec 2026 09:00:04 +0000"),
            _received("app.example.com", "192.0.2.20", "out.example.com", "Tue, 01 Dec 2026 09:00:01 +0000"),
        ],
        auth=(
            "spf=pass smtp.mailfrom=bounce.example.com; "
            "dkim=pass header.d=example.com header.s=sel1; "
            "dmarc=pass header.from=example.com"
        ),
        headers={
            "Return-Path": "<bounce@bounce.example.com>",
            "From": "Example Store <orders@example.com>",
            "Subject": "Your order has shipped",
            "Message-ID": "<order-1001@example.com>",
        },
        body="Hi Alice,\n\nYour fake order #1001 has shipped.\n",
    )


def build_suspicious() -> EmailMessage:
    # Authentication passes but replies are steered to another domain
    return _base(
        received=[
            _received("mail.example.com", "198.51.100.30", INBOUND_MX, "Tue, 01 Dec 2026 09:10:03 +0000"),
        ],
        auth=(
            "spf=pass smtp.mailfrom=example.com; "
            "dkim=pass header.d=example.com header.s=sel1; "
            "dmarc=none header.from=example.com"
        ),
        headers={
            "Return-Path": "<billing@example.com>",
            "From": "Billing Team <billing@example.com>",
            "Reply-To": "billing-desk@example.net",
            "Subject": "Updated invoice details",
            "Message-ID": "<inv-2002@example.com>",
        },
        body="Hello,\n\nPlease reply with confirmation of the updated invoice.\n",
    )


def build_phishing() -> EmailMessage:
    # Spoofed bank sender: fails every check and hides its real domain.
    # The second hop's timestamp is earlier than the first, as forged chains often are.
    return _base(
        received=[
            _received("relay.example.net", "203.0.113.66", INBOUND_MX, "Tue, 01 Dec 2026 09:20:00 +0000"),
            _received("unknown.example.net", "203.0.113.99", "relay.example.net", "Tue, 01 Dec 2026 09:25:00 +0000"),
        ],
        auth=(
            "spf=fail smtp.mailfrom=example.net; "
            "dkim=fail header.d=example.net; "
            "dmarc=fail header.from=bank.example.com.example.net"
        ),
        headers={
            "Return-Path": "<mailer@bulk.example.com>",
            "From": '"security@bank.example.com" <security@bank.example.com.example.net>',
            "Reply-To": "verify@example.org",
            "Subject": "URGENT: Your account will be suspended",
            "Message-ID": "<abc123@example.net>",
        },
        body="Dear customer,\n\nThis is a FAKE training sample. Do not click anything.\n",
    )


SAMPLES = {
    "legitimate.eml": build_legitimate,
    "suspicious.eml": build_suspicious,
    "phishing.eml": build_phishing,
}


def write_samples(out_dir: Path) -> list[Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    written = []
    for name, build in SAMPLES.items():
        path = out_dir / name
        path.write_bytes(build().as_bytes())
        written.append(path)
    return written


def main(argv: list[str]) -> int:
    out_dir = Path(argv[0]) if argv else Path("samples")
    for path in write_samples(out_dir):
        print(f"wrote {path}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
