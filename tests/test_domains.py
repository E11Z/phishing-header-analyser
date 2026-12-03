from email import message_from_string

from header_analyser.domains import domain_of, org_domain, same_org, sender_domains


def test_domain_of() -> None:
    assert domain_of("Bob@Mail.Example.COM") == "mail.example.com"
    assert domain_of("not-an-address") is None
    assert domain_of(None) is None


def test_org_domain_handles_subdomains_and_two_label_suffixes() -> None:
    assert org_domain("mail.example.com") == "example.com"
    assert org_domain("bounce.shop.example.co.uk") == "example.co.uk"
    assert org_domain(None) is None


def test_same_org() -> None:
    assert same_org("news.example.com", "example.com")
    assert not same_org("example.com", "example.net")


def test_sender_domains_reads_all_three_headers() -> None:
    msg = message_from_string(
        "Return-Path: <bounce@mailer.example.net>\n"
        "From: Bob <bob@example.com>\n"
        "Reply-To: help@example.org\n\nbody"
    )
    domains = sender_domains(msg)
    assert domains.from_domain == "example.com"
    assert domains.reply_to_domain == "example.org"
    assert domains.return_path_domain == "mailer.example.net"
    assert domains.display_name_domain is None


def test_address_hidden_in_display_name_is_found() -> None:
    msg = message_from_string(
        'From: "security@bank.example.com" <x@attacker.example.net>\n\nbody'
    )
    domains = sender_domains(msg)
    assert domains.display_name_domain == "bank.example.com"
    assert domains.from_domain == "attacker.example.net"


def test_encoded_display_name_is_decoded() -> None:
    msg = message_from_string(
        "From: =?utf-8?q?Support_=3Csupport=40example=2Ecom=3E?= "
        "<x@example.net>\n\nbody"
    )
    assert sender_domains(msg).display_name_domain == "example.com"


def test_missing_headers_give_none() -> None:
    domains = sender_domains(message_from_string("Subject: hi\n\nbody"))
    assert domains.from_domain is None
    assert domains.reply_to_domain is None
