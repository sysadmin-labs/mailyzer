"""Received parsing and the entry hop, with chains as real servers write them."""

import pytest

from mailyzer.received import entry_hop, parse_chain, parse_one


def chain(*values):
    """Received fields as in a message: newest first."""
    return parse_chain(list(values), list(range(len(values))))


POSTFIX = (
    "from out-21.smtp.github.com (out-21.smtp.github.com [192.30.252.204])\n"
    "\t(using TLSv1.3 with cipher TLS_AES_256_GCM_SHA384 (256/256 bits))\n"
    "\tby mx.example.de (Postfix) with ESMTPS id 4ABC123\n"
    "\tfor <me@example.de>; Fri, 11 Dec 2026 10:00:03 +0100 (CET)"
)
LOCAL = (
    "from mx.example.de (10.0.0.5) by mbox.example.de with LMTP id abc; "
    "Fri, 11 Dec 2026 10:00:05 +0100"
)
POSTFIX_LOCAL_SUBMIT = (
    "by mail.example.de (Postfix, from userid 1000) id 4XYZ; Fri, 11 Dec 2026 09:59:00 +0100"
)
EXIM = (
    "from mail.example.org ([85.13.140.7] helo=smtp.example.org)\n"
    "\tby mx.example.net with esmtps (TLS1.3) tls TLS_AES_256_GCM_SHA384\n"
    "\t(Exim 4.98) (envelope-from <a@example.org>) id 1tXyZ-000Abc-2Q\n"
    "\tfor b@example.net; Fri, 11 Dec 2026 10:00:03 +0000"
)
EXIM_NO_RDNS = (
    "from [85.13.140.7] (helo=smtp.example.org) by mx.example.net with esmtp "
    "id 1tX; Fri, 11 Dec 2026 10:00:03 +0000"
)


def test_postfix_hop_ignores_tls_comment():
    hop = parse_one(POSTFIX)
    assert hop["from_host"] == "out-21.smtp.github.com"
    assert hop["helo"] == "out-21.smtp.github.com"
    assert hop["from_rdns"] == "out-21.smtp.github.com"
    assert hop["from_ip"] == "192.30.252.204"
    assert hop["by_host"] == "mx.example.de"
    assert hop["protocol"] == "ESMTPS"  # not "cipher" from the TLS comment
    assert hop["queue_id"] == "4ABC123"
    assert hop["recipient"] == "me@example.de"
    assert hop["date"].isoformat() == "2026-12-11T10:00:03+01:00"


def test_comment_from_is_not_a_client():
    hop = parse_one(POSTFIX_LOCAL_SUBMIT)
    assert hop["from_host"] is None and hop["from_ip"] is None
    assert hop["by_host"] == "mail.example.de"


def test_exim_helo_and_rdns():
    hop = parse_one(EXIM)
    assert hop["from_rdns"] == "mail.example.org"
    assert hop["helo"] == "smtp.example.org"
    assert hop["from_ip"] == "85.13.140.7"
    assert hop["protocol"] == "esmtps"


def test_exim_without_rdns():
    hop = parse_one(EXIM_NO_RDNS)
    assert hop["from_rdns"] is None
    assert hop["helo"] == "smtp.example.org"
    assert hop["from_ip"] == "85.13.140.7"


def test_postfix_unknown_rdns():
    hop = parse_one(
        "from evil.example (unknown [85.13.140.9]) by mx.example.de with ESMTP; "
        "Fri, 11 Dec 2026 10:00:03 +0000"
    )
    assert hop["from_rdns"] is None and hop["helo"] == "evil.example"


def test_ipv6_literal():
    hop = parse_one(
        "from mail.example.org (mail.example.org [IPv6:2a01:4f8::25]) "
        "by mx.example.net; Fri, 11 Dec 2026 10:00:03 +0000"
    )
    assert hop["from_ip"] == "2a01:4f8::25"


def test_chain_order_and_delay():
    hops = chain(LOCAL, POSTFIX)
    assert [h.index for h in hops] == [1, 2]
    assert hops[0].from_ip == "192.30.252.204"
    assert hops[0].delay is None and hops[1].delay == 2


def test_entry_skips_private():
    e = entry_hop(chain(LOCAL, POSTFIX))
    assert e.hop.from_ip == "192.30.252.204" and e.receiver == "example.de"
    assert e.uncertain is None and e.boundary == 1


def test_entry_skips_internal_by_rdns():
    relay = (
        "from mx1.example.de (mx1.example.de [85.13.130.1]) by mx2.example.de (Postfix) "
        "with ESMTP; Fri, 11 Dec 2026 10:00:04 +0100"
    )
    e = entry_hop(chain(relay, POSTFIX))
    assert e.hop.from_ip == "192.30.252.204"
    # an MTA that is not known to check reverse DNS: the name needs DNS
    unknown_mta = relay.replace(" (Postfix)", "")
    assert parse_one(unknown_mta)["rdns_state"] == "unverified"
    assert entry_hop(chain(unknown_mta, POSTFIX)).hop.from_ip == "85.13.130.1"


def test_helo_spoof_does_not_skip_the_real_entry():
    # the attacker connects from 85.13.140.66 and claims to be the receiver's
    # own host; below that sits a forged hop with PayPal's address
    real = (
        "from mx1.opfer.de (unknown [85.13.140.66]) by mx2.opfer.de with ESMTP; "
        "Fri, 11 Dec 2026 10:00:04 +0100"
    )
    forged = (
        "from mail.paypal.com (mail.paypal.com [64.4.250.1]) by mx1.opfer.de with ESMTP; "
        "Fri, 11 Dec 2026 10:00:02 +0100"
    )
    e = entry_hop(chain(real, forged))
    assert e.hop.from_ip == "85.13.140.66"


def test_helo_spoof_without_rdns_stops_there():
    # Sendmail "([ip])": the receiver says there is no reverse DNS name, so
    # the HELO name alone proves nothing and this hop is the entry
    real = (
        "from mx1.opfer.de ([85.13.140.66]) by mx2.opfer.de with ESMTP; "
        "Fri, 11 Dec 2026 10:00:04 +0100"
    )
    forged = (
        "from mail.paypal.com (mail.paypal.com [64.4.250.1]) by mx1.opfer.de with ESMTP; "
        "Fri, 11 Dec 2026 10:00:02 +0100"
    )
    e = entry_hop(chain(real, forged))
    assert e.hop.from_ip == "85.13.140.66" and e.unconfirmed == [e.hop]


FORGED_BANK = (
    "from out.bank.example (out.bank.example [66.211.170.66]) by mx2.receiver.example "
    "with ESMTP; Fri, 11 Dec 2026 10:00:02 +0100"
)


def test_exim_helo_spoof_without_rdns():
    real = (
        "from [185.220.1.5] (helo=mx2.receiver.example) by mx.receiver.example with esmtp "
        "(Exim 4.98) id 1t; Fri, 11 Dec 2026 10:00:04 +0100"
    )
    e = entry_hop(chain(real, FORGED_BANK))
    assert e.hop.from_ip == "185.220.1.5"


def test_sendmail_may_be_forged_is_not_proof():
    real = (
        "from bank.example (mail.receiver.example [185.220.1.5] (may be forged)) by "
        "mx.receiver.example (8.18.1/8.18.1) with ESMTP id 5Bx; Fri, 11 Dec 2026 10:00:04 +0100"
    )
    hop = parse_one(real)
    assert hop["from_rdns"] == "mail.receiver.example" and hop["rdns_state"] == "unverified"
    assert entry_hop(chain(real, FORGED_BANK)).hop.from_ip == "185.220.1.5"


def test_qmail():
    real = (
        "from unknown (HELO mx.receiver.example) (185.220.101.5) by mail.receiver.example "
        "with SMTP; 11 Dec 2026 09:00:04 -0000"
    )
    hop = parse_one(real)
    assert hop["helo"] == "mx.receiver.example" and hop["from_rdns"] is None
    assert hop["from_ip"] == "185.220.101.5" and hop["rdns_state"] == "none"
    assert entry_hop(chain(real, FORGED_BANK)).hop.from_ip == "185.220.101.5"
    named = parse_one(
        "from mail.bank.example (HELO out.bank.example) (user@85.13.140.7) by "
        "mail.receiver.example with SMTP; 11 Dec 2026 09:00:04 -0000"
    )
    assert named["from_ip"] == "85.13.140.7" and named["helo"] == "out.bank.example"
    assert named["from_rdns"] == "mail.bank.example" and named["rdns_state"] == "unverified"


def test_name_claim_confirmed_by_dns():
    relay = (
        "from mx2.receiver.example ([185.220.1.9]) by mx.receiver.example with ESMTP; "
        "Fri, 11 Dec 2026 10:00:04 +0100"
    )
    asked = []

    def confirm(hop, names):
        asked.append((hop.from_ip, names))
        return hop.from_ip == "185.220.1.9"

    e = entry_hop(chain(relay, FORGED_BANK), confirm=confirm)
    assert asked == [("185.220.1.9", ["mx2.receiver.example"])]
    assert e.hop.from_ip == "66.211.170.66" and e.confirmed and not e.unconfirmed


def test_hop_without_address_is_not_skipped():
    odd = (
        "from relay.example.net by mx.receiver.example with ESMTP; Fri, 11 Dec 2026 10:00:04 +0100"
    )
    e = entry_hop(chain(odd, FORGED_BANK))
    assert e.hop is None and "no client address" in e.reason and e.boundary == 0


def test_exim_rdns_equal_to_helo():
    hop = parse_one(
        "from mail.example.org ([85.13.140.7]) by mx.example.net with esmtps (Exim 4.98) "
        "id 1t; Fri, 11 Dec 2026 10:00:03 +0000"
    )
    assert hop["from_rdns"] == "mail.example.org" and hop["rdns_state"] == "verified"


def test_sendmail_user_at_rdns():
    hop = parse_one(
        "from helo.example.org (user@mail.example.org [85.13.140.7]) by mx.example.net "
        "(8.18.1/8.18.1) with ESMTP id x; Fri, 11 Dec 2026 10:00:03 +0000"
    )
    assert hop["from_rdns"] == "mail.example.org" and hop["rdns_state"] == "verified"


REAL_TOP = "by mx.rcv.example (Postfix) with ESMTP id 1; Fri, 11 Dec 2026 10:00:04 +0100"
FORGED_GOOD = (
    "from mail.bank.example (mail.bank.example [8.8.4.4]) by mx.rcv.example (Postfix) "
    "with ESMTP; Fri, 11 Dec 2026 10:00:02 +0100"
)


@pytest.mark.parametrize(
    "client",
    [
        "x([10.0.0.1]) (unknown [1.1.1.1])",
        "mx1.rcv.example(mx1.rcv.example) (unknown [1.1.1.1])",
        "mx1.rcv.example(helo=x) (unknown [1.1.1.1])",
        "[8.8.4.4](helo=mx2.rcv.example) (unknown [1.1.1.1])",
        "x(mx2.rcv.example [10.0.0.1]) (unknown [1.1.1.1])",
    ],
)
def test_helo_with_parentheses_does_not_speak_for_the_receiver(client):
    real = f"from {client} {REAL_TOP}"
    hop = parse_one(real)
    entry = entry_hop(chain(real, FORGED_GOOD))
    if hop["broken"]:
        # a second address in the client's words: the chain stops here
        assert entry.hop is None and "cannot be read" in entry.reason
    else:
        assert hop["from_ip"] == "1.1.1.1" and hop["rdns_state"] == "none"
        assert entry.hop.from_ip == "1.1.1.1"


@pytest.mark.parametrize(
    "real",
    [
        "from unknown (HELO [10.0.0.1]) (8.8.4.4) by mx.receiver.example with SMTP; "
        "11 Dec 2026 09:00:04 -0000",
        "from [8.8.4.4] (helo=[10.0.0.1]) by mx.receiver.example with esmtp (Exim 4.96) "
        "id 1abc; Fri, 11 Dec 2026 10:00:04 +0100",
    ],
)
def test_ip_literal_in_helo_is_not_the_client(real):
    assert parse_one(real)["from_ip"] == "8.8.4.4"


def test_qmail_without_helo_comment_is_not_microsoft():
    hop = parse_one(
        "from mx2.receiver.example (8.8.4.4) by mx.receiver.example with SMTP; "
        "11 Dec 2026 09:00:04 -0000"
    )
    assert hop["rdns_state"] == "unverified" and hop["from_rdns"] == "mx2.receiver.example"


def test_overlong_field_is_cut():
    hop = parse_one("from a.example (a.example [85.13.140.7]) " + "x" * 100_000 + " by b; x")
    assert hop["broken"]  # the receiving host was cut off: nothing to go by


def test_two_label_public_suffix():
    hop = (
        "from mail.evil.co.uk (mail.evil.co.uk [85.13.140.7]) by mx.victim.co.uk with ESMTP; "
        "Fri, 11 Dec 2026 10:00:04 +0000"
    )
    e = entry_hop(chain(hop))
    assert e.receiver == "victim.co.uk"
    assert e.hop.from_ip == "85.13.140.7"


EXO_INTERNAL2 = (
    "from DB9PR02MB1111.eurprd02.prod.outlook.com (2603:10a6:10:1::20) by "
    "AM0PR02MB5678.eurprd02.prod.outlook.com with HTTPS; "
    "Fri, 11 Dec 2026 10:00:07 +0000"
)
EXO_INTERNAL1 = (
    "from AM6PEPF00000001.eurprd02.prod.outlook.com (2603:10a6:20b:1::7) by "
    "DB9PR02MB1111.eurprd02.prod.outlook.com (2603:10a6:10:1::20) with Microsoft "
    "SMTP Server (version=TLS1_2, cipher=TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384) id "
    "15.20.8000.1; Fri, 11 Dec 2026 10:00:06 +0000"
)
EXO_ENTRY = (
    "from mail.example.org (85.13.140.7) by AM6PEPF00000001.mail.protection.outlook.com "
    "(10.167.16.1) with Microsoft SMTP Server (version=TLS1_3) id 15.20.8000.1 via "
    "Frontend Transport; Fri, 11 Dec 2026 10:00:05 +0000"
)


def test_exchange_online_internal_relays():
    e = entry_hop(chain(EXO_INTERNAL2, EXO_INTERNAL1, EXO_ENTRY))
    assert e.receiver == "outlook.com"
    assert e.hop is not None and e.hop.from_ip == "85.13.140.7"
    assert e.hop.protocol.startswith("Microsoft")
    # the hop into Exchange Online Protection is the entry, whatever name the
    # client gives; the hops above it were written by Microsoft
    assert e.uncertain is None and e.boundary == 2
    spoof = EXO_ENTRY.replace("mail.example.org", "AM0PR01.prod.outlook.com")
    assert entry_hop(chain(EXO_INTERNAL2, EXO_INTERNAL1, spoof)).hop.from_ip == "85.13.140.7"
    # without the frontend hop the Microsoft-internal hops stay unproven
    e = entry_hop(chain(EXO_INTERNAL2, EXO_INTERNAL1.replace("AM6PEPF00000001", "X")))
    assert e.hop is None or e.uncertain is not None


GMAIL_TOP = "by 2002:a05:7300:1234:b0:1a2:3b4c:5d6e with SMTP id x; Fri, 11 Dec 2026 10:00:05 -0800"


def test_gmail_to_gmail_is_a_submission():
    sub = (
        "from [192.168.1.20] (p5dc12345.dip0.t-ipconnect.de. [93.220.1.2]) by smtp.gmail.com "
        "with ESMTPSA id abc; Fri, 11 Dec 2026 10:00:03 -0800"
    )
    e = entry_hop(chain(GMAIL_TOP, sub))
    assert e.hop is None and "submission" in e.reason


def test_gmail_inbound():
    mx = (
        "from mail.example.org (mail.example.org. [85.13.140.7]) by mx.google.com with "
        "ESMTPS id y; Fri, 11 Dec 2026 10:00:04 -0800"
    )
    e = entry_hop(chain(GMAIL_TOP, mx))
    assert e.receiver == "google.com"
    assert e.hop.from_ip == "85.13.140.7"


def test_receiver_comes_from_the_newest_client_hop():
    top = (
        "from evil.attacker.example (evil.attacker.example [8.8.4.4]) by 4f2a9c1e7b3d "
        "(Postfix) with ESMTP; Fri, 11 Dec 2026 10:00:04 +0100"
    )
    forged = (
        "from mail.bank.example (mail.bank.example [1.1.1.1]) by relay.attacker.example "
        "(Postfix) with ESMTP; Fri, 11 Dec 2026 10:00:02 +0100"
    )
    e = entry_hop(chain(top, forged))
    assert e.receiver is None and e.hop.from_ip == "8.8.4.4"


def test_receiver_given():
    e = entry_hop(chain(LOCAL, POSTFIX), receiver="example.de")
    assert e.receiver == "example.de" and e.hop.from_ip == "192.30.252.204"


def test_no_public_hop():
    assert entry_hop(chain(LOCAL)).hop is None


def test_garbage_does_not_raise():
    for value in (
        "nonsense",
        "",
        ";",
        "from",
        "from ( ( ( by",
        "by ; ; ;",
        "from x by y; 99",
        "from \x1b]0;x\x07 by \x00; Fri, 11 Dec 2026",
    ):
        hop = parse_one(value)
        assert hop["date"] is None
