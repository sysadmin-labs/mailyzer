"""Whole-message analysis: trust boundary, findings, hostile input."""

import json

import pytest

from mailyzer.analyze import analyze
from mailyzer.message import Address, bare_address, load
from mailyzer.render import render
from mailyzer.util import a_label, org_guess, safe


def ids(report):
    return {f["id"] for f in report["findings"]}


def run(raw, dns=None, **kw):
    return analyze(load(raw), dns, **kw)


SPOOF = (
    b"Return-Path: <bounce@mailer.example.com>\n"
    b"Received: from mx.internal (10.0.0.5) by mbox.example.net with LMTP;"
    b" Fri, 11 Dec 2026 10:00:05 +0100\n"
    b"Received: from relay.example.com (relay.example.com [85.13.140.7])\n"
    b"\tby mx.example.net (Postfix) with ESMTPS id 4XYZ;\n"
    b"\tFri, 11 Dec 2026 10:00:03 +0100\n"
    b'From: "Bank <service@bank.example>" <alerts@bank-example.example>\n'
    b"Reply-To: collect@elsewhere.example\n"
    b"To: victim@example.net\n"
    b"Subject: =?UTF-8?Q?Kontosperrung_=E2=80=93_jetzt_handeln?=\n"
    b"Date: Fri, 11 Dec 2026 10:30:00 +0100\n"
    b"Message-ID: <x@relay.example.com>\n"
    b"\n"
    b"Body\n"
)


# message loading


def test_subject_is_decoded():
    assert load(SPOOF).get("Subject") == "Kontosperrung – jetzt handeln"


def test_eight_bit_header_does_not_crash():
    raw = b"From: a@example.org\nSubject: Rechnung f\xfcr Sie \xe2\x82\xac\n\nx\n"
    mail = load(raw)
    # not valid UTF-8 as a whole, so the bytes are read as Latin-1
    assert mail.get("Subject") == "Rechnung f\xfcr Sie \xe2\x82\xac"
    report = run(raw)
    json.dumps(report, ensure_ascii=True)
    render(report)


def test_eight_bit_utf8_header():
    raw = "From: a@example.org\nSubject: Grüße\n\nx\n".encode()
    assert load(raw).get("Subject") == "Grüße"


def test_mbox_line_is_removed():
    mail = load(b"From alice@example.org Fri Dec 11 10:00:00 2026\nFrom: a@example.org\n\nx\n")
    assert mail.mbox_line and mail.raw.startswith(b"From: ")


def test_address_without_at_has_no_domain():
    assert Address("", "postmaster").domain == ""
    assert Address("", "a@").domain == ""


def test_return_path_missing_vs_null():
    assert bare_address(None) is None
    assert bare_address("<>") == ""
    assert bare_address("<a@example.org>") == "a@example.org"


def test_attached_message():
    raw = (
        b"From: report@example.net\nMIME-Version: 1.0\n"
        b'Content-Type: multipart/mixed; boundary="b"\n\n--b\nContent-Type: text/plain\n\n'
        b"see attached\n--b\nContent-Type: message/rfc822\n\n"
        b"From: phisher@evil.example\nSubject: inner\n\nbody\n--b--\n"
    )
    mail = load(raw)
    assert len(mail.attached()) == 1
    assert load(mail.attached_message(1)).get("Subject") == "inner"
    assert mail.attached_message(2) is None
    assert "attached_message" in ids(run(raw))


# helpers


def test_safe_escapes_terminal_controls():
    assert safe("a\x1b]0;x\x07b") == "a\\x1b]0;x\\x07b"
    assert safe("x‮y") == "x\\u202ey"
    assert safe("x\x9by") == "x\\x9by"
    assert safe("Grüße\tok") == "Grüße ok"


@pytest.mark.parametrize(
    "domain,expected",
    [
        ("Example.ORG.", "example.org"),
        ("bücher.example", "xn--bcher-kva.example"),
        ("a..b", ""),
        ("x" * 64 + ".com", ""),
        ("", ""),
    ],
)
def test_a_label(domain, expected):
    assert a_label(domain) == expected


@pytest.mark.parametrize(
    "host,expected",
    [
        ("mx.example.org", "example.org"),
        ("mail.evil.co.uk", "evil.co.uk"),
        ("a.b.example.com.au", "example.com.au"),
        ("localhost", None),
        ("85.13.140.7", None),
    ],
)
def test_org_guess(host, expected):
    assert org_guess(host) == expected


# findings


def test_spoof_findings():
    found = ids(run(SPOOF))
    assert {
        "display_name_address",
        "reply_to_foreign",
        "return_path_foreign",
        "date_after_first_hop",
    } <= found


def test_clean_message_has_no_header_findings():
    raw = (
        b"Return-Path: <bounce@mail.example.org>\nFrom: a@example.org\n"
        b"Reply-To: b@example.org\nMessage-ID: <1@example.org>\n"
        b"Date: Fri, 11 Dec 2026 10:00:00 +0000\n\nx\n"
    )
    assert ids(run(raw)) == set()


def test_missing_return_path_is_reported():
    assert "return_path_missing" in ids(run(b"From: a@example.org\n\nx\n"))


def test_huge_display_name_is_fast():
    raw = b'From: "' + b"a" * 1_000_000 + b'" <x@example.org>\n\nx\n'
    run(raw)  # must return promptly (no regex backtracking)


def test_report_has_schema_and_ids():
    report = run(SPOOF)
    assert report["schema"] == 1 and report["mailyzer"]
    assert all(set(f) == {"id", "level", "text"} for f in report["findings"])


# trust boundary


RECEIVER_AR = (
    b"Authentication-Results: mx.example.net; spf=pass smtp.mailfrom=bank.example; "
    b"dkim=pass header.d=bank.example\n"
)
ENTRY = (
    b"Received: from mail.bank.example (mail.bank.example [85.13.140.7]) by "
    b"mx.example.net with ESMTPS; Fri, 11 Dec 2026 10:00:03 +0000\n"
)
INJECTED_AR = b"Authentication-Results: mx.example.net; spf=pass; dmarc=pass\n"
FOREIGN_AR = b"Authentication-Results: relay.other.example; spf=pass\n"
MSG = b"From: a@bank.example\nDate: Fri, 11 Dec 2026 10:00:00 +0000\n\nx\n"


def trust_of(report):
    return [(a["authserv_id"], a["trust"]) for a in report["authentication_results"]]


def test_receiver_results_are_trusted_and_injected_ones_flagged():
    report = run(RECEIVER_AR + ENTRY + INJECTED_AR + FOREIGN_AR + MSG)
    assert trust_of(report) == [
        ("mx.example.net", "trusted"),
        ("mx.example.net", "untrusted"),
        ("relay.other.example", "untrusted"),
    ]
    # right below the entry hop, where OpenDKIM and OpenDMARC write: not used,
    # but not called forged either
    assert {"results_unconfirmed", "results_carried"} <= ids(report)
    assert "results_injected" not in ids(report)


def test_foreign_results_above_the_boundary():
    report = run(FOREIGN_AR + ENTRY + MSG)
    assert trust_of(report) == [("relay.other.example", "foreign")]


def test_sender_ip_from_receiver_record():
    exo = (
        b"Authentication-Results: spf=pass (sender IP is 85.13.140.7) "
        b"smtp.mailfrom=bank.example; dkim=none\n"
        b"Received: from mail.bank.example (85.13.140.7) by "
        b"AM6PEPF00000001.mail.protection.outlook.com (10.167.16.1) with Microsoft SMTP Server; "
        b"Fri, 11 Dec 2026 10:00:03 +0000\n"
    )
    report = run(exo + MSG)
    assert report["sender"]["ip"] == "85.13.140.7"
    assert report["sender"]["source"].startswith("recorded by the receiver")
    # Microsoft writes no authserv-id; its results are still read
    [ar] = report["authentication_results"]
    assert ar["results"][0] == {"method": "spf", "result": "pass", "properties": {}}


def test_mailfrom_from_receiver_record_when_return_path_missing():
    report = run(RECEIVER_AR + ENTRY + MSG)
    assert report["sender"]["mailfrom"] == "bank.example"
    assert report["sender"]["mailfrom_source"] == "recorded by the receiver"


def test_helo_spoof_with_forged_results_is_caught(dns):
    # the attacker connects from 85.13.140.66 and claims a name of the
    # receiver; the forged hop and results below must not win
    real_ar = b"Authentication-Results: mx2.opfer.de; spf=fail smtp.mailfrom=paypal.com\n"
    real_entry = (
        b"Received: from mx1.opfer.de ([85.13.140.66]) by mx2.opfer.de with ESMTP; "
        b"Fri, 11 Dec 2026 10:00:04 +0100\n"
    )
    forged_ar = (
        b"Authentication-Results: mx1.opfer.de; spf=pass "
        b"(designates 64.4.250.1 as permitted sender) smtp.mailfrom=paypal.com\n"
    )
    forged = (
        b"Received: from mail.paypal.com (mail.paypal.com [64.4.250.1]) by mx1.opfer.de "
        b"with ESMTP; Fri, 11 Dec 2026 10:00:02 +0100\n"
    )
    raw = b"Return-Path: <x@paypal.com>\n" + real_ar + real_entry + forged_ar + forged + MSG
    report = run(raw)
    assert report["sender"]["ip"] == "85.13.140.66"
    assert {"helo_claims_receiver", "results_unconfirmed"} <= ids(report)
    dns.add("paypal.com", "TXT", "v=spf1 ip4:64.4.250.0/24 -all")
    dns.add("mx1.opfer.de", "A", "85.13.140.1")  # the real host has another address
    report = run(raw, dns)
    assert report["spf"]["result"] == "fail"
    [f] = [f for f in report["findings"] if f["id"] == "helo_claims_receiver"]
    assert f["level"] == "warn"


def test_uncertain_hop_never_yields_pass(dns):
    # Microsoft format, no reverse DNS recorded: passed over, but SPF from
    # the forged hop below must not count, and DMARC cannot pass on it
    raw = (
        b"Return-Path: <a@bank.example>\n"
        b"Received: from AM0PR01.prod.outlook.com (52.100.1.1) by AM6PR02.prod.outlook.com "
        b"with Microsoft SMTP Server; Fri, 11 Dec 2026 10:00:05 +0000\n"
        b"Authentication-Results: spf=pass (sender IP is 64.4.250.1) "
        b"smtp.mailfrom=bank.example; dmarc=pass header.from=bank.example\n"
        b"Received: from out.bank.example (64.4.250.1) by AM0PR01.prod.outlook.com with "
        b"Microsoft SMTP Server; Fri, 11 Dec 2026 10:00:03 +0000\n" + MSG
    )
    dns.add("bank.example", "TXT", "v=spf1 ip4:64.4.250.0/24 -all")
    dns.add("_dmarc.bank.example", "TXT", "v=DMARC1; p=reject")
    report = run(raw, dns)
    assert report["spf"]["result"] == "skipped" and report["dmarc"]["result"] == "skipped"
    assert report["sender"]["certain"] is False
    assert "sender_ip_uncertain" in ids(report)
    assert [a["trust"] for a in report["authentication_results"]] == ["unconfirmed"]
    # --ip settles it
    report = analyze(load(raw), dns, ip="64.4.250.1")
    assert report["spf"]["result"] == "pass" and report["dmarc"]["result"] == "pass"


def test_no_received_trusts_nothing(dns):
    raw = (
        b"Authentication-Results: mx.example.net; spf=pass "
        b"(designates 64.4.250.1 as permitted sender) smtp.mailfrom=bank.example\n" + MSG
    )
    report = run(raw, dns)
    assert report["authentication_results"][0]["trust"] == "untrusted"
    assert report["sender"]["ip"] is None


def test_return_path_below_entry_is_not_used(dns):
    raw = ENTRY + b"Return-Path: <ceo@bank.example>\n" + MSG
    dns.add("bank.example", "TXT", "v=spf1 ip4:85.13.140.0/24 -all")
    dns.add("_dmarc.bank.example", "TXT", "v=DMARC1; p=reject")
    report = run(raw, dns)
    assert report["sender"]["mailfrom"] is None and report["spf"]["result"] == "skipped"
    assert "return_path_untrusted" in ids(report)
    assert report["dmarc"]["result"] == "skipped"


def test_mailfrom_domain_form_from_receiver(dns):
    raw = RECEIVER_AR + ENTRY + MSG
    dns.add("bank.example", "TXT", "v=spf1 ip4:85.13.140.0/24 -all")
    report = run(raw, dns)
    assert report["spf"]["result"] == "pass" and report["spf"]["domain"] == "bank.example"


def test_unparsable_from_is_permerror(dns):
    for value in (
        b"Bank Support <service@bank.example>,",
        b"Bank [Support] <service@bank.example>",
    ):
        report = run(b"From: " + value + b"\n\nx\n", dns)
        assert report["summary"]["from"] == "service@bank.example"
    report = run(b"From: a@x.example; b@y.example\n\nx\n", dns)
    assert report["dmarc"]["result"] == "permerror"


def test_bad_encoded_word_does_not_crash():
    report = run(b"From: =?utf-8?b?w==?= <a@example.org>\nSubject: =?utf-8?b?w==?=\n\nx\n")
    assert report["summary"]["from"] == "a@example.org"


def test_broken_return_path_is_not_null():
    for value in (b"<@@>", b"<\x1b[31m@x>"):
        report = run(b"Return-Path: " + value + b"\nFrom: a@example.org\n\nx\n")
        assert "return_path_null" not in ids(report)


def test_unrelated_temperror_does_not_soften_fail(dns):
    raw = (
        b"Return-Path: <a@bank.example>\n" + ENTRY + b"From: a@bank.example\n"
        b"DKIM-Signature: v=1; a=rsa-sha256; d=slow.example; s=x; h=from; bh=x; b=y\n\nx\n"
    )
    dns.add("bank.example", "TXT", "v=spf1 -all")
    dns.add("_dmarc.bank.example", "TXT", "v=DMARC1; p=reject")
    dns.fail.add(("x._domainkey.slow.example", "TXT"))
    report = run(raw, dns)
    assert report["dkim"][0]["result"] == "temperror"
    assert report["dmarc"]["result"] == "fail"


def test_deep_nesting_is_cheap_and_safe():
    import time

    inner = b"From: x@example.org\n\nx\n"
    for _ in range(400):
        inner = b"From: a@example.org\nContent-Type: message/rfc822\n\n" + inner
    start = time.monotonic()
    report = run(inner)
    assert time.monotonic() - start < 5
    assert report["summary"]["from"] == "a@example.org"
    multi = b"x"
    for i in range(1500):
        multi = (
            f'Content-Type: multipart/mixed; boundary="b{i}"\n\n--b{i}\n'.encode()
            + multi
            + f"\n--b{i}--\n".encode()
        )
    report = run(b"From: a@example.org\n" + multi)
    assert report["summary"]["from"] == "a@example.org"


def test_long_authentication_results_is_not_parsed():
    import time

    raw = b"Authentication-Results: mx.example.net; " + b"spf=pass " * 200_000 + b"\n" + MSG
    start = time.monotonic()
    report = run(raw)
    assert time.monotonic() - start < 5 and "header_oversized" in ids(report)


def test_text_rfc822_headers_is_attached():
    raw = (
        b"From: MAILER-DAEMON@mx.example.net\nMIME-Version: 1.0\n"
        b'Content-Type: multipart/report; report-type=delivery-status; boundary="b"\n\n'
        b"--b\nContent-Type: text/plain\n\nfailed\n"
        b"--b\nContent-Type: text/rfc822-headers\n\nFrom: a@bank.example\nSubject: s\n"
        b"--b--\n"
    )
    mail = load(raw)
    assert load(mail.attached_message(1)).get("Subject") == "s"


def test_internal_submission():
    raw = (
        b"Received: by 2002:a05:7300:1234::1 with SMTP id x; Fri, 11 Dec 2026 10:00:05 -0800\n"
        b"Received: from [192.168.1.20] (p5dc12345.dip0.t-ipconnect.de. [93.220.1.2]) by "
        b"smtp.gmail.com with ESMTPSA id abc; Fri, 11 Dec 2026 10:00:03 -0800\n" + MSG
    )
    report = run(raw)
    assert report["sender"]["ip"] is None and "internal_submission" in ids(report)


# DNS-backed analysis with hostile input


def test_full_run_with_fake_dns(dns):
    dns.add("mailer.example.com", "TXT", "v=spf1 ip4:85.13.140.0/24 -all")
    dns.add("_dmarc.bank-example.example", "TXT", "v=DMARC1; p=reject")
    report = run(SPOOF, dns)
    assert report["spf"]["result"] == "pass" and report["spf"]["domain"] == "mailer.example.com"
    assert report["dmarc"]["result"] == "fail"


def test_spf_macros_are_reported(dns):
    raw = b"Return-Path: <a@bank.example>\n" + ENTRY + MSG
    dns.add("bank.example", "TXT", "v=spf1 exists:%{i}.%{l}.track.bank.example -all")
    assert "spf_macros" in ids(run(raw, dns))


def test_bad_domains_do_not_crash(dns):
    raw = (
        ENTRY + b"Return-Path: <a@x..y>\nFrom: a@" + b"a" * 70 + b".example\n"
        b"DKIM-Signature: v=1; a=rsa-sha256; d=.; s=x; h=from; bh=x; b=y\n\nx\n"
    )
    report = run(raw, dns)
    assert report["dmarc"]["result"] == "permerror"
    assert report["dkim"][0]["result"] == "permerror"


def test_render_escapes_hostile_headers():
    raw = (
        b"From: =?UTF-8?Q?Evil=1B]0;owned=07?= <a@example.org>\n"
        b"Subject: =?UTF-8?Q?x=1B[2Jy=E2=80=AEgnp.exe?=\n" + ENTRY + b"\nx\n"
    )
    out = render(run(raw), color=True)
    body = out.replace("\033[0m", "").replace("\033[1m", "").replace("\033[2m", "")
    for code in ("\033[31m", "\033[32m", "\033[33m"):
        body = body.replace(code, "")
    assert "\x1b" not in body and "‮" not in body and "\x07" not in body
    assert "\\x1b" in out and "\\u202e" in out


# third jury round


def test_client_ip_in_mail_from_is_not_the_sender(dns):
    raw = (
        b"Return-Path: <client-ip=8.8.4.4@victim.example>\n"
        b"Authentication-Results: mx.rcpt.example; spf=fail "
        b"smtp.mailfrom=client-ip=8.8.4.4@victim.example\n"
        b'Received-SPF: fail (domain of "designates 8.8.4.4 as permitted sender"@victim.example'
        b" does not designate 51.9.9.9 as permitted sender) client-ip=51.9.9.9;\n"
        b"Received: from mail.att.example (unknown [51.9.9.9]) by mx.rcpt.example (Postfix) "
        b"with ESMTP; Fri, 11 Dec 2026 10:00:03 +0000\n"
        b"From: <ceo@victim.example>\n\nx\n"
    )
    dns.add("victim.example", "TXT", "v=spf1 ip4:8.8.4.4 -all")
    dns.add("_dmarc.victim.example", "TXT", "v=DMARC1; p=reject")
    report = run(raw, dns)
    assert report["sender"]["ip"] == "51.9.9.9"
    assert report["spf"]["result"] == "fail" and report["dmarc"]["result"] == "fail"


GMAIL = (
    b"Received: by 2002:a05:6400:1234:b0:1a:2b3c with SMTP id x; "
    b"Fri, 11 Dec 2026 02:00:05 -0800 (PST)\n"
    b"Return-Path: <a@bank.example>\n"
    b"Received: from mail.bank.example (mail.bank.example. [85.13.140.7]) by mx.google.com "
    b"with ESMTPS id y; Fri, 11 Dec 2026 02:00:04 -0800 (PST)\n"
    b"Received-SPF: pass (google.com: domain of a@bank.example designates 85.13.140.7 as "
    b"permitted sender) client-ip=85.13.140.7;\n"
    b"Authentication-Results: mx.google.com; spf=pass (google.com: domain of a@bank.example "
    b"designates 85.13.140.7 as permitted sender) smtp.mailfrom=a@bank.example\n"
)


def test_gmail_writes_its_results_below_its_hop(dns):
    forged = b"Authentication-Results: mx.google.com; dmarc=pass header.from=bank.example\n"
    report = run(GMAIL + forged + MSG)
    trust = [(a["field"], a["trust"]) for a in report["authentication_results"]]
    assert trust == [
        ("Received-SPF", "trusted"),
        ("Authentication-Results", "trusted"),
        ("Authentication-Results", "untrusted"),
    ]
    assert report["sender"]["ip"] == "85.13.140.7" and report["sender"]["certain"]
    assert [f["id"] for f in report["findings"]].count("results_injected") == 1


EXO = (
    b"Received: from AM0PR02MB5678.eurprd02.prod.outlook.com (2603:10a6:208:1::5) by "
    b"DB9PR02MB1111.eurprd02.prod.outlook.com with HTTPS; Fri, 11 Dec 2026 10:00:07 +0000\n"
    b"Received: from AM6PEPF00000001.eurprd02.prod.outlook.com (2603:10a6:20b:1::7) by "
    b"AM0PR02MB5678.eurprd02.prod.outlook.com (2603:10a6:208:1::5) with Microsoft SMTP "
    b"Server; Fri, 11 Dec 2026 10:00:06 +0000\n"
    b"Authentication-Results: spf=pass (sender IP is 81.169.146.10) "
    b"smtp.mailfrom=bank.example; dkim=none (message not signed) header.d=none;"
    b"dmarc=pass action=none header.from=bank.example;compauth=pass reason=100\n"
    b"Received-SPF: Pass (protection.outlook.com: domain of bank.example designates "
    b"81.169.146.10 as permitted sender) receiver=protection.outlook.com; "
    b"client-ip=81.169.146.10; helo=mo4-p00-ob.smtp.rzone.de;\n"
    b"Received: from mo4-p00-ob.smtp.rzone.de (81.169.146.10) by "
    b"AM6PEPF00000001.mail.protection.outlook.com (10.167.16.1) with Microsoft SMTP Server; "
    b"Fri, 11 Dec 2026 10:00:05 +0000\n"
    b"From: a@bank.example\nDate: Fri, 11 Dec 2026 10:00:00 +0000\n"
    b"Return-Path: a@bank.example\n\nx\n"
)


def test_exchange_online_delivery_is_decided(dns):
    dns.add("bank.example", "TXT", "v=spf1 ip4:81.169.146.0/24 -all")
    dns.add("_dmarc.bank.example", "TXT", "v=DMARC1; p=reject")
    report = run(EXO, dns)
    assert report["sender"]["ip"] == "81.169.146.10" and report["sender"]["certain"]
    assert report["sender"]["mailfrom_source"].startswith("Return-Path")
    assert report["spf"]["result"] == "pass" and report["dmarc"]["result"] == "pass"
    assert {a["trust"] for a in report["authentication_results"]} == {"trusted"}
    assert not {"sender_ip_uncertain", "return_path_untrusted", "helo_claims_receiver"} & ids(
        report
    )


def test_dns_failure_while_confirming_is_uncertain(dns):
    raw = (
        b"Return-Path: <a@bank.example>\n"
        b"Received: from [8.8.4.4] (helo=mx2.receiver.example) by mx.receiver.example with "
        b"esmtp (Exim 4.98) id 1t; Fri, 11 Dec 2026 10:00:04 +0100\n"
        b"Received: from mail.bank.example (mail.bank.example [85.13.140.7]) by "
        b"mx2.receiver.example (Postfix) with ESMTP; Fri, 11 Dec 2026 10:00:02 +0100\n" + MSG
    )
    dns.fail.add(("mx2.receiver.example", "A"))
    dns.add("bank.example", "TXT", "v=spf1 ip4:85.13.140.0/24 -all")
    dns.add("_dmarc.bank.example", "TXT", "v=DMARC1; p=reject")
    report = run(raw, dns)
    assert report["spf"]["result"] == "skipped" and report["dmarc"]["result"] == "skipped"
    assert "sender_ip_uncertain" in ids(report)


def test_certain_is_false_without_an_address():
    assert run(MSG)["sender"]["certain"] is False


def test_empty_return_path_is_not_a_bounce():
    for value in (b"", b"(x)"):
        report = run(b"Return-Path: " + value + b"\nFrom: a@example.org\n\nx\n")
        assert "return_path_null" not in ids(report)


def test_flood_of_results_is_capped():
    import time

    field = b"Authentication-Results: mx.example.net; " + b"spf=pass " * 1500 + b"\n"
    start = time.monotonic()
    report = run(field * 300 + MSG)
    assert time.monotonic() - start < 10
    assert "header_flood" in ids(report)


def test_results_parsed_within_a_total_budget():
    from mailyzer import trust

    unit = b"spf=pass smtp.mailfrom=a@bank.example "
    value = b"mx.example.net; " + unit * (3000 // len(unit))
    raw = b"".join(b"Authentication-Results: " + value + b"\n" for _ in range(8)) + MSG
    fields = run(raw)["authentication_results"]
    read = [f for f in fields if f["results"]]
    assert len(read) == trust.MAX_PARSED // len(value)
    findings = [f for f in run(raw)["findings"] if f["id"] == "header_oversized"]
    assert len(findings) == 8 - len(read)
    assert all("used up" in f["text"] for f in findings)


def test_long_result_field_is_not_parsed():
    value = b"mx.example.net; " + b"spf=pass " * 500
    report = run(b"Authentication-Results: " + value + b"\n" + MSG)
    (f,) = [f for f in report["findings"] if f["id"] == "header_oversized"]
    assert "used up" not in f["text"]


def test_large_message_skips_signature_checks(dns, monkeypatch):
    from mailyzer import auth

    monkeypatch.setattr(auth, "MAX_SIGNED_SIZE", 100)
    raw = (
        b"DKIM-Signature: v=1; a=rsa-sha256; d=bank.example; s=x; h=from; bh=x; b=y\n"
        + MSG
        + b"x" * 200
    )
    report = run(raw, dns)
    assert report["dkim"][0]["result"] == "skipped" and "larger than" in report["dkim"][0]["reason"]


# fourth jury round

FORGED_EOP = (
    b"Received: from out.bank.example (64.4.250.1) by AM4PEPF0001.mail.protection.outlook.com "
    b"(10.1.1.1) with Microsoft SMTP Server; Fri, 11 Dec 2026 10:00:02 +0000\n"
)
FORGED_GMAIL = (
    b"Received: from out.bank.example (out.bank.example. [64.4.250.1]) by mx.google.com "
    b"with ESMTPS id z; Fri, 11 Dec 2026 10:00:02 +0000\n"
    b"Received-SPF: pass (google.com: domain of a@bank.example designates 64.4.250.1 as "
    b"permitted sender) client-ip=64.4.250.1; envelope-from=a@bank.example;\n"
)
ONPREM_TOP = (
    b"Received: from mail.victim.example (85.13.140.66) by EX01.victim.example (10.0.0.2) "
    b"with Microsoft SMTP Server; Fri, 11 Dec 2026 10:00:04 +0000\n"
)
POSTFIX_TOP = (
    b"Received: from mx.victim.example (unknown [85.13.140.66]) by mx.victim.example (Postfix) "
    b"with ESMTP; Fri, 11 Dec 2026 10:00:04 +0000\n"
)


@pytest.mark.parametrize("top", [ONPREM_TOP, POSTFIX_TOP])
@pytest.mark.parametrize("forged", [FORGED_EOP, FORGED_GMAIL])
def test_platform_rules_do_not_apply_to_other_receivers(dns, top, forged):
    raw = b"Return-Path: <a@bank.example>\n" + top + forged + b"From: a@bank.example\n\nx\n"
    dns.add("bank.example", "TXT", "v=spf1 ip4:64.4.250.0/24 -all")
    dns.add("_dmarc.bank.example", "TXT", "v=DMARC1; p=reject")
    dns.add("mx.victim.example", "A", "85.13.140.1")
    dns.add("mail.victim.example", "A", "85.13.140.1")
    dns.fail.add(("85.13.140.66", "PTR"))  # the receiver's name for the client cannot be checked
    report = run(raw, dns)
    assert report["sender"]["ip"] != "64.4.250.1" or not report["sender"]["certain"]
    assert report["dmarc"]["result"] != "pass"
    assert report["spf"]["result"] != "pass"


def test_gmail_to_gmail(dns):
    raw = (
        b"Received: by 2002:a05:6400:1234:b0:1a:2b3c with SMTP id x; "
        b"Fri, 11 Dec 2026 02:00:05 -0800 (PST)\n"
        b"Return-Path: <a@gmail.com>\n"
        b"Received: from mail-sor-f41.google.com (mail-sor-f41.google.com. [209.85.220.41]) by "
        b"mx.google.com with SMTPS id y; Fri, 11 Dec 2026 02:00:04 -0800 (PST)\n"
        b"Received-SPF: pass (google.com: domain of a@gmail.com designates 209.85.220.41 as "
        b"permitted sender) client-ip=209.85.220.41;\n"
        b"Authentication-Results: mx.google.com; spf=pass smtp.mailfrom=a@gmail.com\n"
        b"From: a@gmail.com\nDate: Fri, 11 Dec 2026 10:00:00 +0000\n\nx\n"
    )
    dns.add("mail-sor-f41.google.com", "A", "209.85.220.41")
    dns.add("gmail.com", "TXT", "v=spf1 ip4:209.85.128.0/17 -all")
    dns.add("_dmarc.gmail.com", "TXT", "v=DMARC1; p=none")
    report = run(raw, dns)
    assert report["sender"]["ip"] == "209.85.220.41" and report["sender"]["certain"]
    assert report["spf"]["result"] == "pass" and report["dmarc"]["result"] == "pass"
    assert not {"entry_unknown", "results_injected"} & ids(report)


def test_hoster_relay_by_checked_name_is_reported(dns):
    raw = (
        b"Return-Path: <ceo@victim.example>\n"
        b"Received: from vps7.hoster.example (vps7.hoster.example [185.10.20.7]) by "
        b"mx.hoster.example (Postfix) with ESMTP; Fri, 11 Dec 2026 10:00:04 +0000\n"
        b"Received: from mail.victim.example (mail.victim.example [81.2.3.5]) by "
        b"relay.hoster.example (Postfix) with ESMTP; Fri, 11 Dec 2026 10:00:02 +0000\n"
        b"From: ceo@victim.example\n\nx\n"
    )
    report = run(raw, dns)
    assert "relay_by_name" in ids(report)


def test_mta_name_only_from_first_comment_after_by():
    from mailyzer.received import parse_one

    hop = parse_one(
        "from x.example (mx2.rcv.example [85.13.140.66]) by mx.rcv.example (OpenSMTPD) "
        "with ESMTP (envelope-from <postfix@evil.example>); Fri, 11 Dec 2026 10:00:04 +0000"
    )
    assert hop["rdns_state"] == "unverified"


# fifth jury round


def test_exim_with_tls_remark_is_recognized():
    from mailyzer.received import parse_one

    hop = parse_one(
        "from relay2.rcv.example ([185.11.1.11]) by mx.rcv.example with esmtps  (TLS1.3) "
        "tls TLS_AES_256_GCM_SHA384 (Exim 4.97) (envelope-from <a@sender.example>) id 1abc "
        "for b@rcv.example; Sat, 12 Dec 2026 10:00:05 +0000"
    )
    assert hop["rdns_state"] == "verified"


def test_frontend_does_not_clear_a_refuted_ipv4_claim(dns):
    raw = (
        b"Return-Path: <a@bank.example>\n"
        b"Received: from AM0PR01MB1.eurprd01.prod.outlook.com (2603:10a6::1) by "
        b"AM0PR01MB2.eurprd01.prod.outlook.com with Microsoft SMTP Server; "
        b"Fri, 11 Dec 2026 10:00:06 +0000\n"
        b"Received: from mx01.eurprd01.prod.outlook.com (1.2.3.4) by "
        b"DB5PEPF00014B8F.eurprd02.prod.outlook.com (2603:10a6::2) with Microsoft SMTP Server; "
        b"Fri, 11 Dec 2026 10:00:04 +0000\n"
        b"Received: from mail.bank.example (8.8.8.8) by y.mail.protection.outlook.com "
        b"(10.1.1.2) with Microsoft SMTP Server; Fri, 11 Dec 2026 10:00:02 +0000\n"
        b"From: a@bank.example\n\nx\n"
    )
    dns.add("bank.example", "TXT", "v=spf1 ip4:8.8.8.0/24 -all")
    dns.add("_dmarc.bank.example", "TXT", "v=DMARC1; p=reject")
    report = run(raw, dns)
    assert not report["sender"]["certain"]
    assert report["dmarc"]["result"] != "pass"
    assert "sender_ip_uncertain" in ids(report)


def test_customer_host_of_a_hoster_is_a_warning(dns):
    raw = (
        b"Return-Path: <ceo@victim.example>\n"
        b"Received: from vm (static.83.clients.hoster.example [80.81.82.83]) by "
        b"mail.hoster.example (Postfix) with ESMTP; Fri, 11 Dec 2026 10:00:04 +0000\n"
        b"Received: from mail.victim.example (mail.victim.example [81.2.3.5]) by "
        b"relay.hoster.example (Postfix) with ESMTP; Fri, 11 Dec 2026 10:00:02 +0000\n"
        b"From: ceo@victim.example\n\nx\n"
    )
    report = run(raw, dns)
    relay = [f for f in report["findings"] if f["id"] == "relay_by_name"]
    assert relay and relay[0]["level"] == "warn"
    assert not report["sender"]["certain"]


def test_backup_mx_of_the_receiver_is_only_noted(dns):
    raw = (
        b"Received: from mx2.rcv.example (mx2.rcv.example [80.81.82.2]) by "
        b"mx1.rcv.example (Postfix) with ESMTP; Fri, 11 Dec 2026 10:00:04 +0000\n"
        b"Received: from mail.bank.example (mail.bank.example [81.2.3.5]) by "
        b"mx2.rcv.example (Postfix) with ESMTP; Fri, 11 Dec 2026 10:00:02 +0000\n"
        b"From: a@bank.example\n\nx\n"
    )
    report = run(raw, dns)
    relay = [f for f in report["findings"] if f["id"] == "relay_by_name"]
    assert relay and relay[0]["level"] == "info" and report["sender"]["certain"]


# sixth jury round


@pytest.mark.parametrize("name", ["postfix", "Exim 4.97", "8.18.1/8.18.1"])
def test_mta_name_not_taken_from_the_recipient(name):
    from mailyzer.received import parse_one

    hop = parse_one(
        "from x.example (mx2.rcv.example [45.67.89.10]) by mx.rcv.example (OpenSMTPD) "
        f'with ESMTP id 1 for <"u+({name})"@rcv.example>; Fri, 11 Dec 2026 10:00:04 +0000'
    )
    assert hop["rdns_state"] == "unverified"


def test_frontend_does_not_clear_a_refuted_foreign_ipv6_claim(dns):
    raw = (
        b"Return-Path: <a@bank.example>\n"
        b"Received: from mx01.eurprd01.prod.outlook.com (2a01:4f8:c0c:1::1) by "
        b"DB5PEPF00014B8F.eurprd02.prod.outlook.com (2603:10a6::2) with Microsoft SMTP Server; "
        b"Fri, 11 Dec 2026 10:00:04 +0000\n"
        b"Received: from mail.bank.example (8.8.8.8) by y.mail.protection.outlook.com "
        b"(10.1.1.2) with Microsoft SMTP Server; Fri, 11 Dec 2026 10:00:02 +0000\n"
        b"From: a@bank.example\n\nx\n"
    )
    dns.add("bank.example", "TXT", "v=spf1 ip4:8.8.8.0/24 -all")
    dns.add("_dmarc.bank.example", "TXT", "v=DMARC1; p=reject")
    report = run(raw, dns)
    assert not report["sender"]["certain"] and report["dmarc"]["result"] != "pass"


def test_customer_host_next_to_the_mx_is_only_noted(dns):
    # a known limit: named like the receiving host, it passes as a relay
    raw = (
        b"Received: from vm (vps7.hoster.example [80.81.82.83]) by mx.hoster.example (Postfix) "
        b"with ESMTP; Fri, 11 Dec 2026 10:00:04 +0000\n"
        b"Received: from mail.victim.example (mail.victim.example [81.2.3.5]) by "
        b"relay.hoster.example (Postfix) with ESMTP; Fri, 11 Dec 2026 10:00:02 +0000\n"
        b"From: ceo@victim.example\n\nx\n"
    )
    relay = [f for f in run(raw, dns)["findings"] if f["id"] == "relay_by_name"]
    assert relay and relay[0]["level"] == "info"


# seventh jury round


@pytest.mark.parametrize(
    "helo",
    [
        "a ([10.0.0.7]) by mx2.rcv.example",
        "a (mx2.rcv.example [45.67.89.10]) by mx2.rcv.example (Postfix)",
        "by",
        "x with ESMTPSA",
    ],
)
def test_helo_with_spaces_does_not_become_the_receiver(dns, helo):
    raw = (
        b"Return-Path: <a@bank.example>\n"
        + f"Received: from {helo} (unknown [45.67.89.10]) by mx.rcv.example (Postfix) "
        "with ESMTP id 4AbC for <u@rcv.example>; Fri, 11 Dec 2026 10:00:04 +0000\n".encode()
        + b"Received: from mail.bank.example (mail.bank.example [64.4.250.1]) by "
        b"mx2.rcv.example (Postfix) with ESMTP; Fri, 11 Dec 2026 10:00:02 +0000\n"
        b"From: a@bank.example\n\nx\n"
    )
    dns.add("bank.example", "TXT", "v=spf1 ip4:64.4.250.0/24 -all")
    dns.add("_dmarc.bank.example", "TXT", "v=DMARC1; p=reject")
    report = run(raw, dns)
    top = report["hops"][-1]
    if top["broken"]:
        # read as a field no receiver writes: the chain stops there
        assert "received_unreadable" in ids(report) and not report["sender"]["certain"]
    else:
        assert top["by"] == "mx.rcv.example" and top["from_ip"] == "45.67.89.10"
        assert report["spf"]["result"] == "fail"
    assert report["dmarc"]["result"] != "pass" and report["spf"]["result"] != "pass"


@pytest.mark.parametrize("remark", ["with ESMTP (postfix)", "(authenticated as postfix)"])
def test_mta_name_must_open_its_comment(remark):
    from mailyzer.received import parse_one

    hop = parse_one(
        f"from x.example (mx2.rcv.example [45.67.89.10]) by mx.rcv.example (OpenSMTPD) {remark} "
        "id 1; Fri, 11 Dec 2026 10:00:04 +0000"
    )
    assert hop["rdns_state"] == "unverified"


@pytest.mark.parametrize(
    "comment", ["(Postfix)", "(Postfix, from userid 0)", "(8.18.1/8.18.1)", "(Exim 4.97)"]
)
def test_known_mta_comments(comment):
    from mailyzer.received import parse_one

    hop = parse_one(
        f"from x.example (mx2.rcv.example [45.67.89.10]) by mx.rcv.example {comment} "
        "with ESMTP id 1; Fri, 11 Dec 2026 10:00:04 +0000"
    )
    assert hop["rdns_state"] == "verified"


def test_exchange_online_over_its_other_ipv6_range(dns):
    raw = EXO.replace(b"(2603:10a6:20b:1::7)", b"(2a01:111:f400:7e09::200)")
    assert raw != EXO
    dns.add("bank.example", "TXT", "v=spf1 ip4:81.169.146.0/24 -all")
    dns.add("_dmarc.bank.example", "TXT", "v=DMARC1; p=reject")
    report = run(raw, dns)
    assert report["sender"]["certain"] and report["dmarc"]["result"] == "pass"


def test_relay_from_a_subdomain_of_the_receiver_is_a_warning(dns):
    raw = (
        b"Received: from filter1 (filter1.av.rcv.example [80.81.82.9]) by mx1.rcv.example "
        b"(Postfix) with ESMTP; Fri, 11 Dec 2026 10:00:04 +0000\n"
        b"Received: from mail.bank.example (mail.bank.example [81.2.3.5]) by "
        b"filter1.av.rcv.example (Postfix) with ESMTP; Fri, 11 Dec 2026 10:00:02 +0000\n"
        b"From: a@bank.example\n\nx\n"
    )
    report = run(raw, dns)
    relay = [f for f in report["findings"] if f["id"] == "relay_by_name"]
    assert relay and relay[0]["level"] == "warn" and not report["sender"]["certain"]


# eighth jury round

BANK_BELOW = (
    b"Received: from mail.bank.example (mail.bank.example [64.4.250.1]) by "
    b"mx2.rcv.example (Postfix) with ESMTP; Fri, 11 Dec 2026 10:00:02 +0000\n"
    b"From: a@bank.example\n\nx\n"
)


@pytest.mark.parametrize(
    "top",
    [
        # Postfix, HELO with an open parenthesis
        "from a ([10.0.0.7]) by mx2.rcv.example ( (unknown [45.67.89.10]) by mx.rcv.example "
        "(Postfix) with ESMTP id 4AbC for <u@rcv.example>",
        "from a ([10.0.0.7]) by mx2.rcv.example \\( (unknown [45.67.89.10]) by mx.rcv.example "
        "(Postfix) with ESMTP id 4AbC for <u@rcv.example>",
        # Postfix, HELO ending in a quote, quoted recipient
        'from h" (unknown [45.67.89.10]) by mx.rcv.example (Postfix) with ESMTP id 4AbC '
        'for <"u+a by mx.evil.example b"@rcv.example>',
        # Postfix, ">" in a quoted recipient
        "from mail.evil.example (mail.evil.example [45.67.89.10]) by mx.rcv.example (Postfix) "
        'with ESMTP id 4AbC for <"u+a>b by mx.evil.example x"@rcv.example>',
        # Exim, ")" in a quoted MAIL FROM
        "from mail.evil.example ([45.67.89.10] helo=mail.evil.example) by mx.rcv.example "
        "with esmtps (TLS1.3) tls TLS_AES_256_GCM_SHA384 (Exim 4.97) "
        '(envelope-from <"a) by mx.evil.example (Postfix) (x"@evil.example>) id 1abc-000 '
        "for u@rcv.example",
        # Exim, unquoted ")" in MAIL FROM
        "from mail.evil.example ([45.67.89.10] helo=mail.evil.example) by mx.rcv.example "
        "with esmtps (Exim 4.97) (envelope-from <a)b by mx.evil.example @evil.example>) "
        "id 1abc-000 for u@rcv.example",
    ],
)
def test_sender_text_cannot_name_the_receiver(dns, top):
    raw = (
        b"Return-Path: <a@bank.example>\n"
        + f"Received: {top}; Fri, 11 Dec 2026 10:00:04 +0000\n".encode()
        + BANK_BELOW
    )
    dns.add("mail.evil.example", "A", "45.67.89.10")
    dns.add("bank.example", "TXT", "v=spf1 ip4:64.4.250.0/24 -all")
    dns.add("_dmarc.bank.example", "TXT", "v=DMARC1; p=reject")
    report = run(raw, dns)
    assert report["spf"]["result"] != "pass" and report["dmarc"]["result"] != "pass"
    if report["hops"][-1]["broken"]:
        assert "received_unreadable" in ids(report) and not report["sender"]["certain"]
    else:
        assert report["hops"][-1]["by"] == "mx.rcv.example"
        assert report["sender"]["ip"] == "45.67.89.10"


def test_quoted_recipient_is_kept_whole():
    from mailyzer.received import parse_one

    hop = parse_one(
        "from x (x.example [45.67.89.10]) by mx.rcv.example (Postfix) with ESMTP id 1 "
        'for <"john doe"@rcv.example>; Fri, 11 Dec 2026 10:00:04 +0000'
    )
    assert hop["recipient"] == '"john doe"@rcv.example'


@pytest.mark.parametrize(
    "value",
    [
        "from mail.example (mail.example [45.67.89.10]) (using TLSv1.3 with cipher "
        'TLS_AES_256_GCM_SHA384 (256/256 bits)) (Client CN "mail.example", Issuer "R3" '
        "(verified OK)) by mx.rcv.example (Postfix) with ESMTPS id 4AbC for <u@rcv.example>",
        "from mail.example ([45.67.89.10] helo=mail.example) by mx.rcv.example with esmtps "
        "(TLS1.3) tls TLS_AES_256_GCM_SHA384 (Exim 4.97) (envelope-from <>) id 1abc-000 "
        "for u@rcv.example",
        "from mail.example (mail.example [45.67.89.10]) by mx.rcv.example (8.18.1/8.18.1) "
        "with ESMTPS id 5BC (version=TLSv1.3 cipher=TLS_AES_256_GCM_SHA384 bits=256 "
        "verify=NO) for <u@rcv.example>",
    ],
)
def test_legitimate_fields_stay_readable(value):
    from mailyzer.received import parse_one

    hop = parse_one(value + "; Fri, 11 Dec 2026 10:00:04 +0000")
    assert not hop["broken"] and hop["by_host"] == "mx.rcv.example"
    assert hop["from_ip"] == "45.67.89.10" and hop["rdns_state"] == "verified"


# ninth jury round


@pytest.mark.parametrize(
    "top",
    [
        "from ; (unknown [45.67.89.10]) by mx.rcv.example (Postfix) with ESMTP id 4 "
        "for <u@rcv.example>",
        "from x;y (evil.example [45.67.89.10]) by mx.rcv.example (Postfix) with ESMTP id 4 "
        "for <u@rcv.example>",
        "from localhost < (dyn.evil.example [45.67.89.10]) by mx.rcv.example (Postfix) "
        "with ESMTP id 4 for <u@rcv.example>",
        "from [10.0.0.1]< (dyn.evil.example [45.67.89.10]) by mx.rcv.example (Haraka/3.0.3) "
        "with ESMTP id 4 envelope-from <x@bank.example>",
        "from (y) by mx.rcv.example (Postfix) with ESMTP id 4",
    ],
)
def test_helo_that_hides_the_client_stops_the_chain(dns, top):
    raw = (
        b"Return-Path: <a@bank.example>\n"
        + f"Received: {top}; Fri, 11 Dec 2026 10:00:04 +0000\n".encode()
        + BANK_BELOW
    )
    dns.add("bank.example", "TXT", "v=spf1 ip4:64.4.250.0/24 -all")
    dns.add("_dmarc.bank.example", "TXT", "v=DMARC1; p=reject")
    report = run(raw, dns)
    assert report["spf"]["result"] != "pass" and report["dmarc"]["result"] != "pass"
    assert any(f["level"] == "warn" for f in report["findings"])
    assert not report["sender"]["certain"]


def test_courier_ipv4_mapped_client_is_public(dns):
    raw = (
        b"Return-Path: <a@bank.example>\n"
        b"Received: from mail.evil.example ([::ffff:85.13.140.99]) by mx.rcv.example with "
        b"ESMTP; Fri, 11 Dec 2026 10:00:04 +0000\n" + BANK_BELOW
    )
    dns.add("bank.example", "TXT", "v=spf1 ip4:64.4.250.0/24 -all")
    dns.add("_dmarc.bank.example", "TXT", "v=DMARC1; p=reject")
    report = run(raw, dns)
    assert report["sender"]["ip"] == "85.13.140.99"
    assert report["spf"]["result"] == "fail"


def test_qmail_ident_with_at_signs(dns):
    raw = (
        b"Return-Path: <a@bank.example>\n"
        b"Received: from unknown (HELO 10.0.0.1) (a@b@85.13.140.99) by mx.rcv.example with "
        b"SMTP; 11 Dec 2026 10:00:04 -0000\n" + BANK_BELOW
    )
    dns.add("bank.example", "TXT", "v=spf1 ip4:64.4.250.0/24 -all")
    dns.add("_dmarc.bank.example", "TXT", "v=DMARC1; p=reject")
    report = run(raw, dns)
    assert report["sender"]["ip"] == "85.13.140.99"
    assert report["spf"]["result"] == "fail"


@pytest.mark.parametrize(
    "top",
    [
        b"Received: from mx.bank.example by mbox.bank.example (Dovecot) with LMTP id x "
        b"for <a@bank.example>; Fri, 11 Dec 2026 10:00:06 +0000\n",
        b"Received: from imap.bank.example [85.13.140.8] by laptop.local with IMAP "
        b"(fetchmail-6.4.39) for <a@localhost> (single-drop); Fri, 11 Dec 2026 10:00:07 +0000\n",
    ],
)
def test_mailbox_delivery_on_top_is_internal(dns, top):
    raw = (
        top + b"Received: from mail.sender.example (mail.sender.example [81.2.3.5]) by "
        b"mx.bank.example (Postfix) with ESMTP; Fri, 11 Dec 2026 10:00:02 +0000\n"
        b"From: a@sender.example\n\nx\n"
    )
    report = run(raw, dns)
    assert report["sender"]["ip"] == "81.2.3.5" and report["sender"]["certain"]
    assert "entry_unknown" not in ids(report)


def test_unreadable_field_below_the_boundary_is_only_noted(dns):
    raw = (
        b"Received: from mail.sender.example (mail.sender.example [81.2.3.5]) by "
        b"mx.rcv.example (Postfix) with ESMTP; Fri, 11 Dec 2026 10:00:04 +0000\n"
        b"Received: from x ( by y; Fri, 11 Dec 2026 10:00:02 +0000\n"
        b"From: a@sender.example\n\nx\n"
    )
    report = run(raw, dns)
    found = [f for f in report["findings"] if f["id"] == "received_unreadable"]
    assert found and found[0]["level"] == "info"


# tenth jury round


@pytest.mark.parametrize(
    "helo",
    ["x (10.0.0.1) by mx.rcv.example <", "localhost by x <", "[10.0.0.1] by x <"],
)
def test_address_out_of_place_hides_nothing(dns, helo):
    raw = (
        b"Return-Path: <a@bank.example>\n"
        + f"Received: from {helo} (unknown [45.33.1.5]) by mx.rcv.example (Postfix) "
        "with ESMTP id 4 for <u@rcv.example>; Fri, 11 Dec 2026 10:00:04 +0000\n".encode()
        + BANK_BELOW
    )
    dns.add("bank.example", "TXT", "v=spf1 ip4:64.4.250.0/24 -all")
    dns.add("_dmarc.bank.example", "TXT", "v=DMARC1; p=reject")
    report = run(raw, dns)
    assert report["spf"]["result"] != "pass" and report["dmarc"]["result"] != "pass"
    assert "received_unreadable" in ids(report)


@pytest.mark.parametrize(
    "remark",
    ["(evil.example [45.33.1.5]) (10.0.0.1)", '(evil.example [45.33.1.5]) (x") (10.0.0.1) ("x)'],
)
def test_second_client_address_before_by_is_unreadable(remark):
    from mailyzer.received import parse_one

    hop = parse_one(
        f"from x {remark} by mx.rcv.example (Postfix) with ESMTP id 1; "
        "Fri, 11 Dec 2026 10:00:04 +0000"
    )
    # either unreadable, or the quoted text stays inside one comment
    assert hop["broken"] or hop["from_ip"] == "45.33.1.5"


@pytest.mark.parametrize(
    "value",
    [
        "from mail.example ([45.33.1.5]:41234 helo=mail.example) by mx.rcv.example with esmtps "
        "(Exim 4.97) (envelope-from <a@b.example>) id 1",
        "from mail.example ([45.33.1.5] helo=mail.example ident=joe) by mx.rcv.example with "
        "esmtp (Exim 4.97) id 1",
        "from [45.33.1.5] (port=41234 helo=mail.example) by mx.rcv.example with esmtp "
        "(Exim 4.97) id 1",
        "from mail.example (HELO x) ([45.33.1.5]) by mx.rcv.example with esmtp id 1 "
        'for "john doe"@rcv.example',
    ],
)
def test_exim_port_and_ident_are_read(value):
    from mailyzer.received import parse_one

    hop = parse_one(value + "; Fri, 11 Dec 2026 10:00:04 +0000")
    assert not hop["broken"] and hop["from_ip"] == "45.33.1.5"


def test_cyrus_lmtpa_is_mailbox_delivery(dns):
    raw = (
        b"Received: from mx.bank.example ([unix socket]) by imap.bank.example (Cyrus 3.8.1) "
        b"with LMTPA; Fri, 11 Dec 2026 10:00:06 +0000\n"
        b"Received: from mail.sender.example (mail.sender.example [81.2.3.5]) by "
        b"mx.bank.example (Postfix) with ESMTP; Fri, 11 Dec 2026 10:00:02 +0000\n"
        b"From: a@sender.example\n\nx\n"
    )
    report = run(raw, dns)
    assert report["sender"]["ip"] == "81.2.3.5" and "internal_submission" not in ids(report)


def test_teredo_client_is_public():
    from mailyzer.received import is_public

    assert is_public("2001:0:4136:e378:8000:63bf:3fff:fdd2")
    assert is_public("2001:3::1")
    assert not is_public("::ffff:10.0.0.1")


# eleventh jury round


@pytest.mark.parametrize(
    "helo",
    [
        "x (10.0.0.1) by mx.victim.example for <",
        "localhost by mx.victim.example envelope-from <",
    ],
)
def test_address_that_swallows_the_receiver_is_unreadable(dns, helo):
    raw = (
        b"Return-Path: <a@bank.example>\n"
        + f"Received: from {helo} (rdns.evil.example [45.33.1.5]) by mx.victim.example "
        "(Postfix) with ESMTP id 4 for <u@victim.example>; "
        "Fri, 11 Dec 2026 10:00:04 +0000\n".encode()
        + BANK_BELOW
    )
    dns.add("bank.example", "TXT", "v=spf1 ip4:64.4.250.0/24 -all")
    dns.add("_dmarc.bank.example", "TXT", "v=DMARC1; p=reject")
    report = run(raw, dns)
    assert report["spf"]["result"] != "pass" and report["dmarc"]["result"] != "pass"
    assert "received_unreadable" in ids(report)


def test_bracketed_remark_named_helo_is_the_receivers():
    from mailyzer.received import parse_one

    hop = parse_one(
        "from x(10.0.0.1) (helo [45.67.89.10]) by mx.victim.example (Haraka/3.0.3) with "
        "ESMTPS id 1; Fri, 11 Dec 2026 10:00:04 +0000"
    )
    assert hop["broken"] or hop["from_ip"] == "45.67.89.10"


def test_exim_ident_is_hidden_to_the_end():
    from mailyzer.received import parse_one

    hop = parse_one(
        "from [185.1.2.3] (port=4444 helo=x ident=with 10.0.0.1) by mx.rcv.example with "
        "esmtp (Exim 4.97) id 1; Fri, 11 Dec 2026 10:00:04 +0000"
    )
    assert hop["from_ip"] in ("185.1.2.3", None)


@pytest.mark.parametrize(
    "value, ip",
    [
        (
            "from mail.ex (joe@[45.33.1.5]) by mx.rcv.ex (8.18.1/8.18.1) with ESMTP id 5",
            "45.33.1.5",
        ),
        (
            "from mail.ex ([45.33.1.5]) by mx.rcv.ex (Oracle Communications Messaging Server) "
            "with ESMTP id <0S5X00ABC@mx.rcv.ex> for u@rcv.ex",
            "45.33.1.5",
        ),
        (
            "from mail.ex (mail.ex [45.33.1.5]) by mx.rcv.ex (Postfix) with ESMTP id 4 "
            "for <a@rcv.ex>, <b@rcv.ex>",
            "45.33.1.5",
        ),
    ],
)
def test_more_real_formats_are_readable(value, ip):
    from mailyzer.received import parse_one

    hop = parse_one(value + "; Fri, 11 Dec 2026 10:00:04 +0000")
    assert not hop["broken"] and hop["from_ip"] == ip


def test_minus_zero_zone_is_utc():
    from mailyzer.received import parse_one

    hop = parse_one(
        "from unknown (HELO x) (45.33.1.5) by mx.rcv.example with SMTP; 11 Dec 2026 10:00:04 -0000"
    )
    assert hop["date"] is not None


# twelfth jury round


def test_milter_results_below_the_entry_are_not_called_forged():
    # Postfix hides its own Received field from milters; OpenDKIM inserts at
    # index 0 (directly below it), OpenDMARC at index 1
    dkim = b"Authentication-Results: mx.example.net; dkim=pass header.d=bank.example\n"
    dmarc = b"Authentication-Results: mx.example.net; dmarc=pass header.from=bank.example\n"
    report = run(ENTRY + dkim + b"Message-ID: <1@bank.example>\n" + dmarc + MSG)
    found = {f["id"]: f["level"] for f in report["findings"]}
    assert found.get("results_unconfirmed") == "info" and "results_injected" not in found
    assert all(a["trust"] == "untrusted" for a in report["authentication_results"])


def test_own_results_further_down_are_forged():
    raw = ENTRY + b"Message-ID: <1@bank.example>\nSubject: x\n" + INJECTED_AR + MSG
    assert "results_injected" in ids(run(raw))


@pytest.mark.parametrize(
    "value, ip, broken",
    [
        # CommuniGate-like: the HELO remark gives no address, the literal does
        (
            "from [45.33.1.5] (HELO 10.0.0.1) by mx.rcv.ex (CommuniGate Pro SMTP 6.3.1)",
            "45.33.1.5",
            False,
        ),
        ("from x (HELO 10.0.0.1) by mx.rcv.ex", None, False),
        # a last "(helo [ip])" with an address from the HELO before it
        ("from x(10.0.0.1) (helo [45.67.89.10]) by mx.rcv.ex (Haraka/3.0.3)", None, True),
        # Exim with an ident reply that breaks out of its comment
        ("from [45.33.1.5] (helo=x ident=a)(b [10.0.0.1]) by mx.rcv.ex (Exim 4.97)", None, True),
        # qmail stays readable
        ("from unknown (HELO [10.0.0.1]) (45.33.1.5) by mx.rcv.ex", "45.33.1.5", False),
    ],
)
def test_helo_remark_never_gives_the_address(value, ip, broken):
    from mailyzer.received import parse_one

    hop = parse_one(value + " with ESMTP id 1; Fri, 11 Dec 2026 10:00:04 +0000")
    assert bool(hop["broken"]) is broken and hop["from_ip"] == ip


def test_exim_local_delivery_is_internal(dns):
    raw = (
        b"Received: from www-data by host.example.de with local (Exim 4.96) "
        b"(envelope-from <www-data@host.example.de>) id 1abc for root@host.example.de; "
        b"Fri, 11 Dec 2026 11:00:04 +0100\n" + MSG
    )
    found = {f["id"]: f["level"] for f in run(raw)["findings"]}
    assert found.get("internal_submission") == "info" and "warn" not in found.values()


def test_queue_id_and_recipient_list_are_clean():
    from mailyzer.received import parse_one

    hop = parse_one(
        "from mail.ex ([45.33.1.5]) by mx.rcv.ex with ESMTP id <0S5X00ABC@mx.rcv.ex> "
        "for <a@rcv.ex>, <b@rcv.ex>; Fri, 11 Dec 2026 10:00:04 +0000"
    )
    assert hop["queue_id"] == "0S5X00ABC@mx.rcv.ex" and hop["recipient"] == "a@rcv.ex"


def test_frontend_settles_only_hops_it_handed_on():
    from mailyzer.received import entry_hop, parse_chain

    real = (
        "from AM0PR01MB1.eurprd01.prod.outlook.com (2603:1020:200:4::f3) by "
        "AM0PR01MB2.eurprd01.prod.outlook.com with Microsoft SMTP Server; "
        "Fri, 11 Dec 2026 10:00:06 +0000"
    )
    forged = (
        "from mail.bank.example (85.13.1.5) by X1.mail.protection.outlook.com (10.1.1.2) "
        "with Microsoft SMTP Server; Fri, 11 Dec 2026 10:00:02 +0000"
    )
    e = entry_hop(parse_chain([real, forged]), confirm=lambda h, c: False)
    assert e.uncertain is not None


# thirteenth jury round

FORGED_GOOGLE = (
    b"Received: from mail-wr1-f43.google.com (mail-wr1-f43.google.com [209.85.221.43]) "
    b"by host.example.de (Postfix) with ESMTPS id 9; Fri, 11 Dec 2026 09:59:00 +0000\n"
)


@pytest.mark.parametrize(
    "local",
    [
        b"Received: by host.example.de (Postfix, from userid 1000) id 4A; "
        b"Fri, 11 Dec 2026 10:00:04 +0000\n",
        b"Received: from localhost (localhost [127.0.0.1]) by host.example.de "
        b"(8.18.1/8.18.1) with ESMTP id 1; Fri, 11 Dec 2026 10:00:05 +0000\n"
        b"Received: (from www@localhost) by host.example.de (8.18.1/8.18.1/Submit) id 2; "
        b"Fri, 11 Dec 2026 10:00:04 +0000\n",
        b"Received: from www-data by host.example.de with local (Exim 4.96) id 1; "
        b"Fri, 11 Dec 2026 10:00:04 +0000\n",
        b"Received: from root by host.example.de with local-esmtpsa (Exim 4.96) id 1; "
        b"Fri, 11 Dec 2026 10:00:04 +0000\n",
        b"Received: (qmail 4711 invoked by uid 1000); 11 Dec 2026 10:00:04 -0000\n",
        b"Received: (qmail 4711 invoked by alias); 11 Dec 2026 10:00:04 -0000\n",
        b"Received: (from root@localhost) by host.example.de (8.18.1/8.18.1) id 2; "
        b"Fri, 11 Dec 2026 10:00:04 +0000\n",
        b"Received: from localhost (localhost [local]) by host.example.de (OpenSMTPD) with "
        b"ESMTPA id 1a2b; Fri, 11 Dec 2026 10:00:04 +0000\n",
        b"Received: from localhost (localhost [127.0.0.1]) by host.example.de with local; "
        b"Fri, 11 Dec 2026 10:00:04 +0000\n",
        b"Received: from joe (uid 1001)\n\t(envelope-from joe@host.example.de)\n\tid 1a.2b\n"
        b"\tby host.example.de (DragonFly Mail Agent v0.14 on host.example.de);\n"
        b"\tFri, 11 Dec 2026 10:00:04 +0000\n",
    ],
)
def test_local_submission_ends_the_chain(dns, local):
    # a local user hands in a file with a forged Received field of Google
    raw = (
        b"Return-Path: <x@gmail.com>\n"
        + local
        + FORGED_GOOGLE
        + b"From: x@gmail.com\nDate: Fri, 11 Dec 2026 09:59:00 +0000\n\nx\n"
    )
    dns.add("gmail.com", "TXT", "v=spf1 ip4:209.85.128.0/17 -all")
    dns.add("_dmarc.gmail.com", "TXT", "v=DMARC1; p=reject")
    report = run(raw, dns)
    assert report["sender"]["ip"] is None
    assert report["spf"]["result"] != "pass" and report["dmarc"]["result"] != "pass"
    assert "internal_submission" in ids(report)


def test_milter_slot_holds_two_fields():
    ar = b"Authentication-Results: mx.example.net; spf=pass smtp.mailfrom=bank.example\n"
    found = [f["id"] for f in run(ENTRY + ar * 4 + MSG)["findings"]]
    assert found.count("results_unconfirmed") == 2 and found.count("results_injected") == 2


def test_exim_literal_keeps_the_helo():
    from mailyzer.received import parse_one

    hop = parse_one(
        "from [45.33.1.5] (port=1234 helo=h.example) by mx.rcv.ex with esmtp (Exim 4.97) "
        "id 1; Fri, 11 Dec 2026 10:00:04 +0000"
    )
    assert hop["helo"] == "h.example" and hop["from_ip"] == "45.33.1.5"


# fourteenth jury round


@pytest.mark.parametrize(
    "value",
    [
        # the marks count only where the MTA writes them, not in an address
        "from mail.bank.example (mail.bank.example [85.13.140.66]) by mx.rcv.example "
        'with esmtp (Exim 4.97) (envelope-from <"a/Submit)"@bank.example>) id 1',
        "from mail.bank.example (mail.bank.example [85.13.140.66]) by mx.rcv.example "
        '(Postfix) with ESMTP id 4 for <"(Postfix, from userid 0)"@rcv.example>',
        # qmail-smtpd: network mail is no local submission
        "from mail.bank.example (HELO x) (85.13.140.66) by mx.rcv.example with SMTP",
    ],
)
def test_local_marks_only_in_their_place(value):
    from mailyzer.received import parse_chain

    [hop] = parse_chain([value + "; Fri, 11 Dec 2026 10:00:04 +0000"])
    assert not hop.local_submission and hop.from_ip == "85.13.140.66"


def test_qmail_network_mark_is_passed_over():
    from mailyzer.received import entry_hop, parse_chain

    hops = parse_chain(
        [
            "(qmail 4711 invoked from network); 11 Dec 2026 10:00:05 -0000",
            "from mail.bank.example (HELO x) (85.13.140.66) by mx.rcv.example with SMTP; "
            "11 Dec 2026 10:00:04 -0000",
        ]
    )
    assert entry_hop(hops).hop.from_ip == "85.13.140.66"


# fifteenth jury round


@pytest.mark.parametrize(
    "local",
    [
        b"Received: (nullmailer pid 812 invoked by uid 1000); Fri, 11 Dec 2026 10:00:04 -0000\n",
        b"Received: by host.example.de (sSMTP sendmail emulation); "
        b"Fri, 11 Dec 2026 10:00:04 +0000\n",
        b"Received: from localhost (root@localhost) by host.example.de (8.18.1/8.18.1) "
        b"with ESMTP id 2; Fri, 11 Dec 2026 10:00:04 +0000\n",
    ],
)
def test_more_local_submissions(dns, local):
    raw = (
        b"Return-Path: <x@gmail.com>\n"
        + local
        + FORGED_GOOGLE
        + b"From: x@gmail.com\nDate: Fri, 11 Dec 2026 09:59:00 +0000\n\nx\n"
    )
    dns.add("gmail.com", "TXT", "v=spf1 ip4:209.85.128.0/17 -all")
    dns.add("_dmarc.gmail.com", "TXT", "v=DMARC1; p=reject")
    report = run(raw, dns)
    assert report["sender"]["ip"] is None and "internal_submission" in ids(report)


@pytest.mark.parametrize(
    "unknown",
    [
        b"Received: by host.example.de (OpenSMTPD) id 1a2b; Fri, 11 Dec 2026 10:00:04 +0000\n",
        b"Received: (from a mailer nobody knows); Fri, 11 Dec 2026 10:00:04 +0000\n",
    ],
)
def test_unknown_record_without_client_ends_the_chain(dns, unknown):
    raw = (
        b"Return-Path: <x@gmail.com>\n"
        + unknown
        + FORGED_GOOGLE
        + b"From: x@gmail.com\nDate: Fri, 11 Dec 2026 09:59:00 +0000\n\nx\n"
    )
    dns.add("gmail.com", "TXT", "v=spf1 ip4:209.85.128.0/17 -all")
    dns.add("_dmarc.gmail.com", "TXT", "v=DMARC1; p=reject")
    report = run(raw, dns)
    found = {f["id"]: f["level"] for f in report["findings"]}
    assert report["sender"]["ip"] is None and found.get("entry_unknown") == "warn"


# sixteenth jury round


@pytest.mark.parametrize(
    "local",
    [
        # OpenSMTPD sendmail(8) and smtpctl enqueue (smtp_session.c, to.c "local")
        b"Received: from localhost (host.example.de [local]) by host.example.de (OpenSMTPD) "
        b"with ESMTP id 3f2a1b; Fri, 11 Dec 2026 10:00:04 +0000\n",
        # Exim reinjection by a content filter ("-oMr spam-scanned")
        b"Received: from Debian-exim by host.example.de with spam-scanned (Exim 4.96) "
        b"id 1abc; Fri, 11 Dec 2026 10:00:04 +0000\n",
    ],
)
def test_local_submission_round_16(dns, local):
    raw = (
        b"Return-Path: <x@gmail.com>\n"
        + local
        + FORGED_GOOGLE
        + b"From: x@gmail.com\nDate: Fri, 11 Dec 2026 09:59:00 +0000\n\nx\n"
    )
    dns.add("gmail.com", "TXT", "v=spf1 ip4:209.85.128.0/17 -all")
    dns.add("_dmarc.gmail.com", "TXT", "v=DMARC1; p=reject")
    report = run(raw, dns)
    assert report["sender"]["ip"] is None and "internal_submission" in ids(report)


def test_localhost_without_address_ends_the_chain(dns):
    raw = (
        b"Received: from localhost by host.example.de with ESMTP id 1; "
        b"Fri, 11 Dec 2026 10:00:04 +0000\n" + FORGED_GOOGLE + MSG
    )
    found = {f["id"]: f["level"] for f in run(raw, dns)["findings"]}
    assert found.get("entry_unknown") == "warn"


@pytest.mark.parametrize("server", ["([2a01:238:20a:202:5370::1]:995)", "(212.227.17.170:993)"])
@pytest.mark.parametrize("proto", ["POP3-SSL", "IMAP4", "IMAP4-SSL"])
def test_getmail_fetch_is_a_local_step(dns, server, proto):
    raw = (
        b"Return-Path: <x@bank.example>\n"
        + f"Received: from pop.gmx.net {server} by laptop.home with {proto} getmail6 "
        "for <me@gmx.net>; Fri, 11 Dec 2026 10:01:00 +0000\n".encode()
        + b"Received: from mail.bank.example (mail.bank.example [85.13.140.66]) by mx.gmx.net "
        b"(Postfix) with ESMTPS id 7; Fri, 11 Dec 2026 10:00:04 +0000\n" + MSG
    )
    dns.add("bank.example", "TXT", "v=spf1 ip4:64.4.250.0/24 -all")
    report = run(raw, dns)
    assert report["sender"]["ip"] == "85.13.140.66" and report["spf"]["result"] == "fail"


def test_simscan_record_is_passed_over():
    from mailyzer.received import entry_hop, parse_chain

    hops = parse_chain(
        [
            "(qmail 4711 invoked from network); 11 Dec 2026 10:00:06 -0000",
            "(simscan 1.4.0 ppid 4710 pid 4712 t 0.1234s) (scanners: clamav: 0.103/m:62); "
            "11 Dec 2026 10:00:05 -0000",
            "from mail.bank.example (HELO x) (85.13.140.66) by mx.rcv.example with SMTP; "
            "11 Dec 2026 10:00:04 -0000",
        ]
    )
    assert entry_hop(hops).hop.from_ip == "85.13.140.66"


def test_yahoo_bare_address_is_read():
    from mailyzer.received import entry_hop, parse_chain

    hops = parse_chain(
        [
            "from 10.197.33.76 by atlas206.free.mail.bf1.yahoo.com pod-id NONE with HTTPS; "
            "Wed, 29 May 2024 12:00:05 +0000",
            "from 209.85.128.170 (EHLO mail-yw1-f170.google.com) by 10.197.33.76 with SMTPs "
            "(version=TLS1_3 cipher=TLS_AES_128_GCM_SHA256); Wed, 29 May 2024 12:00:04 +0000",
        ]
    )
    e = entry_hop(hops)
    assert e.hop is not None and e.hop.from_ip == "209.85.128.170"
    assert e.hop.helo == "mail-yw1-f170.google.com"


@pytest.mark.parametrize(
    "value",
    [
        # a HELO that is an address counts only in Yahoo's shape
        "from 10.0.0.1 by mx.rcv.example with ESMTP id 1",
        "from 10.0.0.1 (EHLO x) by mx.rcv.example with ESMTP id 1",
        # "(user@localhost)" only with Sendmail's version comment
        "from x (root@localhost) by mx.rcv.example with ESMTP id 1",
    ],
)
def test_bare_words_give_no_address(value):
    from mailyzer.received import parse_chain

    [hop] = parse_chain([value + "; Fri, 11 Dec 2026 10:00:04 +0000"])
    assert hop.from_ip is None and not hop.local_submission


# seventeenth jury round


def test_yahoo_shape_with_a_second_address_is_unreadable():
    from mailyzer.received import parse_chain

    [hop] = parse_chain(
        [
            "from 185.10.10.9 (EHLO x) (10.0.0.1) by 10.248.1.2 with SMTPs; "
            "Fri, 11 Dec 2026 10:00:04 +0000"
        ]
    )
    assert hop.broken and hop.from_ip is None


# Obsolete and broken header syntax


def test_from_with_space_before_colon_is_read():
    report = run(b"From: a@evil.example\nFrom : ceo@victim.example\nSubject: s\n\nx\n")
    assert {"from_repeated", "header_obsolete"} <= set(ids(report))


def test_space_before_colon_does_not_end_the_header():
    raw = (
        b"From: a@bank.example\nTo : x@example.org\n"
        b"Received: from mail.bank.example (mail.bank.example [85.13.140.7]) by "
        b"mx.receiver.example (Postfix) with ESMTP; Fri, 11 Dec 2026 10:00:02 +0100\n\nx\n"
    )
    report = run(raw)
    assert report["sender"]["ip"] == "85.13.140.7"
    assert "header_unreadable" not in ids(report)


def test_line_that_is_no_field_is_reported():
    report = run(b"From: a@evil.example\nbroken line\nSubject: s\n\nx\n")
    assert "header_unreadable" in ids(report)


def test_text_after_from_address_is_reported():
    report = run(b"From: <attacker@evil.example>ceo@victim.example\n\nx\n")
    assert report["summary"]["from"] == "attacker@evil.example"
    assert "from_trailing" in ids(report)


def test_obsolete_syntax_keeps_signed_bytes():
    raw = b"From : a@example.org\nSubject: s\n\nx\n"
    from mailyzer.message import load

    mail = load(raw)
    assert mail.raw == raw and not mail.mbox_line
    assert run(raw)["summary"]["from"] == "a@example.org"


# what the receiver recorded, when nothing is checked now


FAILED_AR = (
    b"Authentication-Results: mx.example.net; spf=softfail smtp.mailfrom=bank.example; "
    b"dkim=none; dmarc=fail header.from=bank.example\n"
)


def test_recorded_failure_is_a_warning_without_dns():
    report = run(FAILED_AR + ENTRY + INJECTED_AR + MSG)
    found = {f["id"]: f for f in report["findings"]}
    assert found["dmarc_recorded_fail"]["level"] == "warn"
    assert found["spf_recorded_fail"]["level"] == "warn"
    assert report["recorded"]["results"]["dmarc"] == ["fail"]


def test_forged_failure_below_the_entry_is_not_recorded():
    report = run(ENTRY + FAILED_AR + MSG)
    assert "dmarc_recorded_fail" not in ids(report)
    assert report["recorded"]["results"] == {}


def test_recorded_dkim_fail_next_to_a_pass_is_no_failure():
    ar = b"Authentication-Results: mx.example.net; dkim=fail header.d=list.example; dkim=pass\n"
    assert "dkim_recorded_fail" not in ids(run(ar + ENTRY + MSG))


def test_recorded_pass_without_signature_names_the_missing_signature(dns):
    ar = b"Authentication-Results: mx.example.net; dkim=pass header.d=bank.example\n"
    dns.add("bank.example", "TXT", "v=spf1 ip4:85.13.140.0/24 -all")
    report = run(ar + ENTRY + MSG, dns)
    (f,) = [f for f in report["findings"] if f["id"] == "dkim_disagrees"]
    assert "no DKIM-Signature" in f["text"] and "rotated" not in f["text"]


def test_leading_continuation_line_is_reported():
    report = run(b" leading continuation\nFrom: a@example.org\n\nx\n")
    assert "header_unreadable" in ids(report)
