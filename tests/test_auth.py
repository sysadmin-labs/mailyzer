import importlib
import re
import sys

import dkim
import pytest

from mailyzer import auth
from mailyzer.dnsutil import DNSError
from mailyzer.message import load

BASE = (
    b"From: Alice <alice@example.org>\r\n"
    b"To: bob@example.net\r\n"
    b"Subject: test\r\n"
    b"Date: Fri, 11 Dec 2026 10:00:00 +0000\r\n"
    b"Message-ID: <1@example.org>\r\n"
    b"\r\n"
    b"Hello Bob.\r\n"
)


def signed(key, domain=b"example.org", selector=b"sel", message=BASE, **kw):
    sig = dkim.sign(
        message, selector, domain, key, include_headers=[b"from", b"to", b"subject", b"date"], **kw
    )
    return sig + message


def verify(raw, dns):
    msg = load(raw)
    return auth.check_dkim(msg.raw, msg.raw_all("DKIM-Signature"), msg.has_body, dns)


@pytest.fixture
def keyed(dns, dkim_key):
    priv, pub = dkim_key
    dns.add("sel._domainkey.example.org", "TXT", f"v=DKIM1; k=rsa; p={pub}")
    return priv


# SPF


def test_spf_pass(dns):
    dns.add("example.org", "TXT", "v=spf1 ip4:192.0.2.0/24 -all")
    r = auth.check_spf("192.0.2.10", "alice@example.org", "mail.example.org", dns)
    assert r.result == "pass" and r.domain == "example.org"
    assert r.record == "v=spf1 ip4:192.0.2.0/24 -all"


def test_spf_fail(dns):
    dns.add("example.org", "TXT", "v=spf1 ip4:192.0.2.0/24 -all")
    assert auth.check_spf("198.51.100.1", "alice@example.org", "x", dns).result == "fail"


def test_spf_include_and_ip6(dns):
    dns.add("example.org", "TXT", "v=spf1 include:_spf.example.com -all")
    dns.add("_spf.example.com", "TXT", "v=spf1 ip6:2001:db8::/32 ~all")
    assert auth.check_spf("2001:db8::1", "a@example.org", "x", dns).result == "pass"
    assert auth.check_spf("2001:dead::1", "a@example.org", "x", dns).result == "fail"


def test_spf_null_path_uses_helo(dns):
    dns.add("mx.example.org", "TXT", "v=spf1 ip4:192.0.2.1 -all")
    r = auth.check_spf("192.0.2.1", "", "mx.example.org", dns)
    assert r.result == "pass" and r.domain == "mx.example.org"


def test_spf_missing_return_path_is_not_a_bounce(dns):
    dns.add("mx.example.org", "TXT", "v=spf1 ip4:192.0.2.1 -all")
    r = auth.check_spf("192.0.2.1", None, "mx.example.org", dns)
    assert r.result == "skipped" and r.domain is None


def test_spf_dns_timeout_is_temperror(dns):
    dns.fail.add(("example.org", "TXT"))
    assert auth.check_spf("192.0.2.1", "a@example.org", "x", dns).result == "temperror"


def test_spf_without_ip(dns):
    assert auth.check_spf(None, "a@example.org", None, dns).result == "skipped"


def test_spf_without_dns():
    assert auth.check_spf("192.0.2.1", "a@example.org", None, None).result == "skipped"


# DKIM


def test_dkim_pass(keyed, dns):
    [r] = verify(signed(keyed), dns)
    assert r.result == "pass", r.reason
    assert (r.domain, r.selector, r.algorithm) == ("example.org", "sel", "rsa-sha256")
    assert r.key_bits == 2048 and "from" in r.headers


def test_dkim_body_changed(keyed, dns):
    [r] = verify(signed(keyed).replace(b"Hello Bob.", b"Pay me now."), dns)
    assert r.result == "fail" and "body hash" in r.reason


def test_dkim_header_changed(keyed, dns):
    [r] = verify(signed(keyed).replace(b"Subject: test", b"Subject: urgent"), dns)
    assert r.result == "fail"


def test_dkim_headers_only(keyed, dns):
    full = signed(keyed)
    [r] = verify(full[: full.index(b"\r\n\r\n") + 4], dns)
    assert r.result == "fail" and "no body" in r.reason


def test_dkim_missing_key_is_permerror(dns, dkim_key):
    [r] = verify(signed(dkim_key[0]), dns)
    assert r.result == "permerror" and "no key" in r.reason


def test_dkim_revoked_key(dns, dkim_key):
    dns.add("sel._domainkey.example.org", "TXT", "v=DKIM1; p=")
    [r] = verify(signed(dkim_key[0]), dns)
    assert r.result == "permerror" and "revoked" in r.reason


def test_dkim_dns_timeout_is_temperror(dns, dkim_key):
    dns.fail.add(("sel._domainkey.example.org", "TXT"))
    [r] = verify(signed(dkim_key[0]), dns)
    assert r.result == "temperror"


def test_dkim_broken_tag_is_permerror(keyed, dns):
    raw = re.sub(rb"bh=[^;]+;", b"", signed(keyed), count=1)
    [r] = verify(raw, dns)
    assert r.result == "permerror"


def test_dkim_rsa_sha1_is_not_acceptable(keyed, dns):
    [r] = verify(signed(keyed, signature_algorithm=b"rsa-sha1"), dns)
    assert r.result == "permerror" and "RFC 8301" in r.reason


def test_dkim_length_tag(keyed, dns):
    [r] = verify(signed(keyed, length=True), dns)
    assert r.result == "pass" and r.body_length is not None


def test_dkim_testing_flag(dns, dkim_key):
    dns.add("sel._domainkey.example.org", "TXT", f"v=DKIM1; t=y; p={dkim_key[1]}")
    [r] = verify(signed(dkim_key[0]), dns)
    assert r.result == "pass" and r.testing


def test_dkim_ed25519_without_nacl(dns, dkim_key, monkeypatch):
    monkeypatch.setattr(auth, "_have_nacl", lambda: False)
    dns.add(
        "ed._domainkey.example.org",
        "TXT",
        "v=DKIM1; k=ed25519; p=11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=",
    )
    raw = (
        b"DKIM-Signature: v=1; a=ed25519-sha256; d=example.org; s=ed; h=from; bh=x; b=y\r\n" + BASE
    )
    [r] = verify(raw, dns)
    assert r.result == "skipped" and "PyNaCl" in r.reason


def test_dkim_bad_domain_does_not_crash(dns):
    raw = b"DKIM-Signature: v=1; a=rsa-sha256; d=a..b; s=x; h=from; bh=x; b=y\r\n" + BASE
    [r] = verify(raw, dns)
    assert r.result == "permerror"


def test_dkim_signature_limit(keyed, dns):
    raw = signed(keyed)
    sig = raw[: raw.index(b"From:")]
    [*results] = verify(sig * 12 + BASE, dns)
    assert len(results) == 12
    assert results[-1].result == "skipped" and "first 10" in results[-1].reason


def test_dkim_tag_names_are_case_sensitive(dns, dkim_key, monkeypatch):
    # dkimpy reads d= and passes over D=; the domain credited must be d=
    priv, pub = dkim_key
    dns.add("sel._domainkey.evil.example", "TXT", f"v=DKIM1; k=rsa; p={pub}")
    dns.add("sel._domainkey.example.org", "TXT", f"v=DKIM1; k=rsa; p={pub}")
    orig = dkim.DKIM.gen_header

    def gen_header(self, fields, *args, **kw):
        return orig(self, [(b"D", b"example.org"), (b"A", b"rsa-sha256")] + fields, *args, **kw)

    monkeypatch.setattr(dkim.DKIM, "gen_header", gen_header)
    raw = signed(priv, domain=b"evil.example", signature_algorithm=b"rsa-sha1")
    monkeypatch.undo()
    assert b"D=example.org" in raw
    [r] = verify(raw, dns)
    assert r.domain == "evil.example" and r.algorithm == "rsa-sha1"
    assert r.result == "permerror" and "RFC 8301" in r.reason


def test_dkim_tag_names_case_sensitive_pass(dns, dkim_key, monkeypatch):
    priv, pub = dkim_key
    dns.add("sel._domainkey.evil.example", "TXT", f"v=DKIM1; k=rsa; p={pub}")
    orig = dkim.DKIM.gen_header

    def gen_header(self, fields, *args, **kw):
        return orig(self, [(b"D", b"example.org")] + fields, *args, **kw)

    monkeypatch.setattr(dkim.DKIM, "gen_header", gen_header)
    raw = signed(priv, domain=b"evil.example")
    monkeypatch.undo()
    [r] = verify(raw, dns)
    assert r.result == "pass" and r.domain == "evil.example"


def test_dkim_duplicate_tag_is_permerror(keyed, dns):
    raw = signed(keyed).replace(b"d=example.org;", b"d=example.org; d=example.net;", 1)
    [r] = verify(raw, dns)
    assert r.result == "permerror" and "d=" in r.reason and r.domain == "example.org"


def test_dkim_message_dkimpy_cannot_parse(keyed, dns):
    # a continuation line before the first field makes dkimpy raise IndexError
    [r] = verify(b" leading continuation\r\n" + signed(keyed), dns)
    assert r.result == "permerror" and "cannot be verified" in r.reason


def test_arc_message_dkimpy_cannot_parse(dns, dkim_key):
    priv, pub = dkim_key
    dns.add("arc._domainkey.example.net", "TXT", f"v=DKIM1; k=rsa; p={pub}")
    message = b"Authentication-Results: mx.example.net; spf=pass\r\n" + BASE
    raw = b"".join(dkim.arc_sign(message, b"arc", b"example.net", priv, b"mx.example.net"))
    r = auth.check_arc(b" leading continuation\r\n" + raw + message, 1, dns)
    assert r.result == "fail" and "cannot be verified" in r.reason


def test_dkim_without_dns(dkim_key):
    [r] = verify(signed(dkim_key[0]), None)
    assert r.result == "skipped"


# ARC


def test_arc_pass(dns, dkim_key):
    priv, pub = dkim_key
    dns.add("arc._domainkey.example.net", "TXT", f"v=DKIM1; k=rsa; p={pub}")
    message = (
        b"Authentication-Results: mx.example.net; spf=pass smtp.mailfrom=example.org\r\n" + BASE
    )
    raw = b"".join(dkim.arc_sign(message, b"arc", b"example.net", priv, b"mx.example.net"))
    msg = load(raw + message)
    r = auth.check_arc(msg.raw, len(msg.raw_all("ARC-Seal")), dns)
    assert r.result == "pass", r.reason
    assert r.instances == 1


def test_arc_broken_seal_is_fail(dns, dkim_key):
    priv, pub = dkim_key
    dns.add("arc._domainkey.example.net", "TXT", f"v=DKIM1; k=rsa; p={pub}")
    message = b"Authentication-Results: mx.example.net; spf=pass\r\n" + BASE
    raw = b"".join(dkim.arc_sign(message, b"arc", b"example.net", priv, b"mx.example.net"))
    msg = load(raw + message.replace(b"Hello", b"Hallo"))
    r = auth.check_arc(msg.raw, len(msg.raw_all("ARC-Seal")), dns)
    assert r.result == "fail"


def test_arc_none():
    assert auth.check_arc(BASE, 0, None).result == "none"


# DMARC


def _spf(result, domain):
    return auth.SPFResult(result, domain=domain)


def _dkim(result, domain):
    return auth.DKIMResult(domain, "s", "rsa-sha256", result)


def test_dmarc_pass_by_dkim(dns):
    dns.add("_dmarc.example.org", "TXT", "v=DMARC1; p=reject; rua=mailto:r@example.org")
    r = auth.check_dmarc(
        ["example.org"], _spf("fail", "bounce.other.example"), [_dkim("pass", "example.org")], dns
    )
    assert r.result == "pass" and r.dkim_aligned and not r.spf_aligned
    assert (r.policy, r.policy_tag, r.rua) == ("reject", "p", True)


def test_dmarc_fail_unaligned(dns):
    dns.add("_dmarc.example.org", "TXT", "v=DMARC1; p=quarantine")
    r = auth.check_dmarc(
        ["example.org"],
        _spf("pass", "mailer.example.com"),
        [_dkim("pass", "mailer.example.com")],
        dns,
    )
    assert r.result == "fail" and r.policy == "quarantine"


def test_dmarc_subdomain_uses_sp(dns):
    dns.add("_dmarc.example.org", "TXT", "v=DMARC1; p=reject; sp=none")
    r = auth.check_dmarc(["news.example.org"], _spf("pass", "bounce.example.org"), [], dns)
    assert r.record_domain == "example.org" and r.org_domain == "example.org"
    assert (r.policy, r.policy_tag) == ("none", "sp")
    assert r.result == "pass" and r.spf_aligned


def test_dmarc_np_for_nonexistent_subdomain(dns):
    dns.add("_dmarc.example.org", "TXT", "v=DMARC1; p=none; sp=quarantine; np=reject")
    dns.nxdomain.add("ghost.example.org")
    r = auth.check_dmarc(["ghost.example.org"], _spf("fail", "x"), [], dns)
    assert (r.policy, r.policy_tag) == ("reject", "np")


def test_dmarc_strict(dns):
    dns.add("_dmarc.example.org", "TXT", "v=DMARC1; p=reject; aspf=s; adkim=s")
    r = auth.check_dmarc(
        ["example.org"],
        _spf("pass", "bounce.example.org"),
        [_dkim("pass", "mail.example.org")],
        dns,
    )
    assert r.result == "fail"


def test_dmarc_tld_psd_record(dns):
    # a public suffix operator publishes policy at the TLD (RFC 9091)
    dns.add("_dmarc.bank", "TXT", "v=DMARC1; p=reject; psd=y")
    r = auth.check_dmarc(["mail.shop.example.bank"], _spf("pass", "bounce.example.bank"), [], dns)
    assert r.record_domain == "bank"
    assert r.org_domain == "example.bank"
    assert r.result == "pass"


def test_dmarc_psd_y_takes_one_label_below(dns):
    dns.add("_dmarc.a.b.example.bank", "TXT", "v=DMARC1; p=none")
    dns.add("_dmarc.bank", "TXT", "v=DMARC1; p=reject; psd=y")
    r = auth.check_dmarc(["a.b.example.bank"], _spf("fail", "x"), [], dns)
    assert r.org_domain == "example.bank"


def test_dmarc_psd_n_stops_the_walk(dns):
    dns.add("_dmarc.sub.example.org", "TXT", "v=DMARC1; p=none; psd=n")
    dns.add("_dmarc.example.org", "TXT", "v=DMARC1; p=reject")
    r = auth.check_dmarc(["x.sub.example.org"], _spf("pass", "other.example.org"), [], dns)
    assert r.org_domain == "sub.example.org"
    assert r.result == "fail"  # other.example.org is not under sub.example.org


def test_dmarc_long_name_queries_full_domain_first(dns):
    name = "1.2.3.4.5.6.7.8.example.com"
    auth.check_dmarc([name], _spf("fail", "x"), [], dns)
    queried = [n for n, t in dns.log if t == "TXT"]
    assert queried[0] == f"_dmarc.{name}"
    assert queried[1] == "_dmarc.4.5.6.7.8.example.com"  # then straight to 7 labels
    assert "_dmarc.com" in queried


def test_dmarc_record_version_must_be_exact(dns):
    dns.add("_dmarc.example.org", "TXT", "v=DMARC10; p=reject")
    assert auth.check_dmarc(["example.org"], _spf("fail", "x"), [], dns).result == "none"


def test_dmarc_ignores_multiple_records(dns):
    dns.add("_dmarc.example.org", "TXT", "v=DMARC1; p=reject", "v=DMARC1; p=none")
    assert auth.check_dmarc(["example.org"], _spf("fail", "x"), [], dns).result == "none"


def test_dmarc_invalid_policy_with_rua(dns):
    dns.add("_dmarc.example.org", "TXT", "v=DMARC1; p=bogus; rua=mailto:a@example.org")
    r = auth.check_dmarc(["example.org"], _spf("fail", "x"), [], dns)
    assert r.policy == "none" and r.result == "fail"


def test_dmarc_temperror_when_checks_were_temporary(dns):
    dns.add("_dmarc.example.org", "TXT", "v=DMARC1; p=reject")
    r = auth.check_dmarc(["example.org"], _spf("temperror", "example.org"), [], dns)
    assert r.result == "temperror"


def test_dmarc_dns_error_after_policy_found(dns):
    dns.add("_dmarc.sub.example.org", "TXT", "v=DMARC1; p=reject")
    dns.fail.add(("_dmarc.example.org", "TXT"))
    r = auth.check_dmarc(["sub.example.org"], _spf("pass", "sub.example.org"), [], dns)
    assert r.result == "pass" and "uncertain" in r.reason


def test_dmarc_several_from_domains(dns):
    r = auth.check_dmarc(["a.example", "b.example"], _spf("pass", "a.example"), [], dns)
    assert r.result == "permerror"


def test_dmarc_same_domain_twice_is_evaluated(dns):
    dns.add("_dmarc.example.org", "TXT", "v=DMARC1; p=reject")
    r = auth.check_dmarc(["example.org", "example.org"], _spf("pass", "example.org"), [], dns)
    assert r.result == "pass"


def test_dmarc_invalid_from_domain(dns):
    assert auth.check_dmarc(["a..b"], _spf("fail", "x"), [], dns).result == "permerror"
    assert auth.check_dmarc(["x" * 70 + ".com"], _spf("fail", "x"), [], dns).result == "permerror"


def test_dmarc_idn_alignment(dns):
    dns.add("_dmarc.xn--bcher-kva.example", "TXT", "v=DMARC1; p=reject")
    r = auth.check_dmarc(
        ["bücher.example"], _spf("fail", "x"), [_dkim("pass", "xn--bcher-kva.example")], dns
    )
    assert r.result == "pass"


def test_dmarc_no_record(dns):
    r = auth.check_dmarc(["example.org"], _spf("pass", "example.org"), [], dns)
    assert r.result == "none"


@pytest.mark.parametrize(
    "mode,domain,expected",
    [
        ("r", "example.org", True),
        ("r", "mail.example.org", True),
        ("r", "badexample.org", False),
        ("s", "mail.example.org", False),
    ],
)
def test_aligned(mode, domain, expected):
    assert auth.aligned(domain, "example.org", "example.org", mode) is expected


# iprev


def test_iprev_pass(dns):
    dns.add("85.13.140.7", "PTR", "mail.example.org")
    dns.add("mail.example.org", "A", "85.13.140.7")
    r = auth.check_iprev("85.13.140.7", dns)
    assert r.result == "pass" and r.confirmed == "mail.example.org"


def test_iprev_fail(dns):
    dns.add("85.13.140.7", "PTR", "spoofed.example.org")
    dns.add("spoofed.example.org", "A", "192.0.2.1")
    assert auth.check_iprev("85.13.140.7", dns).result == "fail"


def test_iprev_temperror(dns):
    dns.fail.add(("85.13.140.7", "PTR"))
    assert auth.check_iprev("85.13.140.7", dns).result == "temperror"


def test_dns_error_types():
    assert DNSError("x").temporary


# second jury round


def test_dmarc_tag_values_ignore_case(dns):
    dns.add("_dmarc.example.org", "TXT", "v=DMARC1; p=Reject; aspf=S")
    r = auth.check_dmarc(["example.org"], _spf("pass", "mail.example.org"), [], dns)
    assert (r.policy, r.aspf, r.result) == ("reject", "s", "fail")


def test_dmarc_invalid_sp_falls_back_to_p(dns):
    dns.add("_dmarc.example.org", "TXT", "v=DMARC1; p=reject; sp=bogus")
    r = auth.check_dmarc(["sub.example.org"], _spf("fail", "x.example"), [], dns)
    assert (r.result, r.policy, r.policy_tag) == ("fail", "reject", "p")
    # and it does not touch the organizational domain itself
    r = auth.check_dmarc(["example.org"], _spf("fail", "x.example"), [], dns)
    assert (r.result, r.policy) == ("fail", "reject")


def test_dmarc_invalid_np_falls_back_to_p(dns):
    dns.add("_dmarc.example.org", "TXT", "v=DMARC1; p=reject; np=bogus")
    dns.nxdomain.add("gone.example.org")
    r = auth.check_dmarc(["gone.example.org"], _spf("fail", "x.example"), [], dns)
    assert (r.result, r.policy) == ("fail", "reject")


def test_dmarc_missing_from_is_permerror(dns):
    assert auth.check_dmarc([], _spf("pass", "x"), [], dns).result == "permerror"
    assert auth.check_dmarc([], _spf("pass", "x"), [], None).result == "permerror"


def test_dmarc_idna2008(dns):
    dns.add("_dmarc.xn--strae-oqa.de", "TXT", "v=DMARC1; p=reject")
    dns.add("_dmarc.strasse.de", "TXT", "v=DMARC1; p=none")
    r = auth.check_dmarc(["straße.de"], _spf("pass", "strasse.de"), [], dns)
    assert (r.from_domain, r.result, r.policy) == ("xn--strae-oqa.de", "fail", "reject")
    assert auth.check_dmarc(["ｅｘａｍｐｌｅ.de"], _spf("pass", "x"), [], dns).result == "permerror"


def test_dmarc_rua_must_be_a_uri(dns):
    dns.add("_dmarc.example.org", "TXT", "v=DMARC1; p=bogus; rua=nonsense")
    r = auth.check_dmarc(["example.org"], _spf("fail", "x"), [], dns)
    assert r.result == "none"


def test_dmarc_missing_p(dns):
    dns.add("_dmarc.example.org", "TXT", "v=DMARC1; rua=mailto:a@example.org")
    r = auth.check_dmarc(["example.org"], _spf("fail", "x"), [], dns)
    assert r.result == "fail" and r.policy == "none"


def test_dmarc_skipped_when_spf_was_not_checked(dns):
    dns.add("_dmarc.example.org", "TXT", "v=DMARC1; p=reject")
    spf_r = auth.SPFResult("skipped", explanation="MAIL FROM unknown")
    r = auth.check_dmarc(["example.org"], spf_r, [_dkim("fail", "example.org")], dns)
    assert r.result == "skipped" and "MAIL FROM unknown" in r.reason


def test_dmarc_skipped_when_aligned_dkim_was_not_checked(dns):
    dns.add("_dmarc.example.org", "TXT", "v=DMARC1; p=reject")
    r = auth.check_dmarc(
        ["example.org"], _spf("fail", "example.org"), [_dkim("skipped", "example.org")], dns
    )
    assert r.result == "skipped"


def test_dmarc_unaligned_temperror_is_ignored(dns):
    dns.add("_dmarc.example.org", "TXT", "v=DMARC1; p=reject")
    r = auth.check_dmarc(
        ["example.org"], _spf("fail", "example.org"), [_dkim("temperror", "slow.example")], dns
    )
    assert r.result == "fail"


def test_spf_idn_and_trailing_dot(dns):
    dns.add("xn--bcher-kva.example", "TXT", "v=spf1 ip4:85.13.140.0/24 -all")
    for mailfrom in ("a@bücher.example", "a@xn--bcher-kva.example."):
        r = auth.check_spf("85.13.140.7", mailfrom, "h.example", dns)
        assert r.result == "pass" and r.domain == "xn--bcher-kva.example"


def test_spf_address_literal_and_domain_form(dns):
    r = auth.check_spf("85.13.140.7", "a@[85.13.140.7]", "h.example", dns)
    assert r.result == "none"
    dns.add("example.org", "TXT", "v=spf1 ip4:85.13.140.0/24 -all")
    r = auth.check_spf("85.13.140.7", "example.org", "h.example", dns)
    assert r.result == "pass"


def test_spf_unusable_ip_is_skipped(dns):
    r = auth.check_spf("85.13.140.7", "a@example.org", "h", dns, unusable="sending IP uncertain")
    assert r.result == "skipped" and r.explanation == "sending IP uncertain"


def test_arc_too_many_sets_is_not_checked(dns):
    r = auth.check_arc(b"x", 11, dns)
    assert r.result == "skipped" and dns.queries == 0


def test_exists_follows_rfc9091(monkeypatch):
    from mailyzer.dnsutil import Resolver

    res = Resolver(nameservers=["127.0.0.1"])
    answers = {}
    monkeypatch.setattr(res, "query", lambda name, qtype: answers.get(qtype, []))
    assert res.exists("x.example") is False  # NXDOMAIN or NODATA for A, AAAA and MX
    answers["MX"] = ["mx"]
    assert res.exists("x.example") is True


def test_spf_not_loaded_from_the_script_directory(tmp_path, monkeypatch):
    bindir = tmp_path / "bin"
    bindir.mkdir()
    (bindir / "spf.py").write_text("raise ImportError('the copy in bin was imported')\n")
    (bindir / "mailyzer").write_text("")
    monkeypatch.setattr(sys, "argv", [str(bindir / "mailyzer")])
    monkeypatch.syspath_prepend(str(bindir))
    monkeypatch.delitem(sys.modules, "spf")
    monkeypatch.delitem(sys.modules, "mailyzer.auth")
    fresh = importlib.import_module("mailyzer.auth")
    assert not fresh.spf.__file__.startswith(str(bindir))
    assert sys.path[0] == str(bindir)
