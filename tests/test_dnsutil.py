"""The real resolver and its adapters for pyspf and dkimpy, against canned
dnspython answers: everything but the network itself."""

import dns.exception
import dns.name
import dns.rdata
import dns.rdataclass
import dns.rdatatype
import dns.resolver
import pytest

from mailyzer import auth
from mailyzer.dnsutil import DNSError, DNSNameError, Resolver


class Upstream:
    """Stands in for dns.resolver.Resolver.resolve."""

    def __init__(self):
        self.records = {}
        self.errors = {}
        self.calls = []

    def add(self, name, qtype, *texts):
        self.records[(name, qtype)] = [
            dns.rdata.from_text(dns.rdataclass.IN, dns.rdatatype.from_text(qtype), t) for t in texts
        ]

    def resolve(self, qname, qtype, lifetime=None, search=None):
        name = qname.to_text(omit_final_dot=True)
        self.calls.append((name, qtype, lifetime, search))
        if (name, qtype) in self.errors:
            raise self.errors[(name, qtype)]
        if (name, qtype) in self.records:
            return self.records[(name, qtype)]
        if any(n == name for n, _ in self.records):
            raise dns.resolver.NoAnswer()
        raise dns.resolver.NXDOMAIN()


@pytest.fixture
def up():
    return Upstream()


@pytest.fixture
def res(up, monkeypatch):
    r = Resolver(timeout=2.0, nameservers=["192.0.2.53"])
    monkeypatch.setattr(r._res, "resolve", up.resolve)
    return r


def test_nameservers_are_used():
    assert Resolver(nameservers=["192.0.2.53"])._res.nameservers == ["192.0.2.53"]


def test_answer_is_cached_and_counted(res, up):
    up.add("example.org", "A", "192.0.2.1")
    assert res.addresses("Example.ORG.") == ["192.0.2.1"]
    assert res.addresses("example.org") == ["192.0.2.1"]
    assert [c[:2] for c in up.calls] == [("example.org", "A"), ("example.org", "AAAA")]
    assert res.queries == 2
    # never the search list, never longer than the timeout
    assert all(c[3] is False and 0 < c[2] <= 2.0 for c in up.calls)


def test_nxdomain_and_no_answer_are_empty(res, up):
    up.add("example.org", "MX", "10 mx.example.org.")
    assert res.query("example.org", "A") == []  # no answer
    assert res.query("nothing.example", "A") == []  # NXDOMAIN
    assert res.exists("example.org") and not res.exists("nothing.example")


def test_timeout_is_a_temporary_error_and_cached(res, up):
    up.errors[("slow.example", "TXT")] = dns.exception.Timeout()
    for _ in range(2):
        with pytest.raises(DNSError) as exc:
            res.txt("slow.example")
        assert exc.value.temporary and "Timeout" in str(exc.value)
    assert len(up.calls) == 1


def test_unusable_name_is_never_asked(res, up):
    with pytest.raises(DNSNameError) as exc:
        res.query("a" * 64 + ".example", "A")
    assert not exc.value.temporary and up.calls == []


def test_time_budget(up, monkeypatch):
    r = Resolver(timeout=5.0, budget=0.0)
    monkeypatch.setattr(r._res, "resolve", up.resolve)
    with pytest.raises(DNSError, match="budget"):
        r.query("example.org", "A")


def test_txt_joins_strings(res, up):
    up.add("example.org", "TXT", '"v=spf1 " "-all"')
    assert res.txt("example.org") == ["v=spf1 -all"]


def test_ptr(res, up):
    up.add("1.2.0.192.in-addr.arpa", "PTR", "Mail.Example.ORG.")
    assert res.ptr("192.0.2.1") == ["mail.example.org"]


def test_dkim_txt_picks_the_key(res, up):
    up.add("a._domainkey.example.org", "TXT", '"v=DKIM1; p=AAA"')
    up.add("b._domainkey.example.org", "TXT", '"other"', '"v=DKIM1; p=BBB"')
    up.add("c._domainkey.example.org", "TXT", '"p=X"', '"p=Y"')
    assert res.dkim_txt(b"a._domainkey.example.org.") == b"v=DKIM1; p=AAA"
    assert res.dkim_txt(b"b._domainkey.example.org") == b"v=DKIM1; p=BBB"
    assert res.dkim_txt(b"c._domainkey.example.org") is None
    assert res.dkim_txt(b"none._domainkey.example.org") is None


def test_spf_lookup_shapes(res, up):
    up.add("example.org", "A", "192.0.2.1")
    up.add("example.org", "AAAA", "2001:db8::1")
    up.add("example.org", "MX", "10 mx.example.org.")
    up.add("example.org", "TXT", '"v=spf1 " "mx -all"')
    up.add("1.2.0.192.in-addr.arpa", "PTR", "mx.example.org.")
    assert res.spf_lookup("example.org", "A") == [(("example.org", "A"), "192.0.2.1")]
    assert res.spf_lookup("example.org", "AAAA") == [(("example.org", "AAAA"), "2001:db8::1")]
    [(key, (pref, host))] = res.spf_lookup("example.org", "MX")
    assert key == ("example.org", "MX") and pref == 10
    assert host == dns.name.from_text("mx.example.org.")
    assert res.spf_lookup("example.org", "TXT") == [
        (("example.org", "TXT"), [b"v=spf1 ", b"mx -all"])
    ]
    assert res.spf_lookup("1.2.0.192.in-addr.arpa", "PTR") == [
        (("1.2.0.192.in-addr.arpa", "PTR"), "mx.example.org")
    ]


def test_spf_lookup_errors(res, up):
    import spf

    up.errors[("slow.example", "TXT")] = dns.exception.Timeout()
    with pytest.raises(spf.TempError):
        res.spf_lookup("slow.example", "TXT")
    assert res.spf_lookup("a" * 64 + ".example", "TXT") == []


def test_spf_through_pyspf(res, up):
    up.add("example.org", "TXT", '"v=spf1 mx a:relay.example.org -all"')
    up.add("example.org", "MX", "10 mx.example.org.")
    up.add("mx.example.org", "A", "192.0.2.25")
    up.add("relay.example.org", "A", "192.0.2.26")
    for ip, result in (("192.0.2.25", "pass"), ("192.0.2.26", "pass"), ("192.0.2.99", "fail")):
        r = auth.check_spf(ip, "a@example.org", "mx.example.org", res)
        assert r.result == result, (ip, r)


def test_spf_temperror_through_pyspf(res, up):
    up.errors[("example.org", "TXT")] = dns.exception.Timeout()
    r = auth.check_spf("192.0.2.25", "a@example.org", "mx.example.org", res)
    assert r.result == "temperror"
