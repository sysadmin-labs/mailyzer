"""All DNS access goes through one resolver: shared cache, time budget, chosen servers."""

from __future__ import annotations

import time

import dns.exception
import dns.name
import dns.resolver
import dns.reversename


class DNSError(Exception):
    """A lookup failed for a reason other than "no such record"."""

    temporary = True


class DNSNameError(DNSError):
    """The name itself is unusable (empty or overlong label and the like)."""

    temporary = False


class Resolver:
    def __init__(
        self, timeout: float = 5.0, budget: float = 60.0, nameservers: list[str] | None = None
    ):
        self.timeout = timeout
        self.deadline = time.monotonic() + budget
        self._res = dns.resolver.Resolver(configure=not nameservers)
        if nameservers:
            self._res.nameservers = list(nameservers)
        self._cache: dict[tuple[str, str], object] = {}
        self.queries = 0

    def _lifetime(self) -> float:
        left = self.deadline - time.monotonic()
        if left <= 0:
            raise DNSError("DNS time budget exhausted")
        return min(self.timeout, left)

    def query(self, name: str, qtype: str) -> list:
        """Rdata objects for name/qtype; [] for NXDOMAIN or no answer."""
        key = (name.lower().rstrip("."), qtype)
        cached = self._cache.get(key)
        if isinstance(cached, Exception):
            raise cached
        if cached is not None:
            return cached  # type: ignore[return-value]
        try:
            qname = dns.name.from_text(key[0] + ".")
        except dns.exception.DNSException as exc:
            err = DNSNameError(f"{key[0]!r}: {exc}")
            self._cache[key] = err
            raise err from None
        try:
            self.queries += 1
            answer = self._res.resolve(qname, qtype, lifetime=self._lifetime(), search=False)
            result = list(answer)
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
            result = []
        except dns.exception.DNSException as exc:
            err = DNSError(f"{key[0]} {qtype}: {exc.__class__.__name__}")
            self._cache[key] = err
            raise err from None
        self._cache[key] = result
        return result

    def exists(self, name: str) -> bool:
        """False when the name has no A, AAAA or MX records (RFC 9091 2.1:
        NXDOMAIN or NODATA for all three)."""
        return any(self.query(name, qtype) for qtype in ("A", "AAAA", "MX"))

    def txt(self, name: str) -> list[str]:
        return [b"".join(r.strings).decode("utf-8", "replace") for r in self.query(name, "TXT")]

    def ptr(self, ip: str) -> list[str]:
        name = dns.reversename.from_address(ip).to_text()
        return [r.target.to_text(omit_final_dot=True).lower() for r in self.query(name, "PTR")]

    def addresses(self, name: str) -> list[str]:
        out = []
        for qtype in ("A", "AAAA"):
            out += [r.address for r in self.query(name, qtype)]
        return out

    # adapters for the libraries

    def dkim_txt(self, name: bytes, timeout: float = 5.0) -> bytes | None:
        """The lookup function dkimpy expects."""
        records = self.txt(name.decode("ascii", "replace"))
        if len(records) != 1:
            # several TXT records at a key name are ambiguous; use the one
            # that looks like a key, otherwise none
            records = [r for r in records if "p=" in r]
        return records[0].encode() if len(records) == 1 else None

    def spf_lookup(self, name, qtype, tcpfallback=True, timeout=30):
        """The lookup function pyspf expects (spf.DNSLookup)."""
        import spf

        try:
            rdata = self.query(name, qtype)
        except DNSNameError:
            return []
        except DNSError as exc:
            raise spf.TempError(str(exc)) from None
        out = []
        for r in rdata:
            if qtype in ("A", "AAAA"):
                out.append(((name, qtype), r.address))
            elif qtype == "MX":
                out.append(((name, qtype), (r.preference, r.exchange)))
            elif qtype == "PTR":
                out.append(((name, qtype), r.target.to_text(True)))
            elif qtype in ("TXT", "SPF"):
                out.append(((name, qtype), list(r.strings)))
        return out
