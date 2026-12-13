"""Shared fixtures: an in-memory DNS and a throwaway DKIM key."""

from __future__ import annotations

import base64
import shutil
import subprocess

import pytest

from mailyzer.dnsutil import DNSError, Resolver


class FakeDNS(Resolver):
    """Answers lookups from a dict; nothing leaves the machine."""

    def __init__(self):
        self.timeout = 1
        self.queries = 0
        self.records: dict[tuple[str, str], list] = {}
        self.fail: set[tuple[str, str]] = set()
        self.nxdomain: set[str] = set()
        self.log: list[tuple[str, str]] = []

    def add(self, name: str, qtype: str, *values) -> None:
        self.records.setdefault((name.lower().rstrip("."), qtype), []).extend(values)

    def _get(self, name: str, qtype: str) -> list:
        key = (name.lower().rstrip("."), qtype)
        self.queries += 1
        self.log.append(key)
        if key in self.fail:
            raise DNSError(f"{key[0]} {qtype}: Timeout")
        return list(self.records.get(key, []))

    def txt(self, name):
        return self._get(name, "TXT")

    def ptr(self, ip):
        return self._get(ip, "PTR")

    def addresses(self, name):
        return self._get(name, "A") + self._get(name, "AAAA")

    def exists(self, name):
        return name.lower() not in self.nxdomain

    def spf_lookup(self, name, qtype, tcpfallback=True, timeout=30):
        import spf

        try:
            values = self._get(name, qtype)
        except DNSError as exc:
            raise spf.TempError(str(exc)) from None
        out = []
        for value in values:
            data = [value.encode()] if qtype in ("TXT", "SPF") else value
            out.append(((name, qtype), data))
        return out


@pytest.fixture
def dns():
    return FakeDNS()


@pytest.fixture(scope="session")
def dkim_key(tmp_path_factory):
    """(private key PEM, public key for the p= tag)."""
    openssl = shutil.which("openssl")
    if not openssl:
        pytest.skip("openssl is needed to create a test key")
    d = tmp_path_factory.mktemp("key")
    priv = d / "key.pem"
    subprocess.run([openssl, "genrsa", "-out", str(priv), "2048"], check=True, capture_output=True)
    der = subprocess.run(
        [openssl, "rsa", "-in", str(priv), "-pubout", "-outform", "DER"],
        check=True,
        capture_output=True,
    ).stdout
    return priv.read_bytes(), base64.b64encode(der).decode()
