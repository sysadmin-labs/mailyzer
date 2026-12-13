"""Small helpers shared by several modules."""

from __future__ import annotations

import re
import unicodedata

import idna

_LABEL = re.compile(r"^[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?$")

# Second-level labels under which registries hand out names, e.g. co.uk.
# Used only where no DNS lookup may be made; DMARC uses the DNS tree walk.
_SLD = {
    "ac",
    "co",
    "com",
    "ed",
    "edu",
    "gob",
    "go",
    "gouv",
    "gov",
    "govt",
    "gv",
    "lg",
    "ltd",
    "me",
    "mil",
    "ne",
    "net",
    "or",
    "org",
    "plc",
    "sch",
}


def safe(text: str) -> str:
    """Make attacker-controlled text harmless for a terminal.

    Control and format characters (ESC, C1 codes, bidi overrides) become
    visible escapes; tabs become spaces.
    """
    out = []
    for ch in text:
        if ch == "\t":
            out.append(" ")
        elif unicodedata.category(ch) in ("Cc", "Cf", "Cs", "Co", "Cn"):
            code = ord(ch)
            out.append(f"\\x{code:02x}" if code < 0x100 else f"\\u{code:04x}")
        else:
            out.append(ch)
    return "".join(out)


def a_label(domain: str | None) -> str:
    """Lower-case A-label form of a domain; "" when it is not a usable name."""
    if not domain:
        return ""
    domain = domain.strip().rstrip(".").lower()
    if not domain:
        return ""
    if not domain.isascii():
        # IDNA 2008 without any mapping: the IDNA 2003 codec of Python
        # would turn straße.de into strasse.de, another domain
        try:
            domain = idna.encode(domain).decode("ascii")
        except (idna.IDNAError, UnicodeError):
            return ""
    if len(domain) > 253:
        return ""
    labels = domain.split(".")
    if any(not _LABEL.match(label) for label in labels) or labels[-1].isdigit():
        return ""  # also refuses address literals such as [192.0.2.1]
    return domain


def org_guess(host: str | None) -> str | None:
    """Registered domain of a host name, guessed without DNS."""
    host = a_label(host)
    if not host or "." not in host:
        return None
    labels = host.split(".")
    if labels[-1].isdigit():
        return None  # an IPv4 address, not a name
    if len(labels) >= 3 and len(labels[-1]) == 2 and labels[-2] in _SLD:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


# Domains one operator uses side by side for the same mail system.
_SAME_SYSTEM = {"office365.com": "outlook.com", "office.com": "outlook.com"}


def system_org(host: str | None) -> str | None:
    """org_guess, with the domains of one mail system folded together."""
    org = org_guess(host)
    return _SAME_SYSTEM.get(org, org) if org else None


def under(domain: str, parent: str) -> bool:
    return bool(domain) and bool(parent) and (domain == parent or domain.endswith("." + parent))
