"""Findings: observations with a fixed id, a level and a text."""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime

from mailyzer.message import Mail, addresses, bare_address
from mailyzer.received import Hop
from mailyzer.util import a_label, org_guess, under

_ADDR = re.compile(r"[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63})+")
_TOKEN = re.compile(r"[^\s<>\"'(),;:\[\]]+")


@dataclass
class Finding:
    id: str
    level: str  # "warn" or "info"
    text: str

    def to_dict(self) -> dict:
        return {"id": self.id, "level": self.level, "text": self.text}


def _domain(addr: str | None) -> str:
    if not addr or "@" not in addr:
        return ""
    return a_label(addr.rpartition("@")[2])


def related(a: str, b: str, org: str | None) -> bool:
    """Same organization: under the DMARC organizational domain if known, else guessed."""
    if not a or not b or a == b:
        return True
    org = org or org_guess(b)
    return under(a, org) and under(b, org)


def _shown_addresses(name: str) -> list[str]:
    # tokenize first, so the address pattern never scans long runs of text
    return [t for t in _TOKEN.findall(name[:2000]) if _ADDR.fullmatch(t)]


def headers(mail: Mail, org: str | None) -> list[Finding]:
    out: list[Finding] = []
    add = out.append
    senders = mail.from_

    if not senders:
        add(Finding("from_missing", "warn", "no From address"))
    elif len(senders) > 1:
        sender_field = mail.get("Sender")
        add(
            Finding(
                "from_multiple",
                "warn",
                f"{len(senders)} From addresses"
                + ("" if sender_field else " and no Sender field (RFC 5322 3.6.2)"),
            )
        )
    if len(mail.msg.get_all("From", [])) > 1:
        add(Finding("from_repeated", "warn", "more than one From header field"))
    if mail.obsolete:
        names = ", ".join(dict.fromkeys(mail.obsolete))
        add(
            Finding(
                "header_obsolete",
                "info",
                f"space before the colon in {names} (obsolete syntax, RFC 5322 4.5): "
                "read as a field",
            )
        )
    if mail.unreadable is not None:
        add(
            Finding(
                "header_unreadable",
                "warn",
                f"a header line is no field, the header fields end there: {mail.unreadable}",
            )
        )
    for s in senders:
        if s.trailing:
            add(
                Finding(
                    "from_trailing",
                    "warn",
                    f"From has text after <{s.address}>: {s.trailing}; "
                    "mail clients may show either",
                )
            )
    for name in ("Subject", "Date", "To", "Message-ID"):
        if len(mail.msg.get_all(name, [])) > 1:
            add(Finding("header_repeated", "warn", f"more than one {name} header field"))

    from_addr = senders[0].address if senders else ""
    from_domain = _domain(from_addr)
    if senders and from_addr and not from_domain:
        add(Finding("from_invalid", "warn", f"From address {from_addr} has no valid domain"))

    if senders:
        for shown in _shown_addresses(senders[0].display_name):
            if shown.lower() != from_addr.lower():
                add(
                    Finding(
                        "display_name_address",
                        "warn",
                        f"From display name shows {shown}, but the address is {from_addr}",
                    )
                )

    rp_raw = mail.get("Return-Path")
    return_path = bare_address(rp_raw)
    if rp_raw is None:
        add(
            Finding(
                "return_path_missing",
                "info",
                "no Return-Path: the envelope sender is unknown (message not as delivered?)",
            )
        )
    elif return_path == "":
        add(Finding("return_path_null", "info", "null Return-Path <> (bounce or auto-reply)"))
    elif not related(_domain(return_path), from_domain, org):
        add(
            Finding(
                "return_path_foreign",
                "info",
                f"Return-Path domain {_domain(return_path)} differs from From domain {from_domain}",
            )
        )

    for rt in addresses(mail.raw_all("Reply-To")):
        if not related(_domain(rt.address), from_domain, org):
            add(
                Finding(
                    "reply_to_foreign", "warn", f"Reply-To {rt.address} is outside the From domain"
                )
            )

    sender = addresses(mail.raw_all("Sender"))
    if sender and not related(_domain(sender[0].address), from_domain, org):
        add(Finding("sender_foreign", "info", f"Sender {sender[0].address} differs from From"))

    msgid = mail.get("Message-ID")
    if not msgid:
        add(Finding("message_id_missing", "info", "no Message-ID"))
    else:
        m = re.search(r"@([^>\s]+)", msgid)
        if m and not related(a_label(m.group(1)), from_domain, org):
            add(
                Finding(
                    "message_id_foreign",
                    "info",
                    f"Message-ID domain {m.group(1).lower()} differs from From domain "
                    f"{from_domain}",
                )
            )
    return out


def dates(mail: Mail, hops: list[Hop], now: datetime | None = None) -> list[Finding]:
    out: list[Finding] = []
    value = mail.get("Date")
    if not value:
        return [Finding("date_missing", "info", "no Date header")]
    try:
        date = parsedate_to_datetime(value)
    except (TypeError, ValueError, IndexError, OverflowError):
        return [Finding("date_invalid", "warn", f"Date header cannot be parsed: {value}")]
    if date is None or date.tzinfo is None:
        return out
    now = now or datetime.now(timezone.utc)
    if date - now > timedelta(minutes=15):
        out.append(Finding("date_future", "warn", "Date header lies in the future"))
    dated = [h for h in hops if h.date]
    if dated:
        first, last = dated[0].date, dated[-1].date
        if date - first > timedelta(minutes=15):
            out.append(
                Finding(
                    "date_after_first_hop", "warn", "Date header lies after the first Received hop"
                )
            )
        if first - date > timedelta(days=1):
            out.append(
                Finding(
                    "date_before_first_hop",
                    "info",
                    "more than a day between Date and the first Received hop",
                )
            )
        if last - date > timedelta(days=1):
            out.append(
                Finding("delivery_slow", "info", "more than a day between Date and final delivery")
            )
        for hop in dated:
            if hop.delay is not None and hop.delay < -300:
                out.append(
                    Finding(
                        "hop_clock_skew",
                        "info",
                        f"hop {hop.index} is dated {int(-hop.delay)} s before the previous one "
                        "(clock skew or forged hop)",
                    )
                )
    return out


def dkim_notes(mail: Mail, results, from_domain: str, org: str | None) -> list[Finding]:
    out: list[Finding] = []
    repeated = {
        name
        for name in ("from", "subject", "to", "date", "reply-to")
        if len(mail.msg.get_all(name, [])) > 1
    }
    aligned_pass = False
    for r in results:
        tag = f"d={r.domain} s={r.selector}"
        if r.result == "pass" and from_domain and under(r.domain or "", org or from_domain):
            aligned_pass = True
        if r.body_length is not None:
            out.append(
                Finding(
                    "dkim_body_length",
                    "warn",
                    f"{tag} signs only the first {r.body_length} bytes of the body "
                    "(l=); text can be appended",
                )
            )
        if r.key_bits and r.key_bits < 2048 and r.result == "pass":
            out.append(Finding("dkim_short_key", "info", f"{tag} uses a {r.key_bits}-bit key"))
        if r.testing:
            out.append(Finding("dkim_testing", "info", f"{tag} key is in testing mode (t=y)"))
        if r.headers and "from" not in r.headers:
            out.append(Finding("dkim_from_unsigned", "warn", f"{tag} does not sign From"))
        for name in sorted(repeated):
            if r.headers.count(name) < len(mail.msg.get_all(name, [])):
                out.append(
                    Finding(
                        "dkim_not_oversigned",
                        "warn",
                        f"{name} appears more than once and {tag} does not cover every copy",
                    )
                )
    if any(r.result == "pass" for r in results) and not aligned_pass and from_domain:
        domains = ", ".join(sorted({r.domain or "?" for r in results if r.result == "pass"}))
        out.append(
            Finding(
                "dkim_third_party",
                "info",
                f"only {domains} signed, not the From domain {from_domain}",
            )
        )
    if any(r.reason.startswith("only the first") for r in results):
        out.append(
            Finding(
                "dkim_too_many",
                "warn",
                f"{len(results)} DKIM signatures; only the first ones were checked",
            )
        )
    return out
