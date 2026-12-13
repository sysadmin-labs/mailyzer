"""Which Authentication-Results and Received-SPF fields came from the receiver.

A receiving system adds its fields on top of the message. Everything below
the Received field of the hop where the message entered was brought along
by the sender and may be forged (untrusted). Fields above that line are from
the receiver (trusted), unless their authserv-id names another domain
(foreign). Between an uncertain hop and the entry hop the receiver may have
written them, or the sender (unconfirmed). Without a known entry hop no
field is trusted.
"""

from __future__ import annotations

import ipaddress
import re

import authres

from mailyzer.message import Mail
from mailyzer.util import system_org as org_guess

_SENDER_IP = re.compile(
    r"\bsender IP is ([0-9A-Fa-f:.]+)|\bdesignates ([0-9A-Fa-f:.]+) as permitted sender"
    r"|(?:^|[\s;(])client-ip=([0-9A-Fa-f:.]+)",
    re.I,
)
_MAILFROM = re.compile(r"smtp\.mailfrom=([^\s;()]+)|envelope-from=\"?<?([^\s;>\"]+)", re.I)


_QUOTED = re.compile(r'"(?:[^"\\]|\\.)*"')
_SENDER_SET = re.compile(
    r"\b(smtp\.mailfrom|smtp\.helo|smtp\.auth|header\.\w+|envelope-from|helo|"
    r"identity|receiver|mechanism|problem)=[^\s;]*",
    re.I,
)
_DOMAIN_OF = re.compile(r"\bdomain of\s+\S+", re.I)


def _ip(text: str) -> str | None:
    """The client address a receiver noted. The sender's own identities
    (MAIL FROM, HELO, header addresses) are blanked out first: an address
    such as client-ip=8.8.4.4@victim.example must not count."""
    text = _QUOTED.sub('""', text)
    text = _SENDER_SET.sub(lambda m: m.group(1) + "=", text)
    text = _DOMAIN_OF.sub("domain of", text)
    for m in _SENDER_IP.finditer(text):
        candidate = next(g for g in m.groups() if g)
        try:
            return str(ipaddress.ip_address(candidate.rstrip(".;")))
        except ValueError:
            continue
    return None


# authres takes quadratic time on long fields: before Python 3.11 every token
# rescans the rest of the field. 4096 characters cost under a second there.
MAX_FIELD = 4096
MAX_PARSED = 16384  # characters of all Authentication-Results fields together
_SPF_RESULTS = {"pass", "fail", "softfail", "neutral", "none", "temperror", "permerror"}


def _parse(value: str, room: int = MAX_PARSED) -> dict:
    entry: dict = {"authserv_id": None, "results": [], "parsed": False, "oversized": False}
    if len(value) > min(MAX_FIELD, room):
        entry["oversized"] = True
        entry["over_budget"] = len(value) <= MAX_FIELD
        return entry
    try:
        parsed = authres.AuthenticationResultsHeader.parse("Authentication-Results: " + value)
    except Exception:  # authres raises many kinds of syntax errors
        # Microsoft writes results without an authserv-id; read them by hand
        for m in re.finditer(r"\b(spf|dkim|dmarc|arc|iprev)=([a-z]+)", value, re.I):
            entry["results"].append(
                {"method": m.group(1).lower(), "result": m.group(2).lower(), "properties": {}}
            )
        return entry
    entry["parsed"] = True
    entry["authserv_id"] = str(parsed.authserv_id)
    entry["results"] = [
        {
            "method": str(r.method).lower(),
            "result": str(r.result).lower(),
            "properties": {f"{p.type}.{p.name}": str(p.value) for p in r.properties},
        }
        for r in parsed.results
    ]
    return entry


MAX_FIELDS = 50  # fields of each kind looked at, from the top


def vouched(mail: Mail, entry_pos: int | None, by_host: str | None, receiver=None) -> set[int]:
    """Positions of fields a receiver writes right below its own Received
    field. Gmail does so: its Received-SPF and Authentication-Results sit
    directly under the Received field of mx.google.com, before the first
    field that came with the message. Only the first of each kind counts."""
    if entry_pos is None or by_host != "mx.google.com" or receiver != "google.com":
        return set()
    names = [k.lower() for k in mail.msg.keys()]
    out: set[int] = set()
    seen: set[str] = set()
    for pos in range(entry_pos + 1, len(names)):
        name = names[pos]
        if name not in ("received-spf", "authentication-results") or name in seen:
            break
        seen.add(name)
        out.add(pos)
    return out


def milter_slot(mail: Mail, entry_pos: int | None) -> set[int]:
    """Positions right below the entry hop's Received field where a milter
    on the receiver puts its fields. Postfix and Sendmail hide their own
    Received field from milters; OpenDKIM inserts at index 0, which lands
    directly below it, OpenDMARC at index 1, one field further down. A
    forger can put a field there too, so these are not trusted, only not
    called forged."""
    if entry_pos is None:
        return set()
    names = [k.lower() for k in mail.msg.keys()]
    out: set[int] = set()
    others = 0
    for pos in range(entry_pos + 1, len(names)):
        if names[pos] in ("authentication-results", "received-spf"):
            if len(out) == 2:
                break  # one each for OpenDKIM and OpenDMARC
            out.add(pos)
            continue
        others += 1
        if others > 1:
            break
    return out


def classify(
    mail: Mail,
    boundary: int | None,
    entry_pos: int | None,
    receiver: str | None,
    trusted_below: set[int] | None = None,
):
    """Authentication-Results and Received-SPF fields, each marked as trusted,
    foreign, unconfirmed or untrusted (see the module docstring)."""
    fields = []
    trusted_below = trusted_below or set()
    room = MAX_PARSED
    for name in ("Authentication-Results", "Received-SPF"):
        pairs = list(zip(mail.raw_all(name), mail.positions(name)))
        for value, pos in pairs[:MAX_FIELDS]:
            if name == "Authentication-Results":
                entry = _parse(value, room)
                if not entry["oversized"]:
                    room -= len(value)
            else:
                word = value.split()[0].lower() if value.split() else ""
                entry = {
                    "authserv_id": None,
                    "parsed": False,
                    "oversized": False,
                    "results": [{"method": "spf", "result": word, "properties": {}}]
                    if word in _SPF_RESULTS
                    else [],
                }
            short = value[:MAX_FIELD]
            entry.update(field=name, position=pos, raw=value, ip=_ip(short))
            m = _MAILFROM.search(short)
            entry["mailfrom"] = next((g for g in m.groups() if g), None) if m else None
            if pos in trusted_below and not (
                entry["authserv_id"] and receiver and org_guess(entry["authserv_id"]) != receiver
            ):
                entry["trust"] = "trusted"
            elif boundary is None:
                entry["trust"] = "untrusted"
            elif pos > (entry_pos if entry_pos is not None else boundary):
                entry["trust"] = "untrusted"
            elif pos > boundary:
                entry["trust"] = "unconfirmed"
            elif entry["authserv_id"] and receiver and org_guess(entry["authserv_id"]) != receiver:
                entry["trust"] = "foreign"
            else:
                entry["trust"] = "trusted"
            fields.append(entry)
        if len(pairs) > MAX_FIELDS:
            fields.append(
                {
                    "field": name,
                    "position": pairs[MAX_FIELDS][1],
                    "raw": "",
                    "authserv_id": None,
                    "results": [],
                    "parsed": False,
                    "oversized": False,
                    "skipped": len(pairs) - MAX_FIELDS,
                    "ip": None,
                    "mailfrom": None,
                    "trust": "untrusted",
                }
            )
    fields.sort(key=lambda e: e["position"])
    return fields


def receiver_view(fields: list[dict]) -> dict:
    """What the receiver itself recorded, taken from its topmost trusted fields."""
    view: dict = {"ip": None, "mailfrom": None, "results": {}, "source": None}
    for entry in fields:
        if entry["trust"] != "trusted":
            continue
        if view["source"] is None:
            view["source"] = entry["authserv_id"] or entry["field"]
        if view["ip"] is None and entry["ip"]:
            view["ip"] = entry["ip"]
        if view["mailfrom"] is None and entry["mailfrom"]:
            view["mailfrom"] = entry["mailfrom"]
        # per method only the topmost field counts: a forged field further
        # down must not add a "pass" to what the receiver itself recorded
        methods: dict[str, list[str]] = {}
        for r in entry["results"]:
            methods.setdefault(r["method"], []).append(r["result"])
        for method, results in methods.items():
            view["results"].setdefault(method, results)
    return view
