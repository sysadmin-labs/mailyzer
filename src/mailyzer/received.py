"""The Received chain: hops, delays and the hop where the message entered the receiver."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from typing import Callable

from mailyzer.util import system_org as org_guess

_WORD = r"[^\s;()]+"
_BRACKET_IP = re.compile(r"\[(?:IPv6:)?([0-9A-Fa-f:.]+)\]")
_PLAIN_IP = re.compile(r"(?<![\w:.])([0-9A-Fa-f:.]{7,})(?![\w:.])")
_HELO = re.compile(r"\bhelo=([^\s)]+)", re.I)
_QMAIL_HELO = re.compile(r"^(?:HELO|EHLO)\s+(\S+)$", re.I)
_HOSTNAME = re.compile(r"^[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)*\.[A-Za-z][A-Za-z0-9-]*\.?$")
# Submission by an authenticated user (RFC 3848, and Gmail's API submission).
# Plain HTTP(S) is not on the list: Exchange Online relays between its own
# hosts "with HTTPS".
# mailbox delivery (LMTP, also authenticated: Cyrus) and fetching (fetchmail)
# (getmail6 writes "POP3-SSL", "IMAP4", "IMAP4-SSL")
_LOCAL = re.compile(
    r"^(?:LMTPS?A?|IMAPS?|IMAP4(?:-SSL)?|POP[23]S?|POP3-SSL|APOP|RPOP|KPOP|SDPS|ODMR|ETRN)$", re.I
)
# A process on the host handed the message in, with any header fields it
# liked. In the MTA's comment after the receiving host: Postfix pickup
# "(Postfix, from userid N)", Sendmail's MSP "(8.18.1/8.18.1/Submit)". As
# the whole start of the field: qmail-queue "(qmail N invoked by uid U)"
# (also "by alias", "for bounce"; network mail says "from network"),
# Sendmail "(from user@localhost)". Exim "with local" and "-bs"
# ("local-esmtpsa").
_LOCAL_PROTO = re.compile(r"^local(?:-[a-z]+)?$", re.I)
# dma (FreeBSD's MTA) only takes local mail: "(DragonFly Mail Agent v0.14 on host)"
# sSMTP "by H (sSMTP sendmail emulation)", nullmailer "(nullmailer pid N
# invoked by uid U)"
_LOCAL_MTA = re.compile(
    r"Postfix, from userid -?\d+|[\d.]+/[\d.]+/Submit|DragonFly Mail Agent \S+ on \S+"
    r"|sSMTP sendmail emulation"
)
_LOCAL_START = re.compile(
    r"qmail \d+ invoked (?:by uid \d+|by alias|for bounce)|from [^\s()@]+@localhost"
    r"|nullmailer pid \d+ invoked by uid \d+"
)
# Sendmail "-bs" by a local user: "from helo (user@localhost) by H (8.x/8.x)";
# OpenSMTPD: "from localhost (host [local]) by H (OpenSMTPD)"
_LOCAL_REMARK = re.compile(r"[^\s()@\[\]]+@localhost")
_OPENSMTPD_LOCAL = re.compile(r"\S+ \[local\]")
# records of the receiving system that name no client: qmail-queue over
# qmail-smtpd's field, and simscan ("--enable-received") between them
_NETWORK_START = re.compile(
    r"qmail \d+ invoked from network|simscan \S+ ppid \d+ pid \d+ t [\d.]+s"
)
# Yahoo and AOL write the client's address as the word after "from":
# "from 10.1.2.3 by atlas1.mail.yahoo.com with HTTPS",
# "from 209.85.128.170 (EHLO mail.example) by 10.1.2.3 with SMTPs"
_EHLO_ONLY = re.compile(r"(?:EHLO|HELO) \S+")
_YAHOO = re.compile(r"\.(?:yahoo|aol)\.com$", re.I)
_SUBMISSION = re.compile(r"^(?:UTF8)?(?:E?SMTPS?A|HTTPREST)$", re.I)
_IDENT = re.compile(r"\bident=.*$", re.I)  # Exim writes it last; it may hold anything


# How the receiving host recorded the client's reverse DNS name:
#   verified    a name the receiver checked (Postfix, Exim, Sendmail without a remark)
#   unverified  a name given, but marked as not confirmed ("may be forged", qmail)
#   none        the receiver says there is no usable name (Postfix "unknown",
#               Exim helo= without a name, Sendmail "([ip])")
#   unrecorded  the format has no place for it (Microsoft "(ip)", bare clauses)
RDNS_STATES = ("verified", "unverified", "none", "unrecorded")
MAX_FIELD = 8192  # longer Received fields are parsed only up to this length


@dataclass
class Hop:
    index: int  # 1 is the oldest hop
    position: int  # position of the Received field among all header fields
    from_host: str | None  # the word after "from", as written
    helo: str | None
    from_rdns: str | None  # reverse DNS name, written by the receiving host
    from_ip: str | None
    by_host: str | None
    protocol: str | None
    queue_id: str | None
    recipient: str | None
    date: datetime | None
    rdns_state: str = "unrecorded"
    broken: str = ""  # why the field cannot be read, or ""
    local_mark: bool = False  # the MTA's mark of a local submission
    network_mark: bool = False  # qmail's record of mail from the network
    delay: float | None = None  # seconds since the previous hop
    raw: str = field(default="", repr=False)

    @property
    def local(self) -> bool:
        """Delivery into a mailbox (LMTP) or fetching from one (IMAP, POP3):
        a step inside the receiving system, not where mail came in."""
        return bool(self.protocol and _LOCAL.match(self.protocol))

    @property
    def submission(self) -> bool:
        return bool(self.protocol and _SUBMISSION.match(self.protocol))

    @property
    def local_submission(self) -> bool:
        if self.broken:
            return False
        return self.local_mark or bool(self.protocol and _LOCAL_PROTO.match(self.protocol))

    def to_dict(self) -> dict:
        return {
            "index": self.index,
            "from": self.from_host,
            "helo": self.helo,
            "from_rdns": self.from_rdns,
            "rdns_state": self.rdns_state,
            "broken": self.broken or None,
            "from_ip": self.from_ip,
            "by": self.by_host,
            "with": self.protocol,
            "id": self.queue_id,
            "for": self.recipient,
            "date": self.date.isoformat() if self.date else None,
            "delay": self.delay,
        }


@dataclass
class _Tokens:
    plain: str  # comments, quoted strings and <addresses> blanked, offsets kept
    comments: list[tuple[int, str]]  # top-level comments with their offsets
    enclosed: list[tuple[int, int]]  # top-level quoted strings and <addresses>
    broken: str  # why the field cannot be read, or ""


def _tokenize(text: str) -> _Tokens:
    """Split a Received field in one pass, as RFC 5322 reads it: quoted
    strings (with quoted pairs) and <addresses> are opaque wherever they
    occur, also inside comments, so that a ")" or ">" in a sender's quoted
    local part ends nothing. Anything left open, or a stray closing
    character, makes the field unreadable."""
    out = list(text)
    comments: list[tuple[int, str]] = []
    enclosed: list[tuple[int, int]] = []
    depth, start, i, n = 0, 0, 0, len(text)

    def opaque(i: int) -> int:
        """End (exclusive) of the quoted string or address at i, or -1."""
        close = '"' if text[i] == '"' else ">"
        j = i + 1
        while j < n:
            ch = text[j]
            if ch == "\\":
                j += 2
                continue
            if ch == '"' and close == ">":
                k = opaque(j)
                if k < 0:
                    return -1
                j = k
                continue
            if ch == close:
                return j + 1
            j += 1
        return -1

    while i < n:
        ch = text[i]
        if ch in '"<':
            j = opaque(i)
            if j < 0:
                return _Tokens("", [], [], f"unclosed {ch}")
            for k in range(i + 1, j - 1):
                out[k] = " "
            if depth:
                for k in range(i, j):
                    out[k] = " "
            else:
                enclosed.append((i, j))
            i = j
            continue
        if ch == "\\" and depth:
            out[i] = " "
            if i + 1 < n:
                out[i + 1] = " "
            i += 2
            continue
        if ch == "(":
            if depth == 0:
                start = i
            depth += 1
            out[i] = " "
        elif ch == ")":
            if not depth:
                return _Tokens("", [], [], "stray )")
            depth -= 1
            out[i] = " "
            if depth == 0:
                comments.append((start, text[start + 1 : i]))
        elif ch == ">":
            return _Tokens("", [], [], "stray >")
        elif depth:
            out[i] = " "
        i += 1
    if depth:
        return _Tokens("", [], [], "unclosed (")
    return _Tokens("".join(out), comments, enclosed, "")


def _ip(text: str) -> str | None:
    for pattern in (_BRACKET_IP, _PLAIN_IP):
        for candidate in pattern.findall(text):
            try:
                return str(ipaddress.ip_address(candidate))
            except ValueError:
                continue
    return None


def _date(value: str) -> datetime | None:
    _, sep, tail = value.rpartition(";")
    if not sep:
        return None
    try:
        dt = parsedate_to_datetime(tail.strip())
    except (TypeError, ValueError, IndexError, OverflowError):
        return None
    if dt is not None and dt.tzinfo is None and re.search(r"-0000\s*(?:\(.*\))?\s*$", tail):
        dt = dt.replace(tzinfo=timezone.utc)  # RFC 5322 3.3: UTC, local zone unknown
    return dt if dt is not None and dt.tzinfo is not None else None


# the sender's addresses follow "for" and "envelope-from", a list of them a
# comma; some MTAs write their queue id as "id <...>"
_ADDRESS_KEY = re.compile(r"(?:(?:^|\s)(?:for|envelope-from|id)|,)\s*$", re.I)
_QUOTED = re.compile(r'"(?:[^"\\]|\\.)*"')
_LOOSE = re.compile(r"[\s()]")
_STOP_CLAUSE = re.compile(r"\s(?:id|for)\s", re.I)


def _clauses(plain: str, word: str) -> list[re.Match]:
    # zero width, so that "by by host" yields both candidates
    return list(re.finditer(rf"(?:^|(?<=\s))(?={word}(?:\s+({_WORD}))?(?:\s|$))", plain, re.I))


def _clause(plain: str, word: str) -> tuple[str | None, int]:
    found = [m for m in _clauses(plain, word) if m.group(1)]
    return (found[0].group(1), found[0].end(1)) if found else (None, -1)


def _name(word: str | None) -> str | None:
    if not word:
        return None
    word = word.rpartition("@")[2].strip("[]").rstrip(".").lower()  # Sendmail: user@rdns
    return word if _HOSTNAME.match(word) else None


# The receiving host's own remark about the client: "rdns [ip]", "unknown
# [ip]", "[ip]", "ip" or "user@ip"; Exim adds "helo=name".
_REMARK = re.compile(
    r"^\s*(?:[^\s@\[\]()]+@(?=\[))?(?:(?P<name>[^\s\[\]()]+)\s+)?(?P<b>\[)?(?:IPv6:)?(?:[^\s\[\]]+@)?"
    r"(?P<ip>[0-9A-Fa-f:.]+)(?:\](?::\d{1,5})?)?\s*$"
)
_NESTED = re.compile(r"\([^()]*\)")
_HELO_REMARK = re.compile(r"^\s*(?:HELO|EHLO)\s", re.I)
# spelled exactly as the MTAs write it
_MTA = re.compile(r"(Postfix\b|Exim \d|\d+\.\d+\.\d+/\d+\.\d+\.\d+\b)")
_MICROSOFT = re.compile(r"\bwith\s+(?:Microsoft SMTP Server|HTTPS|mapi)\b", re.I)


def _remark(comment: str) -> dict | None:
    """The parts of a comment written by the receiving host, or None when
    the comment is not such a remark."""
    flat = _NESTED.sub(" ", comment)
    helo = _HELO.search(flat)
    m = _REMARK.match(_IDENT.sub(" ", _HELO.sub(" ", flat)))
    if not m or (m.group("name") or "").upper() in ("HELO", "EHLO"):
        return None  # qmail's "(HELO name)" is the client's word, never its address
    try:
        ip = str(_plain_ip(ipaddress.ip_address(m.group("ip"))))
    except ValueError:
        return None
    return {
        "name": m.group("name"),
        "ip": ip,
        "bracketed": bool(m.group("b")),
        "helo": helo.group(1).strip("[]").lower() if helo else None,
        "forged": bool(re.search(r"may be forged|unverified|not verified", comment, re.I)),
    }


def parse_one(value: str) -> dict:
    """One Received field.

    Only what the receiving host wrote counts: the HELO name is the
    client's and may itself contain parentheses, brackets and "helo=", so
    the client's address and reverse DNS name come from the last remark
    before "by" that has the receiver's form, not from the first one.
    """
    value = value[:MAX_FIELD]
    head = value.rpartition(";")[0] if ";" in value else value
    tokens = _tokenize(head)
    plain, comments = tokens.plain, tokens.comments
    fields: dict = {
        "from_host": None,
        "helo": None,
        "from_rdns": None,
        "from_ip": None,
        "rdns_state": "unrecorded",
        "broken": tokens.broken,
        "local_mark": False,
        "network_mark": False,
    }

    # one from and one by clause; a HELO argument with spaces in it
    # ("a (x) by y") or a quote or address before the receiving host is
    # not what any receiver writes on its own
    if not fields["broken"]:
        for word in ("from", "by"):
            if len(_clauses(plain, word)) > 1:
                fields["broken"] = f'more than one "{word}"'
        if ";" in plain:
            fields["broken"] = '";" outside an address'
    from_word, from_end = _clause(plain, "from")
    by_word, by_end = _clause(plain, "by")
    has_from = bool(_clauses(plain, "from"))
    if not fields["broken"] and has_from:
        if not from_word or from_word.lower() == "by":
            fields["broken"] = 'no name after "from"'
        elif by_end < 0:
            fields["broken"] = 'a client but no "by"'
        elif any(start < by_end for start, _ in tokens.enclosed):
            fields["broken"] = "quoted string or address before the receiving host"
        else:
            # the sender's addresses stand after "for" or "envelope-from";
            # anywhere else a quote or "<" may hide the receiver's own words
            for start, end in tokens.enclosed:
                if not _ADDRESS_KEY.search(plain[:start]):
                    fields["broken"] = "quoted string or address out of place"
                    break
                if head[start] == "<" and _LOOSE.search(_QUOTED.sub("", head[start:end])):
                    # an address holds no space or parenthesis outside quotes:
                    # this "<" swallows the receiver's own words
                    fields["broken"] = "address with spaces"
                    break
    if fields["broken"]:
        fields.update(by_host=None, protocol=None, queue_id=None, recipient=None, date=_date(value))
        return fields
    # the MTA names itself in a comment after the receiving host (Exim
    # after its TLS remark), before the id and for clauses and before
    # any address
    after_by = []
    if by_end >= 0:
        stops = [m.start() for m in [_STOP_CLAUSE.search(plain, by_end)] if m]
        stops += [start for start, _ in tokens.enclosed if start >= by_end]
        until = min(stops, default=len(head))
        after_by = [
            m.group(1).lower()
            for pos, c in comments
            if by_end <= pos < until and (m := _MTA.match(c))
        ]
        fields["local_mark"] = any(
            by_end <= pos < until and _LOCAL_MTA.fullmatch(c.strip()) for pos, c in comments
        )
    if not has_from and comments and not plain[: comments[0][0]].strip():
        first = comments[0][1].strip()
        fields["local_mark"] = fields["local_mark"] or bool(_LOCAL_START.fullmatch(first))
        fields["network_mark"] = bool(_NETWORK_START.fullmatch(first))
    # MTAs known to write only a reverse DNS name that resolves back,
    # recognized by the comment they begin with ("(Postfix)", "(Exim 4.97)",
    # "(8.18.1/8.18.1)")
    exim = any(name.startswith("exim") for name in after_by)
    checks_rdns = bool(after_by)
    if from_word and (by_end < 0 or from_end < by_end):
        fields["from_host"] = from_word.strip("[]").lower()
        fields["helo"] = fields["from_host"]
        near = [c for pos, c in comments if from_end <= pos and (by_end < 0 or pos < by_end)]
        remarks = [r for r in map(_remark, near) if r]
        by_comments = [c.strip() for pos, c in comments if by_end >= 0 and pos >= by_end]
        sendmail = any(name[:1].isdigit() for name in after_by)
        if not remarks and len(near) == 1:
            only = near[0].strip()
            if (sendmail and _LOCAL_REMARK.fullmatch(only)) or (
                "OpenSMTPD" in by_comments and _OPENSMTPD_LOCAL.fullmatch(only)
            ):
                fields["local_mark"] = True
        if not remarks and not near and any(n.startswith("exim") for n in after_by):
            # Exim names the sender's login for local mail ("-oMr" reinjection
            # too); for mail from the network it always writes the address
            if not from_word.startswith("["):
                fields["local_mark"] = True
        ident = next((i for i, c in enumerate(near) if _IDENT.search(c)), None)
        if len(remarks) > 1 or (remarks and near and _HELO_REMARK.match(near[-1])):
            # the receiver writes one; a second one came with the client's words
            fields["broken"] = "more than one client address before the receiving host"
        elif (
            remarks
            and _is_ip(from_word)
            and not from_word.startswith("[")
            and any(_HELO_REMARK.match(c) for c in near)
        ):
            # Yahoo's shape names the address first ("from ip (EHLO name)"):
            # a remark after it came with the client's EHLO argument
            fields["broken"] = "client address both before and after the EHLO name"
        elif ident is not None and ident < len(near) - 1:
            # Exim writes ident= last: a comment after it came from the ident reply
            fields["broken"] = "comment after the ident reply"
        if fields["broken"]:
            fields.update(by_host=None, protocol=None, queue_id=None, recipient=None)
            fields["date"] = _date(value)
            return fields
        qmail = _QMAIL_HELO.match(near[0].strip()) if near else None
        if remarks:
            r = remarks[-1]
            fields["from_ip"] = r["ip"]
            name = r["name"]
            if r["helo"]:
                # Exim: "from rdns ([ip] helo=name)"
                fields["helo"] = r["helo"]
                fields["from_rdns"] = _name(from_word)
                fields["rdns_state"] = "verified" if fields["from_rdns"] else "none"
            elif not r["bracketed"]:
                if _MICROSOFT.search(value):
                    pass  # "from helo (ip)": no reverse DNS recorded at all
                else:
                    # qmail: "from rdns (HELO name) ([user@]ip)", rDNS unchecked
                    if qmail:
                        fields["helo"] = qmail.group(1).strip("[]").lower()
                    fields["from_rdns"] = _name(from_word)
                    fields["rdns_state"] = "unverified" if fields["from_rdns"] else "none"
            elif name and name.lower() == "unknown":
                fields["rdns_state"] = "none"  # Postfix
            elif name:
                # Postfix, Sendmail and others: "from helo (rdns [ip])"
                fields["from_rdns"] = _name(name)
                if not fields["from_rdns"]:
                    fields["rdns_state"] = "none"
                elif r["forged"] or not checks_rdns:
                    fields["rdns_state"] = "unverified"
                else:
                    fields["rdns_state"] = "verified"
            elif exim:
                # Exim leaves out helo= when the HELO name is the checked rDNS name
                fields["from_rdns"] = _name(from_word)
                fields["rdns_state"] = "verified" if fields["from_rdns"] else "none"
            else:
                fields["rdns_state"] = "none"  # Sendmail "from helo ([ip])"
        elif (
            _is_ip(from_word)
            and not from_word.startswith("[")
            and (
                (not near and _YAHOO.search(by_word or ""))
                or (len(near) == 1 and _EHLO_ONLY.fullmatch(near[0].strip()) and _is_ip(by_word))
            )
        ):
            fields["from_ip"] = _ip(from_word)
            if near:
                fields["helo"] = near[0].split()[1].strip("[]").lower()
            fields["rdns_state"] = "none"
        elif from_word.startswith("["):
            # Exim without reverse DNS: "from [ip] (helo=name)"
            fields["from_ip"] = _ip(from_word)
            helo = _HELO.search(near[0]) if near else None
            if helo:
                fields["helo"] = helo.group(1).strip("[]").lower()
            fields["rdns_state"] = "none"

    # the receiver's own clauses follow its host; before it, "with ESMTPSA"
    # could come from the HELO argument
    rest = plain[by_end:] if by_end >= 0 else ""
    proto, _ = _clause(rest, "with")
    qid, _ = _clause(rest, "id")
    rcpt, _ = _clause(rest, "for")
    if by_end >= 0:
        # "for <...>", "for "..."@x" or "id <...>": take the value as written
        for key in ("for", "id"):
            m = re.search(rf"\s{key}\s+", plain[by_end:], re.I)
            if not m:
                continue
            at = by_end + m.end()
            span = next((e for s_, e in tokens.enclosed if s_ == at), None)
            if span:
                word = head[at:span] + re.match(r"[^\s;(),]*", plain[span:]).group(0)
                if key == "for":
                    rcpt = word
                else:
                    qid = word
    fields.update(
        by_host=by_word.lower().rstrip(".") if by_word else None,
        protocol=proto,
        queue_id=qid.strip("<>") if qid else None,
        recipient=rcpt.strip("<>") if rcpt else None,
        date=_date(value),
    )
    return fields


def parse_chain(values: list[str], positions: list[int] | None = None) -> list[Hop]:
    """Turn Received fields (newest first, as in the message) into hops, oldest first."""
    positions = positions or list(range(len(values)))
    hops: list[Hop] = []
    previous: datetime | None = None
    pairs = list(zip(values, positions))
    for index, (value, pos) in enumerate(reversed(pairs), start=1):
        fields = parse_one(value)
        delay = None
        if fields["date"] and previous:
            delay = (fields["date"] - previous).total_seconds()
        if fields["date"]:
            previous = fields["date"]
        hops.append(Hop(index=index, position=pos, delay=delay, raw=value, **fields))
    return hops


def _plain_ip(ip):
    """An IPv4 address written as IPv6 (::ffff:a.b.c.d, Courier) as IPv4:
    Python before 3.13 calls every such address private."""
    mapped = getattr(ip, "ipv4_mapped", None)
    return mapped or ip


_AMT = ipaddress.ip_network("2001:3::/32")


def is_public(ip: str | None) -> bool:
    if not ip:
        return False
    try:
        addr = _plain_ip(ipaddress.ip_address(ip))
        if addr.version == 6 and addr.teredo:
            return True  # a tunnel to a client somewhere on the internet
        if addr.version == 6 and addr in _AMT:
            return True
        return addr.is_global
    except ValueError:
        return False


def receiver_domain(hops: list[Hop]) -> str | None:
    """Registered domain of the system that delivered the message last.

    Taken from the newest Received field that names a client: that one and
    all above it were written by the receiving system, while every older
    one may have come with the message. Newer fields without a client
    ("Received: by ...") are internal records and are passed over. Without
    a domain name there, the receiver is unknown.
    """
    for hop in reversed(hops):
        if hop.broken:
            return None  # older fields may have come with the message
        if hop.local_submission:
            return org_guess(hop.by_host) if hop.by_host and _HOSTNAME.match(hop.by_host) else None
        if (hop.from_host is None and hop.from_ip is None) or hop.local:
            continue
        if hop.by_host and _HOSTNAME.match(hop.by_host):
            return org_guess(hop.by_host)
        return None
    return None


def frontend(receiver: str | None, host: str | None) -> bool:
    """A host of a large platform that takes mail from the internet: its
    client is always the sender, whatever name it gives, and every hop
    above it was written by the platform. Only when the receiver is that
    platform: anywhere else such a hop may be forged."""
    if not host:
        return False
    if receiver == "outlook.com":
        return host.endswith(".mail.protection.outlook.com")  # Exchange Online Protection
    if receiver == "google.com":
        return host == "mx.google.com"
    return False


PLATFORMS = ("outlook.com", "google.com")
# Microsoft's own IPv6 space, over which its hosts relay between each other
_MICROSOFT_V6 = (ipaddress.ip_network("2603:1000::/24"), ipaddress.ip_network("2a01:111::/32"))


def _microsoft_v6(ip: str) -> bool:
    addr = ipaddress.ip_address(ip)
    return addr.version == 6 and any(addr in net for net in _MICROSOFT_V6)


@dataclass
class Entry:
    hop: Hop | None  # the hop where the message entered
    receiver: str | None
    reason: str
    boundary: int | None = None  # fields below this position came with the message
    uncertain: Hop | None = None  # topmost hop taken as internal without proof
    unconfirmed: list[Hop] = field(default_factory=list)  # name claims DNS did not confirm
    confirmed: list[Hop] = field(default_factory=list)  # name claims DNS confirmed
    by_name: list[Hop] = field(default_factory=list)  # public hops taken as internal by name
    refuted: Hop | None = None  # a name claim DNS refuted, passed over as uncertain


def _claims(hop: Hop, receiver: str) -> list[str]:
    """Names the client of a hop gave that place it in the receiver's domain,
    without the receiver having checked them."""
    names = [hop.helo]
    if hop.rdns_state == "unverified":
        names.append(hop.from_rdns)
    return [n for n in dict.fromkeys(names) if n and org_guess(n) == receiver]


def entry_hop(
    hops: list[Hop],
    receiver: str | None = None,
    confirm: Callable[[Hop, list[str]], bool | None] | None = None,
) -> Entry:
    """Find the hop where the message entered the receiving system.

    Walks from the newest hop backwards. A hop is internal when its client
    has a private address, or a reverse DNS name in the receiver's domain
    that the receiving host checked. A name the client chose (HELO) or an
    unchecked reverse DNS name counts only when DNS confirms that it points
    to the client's address (confirm); otherwise that hop is where the
    message entered.

    Microsoft's format records no reverse DNS at all, and large providers
    relay between their own hosts on public addresses. Such a hop, with
    names in the receiver's domain on both ends, is passed over but marks
    the result as uncertain: everything below it may be forged.

    An authenticated submission (ESMTPSA and the like) means the sender is
    a user of the receiving system: there is no SMTP hop to check SPF
    against.
    """
    receiver = receiver or receiver_domain(hops)
    entry = Entry(None, receiver, "")
    above: Hop | None = None
    for hop in reversed(hops):
        if hop.broken:
            # a field no receiver writes on its own: whatever it says, the
            # chain cannot be followed past it
            entry.reason = f"hop {hop.index} cannot be read ({hop.broken})"
            entry.boundary = _top(entry, hop)
            return entry
        if hop.local_submission:
            # everything below came in the file a local process handed over
            entry.reason = f"hop {hop.index} is a local submission on the receiving host"
            entry.boundary = _top(entry, hop)
            return entry
        if hop.local:
            continue  # mailbox delivery or fetching
        if hop.from_host is None and hop.from_ip is None:
            if hop.network_mark or _is_ip(hop.by_host):
                continue  # qmail's record over its SMTP hop; Gmail's "by 2002:..."
            # a record without a client that no known MTA writes for mail
            # from the network: a local submission of an unknown kind
            entry.reason = f"hop {hop.index} names no client and is of no known kind"
            entry.boundary = _top(entry, hop)
            return entry
        if hop.submission:
            entry.reason = (
                f"hop {hop.index} is an authenticated submission ({hop.protocol}) "
                "to the receiving system"
            )
            entry.boundary = _top(entry, hop)
            return entry
        if not hop.from_ip:
            entry.reason = f"hop {hop.index} names no client address"
            entry.boundary = _top(entry, hop)
            return entry
        if not is_public(hop.from_ip):
            continue
        if frontend(receiver, hop.by_host):
            # the hops above were written by the platform itself, unless one
            # of them has a refuted name and came from outside Microsoft's
            # IPv6 space, over which the platform's own hosts talk, or the
            # hop above did not come from this frontend host (EOP: by
            # "X.mail.protection.outlook.com", then from "X.<region>.prod...")
            handed = above is None or _label(above.helo) == _label(hop.by_host)
            if not entry.refuted and handed:
                entry.uncertain = None
            entry.hop, entry.reason = hop, f"Received hop {hop.index}"
            entry.boundary = hop.position
            return entry
        above = hop
        if receiver and hop.rdns_state == "verified" and org_guess(hop.from_rdns) == receiver:
            entry.by_name.append(hop)
            continue
        claims = _claims(hop, receiver) if receiver else []
        if claims:
            verdict = confirm(hop, claims) if confirm else False
            if verdict:
                entry.confirmed.append(hop)
                entry.by_name.append(hop)
                continue
            if verdict is None:
                # DNS could not answer: neither proven nor refuted
                entry.uncertain = entry.uncertain or hop
                continue
            if (
                hop.rdns_state == "unrecorded"
                and org_guess(hop.by_host) == receiver
                and (confirm is None or receiver in PLATFORMS)
            ):
                # Microsoft's format, unproven: without DNS it cannot be
                # refuted, and Microsoft's internal names do not resolve;
                # a frontend hop further down settles it
                entry.uncertain = entry.uncertain or hop
                if confirm is not None and not _microsoft_v6(hop.from_ip):
                    entry.refuted = entry.refuted or hop
                continue
            entry.unconfirmed.append(hop)
        entry.hop = hop
        entry.reason = f"Received hop {hop.index}"
        entry.boundary = _top(entry, hop)
        return entry
    entry.reason = "no hop with a public client address"
    return entry


_ADDRESS_LIKE = re.compile(r"^\[?(?:[0-9a-f]{0,4}:){2,7}[0-9a-f]{0,4}\]?$|^\[?[\d.]+\]?$", re.I)


def _is_ip(text: str | None) -> bool:
    """An address as the receiving host, as Gmail writes its internal hops
    ("by 2002:a05:6400:1234::"), not always a valid one."""
    return bool(_ADDRESS_LIKE.match(text or ""))


def _label(name: str | None) -> str:
    return (name or "").split(".")[0].lower()


def _top(entry: Entry, hop: Hop) -> int:
    return entry.uncertain.position if entry.uncertain else hop.position
