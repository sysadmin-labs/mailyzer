"""SPF, DKIM, ARC, DMARC and iprev, evaluated afresh instead of trusting existing headers."""

from __future__ import annotations

import contextlib
import importlib
import logging
import os
import re
import sys
from dataclasses import dataclass, field

import dkim

from mailyzer.dnsutil import DNSError, Resolver
from mailyzer.util import a_label, under


def _import_spf():
    """Import pyspf from the library path, not from the directory of the running script.

    The FreeBSD py-pyspf package installs spf.py as a command too. Python puts the directory of a
    script first on sys.path, so the mailyzer command in that same directory
    would load the copy meant to be run, and write bytecode beside it.
    """
    script = sys.argv[0] if sys.argv else ""
    if not script or not os.path.isfile(script):
        return importlib.import_module("spf")
    here = os.path.dirname(os.path.abspath(script))
    saved = sys.path[:]
    sys.path[:] = [p for p in saved if os.path.abspath(p or os.curdir) != here]
    try:
        return importlib.import_module("spf")
    finally:
        sys.path[:] = saved


spf = _import_spf()

MAX_SIGNATURES = 10
MAX_ARC_SETS = 10
# dkimpy holds many copies of the message while it verifies; above this size
# signatures are not checked, so a large message cannot exhaust memory
MAX_SIGNED_SIZE = 10 << 20


def _tags(value: str, fold: bool = False) -> tuple[dict[str, str], list[str]]:
    """Tag=value list as tags and the names that appear more than once.

    DKIM tag names are case-sensitive (RFC 6376 3.2), and dkimpy reads them
    so: `D=` is not `d=`. Read them the same way, or the domain shown and
    used for DMARC is not the one whose key verified the signature. DMARC
    tags are ABNF literals and ignore case (fold).
    """
    tags: dict[str, str] = {}
    twice = []
    for part in value.split(";"):
        key, sep, val = part.partition("=")
        if not sep:
            continue
        key = key.strip().lower() if fold else key.strip()
        if key in tags:
            twice.append(key)
            continue
        tags[key] = re.sub(r"\s+", "", val)
    return tags, twice


def _asdict(obj) -> dict:
    return dict(obj.__dict__)


# SPF


@dataclass
class SPFResult:
    result: str  # pass fail softfail neutral none temperror permerror skipped
    ip: str | None = None
    helo: str | None = None
    mailfrom: str | None = None
    domain: str | None = None
    explanation: str = ""
    record: str | None = None

    to_dict = _asdict


@contextlib.contextmanager
def _spf_dns(resolver: Resolver):
    saved = spf.DNSLookup
    spf.DNSLookup = resolver.spf_lookup
    try:
        yield
    finally:
        spf.DNSLookup = saved


def check_spf(
    ip: str | None,
    mailfrom: str | None,
    helo: str | None,
    resolver: Resolver | None,
    unusable: str = "",
) -> SPFResult:
    """SPF for MAIL FROM (or HELO for the null path) from the sending IP.

    mailfrom may be an address, a bare domain (as Authentication-Results
    record it), "" for the null path, or None when unknown. A non-empty
    unusable says why the sending IP cannot be relied on.
    """
    if resolver is None:
        return SPFResult("skipped", ip, helo, mailfrom, explanation="DNS lookups disabled")
    if not ip:
        return SPFResult("skipped", explanation="sending IP address unknown")
    if unusable:
        return SPFResult("skipped", ip, helo, mailfrom, explanation=unusable)
    if mailfrom is None:
        return SPFResult(
            "skipped", ip, helo, None, explanation="MAIL FROM unknown (no usable Return-Path)"
        )
    helo = helo or ""
    if mailfrom:
        local, at, dom = mailfrom.rpartition("@")
        local = local if at else "postmaster"
    else:
        # RFC 7208 2.4: the null path <> is checked as postmaster@helo
        local, dom = "postmaster", helo
    domain = a_label(dom)
    if not domain or not local:
        if not mailfrom and not helo:
            return SPFResult("skipped", ip, helo, mailfrom, explanation="null path and no HELO")
        return SPFResult(
            "none", ip, helo, mailfrom, explanation="no valid domain to check (RFC 7208 4.3)"
        )
    identity = f"{local}@{domain}"
    try:
        records = [r for r in resolver.txt(domain) if r.lower().startswith("v=spf1")]
    except DNSError:
        records = []
    with _spf_dns(resolver):
        result, explanation = spf.check2(
            i=ip, s=identity, h=a_label(helo) or domain, timeout=resolver.timeout, querytime=30
        )
    return SPFResult(
        result, ip, helo, mailfrom, domain, explanation, records[0] if len(records) == 1 else None
    )


# DKIM


@dataclass
class DKIMResult:
    domain: str | None
    selector: str | None
    algorithm: str | None
    result: str  # pass fail permerror temperror skipped
    reason: str = ""
    headers: list[str] = field(default_factory=list)
    key_bits: int | None = None
    body_length: int | None = None  # the l= tag
    testing: bool = False  # t=y in the key record
    notes: list[str] = field(default_factory=list)

    to_dict = _asdict


class _Collect(logging.Handler):
    def __init__(self):
        super().__init__(logging.DEBUG)
        self.messages: list[str] = []

    def emit(self, record):
        self.messages.append(record.getMessage())


def _have_nacl() -> bool:
    try:
        import nacl.signing  # noqa: F401
    except ImportError:
        return False
    return True


def _verify_one(raw: bytes, idx: int, item: DKIMResult, resolver: Resolver) -> None:
    if not item.domain or not item.selector:
        item.result, item.reason = "permerror", "d= or s= missing"
        return
    keyname = f"{item.selector}._domainkey.{item.domain}"
    try:
        records = resolver.txt(keyname)
    except DNSError as exc:
        item.result = "temperror" if exc.temporary else "permerror"
        item.reason = str(exc)
        return
    if not records:
        item.result, item.reason = "permerror", f"no key at {keyname}"
        return
    key, _ = _tags(
        records[0] if len(records) == 1 else next((r for r in records if "p=" in r), records[0])
    )
    if not key.get("p"):
        item.result, item.reason = "permerror", "key revoked (empty p=)"
        return
    item.testing = "y" in key.get("t", "").split(":")
    if key.get("k", "rsa") == "ed25519" and not _have_nacl():
        item.result = "skipped"
        item.reason = "ed25519 signature not checked: PyNaCl is not installed"
        return

    logger = logging.getLogger(f"mailyzer.dkim.{idx}")
    logger.propagate = False
    logger.setLevel(logging.DEBUG)
    collect = _Collect()
    logger.handlers = [collect]
    try:
        verifier = dkim.DKIM(raw, logger=logger, timeout=resolver.timeout)
        ok = verifier.verify(idx=idx, dnsfunc=resolver.dkim_txt)
    except DNSError as exc:
        item.result = "temperror" if exc.temporary else "permerror"
        item.reason = str(exc)
        return
    except dkim.ValidationError as exc:
        # only a broken hash is a failed signature; anything else (expired,
        # malformed tags) makes the signature unusable: permerror, RFC 6376 6.1.1
        reason = str(exc)
        item.result = "fail" if "hash mismatch" in reason else "permerror"
        item.reason = reason
        return
    except dkim.DKIMException as exc:
        item.result, item.reason = "permerror", str(exc)
        return
    except Exception as exc:  # dkimpy fails on some malformed messages
        item.result = "permerror"
        item.reason = f"the message cannot be verified as it is ({exc.__class__.__name__})"
        return
    item.key_bits = getattr(verifier, "keysize", None)
    if ok:
        item.result = "pass"
    else:
        errors = [m for m in collect.messages if "rror" in m]
        item.result = "permerror" if errors else "fail"
        item.reason = errors[-1] if errors else "signature does not verify"


def check_dkim(
    raw: bytes, signatures: list[str], has_body: bool, resolver: Resolver | None
) -> list[DKIMResult]:
    results = []
    for idx, value in enumerate(signatures):
        tags, twice = _tags(value)
        length = tags.get("l")
        item = DKIMResult(
            domain=a_label(tags.get("d")) or None,
            selector=tags.get("s") or None,
            algorithm=tags.get("a") or None,
            result="skipped",
            headers=[h.strip().lower() for h in tags.get("h", "").split(":") if h.strip()],
            body_length=int(length) if length and length.isdigit() else None,
        )
        results.append(item)
        if idx >= MAX_SIGNATURES:
            item.reason = f"only the first {MAX_SIGNATURES} signatures are checked"
            continue
        if twice:
            item.result = "permerror"
            item.reason = f"tag {twice[0]}= appears more than once (RFC 6376 3.2)"
            continue
        if resolver is None:
            item.reason = "DNS lookups disabled"
            continue
        if len(raw) > MAX_SIGNED_SIZE:
            item.reason = f"message larger than {MAX_SIGNED_SIZE >> 20} MB: not checked"
            continue
        _verify_one(raw, idx, item, resolver)
        if item.algorithm == "rsa-sha1" and item.result == "pass":
            item.result = "permerror"
            item.reason = "rsa-sha1 is no longer acceptable (RFC 8301); the hash itself matches"
        if "body hash" in item.reason and not has_body:
            item.reason = "the file has no body, so the body hash cannot match"
    return results


# ARC


@dataclass
class ARCResult:
    result: str  # pass fail none temperror skipped
    reason: str = ""
    instances: int = 0
    first_results: str | None = None  # ARC-Authentication-Results of i=1

    to_dict = _asdict


def check_arc(raw: bytes, seals: int, resolver: Resolver | None) -> ARCResult:
    if seals == 0:
        return ARCResult("none", "no ARC headers")
    if resolver is None:
        return ARCResult("skipped", "DNS lookups disabled", seals)
    if seals > 50:
        return ARCResult("fail", "more than 50 ARC sets (RFC 8617 4.2.1)", seals)
    if len(raw) > MAX_SIGNED_SIZE:
        return ARCResult(
            "skipped", f"message larger than {MAX_SIGNED_SIZE >> 20} MB: not checked", seals
        )
    if seals > MAX_ARC_SETS:
        return ARCResult(
            "skipped", f"{seals} ARC sets; only chains of up to {MAX_ARC_SETS} are checked", seals
        )
    try:
        cv, _results, reason = dkim.arc_verify(raw, dnsfunc=resolver.dkim_txt)
    except DNSError as exc:
        return ARCResult("temperror" if exc.temporary else "fail", str(exc), seals)
    except dkim.DKIMException as exc:
        return ARCResult("fail", str(exc), seals)
    except Exception as exc:  # dkimpy fails on some malformed messages
        why = f"the message cannot be verified as it is ({exc.__class__.__name__})"
        return ARCResult("fail", why, seals)
    if isinstance(cv, bytes):
        cv = cv.decode()
    return ARCResult(cv if cv in ("pass", "fail", "none") else "fail", reason or "", seals)


# DMARC


@dataclass
class DMARCResult:
    result: str  # pass fail none temperror permerror skipped
    from_domain: str | None = None
    record_domain: str | None = None
    org_domain: str | None = None
    record: str | None = None
    policy: str | None = None
    policy_tag: str | None = None  # p, sp or np
    adkim: str = "r"
    aspf: str = "r"
    testing: bool = False  # t=y (DMARCbis) or pct below 100
    rua: bool = False
    spf_aligned: bool | None = None
    dkim_aligned: bool | None = None
    reason: str = ""

    to_dict = _asdict


_POLICIES = ("none", "quarantine", "reject")


def _record(resolver: Resolver, domain: str) -> dict[str, str] | None:
    """The DMARC record at domain as tags, None if there is no single valid one."""
    found = []
    for txt in resolver.txt(f"_dmarc.{domain}"):
        first, _, _ = txt.partition(";")
        key, _, val = first.partition("=")
        if key.strip() == "v" and val.strip() == "DMARC1":
            found.append(txt)
    if len(found) != 1:
        return None
    tags, _ = _tags(found[0], fold=True)
    for key in ("p", "sp", "np", "adkim", "aspf", "psd", "t"):
        if key in tags:
            tags[key] = tags[key].lower()  # ABNF literals ignore case
    tags["_raw"] = found[0]
    return tags


def _valid_rua(value: str | None) -> bool:
    return any(
        re.fullmatch(r"mailto:[^@\s]+@[^@\s!]+(?:![0-9]+[kmgt]?)?", uri.strip(), re.I)
        for uri in (value or "").split(",")
    )


def _walk(domain: str) -> list[str]:
    """Names to query in the DMARCbis DNS tree walk, author domain first, TLD last."""
    labels = domain.split(".")
    names = [domain]
    if len(labels) > 8:
        labels = labels[-7:]
        names.append(".".join(labels))
    while len(labels) > 1:
        labels = labels[1:]
        names.append(".".join(labels))
    return list(dict.fromkeys(names))


def prefetch(resolver: Resolver | None, from_domains: list[str]) -> None:
    """Look up the DMARC records first, before any name the sender chose:
    slow lookups for those must not use up the time budget DMARC needs."""
    domains = {a_label(d) for d in from_domains}
    if resolver is None or len(domains) != 1 or "" in domains:
        return
    for name in _walk(domains.pop()):
        try:
            resolver.txt(f"_dmarc.{name}")
        except DNSError:
            return


def org_domain(resolver: Resolver, domain: str) -> str:
    """Organizational domain by the DMARCbis tree walk (no public suffix list)."""
    candidate = None
    names = _walk(domain)
    for i, name in enumerate(names):
        tags = _record(resolver, name)
        if not tags:
            continue
        psd = tags.get("psd")  # lower-cased by _record
        if psd == "n":
            return name
        if psd == "y":
            # one label below the public suffix domain, taken from the author domain
            return names[i - 1] if i > 0 else domain
        candidate = name
    return candidate or domain


def aligned(domain: str | None, from_domain: str, org: str, mode: str) -> bool:
    domain = a_label(domain)
    if not domain:
        return False
    if mode == "s":
        return domain == from_domain
    return under(domain, org)


def check_dmarc(
    from_domains: list[str],
    spf_result: SPFResult,
    dkim_results: list[DKIMResult],
    resolver: Resolver | None,
) -> DMARCResult:
    domains = sorted({a_label(d) for d in from_domains})
    if not from_domains:
        # RFC 7489 6.6.1: without an author domain there is nothing to
        # align with; such a message is a candidate for rejection
        return DMARCResult("permerror", reason="no From address (RFC 7489 6.6.1)")
    if len(domains) > 1:
        return DMARCResult("permerror", reason="From addresses in several domains (RFC 7489 6.6.1)")
    from_domain = domains[0]
    if not from_domain:
        return DMARCResult("permerror", reason="From domain is not a valid domain name")
    if resolver is None:
        return DMARCResult("skipped", from_domain, reason="DNS lookups disabled")

    names = _walk(from_domain)
    records: dict[str, dict] = {}
    policy_at = None
    try:
        for name in names:
            tags = _record(resolver, name)
            if tags:
                records[name] = tags
                policy_at = name
                break
    except DNSError as exc:
        return DMARCResult(
            "temperror" if exc.temporary else "permerror", from_domain, reason=str(exc)
        )
    if not policy_at:
        return DMARCResult("none", from_domain, org_domain=from_domain, reason="no DMARC record")

    tags = records[policy_at]
    note = ""
    try:
        org = org_domain(resolver, from_domain)
    except DNSError as exc:
        org, note = policy_at, f"organizational domain uncertain: {exc}"

    policy_tag = "p"
    if policy_at != from_domain:
        policy_tag = "sp" if "sp" in tags else "p"
        if "np" in tags:
            try:
                if not resolver.exists(from_domain):
                    policy_tag = "np"
            except DNSError as exc:
                note = "; ".join(filter(None, [note, f"existence of {from_domain} unknown: {exc}"]))
    # DMARCbis 5.3/5.4: an invalid p, sp or np means p=none when a valid rua
    # is there, and no DMARC processing at all otherwise
    # an invalid sp or np matters only where it applies; then p does
    if policy_tag != "p" and tags.get(policy_tag) not in _POLICIES:
        note = "; ".join(filter(None, [note, f"invalid {policy_tag}=, p= applies"]))
        policy_tag = "p"
    bad = [] if tags.get("p") in _POLICIES else ["p"]
    policy = tags.get(policy_tag, "")
    if bad:
        if not _valid_rua(tags.get("rua")):
            return DMARCResult(
                "none",
                from_domain,
                policy_at,
                org,
                tags["_raw"],
                reason=f"invalid or missing {', '.join(bad)} and no valid rua: "
                "no DMARC processing (DMARCbis)",
            )
        policy, note = "none", "; ".join(filter(None, [note, f"invalid {', '.join(bad)}: p=none"]))
    pct = tags.get("pct", "100")
    res = DMARCResult(
        "fail",
        from_domain,
        policy_at,
        org,
        tags["_raw"],
        policy,
        policy_tag,
        adkim="s" if tags.get("adkim") == "s" else "r",
        aspf="s" if tags.get("aspf") == "s" else "r",
        testing=tags.get("t") == "y" or (pct.isdigit() and int(pct) < 100),
        rua=_valid_rua(tags.get("rua")),
    )
    spf_aligned = aligned(spf_result.domain, from_domain, org, res.aspf)
    res.spf_aligned = spf_result.result == "pass" and spf_aligned
    res.dkim_aligned = any(
        d.result == "pass" and aligned(d.domain, from_domain, org, res.adkim) for d in dkim_results
    )
    # only an aligned identifier can change the verdict, so only its
    # temporary errors and skipped checks count; an unrelated slow domain
    # must not turn a fail into "temperror"
    aligned_dkim = [d for d in dkim_results if aligned(d.domain, from_domain, org, res.adkim)]
    spf_open = spf_result.result == "skipped" or (spf_aligned and spf_result.result == "temperror")
    if res.spf_aligned or res.dkim_aligned:
        res.result = "pass"
    elif (spf_aligned and spf_result.result == "temperror") or any(
        d.result == "temperror" for d in aligned_dkim
    ):
        res.result = "temperror"
        res.reason = "no aligned pass, and an aligned check had a temporary error"
    elif spf_open or any(d.result == "skipped" for d in aligned_dkim):
        res.result = "skipped"
        missing = []
        if spf_result.result == "skipped":
            missing.append(f"SPF ({spf_result.explanation})")
        missing += [f"DKIM d={d.domain}" for d in aligned_dkim if d.result == "skipped"]
        res.reason = "no aligned pass so far, and not checked: " + ", ".join(missing)
    else:
        res.reason = "neither SPF nor DKIM passed with an aligned domain"
    if note:
        res.reason = f"{res.reason}; {note}" if res.reason else note
    return res


# iprev (RFC 8601 2.7.3)


@dataclass
class IprevResult:
    result: str  # pass fail temperror permerror skipped
    ip: str | None = None
    names: list[str] = field(default_factory=list)
    confirmed: str | None = None  # a name whose A/AAAA records lead back to the IP

    to_dict = _asdict


def check_iprev(ip: str | None, resolver: Resolver | None) -> IprevResult:
    if resolver is None:
        return IprevResult("skipped", ip)
    if not ip:
        return IprevResult("skipped")
    try:
        names = resolver.ptr(ip)[:10]
    except DNSError as exc:
        return IprevResult("temperror" if exc.temporary else "permerror", ip)
    res = IprevResult("fail", ip, names)
    for name in names:
        try:
            if ip in resolver.addresses(name):
                res.result, res.confirmed = "pass", name
                break
        except DNSError as exc:
            if exc.temporary:
                res.result = "temperror"
    return res
