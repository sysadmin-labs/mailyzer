"""Run every check on one message and collect the results as plain data."""

from __future__ import annotations

from mailyzer import __version__, auth, findings, received, trust
from mailyzer.dnsutil import DNSError, Resolver
from mailyzer.findings import Finding
from mailyzer.message import Mail, bare_address
from mailyzer.received import is_public
from mailyzer.util import a_label, org_guess, system_org

SCHEMA = 1


def _confirmer(resolver: Resolver | None):
    """DNS check of a name claim: does one of the claimed names, or a
    reverse DNS name of the client in the same domain, resolve to the
    client's address? Without DNS nothing is confirmed."""
    if resolver is None:
        return None

    def confirm(hop, names: list[str]) -> bool | None:
        """True when confirmed, False when refuted, None when DNS failed."""
        failed = False
        candidates = list(names)
        try:
            ptr = resolver.ptr(hop.from_ip)[:5]
        except DNSError:
            ptr, failed = [], True
        orgs = {system_org(n) for n in names}
        candidates += [n for n in ptr if system_org(n) in orgs]
        for name in dict.fromkeys(candidates):
            try:
                if hop.from_ip in resolver.addresses(name):
                    return True
            except DNSError:
                failed = True
        return None if failed else False

    return confirm


def _parent(name: str | None) -> str | None:
    """The domain a host name sits in: mx1.example.org gives example.org."""
    return name.lower().rstrip(".").split(".", 1)[1] if name and "." in name else None


def _sender(hops, entry, view, ip, helo):
    """Sending IP, HELO, where they came from, whether the IP can be relied
    on ("" or the reason it cannot), and findings about the choice."""
    notes: list[Finding] = []
    hop = entry.hop
    if ip:
        match = next((h for h in hops if h.from_ip == ip), None)
        return ip, helo or (match.helo if match else None), "command line", "", notes

    chain_ip = hop.from_ip if hop else None
    if view["ip"] and is_public(view["ip"]):
        # recorded above the boundary: the receiver's own view
        match = next((h for h in reversed(hops) if h.from_ip == view["ip"]), None)
        why = ""
        if chain_ip and chain_ip != view["ip"] and not entry.uncertain:
            why = (
                f"the receiver recorded sender IP {view['ip']}, the Received chain points to "
                f"{chain_ip}; confirm with --ip"
            )
            notes.append(Finding("sender_ip_disagrees", "warn", why))
        if entry.uncertain:
            u = entry.uncertain
            why = (
                f"sending IP uncertain: hop {u.index} ({u.helo} [{u.from_ip}]) was taken as "
                "internal on its name alone; fields below it may be forged. Confirm with --ip"
            )
            notes.append(Finding("sender_ip_uncertain", "warn", why))
        return (
            view["ip"],
            match.helo if match else None,
            f"recorded by the receiver ({view['source']})",
            why,
            notes,
        )
    if hop and entry.uncertain:
        u = entry.uncertain
        why = (
            f"sending IP uncertain: hop {u.index} ({u.helo} [{u.from_ip}]) was taken as "
            f"internal on its name alone; if it is not, {u.from_ip} sent the message. "
            "Confirm with --ip"
        )
        notes.append(Finding("sender_ip_uncertain", "warn", why))
        return hop.from_ip, hop.helo, entry.reason, why, notes
    if hop:
        return hop.from_ip, hop.helo, entry.reason, "", notes
    if "submission" in entry.reason:
        notes.append(
            Finding(
                "internal_submission",
                "info",
                f"{entry.reason}: there is no SMTP hop to check SPF against",
            )
        )
    elif hops and all(h.local or (h.from_host is None and h.from_ip is None) for h in hops):
        # written on the host itself (cron, a web form: Exim "with local"):
        # no receiver took it in over SMTP, so there is nothing to check SPF against
        notes.append(
            Finding(
                "local_message", "info", "every hop is local: the message never came in by SMTP"
            )
        )
    elif hops:
        notes.append(Finding("entry_unknown", "warn", f"entry hop not found: {entry.reason}"))
    return None, None, None, "", notes


def _mailfrom(mail: Mail, entry, view):
    """MAIL FROM: Return-Path when the receiver wrote it (above the
    boundary), else what the receiver recorded. Some receivers (Exchange
    Online) put Return-Path lower down; there it counts when it agrees
    with the receiver's own record."""
    notes: list[Finding] = []
    rp_raw = mail.get("Return-Path")
    recorded = view["mailfrom"]
    if rp_raw is not None:
        rp = bare_address(rp_raw)
        pos = mail.positions("Return-Path")[0]
        above = entry.boundary is not None and pos <= entry.boundary
        if above or not mail.raw_all("Received"):
            return rp, "Return-Path", notes
        rp_domain = a_label(rp.rpartition("@")[2]) if rp else ""
        rec_domain = a_label((recorded or "").rpartition("@")[2])
        if rp_domain and rp_domain == rec_domain:
            return rp, "Return-Path, as the receiver recorded it", notes
        notes.append(
            Finding(
                "return_path_untrusted",
                "warn" if recorded else "info",
                "Return-Path sits below the entry hop, may have come with the message, and "
                + (
                    f"differs from the receiver's record ({recorded})"
                    if recorded
                    else "is not used"
                ),
            )
        )
    if recorded:
        return recorded, "recorded by the receiver", notes
    return None, None, notes


_RECORDED_BAD = {"fail", "softfail", "permerror"}


def recorded_failed(method: str, recorded: list[str]) -> bool:
    """The receiver recorded a failure for the method and, for DKIM, no pass."""
    if method == "dkim":
        return "fail" in recorded and "pass" not in recorded
    return any(r in _RECORDED_BAD for r in recorded)


def _compare(view: dict, spf_r, dkim_r, dmarc_r) -> list[Finding]:
    """Differences between the receiver's recorded verdicts and the fresh ones."""
    out = []
    mine = {
        "spf": [spf_r.result],
        "dkim": [d.result for d in dkim_r] or ["none"],
        "dmarc": [dmarc_r.result],
    }
    for method, recorded in view["results"].items():
        if method not in mine:
            continue
        # no signature now counts as not checked when the receiver recorded a
        # failure, as --fail-on does; a recorded pass is compared below
        unchecked = all(r in ("skipped", "temperror") for r in mine[method]) or (
            method == "dkim" and not dkim_r and recorded_failed(method, recorded)
        )
        if unchecked:
            # not checked now (-n, DNS trouble): the receiver's own failure is
            # the best evidence there is, and --fail-on counts it
            if recorded_failed(method, recorded):
                out.append(
                    Finding(
                        f"{method}_recorded_fail",
                        "warn",
                        f"the receiver recorded {method}={'/'.join(recorded)} (not checked now)",
                    )
                )
            continue
        theirs_pass = "pass" in recorded
        mine_pass = "pass" in mine[method]
        if theirs_pass != mine_pass:
            # a pass now that the receiver did not see points at a wrong
            # sending hop (forged Received fields) and is worth a warning;
            # the other way round usually means DNS changed since delivery,
            # or a signature that is gone from the message
            if not theirs_pass:
                hint = "; the sending hop may be forged"
            elif method == "dkim" and not dkim_r:
                hint = " (the message carries no DKIM-Signature now)"
            else:
                hint = " (DNS may have changed since delivery, e.g. a rotated DKIM key)"
            out.append(
                Finding(
                    f"{method}_disagrees",
                    "info" if theirs_pass else "warn",
                    f"the receiver recorded {method}={'/'.join(recorded)}, checked now: "
                    f"{'/'.join(mine[method])}{hint}",
                )
            )
    return out


def analyze(
    mail: Mail,
    resolver: Resolver | None,
    ip: str | None = None,
    helo: str | None = None,
    receiver: str | None = None,
) -> dict:
    hops = received.parse_chain(mail.raw_all("Received"), mail.positions("Received"))
    receiver = org_guess(receiver) if receiver else None
    entry = received.entry_hop(hops, receiver, _confirmer(resolver))
    entry_pos = entry.hop.position if entry.hop else None
    vouched = trust.vouched(
        mail, entry_pos, entry.hop.by_host if entry.hop else None, entry.receiver
    )
    fields = trust.classify(mail, entry.boundary, entry_pos, entry.receiver, vouched)
    view = trust.receiver_view(fields)
    # Gmail's own fields sit in that place already: another one there is forged
    slot = set() if vouched else trust.milter_slot(mail, entry_pos)

    out: list[Finding] = []
    sender_ip, sender_helo, source, unusable, notes = _sender(hops, entry, view, ip, helo)
    out += notes
    for hop in entry.unconfirmed:
        claimed = hop.helo if org_guess(hop.helo) == entry.receiver else hop.from_rdns
        out.append(
            Finding(
                "helo_claims_receiver",
                "warn" if resolver else "info",
                f"hop {hop.index}: the client [{hop.from_ip}] calls itself {claimed}, a name "
                "of the receiver, "
                + ("but DNS does not confirm it" if resolver else "unchecked without DNS"),
            )
        )
    for hop in hops:
        if hop.broken:
            # below the boundary it came with the message: noted, not alarming
            below = entry.boundary is not None and hop.position > entry.boundary
            out.append(
                Finding(
                    "received_unreadable",
                    "info" if below else "warn",
                    f"Received hop {hop.index} cannot be read ({hop.broken}); its "
                    "client chose text that no receiver writes, or the field is damaged",
                )
            )
    stray = False
    for hop in entry.by_name:
        # a relay named like the receiving host (mx2.example.org into
        # mx1.example.org) is common; one from elsewhere in the domain
        # (a customer host of a hoster) is what a forged chain needs
        near = _parent(hop.from_rdns or hop.helo) == _parent(hop.by_host)
        stray = stray or not near
        out.append(
            Finding(
                "relay_by_name",
                "info" if near else "warn",
                f"hop {hop.index} ({hop.from_rdns or hop.helo} [{hop.from_ip}]) counts as part of "
                f"the receiver because its name is in {entry.receiver}; if that domain also "
                "names customer hosts (shared hosting, cloud), check the sender with --ip",
            )
        )
    mailfrom, mailfrom_source, notes = _mailfrom(mail, entry, view)
    out += notes

    from_domains = [a.domain for a in mail.from_]
    from_domain = a_label(from_domains[0]) if len(set(from_domains)) == 1 else ""

    auth.prefetch(resolver, from_domains)
    spf_r = auth.check_spf(sender_ip, mailfrom, sender_helo, resolver, unusable)
    dkim_r = auth.check_dkim(mail.raw, mail.raw_all("DKIM-Signature"), mail.has_body, resolver)
    arc_r = auth.check_arc(mail.raw, len(mail.raw_all("ARC-Seal")), resolver)
    dmarc_r = auth.check_dmarc(from_domains, spf_r, dkim_r, resolver)
    iprev_r = auth.check_iprev(None if unusable else sender_ip, resolver)

    org = dmarc_r.org_domain
    out += findings.headers(mail, org)
    out += findings.dates(mail, hops)
    out += findings.dkim_notes(mail, dkim_r, from_domain, org)
    out += _compare(view, spf_r, dkim_r, dmarc_r)

    if mail.mbox_line:
        out.append(Finding("mbox_line", "info", "removed a leading mbox 'From ' line"))
    if not mail.has_body:
        out.append(
            Finding(
                "headers_only", "info", "headers only, no body: DKIM body hashes cannot be checked"
            )
        )
    if mail.mime_error:
        out.append(
            Finding(
                "mime_too_deep",
                "warn",
                "the MIME structure is nested too deeply to parse; only the header fields "
                "were examined",
            )
        )
    if mail.attached():
        out.append(
            Finding(
                "attached_message",
                "info",
                "the message carries an attached message; --inner analyzes it",
            )
        )
    if spf_r.record and ("%{" in spf_r.record or "exp=" in spf_r.record):
        out.append(
            Finding(
                "spf_macros",
                "info",
                "the SPF record uses macros or exp=: its lookups tell the sender "
                "when and from where this message is checked",
            )
        )
    if iprev_r.result == "fail":
        out.append(
            Finding("iprev_fail", "info", f"no reverse DNS name of {sender_ip} resolves back to it")
        )
    for f in fields:
        if f.get("skipped"):
            out.append(
                Finding(
                    "header_flood",
                    "warn",
                    f"{f['skipped']} more {f['field']} fields were not examined",
                )
            )
            continue
        if f["oversized"]:
            why = (
                f": the {trust.MAX_PARSED} characters read of such fields are used up"
                if f.get("over_budget")
                else ""
            )
            out.append(
                Finding(
                    "header_oversized",
                    "warn",
                    f"an {f['field']} field of {len(f['raw'])} characters was not parsed{why}",
                )
            )
        if f["trust"] != "untrusted" or not any(r["result"] == "pass" for r in f["results"]):
            continue
        own = bool(entry.receiver) and system_org(f["authserv_id"]) == entry.receiver
        who = f"{f['field']} of {f['authserv_id'] or 'unnamed host'}"
        if own and f["position"] in slot:
            out.append(
                Finding(
                    "results_unconfirmed",
                    "info",
                    f"{who} sits right below the entry hop, where a milter of the receiver "
                    "(OpenDKIM, OpenDMARC) writes it and a forger can too: not used",
                )
            )
            continue
        out.append(
            Finding(
                "results_injected" if own else "results_carried",
                "warn" if own else "info",
                f"{who} sits below the entry hop "
                + (
                    "but names the receiver: forged"
                    if own
                    else "and came with the message (earlier hop or forged)"
                ),
            )
        )
    if dmarc_r.testing:
        out.append(
            Finding(
                "dmarc_testing",
                "info",
                "the DMARC policy is in testing mode (t=y or pct below 100)",
            )
        )

    first = mail.from_[0] if mail.from_ else None
    return {
        "schema": SCHEMA,
        "mailyzer": __version__,
        "summary": {
            "from": first.address if first else None,
            "from_name": first.display_name if first else None,
            "to": mail.get("To"),
            "subject": mail.get("Subject"),
            "date": mail.get("Date"),
            "message_id": mail.get("Message-ID"),
            "return_path": mail.get("Return-Path"),
            "reply_to": mail.get("Reply-To"),
            "has_body": mail.has_body,
        },
        "hops": [h.to_dict() for h in hops],
        "sender": {
            "ip": sender_ip,
            "helo": sender_helo,
            "source": source,
            "mailfrom": mailfrom,
            "mailfrom_source": mailfrom_source,
            "receiver": entry.receiver,
            "certain": bool(sender_ip) and not unusable and (bool(ip) or not stray),
        },
        "spf": spf_r.to_dict(),
        "dkim": [d.to_dict() for d in dkim_r],
        "arc": arc_r.to_dict(),
        "dmarc": dmarc_r.to_dict(),
        "iprev": iprev_r.to_dict(),
        "authentication_results": [
            {k: f[k] for k in ("field", "trust", "authserv_id", "results", "raw")} for f in fields
        ],
        "recorded": {"source": view["source"], "results": view["results"]},
        "findings": [f.to_dict() for f in out],
        "dns_queries": resolver.queries if resolver else 0,
    }
