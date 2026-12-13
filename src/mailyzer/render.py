"""Text output for a terminal. Every string from the message passes through safe()."""

from __future__ import annotations

from mailyzer.util import safe

_GOOD = {"pass"}
_BAD = {"fail", "softfail", "permerror", "warn"}
_SOFT = {"temperror", "neutral", "none", "skipped", "info"}
_TRUST = {
    "trusted": "written by the receiver",
    "foreign": "written by another system after delivery",
    "unconfirmed": "below an uncertain hop: receiver or sender",
    "untrusted": "came with the message, may be forged",
}


class Style:
    def __init__(self, color: bool):
        self.color = color

    def _wrap(self, code: str, text: str) -> str:
        return f"\033[{code}m{text}\033[0m" if self.color else text

    def head(self, text: str) -> str:
        return self._wrap("1", text)

    def dim(self, text: str) -> str:
        return self._wrap("2", text)

    def verdict(self, word) -> str:
        word = safe(str(word))
        key = word.lower()
        if key in _GOOD:
            return self._wrap("32", word)
        if key in _BAD:
            return self._wrap("31", word)
        if key in _SOFT:
            return self._wrap("33", word)
        return word


def _s(value) -> str:
    return "" if value is None else safe(str(value))


def _delay(seconds: float | None) -> str:
    if seconds is None:
        return ""
    sign = "-" if seconds < 0 else "+"
    seconds = abs(int(seconds))
    if seconds < 60:
        return f"{sign}{seconds}s"
    if seconds < 3600:
        return f"{sign}{seconds // 60}m{seconds % 60:02d}s"
    return f"{sign}{seconds // 3600}h{seconds % 3600 // 60:02d}m"


def render(report: dict, color: bool = False) -> str:
    s = Style(color)
    lines: list[str] = []
    add = lines.append

    summ = report["summary"]
    add(s.head("Message"))
    name = f'"{_s(summ["from_name"])}" ' if summ.get("from_name") else ""
    for label, value in (
        ("From", f"{name}<{_s(summ['from'])}>" if summ.get("from") else None),
        ("To", _s(summ.get("to"))),
        ("Subject", _s(summ.get("subject"))),
        ("Date", _s(summ.get("date"))),
        ("Return-Path", _s(summ.get("return_path"))),
        ("Reply-To", _s(summ.get("reply_to"))),
        ("Message-ID", _s(summ.get("message_id"))),
    ):
        if value:
            add(f"  {label + ':':<13}{value}")

    add("")
    add(s.head("Received chain") + s.dim("  (oldest first)"))
    if not report["hops"]:
        add("  no Received headers")
    for hop in report["hops"]:
        client = _s(hop["from"]) or "?"
        if hop["helo"] and hop["helo"] != hop["from"]:
            client += f" helo={_s(hop['helo'])}"
        if hop["from_rdns"] and hop["from_rdns"] != hop["from"]:
            client += f" ({_s(hop['from_rdns'])})"
        if hop["from_ip"]:
            client += f" [{_s(hop['from_ip'])}]"
        if not hop["from"] and not hop["from_ip"]:
            client = "-"
        add(f"  {hop['index']:>2}. {client}")
        detail = f"by {_s(hop['by']) or '?'}"
        if hop["with"]:
            detail += f" with {_s(hop['with'])}"
        add(f"      {detail}")
        stamp = hop["date"] or "no date"
        delay = _delay(hop["delay"])
        add(s.dim(f"      {stamp}" + (f"  {delay}" if delay else "")))

    snd = report["sender"]
    add("")
    add(s.head("Sending host"))
    if snd["ip"]:
        add(
            f"  {_s(snd['ip'])}"
            + (f"  helo {_s(snd['helo'])}" if snd["helo"] else "")
            + s.dim(f"  ({_s(snd['source'])})")
        )
    else:
        add("  unknown; use --ip if you know it")
    if snd.get("mailfrom") is not None:
        add(f"  MAIL FROM <{_s(snd['mailfrom'])}>" + s.dim(f"  ({_s(snd['mailfrom_source'])})"))
    if snd.get("receiver"):
        add(s.dim(f"  receiver: {_s(snd['receiver'])}"))

    add("")
    add(s.head("Authentication") + s.dim("  (checked now, not taken from the headers)"))
    spf = report["spf"]
    add(
        f"  SPF    {s.verdict(spf['result'])}"
        + (f"  {_s(spf['domain'])}" if spf.get("domain") else "")
    )
    if spf.get("explanation"):
        add(s.dim(f"         {_s(spf['explanation'])}"))

    if not report["dkim"]:
        add(f"  DKIM   {s.verdict('none')}  no signature")
    for sig in report["dkim"]:
        bits = f" {sig['key_bits']} bit" if sig.get("key_bits") else ""
        add(
            f"  DKIM   {s.verdict(sig['result'])}  d={_s(sig['domain'])} s={_s(sig['selector'])}"
            f" a={_s(sig['algorithm'])}{bits}"
        )
        if sig.get("reason"):
            add(s.dim(f"         {_s(sig['reason'])}"))

    arc = report["arc"]
    add(
        f"  ARC    {s.verdict(arc['result'])}"
        + (f"  {arc['instances']} set(s)" if arc.get("instances") else "")
    )
    if arc.get("reason") and arc["result"] != "none":
        add(s.dim(f"         {_s(arc['reason'])}"))

    dm = report["dmarc"]
    line = f"  DMARC  {s.verdict(dm['result'])}"
    if dm.get("policy"):
        line += f"  {dm['policy_tag']}={_s(dm['policy'])}"
    if dm.get("record_domain"):
        line += f"  record at _dmarc.{_s(dm['record_domain'])}"
    add(line)
    if dm.get("result") in ("pass", "fail", "temperror", "skipped") and dm.get("record"):
        add(
            s.dim(
                f"         SPF aligned: {_yn(dm['spf_aligned'])} (aspf={dm['aspf']}),"
                f" DKIM aligned: {_yn(dm['dkim_aligned'])} (adkim={dm['adkim']})"
                + (
                    f", organizational domain {_s(dm['org_domain'])}"
                    if dm.get("org_domain")
                    else ""
                )
            )
        )
    if dm.get("reason"):
        add(s.dim(f"         {_s(dm['reason'])}"))

    ip = report["iprev"]
    line = f"  iprev  {s.verdict(ip['result'])}"
    if ip.get("confirmed"):
        line += f"  {_s(ip['confirmed'])}"
    elif ip.get("names"):
        line += "  " + ", ".join(_s(n) for n in ip["names"])
    add(line)

    if report["authentication_results"]:
        add("")
        add(s.head("Recorded results") + s.dim("  (as written into the message)"))
        for ar in report["authentication_results"]:
            who = _s(ar["authserv_id"]) or ar["field"]
            add(f"  {who}  " + s.dim(f"[{ar['trust']}: {_TRUST.get(ar['trust'], '')}]"))
            for r in ar["results"]:
                props = " ".join(f"{_s(k)}={_s(v)}" for k, v in r["properties"].items())
                add(f"    {_s(r['method']):<6} {s.verdict(r['result'])}  {s.dim(props)}")

    add("")
    add(s.head("Findings"))
    if not report["findings"]:
        add("  none")
    for f in report["findings"]:
        add(f"  {s.verdict(f['level'])}  {_s(f['text'])}")
    return "\n".join(lines) + "\n"


def _yn(value) -> str:
    return "yes" if value else "no"
