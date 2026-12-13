"""Command line interface."""

from __future__ import annotations

import argparse
import ipaddress
import json
import math
import os
import sys

from mailyzer import __version__
from mailyzer.analyze import analyze, recorded_failed
from mailyzer.dnsutil import Resolver
from mailyzer.message import load
from mailyzer.render import render
from mailyzer.util import safe

EXIT_OK, EXIT_INPUT, EXIT_USAGE, EXIT_INTERNAL, EXIT_VERDICT, EXIT_UNDECIDED = 0, 1, 2, 3, 4, 5
_AUTH_BAD = {"fail", "softfail", "permerror"}
_OPEN = {"temperror", "skipped"}


def _ip(value: str) -> str:
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        raise argparse.ArgumentTypeError(f"not an IP address: {value}") from None


def _positive(value: str) -> float:
    try:
        number = float(value)
    except ValueError:
        number = 0
    if not math.isfinite(number) or number <= 0:
        raise argparse.ArgumentTypeError(f"not a positive number: {value}")
    return number


def _index(value: str) -> int:
    if not value.isdigit() or int(value) < 1:
        raise argparse.ArgumentTypeError(f"not a number from 1 up: {value}")
    return int(value)


def _size(value: str) -> int:
    units = {"k": 1 << 10, "m": 1 << 20, "g": 1 << 30}
    mult = units.get(value[-1:].lower(), 1)
    number = value[:-1] if value[-1:].lower() in units else value
    if not number.isdigit() or int(number) == 0:
        raise argparse.ArgumentTypeError(f"not a size: {value}")
    return int(number) * mult


def parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="mailyzer",
        description="Analyze an e-mail message: Received chain, SPF, DKIM, ARC, DMARC and iprev.",
    )
    p.add_argument(
        "file",
        nargs="?",
        default="-",
        help="message in RFC 5322 format (.eml); '-' or nothing reads stdin",
    )
    p.add_argument("-j", "--json", action="store_true", help="print the report as JSON")
    p.add_argument(
        "-n", "--no-dns", action="store_true", help="no DNS lookups: only parse the headers"
    )
    p.add_argument(
        "-i",
        "--inner",
        type=_index,
        metavar="N",
        help="analyze the N-th attached message instead (counting from 1)",
    )
    p.add_argument("--ip", type=_ip, help="sending IP address, overriding the chain")
    p.add_argument("--helo", help="HELO name of the sending host, used with --ip")
    p.add_argument(
        "--receiver",
        metavar="DOMAIN",
        help="domain of the receiving system (default: from the newest hop)",
    )
    p.add_argument(
        "--nameserver",
        action="append",
        type=_ip,
        metavar="IP",
        help="ask this DNS server instead of the system resolver; repeatable",
    )
    p.add_argument(
        "--timeout",
        type=_positive,
        default=5.0,
        metavar="SEC",
        help="timeout per DNS lookup (default: 5)",
    )
    p.add_argument(
        "--max-size",
        type=_size,
        default=_size("50m"),
        metavar="SIZE",
        help="refuse larger input (default: 50m)",
    )
    p.add_argument(
        "--fail-on",
        choices=("dmarc", "auth", "warn"),
        help="exit with status 4 when DMARC fails (dmarc), when any check "
        "fails (auth), or on any failure or warning (warn); 5 when that "
        "cannot be decided (DNS errors, checks skipped)",
    )
    p.add_argument(
        "--color",
        choices=("auto", "always", "never"),
        default="auto",
        help="colored output (default: auto)",
    )
    p.add_argument("-V", "--version", action="version", version=f"%(prog)s {__version__}")
    return p


def _read(path: str, limit: int) -> bytes:
    if path == "-":
        data = sys.stdin.buffer.read(limit + 1)
    else:
        with open(path, "rb") as fh:
            data = fh.read(limit + 1)
    if len(data) > limit:
        raise ValueError(f"input is larger than {limit} bytes (see --max-size)")
    return data


def verdict(report: dict, mode: str | None) -> int:
    """Exit status for --fail-on: 4 when the condition holds, 5 when it
    cannot be decided (a temporary DNS error, a check that was skipped)."""
    if not mode:
        return EXIT_OK
    recorded = report.get("recorded", {}).get("results", {})

    def own(method: str, mine: list[str]) -> list[str]:
        # a check not made now gives way to the receiver's recorded failure
        open_ = all(r in _OPEN or (method == "dkim" and r == "none") for r in mine)
        if open_ and recorded_failed(method, recorded.get(method, [])):
            return ["fail"]
        return mine

    dmarc = own("dmarc", [report["dmarc"]["result"]])
    if mode == "dmarc":
        results = dmarc
    else:
        # no signature now: only a failure the receiver recorded counts
        dkim = [d["result"] for d in report["dkim"]] or ["none"]
        results = dmarc + own("spf", [report["spf"]["result"]]) + own("dkim", dkim)
        if report["arc"]["result"] != "skipped":
            results.append(report["arc"]["result"])
    if any(r in _AUTH_BAD for r in results):
        return EXIT_VERDICT
    if mode == "warn" and any(f["level"] == "warn" for f in report["findings"]):
        return EXIT_VERDICT
    if any(r in _OPEN for r in results):
        return EXIT_UNDECIDED
    return EXIT_OK


def run(args) -> int:
    try:
        data = _read(args.file, args.max_size)
    except OSError as exc:
        print(f"mailyzer: {safe(str(exc.filename or args.file))}: {exc.strerror}", file=sys.stderr)
        return EXIT_INPUT
    except ValueError as exc:
        print(f"mailyzer: {exc}", file=sys.stderr)
        return EXIT_INPUT
    if not data.strip():
        print("mailyzer: empty input", file=sys.stderr)
        return EXIT_INPUT

    mail = load(data)
    if args.inner:
        try:
            inner = mail.attached_message(args.inner)
        except RecursionError:
            print("mailyzer: the attached message is nested too deeply", file=sys.stderr)
            return EXIT_INPUT
        if inner is None:
            print(
                f"mailyzer: no attached message number {args.inner} (found {len(mail.attached())})",
                file=sys.stderr,
            )
            return EXIT_INPUT
        mail = load(inner)
    if not mail.msg.keys():
        print("mailyzer: no header fields found; is this an e-mail message?", file=sys.stderr)
        return EXIT_INPUT

    resolver = None if args.no_dns else Resolver(timeout=args.timeout, nameservers=args.nameserver)
    report = analyze(mail, resolver, ip=args.ip, helo=args.helo, receiver=args.receiver)

    if args.json:
        # ASCII only: no control or bidi character reaches the reader raw
        json.dump(report, sys.stdout, indent=2, ensure_ascii=True)
        sys.stdout.write("\n")
    else:
        if args.color == "auto":
            color = sys.stdout.isatty() and "NO_COLOR" not in os.environ
        else:
            color = args.color == "always"
        sys.stdout.write(render(report, color=color))
    sys.stdout.flush()
    return verdict(report, args.fail_on)


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        # a terminal in ISO 8859-1 and the like gets escapes, not a crash
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="backslashreplace")
    args = parser().parse_args(argv)
    try:
        return run(args)
    except KeyboardInterrupt:
        return 130
    except BrokenPipeError:
        # the reader went away (mailyzer ... | head); exit quietly
        try:
            devnull = os.open(os.devnull, os.O_WRONLY)
            os.dup2(devnull, sys.stdout.fileno())
        except OSError:
            pass
        return EXIT_OK
    except Exception as exc:  # last resort: no traceback full of message content
        if os.environ.get("MAILYZER_DEBUG"):
            raise
        print(
            f"mailyzer: internal error: {exc.__class__.__name__}: {safe(str(exc))[:200]}",
            file=sys.stderr,
        )
        return EXIT_INTERNAL
