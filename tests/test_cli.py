import io
import json

import pytest

from mailyzer import cli

MSG = (
    b"Return-Path: <bounce@mailer.example.com>\n"
    b"Received: from relay.example.com (relay.example.com [85.13.140.7])\n"
    b"\tby mx.example.net (Postfix) with ESMTPS id 4XYZ;\n"
    b"\tFri, 11 Dec 2026 10:00:03 +0100\n"
    b'From: "Bank <service@bank.example>" <alerts@bank-example.example>\n'
    b"To: victim@example.net\n"
    b"Subject: =?UTF-8?Q?Gr=C3=BC=C3=9Fe?=\n"
    b"Date: Fri, 11 Dec 2026 10:00:00 +0100\n"
    b"\n"
    b"Body\n"
)


@pytest.fixture
def eml(tmp_path):
    f = tmp_path / "m.eml"
    f.write_bytes(MSG)
    return str(f)


def test_json(eml, capsys):
    assert cli.main(["--json", "--no-dns", eml]) == 0
    out = capsys.readouterr().out
    report = json.loads(out)
    assert out.isascii()  # control and bidi characters can never reach a terminal raw
    assert report["schema"] == 1
    assert report["sender"]["ip"] == "85.13.140.7"
    assert report["sender"]["helo"] == "relay.example.com"
    assert report["summary"]["subject"] == "Grüße"
    assert report["dns_queries"] == 0


def test_text(eml, capsys):
    assert cli.main(["-n", "--color", "never", eml]) == 0
    out = capsys.readouterr().out
    assert "Received chain" in out and "85.13.140.7" in out and "\033[" not in out


def test_ip_override(eml, capsys):
    cli.main(["-j", "-n", "--ip", "192.0.2.9", "--helo", "h.example", eml])
    sender = json.loads(capsys.readouterr().out)["sender"]
    assert (sender["ip"], sender["helo"], sender["source"]) == (
        "192.0.2.9",
        "h.example",
        "command line",
    )


def test_stdin(monkeypatch, capsys):
    monkeypatch.setattr("sys.stdin", io.TextIOWrapper(io.BytesIO(MSG)))
    assert cli.main(["-j", "-n"]) == 0
    assert json.loads(capsys.readouterr().out)["summary"]["from"] == "alerts@bank-example.example"


def test_fail_on_warn(eml, capsys):
    # the display name shows a foreign address: a warning
    assert cli.main(["-n", "--fail-on", "warn", eml]) == cli.EXIT_VERDICT
    # without DNS nothing about DMARC can be decided
    assert cli.main(["-n", "--fail-on", "dmarc", eml]) == cli.EXIT_UNDECIDED


def test_inner(tmp_path, capsys):
    f = tmp_path / "report.eml"
    f.write_bytes(
        b"From: report@example.net\nMIME-Version: 1.0\n"
        b'Content-Type: multipart/mixed; boundary="b"\n\n--b\n'
        b"Content-Type: message/rfc822\n\n" + MSG + b"\n--b--\n"
    )
    assert cli.main(["-j", "-n", "--inner", "1", str(f)]) == 0
    assert json.loads(capsys.readouterr().out)["summary"]["to"] == "victim@example.net"
    assert cli.main(["-n", "--inner", "2", str(f)]) == cli.EXIT_INPUT


def test_max_size(eml, capsys):
    assert cli.main(["-n", "--max-size", "100", eml]) == cli.EXIT_INPUT
    assert "larger than" in capsys.readouterr().err


def test_missing_file(capsys):
    assert cli.main(["/nonexistent/m.eml"]) == cli.EXIT_INPUT
    assert "No such file" in capsys.readouterr().err


def test_empty_input(tmp_path, capsys):
    f = tmp_path / "e.eml"
    f.write_bytes(b"\n\n")
    assert cli.main(["-n", str(f)]) == cli.EXIT_INPUT


@pytest.mark.parametrize(
    "args",
    [
        ["--ip", "nope", "x"],
        ["--timeout", "0", "x"],
        ["--timeout", "-1", "x"],
        ["--max-size", "lots", "x"],
    ],
)
def test_usage_errors(args):
    with pytest.raises(SystemExit) as exc:
        cli.main(args)
    assert exc.value.code == cli.EXIT_USAGE


def test_internal_error_has_no_traceback(eml, monkeypatch, capsys):
    def boom(*a, **k):
        raise RuntimeError("bad \x1b[2J thing")

    monkeypatch.setattr(cli, "analyze", boom)
    monkeypatch.delenv("MAILYZER_DEBUG", raising=False)
    assert cli.main(["-n", eml]) == cli.EXIT_INTERNAL
    err = capsys.readouterr().err
    assert "Traceback" not in err and "\x1b" not in err and "RuntimeError" in err


@pytest.mark.parametrize(
    "args",
    [
        ["--inner", "0", "x"],
        ["--inner", "-1", "x"],
        ["--timeout", "nan", "x"],
        ["--timeout", "inf", "x"],
    ],
)
def test_more_usage_errors(args):
    with pytest.raises(SystemExit) as exc:
        cli.main(args)
    assert exc.value.code == cli.EXIT_USAGE


def test_garbage_is_an_input_error(tmp_path, capsys):
    f = tmp_path / "g"
    f.write_bytes(b"x")
    assert cli.main(["-n", str(f)]) == cli.EXIT_INPUT
    assert "no header fields" in capsys.readouterr().err


def test_verdict_undecided_and_failed():
    base = {"spf": {"result": "pass"}, "dkim": [], "arc": {"result": "none"}, "findings": []}
    rep = dict(base, dmarc={"result": "temperror"})
    assert cli.verdict(rep, "dmarc") == cli.EXIT_UNDECIDED
    rep = dict(base, dmarc={"result": "fail"})
    assert cli.verdict(rep, "dmarc") == cli.EXIT_VERDICT
    rep = dict(base, dmarc={"result": "pass"}, spf={"result": "skipped"})
    assert cli.verdict(rep, "dmarc") == cli.EXIT_OK
    assert cli.verdict(rep, "auth") == cli.EXIT_UNDECIDED
    assert cli.verdict(rep, None) == cli.EXIT_OK


def test_non_utf8_terminal(eml, tmp_path):
    import os
    import subprocess
    import sys

    f = tmp_path / "jp.eml"
    f.write_bytes(b"From: a@example.org\nSubject: =?UTF-8?B?5pel5pys6Kqe?=\n\nx\n")
    env = dict(os.environ, PYTHONIOENCODING="iso8859-1", LC_ALL="C")
    out = subprocess.run(
        [sys.executable, "-m", "mailyzer", "-n", str(f)], capture_output=True, env=env
    )
    assert out.returncode == 0 and b"\\u65e5" in out.stdout


def test_verdict_takes_the_recorded_failure_when_not_checked():
    base = {
        "spf": {"result": "skipped"},
        "dkim": [],
        "arc": {"result": "none"},
        "dmarc": {"result": "skipped"},
        "findings": [],
    }
    rep = dict(base, recorded={"results": {"dmarc": ["fail"]}})
    assert cli.verdict(rep, "dmarc") == cli.EXIT_VERDICT
    rep = dict(base, recorded={"results": {"dmarc": ["pass"]}})
    assert cli.verdict(rep, "dmarc") == cli.EXIT_UNDECIDED
    rep = dict(base, recorded={"results": {"dkim": ["fail"]}})
    assert cli.verdict(rep, "auth") == cli.EXIT_VERDICT
    rep = dict(base, recorded={"results": {"dkim": ["fail", "pass"]}})
    assert cli.verdict(rep, "auth") == cli.EXIT_UNDECIDED
    # a check made now is not overruled by what was recorded
    rep = dict(base, dmarc={"result": "pass"}, recorded={"results": {"dmarc": ["fail"]}})
    assert cli.verdict(rep, "dmarc") == cli.EXIT_OK


def test_recorded_dkim_fail_without_signature_end_to_end(tmp_path, capsys):
    f = tmp_path / "m.eml"
    f.write_bytes(
        b"Authentication-Results: mx.example.net; dkim=fail header.d=bank.example; spf=pass\n"
        b"Received: from mail.bank.example (mail.bank.example [85.13.140.7]) by "
        b"mx.example.net with ESMTPS; Fri, 11 Dec 2026 10:00:03 +0000\n"
        b"From: a@bank.example\nDate: Fri, 11 Dec 2026 10:00:00 +0000\n\nx\n"
    )
    assert cli.main(["-n", "--json", "--fail-on", "auth", str(f)]) == cli.EXIT_VERDICT
    found = {x["id"] for x in json.loads(capsys.readouterr().out)["findings"]}
    assert "dkim_recorded_fail" in found
    # and the same message without the recorded failure stays undecided
    f.write_bytes(f.read_bytes().replace(b"dkim=fail", b"dkim=pass"))
    assert cli.main(["-n", "--fail-on", "auth", str(f)]) == cli.EXIT_UNDECIDED
