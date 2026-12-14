# Changelog

## 0.1.1

- pyspf is imported from the library path even where its package also
  installs `spf.py` as a command beside `mailyzer`, as the FreeBSD
  `py-pyspf` package does. The copy in `bin` was loaded instead, Python 3.12
  printed a SyntaxWarning from it, and a first run as root left
  `__pycache__/spf.cpython-312.pyc` in `/usr/local/bin`.

## 0.1.0

First release.

- Received chain with entry hop, HELO, reverse DNS and delays; Postfix,
  Exim, Sendmail, qmail, OpenSMTPD, Courier, Microsoft, Gmail and
  Yahoo/AOL formats (Haraka's fields are reported as unreadable); local
  submission (pickup, MSP, qmail-inject, dma, nullmailer, sSMTP, Exim and
  Courier "local") ends the chain, and any other field without a client
  ends it with a warning; fetching (fetchmail, getmail6) and LMTP are
  internal steps
- Trust boundary for Authentication-Results, Received-SPF and Return-Path;
  name claims of the receiver confirmed by DNS; Gmail, Exchange Online and
  milter (OpenDKIM, OpenDMARC) layouts
- IDNA 2008 for international domain names
- SPF, DKIM, ARC, DMARC (DMARCbis tree walk) and iprev, checked against DNS
- Findings with fixed ids, listed in README and manual page: header fields
  (also obsolete `Name :` syntax and text after the From address), DKIM
  strength, disagreements with the receiver and failures it recorded
- DKIM tag names read case-sensitively, as dkimpy verifies them; a tag
  given twice makes the signature permerror
- Bounded work on hostile input: at most 50 Authentication-Results and
  Received-SPF fields, 4096 characters each and 16384 in all for
  Authentication-Results, also on Python 3.9
- Text and JSON output, `--fail-on` with exit status 4 and 5, `--inner` for
  attached messages and bounce reports
- `install.sh` and a single-file `mailyzer.pyz`, built by
  `tools/build-pyz.sh`, reproducibly with the same Python, pip and setuptools
