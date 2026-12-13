# mailyzer

mailyzer reads an e-mail message and tells you where it came from and
whether its sender authentication holds up. It checks SPF, DKIM, ARC,
DMARC and iprev itself, against live DNS, instead of trusting the
`Authentication-Results` fields in the message. Those are shown next to
its own verdict, marked by who wrote them.

## What it checks

- **Received chain**: every hop, oldest first, with HELO name, reverse
  DNS, IP address, receiving host, protocol and the delay to the previous
  hop. Postfix, Exim, Sendmail, qmail and Microsoft formats are read; the
  client's address and reverse DNS name come only from the receiving
  host's own remark, never from the HELO name, which the client chooses
  and which may itself contain parentheses and brackets. The receiver's
  domain comes from the newest hop that names a client (or `--receiver`).
  The hop where the message entered the receiving system gives the
  sending IP address. A hop counts as internal on a private address, or on
  a reverse DNS name in the receiver's domain that Postfix, Exim or
  Sendmail checked; those are recognized by the comment they write after
  the receiving host (`(Postfix)`, `(Exim 4.97)`, `(8.18.1/8.18.1)`). A
  name the client chose (HELO) or an unchecked one (Sendmail's "may be
  forged", qmail, other MTAs) counts only when DNS
  shows that it points to the client's address. An authenticated
  submission (ESMTPSA) means the sender is a user of the receiving system.
  So does a local one: a process on the host handed in the message with
  whatever header fields it liked, so the chain ends there. Recognized are
  Postfix pickup `(Postfix, from userid N)`, Sendmail `(from user@localhost)`,
  `(user@localhost)` next to its version comment and its MSP `/Submit`, Exim and Courier `with local`,
  qmail `(qmail N invoked by uid U)`, OpenSMTPD's `[local]` remark and
  `with ESMTPA`, Exim's sender login without an address (also `-oMr`), dma
  `(DragonFly Mail Agent ...)`, nullmailer `(nullmailer pid N invoked by
  uid U)` and sSMTP `(sSMTP sendmail emulation)`. The marks count only
  where the MTA writes them, never inside an address. Any other field that
  names no client ends the chain too, with a warning (also `from
  localhost` without an address); only qmail's `(qmail N invoked from
  network)`, simscan's record and Gmail's internal `by 2002:...` are
  passed over. Fetching (fetchmail, getmail `POP3-SSL`/`IMAP4-SSL`) and
  mailbox delivery (LMTP) are steps inside the receiving system. Yahoo and
  AOL write the client's address as the bare word after `from`; that is
  read only in their shape.
  Quoted strings and addresses are read as RFC 5322 does, also inside
  comments, so a parenthesis in a sender's address ends nothing. A field
  that no receiver writes on its own (an open parenthesis or quote, a
  second `from` or `by`, a quoted string or address before the receiving
  host or anywhere but after `for` and `envelope-from`, a second client
  address before `by`, a `;` outside an address, a client without `by`)
  is reported as unreadable, and the chain is not followed past it.
  Mailbox delivery (LMTP, also Cyrus' LMTPA) and fetching (IMAP, POP3,
  fetchmail) count as steps inside the receiving system.
- **Trust boundary**: `Authentication-Results` and `Received-SPF` fields
  above the entry hop come from the receiver (*trusted*) or from another
  system after delivery (*foreign*); those below came with the message
  (*untrusted*) and may be forged. Where the receiver recorded the sending
  IP address or MAIL FROM, mailyzer uses that, and it reports when its own
  verdict differs from the receiver's; when the recorded address and the
  chain disagree, SPF is not evaluated. `Return-Path` is used above the
  boundary, or below it when it agrees with what the receiver recorded.
  Without any Received field nothing is trusted. Postfix and Sendmail hide
  their own Received field from milters, so OpenDKIM and OpenDMARC put
  their results right below it, where a sender can put a forged field
  too: such a field is not used, and noted only as info. A field naming
  the receiver further down is reported as forged.
- **Gmail and Exchange Online**: Gmail writes its Received-SPF and
  Authentication-Results right below its own Received field; those two
  count as the receiver's. Exchange Online Protection takes mail from the
  internet on hosts named `*.mail.protection.outlook.com`; that hop is the
  entry whatever name the client gives, and the Microsoft hops above it
  are internal. Microsoft's hosts relay among each other over its own IPv6
  space (2603:1000::/24, 2a01:111::/32); a hop with a refuted name from any
  other address keeps the result uncertain.
- **Uncertain hops**: a hop in Microsoft's format (no reverse DNS) with
  the receiver's names on both ends but no Exchange Online frontend below
  it, or a name claim DNS could not answer for, is passed over, but
  everything below it is *unconfirmed*: SPF is then not evaluated on the
  chain (it could be forged), and DMARC can pass only on an aligned DKIM
  signature. Check the sender with `--ip`.
- **SPF** (RFC 7208) with `pyspf`. A null `Return-Path` (`<>`) is checked
  as `postmaster@` the HELO name; a missing one is not guessed at.
- **DKIM** (RFC 6376): every signature, including the body hash, with
  `dkimpy`. `rsa-sha1` is not accepted (RFC 8301). Reported as well:
  `l=`, keys under 2048 bits, keys in testing mode, From not signed,
  repeated fields not covered, and signatures only by a third party.
  Ed25519 signatures (RFC 8463) need the optional `PyNaCl`.
- **ARC** (RFC 8617): the chain of seals, up to 10 sets.
- Messages over 10 MB are not checked for DKIM and ARC signatures: the
  verification library would need many times that in memory.
- **DMARC**: the DNS tree walk of DMARCbis finds the policy record and the
  organizational domain, with `psd=`, `np=` (RFC 9091) and `t=`; no
  public suffix list is needed. SPF and DKIM are tested for alignment in
  relaxed or strict mode. When no aligned check passed and SPF or an
  aligned DKIM signature could not be checked, the result is `skipped`,
  not `fail`; a temporary error counts only for an aligned domain.
- **iprev** (RFC 8601): does a reverse DNS name of the sending IP address
  lead back to it.
- **Header fields**: a display name showing another address, several From
  addresses, Reply-To, Return-Path, Sender and Message-ID outside the From
  domain, repeated fields, and dates that do not fit the hops. Addresses
  are parsed the same way on every Python version; a missing From, or one
  that yields no valid address, makes DMARC `permerror`. International
  domain names follow IDNA 2008 without mapping (`straße.de` is not
  `strasse.de`).

Text from the message is printed with control characters escaped, so a
message cannot drive your terminal. JSON output is plain ASCII.

A message cannot make the analysis run long either: mailyzer reads the
first 50 Authentication-Results and Received-SPF fields, and of the
Authentication-Results fields only those up to 4096 characters and up to
16384 characters in all. Anything left out is reported (`header_flood`,
`header_oversized`).

## Install

One file, nothing else needed but Python 3.9 or later:

```sh
tools/build-pyz.sh          # builds dist/mailyzer.pyz
./dist/mailyzer.pyz message.eml
```

The file starts `python3` from the PATH (on FreeBSD that needs the
`python3` package); otherwise run it as `python3.11 mailyzer.pyz`. It
carries no PyNaCl, so Ed25519 signatures are reported as not checked. The
bundled packages, in the versions of `tools/pyz-requirements.txt`, keep
their licenses: authres (Apache 2.0), dkimpy (zlib style), dnspython
(ISC), idna (BSD-3-Clause) and pyspf (Python Software Foundation License).

Into its own virtual environment, with the manual page:

```sh
./install.sh                # as root into /usr/local, else into ~/.local
./install.sh --uninstall
```

Or with pip: `pip install .`, and `pip install '.[ed25519]'` for Ed25519
DKIM signatures.

Dependencies: `authres`, `dkimpy`, `dnspython`, `idna`, `pyspf`.

## Usage

```sh
mailyzer message.eml
mailyzer --json message.eml
mailyzer --inner 1 report.eml      # the message attached to a report
mailyzer -n message.eml            # headers only, no DNS
```

| Option | Meaning |
|---|---|
| `-j`, `--json` | report as JSON, with a `schema` version and fixed finding ids |
| `-n`, `--no-dns` | no lookups, only the header fields |
| `-i N`, `--inner N` | analyze the N-th attached message |
| `--ip ADDR`, `--helo NAME` | sending IP address and HELO name, overriding the chain |
| `--receiver DOMAIN` | domain of the receiving system |
| `--nameserver ADDR` | DNS server to ask, instead of the system resolver |
| `--timeout SEC` | timeout per DNS lookup, default 5; 60 s for all of them |
| `--max-size SIZE` | refuse larger input, default `50m` |
| `--fail-on dmarc\|auth\|warn` | exit status 4 when DMARC fails, any check fails, or anything warns; 5 when that cannot be decided |
| `--color auto\|always\|never` | colored output; `NO_COLOR` is honored |

Save the message in full ("Save as" or "Show original" in most mail
clients). With the headers alone, everything except the DKIM body hash can
still be checked.

Exit status: 0 report printed, 1 input not readable, 2 invalid options,
3 internal error, 4 `--fail-on` condition met, 5 `--fail-on` condition
undecided (a temporary DNS error, a check skipped, or `-n`). A mail filter
should treat 5 like a failure or hold the message, not let it through.

## Before you look up a phishing message

Every DNS lookup goes to name servers the sender may run. SPF macros,
unique DKIM selectors and unique subdomains tell the sender when, and
through which resolver, the message is being examined; mailyzer reports
SPF records that use macros. Use `-n` for a silent look, or
`--nameserver` to query through a resolver that does not point back to
you. mailyzer makes no network connections other than DNS lookups.

## Limits

The Received chain is read on the assumption that the receiving MTA
writes the client's HELO name as one word. Postfix replaces spaces and
`<>()\";@` in it with `?` (`NEUTER_CHARACTERS` in `smtpd.c`) and
balances parentheses in the TLS client name; Exim, Sendmail and
OpenSMTPD reject HELO names that are not host names, and qmail replaces
unsafe characters. Against an MTA that writes any HELO text as it came,
mailyzer refuses fields it cannot read safely, but cannot rule out every
arrangement of such text. Haraka is such an MTA: it writes the HELO
name unchecked, which mailyzer then reports as an unreadable field.

Milters other than OpenDKIM and OpenDMARC (rspamd, spamass-milter) may
put their Authentication-Results elsewhere; a field of the receiver
further down is then reported as forged, though it is not used either way.

A message forwarded on the receiving host by a local program (`.forward`
with `|sendmail`, procmail, a `.qmail` file) ends at that local
submission: the original chain below it is shown but not evaluated.

Every client on a private address counts as internal: one in the LAN or
a DMZ, a relay that takes mail without AUTH (msmtp, nullmailer, sSMTP on
another host), a client behind a proxy or NAT that hides its address, a
user of a shared host who submits through localhost (also `sendmail -bs`),
and addresses in 100.64.0.0/10 (CGNAT). The Received fields such a client
brings along are then read as if the receiver had written them. Content
filters that hand mail back over 127.0.0.1 (amavis) look the same, so
this cannot be told apart.

A content filter that hands mail back through `sendmail` (a Postfix pipe
filter as in `FILTER_README`, Exim's `-oMr` reinjection) writes a local
submission above every message: the chain ends there. Give the sending
address with `--ip` to check such mail. SpamAssassin's `report_safe`
wrapper (`from localhost ... with SpamAssassin`) names no client address
and gives a warning; check the attached original with `-i 1`.
OpenSMTPD's `mask-src` leaves out the client and ends the chain. On qmail hosts that run
qmail-smtpd under its own uid, mail from the network reads
`invoked by uid` and counts as local as well.

The checks run now, not at delivery time. A DKIM key rotated since then
makes a good signature fail; mailyzer then reports that the receiver
recorded a pass.

The entry hop is found without knowing the receiver's servers. The
receiver's domain is taken from the newest hop, or from `--receiver`.
Where a hop looks internal only by its name and DNS cannot confirm it,
as between Exchange Online hosts, the report says so; confirm with
`--ip`. The receiver's domain is guessed from host names without a
public suffix list: on shared hosting or cloud platforms (a customer VPS
named in the same domain as the mail server, `amazonaws.com`), a
customer's host may count as part of the receiver. Every public hop that
counts as internal only by its name is listed as a finding: a note for a
relay named like the receiving host (`mx2.example.org` into
`mx1.example.org`), a warning for one from elsewhere in the domain
(`static.83.clients.hoster.example` into `mail.hoster.example`), which
also sets `certain` to false; SPF and DMARC are still evaluated. Two
consequences: a customer host named right next to the mail server
(`vps7.hoster.example`) gets only the note, and a legitimate relay in a
subdomain of the receiver (`filter1.av.example.org` into
`mx1.example.org`) gets the warning, so `--fail-on warn` trips on it.
Check such messages with `--ip`.

The Gmail and Exchange Online rules apply only when the receiver itself is
Gmail or Exchange Online. An organization that routes its mail through its
own gateway into Exchange Online gets that gateway's address as the
sender; give the real one with `--ip`.

`text/rfc822-headers` parts of bounce reports can be read with `--inner`;
they hold no body, so DKIM body hashes fail there.
