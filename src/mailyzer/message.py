"""Loading a message and reading its header fields."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from email import message_from_bytes
from email.errors import MessageError
from email.generator import BytesGenerator
from email.header import Header, decode_header, make_header
from email.message import Message
from email.parser import BytesHeaderParser
from email.policy import compat32
from io import BytesIO

_HEADER_END = re.compile(rb"\r?\n\r?\n")
# an mbox separator, not "From : x", the obsolete form of the From field
_MBOX_FROM = re.compile(rb"\AFrom (?![ \t]*:)[^\r\n]*\r?\n")
_OBSOLETE = re.compile(rb"^([\x21-\x39\x3b-\x7e]+)[ \t]+:", re.M)
_FIELD = re.compile(rb"[\x21-\x39\x3b-\x7e]+:|[ \t]|\Z")
MAX_DEPTH = 20  # MIME nesting looked into for attached messages
MAX_PARTS = 1000
_ATTACHED = ("message/rfc822", "text/rfc822-headers", "message/global")


@dataclass
class Address:
    display_name: str
    address: str
    trailing: str = ""  # text after the closing ">", dropped from the address

    @property
    def domain(self) -> str:
        local, at, domain = self.address.rpartition("@")
        if not at or not local or not domain:
            return ""
        if not local.startswith('"') and re.search(r'[@;,<>()\[\]\\"\s]', local):
            return ""  # not one address
        return domain.lower().rstrip(".")


@dataclass
class Mail:
    """A parsed message plus the raw bytes the signature checks need."""

    raw: bytes
    msg: Message
    has_body: bool
    mbox_line: bool = False
    mime_error: bool = False  # MIME structure too deep to parse; headers only
    from_: list[Address] = field(default_factory=list)
    obsolete: list[str] = field(default_factory=list)  # fields written "Name :"
    unreadable: str | None = None  # first header line that is no field

    def get(self, name: str) -> str | None:
        value = self.msg.get(name)
        return None if value is None else decode(value)

    def get_all(self, name: str) -> list[str]:
        return [decode(v) for v in self.msg.get_all(name, [])]

    def raw_all(self, name: str) -> list[str]:
        """Header values without RFC 2047 decoding, unfolded."""
        return [unfold(text(v)) for v in self.msg.get_all(name, [])]

    def positions(self, name: str) -> list[int]:
        """Positions of the named fields among all header fields, top first."""
        name = name.lower()
        return [i for i, (k, _) in enumerate(self.msg.items()) if k.lower() == name]

    def attached(self) -> list[Message]:
        """Attached messages (message/rfc822, text/rfc822-headers as in bounce
        reports, .eml files), looked for down to MAX_DEPTH levels without
        serializing anything."""
        found: list[Message] = []
        if self.mime_error:
            return found
        stack = [(self.msg, 0)]
        seen = 0
        while stack and seen < MAX_PARTS:
            part, depth = stack.pop()
            seen += 1
            ctype = part.get_content_type()
            if ctype in _ATTACHED or (part.get_filename() or "").lower().endswith(".eml"):
                found.append(part)
                continue
            if part.is_multipart() and depth < MAX_DEPTH:
                payload = part.get_payload()
                if isinstance(payload, list):
                    stack.extend((p, depth + 1) for p in reversed(payload))
        return found

    def attached_message(self, n: int) -> bytes | None:
        """Raw bytes of the n-th attached message, counting from 1."""
        parts = self.attached()
        if not 1 <= n <= len(parts):
            return None
        part = parts[n - 1]
        if part.get_content_type() in ("message/rfc822", "message/global") and part.is_multipart():
            buf = BytesIO()
            BytesGenerator(buf, mangle_from_=False, maxheaderlen=0).flatten(part.get_payload(0))
            return buf.getvalue()
        return part.get_payload(decode=True) or b""


def _bytes_text(raw: bytes) -> str:
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw.decode("latin-1")


def text(value) -> str:
    """str() of a header value, with raw 8-bit bytes turned into real characters."""
    if isinstance(value, Header):
        # compat32 wraps raw 8-bit header bytes as charset "unknown-8bit"
        parts = []
        for chunk, charset in decode_header(value):
            if isinstance(chunk, bytes):
                if charset in (None, "unknown-8bit"):
                    parts.append(_bytes_text(chunk))
                else:
                    try:
                        parts.append(chunk.decode(charset, "replace"))
                    except LookupError:
                        parts.append(_bytes_text(chunk))
            else:
                parts.append(chunk)
        return "".join(parts)
    s = str(value)
    if any("\udc80" <= c <= "\udcff" for c in s):
        s = _bytes_text(s.encode("utf-8", "surrogateescape"))
    return s


def decode(value) -> str:
    raw = text(value)
    try:
        return unfold(text(make_header(decode_header(raw))))
    except (ValueError, LookupError, UnicodeError, TypeError, MessageError):
        return unfold(raw)


def unfold(value: str) -> str:
    return re.sub(r"\r?\n[ \t]+", " ", value).strip()


def _strip_comments(text: str) -> str:
    out, depth, quoted, escaped = [], 0, False, False
    for ch in text:
        if escaped:
            escaped = False
            if not depth:
                out.append(ch)
            continue
        if ch == "\\":
            escaped = True
            if not depth:
                out.append(ch)
            continue
        if ch == '"' and not depth:
            quoted = not quoted
        elif ch == "(" and not quoted:
            depth += 1
            continue
        elif ch == ")" and depth:
            depth -= 1
            continue
        if not depth:
            out.append(ch)
    return "".join(out)


_ENCODED_WORD = re.compile(r"=\?[^?\s]+\?[bBqQ]\?[^?\s]*\?=")


def _split_list(text: str) -> list[str]:
    """Split an address list at commas outside quotes, comments, <> and
    encoded words."""
    # encoded words may hold commas; hide them while splitting
    words: list[str] = []

    def hide(m):
        words.append(m.group(0))
        return f"\x00{len(words) - 1}\x00"

    text = _ENCODED_WORD.sub(hide, text.replace("\x00", ""))
    parts, buf, depth, quoted, angle, escaped = [], [], 0, False, False, False
    for ch in text:
        if escaped:
            escaped = False
        elif ch == "\\":
            escaped = True
        elif ch == '"' and not depth:
            quoted = not quoted
        elif not quoted:
            if ch == "(":
                depth += 1
            elif ch == ")" and depth:
                depth -= 1
            elif not depth and ch == "<":
                angle = True
            elif not depth and ch == ">":
                angle = False
            elif not depth and not angle and ch == ",":
                parts.append("".join(buf))
                buf = []
                continue
        buf.append(ch)
    parts.append("".join(buf))
    return [re.sub(r"\x00(\d+)\x00", lambda m: words[int(m.group(1))], p) for p in parts]


def _addr_spec(text: str) -> str:
    text = text.strip()
    if text.startswith("@") and ":" in text:
        text = text.rpartition(":")[2]  # obsolete source route <@a,@b:x@y>
    return text.strip()


def _one(element: str) -> Address | None:
    bare = _strip_comments(element).strip().rstrip(";")  # ";" ends a group
    trailing = ""
    if "<" in bare:
        before, _, rest = bare.rpartition("<")
        addr, _, trailing = rest.partition(">")
        name = before
    else:
        addr, name = bare, ""
        # a group "name: a@b, c@d;" leaves its name on the first member
        head, colon, tail = addr.partition(":")
        if colon and "@" not in head:
            addr = tail
    if ":" in name and '"' not in name:
        name = name.rpartition(":")[2]  # group name before the first member
    name = name.strip().strip('"').strip()
    addr = _addr_spec(addr)
    if not addr and not name:
        return None
    return Address(decode(name) if name else "", re.sub(r"\s+", "", addr), trailing.strip())


def addresses(values: list[str]) -> list[Address]:
    """Addresses of From, Reply-To and similar fields.

    Parsed by hand, the same way on every Python version: the standard
    library's parser changed its strictness between 3.9 and 3.13 and drops
    fields it does not like, which would hide a forged From altogether.
    A part that yields no usable address is kept with what it had, so that
    later checks see an invalid address instead of none.
    """
    result = []
    for value in values:
        for element in _split_list(value[:16384]):
            if element.strip():
                found = _one(element)
                if found:
                    result.append(found)
    return result


def bare_address(value: str | None) -> str | None:
    """The address inside Return-Path and similar fields.

    None when the field is missing, "" only for the null path written as
    <>; anything else, also an empty or broken field, comes back as
    written, so that it can never pass for a bounce.
    """
    if value is None:
        return None
    bare = _strip_comments(value)
    if "<" in bare and ">" in bare.partition("<")[2]:
        return re.sub(r"\s+", "", _addr_spec(bare.partition("<")[2].partition(">")[0]))
    return re.sub(r"\s+", "", bare) or value.strip() or "(empty)"


def load(data: bytes) -> Mail:
    mbox = bool(_MBOX_FROM.match(data))
    if mbox:
        data = data[_MBOX_FROM.match(data).end() :]
    match = _HEADER_END.search(data)
    head = data[: match.start()] if match else data
    body = data[match.end() :] if match else b""
    # RFC 5322 4.5 allows space before the colon ("From : x"); the standard
    # library would take "From :" for an mbox line and drop the field, and any
    # other such name for the end of the header. Parse a copy without it, the
    # signature checks keep the bytes as they came.
    obsolete = [m.group(1).decode("ascii") for m in _OBSOLETE.finditer(head)]
    parsed = _OBSOLETE.sub(rb"\1:", head) + data[len(head) :] if obsolete else data
    lines = re.split(rb"\r?\n", _OBSOLETE.sub(rb"\1:", head))
    # a continuation line with no field above it belongs to nothing
    unreadable = next(
        (ln for i, ln in enumerate(lines) if not _FIELD.match(ln) or (i == 0 and ln[:1] in b" \t")),
        None,
    )
    mime_error = False
    try:
        msg = message_from_bytes(parsed, policy=compat32)
    except RecursionError:
        # nesting deep enough to exhaust the parser: keep the header fields
        msg = BytesHeaderParser(policy=compat32).parsebytes(parsed)
        mime_error = True
    mail = Mail(
        raw=data, msg=msg, has_body=bool(body.strip()), mbox_line=mbox, mime_error=mime_error
    )
    mail.obsolete = obsolete
    if unreadable is not None:
        mail.unreadable = unreadable[:200].decode("ascii", "replace")
    mail.from_ = addresses(mail.raw_all("From"))
    return mail
