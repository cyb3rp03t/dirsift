"""Pull indicators out of file contents.

Scope note: this reads the text DirSift already fetched. It does not resolve,
query or enrich anything. A lookup is a second request against a third party
and it leaks what you are looking at, so enrichment is a decision for the
analyst, not a side effect of triage.

Three things matter more than the regex list:

* **Refanging on input.** Operators and the analysts before you both defang.
  ``hxxp://cdn[.]example[.]org`` and ``http://cdn.example.org`` are the same
  indicator and must dedupe to one row.
* **Defanging on output.** Everything that leaves this tool is defanged, in
  the report, in the terminal and in the JSON, because the output gets pasted
  into chats and posts where a live link is a liability.
* **Context over volume.** A bare IP in a list is worth little; the line it
  sat on is most of the value, so every indicator carries one.
"""

from __future__ import annotations

import hashlib
import ipaddress
import re
from bisect import bisect_left, bisect_right
from urllib.parse import urlparse

from .models import Ioc

# Refang

#: Every defanged way of writing each piece of an indicator, as regex
#: alternatives, keyed by what it stands for. ``refang`` reads them one way and
#: ``spelling_pattern`` the other, so a notation added here is understood by
#: both. The order is the order refang applies them in.
DEFANG_VARIANTS: dict[str, list[str]] = {
    "http": [r"h\s*x\s*x\s*p"],
    ".": [r"\[\s*\.\s*\]", r"\(\s*\.\s*\)", r"\{\s*\.\s*\}", r"\s+dot\s+"],
    ":": [r"\[\s*:\s*\]", r"\(\s*:\s*\)"],
    "@": [r"\[\s*@\s*\]", r"\(\s*@\s*\)", r"\s+at\s+"],
    "/": [r"\[\s*/\s*\]"],
}

_REFANG_PATTERNS = [
    (re.compile("|".join(variants), re.I), live) for live, variants in DEFANG_VARIANTS.items()
]


def refang(text: str) -> str:
    """Turn analyst-safe notation back into the real thing, for matching only."""
    for pattern, replacement in _REFANG_PATTERNS:
        text = pattern.sub(replacement, text)
    return text


def spelling_pattern(value: str) -> re.Pattern[str]:
    """A pattern for every way the source could have written a live value.

    The extractor matches on refanged text, so it knows ``evil.com`` but not
    whether the file said ``evil[.]com``, ``evil(.)com`` or ``evil dot com``.
    YARA matches bytes, so a rule needs the form the file used. Each piece of
    the value that has defanged forms accepts the live form or any of them.
    """
    return re.compile("".join(_spelling_parts(value)), re.I)


def _spelling_parts(value: str) -> list[str]:
    """The pattern of ``spelling_pattern``, one part per character of the value."""
    parts: list[str] = []
    index = 0
    while index < len(value):
        if index == 0 and value[:4].lower() == "http":
            parts.append("(?:http|" + "|".join(DEFANG_VARIANTS["http"]) + ")")
            index += 4
            continue
        char = value[index]
        if char in DEFANG_VARIANTS:
            parts.append("(?:" + "|".join([re.escape(char), *DEFANG_VARIANTS[char]]) + ")")
        else:
            parts.append(re.escape(char))
        index += 1
    return parts


#: A value longer than this is looked for piece by piece: one pattern of a
#: quarter of a million parts takes seconds to compile.
_LONG_VALUE = 512
#: How many parts one piece holds.
_PIECE_PARTS = 256


def _search_in_pieces(text: str, parts: list[str]) -> str | None:
    """What a pattern built from ``parts`` matches first in a text, or None.

    The same answer as compiling the parts into one pattern. The forms of one
    character each start with a different character, so a part reads a text
    one way only, and a piece is cut only before a plain character that is no
    whitespace: the piece before it cannot give back anything the next one
    could use. A match is then the first piece found and each later piece
    matched where the one before it ended. Later pieces are compiled only
    when a match gets to them.
    """
    sources: list[str] = []
    current: list[str] = []
    for part in parts:
        plain = not part.startswith("(?:") and not part.lstrip("\\").isspace()
        if len(current) >= _PIECE_PARTS and plain:
            sources.append("".join(current))
            current = []
        current.append(part)
    sources.append("".join(current))
    pieces: list[re.Pattern[str]] = [re.compile(sources[0], re.I)]
    position = 0
    while found := pieces[0].search(text, position):
        end = found.end()
        for index in range(1, len(sources)):
            if index == len(pieces):
                pieces.append(re.compile(sources[index], re.I))
            following = pieces[index].match(text, end)
            if following is None:
                break
            end = following.end()
        else:
            return text[found.start() : end]
        position = found.start() + 1
    return None


def spelling_in(text: str, value: str) -> str:
    """How the source actually wrote a value: live if it can, else its defanged form.

    Live as written first, then live in another case, then any defanged form.
    When nothing matches, the live value stands in.
    """
    if value in text:
        return value
    if len(value) > _LONG_VALUE:
        for parts in ([re.escape(char) for char in value], _spelling_parts(value)):
            spelled = _search_in_pieces(text, parts)
            if spelled is not None:
                return spelled
        return value
    for pattern in (re.compile(re.escape(value), re.I), spelling_pattern(value)):
        match = pattern.search(text)
        if match:
            return match.group(0)
    return value


#: Indicator types that are live if pasted somewhere that linkifies them.
NETWORK_TYPES = {"url", "domain", "ipv4", "ipv6", "email"}


def defang_text(text: str) -> str:
    """Defang every address, URL and hostname inside a block of prose.

    Used on the context lines that travel with each indicator. A context line
    is quoted from the target's own files, so it arrives live, and it ends up
    in reports and chat windows where a live link is a liability.
    """
    text = re.sub(r"\bhttp(s?)://", r"hxxp\1://", text, flags=re.I)
    text = re.sub(r"\bftp://", "fxp://", text, flags=re.I)
    text = _IPV4.sub(lambda m: m.group(0).replace(".", "[.]"), text)
    text = _DOMAIN.sub(lambda m: m.group(0).replace(".", "[.]"), text)
    # A host whose suffix is not on the list above is still a host when it
    # sits after an @, after a scheme, or before a port or a path.
    text = _MAIL_HOST.sub(lambda m: m.group(1) + m.group(2).replace(".", "[.]"), text)
    text = _HOST_IN_PLACE.sub(lambda m: m.group(0).replace(".", "[.]"), text)
    text = _IPV6_LOOSE.sub(_defang_ipv6, text)
    return text


#: The domain after an @, whatever its suffix.
_MAIL_HOST = re.compile(r"(@)((?:[a-z0-9-]+\.)+[a-z]{2,63})(?![\w-])", re.I)
#: A dotted name right after ``//`` or right before a port or a path.
_HOST_IN_PLACE = re.compile(
    r"(?:(?<=//)(?:[a-z0-9-]+\.)+[a-z]{2,63}(?![\w-])"
    r"|(?<![\w.\[\]-])(?:[a-z0-9-]+\.)+[a-z]{2,63}(?=:\d|/))",
    re.I,
)
#: Anything shaped like an IPv6 address, compressed or not; checked before it is touched.
_IPV6_LOOSE = re.compile(r"(?<![\w:])[0-9a-f]{0,4}(?::[0-9a-f]{0,4}){2,7}(?![\w:])", re.I)


def _defang_ipv6(match: re.Match[str]) -> str:
    candidate = match.group(0)
    try:
        if ipaddress.ip_address(candidate).version == 6 and any(
            char.isalnum() for char in candidate
        ):
            return candidate.replace(":", "[:]")
    except ValueError:
        pass
    return candidate


def defang(value: str) -> str:
    """The inverse, applied to everything DirSift prints or writes."""
    value = re.sub(r"^http(s?)://", r"hxxp\1://", value, flags=re.I)
    value = re.sub(r"^ftp://", "fxp://", value, flags=re.I)
    value = value.replace(".", "[.]")
    return value.replace("hxxp[.]", "hxxp.").replace("hxxps[.]", "hxxps.")


# Patterns

_IPV4 = re.compile(r"(?<![\w.])((?:\d{1,3}\.){3}\d{1,3})(?::(\d{1,5}))?(?![\w.])")
_IPV6 = re.compile(r"(?<![\w:])(?:[A-Fa-f0-9]{1,4}:){7}[A-Fa-f0-9]{1,4}(?![\w:])")
#: A bracketed IPv6 host: hex digits and colons in brackets, then a port, a
#: path, a query, a fragment or the end, and nothing else glued to it.
_BRACKETED = r"\[[0-9a-f.]*:[0-9a-f:.]*\](?::\d{1,5})?(?=[/?#\s\"'<>)\],;`|\\{}^]|$)"
#: A bracketed IPv6 host is read whole, so ``http://[2001:db8::2]/`` keeps it.
_URL = re.compile(
    r"\bhttps?://(?:" + _BRACKETED + r"[^\s\"'<>()\[\]{}\\|^`]*|[^\s\"'<>()\[\]{}\\|^`]+)", re.I
)
#: A domain name on the suffix list, wherever it stands.
_DOMAIN_NAME = (
    r"((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
    r"(?:com|net|org|io|ru|cn|top|xyz|info|biz|online|site|shop|club|icu|cc|su|pw|"
    r"gq|tk|ml|cf|ga|live|app|dev|cloud|space|fun|store|work|link|host|press|"
    r"duckdns\.org|ddns\.net|no-ip\.org|hopto\.org|serveo\.net|ngrok\.io|"
    r"trycloudflare\.com|onion))(?![\w-])"
)
_DOMAIN = re.compile(r"(?<![\w.@-])" + _DOMAIN_NAME, re.I)
#: Where a scheme, or a bare ``//`` for a protocol relative link, opens a link.
_LINK_OPENING = r"(?:\b(?P<scheme>[a-z][a-z0-9+.-]{1,31}):|(?<![\w:/]))//"
#: ``host:8080/`` after the ``//`` is a port, not a password.
_NOT_A_PORT = r"(?!\d{1,5}(?:[/?#\s\"'<>,;)\]]|$))"
#: A password that starts the way a port does.
_PORT_SHAPED = re.compile(r"\d{1,5}(?:[/?#\s\"'<>,;)\]]|$)")
#: The user in front of the password. A bracket opens an IPv6 host, never a user.
_USER = r"(?P<user>[^\s:@/\"'<>\[\]]{0,128})"
#: A whole host after the @, and the character that ends it.
_HOST = (
    r"(?P<host>" + _BRACKETED + r"|[^\s/\"'<>?#@\[\]()\\|`,;{}^]+"
    r"(?=[\s/\"'<>?#)\]\\|`,;{}^]|$))"
)
#: A link with a password in its userinfo, in any scheme or none:
#: ``ftp://user:pw@host/``, ``//user:pw@host/``. The user may be empty
#: (``redis://:pw@host``); the password may not. The password may hold an @, a
#: slash, a quote or a bracket: it runs to an @ that is followed by a whole
#: host, so ``p@ss`` and ``abc/def`` stay inside it. A password shaped like a
#: port is weighed in ``_is_credentials``. The match stops at the host; the
#: rest of the link is ``_LINK_TAIL``, read only for a match that is kept, so
#: a refused match never reads to the end of a long line.
_URL_CREDENTIALS = re.compile(
    _LINK_OPENING
    + r"(?P<userinfo>" + _USER + ":"
    # Without a slash, the shortest password that leaves a whole host; with
    # one, the link is broken already, so the longest.
    + r"(?P<password>(?:[^\s\"/]|\t){1,256}?|(?:[^\s\"]|\t){1,256}))@"
    + _HOST,
    re.I,
)
_LINK_TAIL = re.compile(r"[^\s\"'<>`]*")
#: The same opening for a password the pattern above cannot hold: one with a
#: double quote, or two words with one space between them. It runs through the
#: host and stops there, and it also marks text that no link or email may be
#: cut from.
_URL_CREDENTIALS_LOOSE = re.compile(
    _LINK_OPENING
    + r"(?P<userinfo>" + _USER + ":"
    + _NOT_A_PORT
    + r"(?P<password>[^\s@/]{1,128}(?: [^\s@/]{1,128})?))@"
    + _HOST,
    re.I,
)


def _real_host(host: str) -> bool:
    """Whether a host is an address or a full domain name, not a word of a path.

    ``2x.png``, ``me`` and ``team`` after an @ are a file name, a handle and a
    group, and a link must not be built from them.
    """
    name = re.sub(r":\d{1,5}$", "", host).strip("[]").lower()
    try:
        ipaddress.ip_address(name)
        return True
    except ValueError:
        return bool(_DOMAIN.fullmatch(name))


def _is_credentials(match: re.Match[str]) -> bool:
    """Whether a credentials match is a login and not a host, a port and a path.

    ``panel.example.com:8080/a@b`` reads like a user and a password, but the
    user is a host name. Only a plain user name can carry a password that
    starts with digits and a slash, as in ``user:12345/W0rd@host``, and only
    when a real host follows the @: ``nas:5000/img/icon@2x.png`` is a path.
    """
    if not _PORT_SHAPED.match(match.group("password")):
        return True
    user = match.group("user")
    if not user or "." in user or user.lower() == "localhost":
        return False
    return _real_host(match.group("host"))


class _Spans:
    """Stretches of a text, asked whether a range or a position falls in one.

    Sorted and merged once, then each question is a binary search, so a line
    holding thousands of links is not scanned again for every indicator on it.
    """

    def __init__(self, spans: list[tuple[int, int]]) -> None:
        merged: list[list[int]] = []
        for start, end in sorted(span for span in spans if span[0] < span[1]):
            if merged and start < merged[-1][1]:
                merged[-1][1] = max(merged[-1][1], end)
            else:
                merged.append([start, end])
        self.starts = [start for start, _ in merged]
        self.ends = [end for _, end in merged]

    def overlaps(self, start: int, end: int) -> bool:
        """Whether ``start`` to ``end`` shares any character with a stretch."""
        index = bisect_left(self.starts, end) - 1
        return index >= 0 and start < self.ends[index]

    def holds(self, position: int) -> bool:
        """Whether a position lies inside a stretch."""
        index = bisect_right(self.starts, position) - 1
        return index >= 0 and position < self.ends[index]


def _credentials_in(text: str) -> list[tuple[re.Match[str], int]]:
    """Every link with a password in a text and where each one ends.

    A match read as a host and a port is passed over only up to its password,
    so a login nested further along the same link is still found, and no
    stretch of the line is read twice for the same refusal.
    """
    found: list[tuple[re.Match[str], int]] = []
    position = 0
    while match := _URL_CREDENTIALS.search(text, position):
        if _is_credentials(match):
            tail = _LINK_TAIL.match(text, match.end())
            found.append((match, tail.end() if tail else match.end()))
            position = found[-1][1]
        else:
            position = match.start("password")
    taken = _Spans([(match.start(), end) for match, end in found])
    for match in _URL_CREDENTIALS_LOOSE.finditer(text):
        if not taken.overlaps(match.start(), match.end()):
            found.append((match, match.end()))
    return sorted(found, key=lambda item: item[0].start())


def _credentials_at(value: str) -> re.Match[str] | None:
    """How a url_credentials value reads, by the pattern that found it."""
    for pattern in (_URL_CREDENTIALS, _URL_CREDENTIALS_LOOSE):
        match = pattern.match(value)
        if match and _is_credentials(match):
            return match
    return None


#: ``user:password@host`` with no scheme in front of it, as a shell ``-u``, a
#: connection string or a config value writes it. The user starts where a word
#: starts, not inside a path, an address or a word joined by a dot, a plus or
#: a percent sign; it may carry a ``DOMAIN\`` in front and letters of any
#: script. The password follows the colon with no space (``Name: jane@...``
#: is a label and an email); it may hold a slash, a colon or a backslash, and
#: no @, quote or angle bracket. The host is an IPv4 address, a bracketed IPv6
#: address or a domain on the suffix list, then an optional port and path.
#: ``_is_host_credentials`` weighs the rest.
_HOST_CREDENTIALS = re.compile(
    r"(?<![\w.%+:@/\\])"
    r"(?P<userinfo>(?P<user>(?:[^\W_][\w-]{0,14}\\)?[^\W_][\w.%+-]{0,127})"
    # A colon and two slashes open a link, whose own patterns read it.
    r":(?!//)(?P<password>[^\s@\"'<>]{1,256}))@"
    r"(?P<host>\[[0-9a-f.]*:[0-9a-f:.]*\]|(?:\d{1,3}\.){3}\d{1,3}(?![\d.])|" + _DOMAIN_NAME + r")"
    r"(?P<port>:\d{1,5})?(?![\w@-]|[.:]\w)"
    r"(?:/[^\s\"'<>`]*)?",
    re.I,
)
#: A value that reads as the name of a mailbox, not as a password: a lower
#: case letter, then lower case letters and ``. _ + -``, then at most four
#: digits. ``drop``, ``jane.doe``, ``noreply``, ``abc123``.
_MAILBOX_NAME = re.compile(r"[a-z][a-z._+-]*\d{0,6}")
#: A user that names an address and cannot be a login: a scheme for one
#: (``mailto:``, ``sip:``, ``tel:``), or a field or header name for one
#: (``send_to``, ``Resent-From``, ``admin_email``, ``rcpt``, ``X-Sender``).
#: After one of these the email counts, whatever its local part looks like.
_ADDRESS_LABEL = re.compile(
    r"^(?:mailto|sips?|tel|xmpp|im)$|^x-"
    r"|(?:-to|-from|_to|_from|email|mail|address|addr|recipient|receiver|sender|rcpt)$",
    re.I,
)
#: A name in two or more parts, any case: letters only, split by ``.``, ``-``
#: or ``_``, then at most four digits. ``Jane.Doe``, ``J.Smith``,
#: ``Mary-Ann.Lee``. One capitalised word (``Summer``) is no such name.
_PARTED_NAME = re.compile(r"[^\W\d_]+(?:[._-][^\W\d_]+)+\d{0,4}")
#: A phone number as the name of a mailbox: ``tel:+15550100@...``.
_PHONE_MAILBOX = re.compile(r"\+?[\d-]{6,20}")


def _reads_as_mailbox(password: str) -> bool:
    """Whether the email the text would give at this @ names a mailbox.

    That email starts after the last colon, slash or backslash of the value
    and after any markup in front of it (``**Email:**jane@``), so that part is
    weighed: ``jdbc:mysql:jane@...`` holds the mailbox ``jane``.
    """
    tail = re.split(r"[:/\\]", password)[-1].lstrip("*_~`")
    return bool(
        _MAILBOX_NAME.fullmatch(tail)
        or _PARTED_NAME.fullmatch(tail)
        or _PHONE_MAILBOX.fullmatch(tail)
    )
#: A scheme link, or a protocol relative one, as one token: the credentials in
#: it belong to the link patterns. Only a login that is a query value of its
#: own (``?c=user:password@host``) is read inside one.
_LINK_TOKEN = re.compile(r"(?:\b[a-z][a-z0-9+.-]{1,31}:)?//[^\s\"'<>]*", re.I)
#: Hex digits and colons: a piece of an IPv6 address such as ``fe80::1``.
_HEX_PIECE = re.compile(r"[0-9a-f]{0,4}(?::[0-9a-f]{0,4}){0,7}", re.I)


def _is_host_credentials(match: re.Match[str]) -> bool:
    """Whether a schemeless ``user:password@host`` is a login.

    The rule, in order:

    * The user needs a letter, so a time (``12:30@host``) or a ratio is no
      login.
    * A user and a password of hex digits and colons are a piece of an IPv6
      address (``fe80::1@``, ``dead:beef@``).
    * A one letter user before a slash or a backslash is a drive (``C:\\x``).
    * The host must be real: an address or a domain on the suffix list.
    * With a domain for a host, ``password@host`` is also an email. When the
      part of the value the email would start with reads as a mailbox name
      (``_reads_as_mailbox``), it is the email that counts, whatever stands
      before the colon: a header or field name (``Delivered-To:``,
      ``send_to:``, ``smtp.user:``) or a user. So ``send_to:drop@...`` keeps
      its email, and so do weak logins such as ``root:toor@...`` or
      ``admin:admin123@...``. After a user that names an address
      (``_ADDRESS_LABEL``: ``mailto:``, ``rcpt:``, ``X-Sender:``) the email
      counts whatever the value. Any other value stays a secret:
      ``conf.admin:Dot99Passw@...``, ``id:a1b2c3@...``.
    * With an address for a host there is no email to keep, so it is a login.
    """
    user, password = match.group("user"), match.group("password")
    if not re.search(r"[^\W\d_]", user):
        return False
    if _HEX_PIECE.fullmatch(user) and _HEX_PIECE.fullmatch(password):
        return False
    if len(user) == 1 and password.startswith(("/", "\\")):
        return False
    host = match.group("host")
    if not _real_host(host):
        return False
    if _DOMAIN.fullmatch(host.lower()) and (
        _ADDRESS_LABEL.search(user) or _reads_as_mailbox(password)
    ):
        return False
    return True


def _host_credentials_at(value: str) -> re.Match[str] | None:
    """How a host_credentials value reads."""
    match = _HOST_CREDENTIALS.match(value)
    return match if match and _is_host_credentials(match) else None


def host_of(url: str) -> str:
    """A link's host, or nothing when the link cannot be read.

    ``urlparse`` raises on a bracketed host that is no IPv6 address, and a
    file under analysis decides what its links look like.
    """
    try:
        return urlparse(url).hostname or ""
    except ValueError:
        return ""


def _readable_link(url: str) -> bool:
    """Whether every part of a link reads, the host and the port included."""
    try:
        parsed = urlparse(url)
        parsed.port  # noqa: B018 (raises on a port out of range)
        return bool(parsed.hostname)
    except ValueError:
        return False



_EMAIL = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")

_BTC = re.compile(r"\b(?:bc1[a-z0-9]{25,62}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})\b")
_ETH = re.compile(r"\b0x[a-fA-F0-9]{40}\b")
_XMR = re.compile(r"\b4[0-9AB][1-9A-HJ-NP-Za-km-z]{93}\b")

_MUTEX = re.compile(r"\b(?:Global|Local)\\\\?[A-Za-z0-9_.{}-]{3,64}")
_WINPATH = re.compile(
    r"(?:%(?:TEMP|APPDATA|LOCALAPPDATA|PROGRAMDATA|USERPROFILE|SystemRoot|ALLUSERSPROFILE)%"
    r"(?:\\\\?[^\s\"'<>|*?,;]{0,120})?"
    r"|[A-Za-z]:\\\\?(?:Users|Windows|ProgramData|Temp)\\\\?[^\s\"'<>|*?]{0,120})",
    re.I,
)

#: A whole line that is nothing but ``user:password``, the shape of a dump.
_CREDENTIAL_PAIR = re.compile(
    r"^[ \t]*(?P<user>[A-Za-z0-9._%+@-]{3,64}):(?P<secret>[^\s:/\\]{4,64})[ \t]*$",
    re.M,
)
_REGKEY = re.compile(
    r"\b(?:HKLM|HKCU|HKEY_[A-Z_]+)\\\\?[A-Za-z0-9\\\\_.-]{4,160}", re.I
)

#: Credential shapes worth naming individually. Order matters, first wins.
_SECRETS: list[tuple[str, re.Pattern[str]]] = [
    ("telegram_bot_token", re.compile(r"\b\d{8,10}:[A-Za-z0-9_-]{35}\b")),
    ("aws_access_key", re.compile(r"\b(?:AKIA|ASIA|AGPA|AIDA|AROA|ANPA)[0-9A-Z]{16}\b")),
    ("github_token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,251}\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,72}\b")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("stripe_key", re.compile(r"\b[sr]k_(?:live|test)_[0-9A-Za-z]{16,99}\b")),
    # The whole block, BEGIN to END, or to the end of what was read when the
    # read stopped inside it: the body is the secret, not the header line.
    (
        "private_key",
        re.compile(
            r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?"
            r"(?:-----)?[\s\S]*?"
            r"(?:-----END (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?"
            r"PRIVATE KEY(?: BLOCK)?-----|\Z)"
        ),
    ),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")),
    (
        "discord_webhook",
        re.compile(r"https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/\S+", re.I),
    ),
]

#: Assignments like ``password = "hunter2"``, ``"api_key": "..."`` or
#: ``aws_secret_access_key = ...``. The key is any name; whether it names a
#: secret is decided word by word in ``_names_secret``.
_ASSIGNED_SECRET = re.compile(
    r"""(?<![\w.])(?P<key>[A-Za-z_][\w.-]{0,63})["']?
        \s*[:=]\s*["']?(?P<value>[^\s"',;}]{6,120})""",
    re.X,
)

#: A word that makes the key a secret wherever it stands in it.
_SECRET_WORDS = {
    "password", "passwd", "passphrase", "pwd", "secret", "token", "apikey",
    "credential", "credentials",
}
#: A word that does so only as the last word of the key: ``db_pass`` is a
#: secret, ``pass_through`` is not.
_SECRET_LAST_WORDS = {"pass", "auth", "license", "serial", "webhook"}
#: Two words that do so side by side.
_SECRET_PAIRS = {("api", "key"), ("license", "key"), ("bot", "token")}
#: A last word that says the value is about the secret, not the secret itself
#: (``token_url``, ``password_policy``), or a file name (``secret_santa.txt``).
_NOT_SECRET_LAST_WORDS = {
    "url", "uri", "endpoint", "host", "file", "path", "dir", "policy", "length",
    "len", "min", "max", "hint", "prompt", "label", "field", "name", "type", "mode",
    "id", "expiry", "expires", "expiration", "ttl", "timeout", "enabled", "required",
    "reset", "format", "pattern", "regex", "header", "count", "size", "version",
    "algorithm", "method", "list",
    "txt", "log", "csv", "bak", "zip", "pdf", "doc", "docx", "html", "htm", "php",
    "js", "py", "sh", "ps1", "json", "xml", "yml", "yaml", "ini", "cfg", "conf",
}


def _key_words(key: str) -> list[str]:
    """``aws_secret_access_key``, ``x-api-key`` and ``dbPassword``, split into words."""
    words: list[str] = []
    for part in re.split(r"[_.\-]+", key):
        words += [w.lower() for w in re.findall(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|\d+", part)]
    return words


def _names_secret(key: str) -> bool:
    """Whether a key such as ``client_secret`` or ``DB_PASSWORD`` names a secret."""
    words = _key_words(key)
    if not words or words[-1] in _NOT_SECRET_LAST_WORDS:
        return False
    if words[-1] in _SECRET_LAST_WORDS or any(word in _SECRET_WORDS for word in words):
        return True
    return any(pair in _SECRET_PAIRS for pair in zip(words, words[1:], strict=False))

#: Execution tells: not indicators, but they say what the script is for.
EXECUTION_TELLS = [
    "powershell", "-enc", "-encodedcommand", "-nop", "-w hidden", "invoke-expression",
    "iex ", "downloadstring", "downloadfile", "certutil", "bitsadmin", "mshta",
    "rundll32", "regsvr32", "wscript", "cscript", "schtasks", "at.exe", "sc create",
    "reg add", "vssadmin", "bcdedit", "netsh", "wmic", "curl ", "wget ", "start ",
    "chmod +x", "nohup", "crontab", "systemctl", "base64 -d", "msiexec",
]

_NOISE_DOMAINS = {
    "example.com", "example.org", "example.net", "localhost", "schemas.xmlsoap.org",
    "www.w3.org", "microsoft.com", "www.microsoft.com", "go.microsoft.com",
    "schemas.microsoft.com", "python.org", "www.python.org", "github.com",
    "raw.githubusercontent.com", "golang.org", "npmjs.com", "sourceforge.net",
}

_NOISE_SECRET_VALUES = {
    "password", "changeme", "your_token_here", "xxxxx", "none", "null", "true",
    "false", "undefined", "your_api_key", "insert_key_here", "todo",
}


def _assignments(text: str) -> list[re.Match[str]]:
    """Every ``key = value`` whose key names a secret.

    A key that names nothing secret gives its value back to the search, so the
    ``token=`` inside ``url=http://host/?token=...`` is still found.
    """
    found = []
    position = 0
    while match := _ASSIGNED_SECRET.search(text, position):
        if _names_secret(match.group("key")):
            found.append(match)
            position = match.end()
        else:
            position = match.end("key")
    return found


#: How a comment line starts, after its indentation, across the languages a kit
#: is written in: shell and Python, C-like code, ini files, batch, HTML, and the
#: body lines of a /* block. Compared in lower case, so REM matches rem too.
COMMENT_PREFIXES = ("#", "//", ";", "rem ", "::", "<!--", "/*", "*")


def is_comment(line: str) -> bool:
    """Whether a line is a comment rather than something the kit runs or reads.

    A shebang starts with # and is the opposite of a comment: it says how the
    file runs.
    """
    stripped = line.lstrip().lower()
    if stripped.startswith("#!"):
        return False
    return stripped.startswith(COMMENT_PREFIXES)


def _is_link(value: str) -> bool:
    return value.lower().startswith(("http://", "https://", "ftp://"))


def _without_userinfo(url: str) -> str:
    """A link with any ``user:password@`` cut out, so only the host is left.

    Cut the way the credentials pattern reads it, to the last @ before the
    host; a link with only a user loses everything up to its last @ before
    the first slash.
    """
    match = _credentials_at(url)
    if match:
        return url[: match.start("userinfo")] + url[match.end("userinfo") + 1 :]
    return re.sub(r"^((?:[a-z][a-z0-9+.-]*:)?//)[^/\s]*@", r"\1", url, flags=re.I)


def _is_interesting_ip(raw: str) -> bool:
    try:
        ip = ipaddress.ip_address(raw)
    except ValueError:
        return False
    return not (
        ip.is_loopback or ip.is_unspecified or ip.is_multicast or ip.is_reserved
    )


#: A SHA256 a file states under its own key, as ``"sha256": "..."`` or
#: ``expected_sha256 = ...``. The ``sha256:...`` of a lock file or an image
#: digest is left alone: it names a public package, and there are thousands.
_STATED_SHA256 = re.compile(
    r"(?<![A-Za-z0-9])(?:[a-z]+_)?sha-?256[\"']?(?:\s*=\s*|\s*:\s+|(?<=[\"'])\s*:\s*)[\"']?"
    r"(?P<digest>[0-9a-f]{64})(?![0-9a-f])",
    re.I,
)

#: Published programs a stated hash can name, from their own release manifests.
#: The hash is what the file says, not what DirSift computed.
KNOWN_SHA256 = {
    "591a7a90a873d78f7498fafae03e422f8ec76fd14790e298f9428e32e41d2e7d":
        "Oktos 0.3.0 teamserver, linux-amd64",
    "cb52d32020a7d2104823906b723b214ad2fb70a8ff076d8385bc41c9115e592a":
        "Oktos 0.3.0 teamserver, linux-arm64",
    "495926a31cd4c0633a02e24ae9feb97011e8748b96414291a3151e6c888e0a58":
        "Oktos 0.2.0 teamserver, linux-amd64",
    "3b1237fdec574e748ad492904eef920d6762535e453869c868a3f084b6923f5a":
        "Oktos 0.2.0 teamserver, linux-arm64",
}


def extract_iocs(text: str, source_url: str) -> list[Ioc]:
    """Lift indicators out of one file's text. Deduped within the file."""
    if not text:
        return []

    working = refang(text)
    found: dict[tuple[str, str], Ioc] = {}
    # Where a password sits inside a link. Only the url_credentials secret may
    # cover it; any other indicator touching it would quote the password.
    credentials = _credentials_in(working)
    # The same with no scheme, outside any link: ``-u user:password@host``.
    link_tokens = _Spans([match.span() for match in _LINK_TOKEN.finditer(working)])
    host_credentials = [
        match
        for match in _HOST_CREDENTIALS.finditer(working)
        if _is_host_credentials(match)
        and (
            not link_tokens.overlaps(*match.span())
            or working[match.start() - 1 : match.start()] in ("=", "&")
        )
    ]
    host_credential_spans = _Spans([match.span() for match in host_credentials])
    userinfo_spans = _Spans(
        [match.span("userinfo") for match, _ in credentials]
        + [match.span("userinfo") for match in host_credentials]
    )
    credential_spans = _Spans([(match.start(), end) for match, end in credentials])
    # Where each line starts and ends, found once: a long line is not copied
    # again for every indicator on it, and each line is judged a comment once.
    newlines = [match.start() for match in re.finditer("\n", working)]
    comment_lines: dict[int, bool] = {}

    def line_bounds(index: int) -> tuple[int, int]:
        start = newlines[index - 1] + 1 if index else 0
        end = newlines[index] if index < len(newlines) else len(working)
        return start, end

    def comment_at(position: int) -> bool:
        index = bisect_left(newlines, position)
        if index not in comment_lines:
            start, end = line_bounds(index)
            comment_lines[index] = is_comment(working[start:end].rstrip("\r"))
        return comment_lines[index]

    def context_at(start: int, end: int, width: int = 90) -> str:
        # The line around a match, cut to a window centred on it when long.
        line_start = line_bounds(bisect_left(newlines, start))[0]
        line_end = line_bounds(bisect_left(newlines, end))[1]
        line = working[line_start:line_end].strip()
        if len(line) <= width:
            return line
        offset = start - line_start
        left = max(0, offset - width // 2)
        return ("..." if left else "") + line[left : left + width].strip() + "..."

    def add(ioc_type: str, value: str, start: int, end: int, label: str | None = None) -> None:
        value = value.rstrip(".,;:)\"'")
        if chr(10) in value:
            # A block over several lines: the context is its first line only,
            # so the body does not travel in the context as well.
            value = value.strip()
            end = start + value.find(chr(10))
        if not value:
            return
        if ioc_type != "secret" and userinfo_spans.overlaps(start, end):
            return
        if ioc_type == "url" and not _readable_link(value):
            return
        comment = comment_at(start)
        existing = found.get((ioc_type, value.lower()))
        if existing is not None:
            # The first mention keeps its context; later ones are only counted,
            # and one mention outside a comment is enough to make it code.
            existing.occurrences += 1
            existing.in_comment = existing.in_comment and comment
            return
        # The form this file used, which is what a YARA rule has to carry. Only
        # network indicators have a defanged form to look for.
        spelling = spelling_in(text, value) if ioc_type in NETWORK_TYPES else value
        ioc = Ioc(
            ioc_type=ioc_type,
            value=value,
            # Only what is clickable needs neutering: the network indicators,
            # and a secret that is itself a link, such as a webhook. Defanging
            # a file path just makes it wrong.
            defanged=(
                defang(value)
                if ioc_type in NETWORK_TYPES
                or _is_link(value)
                or label in ("url_credentials", "host_credentials")
                else value
            ),
            source_url=source_url,
            sources=[source_url],
            context=defang_text(context_at(start, end)),
            label=label,
            in_comment=comment,
            spellings={source_url: spelling},
            # Live when the file wrote it live, in whatever case. Matching runs
            # on refanged text, so the spelling is the only honest witness.
            seen_live=spelling.lower() == value.lower(),
        )
        found[ioc.key()] = ioc

    for match, link_end in credentials:
        link = working[match.start() : link_end]
        add("secret", link, match.start(), link_end, label="url_credentials")
        host = match.group("host")
        name = "" if host.startswith("[") else host.rsplit(":", 1)[0].lower()
        if _DOMAIN.fullmatch(name) and not name.endswith(tuple(_NOISE_DOMAINS)):
            # The domain pattern skips a name right after an @, but here it is
            # the host, not the end of an email address.
            add("domain", name, *match.span("host"))
        if _is_link(link):
            # The link without its password, so the host still reads as a
            # link. The pattern below stops at a bracket or a quote in the
            # password, so the link is taken from here instead.
            url = _without_userinfo(link)
            if host_of(url) not in ("", *_NOISE_DOMAINS):
                add("url", url, match.start("host"), link_end)

    for match in host_credentials:
        add("secret", match.group(0), *match.span(), label="host_credentials")
        name = match.group("host").lower()
        if _DOMAIN.fullmatch(name) and not name.endswith(tuple(_NOISE_DOMAINS)):
            # Right after an @ the domain pattern sees an email; here it is a host.
            add("domain", name, *match.span("host"))

    for match in _URL.finditer(working):
        if credential_spans.holds(match.start()):
            continue
        url = _without_userinfo(match.group(0))
        host = host_of(url)
        if not host or host in _NOISE_DOMAINS:
            continue
        # With the userinfo cut out of the value, the span starts at the host.
        start = match.start()
        if url != match.group(0):
            start += match.group(0).index("@") + 1
        add("url", url, start, match.end())

    for match in _IPV4.finditer(working):
        address, port = match.group(1), match.group(2)
        if not _is_interesting_ip(address):
            continue
        value = f"{address}:{port}" if port and 0 < int(port) < 65536 else address
        add("ipv4", value, *match.span())

    for match in _IPV6.finditer(working):
        if _is_interesting_ip(match.group(0)):
            add("ipv6", match.group(0), *match.span())

    for match in _DOMAIN.finditer(working):
        domain = match.group(1).lower()
        if domain in _NOISE_DOMAINS or domain.endswith(tuple(_NOISE_DOMAINS)):
            continue
        add("domain", domain, *match.span())

    for match in _EMAIL.finditer(working):
        add("email", match.group(0), *match.span())

    for pattern, ioc_type in ((_BTC, "btc"), (_ETH, "eth"), (_XMR, "xmr")):
        for match in pattern.finditer(working):
            add(ioc_type, match.group(0), *match.span())

    for label, pattern in _SECRETS:
        for match in pattern.finditer(working):
            add("secret", match.group(0), *match.span(), label=label)

    for match in _assignments(working):
        value = match.group("value")
        if value.lower() in _NOISE_SECRET_VALUES or value.startswith(("$", "%", "{", "<")):
            continue
        if "(" in value:
            # A lookup such as os.environ.get( names where the secret is kept.
            continue
        add("secret", value, *match.span(), label=match.group("key").lower())

    for match in _CREDENTIAL_PAIR.finditer(working):
        secret = match.group("secret")
        if secret.lower() in _NOISE_SECRET_VALUES or secret.isdigit():
            continue
        if host_credential_spans.overlaps(*match.span()):
            # A whole line of user:password@host is named once, with its host.
            continue
        local, at, domain = secret.partition("@")
        named = _ADDRESS_LABEL.search(match.group("user")) or _reads_as_mailbox(local)
        if at and named and _DOMAIN.fullmatch(domain.lower()):
            # ``send_to:drop@example.org`` is a field and an email, the same
            # reading as for user:password@host: the email is the indicator.
            continue
        add("secret", match.group(0).strip(), *match.span(), label="credential_pair")

    for match in _STATED_SHA256.finditer(working):
        digest = match.group("digest").lower()
        add("hash", digest, *match.span("digest"), label=KNOWN_SHA256.get(digest, "stated sha256"))

    for match in _MUTEX.finditer(working):
        add("mutex", match.group(0), *match.span())

    for match in _REGKEY.finditer(working):
        add("registry", match.group(0), *match.span())

    for match in _WINPATH.finditer(working):
        add("path", match.group(0), *match.span())

    return list(found.values())


def dedupe_iocs(iocs: list[Ioc]) -> list[Ioc]:
    """Collapse indicators seen in several files.

    The first file keeps the context line, and every file that carried the
    indicator is listed in ``sources``: a family of builds usually shares its
    callback, and the second build's rule has to match on it as well. Mentions
    add up; it is a comment only if it was one everywhere, and live if it was
    written live anywhere.
    """
    out: dict[tuple[str, str], Ioc] = {}
    for ioc in iocs:
        kept = out.setdefault(ioc.key(), ioc)
        if kept is not ioc:
            for url, spelling in ioc.spellings.items():
                kept.spellings.setdefault(url, spelling)
            kept.occurrences += ioc.occurrences
            kept.in_comment = kept.in_comment and ioc.in_comment
            kept.seen_live = kept.seen_live or ioc.seen_live
        for url in ioc.sources or [ioc.source_url]:
            if url not in kept.sources:
                kept.sources.append(url)
    order = {
        "ipv4": 0, "ipv6": 1, "url": 2, "domain": 3, "email": 4, "secret": 5,
        "btc": 6, "eth": 7, "xmr": 8, "mutex": 9, "registry": 10, "path": 11, "hash": 12,
    }
    return sorted(out.values(), key=lambda i: (order.get(i.ioc_type, 99), i.value))


#: How long a piece of a secret has to be before it counts as carrying it.
SECRET_PIECE = 8
#: A password from a link shorter than this is not blocked on its own: ``pw``
#: would withhold every line that happens to hold those two letters. Its
#: ``user:password`` still is.
SHORTEST_BLOCKED_PASSWORD = 4


def secret_material(ioc: Ioc) -> str:
    """The part of a secret indicator that is actually secret.

    A link keeps everything after its host (``https://`` and the host name are
    public); a private key block keeps its body, not the BEGIN and END lines
    every key shares. Anything else is secret whole.
    """
    value = ioc.value
    if ioc.label in ("url_credentials", "host_credentials"):
        # The user and the password; the scheme and the host are public. The
        # password stands on its own line as well, so one too short to cut
        # into pieces is still blocked wherever it is written whole.
        reader = _credentials_at if ioc.label == "url_credentials" else _host_credentials_at
        match = reader(value.strip())
        if not match:
            return value
        password = match.group("password").strip()
        if len(password) < SHORTEST_BLOCKED_PASSWORD:
            return match.group("userinfo")
        return match.group("userinfo") + "\n" + password
    if _is_link(value):
        try:
            netloc = urlparse(value).netloc
        except ValueError:
            return value
        return value.split(netloc, 1)[-1] if netloc else value
    if ioc.label == "private_key":
        body = [line for line in value.splitlines() if not line.startswith("-----")]
        return "\n".join(body)
    return value


class SecretPieces:
    """Every piece of the run's secrets, to ask whether a text carries any of one.

    Fails closed: eight characters of a secret in a text is enough, so a rule
    or a list built from a line cut around the secret still trips it.
    """

    def __init__(self, iocs: list[Ioc]) -> None:
        self.pieces: set[str] = set()
        self.short: set[str] = set()
        for ioc in iocs:
            if ioc.ioc_type != "secret" or not ioc.value:
                continue
            for part in secret_material(ioc).splitlines() or [ioc.value]:
                part = part.strip()
                if not part:
                    continue
                if len(part) < SECRET_PIECE:
                    self.short.add(part)
                    continue
                for start in range(len(part) - SECRET_PIECE + 1):
                    self.pieces.add(part[start : start + SECRET_PIECE])

    def __bool__(self) -> bool:
        return bool(self.pieces or self.short)

    def carried_by(self, text: str) -> bool:
        if not text:
            return False
        if any(part in text for part in self.short):
            return True
        if not self.pieces:
            return False
        return any(
            text[start : start + SECRET_PIECE] in self.pieces
            for start in range(len(text) - SECRET_PIECE + 1)
        )


def execution_tells(text: str) -> list[str]:
    """Which command-shaped strings appear in this file, in order of appearance."""
    lowered = text.lower()
    hits = [(lowered.find(tell), tell.strip()) for tell in EXECUTION_TELLS if tell in lowered]
    return [tell for _, tell in sorted(hits)]



#: How many characters of a known opening a shown secret keeps. Each is the
#: fixed part every key of that kind starts with, never the secret itself, and
#: all are shorter than ``SECRET_PIECE``.
_FIXED_OPENING = {
    "aws_access_key": 4,
    "github_token": 4,
    "slack_token": 5,
    "google_api_key": 4,
    "stripe_key": 7,
    "jwt": 3,
}

#: What stands in for a line that carries part of a secret it does not hold whole.
WITHHELD = "withheld: carries part of a secret"


def _secret_opening(ioc: Ioc) -> str:
    """The part of a secret that says what it is and is not secret."""
    value = ioc.value.strip()
    if ioc.label == "private_key":
        # The BEGIN line every key of the kind shares, without its dashes, and
        # only that: a key escaped into one JSON line goes on after it.
        header = re.search(r"BEGIN [A-Z ]*?PRIVATE KEY(?: BLOCK)?", value)
        return header.group(0) if header else ""
    if ioc.label == "url_credentials":
        # The scheme and the host, never the userinfo in front of the host.
        match = _credentials_at(value)
        if not match:
            return ""
        scheme = match.group("scheme")
        opening = f"{scheme.lower()}://" if scheme else "//"
        return defang(f"{opening}{match.group('host').lower()}/")
    if ioc.label == "host_credentials":
        # The host alone, never the user and the password in front of it.
        match = _host_credentials_at(value)
        return defang(match.group("host").lower()) if match else ""
    if _is_link(value):
        try:
            parsed = urlparse(value)
        except ValueError:
            return ""
        if not parsed.netloc:
            return ""
        base = f"{parsed.scheme}://{parsed.netloc}/"
        if "/api/webhooks/" in parsed.path:
            base += "api/webhooks/"
        return defang(base)
    keep = _FIXED_OPENING.get(ioc.label or "", 0)
    return value[:keep]


def secret_shown(ioc: Ioc) -> str:
    """A secret as it may be shown or exported: one line, none of it quoted.

    The kind, the fixed opening that says what it is (a PEM BEGIN line, ``AKIA``,
    the webhook path), its length and the start of its sha256, so two runs or
    two files holding the same secret can be matched without either quoting it.
    """
    value = ioc.value.strip()
    label = re.sub(r"[^a-z0-9_.-]+", "_", (ioc.label or "secret").lower()) or "secret"
    digest = hashlib.sha256(value.encode("utf-8")).hexdigest()[:12]
    parts = [label, _secret_opening(ioc), f"{len(value)} chars", f"sha256:{digest}"]
    return "  ".join(part for part in parts if part)


class SecretMask:
    """Shows a run's indicators and context lines with every secret named, not quoted.

    A secret held whole in a text is replaced by its shown form. A text left
    with a piece of a secret after that is withheld whole: fails closed, like
    ``SecretPieces``. The run itself is not changed; this is for display and
    export only.
    """

    def __init__(self, iocs: list[Ioc]) -> None:
        secrets = [ioc for ioc in iocs if ioc.ioc_type == "secret" and ioc.value.strip()]
        self.pieces = SecretPieces(secrets).pieces
        self.forms: dict[str, str] = {}
        for ioc in secrets:
            shown = secret_shown(ioc)
            # As stored, and as a context line carries it: the prose pass
            # defangs the dots of a token, so ``eyJ...`` reads ``eyJ...[.]``.
            forms = (ioc.value, ioc.defanged, defang_text(ioc.value.strip()))
            for form in {*forms, *(form.strip() for form in forms)}:
                if form:
                    self.forms.setdefault(form, shown)
        ordered = sorted(self.forms, key=len, reverse=True)
        self.pattern = re.compile("|".join(map(re.escape, ordered))) if ordered else None

    def _carries_piece(self, text: str) -> bool:
        return any(
            text[start : start + SECRET_PIECE] in self.pieces
            for start in range(len(text) - SECRET_PIECE + 1)
        )

    def text(self, text: str | None) -> str:
        """A line safe to show: secrets named in brackets, or withheld whole."""
        if not text:
            return ""
        if self.pattern is None:
            return text
        whole = self.forms.get(text.strip())
        if whole:
            return whole
        if self._carries_piece(self.pattern.sub(chr(0), text)):
            return WITHHELD
        return self.pattern.sub(lambda match: "[" + self.forms[match.group(0)] + "]", text)

    def indicator(self, ioc: Ioc) -> str:
        """An indicator as a list shows it: defanged, and a secret by its shown form."""
        if ioc.ioc_type == "secret":
            return secret_shown(ioc)
        return self.text(ioc.defanged)
