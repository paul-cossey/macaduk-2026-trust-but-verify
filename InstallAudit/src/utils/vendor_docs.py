# Copyright (c) 2026 Paul Cossey. All rights reserved.
# SPDX-License-Identifier: BSD-3-Clause
"""
Fetch one vendor documentation page so the AI assessment can say what an app is for.

The page is the vendor's own, unverified claim. Its text only reaches the AI narrative (wrapped as untrusted
text); its title and meta description (the summary) can also set the app type, but only when nothing in the app
identifies it, and the type is then reported as unconfirmed - like a vendor-declared App Store category. It never
feeds a risk level or a prompt to confirm directly. The fetch is read-only and
bounded: https only, public hosts only (checked at every redirect, and the connection goes to the addresses
that were checked), a few redirects, a timeout and a size cap. A proxy set in the environment makes the connection
itself, so the proxy's own rules apply there.
"""


import http.client
import ipaddress
import re
import socket
import urllib.error
import urllib.parse
import urllib.request
from html.parser import HTMLParser
from typing import Any, Optional

MAX_BYTES = 512 * 1024
MAX_TEXT_CHARS = 3000
MAX_SUMMARY_CHARS = 300
# <meta> tags whose content describes the page
SUMMARY_META = frozenset({"description", "og:description", "og:title", "twitter:description"})
TIMEOUT_SECONDS = 15
MAX_REDIRECTS = 3
TEXT_TYPES = ("text/html", "text/plain", "application/xhtml+xml")
# only elements that never hold readable text: an unclosed <head>, <nav> or <footer> must not hide the page
SKIPPED_TAGS = frozenset({"script", "style", "noscript", "svg", "template"})
# https only, on the default port, a plain host name (no credentials, no IP-literal brackets); the path may hold
# no whitespace (\s includes \x09-\x0d and \x1c-\x1f), other control characters or DEL
URL_REGEX = r"^https://[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?(?:[/?#][^\s\x00-\x08\x0e-\x1b\x7f]*)?\Z"
URL_PATTERN = re.compile(URL_REGEX)


NAT64_PREFIX = ipaddress.ip_network("64:ff9b::/96")
GLOBAL, INTERNAL, UNUSABLE = "global", "internal", "unusable"


def _embedded_ipv4(ip: ipaddress.IPv6Address) -> Optional[ipaddress.IPv4Address]:
    """The IPv4 address an IPv6 address stands for (IPv4-mapped, NAT64 or 6to4), if it carries one."""
    if ip.ipv4_mapped is not None:
        return ip.ipv4_mapped
    if ip in NAT64_PREFIX:
        return ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)
    return ip.sixtofour


def _address_kind(address: str) -> str:
    """
    GLOBAL for a public address, INTERNAL for one that must never be fetched (loopback, link-local, private or
    reserved IPv4, or an IPv6 form of one), UNUSABLE for other non-global IPv6 addresses (unique-local fc00::/7,
    which some DNS64 and filtering networks publish alongside a public address): these are never connected to.
    """
    ip = ipaddress.ip_address(address.split("%")[0])
    if isinstance(ip, ipaddress.IPv6Address):
        return _ipv6_kind(ip)
    return GLOBAL if ip.is_global else INTERNAL


def _ipv6_kind(ip: ipaddress.IPv6Address) -> str:
    """GLOBAL, INTERNAL or UNUSABLE for an IPv6 address (see _address_kind)."""
    embedded = _embedded_ipv4(ip)
    if embedded is not None:
        return GLOBAL if embedded.is_global else INTERNAL
    if ip.is_loopback or ip.is_link_local or ip.is_unspecified or ip.is_multicast or ip.is_reserved:
        return INTERNAL
    return GLOBAL if ip.is_global else UNUSABLE


def public_addresses(host: str) -> tuple[list[str], str]:
    """
    The public addresses to connect to for host, and '' - or [] and why the host can't be fetched.

    Any internal address among the answers refuses the host, and at least one public address is required.
    """
    try:
        addresses = list(dict.fromkeys(info[4][0] for info in socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)))
    except (OSError, ValueError) as e:
        # ValueError: an empty or over-long DNS label ('a..com')
        return [], f"{host} did not resolve ({e})"
    kinds = {address: _address_kind(address) for address in addresses}
    if INTERNAL in kinds.values():
        return [], f"{host} resolves to a non-public address"
    public = [address for address, kind in kinds.items() if kind == GLOBAL]
    return (public, "") if public else ([], f"{host} did not resolve")


def validate_url(url: str) -> str:
    """'' if url is an https URL on a public host, else why it was refused."""
    if not URL_PATTERN.match(url):
        return "not a plain https URL"
    host = urllib.parse.urlsplit(url).hostname or ""
    return public_addresses(host)[1] if host else "no host in the URL"


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """Connects to the addresses that were checked, so a second DNS answer can't redirect the fetch."""

    def connect(self) -> None:
        # pylint: disable=protected-access  # _tunnel_host and _context are HTTPSConnection's own attributes
        # through a proxy the proxy makes the connection
        if self._tunnel_host:
            super().connect()
            return
        addresses, error = public_addresses(self.host)
        if error:
            raise OSError(error)
        failure = OSError(f"could not connect to {self.host}")
        for address in addresses:
            try:
                sock = socket.create_connection((address, self.port), self.timeout, self.source_address)
                # close the connected socket before trying the next address (or giving up)
                try:
                    self.sock = self._context.wrap_socket(sock, server_hostname=self.host)
                except BaseException:
                    sock.close()
                    raise
            except OSError as e:
                failure = e
                continue
            return
        raise failure


class _PinnedHTTPSHandler(urllib.request.HTTPSHandler):
    """HTTPS handler using _PinnedHTTPSConnection."""

    def https_open(self, req: Any) -> Any:
        # pylint: disable=protected-access  # _context is where HTTPSHandler keeps its SSL context
        return self.do_open(_PinnedHTTPSConnection, req, context=self._context)


class _CheckedRedirects(urllib.request.HTTPRedirectHandler):
    """Follow a few redirects, each re-validated, so a public page can't bounce the fetch to an internal host."""

    max_redirections = MAX_REDIRECTS

    def redirect_request(
            self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> Any:
        # pylint: disable=too-many-positional-arguments  # the signature is fixed by the base class
        error = validate_url(newurl)
        if error:
            raise urllib.error.URLError(f"redirect refused: {error}")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


# what can follow the '<' that starts a tag: a letter, '/', '!' or '?'
TAG_CHAR = "[a-z/!?]"
TAG_START = re.compile(f"<{TAG_CHAR}", re.IGNORECASE)
# a <title> whose text isn't followed by </title>: it ends where the first other tag starts (or the page ends)
UNCLOSED_TITLE = re.compile(
    rf"(<title\b[^<>]{{0,200}}>(?:[^<]|<(?!{TAG_CHAR}))*)(?!</title\b)(?=<{TAG_CHAR}|\Z)", re.IGNORECASE)


class _TextExtractor(HTMLParser):
    """Collect the visible text of a page, skipping scripts, styles and other non-text elements."""

    # pylint: disable=abstract-method  # HTMLParser.error is gone in newer Pythons

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.parts: list[str] = []
        self.summary: list[str] = []
        self._skipping = 0
        self._in_title = False
        self._title = ""

    def handle_starttag(self, tag: str, attrs: list[tuple[str, Optional[str]]]) -> None:
        if tag in SKIPPED_TAGS:
            self._skipping += 1
        if self._in_title and tag != "title":
            # a title is text only: an unclosed one ends at the next tag (older Pythons parse its tags as tags)
            self._end_title(closed=False)
        # the page's own <title>, not an <svg><title> icon label (svg is a skipped element)
        self._in_title = self._in_title or (tag == "title" and not self._skipping)
        if tag == "meta":
            fields = dict(attrs)
            if str(fields.get("name") or fields.get("property") or "").lower() in SUMMARY_META:
                self.summary.append(str(fields.get("content") or ""))

    def handle_endtag(self, tag: str) -> None:
        if tag in SKIPPED_TAGS and self._skipping:
            self._skipping -= 1
        if tag in ("title", "head"):
            self._end_title(closed=tag == "title")

    def handle_data(self, data: str) -> None:
        # capped, as a title that's never closed runs to the end of the page (the summary is cut further later)
        if self._in_title and not self._skipping:
            self._title += data[:MAX_TEXT_CHARS - len(self._title)]
        if not self._skipping and data.strip():
            self.parts.append(data.strip())

    def close(self) -> None:
        super().close()
        # a <title> UNCLOSED_TITLE didn't close (over 200 characters of attributes, or a '<' or '>' in them)
        self._end_title(closed=False)

    def _end_title(self, *, closed: bool) -> None:
        """
        Add the title read so far to the summary and stop reading it. A title that never closed is cut at the first
        tag, as newer Pythons read the rest of the page into it as raw text. A closed title is kept whole, as its text
        can have an escaped tag ('&lt;div&gt;' is a literal '<div>' by now).
        """
        title = self._title if closed else TAG_START.split(self._title, maxsplit=1)[0]
        if title:
            self.summary.append(title)
        self._title = ""
        self._in_title = False


def _collapsed(text: str) -> str:
    """text with its whitespace collapsed."""
    return re.sub(r"\s+", " ", text).strip()


def page_parts(body: str, content_type: str) -> tuple[str, str]:
    """
    (readable text cut to MAX_TEXT_CHARS, summary): the summary is the page's title and meta descriptions,
    de-duplicated and cut to MAX_SUMMARY_CHARS ('' for plain text).
    """
    if content_type == "text/plain":
        return _collapsed(body)[:MAX_TEXT_CHARS], ""
    extractor = _TextExtractor()
    # closed here, not in the parser: newer Pythons parse a <title>'s content as raw text, tags and all
    extractor.feed(UNCLOSED_TITLE.sub(r"\1</title>", body))
    extractor.close()
    summary = dict.fromkeys(s for s in map(_collapsed, extractor.summary) if s)
    return _collapsed(" ".join(extractor.parts))[:MAX_TEXT_CHARS], " - ".join(summary)[:MAX_SUMMARY_CHARS]


def page_text(body: str, content_type: str) -> str:
    """The readable text of a fetched page, whitespace collapsed and cut to MAX_TEXT_CHARS."""
    return page_parts(body, content_type)[0]


def _read_page(url: str) -> tuple[str, str, str]:
    """(text, summary, '') of a URL that passes the whitelist, or ('', '', why it couldn't be read)."""
    # the same whitelist validate_url applies, repeated next to the request so only a checked URL is ever opened
    # (and so static analysis (Sonar S8703) can see it); don't fold it into validate_url
    if not re.match(URL_REGEX, url):
        return "", "", "not a plain https URL"
    opener = urllib.request.build_opener(_PinnedHTTPSHandler, _CheckedRedirects)
    request = urllib.request.Request(url, headers={"User-Agent": "InstallAudit", "Accept": "text/html"})
    try:
        with opener.open(request, timeout=TIMEOUT_SECONDS) as response:
            return _page_from(response)
    except (OSError, ValueError, LookupError, http.client.HTTPException) as e:
        return "", "", str(e) or type(e).__name__


def _page_from(response: http.client.HTTPResponse) -> tuple[str, str, str]:
    """(text, summary, '') of an open response, or ('', '', why there is none)."""
    content_type = response.headers.get_content_type()
    if content_type not in TEXT_TYPES:
        return "", "", f"unsupported content type {content_type}"
    body = response.read(MAX_BYTES + 1)[:MAX_BYTES]
    text, summary = page_parts(body.decode(response.headers.get_content_charset() or "utf-8", errors="replace"),
                               content_type)
    return (text, summary, "") if text else ("", "", "the page had no readable text")


def fetch_vendor_docs(url: str) -> dict[str, Any]:
    """
    Fetch a documentation page.

    Returns:
        {'status': 'ok', 'url', 'text', 'summary'} or {'status': 'error', 'url', 'reason'}; never raises
    """
    url = url.strip()
    text, summary, error = "", "", validate_url(url)
    if not error:
        text, summary, error = _read_page(url)
    if error:
        return {"status": "error", "url": url, "reason": error}
    return {"status": "ok", "url": url, "text": text, "summary": summary}
