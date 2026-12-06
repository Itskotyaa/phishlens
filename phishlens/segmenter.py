"""
URL structural segmentation.

Every URL is decomposed into its structural segments:

    scheme :// [credentials@] subdomain . registered_label . public_suffix [:port] /path ?query #fragment

The registered domain is resolved with the Public Suffix List (PSL), including
its PRIVATE section. This matters for phishing: on a shared platform such as
``evil-paypal.firebaseapp.com`` the part controlled by the attacker is
``evil-paypal``, not ``firebaseapp``. Whether the suffix comes from the private
section is itself a feature ("hosted on a shared platform").
"""
from __future__ import annotations

import ipaddress
import os
import re
from dataclasses import dataclass, field
from functools import lru_cache
from urllib.parse import unquote

_DATA_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "data")
_PSL_PATH = os.path.join(_DATA_DIR, "public_suffix_list.dat")


class PublicSuffixList:
    """Minimal, dependency-free implementation of the PSL matching algorithm."""

    def __init__(self, path: str = _PSL_PATH):
        self.rules: dict[str, bool] = {}       # rule -> is_private
        self.exceptions: dict[str, bool] = {}
        self.wildcards: dict[str, bool] = {}
        private = False
        with open(path, encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if "===BEGIN PRIVATE DOMAINS===" in line:
                    private = True
                if not line or line.startswith("//"):
                    continue
                rule = line.split()[0].lower()
                try:
                    rule = rule.encode("idna").decode("ascii") if not rule.isascii() else rule
                except Exception:  # pragma: no cover - exotic rules
                    pass
                if rule.startswith("!"):
                    self.exceptions[rule[1:]] = private
                elif rule.startswith("*."):
                    self.wildcards[rule[2:]] = private
                else:
                    self.rules[rule] = private

    @lru_cache(maxsize=200_000)
    def split(self, host: str) -> tuple[str, str, str, bool]:
        """Return (subdomain, registered_label, public_suffix, suffix_is_private)."""
        labels = host.split(".")
        n = len(labels)
        best_len, best_private = 1, False  # default rule "*"
        for i in range(n):
            cand = ".".join(labels[i:])
            ln = n - i
            if cand in self.exceptions:
                if ln - 1 > best_len:
                    best_len, best_private = ln - 1, self.exceptions[cand]
                break
            if cand in self.rules and ln > best_len:
                best_len, best_private = ln, self.rules[cand]
            parent = ".".join(labels[i + 1:])
            if i + 1 < n and parent in self.wildcards and ln > best_len:
                best_len, best_private = ln, self.wildcards[parent]
        if best_len >= n:  # host is itself a public suffix
            return "", "", host, best_private
        suffix = ".".join(labels[n - best_len:])
        reg = labels[n - best_len - 1]
        sub = ".".join(labels[: n - best_len - 1])
        return sub, reg, suffix, best_private


_PSL: PublicSuffixList | None = None


def psl() -> PublicSuffixList:
    global _PSL
    if _PSL is None:
        _PSL = PublicSuffixList()
    return _PSL


_URL_RE = re.compile(
    r"^(?:(?P<scheme>[a-zA-Z][a-zA-Z0-9+.\-]*):)?(?://)?"
    r"(?P<authority>[^/?#]*)"
    r"(?P<path>[^?#]*)"
    r"(?:\?(?P<query>[^#]*))?"
    r"(?:#(?P<fragment>.*))?$",
    re.S,
)


@dataclass
class URLSegments:
    raw: str
    scheme: str = ""
    credentials: str = ""
    host: str = ""
    port: str = ""
    subdomain: str = ""
    registered_label: str = ""   # e.g. "paypal" in paypal.co.uk
    suffix: str = ""             # e.g. "co.uk"
    suffix_private: bool = False  # suffix belongs to a shared platform (PSL private section)
    path: str = ""
    query: str = ""
    fragment: str = ""
    is_ip: bool = False
    has_scheme: bool = False
    idn_unicode: str = ""        # decoded punycode host (if any)
    spans: dict = field(default_factory=dict)  # segment -> (start, end) in `raw`

    @property
    def registered_domain(self) -> str:
        if self.is_ip:
            return self.host
        return f"{self.registered_label}.{self.suffix}" if self.registered_label else self.suffix

    def as_dict(self) -> dict:
        return {
            "scheme": self.scheme,
            "credentials": self.credentials,
            "subdomain": self.subdomain,
            "registered_label": self.registered_label,
            "suffix": self.suffix,
            "registered_domain": self.registered_domain,
            "port": self.port,
            "path": self.path,
            "query": self.query,
            "fragment": self.fragment,
            "is_ip": self.is_ip,
            "suffix_private": self.suffix_private,
            "idn_unicode": self.idn_unicode,
        }


def _parse_ip(host: str) -> bool:
    h = host.strip("[]")
    try:
        ipaddress.ip_address(h)
        return True
    except ValueError:
        pass
    # obfuscated IPv4 forms: decimal (3232235777), hex (0xC0A80101), octal parts
    if re.fullmatch(r"\d{8,10}", h) or re.fullmatch(r"0x[0-9a-f]{8}", h):
        return True
    parts = h.split(".")
    if len(parts) == 4 and all(re.fullmatch(r"(0x[0-9a-f]+|0[0-7]*|\d+)", p) for p in parts):
        return True
    return False


def segment(url: str) -> URLSegments:
    raw = url.strip()
    m = _URL_RE.match(raw)
    seg = URLSegments(raw=raw)
    if not m:
        return seg
    scheme = (m.group("scheme") or "").lower()
    authority = m.group("authority") or ""
    path = m.group("path") or ""
    # URLs without scheme ("example.com/path"): regex treats "example.com" as authority
    # only when "//" is present; handle the scheme-less case explicitly.
    if not scheme and not raw.startswith("//"):
        # re-split: first path component is the authority
        rest = raw
        auth_end = len(rest)
        for ch in "/?#":
            idx = rest.find(ch)
            if idx != -1:
                auth_end = min(auth_end, idx)
        authority = rest[:auth_end]
        tail = rest[auth_end:]
        m2 = re.match(r"(?P<path>[^?#]*)(?:\?(?P<query>[^#]*))?(?:#(?P<fragment>.*))?$", tail, re.S)
        path = m2.group("path") or ""
        query, fragment = m2.group("query"), m2.group("fragment")
        a_start = 0
    elif scheme and not raw[len(scheme) + 1:].startswith("//"):
        # things like "mailto:x" or "localhost:8080" misread as scheme
        if re.fullmatch(r"\d+", raw[len(scheme) + 1:].split("/")[0] or "x"):
            return segment("http://" + raw)
        query, fragment = m.group("query"), m.group("fragment")
        a_start = raw.find(authority) if authority else 0
    else:
        query, fragment = m.group("query"), m.group("fragment")
        a_start = raw.find("//") + 2 if "//" in raw[:len(scheme) + 3] else 0

    seg.scheme = scheme
    seg.has_scheme = bool(scheme)
    creds = ""
    hostport = authority
    if "@" in authority:
        creds, hostport = authority.rsplit("@", 1)
    host, port = hostport, ""
    if hostport.startswith("["):
        end = hostport.find("]")
        host = hostport[: end + 1]
        port = hostport[end + 2:] if end + 1 < len(hostport) and hostport[end + 1] == ":" else ""
    elif ":" in hostport:
        host, port = hostport.rsplit(":", 1)
    host = host.lower().rstrip(".")
    seg.credentials, seg.host, seg.port = creds, host, port
    seg.path, seg.query, seg.fragment = path, query or "", fragment or ""

    if "xn--" in host:
        try:
            seg.idn_unicode = host.encode("ascii").decode("idna")
        except Exception:
            seg.idn_unicode = ""
    ascii_host = host
    if not host.isascii():
        seg.idn_unicode = host
        try:
            ascii_host = host.encode("idna").decode("ascii")
        except Exception:
            ascii_host = host.encode("ascii", "ignore").decode()

    seg.is_ip = _parse_ip(host) if host else False
    if host and not seg.is_ip:
        sub, reg, suf, priv = psl().split(ascii_host)
        seg.subdomain, seg.registered_label, seg.suffix, seg.suffix_private = sub, reg, suf, priv

    # character spans of the main segments in the raw string (used for UI highlighting)
    spans = {}
    pos = 0
    if scheme:
        spans["scheme"] = (0, len(scheme) + (3 if raw[len(scheme):len(scheme) + 3] == "://" else 1))
    h_start = raw.lower().find(host, a_start) if host else -1
    if creds:
        c_start = raw.find(creds, a_start)
        spans["credentials"] = (c_start, c_start + len(creds) + 1)
    if h_start >= 0 and host:
        if seg.subdomain:
            spans["subdomain"] = (h_start, h_start + len(seg.subdomain) + 1)
        r_start = h_start + (len(seg.subdomain) + 1 if seg.subdomain else 0)
        if seg.is_ip:
            spans["ip"] = (h_start, h_start + len(host))
        else:
            if seg.registered_label:
                spans["registered_label"] = (r_start, r_start + len(seg.registered_label))
                spans["suffix"] = (r_start + len(seg.registered_label), h_start + len(host))
            else:
                spans["suffix"] = (h_start, h_start + len(host))
        pos = h_start + len(host)
        if port:
            spans["port"] = (pos, pos + len(port) + 1)
            pos += len(port) + 1
    if path:
        p_start = raw.find(path, pos)
        if p_start >= 0:
            spans["path"] = (p_start, p_start + len(path))
            pos = p_start + len(path)
    if query:
        q_start = raw.find("?", pos)
        spans["query"] = (q_start, q_start + len(query) + 1)
        pos = q_start + len(query) + 1
    if fragment:
        f_start = raw.find("#", pos)
        spans["fragment"] = (f_start, len(raw))
    seg.spans = spans
    return seg


def canonicalize(url: str) -> str:
    """Structural canonicalisation used before learning.

    * lower-case scheme and host,
    * drop the trailing "/" of an empty path (``https://a.com/`` == ``https://a.com``),
    * trim whitespace.
    Scheme and ``www.`` are *kept* here - their spurious correlation with the label is
    removed by counterfactual augmentation during training instead (see augment.py).
    """
    s = segment(url)
    if not s.host:
        return url.strip()
    out = (s.scheme + "://") if s.scheme else ""
    if s.credentials:
        out += s.credentials + "@"
    out += s.host
    if s.port:
        out += ":" + s.port
    path = s.path if s.path not in ("/",) else ""
    out += path
    if s.query:
        out += "?" + s.query
    if s.fragment:
        out += "#" + s.fragment
    return out


def decoded(text: str) -> str:
    try:
        return unquote(text)
    except Exception:
        return text
