"""
Whole-message analysis of a saved e-mail (.eml, RFC 5322 / MIME).

Pasting the visible text of a message loses most of what makes it phishing: the address
behind a link whose text shows a different one, the sender's real domain behind a
friendly display name, a Reply-To that diverts the answer, the SPF/DKIM/DMARC results the
receiving server recorded, attachments with double extensions, and links hidden in QR
code pictures. This module parses the raw message and returns those facts; the
application then judges every link with the SSA-CSA model, so the URL classifier stays
the single source of the phishing probability and the e-mail layer adds context only.

Parsing uses only the Python standard library. Nothing is fetched: remote images and
links are listed, never opened.
"""
from __future__ import annotations

import email
import re
from email import policy
from email.utils import getaddresses, parseaddr
from html.parser import HTMLParser

from .segmenter import segment

URL_IN_TEXT = re.compile(r"(?:https?://|www\.)[^\s<>\"'()\[\]{}]+", re.I)
DOMAIN_LIKE = re.compile(r"^(?:https?://)?(?:www\.)?([a-z0-9-]+(?:\.[a-z0-9-]+)+)(?:[/:?#]\S*)?$", re.I)

# executables, scripts and containers commonly used to deliver malware by mail
DANGEROUS_EXT = {"exe", "scr", "com", "pif", "bat", "cmd", "vbs", "vbe", "js", "jse", "wsf", "wsh", "hta", "msi",
                 "ps1", "jar", "lnk", "cpl", "reg", "iso", "img", "vhd", "vhdx", "appx", "msix", "one"}
ARCHIVE_EXT = {"zip", "rar", "7z", "gz", "tar", "cab", "arj", "ace"}
MACRO_EXT = {"docm", "xlsm", "pptm", "dotm", "xltm", "xlam", "ppam"}
HTML_EXT = {"html", "htm", "shtml", "xhtml", "svg"}          # local phishing pages arrive as attachments
DOC_EXT = {"pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "rtf", "jpg", "jpeg", "png", "gif"}
MAX_IMAGES_FOR_QR = 12


class _HTML(HTMLParser):
    """Collects anchors (href + visible text), form targets, image sources and visible text."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.links, self.forms, self.images, self.text = [], [], [], []
        self._a = None
        self._skip = 0

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag in ("script", "style", "head", "title"):
            self._skip += 1
        elif tag == "a" and a.get("href"):
            self._a = {"href": a["href"].strip(), "text": ""}
        elif tag == "form" and a.get("action"):
            self.forms.append(a["action"].strip())
        elif tag == "img" and a.get("src"):
            self.images.append(a["src"].strip())
        elif tag in ("br", "p", "div", "tr", "li"):
            self.text.append("\n")

    def handle_endtag(self, tag):
        if tag in ("script", "style", "head", "title"):
            self._skip = max(0, self._skip - 1)
        elif tag == "a" and self._a is not None:
            self._a["text"] = " ".join(self._a["text"].split())
            self.links.append(self._a)
            self._a = None

    def handle_data(self, data):
        if self._skip:
            return
        self.text.append(data)
        if self._a is not None:
            self._a["text"] += data


def _domain(addr: str) -> str:
    return addr.rsplit("@", 1)[-1].lower().strip(" >") if "@" in addr else ""


def _reg(domain_or_url: str) -> str:
    s = segment(domain_or_url if "://" in domain_or_url else "http://" + domain_or_url)
    return s.registered_domain or s.host


def _auth(msg) -> dict:
    """SPF / DKIM / DMARC as recorded by the receiving server ('pass', 'fail', ... or 'none')."""
    res = {"spf": "none", "dkim": "none", "dmarc": "none"}
    blob = " ".join(str(v) for v in (msg.get_all("Authentication-Results") or []))
    blob += " " + " ".join(str(v) for v in (msg.get_all("ARC-Authentication-Results") or []))
    for k in res:
        m = re.search(rf"\b{k}\s*=\s*([a-z]+)", blob, re.I)
        if m:
            res[k] = m.group(1).lower()
    if res["spf"] == "none":
        rs = msg.get("Received-SPF")
        if rs:
            res["spf"] = str(rs).split()[0].lower()
    res["present"] = bool(blob.strip()) or bool(msg.get("Received-SPF"))
    return res


def _ext(name: str) -> list[str]:
    parts = name.lower().rsplit("/", 1)[-1].split(".")
    return parts[1:] if len(parts) > 1 else []


def _attachment_flags(name: str, ctype: str) -> list[str]:
    exts = _ext(name)
    last = exts[-1] if exts else ""
    flags = []
    if last in DANGEROUS_EXT:
        flags.append("executable")
    if last in MACRO_EXT:
        flags.append("macro")
    if last in HTML_EXT or ctype in ("text/html", "image/svg+xml"):
        flags.append("html")
    if last in ARCHIVE_EXT:
        flags.append("archive")
    if len(exts) >= 2 and exts[-2] in DOC_EXT and last not in DOC_EXT:
        flags.append("double_ext")                     # invoice.pdf.html, photo.jpg.exe
    if re.search(r"[‮‭‏]", name):
        flags.append("rtlo")                           # right-to-left override hides the real extension
    return flags


def looks_like_url(text: str) -> str | None:
    """The domain a piece of link text *claims* to lead to, if the text looks like an address."""
    t = text.strip().strip("<>").strip()
    if " " in t or len(t) > 300:
        return None
    m = DOMAIN_LIKE.match(t)
    if not m or not re.search(r"\.[a-z]{2,}$", m.group(1), re.I):
        return None
    return m.group(1).lower()


def parse(data: bytes) -> dict:
    msg = email.message_from_bytes(data, policy=policy.default)
    if not msg.keys():
        raise ValueError("not an e-mail message")
    from_name, from_addr = parseaddr(str(msg.get("From", "")))
    reply = [a for _, a in getaddresses([str(v) for v in (msg.get_all("Reply-To") or [])]) if a]
    ret = parseaddr(str(msg.get("Return-Path", "")))[1]
    head = {
        "from_name": from_name, "from_address": from_addr, "from_domain": _domain(from_addr),
        "reply_to": reply, "return_path": ret,
        "to": [a for _, a in getaddresses([str(v) for v in (msg.get_all("To") or [])]) if a][:10],
        "subject": str(msg.get("Subject", "")), "date": str(msg.get("Date", "")),
        "received_hops": len(msg.get_all("Received") or []),
        "auth": _auth(msg),
    }
    texts, html_links, forms, remote_images, attachments, images, att_links = [], [], [], [], [], [], []
    for part in msg.walk():
        if part.is_multipart():
            continue
        ctype = part.get_content_type()
        disp = (part.get_content_disposition() or "").lower()
        name = part.get_filename() or ""
        try:
            payload = part.get_payload(decode=True) or b""
        except Exception:
            payload = b""
        if ctype == "text/plain" and disp != "attachment":
            texts.append(part.get_content() if payload else "")
        elif ctype == "text/html" and disp != "attachment":
            p = _HTML()
            try:
                p.feed(part.get_content())
            except Exception:
                pass
            html_links += p.links
            forms += p.forms
            remote_images += [s for s in p.images if s.lower().startswith(("http://", "https://"))]
            texts.append("".join(p.text))
        else:
            if ctype.startswith("image/") and payload and len(images) < MAX_IMAGES_FOR_QR:
                images.append({"name": name or "inline image", "data": payload})
            if (ctype == "text/html" or _ext(name)[-1:] in (["html"], ["htm"], ["svg"])) and payload:
                # an attached web page is a phishing page delivered by mail: take its links and forms too
                p = _HTML()
                try:
                    p.feed(payload.decode(part.get_content_charset() or "utf-8", errors="ignore"))
                except Exception:
                    pass
                att_links += [{"href": a["href"], "text": a["text"], "att": name} for a in p.links]
                att_links += [{"href": f, "text": "", "att": name, "form": True} for f in p.forms]
            if disp == "attachment" or name:
                attachments.append({"name": name or "(no name)", "type": ctype, "size": len(payload),
                                    "flags": _attachment_flags(name, ctype)})
    body = "\n".join(t for t in texts if t)
    # every distinct link: anchors first (they carry the displayed text), then bare URLs in text
    links, seen = [], set()
    for a in html_links:
        h = a["href"]
        if not h.lower().startswith(("http://", "https://", "www.")):
            continue
        u = h if "://" in h else "http://" + h
        shown = looks_like_url(a["text"])
        mismatch = bool(shown) and _reg(shown) != _reg(u)
        key = (u, a["text"])
        if key in seen:
            continue
        seen.add(key)
        links.append({"url": u, "text": a["text"][:200], "shown_domain": shown, "mismatch": mismatch,
                      "source": "link"})
    known = {l["url"] for l in links}
    for m in URL_IN_TEXT.finditer(body):
        u = m.group(0).rstrip(".,;:!?")
        u = u if "://" in u else "http://" + u
        if u not in known:
            known.add(u)
            links.append({"url": u, "text": "", "shown_domain": None, "mismatch": False, "source": "text"})
    for f in forms:
        if f.lower().startswith(("http://", "https://")) and f not in known:
            known.add(f)
            links.append({"url": f, "text": "", "shown_domain": None, "mismatch": False, "source": "form"})
    for a in att_links:
        h = a["href"]
        if h.lower().startswith(("http://", "https://")) and h not in known:
            known.add(h)
            links.append({"url": h, "text": a["text"][:200], "shown_domain": None, "mismatch": False,
                          "source": "attachment_form" if a.get("form") else "attachment", "attachment": a["att"]})
    return {"headers": head, "body": body[:20000], "links": links[:200], "attachments": attachments,
            "images": images, "remote_images": len(remote_images)}
