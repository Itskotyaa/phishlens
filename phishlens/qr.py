"""
QR codes: decoding an image and classifying what the codes contain.

"Quishing" (QR phishing) moves the malicious link out of the text the user can read and
into a picture: a sticker on a parking meter, a "pay here" code on a poster, an e-mail
that carries no clickable link at all, so text filters see nothing. The URL inside the
code is still a URL, so the detector applies unchanged once the code is decoded.

This module only decodes and classifies; the verdicts are produced by the application
with the same detector and the same verdict rules as everywhere else. Decoding uses
zxing-cpp and runs locally; the image is never stored or sent anywhere.
"""
from __future__ import annotations

import io
import re

try:                                   # optional dependency: the rest of PhishLens works without it
    import zxingcpp
except ImportError:                    # pragma: no cover
    zxingcpp = None

MAX_PIXELS = 6_000_000                 # larger photos are downscaled first (decoding stays fast)

URL_RE = re.compile(r"^(https?://|www\.)\S+$", re.I)
BARE_DOMAIN_RE = re.compile(r"^[a-z0-9-]+(\.[a-z0-9-]+)*\.[a-z]{2,24}(:\d+)?(/\S*)?$", re.I)


def available() -> bool:
    return zxingcpp is not None


def _image(data: bytes):
    from PIL import Image, ImageOps
    img = Image.open(io.BytesIO(data))
    img = ImageOps.exif_transpose(img)          # phone photos carry their rotation in EXIF
    if img.mode not in ("RGB", "L"):
        img = img.convert("RGB")
    w, h = img.size
    if w * h > MAX_PIXELS:
        k = (MAX_PIXELS / (w * h)) ** 0.5
        img = img.resize((max(1, int(w * k)), max(1, int(h * k))))
    return img


def decode(data: bytes) -> dict:
    """All QR codes found in an image: text and corner points (in image pixels)."""
    if zxingcpp is None:
        raise RuntimeError("QR decoding needs the zxing-cpp package: pip install zxing-cpp")
    img = _image(data)
    fmts = zxingcpp.BarcodeFormat.QRCode | zxingcpp.BarcodeFormat.MicroQRCode
    try:
        found = zxingcpp.read_barcodes(img, formats=fmts)
    except TypeError:                              # older zxing-cpp signatures
        found = zxingcpp.read_barcodes(img)
    codes, seen = [], set()
    for b in found:
        text = b.text or ""
        p = b.position
        corners = [[p.top_left.x, p.top_left.y], [p.top_right.x, p.top_right.y],
                   [p.bottom_right.x, p.bottom_right.y], [p.bottom_left.x, p.bottom_left.y]]
        key = (text, round(corners[0][0] / 10), round(corners[0][1] / 10))
        if key in seen:
            continue
        seen.add(key)
        codes.append({"text": text, "format": str(b.format), "corners": corners})
    return {"width": img.size[0], "height": img.size[1], "codes": codes}


def _kv(body: str, sep=";") -> dict:
    out = {}
    for part in re.split(r"(?<!\\)" + re.escape(sep), body):
        if ":" in part:
            k, v = part.split(":", 1)
            out[k.strip().upper()] = v.replace("\\;", ";").replace("\\:", ":")
    return out


def classify(text: str) -> dict:
    """What a QR payload is, the URL(s) to check, and notes worth showing to the user.

    Notes are stable English keys (translated by the interface):
      shortener      - the real destination is hidden behind a link shortener
      not_https      - the link is not encrypted
      wifi           - joining a network chosen by whoever printed the code
      wifi_open      - ... a network without a password
      otpauth        - a two-factor secret: nobody legitimate asks you to scan one
      crypto         - a cryptocurrency payment request (irreversible)
      sms / tel      - the code prepares a message or a call (possibly premium-rate)
    """
    t = text.strip()
    low = t.lower()
    kind, urls, notes, fields = "text", [], [], {}
    if URL_RE.match(t) or (BARE_DOMAIN_RE.match(t) and " " not in t):
        kind = "url"
        urls = [t if "://" in t else "http://" + t]
    elif low.startswith("wifi:"):
        kind = "wifi"
        kv = _kv(t[5:])
        fields = {"ssid": kv.get("S", ""), "security": kv.get("T", "nopass") or "nopass",
                  "hidden": kv.get("H", "").lower() == "true"}
        notes.append("wifi")
        if fields["security"].lower() in ("nopass", ""):
            notes.append("wifi_open")
    elif low.startswith("otpauth://"):
        kind = "otpauth"
        notes.append("otpauth")
        m = re.match(r"otpauth://\w+/([^?]+)", t, re.I)
        fields = {"account": m.group(1) if m else ""}
    elif low.startswith(("bitcoin:", "ethereum:", "litecoin:", "tron:", "usdt:", "monero:")):
        kind = "crypto"
        notes.append("crypto")
        fields = {"address": t.split(":", 1)[1].split("?")[0]}
    elif low.startswith("mailto:"):
        kind, fields = "email", {"address": t[7:].split("?")[0]}
    elif low.startswith("tel:"):
        kind, fields = "phone", {"number": t[4:]}
        notes.append("tel")
    elif low.startswith(("smsto:", "sms:", "mmsto:")):
        kind = "sms"
        parts = t.split(":")
        fields = {"number": parts[1] if len(parts) > 1 else "", "body": ":".join(parts[2:])}
        notes.append("sms")
    elif low.startswith(("begin:vcard", "mecard:")):
        kind = "contact"
    elif low.startswith("geo:"):
        kind = "geo"
    # links inside any non-URL payload (a vCard website, an SMS body, plain text)
    if kind != "url":
        urls = [m.group(0).rstrip(").,;'\"") for m in re.finditer(r"(https?://|www\.)[^\s<>\"']+", t, re.I)]
        urls = [u if "://" in u else "http://" + u for u in urls]
    return {"kind": kind, "urls": urls[:10], "notes": notes, "fields": fields}


def url_notes(url: str) -> list[str]:
    """QR-specific remarks about a URL (the detector judges the URL itself)."""
    from .lexicons import URL_SHORTENERS
    from .segmenter import segment
    s = segment(url)
    notes = []
    if s.registered_domain in URL_SHORTENERS:
        notes.append("shortener")
    if url.lower().startswith("http://"):
        notes.append("not_https")
    return notes
