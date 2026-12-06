"""
Extraction of URLs from the raw text of an e-mail or SMS message.

Handles the forms in which links actually appear in phishing messages:
  * ordinary links                       https://example.com/a
  * links without a scheme               example.com/a, www.example.com
  * "defanged" links used in reports     hxxps://example[.]com, example(dot)com
  * links inside HTML attributes         href="https://example.com"
  * percent/HTML-encoded separators      example&#46;com
Returns the cleaned URL together with its position in the text, so the message
can be displayed with the links highlighted.
"""
from __future__ import annotations

import html
import re

from .lexicons import DECEPTIVE_KEYWORDS

_DEFANG = [
    (re.compile(r"h(?:xx|tt)p(s?)\s*(?::|\[:\])\s*//", re.I), r"http\1://"),
    (re.compile(r"\[\s*\.\s*\]|\(\s*\.\s*\)|\{\s*\.\s*\}"), "."),
    (re.compile(r"\(\s*dot\s*\)|\[\s*dot\s*\]|\s+dot\s+", re.I), "."),
    (re.compile(r"\[\s*:\s*\]"), ":"),
    (re.compile(r"&#46;"), "."),
]

_TLD_HINT = (
    r"com|org|net|edu|gov|int|mil|info|biz|io|co|me|tv|cc|xyz|top|online|site|shop|store|app|dev|"
    r"live|club|icu|vip|buzz|link|click|cloud|tech|space|website|fun|pw|life|work|page|sbs|cfd|"
    r"bond|digital|support|services|rest|cyou|mobi|asia|ru|kz|ua|by|uz|pl|de|fr|it|es|nl|uk|us|"
    r"cn|jp|kr|in|br|tr|se|no|fi|dk|cz|sk|hu|ro|gr|pt|ch|at|be|ie|il|ae|sa|eg|za|ng|ke|au|nz|ca|mx"
)
_URL_RE = re.compile(
    r"""(?xi)
    (?<![\w@.])
    (?:
        (?:https?://|ftp://)[^\s<>"'`)\]}]+          # with scheme
      | www\.[^\s<>"'`)\]}]+                          # www.
      | (?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:""" + _TLD_HINT + r""")
        (?::\d{2,5})?(?:/[^\s<>"'`)\]}]*)?            # bare domain with known TLD
    )
    """
)
_TRAIL = ".,;:!?'\"»)]}>"


def defang_clean(text: str) -> str:
    for rx, rep in _DEFANG:
        text = rx.sub(rep, text)
    return html.unescape(text)


_EMAIL_RE = re.compile(r"(?<![\w.])[\w.+-]{1,64}@((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24})", re.I)


def find_emails(text: str) -> list[dict]:
    """E-mail addresses in the (already defanged) text, with the sender domain."""
    return [{"email": m.group(0), "domain": m.group(1).lower(), "start": m.start(), "end": m.end()}
            for m in _EMAIL_RE.finditer(text)]


def find_urls(text: str) -> list[dict]:
    """Return [{url, raw, start, end}] for every link found in `text` (original offsets)."""
    cleaned = defang_clean(text)
    mail_spans = [(e["start"], e["end"]) for e in find_emails(cleaned)]
    out, seen = [], set()
    for m in _URL_RE.finditer(cleaned):
        if any(a <= m.start() < b for a, b in mail_spans):   # part of an e-mail address
            continue
        raw = m.group(0).rstrip(_TRAIL)
        if raw.count(".") == 0 or len(raw) < 4:
            continue
        url = raw if "://" in raw[:10] else "http://" + raw
        key = url.lower()
        if key in seen:
            continue
        seen.add(key)
        out.append({"url": url, "raw": raw, "start": m.start(), "end": m.start() + len(raw)})
    return out


_URGENCY = [
    "urgent", "immediately", "within 24 hours", "24 hours", "suspend", "suspended", "blocked",
    "locked", "verify your", "confirm your", "update your", "unusual activity", "limited access",
    "click here", "act now", "final notice", "last warning", "your account will", "failure to",
    "срочно", "немедленно", "заблокирован", "подтвердите", "в течение 24", "ваш аккаунт",
    "подозрительн", "восстановить доступ", "перейдите по ссылке", "выигр", "приз",
]


def message_signals(text: str) -> list[str]:
    """Simple social-engineering cues in the message body (context for the URL verdict)."""
    t = text.lower()
    found = [w for w in _URGENCY if w in t]
    kw = [k for k in DECEPTIVE_KEYWORDS if len(k) > 5 and k in t]
    return sorted(set(found + kw[:5]))
