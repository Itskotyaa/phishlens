"""Turns a model explanation into a human-readable analysis report."""
from __future__ import annotations

import html

SEGMENT_NAMES = {
    "scheme": "Scheme", "credentials": "Credentials", "subdomain": "Subdomain",
    "registered_label": "Registered domain", "suffix": "Public suffix", "ip": "IP address",
    "port": "Port", "path": "Path", "query": "Query", "fragment": "Fragment",
}
THRESHOLD = 0.5          # decision threshold; a deployment setting (models/settings.json), see configure()
HIGH = 0.85              # "high risk": the red label of the browser extension
SETTINGS = {"threshold": 0.5, "shared_hosting_caution": True}


def configure(path: str | None) -> dict:
    """Read the deployment settings (models/settings.json); missing keys keep their defaults.

    threshold               decision threshold of the ML score (0.5 by default; reports/operating_point.json
                            shows what other values cost in recall and save in false alarms)
    shared_hosting_caution  on shared hosting platforms, a URL without brand evidence and without lure words in
                            the host is shown as "Caution" instead of "Elevated risk" (high risk is unchanged)
    """
    global THRESHOLD
    import json
    import os
    if path and os.path.exists(path):
        try:
            with open(path) as fh:
                SETTINGS.update({k: v for k, v in json.load(fh).items() if k in SETTINGS})
        except (OSError, ValueError):
            pass
    THRESHOLD = min(max(float(SETTINGS["threshold"]), 0.05), HIGH)
    SETTINGS["threshold"] = THRESHOLD
    return dict(SETTINGS)


def shared_platform_without_brand(url: str) -> bool:
    """A page on a platform where anyone can publish (github.io, vercel.app, ...) whose address carries no
    brand evidence, no lure words in the host and no credentials: the URL alone cannot tell a personal project
    from a phishing kit there (thesis, §3.17), so a medium score is not shown as an alarm."""
    from .features import ABUSED_SERVICES, _OFFICIAL_LABELS, _brands_in, _kw_count, brand_analysis
    from .model import prepare_url
    from .segmenter import segment
    try:
        seg = segment(prepare_url(url))
    except Exception:  # noqa: BLE001
        return False
    if not seg.host or seg.is_ip or seg.credentials:
        return False
    # the platform is identified by the owner of the address (a private public suffix such as github.io, or a
    # registered domain of a hosting service such as blogspot.com), never by a word in the subdomain: otherwise
    # "docs.evil.com" would buy itself the softer mark
    if not (seg.suffix_private or seg.registered_label.lower() in ABUSED_SERVICES):
        return False
    label = seg.registered_label.lower()
    b = brand_analysis(seg)
    # a brand name used as the site name on a shared platform (kaspi.netlify.app) is impersonation, even though
    # the label equals an official one
    if b["score"] > 0 or b["owned"] or label in _OFFICIAL_LABELS or _brands_in(label):
        return False
    return _kw_count(seg.subdomain + "." + seg.registered_label) == 0


def risk_level(p: float, url: str | None = None) -> dict:
    if p >= HIGH:
        return {"key": "high", "label": "High risk", "verdict": "Phishing"}
    if p >= THRESHOLD:
        if url and SETTINGS["shared_hosting_caution"] and shared_platform_without_brand(url):
            return {"key": "caution", "label": "Caution: shared hosting", "verdict": "Uncertain"}
        return {"key": "elevated", "label": "Elevated risk", "verdict": "Phishing"}
    if p >= 0.2:
        return {"key": "low", "label": "Low risk", "verdict": "Legitimate"}
    return {"key": "minimal", "label": "Minimal risk", "verdict": "Legitimate"}


def findings(e: dict, rep: dict | None = None, lang: str = "en") -> list[dict]:
    """Rule-based narrative that accompanies (but does not replace) the ML decision."""
    from .i18n import translator
    _ = translator(lang)
    f, b = e["features"], e["brand"]
    s = {k: html.escape(str(v)) for k, v in e["segments"].items()}  # user-controlled text
    out = []

    def add(level, title, detail):
        out.append({"level": level, "title": title, "detail": detail})

    dom = s["registered_domain"]
    lab = s["registered_label"]
    if b["owned"]:
        add("good", _("Domain belongs to a known brand"),
            _("The registered domain <b>{dom}</b> is an official domain of {brands}.").format(
                dom=dom, brands=", ".join(b["owner_brands"])))
    if b["homoglyph"]:
        tgt = b.get("typosquat_target") or ", ".join(b["in_label"])
        add("bad", _("Look-alike characters (homoglyph attack)"),
            _("<b>{label}</b> imitates <b>{target}</b> by replacing characters with visually similar ones.").format(
                label=lab, target=tgt))
    if b["typosquat"]:
        add("bad", _("Typosquatting"),
            _("The domain <b>{label}</b> is one edit away from the brand <b>{target}</b>.").format(
                label=lab, target=b["typosquat_target"]))
    if b["combosquat"]:
        add("bad", _("Brand inside a foreign domain (combosquatting)"),
            _("The domain contains <b>{brands}</b>, but <b>{dom}</b> is not owned by that brand.").format(
                brands=", ".join(b["in_label"]), dom=dom))
    if b["in_subdomain"]:
        add("bad", _("Brand name placed in the subdomain"),
            _("<b>{brands}</b> appears in the subdomain, while the real owner of the URL is <b>{dom}</b>.").format(
                brands=", ".join(b["in_subdomain"]), dom=dom))
    if b["in_path"]:
        add("warn", _("Brand name in the path of a foreign domain"),
            _("<b>{brands}</b> appears in the path although the site is <b>{dom}</b>.").format(
                brands=", ".join(b["in_path"]), dom=dom))
    if b["in_query"]:
        add("warn", _("Brand name in the query string"),
            _("<b>{brands}</b> appears in URL parameters.").format(brands=", ".join(b["in_query"])))
    if f["is_ip"]:
        add("bad", _("IP address instead of a domain name"),
            _("Legitimate services rarely ask users to visit a raw IP address."))
    if f["has_credentials"]:
        add("bad", _("'@' credential trick"),
            _("Text before '@' is ignored by the browser - the real host is after it."))
    if f["has_punycode"] or f["non_ascii_host"]:
        add("warn", _("Internationalised (IDN) domain"),
            _("Unicode form: <b>{u}</b>.").format(u=s.get("idn_unicode") or "-"))
    if f["suffix_private"] or f["abused_service"]:
        add("warn", _("Shared / free hosting platform"),
            _("The site is hosted under <b>{suffix}</b>, where anyone can create a subdomain.").format(
                suffix=s["suffix"]))
    if f["is_shortener"]:
        add("warn", _("URL shortener"), _("The final destination is hidden behind a shortening service."))
    if f["kw_host"] > 0:
        add("warn", _("Lure words in the host name"),
            _("Words such as login / verify / secure / account in the host name are typical for credential-phishing domains."))  # noqa: E501
    elif f["kw_path"] + f["kw_query"] >= 2 and not b["owned"]:
        add("info", _("Lure words in path"), _("The path contains several words typical of login or payment pages."))
    if f["has_url_in_url"]:
        add("warn", _("Embedded URL"), _("Another URL is embedded in the path or query (possible open redirect)."))
    if f["has_email"]:
        add("warn", _("E-mail address in the URL"),
            _("Personalised phishing links often carry the victim's e-mail address."))
    if f["skel_random_tokens"] >= 1 or f["snm_sub_peak"] > 5.5 or f["snm_label_peak"] > 5.5:
        add("warn", _("Machine-generated tokens"),
            _("Some segments look random (high Markov surprise) - typical for phishing kits and disposable infrastructure."))  # noqa: E501
    if f["n_subdomains"] >= 4:
        add("warn", _("Deep subdomain chain"),
            _("{n} subdomain levels may be used to push the real domain out of view on mobile screens.").format(
                n=int(f["n_subdomains"])))
    if f["path_ext_suspicious"] and not b["owned"]:
        add("info", _("Script / executable resource"), _("The path points to a server-side script or executable file."))
    if rep and rep.get("trusted") and rep.get("user"):
        add("good", _("Marked as not phishing by you"),
            _("You marked {d} as not phishing on {ts}. Its links are no longer flagged; the model's probability "
              "is still shown. The mark can be removed on the History page.").format(
                d="<b>" + html.escape(rep["domain"]) + "</b>", ts=html.escape(rep["since"].replace("T", " "))))
    elif rep and rep.get("trusted"):
        add("good", _("Reputation layer: trusted domain"),
            html.escape(rep["reason"]) + " " + _("(optional deployment layer - not part of the ML score)."))
    if e.get("probability", 0) >= THRESHOLD and e.get("probability", 0) < HIGH and SETTINGS["shared_hosting_caution"] \
            and shared_platform_without_brand(e.get("url", "")):
        add("info", _("Shared hosting: the address alone is not enough"),
            _("Anyone can publish a page on this platform, so the address cannot tell a personal project from a "
              "phishing page. The link is marked with caution instead of an alarm: check the page before entering "
              "a password or payment details."))
    if not out:
        add("info", _("No explicit red flags"),
            _("No rule-based warning was triggered - see the model contributions below."))
    order = {"bad": 0, "warn": 1, "info": 2, "good": 3}
    return sorted(out, key=lambda x: order[x["level"]])


def anatomy(url: str, spans: dict) -> list[dict]:
    """Split the URL into consecutive labelled pieces for colour display."""
    marks = sorted(((a, b, k) for k, (a, b) in spans.items() if b > a), key=lambda t: t[0])
    pieces, pos = [], 0
    for a, b, k in marks:
        if a < pos:
            continue
        if a > pos:
            pieces.append({"text": url[pos:a], "seg": "sep", "name": ""})
        pieces.append({"text": url[a:b], "seg": k, "name": SEGMENT_NAMES.get(k, k)})
        pos = b
    if pos < len(url):
        pieces.append({"text": url[pos:], "seg": "sep", "name": ""})
    return pieces


def final_verdict(p: float, rep: dict | None, url: str | None = None) -> dict:
    """Verdict shown to the user. With `url`, the shared-hosting display policy applies (see risk_level);
    without it (the experiments of the thesis) the verdict depends on the score and the reputation only."""
    r = risk_level(p, url)
    if rep and rep.get("trusted") and r["verdict"] in ("Phishing", "Uncertain"):
        return {"key": "minimal", "label": "Trusted by you" if rep.get("user") else "Trusted domain",
                "verdict": "Legitimate", "override": True, "user_trusted": bool(rep.get("user"))}
    return {**r, "override": False}


def build(e: dict, rep: dict | None = None, lang: str = "en") -> dict:
    p = e["probability"]
    r = final_verdict(p, rep, e["url"])
    cc = e.get("char_contrib") or [0.0] * len(e["url"])
    m = max((abs(v) for v in cc), default=0) or 1.0
    heat = [{"c": ch, "v": round(v / m, 3)} for ch, v in zip(e["url"], cc)]
    return {
        "url": e["url"], "probability": p, "risk": r, "findings": findings(e, rep, lang),
        "anatomy": anatomy(e["url"], e["spans"]), "heat": heat,
        "struct_prob": 1 / (1 + pow(2.718281828, -e["struct_logit"])),
        "ngram_prob": 1 / (1 + pow(2.718281828, -e["ngram_logit"])),
        "contributions": e.get("contributions", []), "segments": e["segments"],
        "brand": e["brand"], "features": e["features"], "reputation": rep,
    }
