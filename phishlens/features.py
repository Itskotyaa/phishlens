"""
Segment-wise Structural Analysis (SSA) feature extractor.

Four groups of features are computed per URL:

  G1  Global lexical features ........ length, character-class ratios, entropy, special symbols
  G2  Segment structure features ..... per-segment lengths/counts for host, path, query, fragment
  G3  Brand-Position Incongruence .... (novel) where a brand token appears relative to the
                                        registered domain that actually owns the URL
  G4  Segment Naturalness & Skeleton . (novel) Markov surprise of each segment under a
                                        legitimate-URL language model + character-class
                                        "skeleton" irregularity

All features are derived from the URL string only - no DNS, WHOIS, page download
or third-party reputation service is contacted. Detection therefore works
offline, in real time, and before the victim opens the page.
"""
from __future__ import annotations

import math
import re
from functools import lru_cache

from .lexicons import (ABUSED_SERVICES, BENIGN_EXTENSIONS, BRANDS, DECEPTIVE_KEYWORDS,
                       HOMOGLYPHS, MULTI_HOMOGLYPHS, SHORT_BRAND_MIN, SUSPICIOUS_EXTENSIONS,
                       URL_SHORTENERS)
from .naturalness import SegmentNaturalnessModel, entropy
from .segmenter import URLSegments, decoded, segment

_TOKEN_SPLIT = re.compile(r"[^a-z0-9]+")
_OFFICIAL_LABELS = set().union(*BRANDS.values())


def _load_brand_domains() -> frozenset:
    """Registered domains (label and public suffix) that own a brand; see scripts/build_brand_domains.py."""
    import os
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "brand_domains.txt")
    if not os.path.exists(path):
        return frozenset()
    with open(path, encoding="utf-8") as fh:
        return frozenset(ln.strip().lower() for ln in fh if ln.strip() and not ln.startswith("#"))


_BRAND_DOMAINS = _load_brand_domains()
_BRAND_TOKENS = sorted(BRANDS.keys(), key=len, reverse=True)
_FUZZY_TARGETS = sorted({b for b in list(BRANDS.keys()) + list(_OFFICIAL_LABELS) if len(b) >= 5})
_HEX_RE = re.compile(r"[0-9a-f]{16,}")
_B64_RE = re.compile(r"[A-Za-z0-9+/_\-]{24,}={0,2}")
_EMAIL_RE = re.compile(r"[\w.+-]+(@|%40)[\w-]+\.[\w.]+")
_URL_IN_URL = re.compile(r"(https?(:|%3a)(//|%2f%2f)|www\.)", re.I)

# Groups are used for the ablation study and the UI.
FEATURE_GROUPS: dict[str, list[str]] = {
    "G1_global": [
        "url_len", "n_dots", "n_hyphens", "n_underscores", "n_slashes", "n_qmarks", "n_equals",
        "n_amps", "n_at", "n_tilde", "n_percent", "n_plus", "n_digits", "digit_ratio",
        "letter_ratio", "special_ratio", "upper_ratio", "url_entropy", "is_https", "has_scheme_www",
        "has_port", "has_credentials", "n_encoded", "has_url_in_url", "has_email",
    ],
    "G2_segments": [
        "host_len", "is_ip", "n_subdomains", "subdomain_len", "label_len", "label_hyphens",
        "label_digits", "label_entropy", "label_vowel_ratio", "label_max_consonant_run",
        "suffix_len", "suffix_levels", "suffix_private", "abused_service", "is_shortener",
        "has_punycode", "non_ascii_host", "path_len", "path_depth", "path_max_token",
        "path_mean_token", "path_has_ext", "path_ext_suspicious", "path_ext_benign",
        "path_double_slash", "query_len", "n_params", "fragment_len", "path_entropy",
        "has_hex_token", "has_b64_token", "tld_code",
    ],
    "G3_bpi": [
        "bpi_brand_owned", "bpi_combosquat", "bpi_typosquat", "bpi_homoglyph",
        "bpi_brand_in_subdomain", "bpi_brand_in_path", "bpi_brand_in_query",
        "bpi_n_brands", "bpi_score", "kw_host", "kw_path", "kw_query", "kw_score",
    ],
    "G4_naturalness": [
        "snm_label_mean", "snm_label_peak", "snm_sub_mean", "snm_sub_peak",
        "snm_path_mean", "snm_path_peak", "skel_host_transitions", "skel_path_transitions",
        "skel_max_digit_run", "skel_random_tokens",
    ],
}
FEATURE_NAMES: list[str] = [f for g in FEATURE_GROUPS.values() for f in g]

# TLDs are encoded as a categorical code (most frequent TLDs get their own code).
TOP_TLDS = [
    "com", "org", "net", "de", "uk", "ru", "br", "jp", "it", "fr", "pl", "in", "nl", "au", "info",
    "es", "ca", "ch", "io", "co", "us", "cn", "edu", "gov", "kz", "ua", "eu", "se", "be", "at",
    "cz", "dk", "tr", "vn", "ir", "mx", "za", "ar", "gr", "ro", "hu", "kr", "tw", "sk", "fi", "no",
    "pt", "cl", "id", "my", "xyz", "top", "app", "dev", "online", "site", "me", "tk", "ml", "ga",
    "cf", "gq", "shop", "store", "live", "club", "icu", "vip", "buzz", "cc", "ly", "ws", "biz",
    "tv", "link", "click", "cloud", "tech", "space", "website", "fun", "pw", "life", "work",
    "page", "sbs", "cfd", "bond", "digital", "support", "services", "rest", "cyou", "mobi", "asia",
]
_TLD_CODE = {t: i + 1 for i, t in enumerate(TOP_TLDS)}

_VOWELS = set("aeiouy")


_CONFUSABLES = str.maketrans({
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x", "і": "i", "ј": "j",
    "ԁ": "d", "ɡ": "g", "һ": "h", "ո": "n", "ѕ": "s", "ԛ": "q", "ԝ": "w", "ı": "i", "ɑ": "a",
    "ο": "o", "ν": "v", "τ": "t", "κ": "k", "ρ": "p", "ɩ": "l", "ӏ": "l", "ᴠ": "v", "ʏ": "y",
})


def _unicode_skeleton(s: str) -> str:
    """Map Unicode look-alikes (Cyrillic/Greek/accented letters) to ASCII."""
    import unicodedata
    s = s.lower().translate(_CONFUSABLES)
    s = unicodedata.normalize("NFKD", s)
    return "".join(c for c in s if not unicodedata.combining(c))


def _homoglyph_normalise(s: str) -> str:
    s = s.lower()
    for a, b in MULTI_HOMOGLYPHS:
        s = s.replace(a, b)
    return "".join(HOMOGLYPHS.get(c, c) for c in s)


@lru_cache(maxsize=100_000)
def _bounded_levenshtein(a: str, b: str, k: int = 2) -> int:
    """Levenshtein distance with early exit (returns k+1 if distance > k)."""
    if abs(len(a) - len(b)) > k:
        return k + 1
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i] + [0] * len(b)
        row_min = i
        for j, cb in enumerate(b, 1):
            cur[j] = min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb))
            row_min = min(row_min, cur[j])
        if row_min > k:
            return k + 1
        prev = cur
    return prev[-1]


def _brands_in(text: str) -> set[str]:
    """Brand tokens that occur in a text (token match for short brands, substring for long)."""
    if not text:
        return set()
    t = text.lower()
    tokens = set(_TOKEN_SPLIT.split(t))
    joined = t.replace("-", "").replace("_", "").replace(".", "")
    norm = _homoglyph_normalise(joined)
    found = set()
    for b in _BRAND_TOKENS:
        if len(b) < SHORT_BRAND_MIN:
            if b in tokens:
                found.add(b)
        elif b in joined or b in norm:
            found.add(b)
    return found


def _brands_in_raw(text: str) -> set[str]:
    if not text:
        return set()
    t = text.lower()
    tokens = set(_TOKEN_SPLIT.split(t))
    joined = t.replace("-", "").replace("_", "").replace(".", "")
    return {b for b in _BRAND_TOKENS if (b in tokens if len(b) < SHORT_BRAND_MIN else b in joined)}


def brand_analysis(seg: URLSegments) -> dict:
    """Brand-Position Incongruence (BPI) analysis.

    The core idea: a brand name is only *congruent* when it appears in the
    registered domain that the brand actually owns. The same brand name in the
    subdomain, path or query of a foreign domain - or a registered domain that is
    a near-copy of an official one - is structurally incongruent, which is the
    defining trait of impersonation-based phishing.
    """
    label = seg.registered_label.lower()
    label_norm = _homoglyph_normalise(label.replace("-", ""))
    # ownership is decided by the registered domain (label and public suffix), not by the label alone: a swap of
    # the zone (paypal.xyz, roblox.com.lr) or a brand name as a site name on a shared platform (kaspi.netlify.app)
    # is not the brand's own domain
    owned = label in _OFFICIAL_LABELS and (seg.registered_domain or "").lower() in _BRAND_DOMAINS
    owner_brands = {b for b, labels in BRANDS.items() if label in labels} if owned else set()

    raw_in_label = _brands_in_raw(label) if not owned else set()
    in_label = _brands_in(label) if not owned else set()
    glyph_only = in_label - raw_in_label   # brand visible only after homoglyph normalisation
    in_sub = _brands_in(seg.subdomain) - owner_brands
    in_path = _brands_in(decoded(seg.path)) - owner_brands
    in_query = _brands_in(decoded(seg.query)) - owner_brands

    combosquat = bool(raw_in_label) and not owned
    homoglyph = bool(glyph_only) and not combosquat
    typosquat_target = ""
    if not owned and not combosquat and seg.registered_label and not seg.is_ip:
        # homoglyph squat: label differs from an official label but becomes it after normalisation
        if label_norm in _OFFICIAL_LABELS and label_norm != label:
            homoglyph, typosquat_target = True, label_norm
        elif len(label) >= 5:
            for tgt in _FUZZY_TARGETS:
                if abs(len(tgt) - len(label_norm)) <= 1 and _bounded_levenshtein(label_norm, tgt, 1) == 1:
                    typosquat_target = tgt
                    break
    if seg.idn_unicode and not owned:
        uni = _unicode_skeleton(seg.idn_unicode)
        uni_label = uni.split(".")[-2] if uni.count(".") >= 1 else uni
        if _brands_in(uni) or uni_label in _OFFICIAL_LABELS:
            homoglyph = True
            typosquat_target = typosquat_target or uni_label

    typosquat = bool(typosquat_target) and not homoglyph
    all_brands = in_label | in_sub | in_path | in_query
    score = (3.0 * combosquat + 3.0 * typosquat + 3.5 * homoglyph + 2.5 * bool(in_sub)
             + 1.5 * bool(in_path) + 1.0 * bool(in_query) - 2.0 * owned)
    return {
        "owned": owned,
        "owner_brands": sorted(owner_brands),
        "combosquat": combosquat,
        "typosquat": typosquat,
        "homoglyph": homoglyph,
        "typosquat_target": typosquat_target,
        "in_label": sorted(in_label),
        "in_subdomain": sorted(in_sub),
        "in_path": sorted(in_path),
        "in_query": sorted(in_query),
        "brands": sorted(all_brands),
        "score": score,
    }


def _kw_count(text: str) -> int:
    if not text:
        return 0
    t = text.lower()
    return sum(1 for k in DECEPTIVE_KEYWORDS if k in t)


def _skeleton_transitions(text: str) -> float:
    """Share of positions where the character class (letter/digit/symbol) changes."""
    if len(text) < 2:
        return 0.0
    def cls(c):
        return "L" if c.isalpha() else ("D" if c.isdigit() else "S")
    prev, changes = cls(text[0]), 0
    for c in text[1:]:
        k = cls(c)
        if k != prev and not (prev == "S" or k == "S"):
            changes += 1
        prev = k
    return changes / (len(text) - 1)


def _max_digit_run(text: str) -> int:
    runs = re.findall(r"\d+", text)
    return max((len(r) for r in runs), default=0)


def _random_tokens(tokens: list[str]) -> int:
    n = 0
    for t in tokens:
        if len(t) >= 12:
            ent = entropy(t)
            mixed = _skeleton_transitions(t)
            if ent >= 3.6 or mixed >= 0.2:
                n += 1
    return n


def extract(url: str, snm: SegmentNaturalnessModel | None = None, seg: URLSegments | None = None) -> dict:
    """Extract the SSA feature vector (as an ordered dict) for one URL."""
    seg = seg or segment(url)
    u = seg.raw
    ul = u.lower()
    n = max(len(u), 1)
    host = seg.host
    label = seg.registered_label
    path, query, frag = seg.path, seg.query, seg.fragment
    path_tokens = [t for t in re.split(r"[/\-_.=&?]+", path) if t]
    all_tokens = [t for t in re.split(r"[/\-_.=&?:#%]+", ul) if t]
    n_letters = sum(c.isalpha() for c in u)
    n_digits = sum(c.isdigit() for c in u)
    n_special = n - n_letters - n_digits
    ext = ""
    last = path.rsplit("/", 1)[-1]
    if "." in last:
        ext = last.rsplit(".", 1)[-1].lower()[:6]
    f: dict[str, float] = {}

    # ---------------- G1 global
    f["url_len"] = len(u)
    f["n_dots"] = u.count(".")
    f["n_hyphens"] = u.count("-")
    f["n_underscores"] = u.count("_")
    f["n_slashes"] = u.count("/")
    f["n_qmarks"] = u.count("?")
    f["n_equals"] = u.count("=")
    f["n_amps"] = u.count("&")
    f["n_at"] = u.count("@")
    f["n_tilde"] = u.count("~")
    f["n_percent"] = u.count("%")
    f["n_plus"] = u.count("+")
    f["n_digits"] = n_digits
    f["digit_ratio"] = n_digits / n
    f["letter_ratio"] = n_letters / n
    f["special_ratio"] = n_special / n
    f["upper_ratio"] = sum(c.isupper() for c in u) / n
    f["url_entropy"] = entropy(ul)
    f["is_https"] = float(seg.scheme == "https")
    f["has_scheme_www"] = float(seg.subdomain == "www" or seg.subdomain.startswith("www."))
    f["has_port"] = float(bool(seg.port))
    f["has_credentials"] = float(bool(seg.credentials))
    f["n_encoded"] = len(re.findall(r"%[0-9a-fA-F]{2}", u))
    f["has_url_in_url"] = float(bool(_URL_IN_URL.search(path + "?" + query)))
    f["has_email"] = float(bool(_EMAIL_RE.search(path + "?" + query + "#" + frag)))

    # ---------------- G2 segment structure
    f["host_len"] = len(host)
    f["is_ip"] = float(seg.is_ip)
    sub = seg.subdomain
    f["n_subdomains"] = (sub.count(".") + 1) if sub else 0
    f["subdomain_len"] = len(sub)
    f["label_len"] = len(label)
    f["label_hyphens"] = label.count("-")
    f["label_digits"] = sum(c.isdigit() for c in label)
    f["label_entropy"] = entropy(label)
    letters = [c for c in label if c.isalpha()]
    f["label_vowel_ratio"] = (sum(c in _VOWELS for c in letters) / len(letters)) if letters else 0.0
    runs = re.findall(r"[bcdfghjklmnpqrstvwxz]+", label)
    f["label_max_consonant_run"] = max((len(r) for r in runs), default=0)
    f["suffix_len"] = len(seg.suffix)
    f["suffix_levels"] = seg.suffix.count(".") + 1 if seg.suffix else 0
    f["suffix_private"] = float(seg.suffix_private)
    host_parts = set(host.split("."))
    f["abused_service"] = float(bool(host_parts & ABUSED_SERVICES) or seg.suffix_private)
    f["is_shortener"] = float(seg.registered_domain in URL_SHORTENERS or host in URL_SHORTENERS)
    f["has_punycode"] = float("xn--" in host)
    f["non_ascii_host"] = float(not host.isascii())
    f["path_len"] = len(path)
    f["path_depth"] = path.count("/") - (1 if path.endswith("/") and len(path) > 1 else 0)
    f["path_max_token"] = max((len(t) for t in path_tokens), default=0)
    f["path_mean_token"] = (sum(len(t) for t in path_tokens) / len(path_tokens)) if path_tokens else 0.0
    f["path_has_ext"] = float(bool(ext))
    f["path_ext_suspicious"] = float(ext in SUSPICIOUS_EXTENSIONS)
    f["path_ext_benign"] = float(ext in BENIGN_EXTENSIONS)
    f["path_double_slash"] = float("//" in path)
    f["query_len"] = len(query)
    f["n_params"] = (query.count("&") + 1) if query else 0
    f["fragment_len"] = len(frag)
    f["path_entropy"] = entropy(path)
    f["has_hex_token"] = float(bool(_HEX_RE.search(ul)))
    f["has_b64_token"] = float(bool(_B64_RE.search(path + query)))
    tld = seg.suffix.rsplit(".", 1)[-1] if seg.suffix else ""
    f["tld_code"] = float(_TLD_CODE.get(tld, 0 if not tld else len(TOP_TLDS) + 1))

    # ---------------- G3 brand-position incongruence + deceptive vocabulary
    b = brand_analysis(seg)
    f["bpi_brand_owned"] = float(b["owned"])
    f["bpi_combosquat"] = float(b["combosquat"])
    f["bpi_typosquat"] = float(b["typosquat"])
    f["bpi_homoglyph"] = float(b["homoglyph"])
    f["bpi_brand_in_subdomain"] = float(bool(b["in_subdomain"]))
    f["bpi_brand_in_path"] = float(bool(b["in_path"]))
    f["bpi_brand_in_query"] = float(bool(b["in_query"]))
    f["bpi_n_brands"] = float(len(b["brands"]))
    f["bpi_score"] = b["score"]
    kh = _kw_count(sub + "." + label)
    kp = _kw_count(decoded(path))
    kq = _kw_count(decoded(query))
    f["kw_host"] = kh
    f["kw_path"] = kp
    f["kw_query"] = kq
    f["kw_score"] = 2.0 * kh + 1.0 * kp + 0.5 * kq

    # ---------------- G4 naturalness (Markov surprise) + skeleton irregularity
    if snm is not None and not seg.is_ip:
        f["snm_label_mean"], f["snm_label_peak"] = snm.surprise(label, "host")
        sub_core = sub[4:] if sub.startswith("www.") else ("" if sub == "www" else sub)
        f["snm_sub_mean"], f["snm_sub_peak"] = snm.surprise(sub_core, "host")
        pq = (path + ("?" + query if query else "")).lower()
        f["snm_path_mean"], f["snm_path_peak"] = snm.surprise(pq, "path")
    else:
        for k in ("snm_label_mean", "snm_label_peak", "snm_sub_mean", "snm_sub_peak",
                  "snm_path_mean", "snm_path_peak"):
            f[k] = 0.0
    f["skel_host_transitions"] = _skeleton_transitions(host)
    f["skel_path_transitions"] = _skeleton_transitions(path + query)
    f["skel_max_digit_run"] = _max_digit_run(u)
    f["skel_random_tokens"] = _random_tokens(all_tokens)
    return f


def vector(url: str, snm: SegmentNaturalnessModel | None = None) -> list[float]:
    f = extract(url, snm)
    return [float(f[k]) for k in FEATURE_NAMES]


# Human-readable descriptions (used for explanations in the web interface)
FEATURE_LABELS = {
    "url_len": "URL length", "n_dots": "Number of dots", "n_hyphens": "Number of hyphens",
    "n_underscores": "Number of underscores", "n_slashes": "Number of slashes",
    "n_qmarks": "Question marks", "n_equals": "'=' signs", "n_amps": "'&' signs", "n_at": "'@' signs",
    "n_tilde": "'~' signs", "n_percent": "'%' signs", "n_plus": "'+' signs", "n_digits": "Number of digits",
    "digit_ratio": "Digit ratio", "letter_ratio": "Letter ratio", "special_ratio": "Special-character ratio",
    "upper_ratio": "Upper-case ratio", "url_entropy": "Character entropy of URL", "is_https": "Uses HTTPS",
    "has_scheme_www": "'www' prefix", "has_port": "Explicit port", "has_credentials": "Credentials before '@'",
    "n_encoded": "Percent-encoded characters", "has_url_in_url": "URL embedded in path/query",
    "has_email": "E-mail address in URL", "host_len": "Host length", "is_ip": "Host is an IP address",
    "n_subdomains": "Number of subdomain levels", "subdomain_len": "Subdomain length",
    "label_len": "Registered-domain length", "label_hyphens": "Hyphens in registered domain",
    "label_digits": "Digits in registered domain", "label_entropy": "Entropy of registered domain",
    "label_vowel_ratio": "Vowel ratio of registered domain",
    "label_max_consonant_run": "Longest consonant run in domain", "suffix_len": "Public-suffix length",
    "suffix_levels": "Public-suffix levels", "suffix_private": "Shared hosting platform (PSL private)",
    "abused_service": "Frequently abused hosting/service", "is_shortener": "URL shortener",
    "has_punycode": "Punycode (IDN) host", "non_ascii_host": "Non-ASCII characters in host",
    "path_len": "Path length", "path_depth": "Path depth", "path_max_token": "Longest path token",
    "path_mean_token": "Mean path-token length", "path_has_ext": "Path ends with file extension",
    "path_ext_suspicious": "Script/executable extension", "path_ext_benign": "Static-content extension",
    "path_double_slash": "'//' inside path", "query_len": "Query length", "n_params": "Number of parameters",
    "fragment_len": "Fragment length", "path_entropy": "Path entropy", "has_hex_token": "Long hex token",
    "has_b64_token": "Long base64-like token", "tld_code": "Top-level domain",
    "bpi_brand_owned": "Domain owned by a known brand", "bpi_combosquat": "Brand inside a foreign domain (combosquatting)",
    "bpi_typosquat": "Domain is a typo of a brand (typosquatting)", "bpi_homoglyph": "Look-alike characters of a brand (homoglyph)",
    "bpi_brand_in_subdomain": "Brand name in subdomain of foreign domain",
    "bpi_brand_in_path": "Brand name in path of foreign domain", "bpi_brand_in_query": "Brand name in query of foreign domain",
    "bpi_n_brands": "Number of brand mentions", "bpi_score": "Brand-Position Incongruence score",
    "kw_host": "Lure keywords in host", "kw_path": "Lure keywords in path", "kw_query": "Lure keywords in query",
    "kw_score": "Deceptive-vocabulary score", "snm_label_mean": "Unnaturalness of domain name",
    "snm_label_peak": "Peak unnaturalness of domain name", "snm_sub_mean": "Unnaturalness of subdomain",
    "snm_sub_peak": "Peak unnaturalness of subdomain", "snm_path_mean": "Unnaturalness of path",
    "snm_path_peak": "Peak unnaturalness of path", "skel_host_transitions": "Letter/digit alternation in host",
    "skel_path_transitions": "Letter/digit alternation in path", "skel_max_digit_run": "Longest digit run",
    "skel_random_tokens": "Random-looking tokens",
}
