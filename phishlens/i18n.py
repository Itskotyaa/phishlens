"""
Interface localisation: English (default), Russian and Kazakh.

Short interface strings are keyed by their English text, so a template reads naturally
(`{{ _("Analyze") }}`) and falls back to English when a translation is missing.  Long
passages are keyed by an identifier (`method.bpi.body`) whose English text lives in
`locale_en`.  Lookup order: the requested language, then English, then the key itself.

Only the interface is localised.  The REST API returns machine-readable English values,
so integrations never depend on the language a person happens to be viewing.
"""
from __future__ import annotations

from .locale_en import EN
from .locale_kk import KK
from .locale_ru import RU

LANGS = {"en": "English", "ru": "Русский", "kk": "Қазақша"}
DEFAULT = "en"
_TABLES = {"en": EN, "ru": RU, "kk": KK}


def normalise(lang: str | None) -> str:
    lang = (lang or "").lower()[:2]
    if lang == "kz":
        lang = "kk"
    return lang if lang in LANGS else DEFAULT


def tr(key: str, lang: str = DEFAULT) -> str:
    table = _TABLES.get(lang, EN)
    if key in table:
        return table[key]
    return EN.get(key, key)


def translator(lang: str):
    lang = normalise(lang)
    return lambda key: tr(key, lang)


def localize_risk(risk: dict, lang: str) -> dict:
    """Adds display strings to a verdict without touching its machine-readable fields."""
    return {**risk, "label_t": tr(risk["label"], lang), "verdict_t": tr(risk["verdict"], lang)}


# strings used by client-side scripts; sent to the page as one JSON object
JS_KEYS = [
    "Analyze", "Request failed", "Phishing", "Legitimate", "Analysed in {ms} ms",
    "meta-learner weights: structural {s}, lexical {l}",
    'ML verdict "phishing" ({p}) overridden by the optional reputation layer',
    "Registered domain", "Subdomain", "Public suffix", "Path", "Query", "Scheme", "Host", "IP address",
    "Unicode (IDN) form", "(shared platform)", "legitimate evidence", "phishing evidence",
    "← towards legitimate", "towards phishing →", "Global", "Segments", "Brand position (BPI)", "Naturalness",
    "Feature", "Value", "Phishing message", "No dangerous links", "No links found",
    "{n} link(s) and {s} sender domain(s) checked", "no obvious pressure wording", "phishing probability",
    "#", "URL", "Verdict", "Probability", "sender domain of {raw}", "explain →", "analysing…", "done in {ms} ms",
    "Phishing prob.", "Structural", "Lexical", "Yes — unstable", "No — stable", "Variant",
    "SSA-CSA (proposed)", "Baseline (no CSA)", "phishing", "legit", "no www", "generic path added",
    "login path added", "Run", "Run again", "open robustness lab", "open in analyzer",
    "structural {s}% · lexical {l}% · {ms} ms", "demo.robust.note", "demo.robust.disagree", "demo.robust.stats",
    "yes — unstable", "no", "demo.s1.t", "demo.s1.say", "demo.s2.t", "demo.s2.say", "demo.s3.t", "demo.s3.say",
    "demo.s4.t", "demo.s4.say", "demo.s5.t", "demo.s5.say", "demo.s6.t", "demo.s6.say",
    "Stop trusting {d}", "{d} is now trusted: its links will not be flagged.",
    "Saved as a report, but this address cannot be trusted as a whole: {why}", "The mark was removed.",
    'ML verdict "phishing" ({p}) overridden by your "not phishing" mark',
]


JS_KEYS += ["running · {t}", "finished", "stopped with an error", "model.confirm"]


def js_table(lang: str) -> dict:
    lang = normalise(lang)
    return {k: tr(k, lang) for k in JS_KEYS}
