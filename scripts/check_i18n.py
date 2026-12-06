"""
Lists every interface string and reports the ones missing from the Russian or Kazakh tables.

    python scripts/check_i18n.py            # summary of missing keys
    python scripts/check_i18n.py --list     # every key, for translators
"""
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from phishlens.features import FEATURE_LABELS  # noqa: E402
from phishlens.i18n import JS_KEYS  # noqa: E402
from phishlens.locale_en import EN  # noqa: E402
from phishlens.locale_kk import KK  # noqa: E402
from phishlens.locale_ru import RU  # noqa: E402
from phishlens.report import SEGMENT_NAMES  # noqa: E402

PAT_TPL = re.compile(r"""_\(\s*(["'])((?:\\.|(?!\1).)*?)\1\s*\)""")


def keys():
    found = set(JS_KEYS) | set(EN) | set(FEATURE_LABELS.values()) | set(SEGMENT_NAMES.values())
    found |= {"Phishing", "Legitimate", "High risk", "Elevated risk", "Low risk", "Minimal risk", "Trusted domain", "Trusted by you",
              "Uncertain", "Caution: shared hosting",
              "Please enter a URL (up to 4000 characters).", "Please enter a URL.",
              "Paste the text of the message.", "No URLs found.",
              "Upload or paste an image with a QR code.", "This file could not be read as an image.",
              "Choose a saved e-mail file (.eml).",
              "This file is not a readable e-mail. Save the message as .eml and try again."}
    for folder in ("templates", "static", "phishlens"):
        for name in os.listdir(os.path.join(ROOT, folder)):
            if not name.endswith((".html", ".js", ".py")) or name.startswith("locale_"):
                continue
            text = open(os.path.join(ROOT, folder, name), encoding="utf-8").read()
            for _q, k in PAT_TPL.findall(text):
                if "{{" in k or k.startswith("mode.") and k == "mode.":
                    continue
                found.add(k.replace("\\'", "'").replace('\\"', '"'))
    return sorted(found)


def main():
    ks = keys()
    if "--list" in sys.argv:
        for k in ks:
            print(repr(k))
        return
    bad = False
    for name, table in (("ru", RU), ("kk", KK)):
        missing = [k for k in ks if k not in table]
        extra = [k for k in table if k not in ks]
        print(f"{name}: {len(ks) - len(missing)}/{len(ks)} translated, {len(missing)} missing, {len(extra)} unused")
        for k in missing[:40]:
            print("   missing:", repr(k)[:110])
        bad |= bool(missing)
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
