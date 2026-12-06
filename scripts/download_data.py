"""
Download the public datasets used in the study into data/raw/.

Sources (all public):
  D1  PhiUSIIL Phishing URL Dataset (Prasad & Chandra, 2024, UCI ML Repository id 967)
      - mirror on GitHub, original: https://archive.ics.uci.edu/dataset/967
  D2  Legitimate URLs with full paths ("good" class of the Faizan Ahmad malicious-URL corpus)
  D3  ISCX-URL-2016 benign URLs (Canadian Institute for Cybersecurity), as redistributed on GitHub
  D4  PhishTank verified online phishing URLs (snapshot, May 2020)
  D5  Phishing.Database - currently ACTIVE phishing links (Mitchell Krog et al., continuously updated)
  D6  Top-1M domains (Alexa ranking snapshot, GitHub mirror) - home pages of established sites
  PSL Public Suffix List (Mozilla)

Usage:  python scripts/download_data.py
"""
import os
import sys
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RAW = os.path.join(ROOT, "data", "raw")

SOURCES = {
    "phiusiil.csv": "https://raw.githubusercontent.com/elaaatif/DATA-MINING-PhiUSIIL-Phishing-URL/main/PhiUSIIL_Phishing_URL_Dataset.csv",
    "faizann.csv": "https://raw.githubusercontent.com/faizann24/Using-machine-learning-to-detect-malicious-URLs/master/data/data.csv",
    "benign_iscx.csv": "https://raw.githubusercontent.com/shreyagopal/Phishing-Website-Detection-by-Machine-Learning-Techniques/master/DataFiles/1.Benign_list_big_final.csv",
    "phishtank_online_valid.csv": "https://raw.githubusercontent.com/shreyagopal/Phishing-Website-Detection-by-Machine-Learning-Techniques/master/DataFiles/2.online-valid.csv",
    "top1m_domains.txt": "https://raw.githubusercontent.com/zer0h/top-1000000-domains/master/top-1000000-domains",
    "phishdb_active.txt": "https://raw.githubusercontent.com/mitchellkrogza/Phishing.Database/master/phishing-links-ACTIVE.txt",
}


def main():
    os.makedirs(RAW, exist_ok=True)
    for name, url in SOURCES.items():
        dst = os.path.join(RAW, name)
        if os.path.exists(dst) and os.path.getsize(dst) > 0:
            print(f"[skip] {name} already exists")
            continue
        print(f"[get ] {name} <- {url}")
        try:
            urllib.request.urlretrieve(url, dst)
        except Exception as exc:  # pragma: no cover
            print(f"       failed: {exc}", file=sys.stderr)
    print("done")


if __name__ == "__main__":
    main()
