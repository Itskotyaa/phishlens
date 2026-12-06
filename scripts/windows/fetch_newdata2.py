"""Independent phishing sources for the revision: CERT Polska warning list, Phishunt, PhishStats API."""
import json, os, ssl, time, urllib.request
ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
OUT = os.path.join(ROOT, "scripts", "windows", "newdata"); os.makedirs(OUT, exist_ok=True)
LOG = open(os.path.join(OUT, "fetch2_log.txt"), "w", encoding="utf-8")
ctx = ssl.create_default_context()
def log(*a): print(time.strftime("%H:%M:%S"), *a, file=LOG, flush=True)
def get(url, timeout=90):
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 (research; PhishLens)"})
    with urllib.request.urlopen(req, timeout=timeout, context=ctx) as r: return r.read()
for name, u in [("certpl_domains.json", "https://hole.cert.pl/domains/v2/domains.json"),
                ("certpl_domains.txt", "https://hole.cert.pl/domains/v2/domains.txt"),
                ("phishunt_feed.txt", "https://phishunt.io/feed.txt"),
                ("phishstats_score.csv", "https://phishstats.info/phish_score.csv")]:
    try: open(os.path.join(OUT, name), "wb").write(get(u)); log(name, "ok")
    except Exception as e: log(name, "ERROR", repr(e)[:200])
rows = []
for base in ["https://api.phishstats.info/api/phishing", "https://phishstats.info:2096/api/phishing"]:
    try:
        for p in range(1, 61):
            js = json.loads(get(f"{base}?_sort=-id&_size=100&_p={p}", timeout=60))
            if not js: break
            rows += js; time.sleep(0.5)
        log("phishstats api", base, len(rows))
        if rows: break
    except Exception as e:
        log("phishstats api ERROR", base, repr(e)[:200])
if rows: json.dump(rows, open(os.path.join(OUT, "phishstats_api.json"), "w"))
log("DONE")
