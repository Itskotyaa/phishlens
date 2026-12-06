"""Download fresh test data for the revision (no model change):
 1. OpenPhish feed history after 2026-10-02 (GitHub API commit list + raw snapshots, two per day) and today's feed;
 2. PhishStats phish_score.csv (independent source, last 30 days);
 3. Phishing.Database lists (ACTIVE and NEW-today);
 4. Show HN submissions of 2026 (HN Algolia API) for legitimate project sites on shared platforms.
Outputs go to scripts/windows/newdata/."""
import csv, datetime as dt, json, os, ssl, sys, time, urllib.request
ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
OUT = os.path.join(ROOT, "scripts", "windows", "newdata"); os.makedirs(OUT, exist_ok=True)
LOG = open(os.path.join(OUT, "fetch_log.txt"), "w", encoding="utf-8")
ctx = ssl.create_default_context()
def log(*a): print(time.strftime("%H:%M:%S"), *a, file=LOG, flush=True)
def get(url, timeout=60, hdr=None):
    h = {"User-Agent": "PhishLens-research/1.0"}; h.update(hdr or {})
    with urllib.request.urlopen(urllib.request.Request(url, headers=h), timeout=timeout, context=ctx) as r:
        return r.read()
# 1. OpenPhish history
try:
    commits, page = [], 1
    while page <= 25:
        u = f"https://api.github.com/repos/openphish/public_feed/commits?path=feed.txt&since=2026-10-01T00:00:00Z&per_page=100&page={page}"
        js = json.loads(get(u, hdr={"Accept": "application/vnd.github+json"}))
        if not js: break
        commits += [(c["sha"], c["commit"]["committer"]["date"]) for c in js]
        log("commits page", page, len(js)); page += 1; time.sleep(1)
    commits.sort(key=lambda x: x[1])
    picked, last = [], None
    for sha, d in commits:
        t = dt.datetime.fromisoformat(d.replace("Z", "+00:00"))
        slot = (t.date(), t.hour // 12)
        if slot != last: picked.append((sha, t)); last = slot
    log("commits", len(commits), "picked", len(picked))
    first = {}
    for sha, t in picked:
        try:
            txt = get(f"https://raw.githubusercontent.com/openphish/public_feed/{sha}/feed.txt", timeout=40).decode("utf-8", "ignore")
        except Exception as e:
            log("raw fail", sha[:8], repr(e)[:80]); continue
        for ln in txt.splitlines():
            ln = ln.strip()
            if ln.startswith("http") and ln not in first: first[ln] = int(t.timestamp())
    with open(os.path.join(OUT, "openphish_after_oct2.csv"), "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f); w.writerow(["url", "first_seen"]); w.writerows(sorted(first.items(), key=lambda x: x[1]))
    log("openphish history urls", len(first))
except Exception as e:
    log("openphish history ERROR", repr(e)[:300])
try:
    open(os.path.join(OUT, "openphish_today.txt"), "wb").write(get("https://openphish.com/feed.txt")); log("openphish today ok")
except Exception as e: log("openphish today ERROR", repr(e)[:200])
# 2. PhishStats
for name, u in [("phishstats.csv", "https://phishstats.info/phish_score.csv")]:
    try: open(os.path.join(OUT, name), "wb").write(get(u, timeout=120)); log(name, "ok")
    except Exception as e: log(name, "ERROR", repr(e)[:200])
# 3. Phishing.Database
for name, u in [("phishdb_new_today.txt", "https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/master/phishing-links-NEW-today.txt"),
                ("phishdb_active.txt", "https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/master/phishing-links-ACTIVE.txt"),
                ("phishdb_new_today_alt.txt", "https://raw.githubusercontent.com/mitchellkrogza/Phishing.Database/master/phishing-links-NEW-today.txt")]:
    try: open(os.path.join(OUT, name), "wb").write(get(u, timeout=180)); log(name, "ok")
    except Exception as e: log(name, "ERROR", repr(e)[:200])
# 4. Show HN 2026
try:
    rows = []; t0 = int(dt.datetime(2026, 1, 1, tzinfo=dt.timezone.utc).timestamp()); now = int(time.time())
    while t0 < now:
        t1 = t0 + 3 * 86400
        u = f"https://hn.algolia.com/api/v1/search_by_date?tags=show_hn&hitsPerPage=1000&numericFilters=created_at_i%3E{t0},created_at_i%3C={t1}"
        js = json.loads(get(u))
        for h in js.get("hits", []):
            if h.get("url"): rows.append((h["url"], h.get("created_at_i"), h.get("points"), h.get("title", "")[:120]))
        t0 = t1; time.sleep(0.3)
    with open(os.path.join(OUT, "showhn_2026.csv"), "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f); w.writerow(["url", "created", "points", "title"]); w.writerows(rows)
    log("show hn", len(rows))
except Exception as e:
    log("show hn ERROR", repr(e)[:300])
log("DONE")
