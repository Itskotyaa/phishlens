"""Collect cross-site links from pages of other kinds than the developer lists used in E14
(news, government, universities, commerce, banks, encyclopaedias), for the revision of the Sensors paper.
Output: scripts/windows/newpages_links.csv  (url, page, category, region)"""
import csv, os, re, ssl, sys, time, urllib.request
from urllib.parse import quote, urlsplit, urlunsplit
from html.parser import HTMLParser
from urllib.parse import urljoin, urldefrag
ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..")); sys.path.insert(0, ROOT)
from phishlens.segmenter import segment
PAGES = [
 ("news","kz","https://tengrinews.kz/"),("news","kz","https://www.inform.kz/"),("news","kz","https://kursiv.media/"),
 ("news","kz","https://www.zakon.kz/"),("news","kz","https://www.nur.kz/"),("news","kz","https://kapital.kz/"),
 ("news","kz","https://astanatimes.com/"),("news","kz","https://24.kz/ru/"),("news","kz","https://vlast.kz/"),
 ("news","ru","https://lenta.ru/"),("news","ru","https://www.rbc.ru/"),("news","ru","https://www.kommersant.ru/"),
 ("news","ru","https://meduza.io/"),("news","ru","https://www.interfax.ru/"),("news","ru","https://tass.ru/"),
 ("news","global","https://www.bbc.com/news"),("news","global","https://www.theguardian.com/international"),
 ("news","global","https://apnews.com/"),("news","global","https://www.aljazeera.com/"),("news","global","https://www.dw.com/en/"),
 ("news","global","https://www.euronews.com/"),("news","global","https://www.npr.org/"),("news","global","https://www.reuters.com/"),("news","global","https://www.cnn.com/"),("news","global","https://www.france24.com/en/"),("news","kz","https://ru.sputnik.kz/"),("news","kz","https://www.kt.kz/"),
 ("government","kz","https://www.akorda.kz/ru"),("government","kz","https://egov.kz/cms/ru"),("government","kz","https://www.gov.kz/"),("government","kz","https://www.parlam.kz/"),("government","kz","https://astana.gov.kz/"),("government","kz","https://www.nationalbank.kz/"),
 ("government","global","https://www.gov.uk/"),("government","global","https://www.usa.gov/"),("government","global","https://european-union.europa.eu/"),
 ("government","global","https://www.un.org/en/"),("government","global","https://www.who.int/"),
 ("university","kz","https://enu.kz/"),("university","kz","https://nu.edu.kz/"),("university","kz","https://www.kaznu.kz/ru"),
 ("university","kz","https://astanait.edu.kz/"),("university","global","https://www.mit.edu/"),("university","global","https://www.ox.ac.uk/"),
 ("university","global","https://www.harvard.edu/"),("university","ru","https://www.msu.ru/"),
 ("commerce","kz","https://kaspi.kz/"),("commerce","kz","https://kolesa.kz/"),("commerce","kz","https://krisha.kz/"),
 ("commerce","kz","https://www.olx.kz/"),("commerce","global","https://www.ebay.com/"),("commerce","global","https://www.booking.com/"),
 ("commerce","ru","https://www.ozon.ru/"),("commerce","global","https://www.amazon.com/"),
 ("bank","kz","https://halykbank.kz/"),("bank","kz","https://www.bcc.kz/"),("bank","kz","https://jusan.kz/"),("bank","kz","https://forte.kz/"),
 ("encyclopedia","global","https://en.wikipedia.org/wiki/Phishing"),("encyclopedia","ru","https://ru.wikipedia.org/wiki/Фишинг"),
 ("encyclopedia","kz","https://kk.wikipedia.org/wiki/Қазақстан"),("encyclopedia","global","https://en.wikipedia.org/wiki/Kazakhstan"),
 ("blog","ru","https://habr.com/ru/articles/"),("blog","ru","https://vc.ru/"),("blog","global","https://medium.com/"),
]
class A(HTMLParser):
    def __init__(s): super().__init__(); s.h = []
    def handle_starttag(s, t, a):
        if t == "a":
            for k, v in a:
                if k == "href" and v: s.h.append(v)
def owner(u):
    sg = segment(u)
    if sg.suffix_private and sg.host:  # shared platforms: per subdomain, as in the extension
        return sg.host.lower()
    return (sg.registered_domain or sg.host or "").lower()
ctx = ssl.create_default_context()
def enc(u):
    sp = urlsplit(u)
    return urlunsplit((sp.scheme, sp.netloc.encode("idna").decode() if any(ord(c) > 127 for c in sp.netloc) else sp.netloc,
                       quote(sp.path, safe="/%:@!$&'()*+,;=-._~"), quote(sp.query, safe="=&%/:+,;-._~"), ""))
UA = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36", "Accept-Language": "ru,en;q=0.8"}
def fetch(page):
    req = urllib.request.Request(enc(page), headers=UA)
    with urllib.request.urlopen(req, timeout=20, context=ctx) as r:
        return r.geturl(), r.read(3_000_000).decode(r.headers.get_content_charset() or "utf-8", "ignore")
ARTICLE = re.compile(r"(/\d{4}/|/\d{5,}|/news/.+|/article|/[a-z0-9-]{25,})", re.I)
out = os.path.join(ROOT, "scripts", "windows", "newpages_links.csv")
log = open(os.path.join(ROOT, "scripts", "windows", "newpages_log.txt"), "w", encoding="utf-8")
rows, seen = [], set()
CAP = 150
def harvest(cat, region, page, depth):
    try:
        final, html = fetch(page)
    except Exception as e:
        print(page, "ERROR", repr(e)[:150], file=log, flush=True); return []
    p = A(); p.feed(html)
    po = owner(final); n = 0; inner = []
    for h in p.h:
        u = urldefrag(urljoin(final, h.strip()))[0]
        if not u.startswith(("http://", "https://")): continue
        try: o = owner(u)
        except Exception: continue
        if not o: continue
        if o == po:
            if depth == 0 and ARTICLE.search(urlsplit(u).path) and u not in inner: inner.append(u)
            continue
        hostl = (segment(u).host or "").lower()
        if hostl in ("localhost",) or re.match(r"^(127\.|10\.|192\.168\.)", hostl): continue
        if u in seen or n >= CAP: continue
        seen.add(u); rows.append((u, final, cat, region, depth)); n += 1
    print(page, "OK", final, len(p.h), "links,", n, "cross-site new, depth", depth, file=log, flush=True)
    return inner
for cat, region, page in PAGES:
    inner = harvest(cat, region, page, 0)
    time.sleep(1)
    if cat in ("news", "government", "university", "bank", "blog"):
        for u in inner[:6]:
            harvest(cat, region, u, 1); time.sleep(0.7)
with open(out, "w", newline="", encoding="utf-8") as f:
    w = csv.writer(f); w.writerow(["url", "page", "category", "region", "depth"]); w.writerows(rows)
print("TOTAL", len(rows), file=log, flush=True)
