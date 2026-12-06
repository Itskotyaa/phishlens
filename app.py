"""
PhishLens - web application for the thesis
"Development of a Method for Phishing Detection Using URL Structure Analysis".

Run:  python app.py      then open http://127.0.0.1:5000
Everything runs locally; no URL is ever fetched or sent to a third party.
"""
from __future__ import annotations

import csv
import io
import json
import os
import sqlite3
import time
from datetime import datetime

from flask import Flask, Response, abort, jsonify, redirect, render_template, request, send_from_directory

from phishlens import api_v1
from phishlens.i18n import LANGS, js_table, localize_risk, normalise, tr, translator
from phishlens import eml, qr
from phishlens.feedback import FeedbackStore
from phishlens.extract import defang_clean, find_emails, find_urls, message_signals
from phishlens.features import FEATURE_GROUPS, FEATURE_LABELS
from phishlens.model import SSADetector
from phishlens.reputation import ReputationLayer
from phishlens.updater import ModelManager
from phishlens import report as report_mod
from phishlens.report import build, final_verdict, risk_level

ROOT = os.path.dirname(os.path.abspath(__file__))
# the active model is the one models/current.json points to (written by scripts/update_model.py when a
# retrained candidate passes its checks); otherwise the model retrained on the enriched corpus (experiment
# E15); models/ssa_csa is the reference model of experiments E1-E14
_E15 = os.path.join(ROOT, "models", "e15_enriched")
_DEFAULT = "e15_enriched" if os.path.exists(os.path.join(_E15, "config.json")) else "ssa_csa"
manager = ModelManager(ROOT, _DEFAULT)
MODEL_DIR = os.environ.get("PHISHLENS_MODEL", manager.model_dir())
BASELINE_DIR = os.environ.get("PHISHLENS_BASELINE", os.path.join(ROOT, "models", "baseline_phiusiil"))
REPORTS = os.path.join(ROOT, "reports")
DB_PATH = os.path.join(ROOT, "data", "history.sqlite3")
MAX_BATCH = 5000

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 16 * 1024 * 1024     # photos of QR codes can be large
detector = SSADetector.load(MODEL_DIR)
SETTINGS_PATH = os.path.join(ROOT, "models", "settings.json")
report_mod.configure(SETTINGS_PATH)          # decision threshold and display policy (deployment settings)
reputation = ReputationLayer.load(os.path.join(ROOT, "models", "reputation.json"))
USE_REPUTATION = os.environ.get("PHISHLENS_REPUTATION", "1") != "0"
feedback = FeedbackStore(DB_PATH)          # the user's own "not phishing" corrections
baseline = SSADetector.load(BASELINE_DIR) if os.path.exists(os.path.join(BASELINE_DIR, "config.json")) else None


# ---------------------------------------------------------------- storage
def db():
    con = sqlite3.connect(DB_PATH)
    con.execute("""CREATE TABLE IF NOT EXISTS checks(
        id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT, url TEXT, probability REAL, verdict TEXT, source TEXT)""")
    return con


def rep_check(url):
    mine = feedback.check(url)                 # the user's correction takes precedence
    if mine and mine["trusted"]:
        return mine
    if reputation is None or not USE_REPUTATION:
        return None
    return reputation.check(url)


def remember(rows, source):
    """rows: (url, probability, verdict)"""
    try:
        with db() as con:
            con.executemany("INSERT INTO checks(ts,url,probability,verdict,source) VALUES(?,?,?,?,?)",
                            [(datetime.now().isoformat(timespec="seconds"), u, float(p), v, source)
                             for u, p, v in rows])
    except sqlite3.Error:
        pass


def load_results():
    path = os.path.join(REPORTS, "results.json")
    if not os.path.exists(path):
        return None
    with open(path) as fh:
        return json.load(fh)


# ---------------------------------------------------------------- pages
def current_lang() -> str:
    """Interface language: ?lang= overrides the cookie; English by default."""
    return normalise(request.args.get("lang") or request.cookies.get("lang"))


def localize(out: dict, lang: str) -> dict:
    """Display strings for a single-URL report; machine-readable fields stay in English."""
    if lang == "en":
        out["risk"] = localize_risk(out["risk"], lang)
        return out
    out["risk"] = localize_risk(out["risk"], lang)
    for c in out.get("contributions", []):
        c["label"] = tr(c["label"], lang)
    for piece in out.get("anatomy", []):
        if piece.get("name"):
            piece["name"] = tr(piece["name"], lang)
    return out


@app.context_processor
def inject_globals():
    lang = current_lang()
    return {"model_info": detector.info, "threshold": report_mod.THRESHOLD, "year": datetime.now().year,
            "use_reputation": reputation is not None and USE_REPUTATION,
            "lang": lang, "langs": LANGS, "_": translator(lang), "js_i18n": js_table(lang)}


@app.route("/lang/<code>")
def set_lang(code):
    """Remember the interface language and return to the page the switch was pressed on."""
    back = request.referrer or "/"
    if not back.startswith(request.host_url):
        back = "/"
    resp = redirect(back)
    resp.set_cookie("lang", normalise(code), max_age=365 * 24 * 3600, samesite="Lax")
    return resp


@app.route("/")
def index():
    recent, totals = [], (0, 0)
    try:
        with db() as con:
            recent = con.execute("SELECT ts,url,probability,verdict FROM checks WHERE id IN "
                                  "(SELECT MAX(id) FROM checks GROUP BY url) ORDER BY id DESC LIMIT 6").fetchall()
            totals = con.execute("SELECT COUNT(*), COALESCE(SUM(verdict='Phishing'),0) FROM checks").fetchone()
    except sqlite3.Error:
        pass
    return render_template("index.html", page="analyze", groups=FEATURE_GROUPS, labels=FEATURE_LABELS,
                           recent=recent, totals=totals)


@app.route("/integrate")
def integrate():
    return render_template("integrate.html", page="integrate")


@app.route("/extension/phishlens-extension.zip")
def extension_zip():
    """Package the browser extension on demand, so that it is always in sync with the code."""
    import zipfile
    src = os.path.join(ROOT, "extension")
    if not os.path.isdir(src):
        abort(404)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for folder, _dirs, files in os.walk(src):
            for name in files:
                full = os.path.join(folder, name)
                z.write(full, os.path.relpath(full, src))
    return Response(buf.getvalue(), mimetype="application/zip",
                    headers={"Content-Disposition": "attachment; filename=phishlens-extension.zip"})


@app.route("/batch")
def batch_page():
    return render_template("batch.html", page="batch", max_batch=MAX_BATCH)


@app.route("/research")
def research():
    def load(name):
        path = os.path.join(REPORTS, name)
        return json.load(open(path)) if os.path.exists(path) else None
    return render_template("research.html", page="research", R=load_results(), E=load("extra.json"),
                           DL=load("dl.json"), H=load("hybrid.json"), F=load("fresh.json"))


@app.route("/method")
def method():
    return render_template("method.html", page="method", groups=FEATURE_GROUPS, labels=FEATURE_LABELS,
                           meta=detector.meta)


@app.route("/message")
def message_page():
    return render_template("message.html", page="message")


@app.route("/demo")
def demo_page():
    return render_template("demo.html", page="demo", has_baseline=baseline is not None)


@app.route("/robustness")
def robustness():
    return render_template("robustness.html", page="robustness", has_baseline=baseline is not None)


@app.route("/qr")
def qr_page():
    return render_template("qr.html", page="qr", qr_ok=qr.available())


@app.route("/history")
def history():
    with db() as con:
        rows = con.execute("SELECT ts,url,probability,verdict,source FROM checks ORDER BY id DESC LIMIT 300").fetchall()
        stats = con.execute("SELECT COUNT(*), SUM(verdict='Phishing') FROM checks").fetchone()
    return render_template("history.html", page="history", rows=rows, stats=stats,
                           trusted=feedback.trusted(), fb_log=feedback.log(50), fb_stats=feedback.stats())


@app.route("/api/history/stats")
def history_stats():
    """Aggregates of the local history for the charts on the History page."""
    from collections import Counter, defaultdict
    from datetime import date, timedelta
    from phishlens.features import brand_analysis
    from phishlens.segmenter import segment
    days = max(7, min(int(request.args.get("days", 30)), 365))
    start = date.today() - timedelta(days=days - 1)
    with db() as con:
        rows = con.execute("SELECT ts,url,probability,verdict,source FROM checks ORDER BY id DESC LIMIT 20000").fetchall()
    daily = {(start + timedelta(d)).isoformat(): {"phishing": 0, "legitimate": 0} for d in range(days)}
    by_mode = defaultdict(lambda: {"phishing": 0, "legitimate": 0})
    brands, domains, last_seen, seen_urls = Counter(), Counter(), {}, set()
    for ts, url, p, verdict, src in rows:
        key = "phishing" if verdict == "Phishing" else "legitimate"
        d = (ts or "")[:10]
        if d in daily:
            daily[d][key] += 1
        by_mode[src or "single"][key] += 1
        if key == "phishing" and url not in seen_urls:
            seen_urls.add(url)
            s = segment(url)
            dom = s.registered_domain or s.host
            domains[dom] += 1
            last_seen.setdefault(dom, ts)
            b = brand_analysis(s)
            for name in set(b["brands"]) | ({b["typosquat_target"]} if b["typosquat_target"] else set()):
                brands[name] += 1
    lang = current_lang()
    total = len(rows)
    n_ph = sum(1 for r in rows if r[3] == "Phishing")
    return jsonify({
        "days": days,
        "daily": [{"date": k, **v} for k, v in daily.items()],
        "by_mode": sorted([{"mode": k, "label": tr("mode." + k, lang), **v} for k, v in by_mode.items()],
                          key=lambda r: -(r["phishing"] + r["legitimate"])),
        "brands": [{"brand": k, "count": v} for k, v in brands.most_common(8)],
        "domains": [{"domain": k, "count": v, "last": last_seen[k]} for k, v in domains.most_common(10)],
        "totals": {"checks": total, "phishing": n_ph, "legitimate": total - n_ph, "unique_phishing": len(seen_urls),
                   **feedback.stats()},
    })


@app.route("/history/clear", methods=["POST"])
def history_clear():
    with db() as con:
        con.execute("DELETE FROM checks")
    return jsonify({"ok": True})


@app.route("/figures/<path:name>")
def figures(name):
    return send_from_directory(os.path.join(REPORTS, "figures"), name)


# ---------------------------------------------------------------- API
@app.route("/api/analyze", methods=["POST"])
def api_analyze():
    data = request.get_json(silent=True) or request.form
    url = (data.get("url") or "").strip()
    if not url or len(url) > 4000:
        return jsonify({"error": tr("Please enter a URL (up to 4000 characters).", current_lang())}), 400
    t0 = time.perf_counter()
    try:
        e = detector.explain(url)
    except Exception as exc:  # pragma: no cover - defensive
        return jsonify({"error": f"Could not analyse this input: {exc}"}), 400
    lang = current_lang()
    out = localize(build(e, rep_check(e["url"]), lang=lang), lang)
    out["latency_ms"] = round((time.perf_counter() - t0) * 1000, 1)
    out["meta"] = detector.meta
    remember([(out["url"], out["probability"], out["risk"]["verdict"])], "single")
    return jsonify(out)


@app.route("/api/batch", methods=["POST"])
def api_batch():
    urls = []
    if "file" in request.files and request.files["file"].filename:
        raw = request.files["file"].read().decode("utf-8", errors="ignore")
        rows = list(csv.reader(io.StringIO(raw)))
        if rows and any(h.strip().lower() in ("url", "urls", "link") for h in rows[0]):
            col = [h.strip().lower() for h in rows[0]].index(
                next(h.strip().lower() for h in rows[0] if h.strip().lower() in ("url", "urls", "link")))
            urls = [r[col] for r in rows[1:] if len(r) > col]
        else:
            urls = [r[0] for r in rows if r]
    else:
        text = (request.get_json(silent=True) or request.form).get("text", "")
        urls = [ln for ln in text.splitlines()]
    urls = [u.strip() for u in urls if u.strip() and len(u.strip()) < 4000][:MAX_BATCH]
    if not urls:
        return jsonify({"error": tr("No URLs found.", current_lang())}), 400
    t0 = time.perf_counter()
    p, zs, zn = detector.components(urls)
    ms = (time.perf_counter() - t0) * 1000
    lang = current_lang()
    res = [{"url": u, "probability": float(pi), "struct": float(1 / (1 + 2.718281828 ** -a)),
            "ngram": float(1 / (1 + 2.718281828 ** -b)),
            "risk": localize_risk(final_verdict(float(pi), rep_check(u), u), lang)}
           for u, pi, a, b in zip(urls, p, zs, zn)]
    remember([(r["url"], r["probability"], r["risk"]["verdict"]) for r in res], "batch")
    return jsonify({"results": res, "total_ms": round(ms, 1), "per_url_ms": round(ms / len(urls), 3)})


@app.route("/api/batch.csv", methods=["POST"])
def api_batch_csv():
    rows = (request.get_json(silent=True) or {}).get("results", [])
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["url", "phishing_probability", "verdict", "risk_level", "structural_view", "ngram_view"])
    for r in rows:
        w.writerow([r["url"], f"{r['probability']:.4f}", r["risk"]["verdict"], r["risk"]["label"],
                    f"{r['struct']:.4f}", f"{r['ngram']:.4f}"])
    return Response(buf.getvalue(), mimetype="text/csv",
                    headers={"Content-Disposition": "attachment; filename=phishlens_results.csv"})


def _variants(url: str) -> list[tuple[str, str]]:
    """Non-causal variants of a URL: scheme x www-prefix x (generic path on bare host)."""
    from phishlens.model import prepare_url
    from phishlens.segmenter import segment
    s = segment(prepare_url(url))
    tail = (":" + s.port if s.port else "") + s.path + ("?" + s.query if s.query else "") + \
        ("#" + s.fragment if s.fragment else "")
    host = s.host[4:] if s.host.startswith("www.") else s.host
    can_www = not s.is_ip and (not s.subdomain or s.subdomain == "www")
    cred = s.credentials + "@" if s.credentials else ""
    out = []
    for scheme in ("https", "http"):
        for www in ([True, False] if can_www else [False]):
            h = ("www." + host) if www else host
            out.append((f"{scheme} · {'www' if www else 'no www'}", f"{scheme}://{cred}{h}{tail}"))
    if not s.path.strip("/") and not s.query:
        out.append(("generic path added", f"https://{cred}{host}/about/company-news"))
        out.append(("login path added", f"https://{cred}{host}/account/login"))
    return out


@app.route("/api/robustness", methods=["POST"])
def api_robustness():
    url = ((request.get_json(silent=True) or {}).get("url") or "").strip()
    if not url:
        return jsonify({"error": tr("Please enter a URL.", current_lang())}), 400
    var = _variants(url)
    urls = [u for _, u in var]
    p = detector.predict_proba(urls)
    b = baseline.predict_proba(urls) if baseline else [None] * len(urls)
    rows = [{"variant": n, "url": u, "proposed": float(pi), "baseline": (float(bi) if bi is not None else None)}
            for (n, u), pi, bi in zip(var, p, b)]

    def flips(key):
        vals = [r[key] >= report_mod.THRESHOLD for r in rows if r[key] is not None]
        return len(set(vals)) > 1 if vals else None
    return jsonify({"rows": rows, "proposed_flips": flips("proposed"), "baseline_flips": flips("baseline")})


@app.route("/api/message", methods=["POST"])
def api_message():
    data = request.get_json(silent=True) or request.form
    text = (data.get("text") or "")[:100_000]
    if not text.strip():
        return jsonify({"error": tr("Paste the text of the message.", current_lang())}), 400
    clean = defang_clean(text)
    found = find_urls(text)
    # the domain of the sender's address is checked as well ("http://<domain>")
    seen = {f["url"].lower() for f in found}
    for e in find_emails(clean)[:20]:
        u = "http://" + e["domain"]
        if u.lower() not in seen:
            seen.add(u.lower())
            found.append({"url": u, "raw": e["email"], "start": e["start"], "end": e["end"], "sender": True})
    urls = [f["url"] for f in found]
    results = []
    if urls:
        p, zs, zn = detector.components(urls)
        for f, pi in zip(found, p):
            rc = rep_check(f["url"])
            results.append({**f, "probability": float(pi),
                            "risk": localize_risk(final_verdict(float(pi), rc, f["url"]), current_lang())})
        remember([(r["url"], r["probability"], r["risk"]["verdict"]) for r in results], "message")
    results.sort(key=lambda r: r["start"])
    worst = max(results, key=lambda r: r["probability"], default=None)
    return jsonify({"text": clean, "results": results, "signals": message_signals(text), "worst": worst,
                    "n_links": sum(1 for r in results if not r.get("sender")),
                    "n_senders": sum(1 for r in results if r.get("sender"))})


# ---------------------------------------------------------------- QR codes
def image_from_request() -> bytes | None:
    """An uploaded file ('image') or a data URL in JSON ({"image": "data:image/png;base64,..."})."""
    import base64
    if "image" in request.files and request.files["image"].filename:
        return request.files["image"].read()
    raw = (request.get_json(silent=True) or {}).get("image") or ""
    if raw.startswith("data:") and "," in raw:
        raw = raw.split(",", 1)[1]
    try:
        return base64.b64decode(raw, validate=False) if raw else None
    except (ValueError, TypeError):
        return None


def qr_report(data: bytes, lang: str = "en", source: str = "qr") -> dict:
    """Decode every QR code in an image and judge every link it carries."""
    t0 = time.perf_counter()
    dec = qr.decode(data)
    urls = []
    for c in dec["codes"]:
        c.update(qr.classify(c["text"]))
        urls += [u for u in c["urls"] if u not in urls]
    verdicts = {}
    if urls:
        probs = detector.predict_proba(urls)
        for u, p in zip(urls, probs):
            risk = final_verdict(float(p), rep_check(u), u)
            verdicts[u] = {"url": u, "probability": float(p),
                           "risk": localize_risk(risk, lang) if lang != "en" else risk,
                           "notes": qr.url_notes(u)}
        remember([(u, v["probability"], v["risk"]["verdict"]) for u, v in verdicts.items()], source)
    for c in dec["codes"]:
        c["checks"] = [verdicts[u] for u in c["urls"]]
        worst = max(c["checks"], key=lambda v: v["probability"], default=None)
        c["dangerous"] = bool(worst and worst["risk"]["verdict"] == "Phishing") or \
            any(n in ("otpauth", "crypto") for n in c["notes"])
    dec["total_ms"] = round((time.perf_counter() - t0) * 1000, 1)
    return dec


@app.route("/api/qr", methods=["POST"])
def api_qr():
    lang = current_lang()
    if not qr.available():
        return jsonify({"error": tr("QR decoding is not installed: run pip install zxing-cpp", lang)}), 501
    data = image_from_request()
    if not data:
        return jsonify({"error": tr("Upload or paste an image with a QR code.", lang)}), 400
    try:
        return jsonify(qr_report(data, lang))
    except Exception:  # unreadable image
        return jsonify({"error": tr("This file could not be read as an image.", lang)}), 400


# ---------------------------------------------------------------- whole e-mail (.eml)
FREE_MAIL = {"gmail.com", "mail.ru", "yandex.ru", "yandex.kz", "inbox.ru", "list.ru", "bk.ru", "outlook.com",
             "hotmail.com", "yahoo.com", "icloud.com", "proton.me", "protonmail.com", "rambler.ru", "gmx.com"}


def eml_report(data: bytes, lang: str = "en", source: str = "eml") -> dict:
    """Parse a saved message and judge every link in it (body, attachments, QR images, sender)."""
    from phishlens.features import _brands_in, brand_analysis
    from phishlens.segmenter import segment
    t0 = time.perf_counter()
    m = eml.parse(data)
    h = m["headers"]
    findings = []

    def add(level, key, **params):
        findings.append({"level": level, "key": key, "params": params})

    # QR codes in pictures of the message
    qr_codes = []
    if qr.available():
        for img in m["images"]:
            try:
                for c in qr.decode(img["data"])["codes"]:
                    c.update(qr.classify(c["text"]))
                    c["image"] = img["name"]
                    qr_codes.append(c)
            except Exception:
                continue
    for c in qr_codes:
        for u in c["urls"]:
            m["links"].append({"url": u, "text": "", "shown_domain": None, "mismatch": False, "source": "qr"})
    # every URL judged once: links, the sender's domain, Reply-To domains
    sender_url = "http://" + h["from_domain"] if h["from_domain"] else None
    reply_domains = sorted({a.rsplit("@", 1)[-1].lower() for a in h["reply_to"] if "@" in a})
    urls = list(dict.fromkeys([l["url"] for l in m["links"]] + ([sender_url] if sender_url else [])))
    verdicts = {}
    if urls:
        probs = detector.predict_proba(urls)
        for u, p in zip(urls, probs):
            r = final_verdict(float(p), rep_check(u), u)
            verdicts[u] = {"probability": float(p), "risk": localize_risk(r, lang) if lang != "en" else r}
    for l in m["links"]:
        l.update(verdicts.get(l["url"], {}))
    remember([(l["url"], l["probability"], l["risk"]["verdict"]) for l in m["links"] if "probability" in l], source)

    # ---- sender
    fd = h["from_domain"]
    if sender_url and verdicts[sender_url]["risk"]["verdict"] == "Phishing":
        add("bad", "sender_domain_phishing", domain=fd, p=round(verdicts[sender_url]["probability"] * 100, 1))
    named = sorted(_brands_in(h["from_name"].lower().replace(" ", "")) | _brands_in(h["from_name"].lower()))
    if named and fd:
        owners = set(brand_analysis(segment("http://" + fd))["owner_brands"])
        foreign = [b for b in named if b not in owners]
        if foreign:
            add("bad", "display_name_brand", name=h["from_name"], brand=foreign[0], domain=fd)
    from_reg = segment("http://" + fd).registered_domain if fd else ""
    for rd in reply_domains:
        if segment("http://" + rd).registered_domain != from_reg:
            add("bad" if rd in FREE_MAIL and named else "warn", "reply_to_differs", reply=rd, sender=fd or "-")
    rp = h["return_path"].rsplit("@", 1)[-1].lower() if "@" in h["return_path"] else ""
    if rp and from_reg and segment("http://" + rp).registered_domain != from_reg:
        add("info", "return_path_differs", rp=rp, sender=fd)
    a = h["auth"]
    failed = [k.upper() for k in ("spf", "dkim", "dmarc") if a[k] in ("fail", "softfail", "permerror")]
    if failed:
        add("bad", "auth_fail", checks=", ".join(failed))
    elif not a["present"]:
        add("info", "auth_missing")
    elif all(a[k] == "pass" for k in ("spf", "dkim", "dmarc")):
        add("good", "auth_pass")
    # ---- links
    for l in m["links"]:
        if l["mismatch"]:
            add("bad", "link_mismatch", shown=l["shown_domain"], real=segment(l["url"]).host)
    high = [l for l in m["links"] if l.get("risk", {}).get("key") == "high"]
    elevated = [l for l in m["links"] if l.get("risk", {}).get("key") == "elevated"]
    if high:
        add("bad", "phishing_links", n=len(high), total=len(m["links"]))
    if elevated:
        add("warn", "elevated_links", n=len(elevated), total=len(m["links"]))
    if m["links"] and not high and not elevated:
        add("good", "links_ok", total=len(m["links"]))
    for c in qr_codes:
        if any(verdicts.get(u, {}).get("risk", {}).get("verdict") == "Phishing" for u in c["urls"]):
            add("bad", "qr_phishing", image=c["image"])
        for n in c["notes"]:
            if n in ("otpauth", "crypto"):
                add("bad", "qr_" + n, image=c["image"])
    # ---- attachments
    for att in m["attachments"]:
        for f in att["flags"]:
            add("warn" if f == "archive" else "bad", "att_" + f, name=att["name"])
    # ---- wording
    cues = message_signals(h["subject"] + "\n" + m["body"])
    if cues:
        add("warn", "pressure", words=", ".join(cues[:6]))
    if m["remote_images"]:
        add("info", "remote_images", n=m["remote_images"])

    levels = [f["level"] for f in findings]
    overall = "dangerous" if "bad" in levels else "suspicious" if "warn" in levels else "clean"
    order = {"bad": 0, "warn": 1, "info": 2, "good": 3}
    findings.sort(key=lambda f: order[f["level"]])
    return {"overall": overall, "headers": h, "findings": findings, "links": m["links"],
            "sender": ({"url": sender_url, **verdicts[sender_url]} if sender_url else None),
            "attachments": m["attachments"], "qr": qr_codes,
            "body_preview": m["body"][:1500], "total_ms": round((time.perf_counter() - t0) * 1000, 1)}


@app.route("/api/eml", methods=["POST"])
def api_eml():
    lang = current_lang()
    f = request.files.get("file")
    data = f.read() if f and f.filename else None
    if not data:
        return jsonify({"error": tr("Choose a saved e-mail file (.eml).", lang)}), 400
    try:
        return jsonify(eml_report(data, lang))
    except Exception:
        return jsonify({"error": tr("This file is not a readable e-mail. Save the message as .eml and try again.",
                                    lang)}), 400


@app.route("/api/report.pdf", methods=["POST"])
def api_report_pdf():
    from phishlens.pdf_report import build_pdf
    url = ((request.get_json(silent=True) or request.form).get("url") or "").strip()
    if not url:
        return jsonify({"error": "No URL given."}), 400
    rep = build(detector.explain(url), rep_check(url))
    pdf = build_pdf(rep, detector.info)
    name = "phishlens_report.pdf"
    return Response(pdf, mimetype="application/pdf",
                    headers={"Content-Disposition": f"attachment; filename={name}"})


@app.route("/api/health")
def health():
    return jsonify({"status": "ok", "model": detector.info})


# ---------------------------------------------------------------- model management (periodic retraining)
def reload_model():
    """Load the model models/current.json points to, if it differs from the one in memory."""
    global detector, MODEL_DIR
    if os.environ.get("PHISHLENS_MODEL"):
        return False
    d = manager.model_dir()
    if os.path.abspath(d) == os.path.abspath(MODEL_DIR):
        return False
    detector = SSADetector.load(d)
    MODEL_DIR = d
    app.extensions["phishlens"]["detector"] = detector
    return True


def _local_caller():
    origin = request.headers.get("Origin")
    return not origin or origin.rstrip("/") == request.host_url.rstrip("/")


@app.route("/model")
def model_page():
    return render_template("model.html", page="model", current=manager.current(), info=detector.info,
                           reports=manager.reports(), feed=manager.feed_info(), job=manager.status(),
                           pinned=bool(os.environ.get("PHISHLENS_MODEL")))


@app.route("/api/model/status")
def model_status():
    st = manager.status()
    st["reloaded"] = (not st["running"]) and st.get("returncode") == 0 and reload_model()
    st["model"] = manager.current()["model"]
    return jsonify(st)


@app.route("/api/model/<kind>", methods=["POST"])
def model_job(kind):
    if not _local_caller():
        return jsonify({"error": "Only PhishLens itself may manage the model."}), 403
    if kind == "rollback":
        if manager.running():
            return jsonify({"error": "busy"}), 409
        r = manager.rollback()
        if not r:
            return jsonify({"error": "no previous model"}), 400
        reload_model()
        return jsonify({"ok": True, "model": r["model"]})
    if kind not in ("sync", "train"):
        return jsonify({"error": "unknown action"}), 404
    if not manager.start(kind):
        return jsonify({"error": "busy"}), 409
    return jsonify({"ok": True})


# ---------------------------------------------------------------- public REST API v1
api_v1.register(app, detector=detector, rep_check=rep_check, final_verdict=final_verdict,
                build=build, find_urls=find_urls, find_emails=find_emails,
                use_reputation=reputation is not None and USE_REPUTATION, feedback=feedback,
                qr_report=qr_report, image_from_request=image_from_request, qr_available=qr.available,
                eml_report=eml_report)


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    print(f"\n  PhishLens is running:  http://127.0.0.1:{port}\n")
    app.run(host="127.0.0.1", port=port, debug=False)
