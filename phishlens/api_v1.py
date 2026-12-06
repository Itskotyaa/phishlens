"""
PhishLens public REST API, version 1.

The API is the integration surface of the method: it is what a mail gateway, a browser
extension or a SIEM connector talks to. It is deliberately small, stateless and
synchronous, and it never leaves the machine it runs on — the server binds to the
loopback interface and the detector performs no network access of its own.

Endpoints (all under /api/v1):

    GET  /health                 liveness, model identity and feature count
    POST /scan                   one or many URLs -> verdicts
    POST /explain                one URL -> verdict with the full explanation
    POST /extract                free text -> the URLs found in it, each with a verdict
    POST /eml                    a saved e-mail (.eml) -> sender, authentication, links, attachments, QR
    POST /qr                     an image -> every QR code in it, each link with a verdict
    POST /feedback               "not phishing" / "phishing" report for a URL
    GET  /trusted                the user's own allow-list
    DELETE /trusted/<domain>     remove a domain from it
    GET  /openapi.json           machine-readable description of this API

All request and response bodies are JSON. Errors use the usual status codes and carry
{"error": "<message>"}.
"""
from __future__ import annotations

import time

from flask import Blueprint, current_app, jsonify, request

bp = Blueprint("api_v1", __name__, url_prefix="/api/v1")

MAX_SCAN = 1000       # URLs per /scan call
VERSION = "1.0"


# --------------------------------------------------------------------------- helpers
def _ctx():
    """The objects the host application injected at registration time."""
    return current_app.extensions["phishlens"]


def _urls_from_request():
    body = request.get_json(silent=True) or {}
    raw = body.get("urls", body.get("url"))
    if isinstance(raw, str):
        raw = [raw]
    if not isinstance(raw, list):
        return None, (jsonify({"error": "Expected a JSON body with 'url' (string) or 'urls' (array)."}), 400)
    urls = [u.strip() for u in raw if isinstance(u, str) and u.strip() and len(u.strip()) < 4000]
    if not urls:
        return None, (jsonify({"error": "No usable URL was given."}), 400)
    if len(urls) > MAX_SCAN:
        return None, (jsonify({"error": f"At most {MAX_SCAN} URLs per request; "
                                        f"use scripts/scan_file.py for larger sets."}), 413)
    return urls, None


def _trusted_caller() -> bool:
    """Who may change the allow-list.

    Reading verdicts is harmless, so the scan endpoints answer any page. Changing what the
    user trusts is not: without this check any web site could ask the local server, from
    the visitor's browser, to whitelist its own domain. Only the PhishLens web interface
    itself (same origin), the browser extension, and local non-browser clients (no Origin
    header, e.g. curl or a script) are accepted.
    """
    origin = request.headers.get("Origin")
    if not origin:
        return True
    if origin.startswith(("chrome-extension://", "moz-extension://", "edge-extension://")):
        return True
    return origin.rstrip("/") == request.host_url.rstrip("/")


@bp.after_request
def _cors(resp):
    """The browser extension calls this API from its own origin.

    The server listens on the loopback interface only, so the permissive header does not
    expose the API beyond the machine it runs on.
    """
    resp.headers["Access-Control-Allow-Origin"] = "*"
    resp.headers["Access-Control-Allow-Headers"] = "Content-Type"
    resp.headers["Access-Control-Allow-Methods"] = "GET, POST, DELETE, OPTIONS"
    return resp


@bp.route("/<path:_any>", methods=["OPTIONS"])
@bp.route("/", methods=["OPTIONS"])
def _preflight(_any=None):
    return ("", 204)


# --------------------------------------------------------------------------- endpoints
@bp.get("/health")
def health():
    c = _ctx()
    return jsonify({
        "status": "ok",
        "api_version": VERSION,
        "method": "SSA-CSA",
        "model": c["detector"].info,
        "reputation_layer": bool(c["use_reputation"]),
        "max_urls_per_request": MAX_SCAN,
    })


@bp.post("/scan")
def scan():
    """Verdicts for one or many URLs. The workhorse endpoint."""
    urls, err = _urls_from_request()
    if err:
        return err
    c = _ctx()
    t0 = time.perf_counter()
    probs, z_struct, z_ngram = c["detector"].components(urls)
    ms = (time.perf_counter() - t0) * 1000
    results = []
    for u, p, zs, zn in zip(urls, probs, z_struct, z_ngram):
        verdict = c["final_verdict"](float(p), c["rep_check"](u), u)
        results.append({
            "url": u,
            "probability": round(float(p), 5),
            "verdict": verdict["verdict"],
            "risk_level": verdict["label"],
            "risk_key": verdict["key"],
            "reputation_override": bool(verdict.get("override")),
            "trusted_by_user": bool(verdict.get("user_trusted")),
            "structural_logit": round(float(zs), 4),
            "ngram_logit": round(float(zn), 4),
        })
    return jsonify({"results": results, "count": len(results),
                    "total_ms": round(ms, 2), "per_url_ms": round(ms / len(results), 3)})


@bp.post("/explain")
def explain():
    """One URL with the complete explanation: segments, findings, feature contributions."""
    urls, err = _urls_from_request()
    if err:
        return err
    c = _ctx()
    u = urls[0]
    try:
        report = c["build"](c["detector"].explain(u), c["rep_check"](u))
    except Exception as exc:                                    # malformed input
        return jsonify({"error": f"Could not analyse this input: {exc}"}), 400
    return jsonify(report)


@bp.post("/extract")
def extract_from_text():
    """Find the URLs inside a message body and classify each of them."""
    body = request.get_json(silent=True) or {}
    text = body.get("text", "")
    if not isinstance(text, str) or not text.strip():
        return jsonify({"error": "Expected a JSON body with 'text'."}), 400
    c = _ctx()
    found = [h["url"] for h in c["find_urls"](text)][:MAX_SCAN]
    if not found:
        return jsonify({"results": [], "count": 0, "emails": c["find_emails"](text)})
    probs = c["detector"].predict_proba(found)
    results = []
    for u, p in zip(found, probs):
        verdict = c["final_verdict"](float(p), c["rep_check"](u), u)
        results.append({"url": u, "probability": round(float(p), 5),
                        "verdict": verdict["verdict"], "risk_level": verdict["label"],
                        "risk_key": verdict["key"]})
    return jsonify({"results": results, "count": len(results), "emails": c["find_emails"](text)})


@bp.post("/feedback")
def feedback():
    """A correction from the user: {"url": ..., "label": "legitimate" | "phishing"}."""
    if not _trusted_caller():
        return jsonify({"error": "Feedback is accepted only from PhishLens itself or its extension."}), 403
    c = _ctx()
    body = request.get_json(silent=True) or {}
    url, label = (body.get("url") or "").strip(), body.get("label", "legitimate")
    if not url or len(url) > 4000 or label not in ("legitimate", "phishing"):
        return jsonify({"error": "Expected {'url': string, 'label': 'legitimate' | 'phishing'}."}), 400
    p = float(c["detector"].predict_proba([url])[0])
    out = c["feedback"].report(url, label, probability=p, source=str(body.get("source") or "api")[:20])
    out["probability"] = p
    out["verdict"] = c["final_verdict"](p, c["rep_check"](url), url)
    return jsonify(out)


@bp.post("/eml")
def eml_message():
    """A raw message: multipart field 'file', or the .eml bytes as the request body."""
    c = _ctx()
    f = request.files.get("file")
    data = f.read() if f and f.filename else request.get_data()
    if not data:
        return jsonify({"error": "Expected an .eml file (multipart field 'file' or the raw message as the body)."}), 400
    try:
        return jsonify(c["eml_report"](data, "en", "eml-api"))
    except Exception:
        return jsonify({"error": "The body is not a readable e-mail message."}), 400


@bp.post("/qr")
def qr_codes():
    """An image (multipart 'image' or JSON {"image": data URL}) -> the QR codes in it."""
    c = _ctx()
    if not c.get("qr_available") or not c["qr_available"]():
        return jsonify({"error": "QR decoding is not installed (pip install zxing-cpp)."}), 501
    data = c["image_from_request"]()
    if not data:
        return jsonify({"error": "Expected an image: multipart field 'image' or JSON {'image': data URL}."}), 400
    try:
        return jsonify(c["qr_report"](data, "en", "qr-api"))
    except Exception:
        return jsonify({"error": "The image could not be read."}), 400


@bp.get("/trusted")
def trusted_list():
    c = _ctx()
    return jsonify({"trusted": c["feedback"].trusted(), "stats": c["feedback"].stats()})


@bp.delete("/trusted/<path:domain>")
def trusted_remove(domain):
    if not _trusted_caller():
        return jsonify({"error": "Only PhishLens itself or its extension may change the allow-list."}), 403
    return jsonify({"ok": _ctx()["feedback"].remove(domain), "domain": domain})


@bp.get("/openapi.json")
def openapi():
    body = {"type": "object", "properties": {
        "url": {"type": "string"},
        "urls": {"type": "array", "items": {"type": "string"}}}}
    ok = {"description": "Success", "content": {"application/json": {}}}
    return jsonify({
        "openapi": "3.0.3",
        "info": {"title": "PhishLens API", "version": VERSION,
                 "description": "Phishing detection from URL structure (SSA-CSA). "
                                "Runs locally; performs no outbound network access."},
        "servers": [{"url": "http://127.0.0.1:5000/api/v1"}],
        "paths": {
            "/health": {"get": {"summary": "Liveness and model identity", "responses": {"200": ok}}},
            "/scan": {"post": {"summary": "Classify one or many URLs",
                               "requestBody": {"content": {"application/json": {"schema": body}}},
                               "responses": {"200": ok, "400": {"description": "Bad request"},
                                             "413": {"description": "Too many URLs"}}}},
            "/explain": {"post": {"summary": "Classify one URL with the full explanation",
                                  "requestBody": {"content": {"application/json": {"schema": body}}},
                                  "responses": {"200": ok, "400": {"description": "Bad request"}}}},
            "/feedback": {"post": {"summary": "Report a false alarm (label 'legitimate') or a missed phishing URL",
                                   "requestBody": {"content": {"application/json": {"schema": {
                                       "type": "object", "properties": {"url": {"type": "string"},
                                                                        "label": {"type": "string"}}}}}},
                                   "responses": {"200": ok, "403": {"description": "Caller not allowed"}}}},
            "/eml": {"post": {"summary": "Analyse a saved e-mail message (.eml) as a whole",
                              "responses": {"200": ok, "400": {"description": "Not an e-mail message"}}}},
            "/qr": {"post": {"summary": "Decode the QR codes in an image and classify every link they carry",
                             "responses": {"200": ok, "400": {"description": "No readable image"}}}},
            "/trusted": {"get": {"summary": "The user's allow-list", "responses": {"200": ok}}},
            "/extract": {"post": {"summary": "Extract URLs from a text and classify them",
                                  "requestBody": {"content": {"application/json": {"schema": {
                                      "type": "object", "properties": {"text": {"type": "string"}}}}}},
                                  "responses": {"200": ok, "400": {"description": "Bad request"}}}},
        },
    })


def register(app, *, detector, rep_check, final_verdict, build, find_urls, find_emails, use_reputation,
             feedback=None, qr_report=None, image_from_request=None, qr_available=None, eml_report=None):
    """Attach the API to a Flask application, injecting the host's model and helpers."""
    app.extensions.setdefault("phishlens", {}).update({
        "detector": detector, "rep_check": rep_check, "final_verdict": final_verdict,
        "build": build, "find_urls": find_urls, "find_emails": find_emails,
        "use_reputation": use_reputation, "feedback": feedback,
        "qr_report": qr_report, "image_from_request": image_from_request, "qr_available": qr_available,
        "eml_report": eml_report,
    })
    app.register_blueprint(bp)
    return app
