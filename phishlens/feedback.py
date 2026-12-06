"""
User feedback: "this is not phishing" (and the opposite report).

A URL-only detector inherits the blind spots of its training data; the clearest example is
a legitimate service that appeared after the data were collected. The person using the
system is the best judge of the sites they rely on, so the deployment lets them correct a
false alarm in one action:

  * "not phishing" adds the registered domain of the URL (as given by the Public Suffix
    List, so a shared platform such as github.io is trusted per site, not as a whole) to a
    personal allow-list. From then on the verdict for that domain is "Trusted by you"; the
    ML probability is still computed and shown, exactly as for the reputation layer;
  * "phishing" records a missed attack and removes the domain from the allow-list;
  * every report is kept in a log with the model's probability at that moment, which is
    the labelled material for the next retraining (see the thesis, §3.19).

Safety rules: URL shorteners and bare IP addresses cannot be trusted (one entry would
whitelist every destination behind them), and the usual guards of the reputation layer
still apply to trusted domains (no credentials in the URL, no embedded redirect target).
The store is a table in the local history database; nothing leaves the computer.
"""
from __future__ import annotations

import os
import sqlite3
from datetime import datetime

from .lexicons import URL_SHORTENERS
from .segmenter import segment


class FeedbackStore:
    def __init__(self, path: str):
        self.path = path
        self._cache: dict[str, str] | None = None
        os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        with self._con() as con:
            con.execute("""CREATE TABLE IF NOT EXISTS user_trust(
                domain TEXT PRIMARY KEY, ts TEXT, example_url TEXT, source TEXT)""")
            con.execute("""CREATE TABLE IF NOT EXISTS feedback(
                id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT, url TEXT, domain TEXT, label TEXT,
                probability REAL, source TEXT)""")

    def _con(self):
        return sqlite3.connect(self.path)

    # ------------------------------------------------------------------ lookup
    @staticmethod
    def domain_of(url: str) -> tuple[str | None, str | None]:
        """(domain, reason it cannot be trusted)."""
        s = segment(url if "://" in url else "http://" + url)
        if not s.host:
            return None, "no host in the URL"
        if s.is_ip:
            return None, "an IP address cannot be trusted as a site"
        if not s.registered_domain:
            return None, "the host is a public suffix"
        if s.registered_domain in URL_SHORTENERS:
            return None, "a URL shortener cannot be trusted: it can lead anywhere"
        return s.registered_domain, None

    def _trusted(self) -> dict[str, str]:
        if self._cache is None:
            with self._con() as con:
                self._cache = dict(con.execute("SELECT domain, ts FROM user_trust").fetchall())
        return self._cache

    def check(self, url: str) -> dict | None:
        """A reputation-style answer for a URL whose domain the user trusts, otherwise None."""
        table = self._trusted()
        if not table:
            return None
        s = segment(url if "://" in url else "http://" + url)
        d = s.registered_domain
        if not d or d not in table:
            return None
        if s.credentials:
            return {"trusted": False, "user": True, "domain": d, "reason": "credentials in URL"}
        q = (s.path + "?" + s.query).lower()
        if "http:" in q or "https:" in q or "http%3a" in q or "https%3a" in q:
            return {"trusted": False, "user": True, "domain": d, "reason": "embedded URL (possible open redirect)"}
        return {"trusted": True, "user": True, "domain": d, "since": table[d],
                "reason": f"{d} was marked as not phishing by the user"}

    # ------------------------------------------------------------------ changes
    def report(self, url: str, label: str, probability: float | None = None, source: str = "web") -> dict:
        if label not in ("legitimate", "phishing"):
            raise ValueError("label must be 'legitimate' or 'phishing'")
        domain, why_not = self.domain_of(url)
        now = datetime.now().isoformat(timespec="seconds")
        with self._con() as con:
            con.execute("INSERT INTO feedback(ts,url,domain,label,probability,source) VALUES(?,?,?,?,?,?)",
                        (now, url, domain, label, probability, source))
            if domain and label == "legitimate":
                con.execute("INSERT OR REPLACE INTO user_trust(domain,ts,example_url,source) VALUES(?,?,?,?)",
                            (domain, now, url, source))
            if domain and label == "phishing":
                con.execute("DELETE FROM user_trust WHERE domain=?", (domain,))
        self._cache = None
        trusted = bool(domain) and label == "legitimate"
        return {"ok": True, "label": label, "domain": domain, "trusted": trusted,
                "note": why_not if label == "legitimate" and not domain else None}

    def remove(self, domain: str) -> bool:
        with self._con() as con:
            n = con.execute("DELETE FROM user_trust WHERE domain=?", (domain.lower().strip(),)).rowcount
        self._cache = None
        return n > 0

    def trusted(self) -> list[dict]:
        with self._con() as con:
            rows = con.execute("SELECT domain, ts, example_url, source FROM user_trust ORDER BY ts DESC").fetchall()
        return [{"domain": d, "since": ts, "example_url": u, "source": s} for d, ts, u, s in rows]

    def log(self, limit: int = 200) -> list[dict]:
        with self._con() as con:
            rows = con.execute("SELECT ts,url,domain,label,probability,source FROM feedback ORDER BY id DESC LIMIT ?",
                               (limit,)).fetchall()
        return [{"ts": t, "url": u, "domain": d, "label": lab, "probability": p, "source": s}
                for t, u, d, lab, p, s in rows]

    def stats(self) -> dict:
        with self._con() as con:
            n_leg, n_ph = con.execute("SELECT SUM(label='legitimate'), SUM(label='phishing') FROM feedback").fetchone()
            n_tr = con.execute("SELECT COUNT(*) FROM user_trust").fetchone()[0]
        return {"reports_not_phishing": n_leg or 0, "reports_phishing": n_ph or 0, "trusted_domains": n_tr}
