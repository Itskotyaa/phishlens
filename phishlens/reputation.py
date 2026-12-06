"""
Optional reputation layer (deployment-time, NOT part of the evaluated ML method).

Pure URL-structure models inherit the composition of their training feeds: phishing
feeds mention big brands and big platforms (Google Docs forms, cloud storage) far more
often than legitimate crawls, so a few well-known legitimate pages can receive high
scores. Production systems therefore combine ML with an allow-list. This layer marks a
URL as *trusted* only if ALL of the following hold:

  * its registered domain is among the most popular domains (Alexa top-50k snapshot,
    plus regional .kz/.uz/.by/.ua/.pl/.ru domains of the top-200k);
  * its exact host has fewer than 3 records in the phishing feeds used for training
    (so docs.google.com, sites.google.com, storage.* etc. are NOT trusted);
  * the suffix is not a shared hosting platform, the domain is not a URL shortener,
    and the URL has no credentials ('@') and no embedded URL (open-redirect pattern).

The ML probability is always reported; the layer can only change the final verdict
from "phishing" to "legitimate (trusted domain)" and it is shown explicitly in the UI.
"""
from __future__ import annotations

import json
import os

from .lexicons import ABUSED_SERVICES, URL_SHORTENERS
from .segmenter import segment


# Well-known domains that post-date the ranking snapshot used here (2017) and would
# otherwise be missing from the allow-list. Kept deliberately short and explicit.
EXTRA_DOMAINS = [
    "t.me", "chatgpt.com", "openai.com", "anthropic.com", "claude.ai", "zoom.us", "teams.microsoft.com",
    "notion.so", "figma.com", "discord.com", "tiktok.com", "kaspi.kz", "halykbank.kz", "homebank.kz",
    "jusan.kz", "egov.kz", "enu.kz", "kazpost.kz", "freedombank.kz", "olx.kz", "krisha.kz", "kolesa.kz",
    "wildberries.ru", "ozon.ru", "gosuslugi.ru", "tbank.ru", "allegro.pl", "inpost.pl", "mbank.pl",
]


class ReputationLayer:
    def __init__(self, domains: set[str], blocked_hosts: set[str]):
        self.domains, self.blocked_hosts = domains, blocked_hosts

    REGIONAL = (".kz", ".uz", ".by", ".ua", ".pl", ".ru")

    @classmethod
    def build(cls, top_domains: list[str], phishing_urls, top_n: int = 50_000, kz_n: int = 200_000,
              min_records: int = 3):
        doms = (set(top_domains[:top_n]) | {d for d in top_domains[:kz_n] if d.endswith(cls.REGIONAL)}
                | set(EXTRA_DOMAINS))
        clean = set()
        for d in doms:
            s = segment("http://" + d)
            if s.registered_domain and not s.suffix_private and s.registered_label not in ABUSED_SERVICES \
                    and s.registered_domain not in URL_SHORTENERS:
                clean.add(s.registered_domain)
        counts: dict[str, int] = {}
        for u in phishing_urls:
            s = segment(u)
            if s.registered_domain in clean:
                h = s.host[4:] if s.host.startswith("www.") else s.host
                counts[h] = counts.get(h, 0) + 1
        blocked = {h for h, c in counts.items() if c >= min_records}
        return cls(clean, blocked)

    def check(self, url: str, features: dict | None = None) -> dict:
        s = segment(url)
        host = s.host[4:] if s.host.startswith("www.") else s.host
        if s.is_ip or s.registered_domain not in self.domains:
            return {"trusted": False, "reason": "domain not in the reputation list"}
        if host in self.blocked_hosts:
            return {"trusted": False, "reason": f"host {host} has phishing records (user-content platform)"}
        if s.credentials:
            return {"trusted": False, "reason": "credentials in URL"}
        q = (s.path + "?" + s.query).lower()
        if "http:" in q or "https:" in q or "http%3a" in q or "https%3a" in q or "www." in q:
            return {"trusted": False, "reason": "embedded URL (possible open redirect)"}
        return {"trusted": True, "reason": f"{s.registered_domain} is a well-established domain"}

    def save(self, path: str):
        with open(path, "w") as fh:
            json.dump({"domains": sorted(self.domains), "blocked_hosts": sorted(self.blocked_hosts)}, fh)

    @classmethod
    def load(cls, path: str) -> "ReputationLayer | None":
        if not os.path.exists(path):
            return None
        with open(path) as fh:
            d = json.load(fh)
        domains = set(d["domains"])
        blocked = set(d["blocked_hosts"])
        # a refreshed popularity ranking (scripts/update_reputation.py), merged when present
        ranked = os.path.join(os.path.dirname(path), "reputation_ranked.json")
        if os.path.exists(ranked):
            with open(ranked) as fh:
                r = json.load(fh)
            domains |= set(r["domains"])
            blocked |= set(r["blocked_hosts"])
        # a hand-maintained supplement for services newer than the ranking snapshot
        extra = os.path.join(os.path.dirname(path), "reputation_extra.txt")
        if os.path.exists(extra):
            with open(extra, encoding="utf-8") as fh:
                for line in fh:
                    line = line.split("#", 1)[0].strip().lower()
                    if not line:
                        continue
                    s = segment("http://" + line)
                    if s.registered_domain and not s.suffix_private and s.registered_domain not in URL_SHORTENERS:
                        domains.add(s.registered_domain)
        return cls(domains, blocked)
