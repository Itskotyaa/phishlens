"""
Counterfactual Structural Augmentation (CSA).

Public phishing corpora contain *shortcut* regularities that have nothing to do
with phishing: e.g. in PhiUSIIL (2024) every legitimate URL is an HTTPS home page
with a ``www.`` prefix and no path, whereas phishing URLs frequently have paths
and plain HTTP. A classifier trained on such data learns "has a path => phishing"
and fails on real legitimate traffic such as ``https://github.com/login`` or
``https://en.wikipedia.org/wiki/Almaty``.

CSA removes these spurious correlations: every training URL is replaced by two
label-preserving counterfactual draws in which only the non-causal structural
attributes are re-sampled, independently of the label and of each other:

  * scheme      : http / https at random   (TLS certificates are free - phishing sites use HTTPS too)
  * www-prefix  : present / absent at random
  * path        : a bare host (home page) receives, with probability 0.5, a realistic
                  generic path (including authentication paths such as ``/login`` -
                  legitimate sites have login pages as well)

The causal content (registered domain, brand placement, subdomain structure,
randomness of tokens, deceptive vocabulary on foreign domains) is never changed.
"""
from __future__ import annotations

import random

from .segmenter import segment

_WORDS = (
    "about news blog products services contact help support company careers team events shop store "
    "catalog category article articles story stories review reviews search results docs documentation "
    "guide guides tutorial faq pricing features download downloads resources library media press gallery "
    "photos video videos music sports weather travel health science technology business finance economy "
    "education research university students courses admissions library jobs home garden recipes food "
    "books movies games forum community members profile user users en ru kz pl de fr es it pt nl "
    "privacy terms policy cookies sitemap archive tags topics collections new sale deals offers cart "
    "checkout orders wishlist brands men women kids accessories electronics computers phones laptops "
    "cameras furniture kitchen beauty fashion shoes clothing jewelry toys automotive tools industrial "
    "wiki portal page pages section index main info public static assets images img css js api v1 v2 "
    "2019 2020 2021 2022 2023 2024 2025 january march may july september november annual report reports "
    "project projects open source software hardware network security cloud data analytics platform "
    "partners investors sustainability history mission locations stores contact-us about-us our-team "
    "how-it-works getting-started release-notes changelog status developers integration integrations"
).split()
_AUTH_PATHS = [
    "/login", "/signin", "/account", "/account/login", "/users/sign_in", "/user/login", "/my-account",
    "/auth/login", "/customer/account/login", "/profile/settings", "/account/security",
    "/password/reset", "/login?next=%2Fdashboard", "/secure/login", "/support/contact",
]
_EXTS = ["", "", "", "", ".html", ".htm", ".php", ".aspx", "/"]


def _slug(rng: random.Random, k: int) -> str:
    return "-".join(rng.choice(_WORDS) for _ in range(k))


def random_legit_path(rng: random.Random) -> str:
    r = rng.random()
    if r < 0.12:
        return rng.choice(_AUTH_PATHS)
    if r < 0.30:
        return "/" + rng.choice(_WORDS) + rng.choice(["", "/"])
    if r < 0.50:
        return f"/{rng.choice(_WORDS)}/{_slug(rng, rng.randint(2, 6))}{rng.choice(_EXTS)}"
    if r < 0.62:
        return f"/{rng.randint(2012, 2026)}/{rng.randint(1, 12):02d}/{_slug(rng, rng.randint(3, 8))}/"
    if r < 0.74:
        return f"/{rng.choice(_WORDS)}/{rng.choice(_WORDS)}/{rng.randint(1, 999999)}"
    if r < 0.84:
        return f"/{rng.choice(_WORDS)}?{rng.choice(['id', 'page', 'q', 'lang', 'ref', 'cat', 'sort'])}={rng.choice(_WORDS + [str(rng.randint(1, 9999))])}"
    if r < 0.92:
        return f"/{rng.choice(['en', 'ru', 'kk', 'pl', 'de'])}/{rng.choice(_WORDS)}/{_slug(rng, rng.randint(1, 4))}"
    return f"/index.php?option=com_content&view=article&id={rng.randint(1, 9999)}&Itemid={rng.randint(1, 500)}"


def _rebuild(s, scheme, host, path, query, frag) -> str:
    out = f"{scheme}://"
    if s.credentials:
        out += s.credentials + "@"
    out += host + (":" + s.port if s.port else "") + (path if (path != "/" or query) else "")
    if query:
        out += "?" + query
    if frag:
        out += "#" + frag
    return out


def _bare_host(s) -> str:
    return s.host[4:] if s.host.startswith("www.") else s.host


# Held-out vocabulary and templates used ONLY for the robustness test (CFR), so that a model
# cannot pass the test by memorising the path templates it saw during augmentation.
_EVAL_WORDS = (
    "hotel booking rooms weather forecast clinic doctors portfolio gallery-2 menu restaurant recipes "
    "football hockey tennis olympics concert tickets festival museum exhibition library-catalog "
    "internship vacancies apply faculty department bachelor master phd conference proceedings "
    "catalogue item listing product-card compare reviews ratings delivery warranty returns stores-map "
    "branches branch atm rates currency calculator mortgage deposits insurance pension taxes "
    "timetable schedule routes airport flights trains buses parking map directions city region "
    "almaty astana shymkent karaganda aktobe warsaw krakow gdansk wroclaw lodz"
).split()
_EVAL_AUTH = ["/member/login.jsp", "/signin?lang=en", "/cabinet", "/lk/auth", "/sso/login", "/client/logon",
              "/my/profile", "/secure/account/overview", "/web/login?redirect=home"]


def heldout_path(rng: random.Random) -> str:
    r = rng.random()
    w = lambda: rng.choice(_EVAL_WORDS)  # noqa: E731
    if r < 0.12:
        return rng.choice(_EVAL_AUTH)
    if r < 0.30:
        return f"/{w()}/{w()}-{w()}_{rng.randint(10, 9999)}.html"
    if r < 0.45:
        return f"/category/{w()}/page/{rng.randint(2, 40)}/"
    if r < 0.58:
        return f"/?p={rng.randint(100, 99999)}"
    if r < 0.70:
        return f"/node/{rng.randint(1, 99999)}"
    if r < 0.82:
        return f"/{w()}/{w()}/"
    if r < 0.92:
        return f"/{rng.choice(['kk', 'ru', 'en', 'pl'])}/{w()}?{rng.choice(['city', 'date', 'sort'])}={w()}"
    return f"/{w()}.php?id={rng.randint(1, 5000)}"


def counterfactual(url: str, label: int, rng: random.Random, add_path_p: float = 1.0, mode: str = "all") -> str:
    """Deterministic counterfactual twin (used for the CFR robustness test).

    mode = "scheme" : http <-> https only
           "www"    : toggle the www-prefix only (hosts without other subdomains)
           "path"   : add a generic path from a HELD-OUT vocabulary (never used in training) to a bare host
           "all"    : all three interventions together
    """
    s = segment(url)
    if not s.host:
        return url
    scheme = s.scheme or "http"
    if mode in ("scheme", "all"):
        scheme = "http" if s.scheme == "https" else "https"
    host = s.host
    if mode in ("www", "all"):
        if host.startswith("www."):
            host = host[4:]
        elif not s.subdomain and not s.is_ip:
            host = "www." + host
    path, query = s.path, s.query
    if mode in ("path", "all") and (path in ("", "/")) and not query and rng.random() < add_path_p:
        p = heldout_path(rng)
        path, query = p.split("?", 1) if "?" in p else (p, "")
    return _rebuild(s, scheme, host, path, query, s.fragment)


def randomize(url: str, rng: random.Random, path_p: float = 0.5) -> str:
    """Counterfactual randomisation of the non-causal attributes (used for training).

    Each attribute is re-drawn *independently of the label and of each other*:
      scheme ~ U{http, https};  www ~ U{yes, no} (hosts without other subdomains);
      bare host -> generic path with probability `path_p`.
    """
    s = segment(url)
    if not s.host:
        return url
    scheme = rng.choice(("http", "https"))
    host = s.host
    if not s.is_ip and (not s.subdomain or s.subdomain == "www"):
        host = ("www." if rng.random() < 0.5 else "") + _bare_host(s)
    path, query = s.path, s.query
    if (path in ("", "/")) and not query and rng.random() < path_p:
        p = random_legit_path(rng)
        path, query = p.split("?", 1) if "?" in p else (p, "")
    return _rebuild(s, scheme, host, path, query, s.fragment)


def augment(urls: list[str], labels: list[int], copies: int = 2, seed: int = 42, ratio: float | None = None):
    """Counterfactual Structural Augmentation.

    Every training URL is represented by `copies` independent counterfactual draws
    (see `randomize`). In the augmented set the scheme, the www-prefix and the
    presence of a path on a bare host are statistically independent of the label.
    """
    rng = random.Random(seed)
    out_u, out_y = [], []
    for u, y in zip(urls, labels):
        for _ in range(copies):
            out_u.append(randomize(u, rng))
            out_y.append(y)
    return out_u, out_y


def ensure_scheme(url: str, rng: random.Random | None = None) -> str:
    """Scheme-less URLs (e.g. ``amazon.com/dp/123``) receive a scheme.

    During training the scheme is chosen at random (so it carries no label
    information); at inference time ``http://`` is used, like a browser does.
    """
    u = url.strip()
    if "://" in u[:12]:
        return u
    if rng is None:
        return "http://" + u
    return rng.choice(["http://", "https://"]) + u
