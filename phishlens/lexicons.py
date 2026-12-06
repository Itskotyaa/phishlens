"""
Domain-knowledge lexicons used by the structural feature extractor.

BRANDS maps a brand token (what an attacker writes into a URL) to the set of
registered labels the brand legitimately owns. The list covers brands that are
most frequently impersonated according to public phishing-trend reports
(global finance, e-mail/cloud, e-commerce, logistics, crypto, social media) and
adds regional brands relevant for Kazakhstan, Russia/CIS and Poland.
"""

BRANDS: dict[str, set[str]] = {
    # --- tech / cloud / e-mail ---
    "microsoft": {"microsoft", "live", "office", "office365", "outlook", "microsoftonline", "sharepoint", "onedrive", "msn", "bing", "azure", "windows", "skype", "xbox", "hotmail"},
    "office365": {"office365", "office", "microsoft"},
    "outlook": {"outlook", "live", "microsoft", "office"},
    "onedrive": {"onedrive", "live", "microsoft"},
    "sharepoint": {"sharepoint", "microsoft"},
    "hotmail": {"hotmail", "live", "microsoft"},
    "apple": {"apple", "icloud", "me", "itunes"},
    "icloud": {"icloud", "apple"},
    "itunes": {"itunes", "apple"},
    "google": {"google", "googleusercontent", "gmail", "youtube", "gstatic", "googleapis", "blogger", "googledrive"},
    "gmail": {"gmail", "google"},
    "yahoo": {"yahoo"},
    "aol": {"aol"},
    "adobe": {"adobe"},
    "dropbox": {"dropbox", "dropboxusercontent"},
    "docusign": {"docusign"},
    "zoom": {"zoom"},
    "webmail": set(),
    "roundcube": set(),
    "zimbra": {"zimbra"},
    "godaddy": {"godaddy"},
    "yandex": {"yandex"},
    "mailru": {"mail"},
    "icq": {"icq"},
    # --- social ---
    "facebook": {"facebook", "fb", "fbcdn", "meta"},
    "instagram": {"instagram"},
    "whatsapp": {"whatsapp"},
    "messenger": {"messenger", "facebook"},
    "twitter": {"twitter", "x", "t"},
    "linkedin": {"linkedin"},
    "tiktok": {"tiktok"},
    "telegram": {"telegram", "t"},
    "discord": {"discord", "discordapp"},
    "snapchat": {"snapchat"},
    "vkontakte": {"vk", "vkontakte"},
    "odnoklassniki": {"ok", "odnoklassniki"},
    # --- commerce / payments ---
    "paypal": {"paypal", "paypalobjects"},
    "amazon": {"amazon", "amazonaws", "media-amazon", "ssl-images-amazon", "primevideo"},
    "ebay": {"ebay", "ebaystatic"},
    "alibaba": {"alibaba", "aliexpress"},
    "aliexpress": {"aliexpress", "alibaba"},
    "netflix": {"netflix"},
    "spotify": {"spotify"},
    "steam": {"steampowered", "steamcommunity", "steamstatic"},
    "steamcommunity": {"steamcommunity"},
    "roblox": {"roblox"},
    "stripe": {"stripe"},
    "visa": {"visa"},
    "mastercard": {"mastercard"},
    "americanexpress": {"americanexpress", "amex"},
    "amex": {"amex", "americanexpress"},
    "walmart": {"walmart"},
    "booking": {"booking"},
    "airbnb": {"airbnb"},
    "allegro": {"allegro"},
    "olx": {"olx"},
    "avito": {"avito"},
    "wildberries": {"wildberries", "wb"},
    "ozon": {"ozon"},
    # --- logistics ---
    "dhl": {"dhl"},
    "fedex": {"fedex"},
    "ups": {"ups"},
    "usps": {"usps"},
    "royalmail": {"royalmail"},
    "inpost": {"inpost", "inpost-group"},
    "kazpost": {"kazpost", "post"},
    "cdek": {"cdek"},
    # --- banks (global) ---
    "chase": {"chase", "jpmorgan"},
    "wellsfargo": {"wellsfargo", "wf"},
    "bankofamerica": {"bankofamerica", "bofa"},
    "citibank": {"citibank", "citi"},
    "hsbc": {"hsbc"},
    "barclays": {"barclays"},
    "santander": {"santander"},
    "natwest": {"natwest"},
    "lloyds": {"lloydsbank", "lloyds"},
    "ing": {"ing"},
    "revolut": {"revolut"},
    "wise": {"wise", "transferwise"},
    "usaa": {"usaa"},
    "capitalone": {"capitalone"},
    "americafirst": {"americafirst"},
    "desjardins": {"desjardins"},
    "interac": {"interac"},
    "credit-agricole": {"credit-agricole"},
    "bnp": {"bnpparibas"},
    "postbank": {"postbank"},
    "sparkasse": {"sparkasse"},
    "commerzbank": {"commerzbank"},
    "deutschebank": {"deutsche-bank", "db"},
    "pko": {"pkobp", "pko"},
    "mbank": {"mbank"},
    "pekao": {"pekao"},
    # --- banks & services (Kazakhstan / CIS) ---
    "kaspi": {"kaspi"},
    "halyk": {"halykbank", "halyk", "homebank"},
    "homebank": {"homebank", "halykbank"},
    "jusan": {"jusan"},
    "forte": {"forte", "fortebank"},
    "egov": {"egov"},
    "sberbank": {"sberbank", "sber"},
    "tinkoff": {"tinkoff", "tbank"},
    "gosuslugi": {"gosuslugi"},
    "alfabank": {"alfabank"},
    "vtb": {"vtb"},
    # --- crypto ---
    "coinbase": {"coinbase"},
    "binance": {"binance"},
    "metamask": {"metamask"},
    "blockchain": {"blockchain"},
    "trustwallet": {"trustwallet"},
    "kraken": {"kraken"},
    "ledger": {"ledger"},
    "opensea": {"opensea"},
    "uniswap": {"uniswap"},
    "phantom": {"phantom"},
    "bitfinex": {"bitfinex"},
    "kucoin": {"kucoin"},
    "bybit": {"bybit"},
    "okx": {"okx"},
    "exodus": {"exodus"},
    # --- government / tax ---
    "irs": {"irs"},
    "hmrc": {"hmrc", "gov"},
    "ameli": {"ameli"},
    "govuk": {"gov"},
}

# Very short brand tokens are only matched as whole tokens, never as substrings,
# to avoid "ups" matching "groups" or "ing" matching "shopping".
SHORT_BRAND_MIN = 5

# Words typical of credential-harvesting and payment-fraud lures.
DECEPTIVE_KEYWORDS = [
    "login", "log-in", "logon", "signin", "sign-in", "signon", "verify", "verification",
    "validate", "confirm", "account", "accounts", "update", "secure", "security", "unlock",
    "locked", "suspend", "suspended", "restore", "recover", "recovery", "authenticate",
    "auth", "password", "passwd", "credential", "wallet", "billing", "invoice", "payment",
    "refund", "support", "helpdesk", "service", "webscr", "cmd=", "ebayisapi", "banking",
    "bank", "client", "customer", "id-check", "session", "token", "claim", "reward", "bonus",
    "gift", "prize", "free", "airdrop", "connect-wallet", "seed", "unusual", "activity",
    "alert", "notice", "limited", "expire", "expired", "reactivate", "access", "portal",
    "mfa", "2fa", "otp", "sms", "delivery", "parcel", "tracking", "package", "customs",
]

# Services frequently abused to host or redirect phishing that are NOT in the
# PSL private section (so they are not caught by the `suffix_private` flag).
ABUSED_SERVICES = {
    "000webhostapp", "weebly", "wixsite", "wix", "godaddysites", "blogspot", "wordpress",
    "sites", "webflow", "glitch", "repl", "replit", "netlify", "vercel", "pages",
    "workers", "r2", "ipfs", "infura-ipfs", "cloudflare-ipfs", "dweb", "fleek", "firebaseapp",
    "web", "appspot", "herokuapp", "ngrok", "ngrok-free", "trycloudflare", "duckdns",
    "no-ip", "ddns", "hopto", "zapto", "servehttp", "myftp", "square", "jimdo", "yolasite",
    "strikingly", "carrd", "notion", "typeform", "jotform", "forms", "surveymonkey",
    "sharepoint", "onedrive", "dropbox", "docs", "storage", "s3", "azurewebsites",
    "windows", "web.core", "backblazeb2", "linktr", "mailchimp", "sendgrid", "ghost",
    "tilda", "ukit", "mystrikingly", "site123", "webnode", "bitrix24", "framer",
}

URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "goo.gl", "ow.ly", "t.co", "is.gd", "buff.ly", "adf.ly",
    "bit.do", "cutt.ly", "rebrand.ly", "shorturl.at", "tiny.cc", "rb.gy", "s.id",
    "t.ly", "v.gd", "qr.ae", "lnkd.in", "x.co", "short.io", "bl.ink", "clck.ru",
    "u.to", "tiny.one", "shorte.st", "urlz.fr", "surl.li", "linktr.ee", "qrco.de",
}

# Homoglyph / leetspeak normalisation used before fuzzy brand matching.
HOMOGLYPHS = {
    "0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "8": "b", "9": "g",
    "$": "s", "@": "a", "!": "i", "|": "l",
}
MULTI_HOMOGLYPHS = [("rn", "m"), ("vv", "w"), ("cl", "d"), ("ii", "u")]

SUSPICIOUS_EXTENSIONS = {"php", "asp", "aspx", "jsp", "cgi", "pl", "exe", "scr", "zip", "rar", "js", "apk", "bin", "sh", "dll"}
BENIGN_EXTENSIONS = {"html", "htm", "shtml", "pdf", "jpg", "jpeg", "png", "gif", "css", "xml", "txt", "mp3", "mp4"}
