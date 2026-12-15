"""
SurakshaLink — Core Detection Engine
=====================================
2nd-year CSE Community Engagement Project (CEP)

What this file does (in plain words):
    1. Finds every link hidden inside a pasted SMS / WhatsApp message.
    2. Takes ONE link and checks it against 8 simple, explainable rules.
    3. Adds a strong BRAND IMPERSONATION check (Rule 9) — the fix for
       links like kotak.co.dev that look clean to the 8 rules but are
       NOT the bank's real website.
    4. Adds FREE live checks (Rules 10–12, no API key needed):
       RDAP domain age + urlscan.io public reputation + the OpenPhish
       live phishing feed (https://openphish.com/feed.txt — free,
       no key, ~300 live phishing links, cached for 1 hour).
       Two more free services run only with a free API key, if set:
       Google Safe Browsing (GOOGLE_SAFE_BROWSING_API_KEY) and
       URLhaus / abuse.ch (URLHAUS_API_KEY — URLhaus now returns
       "Unauthorized" without a key, verified 30 Nov 2026).
    5. Adds penalty points for every rule that fails (0 = clean, 100 = worst).
    6. Returns a verdict anyone can understand:
           0–25   -> "Safe to Open"
           26–60  -> "Be Careful / Suspicious"
           61–100 -> "Danger: Likely Scam"

Why the 8 rules alone missed kotak.co.dev (found 30 Nov 2026):
    https, normal length, no @, no shortener, .dev is not a risky TLD,
    and urlscan.io had NEVER seen the domain (total: 0 scans) — so no
    reputation list could flag it. What DOES catch it is the question
    "is this the bank's REAL website?": the real Kotak site is
    kotak.com, but kotak.co.dev is owned by co.dev. A bank's name used
    on somebody else's domain is impersonation, whatever the TLD is.

Only the Python standard library is used here:
    urllib.parse  -> split a URL into scheme / host / path (no guessing)
    re            -> find links, IP addresses and look-alike words
    socket, ssl   -> (optional) check whether the site's HTTPS certificate is real
    urllib.request + json -> free RDAP / urlscan.io lookups (no API key)

Viva tip: be able to explain ONE rule in one sentence, e.g.
    "If a link starts with http:// instead of https://, nothing is
     encrypted, so we add 15 points."
"""

import json
import os
import re
import socket
import ssl
import urllib.request
from datetime import datetime, timezone
from urllib.parse import quote, urlparse

# ---------------------------------------------------------------------------
# 1. SMART MESSAGE LINK EXTRACTOR
# ---------------------------------------------------------------------------
# Regex, read left to right:
#   https?://      -> must start with http:// or https://
#   [^\s<>"'\)\]]+ -> then take every character until a space, quote,
#                     closing bracket or end of the message.
#   www. links without http:// are caught by the second pattern below.
URL_REGEX = re.compile(r"https?://[^\s<>\"'\)\]]+", re.IGNORECASE)
WWW_REGEX = re.compile(r"\bwww\.[^\s<>\"'\)\]]+", re.IGNORECASE)

# Trailing punctuation is almost never part of a link in a real SMS:
#   "Visit http://x.com."  -> the final "." is a full stop, not part of the URL.
_TRAILING_JUNK = ".,;:!?)]}'\""


def _clean_url(raw: str) -> str:
    """Strip trailing punctuation / brackets a sender typed after the link."""
    return raw.rstrip(_TRAILING_JUNK)


def extract_urls(text: str) -> list[str]:
    """
    Find ALL links inside a long SMS / WhatsApp message.

    Example:
        "Dear customer, your KYC is pending, visit
         http://sbi.kyc-update.xyz/login urgently"
        -> ["http://sbi.kyc-update.xyz/login"]

    Returns [] when no link is found, so the caller can show
    "No link found in this message" instead of crashing.
    """
    if not text:
        return []
    found: list[str] = []
    for match in URL_REGEX.findall(text):
        url = _clean_url(match)
        if url and url not in found:
            found.append(url)
    # Links typed as www.example.com (no http://) — assume https://.
    for match in WWW_REGEX.findall(text):
        url = _clean_url("https://" + match)
        if url not in found:
            found.append(url)
    return found


def extract_first_url(text: str) -> str | None:
    """Convenience helper: the first link in the message, or None."""
    urls = extract_urls(text or "")
    return urls[0] if urls else None


# ---------------------------------------------------------------------------
# 2. RULE DATA  (the lists a student can extend / explain in the viva)
# ---------------------------------------------------------------------------
# Words scammers reuse in Indian SMS fraud: fake KYC, electricity bill,
# bank login, parcel delivery, prize / reward, wallet recharge...
SCAM_KEYWORDS = [
    "kyc", "electricity", "bill", "pan", "aadhaar", "aadhar",
    "bank", "login", "verify", "verification", "urgent",
    "parcel", "reward", "wallet", "prize", "lottery", "refund",
    "suspended", "blocked", "update-now", "click-here",
]

# Look-alike spellings: a real brand with a digit / extra letter swapped in.
#   paypa1 (1 instead of l), sb1 (1 instead of i), hdfc-kyc, sbi-kyc ...
LOOKALIKE_PATTERNS = [
    r"paypa1", r"paypaI", r"sb1", r"hdfc[-_]?kyc", r"sbi[-_]?kyc",
    r"icici[-_]?kyc", r"axis[-_]?kyc", r"amaz0n", r"faceb00k",
    r"g00gle", r"appl3", r"whatsapp[-_]?support",
]

# Known brand names. If a brand appears in the SUBDOMAIN but the real
# domain (last two parts) is NOT that brand, it is brand spoofing:
#   sbi.kyc-update.verify-user.xyz -> "sbi" is decoration, owner is xyz.
BRAND_NAMES = [
    "sbi", "hdfc", "icici", "axis", "kotak", "pnb", "bob", "paytm",
    "phonepe", "gpay", "amazon", "flipkart", "irctc", "lic", "upi",
    "rbi", "uidai", "aadhaar", "aadhar",
]

# ---------------------------------------------------------------------------
# Rule 9 data: the OFFICIAL website of each brand.
# ---------------------------------------------------------------------------
# If a link uses a brand's name but its real domain is NOT in this list,
# it is impersonation — no matter how clean the link otherwise looks.
#   kotak.co.dev  -> brand "kotak", real domain "co.dev"  -> FAKE
#   kotak.com     -> brand "kotak", real domain "kotak.com" -> REAL
#   onlinesbi.sbi.co.in -> real domain "sbi.co.in" (a subdomain of the
#   official site is fine; only the REAL domain has to match).
# Add a brand here when a new scam targets it; the check needs no API.
OFFICIAL_DOMAINS = {
    "kotak": {"kotak.com"},
    "sbi": {"sbi.co.in", "sbicard.com"},
    "hdfc": {"hdfcbank.com", "hdfc.com"},
    "icici": {"icicibank.com", "icici.com"},
    "axis": {"axisbank.com"},
    "pnb": {"pnb.co.in", "pnbindia.in"},
    "bob": {"bankofbaroda.in"},
    "paytm": {"paytm.com", "paytmmoney.com"},
    "phonepe": {"phonepe.com"},
    "gpay": {"google.com"},
    "amazon": {"amazon.in", "amazon.com"},
    "flipkart": {"flipkart.com"},
    "irctc": {"irctc.co.in"},
    "lic": {"licindia.in"},
    "rbi": {"rbi.org.in"},
    "uidai": {"uidai.gov.in"},
    "aadhaar": {"uidai.gov.in"},
    "aadhar": {"uidai.gov.in"},
    "yesbank": {"yesbank.in"},
    "indusind": {"indusind.com"},
    "idfc": {"idfcfirstbank.com"},
    "canara": {"canarabank.com"},
    "unionbank": {"unionbankofindia.co.in"},
    "federal": {"federalbank.co.in"},
    "whatsapp": {"whatsapp.com"},
    "telegram": {"telegram.org"},
    "instagram": {"instagram.com"},
    "facebook": {"facebook.com"},
    "google": {"google.com", "google.co.in"},
    "apple": {"apple.com"},
    "microsoft": {"microsoft.com"},
    "netflix": {"netflix.com"},
}


def find_brand_impersonation(hostname: str, main_domain: str):
    """
    Return (brand, official_domains) if the hostname uses a known
    brand's name but the real domain is NOT that brand's official one.
    Return None when the link is the official site (or a subdomain of
    it), or when no known brand is used at all.

    Short brands (sbi, bob, lic, rbi — 3 letters) must match a whole
    hostname label, so "bobble.com" is not flagged for BOB. Longer
    brands may appear inside a label ("kotakbank" contains "kotak").
    """
    labels = [p for p in hostname.split(".") if p]
    for brand, official in OFFICIAL_DOMAINS.items():
        # Is this the official site (or one of its subdomains)?
        if main_domain in official or any(
                hostname == o or hostname.endswith("." + o) for o in official):
            continue
        found = False
        for label in labels:
            sublabels = label.replace("_", "-").split("-")
            if len(brand) <= 3:
                if brand in sublabels:
                    found = True
            elif brand in label:
                found = True
        if found:
            return brand, sorted(official)
    return None

# Shorteners hide the real destination — the link itself tells you nothing.
URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "cutt.ly", "is.gd", "shorturl.at",
    "rebrand.ly", "shorte.st", "adf.ly", "goo.gl", "ow.ly", "rb.gy",
    "tiny.cc", "bitly.is",
}

# Cheap extensions that are free / very cheap, so scammers buy them in bulk.
HIGH_RISK_TLDS = {".xyz", ".tk", ".ml", ".ga", ".top", ".click", ".info",
                  ".buzz", ".online", ".site", ".fun", ".live", ".icu"}

# IPv4: 4 groups of 1-3 digits separated by dots.  IPv6: contains "::" or
# at least 3 colon-separated hex groups.  A real bank never uses an IP.
IPV4_REGEX = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")
IPV6_REGEX = re.compile(r"^([0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}$")


# ---------------------------------------------------------------------------
# 3. OPTIONAL LIVE SSL CHECK (kept separate so offline demos still work)
# ---------------------------------------------------------------------------
def check_ssl_certificate(hostname: str, timeout: float = 3.0) -> bool | None:
    """
    Try a real HTTPS handshake with the site and see if its certificate
    is valid.  Returns:
        True  -> certificate is valid
        False -> certificate is invalid / expired / for another site
        None  -> could not reach the site (no internet / DNS fail) —
                 "unknown", NOT "unsafe".  We must not punish a link
                 just because this laptop is offline.
    Kept short (3 s) so a scan never hangs the page.
    """
    try:
        context = ssl.create_default_context()
        with socket.create_connection((hostname, 443), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=hostname):
                return True
    except ssl.SSLCertVerificationError:
        return False
    except Exception:
        return None


# ---------------------------------------------------------------------------
# 3b. FREE LIVE REPUTATION CHECKS — no API key needed for RDAP / urlscan
# ---------------------------------------------------------------------------
# Both helpers return None when the service cannot be reached, so an
# offline laptop never punishes a link for "no live data". They use only
# urllib.request from the standard library — no new dependency.
def _fetch_json(url: str, timeout: float = 3.5):
    """GET a JSON API. Returns the parsed dict, or None on any failure."""
    try:
        req = urllib.request.Request(
            url, headers={"User-Agent": "SurakshaLink-CEP/1.1",
                          "Accept": "application/json"})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8", "ignore"))
    except Exception:
        return None


def check_domain_age(main_domain: str):
    """
    RDAP (https://rdap.org/domain/<main_domain>) — the free, official
    domain-registration lookup. Returns (age_in_days, created_date_str)
    or (None, None) when unknown.
    Note: RDAP only knows the REGISTERED domain (main_domain). A fake
    subdomain such as kotak.co.dev has no RDAP record of its own — that
    absence is itself a signal, handled by the impersonation rule.
    """
    if not main_domain or "." not in main_domain:
        return None, None
    data = _fetch_json(f"https://rdap.org/domain/{quote(main_domain)}")
    if not isinstance(data, dict):
        return None, None
    created = None
    for event in data.get("events") or []:
        if event.get("eventAction") == "registration":
            created = event.get("eventDate")
            break
    if not created:
        return None, None
    try:
        born = datetime.fromisoformat(created.replace("Z", "+00:00"))
        age = (datetime.now(timezone.utc) - born).days
        return max(age, 0), created[:10]
    except Exception:
        return None, None


def check_urlscan(main_domain: str):
    """
    urlscan.io public search (https://urlscan.io/api/v1/search/?q=domain:...)
    — free, no key, no account. Returns (total_scans, malicious_scans)
    or (None, None) when unknown. urlscan only covers domains somebody
    has scanned before: a brand-new scam domain returns 0 scans, which
    is "unknown", NOT "safe" — the UI says so in plain words.
    """
    if not main_domain or "." not in main_domain:
        return None, None
    data = _fetch_json(
        "https://urlscan.io/api/v1/search/?q=" + quote(f"domain:{main_domain}"))
    if not isinstance(data, dict) or "total" not in data:
        return None, None
    total = data.get("total") or 0
    malicious = 0
    for item in data.get("results") or []:
        verdicts = (item.get("verdicts") or {}).get("overall") or {}
        if verdicts.get("malicious"):
            malicious += 1
        tags = [str(t).lower() for t in (item.get("page") or {}).get("tags") or []]
        if any("phish" in t or "malware" in t for t in tags):
            malicious += 1
    return total, malicious


# OpenPhish feed cache: one download per hour, shared by all scans.
_OPENPHISH_CACHE = {"at": 0.0, "urls": set(), "hosts": set()}
_OPENPHISH_TTL_SECONDS = 3600


def _fetch_text(url: str, timeout: float = 5.0):
    """GET a plain-text feed. Returns the text, or None on any failure."""
    try:
        req = urllib.request.Request(
            url, headers={"User-Agent": "SurakshaLink-CEP/1.1"})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.read().decode("utf-8", "ignore")
    except Exception:
        return None


def check_openphish(url: str, hostname: str):
    """
    OpenPhish live phishing feed (https://openphish.com/feed.txt) —
    FREE, no API key, no account. A plain list of phishing URLs that
    are live right now (about 300 when checked 30 Nov 2026, ~16 KB,
    downloads in ~1 s). The list is cached in memory for 1 hour so a
    second scan does not re-download it.
    Returns True if the link/host is on the list, False if the list
    was downloaded and it is NOT on it, None if the feed could not
    be downloaded ("unknown", 0 points).
    """
    import time
    now = time.time()
    if now - _OPENPHISH_CACHE["at"] > _OPENPHISH_TTL_SECONDS:
        text = _fetch_text("https://openphish.com/feed.txt")
        if text is None:
            return None
        urls, hosts = set(), set()
        for line in text.splitlines():
            line = line.strip()
            if not line:
                continue
            urls.add(line.rstrip("/"))
            try:
                host = urlparse(line).hostname
                if host:
                    hosts.add(host.lower())
            except Exception:
                pass
        _OPENPHISH_CACHE.update({"at": now, "urls": urls, "hosts": hosts})
    cache = _OPENPHISH_CACHE
    if not cache["urls"]:  # feed was empty / could not be parsed
        return None
    return url.rstrip("/") in cache["urls"] or hostname.lower() in cache["hosts"]


def check_urlhaus(url: str):
    """
    URLhaus (abuse.ch) — OPTIONAL, needs a FREE API key.
    URLhaus used to work without a key; since 2025 it returns
    {"error": "Unauthorized"} without one (verified 30 Nov 2026).
    Get a free key at https://auth.abuse.ch/ -> create an account ->
    API key, then set URLHAUS_API_KEY. Returns True if URLhaus lists
    the URL as malware/phishing, False if it says "no_results",
    None if no key is set or the service cannot be reached.
    """
    key = os.environ.get("URLHAUS_API_KEY", "").strip()
    if not key:
        return None
    try:
        data = urllib.parse.urlencode({"url": url}).encode()
        req = urllib.request.Request(
            "https://urlhaus-api.abuse.ch/v1/url/", data=data,
            headers={"Auth-Key": key}, method="POST")
        with urllib.request.urlopen(req, timeout=4) as resp:
            result = json.loads(resp.read().decode("utf-8", "ignore"))
        if result.get("query_status") == "no_results":
            return False
        if result.get("query_status") == "ok":
            return True
        return None
    except Exception:
        return None


def check_safe_browsing(url: str):
    """
    Google Safe Browsing v4 — OPTIONAL, needs a free API key.
    Get one at Google Cloud Console -> enable Safe Browsing API ->
    create an API key (free quota: 10,000 requests/day), then set:
        GOOGLE_SAFE_BROWSING_API_KEY=your-key  (see README.md)
    Returns True if Google lists the URL as unsafe, False if it is
    clean, None if no key is set or the service cannot be reached.
    """
    key = os.environ.get("GOOGLE_SAFE_BROWSING_API_KEY", "").strip()
    if not key:
        return None
    try:
        body = json.dumps({
            "client": {"clientId": "surakshalink-cep", "clientVersion": "1.1"},
            "threatInfo": {
                "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE"],
                "platformTypes": ["ANY_PLATFORM"],
                "threatEntryTypes": ["URL"],
                "threatEntries": [{"url": url}],
            },
        }).encode()
        req = urllib.request.Request(
            "https://safebrowsing.googleapis.com/v4/threatMatches:find?key=" + key,
            data=body, headers={"Content-Type": "application/json"},
            method="POST")
        with urllib.request.urlopen(req, timeout=4) as resp:
            data = json.loads(resp.read().decode("utf-8", "ignore"))
        return bool(data.get("matches"))
    except Exception:
        return None


# ---------------------------------------------------------------------------
# 4. RULE-BASED URL INSPECTION  —  analyze_url(url)
# ---------------------------------------------------------------------------
def _verdict(score: int) -> str:
    if score <= 25:
        return "Safe to Open"
    if score <= 60:
        return "Be Careful / Suspicious"
    return "Danger: Likely Scam"


def analyze_url(url: str, live_checks: bool = True) -> dict:
    """
    The heart of SurakshaLink.  Returns exactly the JSON shape in the
    project spec, so the frontend can render it without any re-shaping.
    Set live_checks=False for fast, deterministic unit tests (the
    offline rules + impersonation still run; only RDAP / urlscan /
    Safe Browsing are skipped).

        {
          "extracted_url": str,
          "risk_score": int,            # 0..100
          "verdict": str,               # Safe / Suspicious / Danger
          "parsed_components": {"scheme", "subdomain", "main_domain", "path"},
          "checks": [{"rule_name", "passed", "points_added",
                      "simple_explanation"}]
        }
    """
    url = (url or "").strip()
    if not url:
        raise ValueError("No URL supplied.")
    # A bare "example.com" typed by hand is not a URL yet — assume https.
    if not re.match(r"^https?://", url, re.IGNORECASE):
        url = "https://" + url.lstrip("/")

    parsed = urlparse(url)
    scheme = (parsed.scheme or "https").lower()
    hostname = (parsed.hostname or "").lower()
    path = parsed.path or "/"

    # --- "Who actually owns this link?" ----------------------------------
    # The REAL domain is the LAST TWO parts of the hostname — except for
    # Indian / UK style endings like .co.in, where it is the last THREE:
    #   sbi.kyc-update.verify-user.xyz  -> main_domain = "verify-user.xyz"
    #   www.sbi.co.in                   -> main_domain = "sbi.co.in"
    #   (everything before it is just a subdomain the scammer invented)
    _TWO_PART_SUFFIXES = {"co.in", "gov.in", "ac.in", "org.in", "net.in",
                          "edu.in", "co.uk", "org.uk", "gov.uk", "com.au"}
    parts = [p for p in hostname.split(".") if p]
    _suffix = ".".join(parts[-2:]) if len(parts) >= 2 else ""
    _main_len = 3 if _suffix in _TWO_PART_SUFFIXES and len(parts) >= 3 else 2
    if len(parts) >= _main_len:
        main_domain = ".".join(parts[-_main_len:])
        subdomain = ".".join(parts[:-_main_len]) if len(parts) > _main_len else ""
    elif parts:
        main_domain, subdomain = parts[0], ""
    else:
        main_domain, subdomain = "", ""
    # An IP address has no domain at all — show the whole number as owner.
    if IPV4_REGEX.match(hostname) or IPV6_REGEX.match(hostname):
        main_domain, subdomain = hostname, ""

    checks: list[dict] = []
    score = 0

    def add(rule_name: str, passed: bool, points: int, explanation: str):
        """One rule, one row in the breakdown. Points only count on failure."""
        nonlocal score
        if not passed:
            score += points
        checks.append({
            "rule_name": rule_name,
            "passed": passed,
            "points_added": 0 if passed else points,
            "simple_explanation": explanation,
        })

    # -- Rule 1: HTTPS / SSL -----------------------------------------------
    # http:// sends everything in plain text. https:// encrypts it.
    is_https = scheme == "https"
    add("HTTPS / SSL Security Check", is_https, 15,
        "This link is safe to open — it uses secure https://."
        if is_https else
        "This link uses http://, not secure https://. Anything you type "
        "on it can be seen or changed by others. Never enter passwords here.")
    # Live certificate check (only when reachable; "unknown" is not punished).
    if is_https and hostname and not IPV4_REGEX.match(hostname):
        cert_ok = check_ssl_certificate(hostname)
        if cert_ok is False:
            add("SSL Certificate Is Valid", False, 10,
                "The site's security certificate is invalid or belongs to "
                "a different website. A real bank or government site would "
                "never show this warning.")

    # -- Rule 2: Raw IP address instead of a website name ------------------
    is_ip = bool(IPV4_REGEX.match(hostname) or IPV6_REGEX.match(hostname))
    add("Raw IP Address Check", not is_ip, 40,
        "This link uses a normal website name."
        if not is_ip else
        "This link goes to a bare number (an IP address) instead of a real "
        "website name like sbi.co.in. Real companies do not send links like "
        "this — scammers do, because a number cannot be recognised.")

    # -- Rule 3: Unusually long URL -----------------------------------------
    # On a phone the real ending is hidden off-screen, so people tap blind.
    add("Unusual URL Length", len(url) <= 75, 10,
        f"This link is a normal length ({len(url)} characters)."
        if len(url) <= 75 else
        f"This link is very long ({len(url)} characters). Long links are "
        "used to hide the real destination on a small phone screen.")

    # -- Rule 4: Deceptive symbols ------------------------------------------
    # "@" makes the browser ignore everything before it:
    #   https://sbi.co.in@evil.xyz  actually opens evil.xyz
    has_at = "@" in url
    hyphens = hostname.count("-")
    double_slash_in_path = "//" in path.strip("/")
    deceptive = has_at or hyphens >= 3 or double_slash_in_path
    detail = []
    if has_at:
        detail.append("'@' — the browser ignores everything before it")
    if hyphens >= 3:
        detail.append(f"too many hyphens ({hyphens}) in the website name")
    if double_slash_in_path:
        detail.append("'//' hidden inside the link")
    add("Deceptive Symbols", not deceptive, 15,
        "No tricky symbols were found in this link."
        if not deceptive else
        "This link contains " + ", ".join(detail) + ". These tricks are "
        "used to make a fake link look like a real one.")

    # -- Rule 5: Fake subdomain depth ----------------------------------------
    # Count the subdomain parts, ignoring a harmless leading "www".
    #   www.sbi.co.in                  -> no real subdomain  -> 0 points
    #   sbi.kyc-update.verify-user.xyz -> 2 fake subdomains   -> 20 points
    # The real owner is only main_domain; the rest is decoration.
    sub_parts = [p for p in subdomain.split(".") if p and p != "www"]
    depth_points = 20 if len(sub_parts) >= 2 else 0
    add("Fake Subdomain Depth", depth_points == 0, depth_points,
        "This link has a normal, short website name."
        if depth_points == 0 else
        f"This link has {len(parts)} parts in its name "
        f"({hostname}). The real owner is only the last part — "
        f"'{main_domain}' — everything before it is decoration to "
        "make it look like a known company.")

    # -- Rule 6: Scam keywords + look-alike brand names ----------------------
    lower_url = url.lower()
    # A keyword that IS the official domain name is not a scam signal:
    # "bank" in hdfcbank.com is just the bank's own name.
    found_keywords = [k for k in SCAM_KEYWORDS
                      if k in lower_url and k not in main_domain]
    lookalike = [p for p in LOOKALIKE_PATTERNS
                 if re.search(p, lower_url)]
    # Brand spoofing: a known brand in the subdomain, but the real domain
    # is somebody else entirely (see BRAND_NAMES above).
    brand_spoof = [b for b in BRAND_NAMES
                   if b in subdomain and b not in main_domain]
    if brand_spoof:
        lookalike = lookalike + [f"brand '{b}' used as a subdomain"
                                 for b in brand_spoof]
    keyword_points = 10 if found_keywords else 0
    # A keyword ALONE (e.g. a real electricity board site) is only a nudge;
    # a keyword + a look-alike spelling is a strong scam signal (+10 more).
    lookalike_points = 10 if lookalike else 0
    add("Scam & Brand Spoofing Keywords",
        not found_keywords and not lookalike,
        keyword_points + lookalike_points,
        "No common scam words or fake brand spellings were found."
        if not found_keywords and not lookalike else
        ("This link uses urgent scam words (" + ", ".join(found_keywords) + ")"
         if found_keywords else "This link")
        + (" and a fake spelling of a known brand (" + ", ".join(lookalike) + ")."
           if lookalike else ".")
        + " Real banks and electricity offices do not send links like this.")

    # -- Rule 7: Shortened link masking --------------------------------------
    is_shortened = hostname in URL_SHORTENERS
    add("Shortened Link Masking", not is_shortened, 20,
        "This is a full link — you can see where it really goes."
        if not is_shortened else
        "This is a shortened link (like bit.ly). The real destination is "
        "hidden, so you cannot tell where it goes before you tap it.")

    # -- Rule 8: High-risk TLD -----------------------------------------------
    tld = "." + parts[-1] if parts else ""
    is_risky_tld = tld in HIGH_RISK_TLDS
    add("High-Risk Domain Ending", not is_risky_tld, 15,
        "This link ends in a normal domain ending."
        if not is_risky_tld else
        f"This link ends in '{tld}', a cheap domain ending that is used "
        "very often for scam websites. Real Indian banks and government "
        "sites usually end in .in, .co.in or .gov.in.")

    # -- Rule 9: BRAND IMPERSONATION (official-domain check) -----------------
    # THE fix for kotak.co.dev. The 8 rules above gave it only 10 points
    # (a brand word in the subdomain) because https + .dev look clean.
    # But a bank's name on somebody else's domain is impersonation:
    # the real Kotak site is kotak.com — kotak.co.dev is owned by co.dev.
    # +65 alone pushes the verdict to Danger, because a fake bank site
    # is dangerous even if every other rule passes.
    impersonation = None if is_ip else find_brand_impersonation(hostname, main_domain)
    add("Brand Impersonation — Is This the Real Website?", impersonation is None, 65,
        "This link does not pretend to be a known bank or brand, or it "
        "is that brand's real official website."
        if impersonation is None else
        f"This link uses the name '{impersonation[0].upper()}' but its "
        f"real owner is '{main_domain}', NOT {impersonation[0].upper()}'s "
        f"real website ({', '.join(impersonation[1])}). This is how fake "
        "bank sites work — the name you recognise is decoration, the "
        "real owner is someone else. Do not log in here.")

    # -- Rules 10–11: FREE LIVE CHECKS (best effort, never punish "unknown")
    # These run only when live_checks=True and the service answers.
    # Offline / unlisted / too-new-to-be-listed all mean "we could not
    # check", which adds 0 points — the impersonation and age rules do
    # the work for domains no list has seen yet.
    if live_checks and not is_ip and main_domain:
        age_days, created = check_domain_age(main_domain)
        if age_days is None:
            add("Domain Age (Free RDAP Lookup)", True, 0,
                "We could not look up when this website was registered "
                "(no internet, or the registry did not answer). This adds "
                "no points — it only means we could not check.")
        else:
            age_points = 25 if age_days < 30 else (15 if age_days < 90 else 0)
            add("Domain Age (Free RDAP Lookup)", age_points == 0, age_points,
                f"The domain '{main_domain}' has existed for a long time "
                f"(registered {created})."
                if age_points == 0 else
                f"The domain '{main_domain}' was registered only "
                f"{age_days} days ago ({created}). Real banks are years "
                "old; scam sites are usually created days before the SMS "
                "goes out.")

        total_scans, malicious = check_urlscan(main_domain)
        if total_scans is None:
            add("Public Reputation (urlscan.io, Free)", True, 0,
                "We could not reach the free urlscan.io reputation "
                "service. This adds no points — it only means we could "
                "not check.")
        elif malicious:
            add("Public Reputation (urlscan.io, Free)", False, 40,
                f"Other people have already reported this website: "
                f"urlscan.io found {malicious} malicious scan(s) out of "
                f"{total_scans}. Do not open it.")
        else:
            add("Public Reputation (urlscan.io, Free)", True, 0,
                f"urlscan.io has scanned this website {total_scans} time(s) "
                "and found no malicious report. That helps, but it does "
                "not prove the site is genuine — a new scam may not have "
                "been scanned yet." if total_scans else
                "Nobody has scanned this website on urlscan.io yet. "
                "That does NOT mean it is safe — a brand-new scam site "
                "has no reputation at all, good or bad.")

        # Rule 12: OpenPhish live feed (free, no key — see check_openphish).
        listed = check_openphish(url, hostname)
        if listed is True:
            add("OpenPhish Live Phishing List (Free, No Key)", False, 40,
                "This exact link is on OpenPhish's live list of phishing "
                "links that are active right now. Do not open it.")
        elif listed is False:
            add("OpenPhish Live Phishing List (Free, No Key)", True, 0,
                "This link is NOT on OpenPhish's live phishing list. "
                "That helps, but a brand-new scam may not be listed yet.")
        # listed is None -> feed unreachable: no row, 0 points.

        unsafe = check_safe_browsing(url)
        if unsafe is True:
            add("Google Safe Browsing (Free, Needs API Key)", False, 40,
                "Google Safe Browsing lists this link as a known phishing "
                "or malware site. Do not open it.")
        elif unsafe is False:
            add("Google Safe Browsing (Free, Needs API Key)", True, 0,
                "Google Safe Browsing does not list this link as a known "
                "bad site.")

        urlhaus_bad = check_urlhaus(url)
        if urlhaus_bad is True:
            add("URLhaus / abuse.ch (Free, Needs API Key)", False, 40,
                "URLhaus (abuse.ch) lists this link as a known malware / "
                "phishing URL. Do not open it.")
        elif urlhaus_bad is False:
            add("URLhaus / abuse.ch (Free, Needs API Key)", True, 0,
                "URLhaus (abuse.ch) has no record of this link as a bad URL.")
        # unsafe is None -> no key set / unreachable: say nothing, add 0.
        # (No check row is added, so the list stays honest about what
        #  was actually checked.)

    score = max(0, min(100, score))  # clamp: a score can never exceed 100

    return {
        "extracted_url": url,
        "risk_score": score,
        "verdict": _verdict(score),
        "parsed_components": {
            "scheme": scheme,
            "subdomain": subdomain,
            "main_domain": main_domain,
            "path": path,
        },
        "checks": checks,
    }


if __name__ == "__main__":
    # Quick manual test:  python detector.py
    # (live_checks=False here so the demo is instant and deterministic)
    for demo in [
        "https://www.sbi.co.in",
        "https://kotak.com",
        "https://kotak.co.dev",
        "https://bit.ly/verify-kyc-urgent",
        "Dear customer, your SBI KYC is pending, visit "
        "http://sbi.kyc-update.verify-user.xyz/login?urgent=1",
    ]:
        link = extract_first_url(demo) or demo
        result = analyze_url(link, live_checks=False)
        print(f"\n{link}\n  -> {result['risk_score']}/100  {result['verdict']}")
