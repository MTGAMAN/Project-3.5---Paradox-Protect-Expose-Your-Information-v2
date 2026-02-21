"""
PARADOX - Digital Privacy & OSINT Tool
Backend Server (Flask) — v2.0

Run with: python app.py
Then open: http://localhost:5000
"""

from flask import Flask, request, jsonify, send_from_directory
import requests, time, os, re, json, socket
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime

try:
    import phonenumbers
    from phonenumbers import geocoder, carrier
    from phonenumbers import timezone as pn_timezone
    PHONENUMBERS_AVAILABLE = True
except ImportError:
    PHONENUMBERS_AVAILABLE = False

try:
    import whois
    WHOIS_AVAILABLE = True
except ImportError:
    WHOIS_AVAILABLE = False

app = Flask(__name__, static_folder=".")

# ─────────────────────────────────────────────
# CONFIGURATION
# ─────────────────────────────────────────────
HIBP_API_KEY   = os.environ.get("HIBP_API_KEY", "")
GOOGLE_API_KEY = os.environ.get("GOOGLE_API_KEY", "")
GOOGLE_CX      = os.environ.get("GOOGLE_CX", "")

# ─────────────────────────────────────────────
# PLATFORM DATABASE
# ─────────────────────────────────────────────
PLATFORMS = [
    ("GitHub",       "https://github.com/{}"),
    ("Reddit",       "https://www.reddit.com/user/{}"),
    ("Twitter/X",    "https://twitter.com/{}"),
    ("Instagram",    "https://www.instagram.com/{}"),
    ("TikTok",       "https://www.tiktok.com/@{}"),
    ("YouTube",      "https://www.youtube.com/@{}"),
    ("Pinterest",    "https://www.pinterest.com/{}"),
    ("Twitch",       "https://www.twitch.tv/{}"),
    ("Steam",        "https://steamcommunity.com/id/{}"),
    ("Spotify",      "https://open.spotify.com/user/{}"),
    ("Snapchat",     "https://www.snapchat.com/add/{}"),
    ("LinkedIn",     "https://www.linkedin.com/in/{}"),
    ("Tumblr",       "https://{}.tumblr.com"),
    ("Medium",       "https://medium.com/@{}"),
    ("Dev.to",       "https://dev.to/{}"),
    ("Keybase",      "https://keybase.io/{}"),
    ("GitLab",       "https://gitlab.com/{}"),
    ("Pastebin",     "https://pastebin.com/u/{}"),
    ("Replit",       "https://replit.com/@{}"),
    ("HackerNews",   "https://news.ycombinator.com/user?id={}"),
    ("ProductHunt",  "https://www.producthunt.com/@{}"),
    ("SoundCloud",   "https://soundcloud.com/{}"),
    ("Behance",      "https://www.behance.net/{}"),
    ("Dribbble",     "https://dribbble.com/{}"),
    ("Fiverr",       "https://www.fiverr.com/{}"),
    ("Kaggle",       "https://www.kaggle.com/{}"),
    ("HackerRank",   "https://www.hackerrank.com/{}"),
    ("LeetCode",     "https://leetcode.com/{}"),
    ("Gravatar",     "https://en.gravatar.com/{}"),
]

# ─────────────────────────────────────────────
# DATA BROKER DATABASE
# ─────────────────────────────────────────────
DATA_BROKERS = [
    {"name": "Spokeo",            "category": "People Search",   "url": "https://www.spokeo.com/optout"},
    {"name": "WhitePages",        "category": "People Search",   "url": "https://www.whitepages.com/suppression_requests/"},
    {"name": "BeenVerified",      "category": "Background Check","url": "https://www.beenverified.com/opt-out/"},
    {"name": "Intelius",          "category": "People Search",   "url": "https://intelius.com/opt-out"},
    {"name": "PeopleFinder",      "category": "People Search",   "url": "https://www.peoplefinder.com/opt-out.php"},
    {"name": "TruthFinder",       "category": "Background Check","url": "https://www.truthfinder.com/opt-out/"},
    {"name": "Instant Checkmate", "category": "Background Check","url": "https://www.instantcheckmate.com/opt-out/"},
    {"name": "Pipl",              "category": "Identity Data",   "url": "https://pipl.com/personal-information-removal-request"},
    {"name": "ZabaSearch",        "category": "People Search",   "url": "https://www.zabasearch.com/block_records/"},
    {"name": "Radaris",           "category": "People Search",   "url": "https://radaris.com/page/how-to-remove"},
    {"name": "Acxiom",            "category": "Data Broker",     "url": "https://isapps.acxiom.com/optout/optout.aspx"},
    {"name": "LexisNexis",        "category": "Data Broker",     "url": "https://optout.lexisnexis.com/"},
    {"name": "FastPeopleSearch",  "category": "People Search",   "url": "https://www.fastpeoplesearch.com/removal"},
    {"name": "FamilyTreeNow",     "category": "People Search",   "url": "https://www.familytreenow.com/optout"},
    {"name": "ClustrMaps",        "category": "People Search",   "url": "https://clustrmaps.com/bl/opt-out"},
]

# ─────────────────────────────────────────────
# INPUT DETECTION
# ─────────────────────────────────────────────
def is_email(t):
    return bool(re.match(r'^[^@\s]+@[^@\s]+\.[^@\s]+$', t))

def is_ip(t):
    m = re.match(r'^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$', t)
    return bool(m) and all(0 <= int(x) <= 255 for x in t.split('.'))

def is_phone(t):
    c = re.sub(r'[\s\-\(\)\+]', '', t)
    return c.isdigit() and 7 <= len(c) <= 15

def is_domain(t):
    return bool(re.match(r'^[a-zA-Z0-9][a-zA-Z0-9\-\.]+\.[a-zA-Z]{2,}$', t)) and '/' not in t

def detect_type(t):
    if is_email(t):  return "email"
    if is_ip(t):     return "ip"
    if is_phone(t):  return "phone"
    if is_domain(t): return "domain"
    return "username"

# ─────────────────────────────────────────────
# BREACH CHECK
# ─────────────────────────────────────────────
def check_breach(email):
    if not HIBP_API_KEY:
        return None, "No HIBP_API_KEY set. Get one free at haveibeenpwned.com/API/Key"
    try:
        r = requests.get(
            f"https://haveibeenpwned.com/api/v3/breachedaccount/{email}?truncateResponse=false",
            headers={"hibp-api-key": HIBP_API_KEY, "User-Agent": "PARADOX-Tool"},
            timeout=10
        )
        if r.status_code == 404: return [], None
        if r.status_code == 401: return None, "Invalid HIBP API key."
        if r.status_code == 200: return r.json(), None
        return None, f"HIBP error: {r.status_code}"
    except Exception as e:
        return None, str(e)

# ─────────────────────────────────────────────
# USERNAME HUNT (concurrent)
# ─────────────────────────────────────────────
def _check_platform(name, tpl, username):
    url = tpl.format(username)
    try:
        r = requests.get(url, headers={"User-Agent": "Mozilla/5.0"}, timeout=6, allow_redirects=True)
        if r.status_code == 200:
            bad = ["user not found","page not found","doesn't exist","no user","account not found","isn't available"]
            if any(p in r.text.lower()[:800] for p in bad):
                return {"platform": name, "found": False, "url": None}
            return {"platform": name, "found": True, "url": url}
        return {"platform": name, "found": False, "url": None}
    except:
        return {"platform": name, "found": False, "url": None}

def hunt_username(username):
    results = []
    with ThreadPoolExecutor(max_workers=12) as ex:
        futures = {ex.submit(_check_platform, n, t, username): n for n, t in PLATFORMS}
        for f in as_completed(futures):
            results.append(f.result())
    results.sort(key=lambda x: (not x["found"], x["platform"]))
    return results

# ─────────────────────────────────────────────
# IP GEOLOCATION (ip-api.com — free, no key)
# ─────────────────────────────────────────────
def lookup_ip(ip):
    try:
        fields = "status,message,country,countryCode,region,regionName,city,zip,lat,lon,timezone,isp,org,as,mobile,proxy,hosting,query"
        r = requests.get(f"http://ip-api.com/json/{ip}?fields={fields}", timeout=8)
        d = r.json()
        if d.get("status") != "success":
            return None, d.get("message", "IP lookup failed")
        return {
            "ip":        d.get("query"),
            "country":   d.get("country"),
            "code":      d.get("countryCode"),
            "region":    d.get("regionName"),
            "city":      d.get("city"),
            "zip":       d.get("zip"),
            "lat":       d.get("lat"),
            "lon":       d.get("lon"),
            "timezone":  d.get("timezone"),
            "isp":       d.get("isp"),
            "org":       d.get("org"),
            "asn":       d.get("as"),
            "mobile":    d.get("mobile"),
            "proxy":     d.get("proxy"),
            "hosting":   d.get("hosting"),
            "map_url":   f"https://www.google.com/maps?q={d.get('lat')},{d.get('lon')}"
        }, None
    except Exception as e:
        return None, str(e)

# ─────────────────────────────────────────────
# PHONE NUMBER INTELLIGENCE (offline, no API key)
# ─────────────────────────────────────────────
def lookup_phone(raw):
    if not PHONENUMBERS_AVAILABLE:
        return None, "Install phonenumbers library: pip install phonenumbers"
    try:
        num_str = raw.strip()
        if not num_str.startswith('+'): num_str = '+' + num_str
        parsed = phonenumbers.parse(num_str, None)

        if not phonenumbers.is_possible_number(parsed):
            return None, "This does not appear to be a valid phone number."

        type_map = {0:"FIXED LINE",1:"MOBILE",2:"FIXED OR MOBILE",3:"TOLL FREE",
                    4:"PREMIUM RATE",5:"SHARED COST",6:"VOIP",7:"PERSONAL",
                    8:"PAGER",9:"UAN",10:"VOICEMAIL",-1:"UNKNOWN"}

        return {
            "input":     raw,
            "e164":      phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.E164),
            "intl":      phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.INTERNATIONAL),
            "local":     phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.NATIONAL),
            "valid":     phonenumbers.is_valid_number(parsed),
            "country":   geocoder.description_for_number(parsed, "en") or "Unknown",
            "region":    phonenumbers.region_code_for_number(parsed) or "Unknown",
            "carrier":   carrier.name_for_number(parsed, "en") or "Unknown / Not available",
            "line_type": type_map.get(phonenumbers.number_type(parsed), "UNKNOWN"),
            "timezones": list(pn_timezone.time_zones_for_number(parsed)),
            "dial_code": f"+{parsed.country_code}",
        }, None
    except phonenumbers.NumberParseException as e:
        return None, f"Could not parse: {e}"
    except Exception as e:
        return None, str(e)

# ─────────────────────────────────────────────
# INSTAGRAM PUBLIC OSINT
# ─────────────────────────────────────────────
def osint_instagram(username):
    try:
        url = f"https://www.instagram.com/{username}/"
        r = requests.get(url, headers={
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0.0.0 Safari/537.36",
            "Accept-Language": "en-US,en;q=0.9",
        }, timeout=10)

        if r.status_code == 404:
            return None, f"Username '{username}' not found on Instagram."
        if r.status_code != 200:
            return None, f"Instagram returned {r.status_code}."

        html = r.text
        data = {"username": username, "profile_url": url, "exists": True}

        m = re.search(r'<meta property="og:title" content="([^"]+)"', html)
        if m: data["display_name"] = m.group(1).replace(" • Instagram","").strip()

        m = re.search(r'<meta property="og:description" content="([^"]+)"', html)
        if m:
            desc = m.group(1)
            data["meta_description"] = desc
            nums = re.findall(r'([\d,\.]+[KkMm]?)\s*(Follower|Following|Post)', desc)
            for val, label in nums:
                if "follower" in label.lower():  data["followers"] = val
                if "following" in label.lower(): data["following"] = val
                if "post" in label.lower():      data["posts"] = val

        m = re.search(r'<meta property="og:image" content="([^"]+)"', html)
        if m: data["profile_pic"] = m.group(1)

        data["verified"]     = '"is_verified":true' in html
        data["is_business"]  = '"is_business_account":true' in html or '"is_professional_account":true' in html
        data["is_private"]   = '"is_private":true' in html

        m = re.search(r'"category_name":"([^"]+)"', html)
        if m: data["category"] = m.group(1)

        m = re.search(r'"external_url":"([^"]+)"', html)
        if m: data["external_url"] = m.group(1).replace('\\u0026','&')

        return data, None
    except Exception as e:
        return None, str(e)

# ─────────────────────────────────────────────
# DOMAIN WHOIS
# ─────────────────────────────────────────────
def lookup_whois(domain):
    if not WHOIS_AVAILABLE:
        return None, "Install whois library: pip install python-whois"
    try:
        w = whois.whois(domain)
        def fd(d):
            if d is None: return "Unknown"
            if isinstance(d, list): d = d[0]
            return d.strftime("%Y-%m-%d") if isinstance(d, datetime) else str(d)
        def cl(v):
            if v is None: return []
            return [str(x) for x in v] if isinstance(v, list) else [str(v)]
        return {
            "domain":      domain,
            "registrar":   str(w.registrar or "Unknown"),
            "created":     fd(w.creation_date),
            "expires":     fd(w.expiration_date),
            "updated":     fd(w.updated_date),
            "status":      cl(w.status),
            "nameservers": cl(w.name_servers),
            "emails":      cl(w.emails),
            "org":         str(w.org or "Privacy Protected"),
            "country":     str(w.country or "Unknown"),
        }, None
    except Exception as e:
        return None, str(e)

# ─────────────────────────────────────────────
# WEB FOOTPRINT
# ─────────────────────────────────────────────
def search_web(query):
    if not GOOGLE_API_KEY or not GOOGLE_CX:
        return None, "No Google API key configured."
    try:
        r = requests.get("https://www.googleapis.com/customsearch/v1",
            params={"key": GOOGLE_API_KEY, "cx": GOOGLE_CX, "q": query, "num": 10}, timeout=10)
        d = r.json()
        if "items" not in d: return [], None
        return [{"title": i.get("title",""), "url": i.get("link",""), "snippet": i.get("snippet","")} for i in d["items"]], None
    except Exception as e:
        return None, str(e)

# ─────────────────────────────────────────────
# ROUTES
# ─────────────────────────────────────────────
@app.route("/")
def index():
    return send_from_directory(".", "index.html")

@app.route("/api/scan")
def scan():
    query = request.args.get("query","").strip()
    mode  = request.args.get("mode","hunt")
    scans = set(request.args.get("scans","").split(","))
    if not query: return jsonify({"error": "No query provided"}), 400

    itype = detect_type(query)
    result = {"query": query, "mode": mode, "input_type": itype, "total_findings": 0}

    if "breach" in scans:
        if itype == "email":
            b, err = check_breach(query)
            result["breaches"] = b or []
            if err: result["breach_note"] = err
            else: result["total_findings"] += len(result["breaches"])
        else:
            result["breaches"] = []
            result["breach_note"] = "Enter an email address to check for breaches."

    if "username" in scans:
        uname = query.split("@")[0] if itype == "email" else query.lstrip("@")
        ur = hunt_username(uname)
        result["usernames"] = ur
        result["total_findings"] += len([u for u in ur if u["found"]])

    if "broker" in scans:
        result["brokers"] = DATA_BROKERS

    if "google" in scans:
        wr, err = search_web(f'"{query}"')
        result["web_results"] = wr or []
        if err: result["web_note"] = err
        else: result["total_findings"] += len(result["web_results"])

    if "ip" in scans:
        if itype == "ip":
            d, err = lookup_ip(query)
            result["ip_data"] = d
            if err: result["ip_note"] = err
            elif d: result["total_findings"] += 1
        else:
            result["ip_data"] = None
            result["ip_note"] = "Enter an IP address (e.g. 8.8.8.8) to geolocate it."

    if "phone" in scans:
        if itype == "phone":
            d, err = lookup_phone(query)
            result["phone_data"] = d
            if err: result["phone_note"] = err
            elif d: result["total_findings"] += 1
        else:
            result["phone_data"] = None
            result["phone_note"] = "Enter a phone number with country code (e.g. +63 912 345 6789)."

    if "instagram" in scans:
        d, err = osint_instagram(query.lstrip("@"))
        result["ig_data"] = d
        if err: result["ig_note"] = err
        elif d: result["total_findings"] += 1

    if "whois" in scans:
        domain = query.split("@")[1] if itype == "email" else query
        if is_domain(domain) or itype == "email":
            d, err = lookup_whois(domain)
            result["whois_data"] = d
            if err: result["whois_note"] = err
            elif d: result["total_findings"] += 1
        else:
            result["whois_data"] = None
            result["whois_note"] = "Enter a domain name (e.g. google.com) to run WHOIS."

    return jsonify(result)

@app.route("/api/status")
def status():
    return jsonify({
        "status": "online", "version": "2.0",
        "hibp": bool(HIBP_API_KEY), "google": bool(GOOGLE_API_KEY),
        "phonenumbers": PHONENUMBERS_AVAILABLE, "whois": WHOIS_AVAILABLE
    })

if __name__ == "__main__":
    print("\n" + "="*55)
    print("  PARADOX v2.0 — Digital Privacy & OSINT Tool")
    print("="*55)
    print(f"  URL         : http://localhost:5000")
    print(f"  HIBP Key    : {'✓' if HIBP_API_KEY else '✗ not set'}")
    print(f"  Google API  : {'✓' if GOOGLE_API_KEY else '✗ not set'}")
    print(f"  phonenumbers: {'✓ installed' if PHONENUMBERS_AVAILABLE else '✗ pip install phonenumbers'}")
    print(f"  python-whois: {'✓ installed' if WHOIS_AVAILABLE else '✗ pip install python-whois'}")
    print("="*55 + "\n")
    app.run(debug=True, port=5000)
