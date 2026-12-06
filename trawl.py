#!/usr/bin/env python3
"""Daily cybersecurity trawler.

Pulls only from primary / established sources and records the source link for
every item. Nothing is generated or inferred: titles and summaries are the
sources' own text, scores are the scores published by NVD/CNAs and FIRST.

Usage: python3 trawl.py --out DIR [--prev news.json] [--export DIR2] [--days 7]
Writes DIR/data.json, the flat files cves/kev/news/feeds/attacks.json and (if a template is given)
DIR/index.html. With --export DIR2 it also writes the public feed (feed.json and CSVs) there.
"""
import argparse, datetime as dt, email.utils, html, json, re, sys, time
import urllib.request, urllib.parse
import xml.etree.ElementTree as ET

UA = "Mozilla/5.0 (compatible; cyber-trawler/1.0; daily digest)"
NVD = "https://services.nvd.nist.gov/rest/json/cves/2.0"
EPSS = "https://api.first.org/data/v1/epss"
KEV_JSON = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
MIN_CVSS = 7.0
DSHIELD_TOP = "https://isc.sans.edu/api/sources/attacks/100?json"
DSHIELD_IP = "https://isc.sans.edu/api/ip/{}?json"

# Security vendors: canonical name, priority flag, pattern over vendor/product names or headline text.
# A fixed reference list (who is a security vendor and what their products are called), not data.
SEC_VENDORS = [
    ("Check Point", 1, r"\bcheck ?point software|(^|; )checkpoint\b|\bCheck Point\b|\bHarmony (Endpoint|Email|Connect|SASE)\b|\bQuantum (Security Gateway|Spark|Maestro)\b", 0),
    ("Cato Networks", 1, r"\bcato ?networks\b|\bCato (SASE|Client|SDP|Socket)\b", re.I),
    ("Fortinet", 1, r"\bfortinet\b|\bforti(os|gate|manager|analyzer|web|mail|proxy|client|clientems|switch|ap|siem|soar|nac|sandbox|edr|xdr|voice|ndr|portal|extender|adc|isolator|deceptor|authenticator|token|pam|recorder|camera|ddos|insight|sase|wlm|wifi|guard|dlp|srapolicy)\b", re.I),
    ("Palo Alto Networks", 1, r"\bpalo ?alto ?networks\b|\bpaloaltonetworks\b|\bPAN-OS\b|\bGlobalProtect\b|\bCortex (XDR|XSOAR|XSIAM|Cloud)\b|\bPrisma (Access|Cloud|SD-WAN|Browser)\b", re.I),
    ("Cisco", 0, r"\bcisco\b", re.I),
    ("Juniper Networks", 0, r"\bjuniper\b|\bJunos\b", re.I),
    ("SonicWall", 0, r"\bsonic ?wall\b", re.I),
    ("Sophos", 0, r"\bsophos\b", re.I),
    ("WatchGuard", 0, r"\bwatch ?guard\b", re.I),
    ("Zyxel", 0, r"\bzyxel\b", re.I),
    ("Zscaler", 0, r"\bzscaler\b", re.I),
    ("Netskope", 0, r"\bnetskope\b", re.I),
    ("CrowdStrike", 0, r"\bcrowd ?strike\b|\bFalcon sensor\b", re.I),
    ("SentinelOne", 0, r"\bsentinel ?one\b", re.I),
    ("Trend Micro", 0, r"\btrend ?micro\b|\btrendmicro\b", re.I),
    ("Ivanti", 0, r"\bivanti\b|\bPulse (Connect )?Secure\b|\bConnect Secure\b", re.I),
    ("F5", 0, r"\bF5( Networks)?\b|\bf5\b(?= ?(big-ip|networks|nginx))|\bBIG-IP\b", 0),
    ("Citrix", 0, r"\bcitrix\b|\bNetScaler\b", re.I),
    ("Barracuda", 0, r"\bbarracuda\b", re.I),
    ("Forcepoint", 0, r"\bforcepoint\b", re.I),
    ("Imperva", 0, r"\bimperva\b", re.I),
    ("Akamai", 0, r"\bakamai\b", re.I),
    ("Cloudflare", 0, r"\bcloudflare\b", re.I),
    ("Okta", 0, r"\bokta\b", re.I),
    ("Ping Identity", 0, r"\bping ?identity\b|\bPing(ID|IDM|Federate|AM|Access|Directory)\b", re.I),
    ("CyberArk", 0, r"\bcyber ?ark\b", re.I),
    ("BeyondTrust", 0, r"\bbeyond ?trust\b", re.I),
    ("Tenable", 0, r"\btenable\b|\bNessus\b", re.I),
    ("Rapid7", 0, r"\brapid ?7\b", re.I),
    ("Qualys", 0, r"\bqualys\b", re.I),
    ("Proofpoint", 0, r"\bproofpoint\b", re.I),
    ("Mimecast", 0, r"\bmimecast\b", re.I),
    ("Trellix", 0, r"\btrellix\b|\bmcafee\b|\bfire ?eye\b", re.I),
    ("Broadcom (Symantec)", 0, r"\bsymantec\b", re.I),
    ("ESET", 0, r"\bESET\b", 0),
    ("Kaspersky", 0, r"\bkaspersky\b", re.I),
    ("Bitdefender", 0, r"\bbitdefender\b", re.I),
    ("Gen Digital (Norton, Avast)", 0, r"\bgen ?digital\b|\bnortonlifelock\b|\bNorton (360|Antivirus|Security)\b|\bavast\b|\bAVG (Antivirus|Internet Security)\b", re.I),
    ("Malwarebytes", 0, r"\bmalwarebytes\b", re.I),
    ("WithSecure / F-Secure", 0, r"\bwithsecure\b|\bf-secure\b", re.I),
    ("Darktrace", 0, r"\bdarktrace\b", re.I),
    ("Arctic Wolf", 0, r"\barctic ?wolf\b", re.I),
    ("Huntress", 0, r"\bhuntress\b", re.I),
    ("Splunk", 0, r"\bsplunk\b", re.I),
    ("Tanium", 0, r"\btanium\b", re.I),
    ("Varonis", 0, r"\bvaronis\b", re.I),
    ("SailPoint", 0, r"\bsail ?point\b", re.I),
    ("Thales", 0, r"\bthales\b|\bSafeNet\b", re.I),
    ("Entrust", 0, r"\bentrust\b", re.I),
    ("Acronis", 0, r"\bacronis\b", re.I),
    ("Wazuh", 0, r"\bwazuh\b", re.I),
    ("Keeper Security", 0, r"\bkeeper ?security\b", re.I),
    ("1Password", 0, r"\b1password\b", re.I),
    ("LastPass", 0, r"\blastpass\b", re.I),
    ("Bitwarden", 0, r"\bbitwarden\b", re.I),
    ("Yubico", 0, r"\byubico\b|\bYubiKey\b", re.I),
]
SEC_RX = [(n, p, re.compile(rx, fl)) for n, p, rx, fl in SEC_VENDORS]

# Countries named in a story. Matching is on the headline and summary text only.
COUNTRIES = [
    ("US", r"\bUnited States\b|\bU\.S\.(?!\w)|\bUS\b(?=[ -](?:charges|sanctions|offers|indicts|seizes|arrests|government|agenc|feder|Treasury|Justice|military|officials|authorities|Army|Navy|Cyber Command|State Department|companies|organi[sz]ations|citizens|state|critical|water|telecom))"),
    ("GB", r"\bUnited Kingdom\b|\bU\.K\.(?!\w)|\bUK\b|\bBritain\b|\bBritish\b|\bEngland\b|\bScotland\b|\bWales\b|\bNorthern Ireland\b"),
    ("CN", r"\bChina\b|\bChinese\b|\bPRC\b|\bBeijing\b"), ("RU", r"\bRussia(n)?\b|\bKremlin\b|\bMoscow\b"),
    ("KP", r"\bNorth Korea(n)?\b|\bDPRK\b|\bPyongyang\b"), ("KR", r"\bSouth Korea(n)?\b|\bSeoul\b"),
    ("IR", r"\bIran(ian)?\b|\bTehran\b"), ("IL", r"\bIsrael(i)?\b"), ("UA", r"\bUkrain(e|ian)\b|\bKyiv\b"),
    ("DE", r"\bGermany\b|\bGerman\b"), ("FR", r"\bFrance\b|\bFrench\b"), ("IT", r"\bItaly\b|\bItalian\b"),
    ("ES", r"\bSpain\b|\bSpanish\b"), ("NL", r"\bNetherlands\b|\bDutch\b"), ("BE", r"\bBelgi(um|an)\b"),
    ("PL", r"\bPoland\b|\bPolish\b"), ("SE", r"\bSwed(en|ish)\b"), ("NO", r"\bNorw(ay|egian)\b"),
    ("FI", r"\bFin(land|nish)\b"), ("DK", r"\bDenmark\b|\bDanish\b"), ("IE", r"\bIreland\b(?<!Northern Ireland)|\bIrish\b"),
    ("CH", r"\bSwitzerland\b|\bSwiss\b"), ("AT", r"\bAustria(n)?\b"), ("CZ", r"\bCzech\b"), ("RO", r"\bRomania(n)?\b"),
    ("HU", r"\bHungar(y|ian)\b"), ("PT", r"\bPortug(al|uese)\b"), ("GR", r"\bGreece\b|\bGreek\b"),
    ("EE", r"\bEstonia(n)?\b"), ("LV", r"\bLatvia(n)?\b"), ("LT", r"\bLithuania(n)?\b"), ("BY", r"\bBelarus(ian)?\b"),
    ("MD", r"\bMoldova(n)?\b"), ("RS", r"\bSerbia(n)?\b"), ("BG", r"\bBulgaria(n)?\b"), ("TR", r"\bT(urkey|ürkiye)\b|\bTurkish\b"),
    ("CA", r"\bCanad(a|ian)\b"), ("MX", r"\bMexic(o|an)\b"), ("BR", r"\bBrazil(ian)?\b"), ("AR", r"\bArgentin(a|e|ian)\b"),
    ("CL", r"\bChile(an)?\b"), ("CO", r"\bColombia(n)?\b"), ("PE", r"\bPeru(vian)?\b"), ("VE", r"\bVenezuela(n)?\b"),
    ("AU", r"\bAustralia(n)?\b"), ("NZ", r"\bNew Zealand\b"), ("JP", r"\bJapan(ese)?\b"), ("TW", r"\bTaiwan(ese)?\b"),
    ("HK", r"\bHong Kong\b"), ("IN", r"\bIndia\b|\bIndian (government|authorities|police|firms|companies|organi[sz]ations|users|banks)\b"),
    ("PK", r"\bPakistan(i)?\b"), ("BD", r"\bBangladesh(i)?\b"), ("SG", r"\bSingapore(an)?\b"), ("MY", r"\bMalaysia(n)?\b"),
    ("ID", r"\bIndonesia(n)?\b"), ("PH", r"\bPhilippine(s)?\b|\bFilipino\b"), ("VN", r"\bVietnam(ese)?\b"), ("TH", r"\bThai(land)?\b"),
    ("KH", r"\bCambodia(n)?\b"), ("MM", r"\bMyanmar\b"), ("AE", r"\bUnited Arab Emirates\b|\bUAE\b"), ("SA", r"\bSaudi\b"),
    ("QA", r"\bQatar(i)?\b"), ("EG", r"\bEgypt(ian)?\b"), ("NG", r"\bNigeria(n)?\b"), ("ZA", r"\bSouth Africa(n)?\b"),
    ("KE", r"\bKenya(n)?\b"), ("MA", r"\bMorocc(o|an)\b"), ("SY", r"\bSyria(n)?\b"), ("IQ", r"\bIraq(i)?\b"),
    ("LB", r"\bLebanon\b|\bLebanese\b"), ("PS", r"\bPalestin(e|ian)\b|\bGaza\b"), ("AF", r"\bAfghanistan\b|\bAfghan\b"),
    ("KZ", r"\bKazakh(stan)?\b"), ("GE", r"\bGeorgian (government|authorities|ministry)\b|\bTbilisi\b"),
]
COUNTRY_RX = [(c, re.compile(rx)) for c, rx in COUNTRIES]

# name, feed url, region, kind
FEEDS = [
    ("NCSC (UK)", "https://www.ncsc.gov.uk/api/1/services/v1/all-rss-feed.xml", "UK", "Government"),
    ("The Record", "https://therecord.media/feed", "Global", "News"),
    ("Krebs on Security", "https://krebsonsecurity.com/feed/", "Global", "News"),
    ("The Hacker News", "https://feeds.feedburner.com/TheHackersNews", "Global", "News"),
    ("BleepingComputer", "https://www.bleepingcomputer.com/feed/", "Global", "News"),
    ("SecurityWeek", "https://www.securityweek.com/feed/", "Global", "News"),
    ("Dark Reading", "https://www.darkreading.com/rss.xml", "Global", "News"),
    ("SANS ISC", "https://isc.sans.edu/rssfeed_full.xml", "Global", "Research"),
    ("Help Net Security", "https://www.helpnetsecurity.com/feed/", "Global", "News"),
    ("CyberScoop", "https://cyberscoop.com/feed/", "Global", "News"),
    ("Microsoft MSRC", "https://api.msrc.microsoft.com/update-guide/rss", "Global", "Vendor"),
]

TAGS = [
    ("Ransomware", r"ransomware|extortion|lockbit|akira|qilin|blackcat|clop"),
    ("Breach", r"breach|exfiltrat|data leak|leaked|stolen data|exposed .*records|compromised"),
    ("Zero-day", r"zero[- ]day|0-day|actively exploited|in the wild|exploited"),
    ("Nation-state", r"nation[- ]state|apt\d*|state-sponsored|china|chinese|russia|russian|north korea|iran|lazarus|volt typhoon|salt typhoon"),
    ("Malware", r"malware|trojan|botnet|backdoor|infostealer|stealer|loader|rat\b|wiper"),
    ("Phishing", r"phishing|smishing|vishing|social engineering|business email compromise|\bbec\b"),
    ("Law enforcement", r"arrest|charged|indicted|sentenced|takedown|seized|europol|fbi|doj|nca\b"),
    ("Patch", r"patch|update|fixes|security update|advisory"),
    ("Policy", r"regulation|law\b|bill\b|legislation|policy|sanction|guidance"),
    ("Encryption", r"encrypt(ion|ed)?\b|decrypt|cryptograph|\bcrypto(graphic)? (library|flaw|bug|key)|post-quantum|quantum[- ](safe|resistant|proof)|\bPQC\b|\bML-KEM\b|\bML-DSA\b|\bTLS\b|\bSSL\b|certificate authorit|\bHTTPS certificate|end-to-end|\bE2EE\b|lawful access|key (exchange|management)|\bOpenSSL\b|\bBoringSSL\b|\bLibreSSL\b|\bwolfSSL\b|\bGnuPG\b|\bPGP\b|\bcipher|BitLocker|\bVeraCrypt\b|private key"),
]
CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.I)


def get(url, params=None, tries=3, timeout=60):
    if params:
        url = url + "?" + urllib.parse.urlencode(params, safe=":,")
    last = None
    for i in range(tries):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "*/*"})
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return r.read()
        except Exception as e:  # noqa
            last = e
            time.sleep(6 * (i + 1))
    raise last


def iso(d):
    return d.strftime("%Y-%m-%dT%H:%M:%S.000")


# ---------------------------------------------------------------- CVEs
def pick_score(metrics):
    """Headline score: NVD/CNA 'Primary' CVSS v3.1, then v4.0, v3.0, then any; v2 last."""
    order = ["cvssMetricV31", "cvssMetricV40", "cvssMetricV30", "cvssMetricV2"]
    allm = []
    for k in order:
        for m in metrics.get(k, []):
            cd = m.get("cvssData", {})
            allm.append({"ver": cd.get("version"), "score": cd.get("baseScore"),
                         "sev": cd.get("baseSeverity") or m.get("baseSeverity"),
                         "vector": cd.get("vectorString"), "source": m.get("source"),
                         "type": m.get("type"), "key": k})
    if not allm:
        return None, []
    for pref in (lambda m: m["type"] == "Primary" and m["key"] != "cvssMetricV2",
                 lambda m: m["key"] != "cvssMetricV2",
                 lambda m: True):
        c = [m for m in allm if pref(m)]
        if c:
            return c[0], allm
    return None, allm


def vendor_product(c):
    out = []
    for a in c.get("affected", []) or []:
        for ad in a.get("affectedData", []) or []:
            vp = (ad.get("vendor") or "", ad.get("product") or "")
            if any(vp) and vp not in out:
                out.append(vp)
    if not out:
        for conf in c.get("configurations", []) or []:
            for n in conf.get("nodes", []):
                for m in n.get("cpeMatch", []):
                    p = m.get("criteria", "").split(":")
                    if len(p) > 5 and m.get("vulnerable"):
                        vp = (p[3].replace("_", " "), p[4].replace("_", " "))
                        if vp not in out:
                            out.append(vp)
    return out[:4]


def nvd_query(params):
    res, start = [], 0
    while True:
        p = dict(params, resultsPerPage=2000, startIndex=start)
        d = json.loads(get(NVD, p))
        res += d.get("vulnerabilities", [])
        start += d.get("resultsPerPage", 0)
        if start >= d.get("totalResults", 0) or not d.get("resultsPerPage"):
            return res
        time.sleep(6.5)  # public rate limit: 5 req / 30 s


def to_cve(c):
    head, allm = pick_score(c.get("metrics", {}))
    desc = next((d["value"] for d in c.get("descriptions", []) if d.get("lang") == "en"), "")
    refs = [r["url"] for r in c.get("references", [])][:6]
    return {
        "id": c["id"],
        "published": c.get("published"),
        "lastModified": c.get("lastModified"),
        "status": c.get("vulnStatus"),
        "description": desc if len(desc) <= 700 else desc[:700].rsplit(" ", 1)[0] + "…",
        "score": head and head["score"],
        "severity": head and head["sev"],
        "cvssVersion": head and head["ver"],
        "vector": head and head["vector"],
        "scoreSource": head and head["source"],
        "allScores": [{k: m[k] for k in ("ver", "score", "source", "type")} for m in allm],
        "cwe": sorted({d["value"] for w in c.get("weaknesses", []) for d in w.get("description", []) if d["value"].startswith("CWE-")}),
        "products": [{"vendor": v, "product": p} for v, p in vendor_product(c)],
        "kev": bool(c.get("cisaExploitAdd")),
        "kevAdded": c.get("cisaExploitAdd"),
        "kevDue": c.get("cisaActionDue"),
        "kevName": c.get("cisaVulnerabilityName"),
        "nvdUrl": f"https://nvd.nist.gov/vuln/detail/{c['id']}",
        "cveOrgUrl": f"https://www.cve.org/CVERecord?id={c['id']}",
        "references": refs[:4],
    }


def fetch_cves(now, days, errors):
    start = now - dt.timedelta(days=days)
    cves = {}
    try:
        for v in nvd_query({"pubStartDate": iso(start), "pubEndDate": iso(now), "noRejected": ""}):
            x = to_cve(v["cve"])
            if x["score"] is not None and x["score"] >= MIN_CVSS:
                cves[x["id"]] = x
    except Exception as e:
        errors.append(f"NVD (new CVEs): {e}")
    kev = {}
    try:
        time.sleep(6.5)
        for v in nvd_query({"hasKev": "", "kevStartDate": iso(start), "kevEndDate": iso(now)}):
            x = to_cve(v["cve"])
            kev[x["id"]] = x
    except Exception as e:
        errors.append(f"NVD (KEV additions): {e}")
    # cross-check KEV list straight from CISA (authoritative for KEV dates/notes)
    try:
        k = json.loads(get(KEV_JSON))
        cutoff = start.date().isoformat()
        for item in k.get("vulnerabilities", []):
            if item.get("dateAdded", "") >= cutoff:
                cid = item["cveID"]
                x = kev.get(cid) or {"id": cid, "nvdUrl": f"https://nvd.nist.gov/vuln/detail/{cid}",
                                     "cveOrgUrl": f"https://www.cve.org/CVERecord?id={cid}",
                                     "score": None, "allScores": [], "products": [], "references": []}
                x.update({"kev": True, "kevAdded": item.get("dateAdded"), "kevDue": item.get("dueDate"),
                          "kevName": item.get("vulnerabilityName"),
                          "kevRansomware": item.get("knownRansomwareCampaignUse"),
                          "kevVendor": item.get("vendorProject"), "kevProduct": item.get("product"),
                          "kevAction": item.get("requiredAction"),
                          "kevUrl": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"})
                x.setdefault("description", item.get("shortDescription", ""))
                kev[cid] = x
    except Exception as e:
        errors.append(f"CISA KEV: {e}")
    for cid, x in kev.items():
        if cid in cves:
            cves[cid].update({k: v for k, v in x.items() if k.startswith("kev")})
    return cves, kev


def add_epss(items, errors):
    ids = list(items.keys())
    for i in range(0, len(ids), 100):
        try:
            d = json.loads(get(EPSS, {"cve": ",".join(ids[i:i + 100])}))
            for r in d.get("data", []):
                if r["cve"] in items:
                    items[r["cve"]]["epss"] = float(r["epss"])
                    items[r["cve"]]["epssPct"] = float(r["percentile"])
        except Exception as e:
            errors.append(f"FIRST EPSS: {e}")
            return


# ---------------------------------------------------------------- news
def strip(s, n=420):
    s = re.sub(r"<[^>]+>", " ", s or "")
    s = html.unescape(re.sub(r"\s+", " ", s)).strip()
    return s if len(s) <= n else s[:n].rsplit(" ", 1)[0] + "…"


def parse_date(s):
    if not s:
        return None
    try:
        d = email.utils.parsedate_to_datetime(s)
    except Exception:
        try:
            d = dt.datetime.fromisoformat(s.replace("Z", "+00:00"))
        except Exception:
            return None
    if d.tzinfo is None:
        d = d.replace(tzinfo=dt.timezone.utc)
    return d.astimezone(dt.timezone.utc)


def parse_feed(raw):
    root = ET.fromstring(raw)
    items = []
    atom = "{http://www.w3.org/2005/Atom}"
    for it in root.iter("item"):
        items.append({"title": it.findtext("title"), "link": (it.findtext("link") or "").strip(),
                      "date": it.findtext("pubDate") or it.findtext("{http://purl.org/dc/elements/1.1/}date"),
                      "summary": it.findtext("description")})
    for it in root.iter(atom + "entry"):
        link = ""
        for l in it.findall(atom + "link"):
            if l.get("rel") in (None, "alternate"):
                link = l.get("href"); break
        items.append({"title": it.findtext(atom + "title"), "link": link,
                      "date": it.findtext(atom + "updated") or it.findtext(atom + "published"),
                      "summary": it.findtext(atom + "summary") or it.findtext(atom + "content")})
    return items


def fetch_news(now, days, errors, status):
    cutoff = now - dt.timedelta(days=days)
    out = []
    for name, url, region, kind in FEEDS:
        try:
            raw = get(url, tries=2, timeout=30)
            if raw.lstrip()[:15].lower().startswith((b"<!doctype html", b"<html")):
                raise ValueError("site returned a bot-check page instead of the feed")
            n = 0
            for it in parse_feed(raw):
                d = parse_date(it["date"])
                if not it["link"] or not it["title"] or (d and d < cutoff):
                    continue
                text = f"{it['title']} {strip(it['summary'], 2000)}"
                ids = {c.upper() for c in CVE_RE.findall(text)}
                if kind == "Vendor" and ids and all(int(c[4:8]) < now.year - 1 for c in ids):
                    continue  # vendor re-publishing old CVE records: not news
                out.append({
                    "title": strip(it["title"], 300), "url": it["link"], "source": name,
                    "region": region, "kind": kind,
                    "published": (d or now).isoformat().replace("+00:00", "Z"),
                    "summary": strip(it["summary"]),
                    "tags": [t for t, rx in TAGS if re.search(rx, text, re.I)],
                    "cves": sorted({c.upper() for c in CVE_RE.findall(text)}),
                })
                n += 1
            status.append({"source": name, "url": url, "ok": True, "items": n})
        except Exception as e:
            status.append({"source": name, "url": url, "ok": False, "error": str(e)[:160]})
    return out


# ---------------------------------------------------------------- vendors and countries
def sec_vendors(text):
    return [n for n, _, rx in SEC_RX if rx.search(text or "")]


def countries_in(text):
    return [c for c, rx in COUNTRY_RX if rx.search(text or "")]


def fetch_attack_sources(errors, status):
    """SANS ISC DShield: the 100 source IPs that hit the most DShield sensors, with the country
    their network (autonomous system) is registered in, as SANS reports it. Not a geolocation."""
    rows = []
    try:
        top = json.loads(get(DSHIELD_TOP, tries=2, timeout=30))
        for t in top:
            ip = t.get("ip")
            if not ip:
                continue
            try:
                info = json.loads(get(DSHIELD_IP.format(ip), tries=2, timeout=20)).get("ip", {})
            except Exception:
                info = {}
            rows.append({"ip": ip, "targets": t.get("attacks"), "reports": t.get("count"),
                         "firstSeen": t.get("firstseen"), "lastSeen": t.get("lastseen"),
                         "country": (info.get("ascountry") or "").upper() if re.fullmatch(r"[A-Za-z]{2}", info.get("ascountry") or "") and (info.get("ascountry") or "").upper() not in ("XX", "ZZ", "EU", "AP") else None,
                         "asn": info.get("as"), "asName": info.get("asname"), "network": info.get("network"),
                         "isc": f"https://isc.sans.edu/ipinfo/{ip}"})
            time.sleep(0.4)
        status.append({"source": "SANS ISC DShield (attack sources)", "url": DSHIELD_TOP, "ok": True,
                       "items": sum(1 for r in rows if r["country"])})
    except Exception as e:
        errors.append(f"DShield: {e}")
        status.append({"source": "SANS ISC DShield (attack sources)", "url": DSHIELD_TOP, "ok": False, "error": str(e)[:160]})
    return rows


# ---------------------------------------------------------------- flat files for the dashboard
def export_flat(data, out):
    """One JSON array of flat rows per dataset (cves, kev, news, feeds)."""
    import os
    j = lambda xs: "; ".join(x for x in xs if x)
    prod = lambda c: j([f"{p['vendor']} {p['product']}".strip() for p in c.get("products", [])])
    day = lambda s: (s or "")[:10]
    casing = {}
    for c in data["cves"]:
        for p in c.get("products", []):
            v = (p.get("vendor") or "").strip()
            if v and v.lower() not in ("n/a", "-", "unknown"):
                k = v.lower()
                if k not in casing or (casing[k] == casing[k].lower() and v != v.lower()):
                    casing[k] = v

    def cve_vendors(c):
        out = []
        for p in c.get("products", []):
            v = (p.get("vendor") or "").strip()
            sec = sec_vendors(f"{v} {p.get('product') or ''}")
            names = sec or ([casing[v.lower()]] if v.lower() in casing else [])
            out += [n for n in names if n not in out]
        if not out:
            out = [n for n in sec_vendors(c.get("description")) if n not in out]
        return out

    def kev_vendors(c):
        sec = sec_vendors(" ".join(str(x or "") for x in (c.get("kevVendor"), c.get("kevProduct"), c.get("kevName"))))
        if sec:
            return sec
        v = (c.get("kevVendor") or (c.get("products") or [{}])[0].get("vendor") or "").strip()
        return [casing.get(v.lower(), v)] if v else []

    cves = [{
        "id": c["id"], "published": (c.get("published") or "")[:19] + "Z", "day": day(c.get("published")),
        "score": c.get("score"), "severity": c.get("severity"), "cvss": c.get("cvssVersion"),
        "scoredBy": c.get("scoreSource"), "vector": c.get("vector"),
        "epss": c.get("epss"), "epssPercentile": c.get("epssPct"),
        "exploited": "Yes" if c.get("kev") else "No", "products": prod(c), "vendors": j(cve_vendors(c)), "cwe": j(c.get("cwe", [])),
        "status": c.get("status"), "description": c.get("description"), "nvd": c["nvdUrl"],
    } for c in data["cves"]]
    kev = [{
        "id": c["id"], "added": c.get("kevAdded"), "due": c.get("kevDue"), "name": c.get("kevName"),
        "vendor": c.get("kevVendor") or (c.get("products") or [{}])[0].get("vendor"),
        "product": c.get("kevProduct") or (c.get("products") or [{}])[0].get("product"),
        "score": c.get("score"), "severity": c.get("severity"), "epss": c.get("epss"),
        "vendors": j(kev_vendors(c)),
        "ransomware": c.get("kevRansomware") or "Unknown", "description": c.get("description"),
        "nvd": c["nvdUrl"], "cisa": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=" + c["id"],
    } for c in data["kev"]]
    news = [{
        "published": n["published"], "day": day(n["published"]), "source": n["source"], "region": n["region"],
        "type": n["kind"], "title": n["title"], "url": n["url"], "summary": n["summary"],
        "tags": j(n.get("tags", [])), "cves": j(n.get("cves", [])),
        "vendors": j(sec_vendors(f"{n['title']} {n.get('summary') or ''}")),
        "countries": j(countries_in(f"{n['title']} {n.get('summary') or ''}")),
    } for n in data["news"]]
    attacks = [dict(r, checked=data["generated"]) for r in data.get("attacks", [])]
    feeds = [{"source": f["source"], "feed": f["url"], "status": "OK" if f["ok"] else "Failed",
              "items": f.get("items", 0), "error": f.get("error", ""), "checked": data["generated"]}
             for f in data["sources"]]
    sets = (("cves", cves), ("kev", kev), ("news", news), ("feeds", feeds), ("attacks", attacks))
    for name, rows in sets:
        with open(os.path.join(out, name + ".json"), "w") as f:
            json.dump(rows, f, separators=(",", ":"), ensure_ascii=False)
    return dict(sets)


# ---------------------------------------------------------------- public export (for an outside site)
def export_public(flat, data, out):
    """Stable, documented files for another site to read: feed.json with everything, plus one CSV
    and one JSON per dataset. Same rows as the dashboard; nothing added."""
    import os, csv
    os.makedirs(out, exist_ok=True)
    feed = {"generated": data["generated"], "windowDays": data["windowDays"], "minCvss": data["minCvss"],
            "notes": "All rows come from the publishers named in sources. vendors on news, and countries, are "
                     "keyword matches on the headline and summary. attacks.country is the country the source "
                     "IP's network is registered in, per SANS ISC, not a geolocation.",
            "sources": flat["feeds"], "cves": flat["cves"], "kev": flat["kev"], "news": flat["news"],
            "attacks": flat["attacks"]}
    with open(os.path.join(out, "feed.json"), "w") as f:
        json.dump(feed, f, separators=(",", ":"), ensure_ascii=False)
    for name, rows in flat.items():
        with open(os.path.join(out, name + ".json"), "w") as f:
            json.dump(rows, f, separators=(",", ":"), ensure_ascii=False)
        cols = []
        for r in rows:
            cols += [k for k in r if k not in cols]
        with open(os.path.join(out, name + ".csv"), "w", newline="") as f:
            w = csv.DictWriter(f, fieldnames=cols or ["empty"])
            w.writeheader()
            for r in rows:
                w.writerow(r)
    with open(os.path.join(out, "latest.json"), "w") as f:
        json.dump({"generated": data["generated"], "counts": {k: len(v) for k, v in flat.items()}}, f)


# ---------------------------------------------------------------- main
def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    ap.add_argument("--prev")
    ap.add_argument("--template")
    ap.add_argument("--days", type=int, default=7)
    ap.add_argument("--export", help="also write the public feed (feed.json + CSVs) to this folder")
    ap.add_argument("--no-attacks", action="store_true", help="skip the SANS ISC attack-source lookups")
    a = ap.parse_args()
    now = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
    errors, status = [], []

    cves, kev = fetch_cves(now.replace(tzinfo=None), a.days, errors)
    add_epss(cves, errors)
    add_epss(kev, errors)
    news = fetch_news(now, a.days, errors, status)
    attacks = [] if a.no_attacks else fetch_attack_sources(errors, status)

    # keep earlier news items still inside the window (feeds only hold the latest N)
    if a.prev:
        try:
            prev = json.load(open(a.prev))
            if isinstance(prev, list):  # the dashboard's own news.json
                prev = {"news": [{"title": r["title"], "url": r["url"], "source": r["source"], "region": r.get("region"),
                                  "kind": r.get("type"), "published": r["published"], "summary": r.get("summary", ""),
                                  "tags": [t for t in (r.get("tags") or "").split("; ") if t],
                                  "cves": [t for t in (r.get("cves") or "").split("; ") if t]} for r in prev]}
            cutoff = (now - dt.timedelta(days=a.days)).isoformat().replace("+00:00", "Z")
            seen = {n["url"] for n in news}
            for n in prev.get("news", []):
                if n["url"] not in seen and n.get("published", "") >= cutoff:
                    news.append(n); seen.add(n["url"])
        except Exception as e:
            errors.append(f"previous data: {e}")
    news.sort(key=lambda n: n["published"], reverse=True)
    # de-duplicate near-identical headlines across sources
    uniq, keys = [], set()
    for n in news:
        k = re.sub(r"[^a-z0-9]", "", n["title"].lower())[:70]
        if k in keys:
            continue
        keys.add(k); uniq.append(n)

    cve_list = sorted(cves.values(), key=lambda c: (c.get("published") or ""), reverse=True)
    kev_list = sorted(kev.values(), key=lambda c: (c.get("kevAdded") or ""), reverse=True)
    status.insert(0, {"source": "NVD (CVE API 2.0)", "url": NVD, "ok": not any(e.startswith("NVD") for e in errors), "items": len(cve_list)})
    status.insert(1, {"source": "CISA KEV catalog", "url": KEV_JSON, "ok": not any(e.startswith("CISA") for e in errors), "items": len(kev_list)})
    status.insert(2, {"source": "FIRST EPSS", "url": EPSS, "ok": not any(e.startswith("FIRST") for e in errors), "items": sum(1 for c in cve_list if "epss" in c)})

    data = {"generated": now.isoformat().replace("+00:00", "Z"), "windowDays": a.days, "minCvss": MIN_CVSS,
            "cves": cve_list, "kev": kev_list, "news": uniq, "attacks": attacks, "sources": status, "errors": errors}
    import os
    os.makedirs(a.out, exist_ok=True)
    with open(os.path.join(a.out, "data.json"), "w") as f:
        json.dump(data, f, separators=(",", ":"))
    flat = export_flat(data, a.out)
    if a.export:
        export_public(flat, data, a.export)
    if a.template:
        tpl = open(a.template).read()
        blob = json.dumps(data, separators=(",", ":")).replace("</", "<\\/")
        open(os.path.join(a.out, "index.html"), "w").write(tpl.replace("/*__DATA__*/null", blob))
    print(f"CVEs>={MIN_CVSS}: {len(cve_list)}  KEV adds: {len(kev_list)}  news: {len(uniq)}  attack sources: {len(attacks)}  errors: {len(errors)}")
    for s in status:
        print(("OK  " if s["ok"] else "FAIL"), s["source"], s.get("items", ""), s.get("error", ""))


if __name__ == "__main__":
    main()
