"""Collect cryptography-related security incidents from news feeds for the Post-Quantum Playbook map.

Keeps headlines about stolen or leaked keys, certificate and PKI abuse, broken or weak cryptography,
and quantum / post-quantum news. Tags each item with a type and, where the text names one, a country.
Writes data/crypto-incidents.json. Standard library only.

Usage:
  python scripts/update_crypto_incidents.py                 # fetch the live feeds
  python scripts/update_crypto_incidents.py --file a.xml    # test with saved feeds
"""
import argparse
import datetime as dt
import email.utils
import hashlib
import html
import json
import re
import sys
import urllib.request
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "data" / "crypto-incidents.json"
UA = "Mozilla/5.0 (compatible; pqplaybook-feed/1.0; +https://github.com/ramon-hub/pqplaybook)"
KEEP_DAYS = 180
SOURCES = [
    {"name": "BleepingComputer", "url": "https://www.bleepingcomputer.com/feed/"},
    {"name": "The Record", "url": "https://therecord.media/feed"},
    {"name": "SecurityWeek", "url": "https://www.securityweek.com/feed/"},
    {"name": "The Hacker News", "url": "https://feeds.feedburner.com/TheHackersNews"},
    {"name": "Security.nl", "url": "https://www.security.nl/rss/headlines.xml"},
]

# Types, checked in this order. Each matches the headline (and for some, the summary).
TYPES = [
    ("Quantum & PQC", r"post[- ]?quantum|quantum[- ](safe|computer|computing|attack|threat|resistant|proof)|\bpqc\b|ml-kem|ml-dsa|kyber|dilithium|q-day|harvest[- ]now|quantumveilig|quantumcomputer"),
    ("Keys & secrets", r"(signing|private|encryption|master|root|api|ssh|crypto(graphic)?)[- ]keys?\b|keys? (stolen|leaked|exposed|compromised)|(stolen|leaked|exposed|hardcoded|hard-coded) (keys?|secrets?|credentials and keys)|secrets? (leak|exposed|sprawl)|token forg|forged tokens?|sleutels? (gestolen|gelekt|uitgelekt)|privésleutel|private sleutel"),
    ("Certificates & PKI", r"certificat\w* (authority|abuse|stolen|forged|fake|fraudulent|rogue|revok\w*|expired|compromise\w*|mis-?issu\w*)|(stolen|forged|fake|fraudulent|rogue|expired|revoked) certificat\w*|code[- ]signing|\bpki\b|root ca\b|\bca\b (breach|hack|compromise)|tls certificat\w*|ssl certificat\w*|certificaat|certificaten"),
    ("Broken crypto", r"(encryption|cryptograph\w*|crypto) (flaw|bug|bypass|weakness|broken|vulnerab\w*|backdoor|downgrade)|(weak|broken|flawed|faulty) (encryption|cryptograph\w*|random|rng|keys?)|\b(md5|sha-?1)\b|padding oracle|downgrade attack|rsa (flaw|key|keys|factor\w*)|\becdsa\b|nonce reuse|side[- ]channel|decrypt(ed|s|ion)? (tool|flaw|key)|versleuteling (gekraakt|lek|zwak)"),
]
TYPES = [(n, re.compile(p, re.I)) for n, p in TYPES]
# Headlines that only look like crypto news: cryptocurrency, product launches, opinion.
SKIP = re.compile(r"bitcoin|ethereum|crypto(currency| exchange| wallet| scam| mining| miner)|memecoin|webinar|podcast|sponsored|how to|best .* for|review:|\bdeal\b|funding|raises \$|acquir|launches|partners with", re.I)

# Countries: ISO 3166 numeric code (as used by world-atlas), then names and adjectives (EN + NL).
COUNTRIES = {
    "840": "United States|U\\.S\\.|\\bUS\\b|USA|American|Amerikaanse?|Verenigde Staten|FBI|CISA|Pentagon",
    "826": "United Kingdom|\\bUK\\b|Britain|British|England|Scotland|Wales|Brits|Britse|Engelse|NHS|NCSC",
    "528": "Netherlands|Dutch|Nederland|Nederlandse?|Amsterdam|Rotterdam|Den Haag|Utrecht",
    "056": "Belgium|Belgian|België|Belgische?",
    "276": "Germany|German|Duitsland|Duitse",
    "250": "France|French|Frankrijk|Franse",
    "724": "Spain|Spanish|Spanje|Spaanse",
    "380": "Italy|Italian|Italië|Italiaanse",
    "616": "Poland|Polish|Polen|Poolse",
    "752": "Sweden|Swedish|Zweden|Zweedse",
    "578": "Norway|Norwegian|Noorwegen|Noorse",
    "246": "Finland|Finnish|Finse",
    "208": "Denmark|Danish|Denemarken|Deense",
    "233": "Estonia|Estonian|Estland|Estse",
    "428": "Latvia|Latvian|Letland",
    "440": "Lithuania|Lithuanian|Litouwen",
    "372": "Ireland|Irish|Ierland|Ierse",
    "756": "Switzerland|Swiss|Zwitserland|Zwitserse",
    "040": "Austria|Austrian|Oostenrijk",
    "620": "Portugal|Portuguese|Portugese",
    "203": "Czech|Tsjechi",
    "642": "Romania|Romanian|Roemeni",
    "300": "Greece|Greek|Griekenland|Griekse",
    "348": "Hungary|Hungarian|Hongarije",
    "804": "Ukraine|Ukrainian|Oekraïne|Oekraïense",
    "643": "Russia|Russian|Rusland|Russische",
    "156": "China|Chinese",
    "392": "Japan|Japanese|Japanse",
    "410": "South Korea|Korean|Zuid-Korea",
    "408": "North Korea|North Korean|Noord-Korea|Lazarus",
    "158": "Taiwan|Taiwanese",
    "356": "India|Indian|Indiase",
    "586": "Pakistan|Pakistani",
    "364": "Iran|Iranian|Iraanse",
    "376": "Israel|Israeli|Israëlische",
    "682": "Saudi Arabia|Saudi",
    "784": "United Arab Emirates|\\bUAE\\b|Emirati|Dubai|Abu Dhabi",
    "792": "Turkey|Türkiye|Turkish|Turkije|Turkse",
    "818": "Egypt|Egyptian",
    "710": "South Africa|South African|Zuid-Afrika",
    "566": "Nigeria|Nigerian",
    "404": "Kenya|Kenyan",
    "124": "Canada|Canadian|Canadese|Alberta|Ontario|Quebec",
    "484": "Mexico|Mexican|Mexicaanse",
    "076": "Brazil|Brazilian|Brazilië|Braziliaanse",
    "032": "Argentina|Argentin",
    "036": "Australia|Australian|Australië|Australische",
    "554": "New Zealand",
    "702": "Singapore",
    "360": "Indonesia|Indonesian",
    "608": "Philippines|Filipino",
    "704": "Vietnam|Vietnamese",
    "764": "Thailand|Thai\\b",
    "458": "Malaysia|Malaysian",
}
COUNTRIES = [(c, re.compile(r"(?<![\w-])(" + p + r")(?![\w-])")) for c, p in COUNTRIES.items()]

# The five cases from the article, pinned on the map.
HISTORY = [
    {"id": "h-flame", "date": "2012-05-28", "country": "364", "type": "Broken crypto", "history": True,
     "title": "Flame malware signs fake Windows Updates using an MD5 collision",
     "url": "https://www.microsoft.com/en-us/msrc/blog/2012/06/flame-malware-collision-attack-explained/"},
    {"id": "h-diginotar", "date": "2011-08-29", "country": "528", "type": "Certificates & PKI", "history": True,
     "title": "Dutch CA DigiNotar breached; fake Google certificate used against users in Iran",
     "url": "https://zoek.officielebekendmakingen.nl/blg-191225.pdf"},
    {"id": "h-roca", "date": "2017-11-03", "country": "233", "type": "Broken crypto", "history": True,
     "title": "ROCA flaw in Infineon RSA keys: Estonia blocks 760,000 ID card certificates",
     "url": "https://www.cert.europa.eu/publications/security-advisories/2017-023/"},
    {"id": "h-equifax", "date": "2017-09-07", "country": "840", "type": "Certificates & PKI", "history": True,
     "title": "Equifax breach went unseen while an expired certificate disabled traffic monitoring",
     "url": "https://oversight.house.gov/wp-content/uploads/2018/12/Equifax-Report.pdf"},
    {"id": "h-nvidia", "date": "2022-03-05", "country": "840", "type": "Keys & secrets", "history": True,
     "title": "Nvidia's leaked code-signing keys used to sign malware, years after the certificates expired",
     "url": "https://www.bleepingcomputer.com/news/security/malware-now-using-nvidias-stolen-code-signing-certificates/"},
]


def clean(s):
    s = html.unescape(re.sub(r"<[^>]+>", " ", s or ""))
    return re.sub(r"\s+", " ", s).strip()


def parse_date(s):
    if not s:
        return None
    try:
        d = email.utils.parsedate_to_datetime(s)
    except (TypeError, ValueError):
        try:
            d = dt.datetime.fromisoformat(s.strip().replace("Z", "+00:00"))
        except ValueError:
            return None
    if d.tzinfo is None:
        d = d.replace(tzinfo=dt.timezone.utc)
    return d.astimezone(dt.timezone.utc)


def read_feed(xml_bytes, source):
    root = ET.fromstring(xml_bytes)
    ns = {"a": "http://www.w3.org/2005/Atom"}
    items = []
    for it in root.iter("item"):
        items.append((it.findtext("title"), it.findtext("link"), it.findtext("pubDate") or it.findtext("{http://purl.org/dc/elements/1.1/}date"), it.findtext("description")))
    for it in root.iter("{http://www.w3.org/2005/Atom}entry"):
        link = it.find("a:link", ns)
        items.append((it.findtext("a:title", namespaces=ns), link.get("href") if link is not None else None,
                      it.findtext("a:updated", namespaces=ns) or it.findtext("a:published", namespaces=ns), it.findtext("a:summary", namespaces=ns)))
    out = []
    for title, link, date, summary in items:
        title, summary, d = clean(title), clean(summary)[:600], parse_date(date)
        if title and link and d:
            out.append({"title": title, "url": link.strip(), "date": d, "summary": summary, "source": source})
    return out


def classify(item):
    title, text = item["title"], item["title"] + " " + item["summary"]
    if SKIP.search(title):
        return None
    for name, rx in TYPES:
        # Keys and quantum may come from the summary too; the rest must be in the headline.
        if rx.search(title) or (name in ("Keys & secrets", "Quantum & PQC") and rx.search(text) and re.search(r"breach|hack|attack|stolen|leak|exposed|compromis|warn", title, re.I)):
            return name
    return None


def country_of(item):
    for part in (item["title"], item["summary"]):
        for code, rx in COUNTRIES:
            if rx.search(part):
                return code
    return None


def fetch(url):
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    with urllib.request.urlopen(req, timeout=25) as r:
        return r.read()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--file", nargs="*", help="saved feed files to read instead of the live feeds")
    args = ap.parse_args()
    now = dt.datetime.now(dt.timezone.utc)
    old = {}
    if OUT.exists():
        try:
            old = {i["id"]: i for i in json.loads(OUT.read_text("utf-8")).get("items", []) if not i.get("history")}
        except (ValueError, KeyError):
            old = {}

    raw, failed = [], []
    if args.file:
        for f in args.file:
            raw += read_feed(Path(f).read_bytes(), Path(f).stem)
    else:
        for s in SOURCES:
            try:
                got = read_feed(fetch(s["url"]), s["name"])
                print(f"  {s['name']}: {len(got)} items")
                raw += got
            except Exception as e:  # one source down must not stop the rest
                print(f"  {s['name']}: FAILED ({e})")
                failed.append(s["name"])

    new = 0
    for it in raw:
        kind = classify(it)
        if not kind:
            continue
        iid = hashlib.sha1(it["url"].encode()).hexdigest()[:12]
        if iid in old:
            continue
        old[iid] = {"id": iid, "date": it["date"].strftime("%Y-%m-%dT%H:%M+00:00"), "title": it["title"], "url": it["url"],
                    "source": it["source"], "type": kind, "country": country_of(it)}
        new += 1

    cutoff = now - dt.timedelta(days=KEEP_DAYS)
    live = [i for i in old.values() if (parse_date(i["date"]) or now) >= cutoff]
    live.sort(key=lambda i: i["date"], reverse=True)
    data = {"updated": now.strftime("%Y-%m-%dT%H:%M+00:00"), "keep_days": KEEP_DAYS,
            "sources": [s["name"] for s in SOURCES], "failed_sources": failed, "items": HISTORY + live}
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(data, ensure_ascii=False, indent=1) + "\n", "utf-8")
    print(f"{len(raw)} feed items, {new} new crypto incidents, {len(live)} kept, {len(failed)} sources failed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
