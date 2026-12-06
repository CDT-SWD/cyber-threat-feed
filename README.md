# Cyber threat feed

A daily, verifiable cybersecurity feed, rebuilt every morning by a GitHub Action (`.github/workflows/daily-feed.yml`) and committed to `data/`. Nothing in it is written or scored by AI: every row comes from the publisher named in it and links back to the original.

## Sources

| Data | Source |
| --- | --- |
| New CVEs rated CVSS 7.0+ (last 7 days) | US National Vulnerability Database (NVD) CVE API 2.0 |
| Known exploited vulnerabilities added in the last 7 days | CISA KEV catalogue |
| Exploit probability | FIRST EPSS |
| Top 100 attacking IP addresses and their network's registered country | SANS Internet Storm Center (DShield) |
| News | NCSC UK, The Record, Krebs on Security, The Hacker News, BleepingComputer, SecurityWeek, Dark Reading, SANS ISC, Help Net Security, CyberScoop, Microsoft MSRC |

## Files (stable URLs)

Base URL once the repository is public:
`https://raw.githubusercontent.com/CDT-SWD/cyber-threat-feed/main/data/`

| File | What it holds |
| --- | --- |
| `feed.json` | Everything in one object: `generated`, `notes`, `sources`, `cves`, `kev`, `news`, `attacks` |
| `latest.json` | When the feed was built and how many rows each list has (small: poll this) |
| `cves.json` / `.csv` | `id, published, day, score, severity, cvss, scoredBy, vector, epss, epssPercentile, exploited, products, vendors, cwe, status, description, nvd` |
| `kev.json` / `.csv` | `id, added, due, name, vendor, product, score, severity, epss, vendors, ransomware, description, nvd, cisa` |
| `news.json` / `.csv` | `published, day, source, region, type, title, url, summary, tags, cves, vendors, countries` |
| `attacks.json` / `.csv` | `ip, targets (sensors hit), reports, firstSeen, lastSeen, country, asn, asName, network, isc, checked` |
| `feeds.json` / `.csv` | Which sources answered on the last run |

Lists inside a cell (`vendors`, `tags`, `cves`, `countries`, `products`) are joined with `"; "`. Times are UTC ISO 8601. Countries are ISO 3166 two-letter codes.

### How to read the fields honestly

- `vendors` on news, and `countries` on news, are keyword matches on the headline and summary. A story can name a vendor or a country in passing.
- `attacks.country` is the country the IP's network (autonomous system) is registered in, as SANS ISC reports it. It is not where the attacker is.
- `score` is the CVSS base score NVD lists as primary (NVD's own, otherwise the CNA's).

## Running it yourself

```
python3 trawl.py --out /tmp/out --prev data/news.json --export data
```

Standard library only, Python 3.9+. The Action can also be started by hand from the Actions tab (Run workflow).
