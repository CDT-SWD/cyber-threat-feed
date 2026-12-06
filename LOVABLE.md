# Wiring the feed into a Lovable site

Paste this into Lovable as a prompt (edit the design wishes as you like):

---

Build a cybersecurity threat dashboard page that loads its data at runtime from this public JSON feed, which is updated every morning:

https://raw.githubusercontent.com/CDT-SWD/cyber-threat-feed/main/data/feed.json

Fetch it in the browser with `fetch()` when the page loads (no backend, no API key). Show a loading state and an error message if the fetch fails. Never hard-code or invent any data: everything shown must come from the feed, and every item must link to its `nvd`, `cisa`, `url` or `isc` link.

The JSON object has: `generated` (ISO time), `notes`, `sources` (array: source, status, items), `cves`, `kev`, `news`, `attacks`.

- `cves`: id, published, score (CVSS), severity, epss (0–1), exploited ("Yes"/"No"), products, vendors ("; "-separated), description, nvd (link).
- `kev`: id, added, due, name, vendors, score, ransomware ("Known"/"Unknown"), description, nvd, cisa.
- `news`: published, source, title, url, summary, tags ("; "-separated), vendors, countries (ISO codes, "; "-separated).
- `attacks`: ip, targets (sensors hit), reports, country (ISO code, may be null), asName, network, isc (link).

Page sections:
1. Header with "Updated <generated>" in the visitor's local time.
2. Tiles: critical CVEs (score ≥ 9) and high CVEs (7–8.9) published in the 24 hours before `generated`, KEV additions, news stories in the last 24 hours.
3. A multi-select vendor filter built from every value in the `vendors` fields, with Check Point, Cato Networks, Fortinet and Palo Alto Networks pinned at the top. It filters the CVE table, the KEV list and the news.
4. Exploited vulnerabilities (kev) table.
5. CVE table with search, sort by score / EPSS / newest, and "show more".
6. News cards with source, time, tags and a link, plus a topic filter built from the `tags` values (Ransomware, Breach, Zero-day, Nation-state, Malware, Phishing, Law enforcement, Patch, Policy, Encryption), and an "Encryption" quick button that shows only stories tagged Encryption.
7. A world map (choropleth) with two layers: "Attack sources" counting `attacks` by `country`, and "Countries named in the news" counting `news` by `countries`. Clicking a country lists its items. Include this note under the map: "Attack sources are shaded by the country each IP's network is registered in (SANS ISC), not the attacker's location. News countries are names matched in headlines." Do not animate fake attack lines.
8. Footer listing the sources from `sources`.

---

## Notes

- The file updates once a day (about 05:45 UTC). GitHub's raw file server caches for up to 5 minutes and sends `Access-Control-Allow-Origin: *`, so browsers can fetch it from any domain, including your custom domain.
- If you want lighter pages, fetch `latest.json` first and only then the list you need (`cves.json`, `news.json`, etc.).
- Your custom domain is set up in Lovable (Project settings, Domains). The feed needs nothing extra for it.
