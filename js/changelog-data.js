// Feature list and changelog for Cyber Toolkit.
//
// When you ship a user-facing change: bump BUILD, prepend a matching entry
// to CHANGELOG (newest first), and update the Feature list if the tools changed.
// Test-only or docs-only merges are not builds (for example PRs #40 and #43).
// Dates are Melbourne calendar dates of the merge (or the original v0.1 commit).

export const BUILD = 21;

const MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];

/** Format an ISO date (YYYY-MM-DD) as "2 Dec 2026". */
export function formatDate(iso) {
  const [y, m, d] = iso.split('-').map(Number);
  return `${d} ${MONTHS[m - 1]} ${y}`;
}

export function changelogLabel(build = BUILD) {
  return `Changelog · Build #${build}`;
}

// Groups and module ids are checked in tests/unit.test.mjs against js/registry.js.
export const FEATURES = [
  {
    title: 'IP addresses',
    modules: ['ip-lookup', 'bulk-ip', 'open-ports', 'blocklists'],
    items: [
      'IP lookup: organisation, network range, country, abuse contact and reverse DNS (RDAP and DNS-over-HTTPS), plus who announces the IP today with its RPKI status (RIPEstat) and a Tor relay or exit flag (Onionoo).',
      'Bulk IP lookup: paste a messy list, cleaned with Extract indicators, then country, ASN, reverse DNS and private / reserved / bogon flags for each unique address. No API key. Capped at 100 IPs.',
      'Open ports & CVEs: ports, software, tags and known CVEs from Shodan InternetDB, ranked by FIRST EPSS exploit likelihood.',
      'Mail blocklists: SpamCop, Barracuda, PSBL, Mailspike and UCEPROTECT Level 1, checked over DNS-over-HTTPS. Spamhaus is a link only, because it does not answer public resolvers.',
    ],
  },
  {
    title: 'Domains, DNS and certificates',
    modules: ['domain-lookup', 'dns-email', 'certificates'],
    items: [
      'Domain lookup: registrar, created and expiry dates, age (with a caution if it is under 90 days old), nameservers, registry status and DNSSEC.',
      'DNS & email security: A, AAAA, MX, NS and TXT records, an SPF and DMARC grade, plus MTA-STS, TLS-RPT, BIMI and a probe of common DKIM selectors.',
      'Certificates: public Certificate Transparency logs (Cert Spotter), including subdomains those certificates reveal.',
    ],
  },
  {
    title: 'Reputation, vulnerabilities and email',
    modules: ['reputation', 'cve-lookup', 'kev-feed', 'software-support', 'package-vulns', 'email-headers', 'breach-check'],
    items: [
      'Reputation: one-click links to VirusTotal, AbuseIPDB, Shodan, URLScan, Cisco Talos, AlienVault OTX and MalwareBazaar.',
      'CVE lookup: description, CVSS, weakness (CWE), affected products and references, with CISA known-exploited status and FIRST EPSS.',
      'KEV feed: the newest additions to CISA\'s Known Exploited Vulnerabilities catalogue, with due dates and ransomware flags. Search by vendor, product or CVE ID.',
      'Software support: whether a product and version still gets security updates, with support and end-of-life dates and the latest release (endoflife.date).',
      'Package vulnerabilities: known advisories for a package version or a package.json, package-lock.json, requirements.txt or go.mod (OSV.dev), with severity and the version that fixes them. Paste a GHSA ID for the full advisory.',
      'Email headers: hop timeline with delays, SPF, DKIM and DMARC results, sender mismatches, and the IPs and domains involved.',
      'Password breach check: Have I Been Pwned (Pwned Passwords). Only a 5-character hash prefix is sent (k-anonymity).',
    ],
  },
  {
    title: 'Utilities and export',
    modules: ['encoding', 'ioc-extract'],
    items: [
      'Hash & encode: hash text or a file (MD5 to SHA-512), plus Base64, URL, hex and HTML encoding, and defang or refang.',
      'Extract indicators: pull IPs, domains, URLs, emails and file hashes from pasted text, including defanged ones, and copy them plain, defanged or refanged.',
      'Copy results as Markdown or download them as JSON from the summary card.',
      'Smart input recognises IPv4 and IPv6 addresses, domains, URLs, email addresses, MD5/SHA-1/SHA-256 hashes, CVE IDs and GHSA advisory IDs, and restores defanged input such as hxxp and [.] .',
    ],
  },
];

// Newest first. `pr` is a pull request number, or an array of numbers.
export const CHANGELOG = [
  {
    build: 21,
    date: '2027-01-01',
    pr: 79,
    summary: 'Added Software support: search for a product and optionally enter a version to see its release cycle, support and end-of-life dates, latest release and other release cycles from endoflife.date. No API key.',
  },
  {
    build: 20,
    date: '2026-12-29',
    pr: 74,
    summary: 'Added KEV feed: the 20 newest additions to CISA\'s Known Exploited Vulnerabilities catalogue, with due dates, ransomware flags and required actions. Search the whole catalogue by vendor, product or CVE ID and open any entry in CVE lookup. No API key.',
  },
  {
    build: 19,
    date: '2026-12-24',
    pr: 73,
    summary: 'Added Bulk IP lookup: paste a messy list of addresses, cleaned with Extract indicators, and look up country, ASN, reverse DNS and private / reserved / bogon flags for each unique IP. No API key. Lists are capped at 100.',
  },
  {
    build: 18,
    date: '2026-12-11',
    pr: 68,
    summary: 'IP lookup now shows who announces the IP on the internet today (origin AS and prefix) with its RPKI status from RIPEstat, and flags Tor relays and exits from the Tor Project\'s Onionoo list. A Tor exit or an RPKI-invalid route raises the status to Caution. No API key.',
  },
  {
    build: 17,
    date: '2026-12-04',
    pr: [63, 64],
    summary: 'Added Package vulnerabilities, which checks a package version or a dependency manifest against OSV.dev, with no API key, and looks up GHSA advisory IDs from the search box. Also fixed the changelog link being clipped on shorter laptop screens, and added cache-busting so a fresh deploy is picked up without a hard reload.',
  },
  {
    build: 16,
    date: '2026-12-02',
    pr: 62,
    summary: 'Added this feature list and changelog, with a build number for each shipped update, linked under Source on GitHub.',
  },
  {
    build: 15,
    date: '2026-12-02',
    pr: 59,
    summary: 'Added Mail blocklists, which checks a public IPv4 address against common DNS-based spam lists over DNS-over-HTTPS, with no API key.',
  },
  {
    build: 14,
    date: '2026-11-27',
    pr: 56,
    summary: 'DNS & email security now reports newer mail protections: MTA-STS, TLS-RPT, BIMI and a best-effort check of common DKIM selectors.',
  },
  {
    build: 13,
    date: '2026-11-20',
    pr: 53,
    summary: 'Added CVE lookup, with description, CVSS, affected products, CISA known-exploited status and FIRST EPSS exploit likelihood.',
  },
  {
    build: 12,
    date: '2026-11-13',
    pr: 51,
    summary: 'Open ports & CVEs now ranks known CVEs by FIRST EPSS exploit likelihood.',
  },
  {
    build: 11,
    date: '2026-11-10',
    pr: 48,
    summary: 'Added Open ports & CVEs: ports, software, tags and known CVEs from Shodan InternetDB, with no API key.',
  },
  {
    build: 10,
    date: '2026-11-06',
    pr: 45,
    summary: 'Finished the reputation-link review: AlienVault OTX URL links and the MalwareBazaar SHA-256 path now resolve correctly.',
  },
  {
    build: 9,
    date: '2026-11-05',
    pr: 44,
    summary: 'Markdown exports now wrap values in inline code, and the app breaks out if it is loaded inside a parent frame.',
  },
  {
    build: 8,
    date: '2026-11-03',
    pr: 41,
    summary: 'Lookup results can be copied as Markdown or downloaded as JSON from the summary card.',
  },
  {
    build: 7,
    date: '2026-10-27',
    pr: 37,
    summary: 'Added Extract indicators, which pulls IPs, domains, URLs, emails and file hashes (including defanged ones) from pasted text.',
  },
  {
    build: 6,
    date: '2026-10-23',
    pr: 30,
    summary: 'Fixed the summary status so it no longer stays on "Checking" when only one tool is selected.',
  },
  {
    build: 5,
    date: '2026-10-22',
    pr: 29,
    summary: 'Renamed the podcast link to U51 Home.',
  },
  {
    build: 4,
    date: '2026-10-22',
    pr: [21, 23, 22, 24, 25, 26],
    summary: 'Released v0.2: U51 Home link, Hash & encode, Email headers, Password breach check, a fix for the page stretching too wide on phones, and corrected URLScan and Shodan reputation links.',
  },
  {
    build: 3,
    date: '2026-10-21',
    summary: 'v0.1.1 text tidy: the sidebar subtitle is just the version, error messages are a little friendlier, and a few captions were shortened.',
  },
  {
    build: 2,
    date: '2026-10-21',
    summary: 'Open sourced under the MIT licence, with a public README, and published at u51.org/toolkit/.',
  },
  {
    build: 1,
    date: '2026-10-21',
    summary: 'First release (v0.1): smart input for IPs, domains, URLs, emails and file hashes, with IP lookup, domain lookup, DNS and email security (SPF and DMARC), Certificate Transparency and reputation links.',
  },
];
