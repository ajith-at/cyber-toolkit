// Package vulnerabilities: OSV.dev client plus pure helpers (manifest parsing, version order, CVSS 3.x, grouping).
// api.osv.dev reflects the page origin in Access-Control-Allow-Origin and needs no key.
// Only package names and versions (or advisory IDs) are ever sent; manifest files are parsed here in the browser.
import { NetError } from './net.js';

export const OSV_API = 'https://api.osv.dev/v1/';
export const ECOSYSTEMS = ['npm', 'PyPI', 'Go', 'Maven', 'NuGet', 'crates.io', 'RubyGems', 'Packagist', 'Pub', 'Hex'];
export const MAX_PACKAGES = 1000; // one /v1/querybatch request
export const MAX_DETAILS = 150; // advisory records fetched for a manifest
export const GHSA_RE = /^ghsa(-[23456789cfghjmpqrvwx]{4}){3}$/i;

export const osvUrl = (id) => `https://osv.dev/vulnerability/${encodeURIComponent(id)}`;
export const ghsaUrl = (id) => `https://github.com/advisories/${encodeURIComponent(id)}`;

async function call(path, body) {
  const ctl = new AbortController();
  const t = setTimeout(() => ctl.abort(), 20000);
  let res;
  try {
    res = await fetch(OSV_API + path, {
      method: body ? 'POST' : 'GET', signal: ctl.signal, referrerPolicy: 'no-referrer', credentials: 'omit',
      ...(body ? { headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) } : {}),
    });
  } catch (e) {
    if (e.name === 'AbortError') throw new NetError('timeout', 'OSV.dev took too long to answer.');
    throw new NetError('network', 'OSV.dev could not be reached. Check your connection or try again later.');
  } finally { clearTimeout(t); }
  if (res.status === 404) return null;
  if (!res.ok) throw new NetError('http', `OSV.dev answered with HTTP ${res.status}.`, res.status);
  try { return await res.json(); } catch { throw new NetError('parse', 'OSV.dev sent something that was not JSON.'); }
}

/** One advisory by ID (GHSA, PYSEC, GO, RUSTSEC, CVE…). Null when unknown. */
export const osvVuln = (id) => call(`vulns/${encodeURIComponent(id)}`);

/** Full advisories for one package version. */
export async function osvQuery(pkg) {
  const j = await call('query', { package: { name: pkg.name, ecosystem: pkg.ecosystem }, version: pkg.version });
  return Array.isArray(j?.vulns) ? j.vulns : [];
}

/** Advisory IDs for many package versions (one request per 1000). Returns an array of ID arrays, in order. */
export async function osvBatch(pkgs) {
  const out = [];
  for (let i = 0; i < pkgs.length; i += MAX_PACKAGES) {
    const chunk = pkgs.slice(i, i + MAX_PACKAGES);
    const j = await call('querybatch', { queries: chunk.map((p) => ({ package: { name: p.name, ecosystem: p.ecosystem }, version: p.version })) });
    const results = Array.isArray(j?.results) ? j.results : [];
    chunk.forEach((_, k) => out.push((results[k]?.vulns || []).map((v) => v.id).filter(Boolean)));
  }
  return out;
}

/** Fetch advisory records with limited concurrency. Missing or failed ones map to null. */
export async function osvVulns(ids, concurrency = 8) {
  const map = new Map();
  let next = 0;
  const worker = async () => {
    while (next < ids.length) {
      const id = ids[next++];
      try { map.set(id, await osvVuln(id)); } catch { map.set(id, null); }
    }
  };
  await Promise.all(Array.from({ length: Math.min(concurrency, ids.length) }, worker));
  return map;
}

// ---------- versions ----------
const tokens = (v) => String(v).toLowerCase().replace(/^v(?=\d)/, '').split('+')[0].match(/\d+|[a-z]+/g) || [];

/** Loose version order that works for semver, PEP 440 and most ecosystems: -1, 0 or 1. */
export function compareVersions(a, b) {
  const x = tokens(a), y = tokens(b);
  for (let i = 0; i < Math.max(x.length, y.length); i++) {
    const p = x[i], q = y[i];
    if (p === q) continue;
    const pn = p != null && /^\d/.test(p), qn = q != null && /^\d/.test(q);
    if (p == null) return qn ? -1 : 1; // 1.0 < 1.0.1, but 1.0 > 1.0rc1
    if (q == null) return pn ? 1 : -1;
    if (pn && qn) { const d = Number(p) - Number(q); if (d) return d < 0 ? -1 : 1; continue; }
    if (pn !== qn) return pn ? 1 : -1; // release number beats a pre-release tag
    return p < q ? -1 : 1;
  }
  return 0;
}

const normName = (eco, n) => (eco === 'PyPI' ? n.toLowerCase().replace(/[-_.]+/g, '-') : eco === 'Go' || eco === 'npm' ? n : n.toLowerCase());

/** The version that fixes this advisory for the given package version, or null. */
export function fixedFor(vuln, pkg) {
  const want = normName(pkg.ecosystem, pkg.name);
  const fixes = [];
  for (const a of Array.isArray(vuln?.affected) ? vuln.affected : []) {
    if (a?.package?.ecosystem && a.package.ecosystem.split(':')[0] !== pkg.ecosystem) continue;
    if (a?.package?.name && normName(pkg.ecosystem, a.package.name) !== want) continue;
    for (const r of Array.isArray(a.ranges) ? a.ranges : []) {
      if (r?.type === 'GIT') continue;
      let introduced = null;
      for (const ev of Array.isArray(r.events) ? r.events : []) {
        if (ev.introduced != null) introduced = ev.introduced;
        if (ev.fixed != null) {
          fixes.push(ev.fixed);
          const inRange = (introduced === '0' || introduced == null || compareVersions(pkg.version, introduced) >= 0) && compareVersions(pkg.version, ev.fixed) < 0;
          if (inRange) return ev.fixed;
        }
      }
    }
  }
  const later = fixes.filter((f) => compareVersions(f, pkg.version) > 0).sort(compareVersions);
  return later[0] || null;
}

// ---------- severity ----------
const W = {
  AV: { N: 0.85, A: 0.62, L: 0.55, P: 0.2 }, AC: { L: 0.77, H: 0.44 }, UI: { N: 0.85, R: 0.62 },
  CIA: { H: 0.56, L: 0.22, N: 0 },
};
const roundUp = (x) => { const i = Math.round(x * 100000); return i % 10000 === 0 ? i / 100000 : (Math.floor(i / 10000) + 1) / 10; };

/** CVSS 3.0 / 3.1 base score from a vector string, or null. */
export function cvss3Score(vector) {
  const m = /^CVSS:3\.[01]\/(.+)$/.exec(String(vector || '').trim());
  if (!m) return null;
  const v = Object.fromEntries(m[1].split('/').map((p) => p.split(':')));
  const changed = v.S === 'C';
  const pr = { N: 0.85, L: changed ? 0.68 : 0.62, H: changed ? 0.5 : 0.27 }[v.PR];
  const [av, ac, ui, c, i, a] = [W.AV[v.AV], W.AC[v.AC], W.UI[v.UI], W.CIA[v.C], W.CIA[v.I], W.CIA[v.A]];
  if ([av, ac, ui, c, i, a, pr].some((x) => x == null) || !['U', 'C'].includes(v.S)) return null;
  const iss = 1 - (1 - c) * (1 - i) * (1 - a);
  const impact = changed ? 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 : 6.42 * iss;
  if (impact <= 0) return 0;
  const expl = 8.22 * av * ac * pr * ui;
  return roundUp(Math.min(changed ? 1.08 * (impact + expl) : impact + expl, 10));
}

const bandOf = (s) => (s >= 9 ? 'CRITICAL' : s >= 7 ? 'HIGH' : s >= 4 ? 'MEDIUM' : s > 0 ? 'LOW' : 'NONE');
export const SEVERITY_ORDER = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'NONE', null];

/** { level: 'CRITICAL'|'HIGH'|'MEDIUM'|'LOW'|'NONE'|null, score, vector } for an OSV record. */
export function severityOfVuln(v) {
  let score = null, vector = null;
  for (const s of Array.isArray(v?.severity) ? v.severity : []) {
    if (/^CVSS_V3/.test(s?.type)) { const n = cvss3Score(s.score); if (n != null) { score = n; vector = s.score; break; } }
    if (!vector && s?.score) vector = s.score;
  }
  const labels = [v?.database_specific?.severity, ...(Array.isArray(v?.affected) ? v.affected.map((a) => a?.database_specific?.severity || a?.ecosystem_specific?.severity) : [])]
    .filter((x) => typeof x === 'string').map((x) => x.toUpperCase().replace('MODERATE', 'MEDIUM').replace('IMPORTANT', 'HIGH'));
  const label = labels.find((x) => SEVERITY_ORDER.includes(x)) || null;
  return { level: label || (score != null ? bandOf(score) : null), score, vector };
}

export const worstSeverity = (levels) => SEVERITY_ORDER.find((s) => levels.includes(s)) ?? null;

/** Drop advisories that are aliases of one already kept (OSV lists GHSA and PYSEC copies of the same issue). GHSA first. */
export function dedupeVulns(vulns) {
  const rank = (v) => (/^GHSA-/.test(v.id) ? 0 : /^CVE-/.test(v.id) ? 2 : 1);
  const seen = new Set();
  const out = [];
  for (const v of [...vulns].sort((a, b) => rank(a) - rank(b) || String(a.id).localeCompare(String(b.id)))) {
    const ids = [v.id, ...(Array.isArray(v.aliases) ? v.aliases : [])];
    if (ids.some((x) => seen.has(x))) { ids.forEach((x) => seen.add(x)); continue; }
    ids.forEach((x) => seen.add(x));
    out.push(v);
  }
  return out;
}

/** Highest of several fixed versions: upgrading to it clears every advisory that has a fix. */
export const upgradeTarget = (fixes) => fixes.filter(Boolean).sort(compareVersions).pop() || null;

// ---------- input parsing ----------
/** "lodash@4.17.15", "@scope/pkg@1.0.0", "requests==2.31.0", "golang.org/x/text@v0.3.7", "lodash 4.17.15". */
export function parsePackageSpec(raw) {
  const s = String(raw || '').trim();
  let name, version;
  const eq = /^(.+?)\s*===?\s*(\S+)$/.exec(s);
  const sp = /^(\S+)\s+(\S+)$/.exec(s);
  const at = s.lastIndexOf('@');
  if (eq) [, name, version] = eq;
  else if (sp) [, name, version] = sp;
  else if (at > 0) { name = s.slice(0, at); version = s.slice(at + 1); }
  name = (name || '').trim(); version = (version || '').trim();
  if (!name || !version || /\s/.test(name) || /[@\s]/.test(version)) return null;
  return { name, version };
}

const EXACT = /^(?:[=v]|\^|~)?\s*(\d+(?:\.\d+){0,3}(?:[-.+]?[0-9A-Za-z.-]+)?)$/;

function fromPackageJson(j) {
  const packages = [], skipped = [];
  for (const field of ['dependencies', 'devDependencies', 'optionalDependencies']) {
    for (const [name, spec] of Object.entries(j[field] || {})) {
      const m = typeof spec === 'string' ? EXACT.exec(spec.trim()) : null;
      if (m) packages.push({ name, version: m[1], ecosystem: 'npm', note: /^[\^~]/.test(spec.trim()) ? `Range ${spec.trim()}, checked at its lowest version` : null });
      else skipped.push({ name, spec: String(spec), reason: 'Not a fixed version' });
    }
  }
  return { kind: 'package.json', packages, skipped };
}

function fromPackageLock(j) {
  const packages = [], skipped = [];
  if (j.packages && typeof j.packages === 'object') {
    for (const [key, p] of Object.entries(j.packages)) {
      if (!key || !key.includes('node_modules/')) continue;
      const name = p?.name || key.slice(key.lastIndexOf('node_modules/') + 13);
      if (p?.link || !p?.version) { skipped.push({ name, spec: p?.resolved || '', reason: 'Linked or no version' }); continue; }
      packages.push({ name, version: p.version, ecosystem: 'npm' });
    }
  } else {
    const walk = (deps) => {
      for (const [name, p] of Object.entries(deps || {})) {
        if (p?.version && EXACT.test(p.version)) packages.push({ name, version: p.version, ecosystem: 'npm' });
        else skipped.push({ name, spec: String(p?.version || ''), reason: 'Not a fixed version' });
        walk(p?.dependencies);
      }
    };
    walk(j.dependencies);
  }
  return { kind: 'package-lock.json', packages, skipped };
}

function fromRequirements(text) {
  const packages = [], skipped = [];
  const lines = text.replace(/\\\r?\n/g, ' ').split(/\r?\n/);
  for (let line of lines) {
    line = line.replace(/(^|\s)#.*$/, '').replace(/\s--hash[= ]\S+/g, '').trim();
    if (!line || line.startsWith('-')) continue;
    const spec = line.split(';')[0].trim();
    const m = /^([A-Za-z0-9][A-Za-z0-9._-]*)\s*(\[[^\]]*\])?\s*(.*)$/.exec(spec);
    if (!m || !/^([=<>~!].*)?$/.test(m[3].trim())) continue;
    const pin = /^===?\s*([^\s,*]+)$/.exec(m[3].trim());
    if (pin) packages.push({ name: m[1], version: pin[1], ecosystem: 'PyPI' });
    else skipped.push({ name: m[1], spec: m[3].trim() || 'any', reason: 'Not pinned with ==' });
  }
  return { kind: 'requirements.txt', packages, skipped };
}

function fromGoMod(text) {
  const packages = [], skipped = [];
  let inBlock = false;
  for (let line of text.split(/\r?\n/)) {
    line = line.replace(/\/\/.*$/, '').trim();
    if (!line) continue;
    if (/^require\s*\($/.test(line)) { inBlock = true; continue; }
    if (inBlock && line === ')') { inBlock = false; continue; }
    const m = inBlock ? /^(\S+)\s+(v\S+)$/.exec(line) : /^require\s+(\S+)\s+(v\S+)$/.exec(line);
    if (m) packages.push({ name: m[1], version: m[2], ecosystem: 'Go' });
  }
  return { kind: 'go.mod', packages, skipped };
}

const dedupePkgs = (list) => {
  const seen = new Set();
  return list.filter((p) => { const k = `${p.ecosystem}|${p.name}|${p.version}`; if (seen.has(k)) return false; seen.add(k); return true; });
};

/** Work out the manifest type (from the file name when given, else the content) and list pinned packages. */
export function parseManifest(text, filename = '') {
  const s = String(text || '');
  const f = filename.toLowerCase().split(/[\\/]/).pop();
  let r = null;
  const json = () => { try { return JSON.parse(s); } catch { return undefined; } };
  if (f === 'package-lock.json' || f === 'npm-shrinkwrap.json' || f === 'package.json' || (!f && /^\s*\{/.test(s))) {
    const j = json();
    if (j === undefined || !j || typeof j !== 'object') return { error: 'That JSON could not be read.' };
    r = j.lockfileVersion != null || (j.packages && typeof j.packages === 'object') ? fromPackageLock(j)
      : (j.dependencies || j.devDependencies || j.optionalDependencies) ? fromPackageJson(j) : null;
    if (!r) return { error: 'No dependencies found in that JSON.' };
  } else if (f === 'go.mod' || (!f && /^\s*(module|require)\s/m.test(s) && /\sv\d/.test(s))) r = fromGoMod(s);
  else if (!f || /\.txt$|\.in$/.test(f)) r = fromRequirements(s);
  else return { error: 'Supported files: package.json, package-lock.json, requirements.txt and go.mod.' };
  r.packages = dedupePkgs(r.packages);
  if (!r.packages.length && !r.skipped.length) return { error: 'No packages found. Paste a package.json, package-lock.json, requirements.txt or go.mod.' };
  r.truncated = r.packages.length > MAX_PACKAGES;
  r.packages = r.packages.slice(0, MAX_PACKAGES);
  return r;
}
