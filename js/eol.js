// Software support and end-of-life data from endoflife.date (CORS *, no key).
import { NetError } from './net.js';
import { validDay, melbourneDay } from './kev.js';

export const EOL_API = 'https://endoflife.date/api/v1/products';
export const EOL_SITE = 'https://endoflife.date/';
export const EOL_TTL = 60 * 60 * 1000;
export const WARN_DAYS = 90;

const str = (v) => (typeof v === 'string' ? v.trim() : '');
const norm = (v) => String(v ?? '').trim().toLowerCase().replace(/\s+/g, ' ');
const bool = (v) => (typeof v === 'boolean' ? v : null);
const SLUG = /^[a-z0-9][a-z0-9._-]*$/;
const NUMERIC = /^\d+(?:\.\d+)*$/;
const unreadable = () => new NetError('parse', 'endoflife.date sent data that could not be read.');

export function httpsUrl(v) {
  try {
    const u = new URL(str(v));
    return u.protocol === 'https:' ? u.href : '';
  } catch { return ''; }
}

function basic(p) {
  return {
    name: p.name,
    label: str(p.label) || p.name,
    aliases: Array.isArray(p.aliases) ? p.aliases.map(str).filter(Boolean) : [],
  };
}

export function parseProducts(data) {
  if (!data || !Array.isArray(data.result)) throw unreadable();
  const seen = new Set();
  const out = [];
  for (const p of data.result) {
    if (!p || typeof p.name !== 'string' || !SLUG.test(p.name) || seen.has(p.name)) continue;
    seen.add(p.name);
    out.push(basic(p));
  }
  if (data.result.length && !out.length) throw unreadable();
  return out;
}

function phase(isEnd, from) {
  // Keep unrecognised values recognisable as such rather than turning them into "no date".
  const missing = from == null;
  return { isEnd: bool(isEnd), from: validDay(from) ? from : '', invalid: !missing && !validDay(from) };
}

export function parseProduct(data) {
  const p = data?.result;
  if (!p || typeof p.name !== 'string' || !SLUG.test(p.name) || !Array.isArray(p.releases)) throw unreadable();
  const releases = [];
  for (const r of p.releases) {
    if (!r || !str(r.name)) continue;
    releases.push({
      name: str(r.name),
      label: str(r.label) || str(r.name),
      codename: str(r.codename),
      releaseDate: validDay(r.releaseDate) ? r.releaseDate : '',
      lts: r.isLts === true,
      eol: phase(r.isEol, r.eolFrom),
      active: phase(r.isEoas, r.eoasFrom),
      extended: phase(r.isEoes, r.eoesFrom),
      latest: str(r.latest?.name),
      latestDate: validDay(r.latest?.date) ? r.latest.date : '',
      latestLink: httpsUrl(r.latest?.link),
    });
  }
  if (p.releases.length && !releases.length) throw unreadable();
  return {
    ...basic(p),
    labels: { active: str(p.labels?.eoas) || 'Active support', eol: str(p.labels?.eol) || 'Security support', extended: str(p.labels?.eoes) || 'Extended support' },
    policy: httpsUrl(p.links?.releasePolicy),
    versionCommand: str(p.versionCommand),
    releases,
  };
}

const keys = (p) => [p.name, p.label, ...p.aliases].map(norm);
const exactProduct = (products, q) => {
  const n = norm(q);
  return products.find((p) => p.name === n) || products.find((p) => keys(p).includes(n)) || null;
};

/** "PHP 8.1" or "Microsoft Windows 11" -> product plus the remaining version. */
function combined(products, q) {
  const n = norm(q);
  if (!n || exactProduct(products, n)) return null;
  const parts = n.split(' ');
  for (let i = parts.length - 1; i > 0; i--) {
    const p = exactProduct(products, parts.slice(0, i).join(' '));
    if (p) return { product: p, version: String(q).trim().split(/\s+/).slice(i).join(' ') };
  }
  return null;
}

export function searchProducts(products, query) {
  const n = norm(query);
  if (!n) return [];
  const words = n.split(' ');
  const ranked = [];
  for (const p of products) {
    const ks = keys(p);
    let rank = -1;
    if (ks.includes(n)) rank = 0;
    else if (ks.some((k) => k.startsWith(n))) rank = 1;
    else if (words.every((w) => ks.join(' ').includes(w))) rank = 2;
    if (rank >= 0) ranked.push({ p, rank });
  }
  if (!ranked.length) {
    const c = combined(products, query);
    return c ? [c.product] : [];
  }
  ranked.sort((a, b) => a.rank - b.rank || a.p.label.localeCompare(b.p.label, 'en-AU', { sensitivity: 'base' }));
  return ranked.map((x) => x.p);
}

export function resolveProduct(products, query) {
  const q = String(query ?? '').trim();
  if (!q) return { kind: 'empty' };
  const p = exactProduct(products, q);
  if (p) return { kind: 'found', product: p, version: '' };
  const matches = searchProducts(products, q);
  const c = combined(products, q);
  if (c) return { kind: 'found', ...c };
  if (matches.length === 1) return { kind: 'found', product: matches[0], version: '' };
  return { kind: matches.length ? 'ambiguous' : 'none', matches };
}

export function matchVersion(releases, version) {
  let v = norm(version);
  if (!v) return { kind: 'all', matches: [] };
  const one = (matches) => ({ kind: matches.length === 1 ? 'found' : 'ambiguous', matches });
  const exact = releases.filter((r) => [r.name, r.label, r.codename].some((x) => x && norm(x) === v));
  if (exact.length) return one(exact);
  if (/^v\d/.test(v)) v = v.slice(1);
  v = v.replace(/^(\d+(?:\.\d+)*)\s+lts$/, '$1');
  const hyphen = v.replace(/\s*\(([^)]*)\)\s*/g, '-$1').replace(/\s+/g, ' ').trim().replace(/ /g, '-');
  const again = releases.filter((r) => norm(r.name) === v || norm(r.name) === hyphen);
  if (again.length) return one(again);

  const prefixes = [];
  for (const r of releases) {
    const n = norm(r.name);
    if (NUMERIC.test(n) && NUMERIC.test(v) && v.startsWith(n + '.')) prefixes.push(r);
  }
  if (prefixes.length) {
    const max = Math.max(...prefixes.map((r) => r.name.length));
    return one(prefixes.filter((r) => r.name.length === max));
  }
  const children = releases.filter((r) => {
    const n = norm(r.name);
    return ['.', '-', ' '].some((sep) => n.startsWith(v + sep) || n.startsWith(hyphen + sep))
      || (r.codename && norm(r.codename).split(' ')[0] === v);
  });
  if (children.length === 1 && children[0].codename && norm(children[0].codename).split(' ')[0] === v) return one(children);
  return children.length ? { kind: 'ambiguous', matches: children } : { kind: 'none', matches: [] };
}

const plural = (n) => `${n} ${n === 1 ? 'day' : 'days'}`;

/** Main status is upstream end of life. Extended support is shown separately. */
export function supportStatus(r, today = melbourneDay()) {
  if (!r) return { level: 'unknown', text: 'Unknown', detail: 'No matching release cycle.' };
  if (r.releaseDate && r.releaseDate > today) return { level: 'unknown', text: 'Unknown', detail: 'This release cycle has not been released yet.' };
  const e = r.eol;
  if (!e || e.invalid) return { level: 'unknown', text: 'Unknown', detail: 'The end-of-life information could not be read.' };
  const days = e.from ? Math.round((Date.parse(e.from) - Date.parse(today)) / 86400000) : null;
  if (e.isEnd === true || (days !== null && days < 0)) {
    return { level: 'high', text: 'End of life', detail: 'Upstream support has ended. Time to plan an upgrade.' };
  }
  if (e.isEnd !== false) return { level: 'unknown', text: 'Unknown', detail: 'endoflife.date did not say whether this release is still supported.' };
  if (days === 0) return { level: 'caution', text: 'Support ends today', detail: 'This is the end-of-life date. An upgrade should be on the menu.' };
  if (days !== null && days <= WARN_DAYS) return { level: 'caution', text: 'Support ending soon', detail: `Support ends in ${plural(days)}. Better start planning the upgrade.` };
  return {
    level: 'low', text: 'Supported',
    detail: days === null ? 'Listed as supported. No end-of-life date has been announced.' : `Supported upstream for another ${plural(days)}.`,
  };
}

export function createEolLoader({ fetchFn = (...a) => fetch(...a), storage = () => globalThis.sessionStorage, now = () => Date.now(), timeout = 15000 } = {}) {
  const memory = new Map();
  const pending = new Map();
  const fresh = (c) => c && Number.isFinite(c.at) && c.at <= now() && now() - c.at < EOL_TTL && 'data' in c;

  function load(key, url, parse, { force = false } = {}) {
    if (pending.has(key)) return pending.get(key);
    if (!force) {
      let c = memory.get(key);
      if (!fresh(c)) {
        try { c = JSON.parse(storage()?.getItem(key) || 'null'); } catch { c = null; }
      }
      if (fresh(c)) { memory.set(key, c); return Promise.resolve(c.data); }
    }
    const p = (async () => {
      const ctl = new AbortController();
      const timer = setTimeout(() => ctl.abort(), timeout);
      try {
        const res = await fetchFn(url, { signal: ctl.signal, referrerPolicy: 'no-referrer', credentials: 'omit' });
        if (!res.ok) {
          throw new NetError('http', res.status === 429
            ? 'endoflife.date is limiting requests. Take a breather and try again in a few minutes.'
            : `endoflife.date answered with HTTP ${res.status}.`, res.status);
        }
        let json;
        try { json = await res.json(); } catch (e) {
          if (ctl.signal.aborted) throw e;
          throw unreadable();
        }
        const data = parse(json);
        const c = { at: now(), data };
        memory.set(key, c);
        try { storage()?.setItem(key, JSON.stringify(c)); } catch {
          try { storage()?.removeItem(key); } catch { /* memory cache still works */ }
        }
        return data;
      } catch (e) {
        if (e instanceof NetError) throw e;
        if (ctl.signal.aborted || e?.name === 'AbortError') throw new NetError('timeout', 'endoflife.date took too long to answer.');
        throw new NetError('network', 'endoflife.date could not be reached. Check your connection or try again later.');
      } finally { clearTimeout(timer); }
    })().finally(() => pending.delete(key));
    pending.set(key, p);
    return p;
  }

  return {
    products: (opts) => load('ctk-eol-v1-products', EOL_API, parseProducts, opts),
    product(name, opts) {
      if (!SLUG.test(name)) return Promise.reject(unreadable());
      return load(`ctk-eol-v1-${name}`, `${EOL_API}/${encodeURIComponent(name)}`, parseProduct, opts);
    },
  };
}

export const eol = createEolLoader();
