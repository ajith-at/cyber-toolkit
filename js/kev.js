// CISA Known Exploited Vulnerabilities catalogue, from CISA's official GitHub mirror (CORS *, no key).
import { NetError } from './net.js';

export const KEV_URL = 'https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json';
export const KEV_SITE = 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog';
export const KEV_CACHE = 'ctk-kev-v1';
export const KEV_TTL = 60 * 60 * 1000;
export const PAGE_SIZE = 20;

const FIELDS = ['id', 'vendor', 'product', 'name', 'added', 'due', 'ransomware', 'description', 'action'];
const str = (v) => (typeof v === 'string' ? v.trim() : '');

export function validDay(s) {
  if (typeof s !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(s)) return false;
  const d = new Date(`${s}T00:00:00Z`);
  return !isNaN(d) && d.toISOString().slice(0, 10) === s;
}

/** Normalise and sort newest first. Entries added on the same day keep the catalogue's order. */
export function parseKev(data, stored = false) {
  if (!data || !Array.isArray(data.vulnerabilities)) throw new NetError('parse', 'CISA sent a catalogue that could not be read.');
  const seen = new Set();
  const entries = [];
  for (const row of data.vulnerabilities) {
    let e;
    if (stored) {
      if (!Array.isArray(row)) continue;
      e = Object.fromEntries(FIELDS.map((f, i) => [f, str(row[i])]));
    } else {
      if (!row || typeof row !== 'object') continue;
      e = {
        id: str(row.cveID).toUpperCase(), vendor: str(row.vendorProject), product: str(row.product),
        name: str(row.vulnerabilityName), added: str(row.dateAdded), due: str(row.dueDate),
        ransomware: str(row.knownRansomwareCampaignUse), description: str(row.shortDescription), action: str(row.requiredAction),
      };
    }
    if (!/^CVE-\d{4}-\d{4,}$/.test(e.id) || !validDay(e.added) || seen.has(e.id)) continue;
    if (!validDay(e.due)) e.due = '';
    seen.add(e.id);
    entries.push(e);
  }
  if (data.vulnerabilities.length && !entries.length) throw new NetError('parse', 'CISA sent a catalogue that could not be read.');
  entries.sort((a, b) => b.added.localeCompare(a.added));
  const released = str(data.dateReleased);
  return { entries, released: released && !isNaN(new Date(released)) ? released : '' };
}

/** Every search word must appear in the vendor, product or CVE ID. Searches the whole catalogue. */
export function filterKev(entries, { query = '', vendor = '', ransomware = false } = {}) {
  const words = String(query).toLowerCase().replace(/[\u2010-\u2015]/g, '-').split(/\s+/).filter(Boolean);
  return entries.filter((e) => {
    if (vendor && e.vendor !== vendor) return false;
    if (ransomware && e.ransomware !== 'Known') return false;
    const hay = `${e.vendor} ${e.product} ${e.id}`.toLowerCase();
    return words.every((w) => hay.includes(w));
  });
}

export function vendorsOf(entries) {
  return [...new Set(entries.map((e) => e.vendor).filter(Boolean))].sort((a, b) => a.localeCompare(b, 'en-AU', { sensitivity: 'base' }));
}

export function melbourneDay(now = new Date()) {
  const p = new Intl.DateTimeFormat('en-AU', { timeZone: 'Australia/Melbourne', year: 'numeric', month: '2-digit', day: '2-digit' }).formatToParts(now);
  const get = (t) => p.find((x) => x.type === t)?.value;
  return `${get('year')}-${get('month')}-${get('day')}`;
}

export function dueStatus(due, today = melbourneDay()) {
  if (!validDay(due)) return 'Date not given';
  if (due < today) return 'Due date passed';
  if (due === today) return 'Due today';
  return 'Upcoming';
}

const fresh = (at, now) => Number.isFinite(at) && at <= now && now - at < KEV_TTL;

/** Loader with a one-hour memory and sessionStorage cache. Failures are never cached. */
export function createKevLoader({ fetchFn = (...a) => fetch(...a), storage = () => globalThis.sessionStorage, now = () => Date.now(), timeout = 20000 } = {}) {
  let memory = null;
  let pending = null;

  const readCache = () => {
    const t = now();
    if (memory && fresh(memory.at, t)) return memory;
    try {
      const s = storage();
      const raw = s?.getItem(KEV_CACHE);
      if (raw) {
        const c = JSON.parse(raw);
        if (c && fresh(c.at, t)) {
          memory = { at: c.at, data: parseKev(c, true) };
          return memory;
        }
        s.removeItem(KEV_CACHE);
      }
    } catch { /* storage blocked or corrupt: fetch instead */ }
    return null;
  };

  async function download() {
    const ctl = new AbortController();
    const timer = setTimeout(() => ctl.abort(), timeout);
    try {
      const res = await fetchFn(KEV_URL, { signal: ctl.signal, referrerPolicy: 'no-referrer', credentials: 'omit' });
      if (!res.ok) {
        throw new NetError('http', res.status === 429
          ? 'The catalogue service is limiting requests. Take a breather and try again in a few minutes.'
          : `The catalogue service answered with HTTP ${res.status}.`, res.status);
      }
      let json;
      try { json = await res.json(); } catch (e) {
        if (ctl.signal.aborted) throw e;
        throw new NetError('parse', 'CISA sent a catalogue that could not be read.');
      }
      const data = parseKev(json);
      memory = { at: now(), data };
      try {
        // Store compact rows to leave room in sessionStorage.
        storage()?.setItem(KEV_CACHE, JSON.stringify({
          at: memory.at, dateReleased: data.released,
          vulnerabilities: data.entries.map((e) => FIELDS.map((f) => e[f])),
        }));
      } catch {
        try { storage()?.removeItem(KEV_CACHE); } catch { /* memory cache still works */ }
      }
      return { ...data, cached: false };
    } catch (e) {
      if (e instanceof NetError) throw e;
      if (ctl.signal.aborted || e?.name === 'AbortError') throw new NetError('timeout', 'The catalogue service took too long to answer.');
      throw new NetError('network', 'The catalogue service could not be reached. Check your connection or try again later.');
    } finally { clearTimeout(timer); }
  }

  return function load({ force = false } = {}) {
    if (pending) return pending;
    if (!force) {
      const c = readCache();
      if (c) return Promise.resolve({ ...c.data, cached: true });
    }
    pending = download().finally(() => { pending = null; });
    return pending;
  };
}

export const loadKev = createKevLoader();
