// Routing (RIPEstat) and Tor relay (Onionoo) signals for IP lookup. Both keyless and CORS-enabled (issue #39).
import { fetchJson } from './net.js';

const RIPESTAT = 'https://stat.ripe.net/data';
const ONIONOO = 'https://onionoo.torproject.org/details';

/** Expand an IPv6 address to 8 four-digit groups so differently compressed forms compare equal. */
export function canonicalIp(ip) {
  const s = String(ip || '').trim().toLowerCase().replace(/^\[|\]$/g, '');
  if (!s.includes(':')) return s;
  const [head, tail = ''] = s.split('::');
  const h = head ? head.split(':') : [];
  const t = tail ? tail.split(':') : [];
  const groups = s.includes('::') ? [...h, ...Array(Math.max(0, 8 - h.length - t.length)).fill('0'), ...t] : h;
  return groups.map((g) => g.padStart(4, '0')).join(':');
}

/** "1.2.3.4:443" or "[2001:db8::1]:443" -> address without the port. */
export function stripPort(addr) {
  const a = String(addr || '');
  const v6 = a.match(/^\[([^\]]+)\]/);
  if (v6) return v6[1];
  return a.replace(/:\d+$/, '');
}

/** Summarise a RIPEstat prefix-overview response. */
export function parsePrefixOverview(json) {
  const d = json?.data || {};
  const asns = (d.asns || []).map((a) => ({ asn: Number(a.asn), holder: a.holder || null })).filter((a) => a.asn);
  return { announced: !!d.announced && asns.length > 0, prefix: d.announced ? d.resource || null : null, asns, block: d.block?.desc || null };
}

/** RPKI status word from a RIPEstat rpki-validation response: valid, invalid, unknown (no ROA). */
export function parseRpki(json) {
  const s = String(json?.data?.status || '').toLowerCase();
  if (s === 'valid') return 'valid';
  if (s.startsWith('invalid')) return 'invalid';
  return 'unknown';
}

/** RPKI status -> risk colour: teal valid, slate unknown, amber invalid. */
export const RPKI_STATUS = { valid: 'low', unknown: 'unknown', invalid: 'caution' };

/**
 * Onionoo searches by prefix (185.220.101.1 also matches .170), so keep only relays with this exact address.
 * Returns { kind: 'exit' | 'relay' | 'none', relays: [...] }.
 */
export function matchTor(json, ip) {
  const want = canonicalIp(ip);
  const relays = (json?.relays || []).filter((r) =>
    (r.or_addresses || []).some((a) => canonicalIp(stripPort(a)) === want) ||
    (r.exit_addresses || []).some((a) => canonicalIp(a) === want));
  if (!relays.length) return { kind: 'none', relays: [] };
  const isExit = (r) => (r.exit_addresses || []).some((a) => canonicalIp(a) === want) || (r.flags || []).includes('Exit');
  const lastSeen = relays.map((r) => r.last_seen).filter(Boolean).sort().pop() || null;
  return { kind: relays.some(isExit) ? 'exit' : 'relay', relays, lastSeen, running: relays.some((r) => r.running) };
}

/** Announced prefix, origin ASN(s) and RPKI status for the first origin. Never call for non-routable IPs. */
export async function routing(ip) {
  const po = parsePrefixOverview(await fetchJson(`${RIPESTAT}/prefix-overview/data.json?resource=${encodeURIComponent(ip)}&sourceapp=cyber-toolkit`, { timeout: 12000 }));
  if (!po.announced) return { ...po, rpki: null };
  let rpki = 'unknown'; let rpkiError = null;
  try {
    rpki = parseRpki(await fetchJson(`${RIPESTAT}/rpki-validation/data.json?resource=AS${po.asns[0].asn}&prefix=${encodeURIComponent(po.prefix)}&sourceapp=cyber-toolkit`, { timeout: 12000 }));
  } catch (e) { rpki = null; rpkiError = e.message; }
  return { ...po, rpki, rpkiError };
}

export async function torRelay(ip) {
  const fields = 'nickname,fingerprint,or_addresses,exit_addresses,flags,last_seen,running';
  return matchTor(await fetchJson(`${ONIONOO}?search=${encodeURIComponent(ip)}&fields=${fields}`, { timeout: 12000 }), ip);
}
