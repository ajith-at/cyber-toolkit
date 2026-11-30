// Mail blocklists (DNSBLs): asks a few public spam blocklists whether a public IPv4 address is listed.
// DNSBLs answer ordinary DNS A queries for <reversed IP>.<zone>, so this goes through DNS-over-HTTPS
// (Google Public DNS, Cloudflare fallback; both send Access-Control-Allow-Origin: *). No key, no new service.
// Lists were picked because they answer public resolvers: each returned 127.0.0.x for the standard 127.0.0.2 test
// entry through both dns.google and Cloudflare (checked 1 Dec 2026). Spamhaus is a deep link only: it answers
// NXDOMAIN through Google and 127.255.255.254 ("public resolver blocked") through Cloudflare.
import { el, pill, factCard, factGrid, detailsTable, callout, extLink, mono } from '../js/ui.js';
import { ipScope, isIPv4 } from '../js/detect.js';
import { doh, fetchJson } from '../js/net.js';

export const DNSBLS = [
  { id: 'spamcop', name: 'SpamCop', zone: 'bl.spamcop.net', link: (ip) => `https://www.spamcop.net/w3m?action=checkblock&ip=${ip}`,
    note: 'Built from spam reports. Listings drop off by themselves about 24 hours after the reports stop.' },
  { id: 'barracuda', name: 'Barracuda', zone: 'b.barracudacentral.org', link: () => 'https://www.barracudacentral.org/rbl/removal-request',
    note: 'Barracuda Reputation Block List, used by Barracuda mail gateways. Removal requests are free.' },
  { id: 'psbl', name: 'PSBL', zone: 'psbl.surriel.com', link: (ip) => `https://psbl.org/listing?ip=${ip}`,
    note: 'Passive Spam Block List, fed by spam traps. Self-service removal is free.' },
  { id: 'mailspike', name: 'Mailspike', zone: 'bl.mailspike.net', link: () => 'https://mailspike.org/iplookup.html',
    note: 'Mailspike blacklist, based on its spam-trap and reputation network.' },
  { id: 'uceprotect', name: 'UCEPROTECT Level 1', zone: 'dnsbl-1.uceprotect.net', link: (ip) => `https://www.uceprotect.net/en/rblcheck.php?ipr=${ip}`,
    note: 'Lists single IPs that hit its spam traps. Listings expire by themselves after about 7 days without new spam, so paid express delisting is not needed.' },
];

const SPAMHAUS = (ip) => `https://check.spamhaus.org/results/?query=${ip}`;
const MXTOOLBOX = (ip) => `https://mxtoolbox.com/SuperTool.aspx?action=blacklist%3a${ip}`;

export const dnsblName = (ip, zone) => `${ip.split('.').reverse().join('.')}.${zone}`;

/**
 * Pure: turn one DoH answer ({ rcode, answers: [{ data }] }) into a result.
 * NXDOMAIN or no A record = clean. 127.255.255.x = the list refused the public resolver (never "listed").
 * Any other 127.0.0.0/8 answer = listed. Anything else (a wildcard or parked zone, SERVFAIL) = not checked.
 */
export function classifyDnsbl(res) {
  if (!res) return { state: 'error', codes: [], reason: 'No answer.' };
  if (res.rcode === 'NXDOMAIN') return { state: 'clean', codes: [] };
  if (res.rcode !== 'NOERROR') return { state: 'error', codes: [], reason: `The resolver answered ${res.rcode}.` };
  const codes = (res.answers || []).map((a) => String(a.data)).filter((c) => /^\d{1,3}(\.\d{1,3}){3}$/.test(c));
  if (!codes.length) return { state: 'clean', codes: [] };
  if (codes.some((c) => c.startsWith('127.255.255.'))) return { state: 'refused', codes, reason: 'The list refused to answer this public DNS resolver.' };
  if (codes.every((c) => c.startsWith('127.'))) return { state: 'listed', codes: [...new Set(codes)].sort() };
  return { state: 'error', codes, reason: 'The list sent an unexpected answer (not 127.x), so it was ignored.' };
}

/** Pure: overall status from the per-list results. */
export function assessDnsbl(results) {
  const listed = results.filter((r) => r.state === 'listed');
  const clean = results.filter((r) => r.state === 'clean');
  const notChecked = results.length - listed.length - clean.length;
  const checked = listed.length + clean.length;
  let status = 'unknown', text = 'Not checked';
  if (listed.length >= 2) { status = 'caution'; text = `Listed on ${listed.length} lists`; }
  else if (listed.length === 1) { status = 'caution'; text = 'Listed on 1 list'; }
  else if (clean.length) { status = 'low'; text = notChecked ? `Not listed (${notChecked} not checked)` : 'Not listed'; }
  return { status, text, listed, clean, notChecked, checked };
}

const RCODES = { 0: 'NOERROR', 2: 'SERVFAIL', 3: 'NXDOMAIN', 5: 'REFUSED' };

/** A lookup through doh(); if Google answers SERVFAIL/REFUSED, ask Cloudflare once before giving up. */
async function resolveA(name) {
  const r = await doh(name, 'A');
  if (r.rcode === 'NOERROR' || r.rcode === 'NXDOMAIN' || r.provider === 'Cloudflare DNS') return r;
  try {
    const d = await fetchJson(`https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(name)}&type=A&ct=application/dns-json`, { timeout: 8000, headers: { accept: 'application/dns-json' } });
    return { rcode: RCODES[d.Status] || String(d.Status), answers: (d.Answer || []).filter((a) => a.type === 1), provider: 'Cloudflare DNS' };
  } catch { return r; }
}

/** Check every list in parallel. Each list can fail on its own. */
export async function checkDnsbls(ip, lists = DNSBLS) {
  const settled = await Promise.allSettled(lists.map((l) => resolveA(dnsblName(ip, l.zone))));
  return lists.map((l, i) => {
    const s = settled[i];
    const r = s.status === 'fulfilled' ? classifyDnsbl(s.value) : { state: 'error', codes: [], reason: s.reason?.message || 'The lookup failed.' };
    return { ...r, id: l.id, name: l.name, zone: l.zone, provider: s.value?.provider || null };
  });
}

const WORD = { listed: ['caution', 'Listed'], clean: ['low', 'Not listed'], refused: ['unknown', 'Not checked (resolver blocked)'], error: ['unknown', 'Not checked'] };

export default {
  id: 'blocklists',
  name: 'Mail blocklists',
  icon: 'mail-x',
  accepts: ['ip'],
  summary: 'Whether a public IPv4 address is on common spam blocklists (SpamCop, Barracuda, PSBL, Mailspike, UCEPROTECT), with links to check and delist.',
  source: 'DNSBL queries via DNS-over-HTTPS (Google Public DNS, Cloudflare fallback) · no key',

  async render(q, { body, setStatus }) {
    const ip = q.ip;
    const scope = ipScope(ip);
    if (scope || !isIPv4(ip)) {
      setStatus('unknown', 'Not available');
      body.append(callout('unknown', 'Not available for this address', scope
        ? `${ip} is a ${scope} address, so it cannot be on a public mail blocklist. Nothing was sent.`
        : 'These blocklists are checked for IPv4 addresses only. Nothing was sent.'));
      return { facts: [['IP address', ip], ['Mail blocklists', 'Not available']] };
    }

    const results = await checkDnsbls(ip);
    const a = assessDnsbl(results);
    setStatus(a.status, a.text);

    const caption = a.listed.length >= 2 ? 'Several lists agree, so mail from this IP is likely to be rejected or sent to spam.'
      : a.listed.length === 1 ? 'One listing on its own often has little effect, but it matters if this IP sends email.'
        : a.checked ? 'None of the lists checked have this IP listed.' : 'No list could be checked right now.';
    body.append(factGrid(
      factCard({ label: 'Listed on', figure: String(a.listed.length), unit: ` of ${results.length}`, status: a.listed.length ? 'caution' : (a.checked ? 'low' : null), statusText: a.listed.length ? 'Check' : (a.checked ? 'Clear' : null), caption }),
      factCard({ label: 'Lists', figure: a.listed.length ? a.listed.map((r) => r.name).join(', ') : 'None', small: true, caption: a.notChecked ? `${a.notChecked} list${a.notChecked === 1 ? '' : 's'} could not be checked.` : `All ${results.length} lists answered.` }),
    ));

    const rows = results.map((r) => {
      const list = DNSBLS.find((l) => l.id === r.id);
      const [st, word] = WORD[r.state];
      return [r.name, el('div', { class: 'check-cell' },
        pill(st, word),
        el('p', { class: 'caption' }, r.state === 'listed' ? `${list.note}` : r.reason || list.note),
        el('div', { class: 'mono rec' }, r.codes.length ? `${r.zone} → ${r.codes.join(', ')}` : r.zone),
        extLink(list.link(ip), r.state === 'listed' ? `Check or delist on ${r.name}` : `Check on ${r.name}`))];
    });
    body.append(detailsTable('Blocklist results', rows, el('div', { class: 'card-foot' },
      el('p', { class: 'caption' }, 'A listing means the list saw spam or abuse from this IP; it does not prove the current owner sent it. Shared hosting, VPN and home broadband IPs are often listed. Codes in 127.255.255.x mean the list refused the public resolver and are shown as Not checked, never as Listed.'),
      el('p', { class: 'caption' }, 'The reversed IP (e.g. ', mono(dnsblName(ip, DNSBLS[0].zone)), ') was sent to Google Public DNS or Cloudflare DNS, which passes it on to each list\u2019s servers. Spamhaus does not answer public resolvers, so check it on its own site.'),
      el('p', { class: 'caption foot-links' }, extLink(SPAMHAUS(ip), 'Check on Spamhaus'), ' ', extLink(MXTOOLBOX(ip), 'More lists on MXToolbox')))));

    return {
      facts: [
        ['IP address', ip],
        ['Mail blocklists', a.checked ? `Listed on ${a.listed.length} of ${a.checked} checked${a.listed.length ? `: ${a.listed.map((r) => r.name).join(', ')}` : ''}` : 'Not checked'],
        ...results.map((r) => [`${r.name} (${r.zone})`, `${WORD[r.state][1]}${r.codes.length ? ` (${r.codes.join(', ')})` : ''}`]),
      ],
      raw: results,
    };
  },
};
