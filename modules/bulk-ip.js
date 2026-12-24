// Bulk IP lookup: paste a messy list, clean it with Extract indicators, then look up each unique IP.
// Private, reserved and bogon addresses are resolved locally. Public lookups reuse the same keyless
// sources as IP lookup (RDAP, reverse DNS, RIPEstat) with a small queue so free endpoints are not flooded.
import { el, iconEl, copyButton, callout, pill, mono, announce } from '../js/ui.js';
import { ipScope } from '../js/detect.js';
import { rdap, doh, reverseName, vcard, entityByRole, allEntities, fetchJson } from '../js/net.js';
import { parsePrefixOverview, canonicalIp } from '../js/routing.js';
import { extractIps, IP_CAP } from './ioc-extract.js';

export { extractIps, IP_CAP };

export const CONCURRENCY = 3;
export const PACE_MS = 180;

const SAMPLE = `SOC alert: connections from 8.8.8.8, 1[.]1[.]1[.]1 and 8.8.8.8:53
Internal hop 192.168.1.10 then 10.0.0.5
Documentation range 203.0.113.9 and [2001:db8::17]:443
Also seen: 2606:4700:4700::1111, example.com, soc@example.org
Bad tokens: 999.1.1.1 and 256.0.0.1`;

const BOGON = new Set(['documentation', 'reserved', 'multicast', 'unspecified']);

/** Classify an address for bulk lookup. Local kinds skip external APIs. */
export function classifyIp(ip) {
  const scope = ipScope(ip);
  if (!scope) return { local: false, kind: 'public', flags: ['Public'], scope: null, statusLabel: 'Public' };
  const flags = [];
  if (scope.startsWith('private')) flags.push('Private');
  else flags.push('Reserved');
  if (BOGON.has(scope)) flags.push('Bogon');
  flags.push(scope);
  const kind = scope.startsWith('private') ? 'private' : (flags.includes('Bogon') ? 'bogon' : 'reserved');
  return { local: true, kind, flags, scope, statusLabel: flags[0] };
}

export function csvEscape(value) {
  const s = value == null ? '' : String(value);
  return /[",\r\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

export function resultsToCsv(rows) {
  const header = ['IP', 'Version', 'Status', 'Flags', 'Country', 'ASN', 'Holder', 'Reverse DNS', 'Error'];
  const lines = [header.map(csvEscape).join(',')];
  for (const r of rows) {
    lines.push([
      r.ip,
      `IPv${r.version}`,
      r.statusLabel || '',
      (r.flags || []).join('; '),
      r.country || '',
      r.asn ? `AS${r.asn}` : '',
      r.holder || '',
      (r.ptr || []).join('; '),
      r.error || '',
    ].map(csvEscape).join(','));
  }
  return `${lines.join('\r\n')}\r\n`;
}

function ipSortKey(ip) {
  if (String(ip).includes(':')) return `6:${canonicalIp(ip)}`;
  return `4:${ip.split('.').map((n) => n.padStart(3, '0')).join('.')}`;
}

export function sortRows(rows, key = 'ip', dir = 'asc') {
  const mul = dir === 'desc' ? -1 : 1;
  const val = (r) => {
    if (key === 'country') return (r.country || '').toLowerCase();
    if (key === 'asn') return r.asn == null ? Number.POSITIVE_INFINITY : Number(r.asn);
    if (key === 'status') return `${r.statusLabel || ''} ${(r.flags || []).join(' ')}`.toLowerCase();
    return ipSortKey(r.ip);
  };
  return [...rows].sort((a, b) => {
    const av = val(a); const bv = val(b);
    if (av < bv) return -1 * mul;
    if (av > bv) return 1 * mul;
    return ipSortKey(a.ip).localeCompare(ipSortKey(b.ip));
  });
}

export function filterRows(rows, { query = '', chip = 'all' } = {}) {
  const q = query.trim().toLowerCase();
  return rows.filter((r) => {
    if (chip === 'public' && (r.kind !== 'public' || r.error)) return false;
    if (chip === 'local' && r.kind === 'public') return false;
    if (chip === 'errors' && !r.error) return false;
    if (!q) return true;
    const hay = [r.ip, r.country, r.asn && `AS${r.asn}`, r.holder, ...(r.ptr || []), ...(r.flags || []), r.statusLabel, r.error]
      .filter(Boolean).join(' ').toLowerCase();
    return hay.includes(q);
  });
}

function emptyRow(ip, version) {
  const c = classifyIp(ip);
  return {
    ip, version: version || (ip.includes(':') ? 6 : 4),
    kind: c.kind, flags: c.flags, scope: c.scope, statusLabel: c.statusLabel,
    country: '', asn: null, holder: '', ptr: [], error: null, pending: !c.local, local: c.local,
  };
}

/** Look up one IP. Private / reserved / bogon addresses never leave the browser. */
export async function lookupBulkIp(ip) {
  const row = emptyRow(ip);
  if (row.local) {
    row.pending = false;
    return row;
  }
  const [rdapR, ptrR, ripeR] = await Promise.allSettled([
    rdap('ip', ip),
    doh(reverseName(ip), 'PTR'),
    fetchJson(`https://stat.ripe.net/data/prefix-overview/data.json?resource=${encodeURIComponent(ip)}&sourceapp=cyber-toolkit`, { timeout: 12000 }).then(parsePrefixOverview),
  ]);
  if (rdapR.status === 'fulfilled') {
    const d = rdapR.value;
    const registrant = entityByRole(d, 'registrant') || allEntities(d)[0];
    const reg = vcard(registrant);
    row.country = d.country || reg.country || '';
    row.holder = row.holder || reg.org || reg.name || d.name || '';
  }
  if (ptrR.status === 'fulfilled') {
    row.ptr = ptrR.value.answers.map((a) => a.data.replace(/\.$/, ''));
  }
  if (ripeR.status === 'fulfilled' && ripeR.value.announced) {
    const o = ripeR.value.asns[0];
    row.asn = o.asn;
    if (o.holder) row.holder = o.holder;
  } else if (ripeR.status === 'fulfilled') {
    row.flags = [...row.flags, 'Not announced'];
  }
  const failed = [rdapR, ptrR, ripeR].filter((r) => r.status === 'rejected');
  if (failed.length === 3) {
    row.error = failed[0].reason?.message || 'Lookup failed';
    row.statusLabel = 'Error';
    row.kind = 'error';
  } else if (rdapR.status === 'rejected' && ripeR.status === 'rejected') {
    row.error = rdapR.reason?.message || 'Lookup failed';
    row.statusLabel = 'Error';
  }
  row.pending = false;
  return row;
}

export async function mapPool(items, worker, { concurrency = CONCURRENCY, paceMs = PACE_MS, isCancelled = () => false, onItem } = {}) {
  const out = new Array(items.length);
  let next = 0;
  async function run() {
    while (next < items.length) {
      if (isCancelled()) return;
      const i = next++;
      out[i] = await worker(items[i], i);
      if (isCancelled()) return;
      onItem?.(out[i], i);
      if (paceMs && next < items.length && !isCancelled()) await new Promise((r) => setTimeout(r, paceMs));
    }
  }
  if (!items.length) return out;
  const n = Math.max(1, Math.min(concurrency, items.length));
  await Promise.all(Array.from({ length: n }, run));
  return out;
}

function extractionSummary(ex) {
  const bits = [
    `${ex.unique} unique IP${ex.unique === 1 ? '' : 's'}`,
    `${ex.ipv4} IPv4`,
    `${ex.ipv6} IPv6`,
  ];
  if (ex.duplicatesRemoved) bits.push(`${ex.duplicatesRemoved} duplicate${ex.duplicatesRemoved === 1 ? '' : 's'} removed`);
  const card = el('article', { class: 'card bulk-summary', 'aria-live': 'polite' },
    el('div', { class: 'fact-top' },
      el('h3', { class: 'card-title' }, 'Extraction summary'),
      pill(ex.unique ? 'unknown' : 'caution', bits[0])),
    el('div', { class: 'pill-row' },
      el('span', { class: 'chip-static', 'data-stat': 'ipv4' }, `${ex.ipv4} IPv4`),
      el('span', { class: 'chip-static', 'data-stat': 'ipv6' }, `${ex.ipv6} IPv6`),
      el('span', { class: 'chip-static', 'data-stat': 'dupes' }, `${ex.duplicatesRemoved} duplicate${ex.duplicatesRemoved === 1 ? '' : 's'} removed`)),
    el('p', { class: 'caption' }, 'The paste is cleaned with Extract indicators first: defanged addresses are restored, ports and brackets are stripped, and only valid IPv4 and IPv6 addresses are kept.'));
  if (ex.truncated) {
    card.append(callout('caution', `List capped at ${ex.cap} IPs`,
      `${ex.unique} unique addresses were found. The first ${ex.cap} will be looked up and ${ex.truncatedCount} ${ex.truncatedCount === 1 ? 'was' : 'were'} left out. Trim the list to ${ex.cap} or fewer to include every address.`));
  }
  if (ex.other.length) {
    card.append(el('p', { class: 'caption', 'data-skipped': 'other' },
      `Skipped ${ex.other.length} non-IP indicator${ex.other.length === 1 ? '' : 's'}: ${ex.other.slice(0, 8).map((o) => o.value).join(', ')}${ex.other.length > 8 ? '…' : ''}.`));
  }
  if (ex.invalid.length) {
    card.append(el('p', { class: 'caption', 'data-skipped': 'invalid' },
      `Skipped ${ex.invalid.length} invalid or incomplete address${ex.invalid.length === 1 ? '' : 'es'}: ${ex.invalid.slice(0, 8).join(', ')}${ex.invalid.length > 8 ? '…' : ''}.`));
  }
  if (!ex.unique) {
    card.append(callout('unknown', 'No IP addresses found', 'Nothing in the text looks like a valid IPv4 or IPv6 address. Defanged forms such as 1[.]2[.]3[.]4 are fine.'));
  }
  return card;
}

function flagPills(row) {
  const bits = (row.flags || []).map((f) => {
    const status = f === 'Public' ? 'low' : (f === 'Bogon' || f === 'Not announced' ? 'caution' : 'unknown');
    return pill(status, f);
  });
  if (row.error) bits.push(pill('caution', 'Error'));
  if (row.pending) bits.push(pill('unknown', 'Checking…'));
  return el('div', { class: 'pill-row' }, bits);
}

export default {
  id: 'bulk-ip',
  name: 'Bulk IP lookup',
  icon: 'list',
  accepts: [],
  inputs: ['Text'],
  summary: 'Paste a messy list of IP addresses. Extract indicators cleans it up, then each unique IPv4 or IPv6 address is looked up with no API key.',
  source: 'Extract indicators · RDAP via rdap.org · reverse DNS · RIPEstat · private and reserved addresses stay in the browser',

  panel(body, { go }) {
    const input = el('textarea', {
      id: 'bulk-ip-input', class: 'textbox mono', rows: '10', spellcheck: 'false', autocapitalize: 'off',
      placeholder: 'Paste IPs one per line, comma or space separated, or mixed into log lines and alert text. Defanged forms such as 1[.]2[.]3[.]4 are fine.',
    });
    const out = el('div', { class: 'section-stack bulk-out' });
    let runId = 0;
    let rows = [];
    let extraction = null;
    let sortKey = 'ip';
    let sortDir = 'asc';
    let chip = 'all';
    let query = '';

    const progress = el('p', { class: 'caption bulk-progress', id: 'bulk-ip-progress', role: 'status' });
    const resultsHost = el('div', { class: 'section-stack' });

    const visible = () => sortRows(filterRows(rows, { query, chip }), sortKey, sortDir);

    const paintResults = () => {
      resultsHost.replaceChildren();
      if (!rows.length) return;
      const shown = visible();
      const search = el('input', {
        id: 'bulk-ip-search', class: 'bulk-search', type: 'search', placeholder: 'Filter by IP, country, ASN or holder',
        value: query, 'aria-label': 'Filter results',
        oninput: (e) => { query = e.target.value; paintResults(); },
      });
      const chips = el('div', { class: 'pill-row bulk-filters', role: 'group', 'aria-label': 'Quick filters' },
        [['all', 'All'], ['public', 'Public'], ['local', 'Private & Reserved'], ['errors', 'Errors']].map(([id, label]) =>
          el('button', {
            type: 'button', class: `chip chip-soft${chip === id ? ' active' : ''}`, 'data-filter': id,
            'aria-pressed': String(chip === id),
            onclick: () => { chip = id; paintResults(); },
          }, label)));
      const sort = el('label', { class: 'bulk-sort' }, 'Sort by ',
        el('select', {
          id: 'bulk-ip-sort', class: 'pv-select', 'aria-label': 'Sort results',
          onchange: (e) => { sortKey = e.target.value; paintResults(); },
        },
        [['ip', 'IP'], ['country', 'Country'], ['asn', 'ASN'], ['status', 'Status']].map(([v, l]) =>
          el('option', { value: v, selected: sortKey === v }, l))));
      const dirBtn = el('button', {
        type: 'button', class: 'btn btn-secondary btn-sm', id: 'bulk-ip-dir',
        'aria-label': sortDir === 'asc' ? 'Sort descending' : 'Sort ascending',
        onclick: () => { sortDir = sortDir === 'asc' ? 'desc' : 'asc'; paintResults(); },
      }, sortDir === 'asc' ? 'Ascending' : 'Descending');

      const csv = () => resultsToCsv(visible());
      const download = () => {
        const blob = new Blob([csv()], { type: 'text/csv;charset=utf-8' });
        const url = URL.createObjectURL(blob);
        const a = el('a', { href: url, download: 'bulk-ip-lookup.csv' });
        document.body.append(a); a.click(); a.remove();
        setTimeout(() => URL.revokeObjectURL(url), 1000);
        announce('CSV file downloaded');
      };

      const tableRows = shown.map((r) => el('tr', { 'data-ip': r.ip, 'data-kind': r.kind, 'data-error': r.error ? '1' : '0' },
        el('td', {}, el('button', {
          type: 'button', class: 'bulk-ip-link mono', 'data-open-ip': r.ip,
          'aria-label': `Open IP lookup for ${r.ip}`,
          onclick: () => go(r.ip, 'ip-lookup'),
        }, r.ip)),
        el('td', {}, el('span', { class: 'bulk-k' }, 'Version'), `IPv${r.version}`),
        el('td', {}, el('span', { class: 'bulk-k' }, 'Country'), r.country || el('span', { class: 'muted' }, r.local ? '—' : (r.pending ? '…' : '—'))),
        el('td', {}, el('span', { class: 'bulk-k' }, 'ASN'), r.asn ? el('span', {}, mono(`AS${r.asn}`), r.holder ? ` ${r.holder}` : '') : (r.holder || el('span', { class: 'muted' }, r.pending ? '…' : '—'))),
        el('td', { class: 'mono' }, el('span', { class: 'bulk-k' }, 'PTR'), r.ptr?.length ? r.ptr.join(', ') : el('span', { class: 'muted' }, r.local ? '—' : (r.pending ? '…' : 'None'))),
        el('td', {}, flagPills(r))));

      const table = el('article', { class: 'card table-card' },
        el('h3', { class: 'card-title' }, `Results (${shown.length}${shown.length === rows.length ? '' : ` of ${rows.length}`})`),
        el('div', { class: 'bulk-toolbar' }, search, chips, sort, dirBtn),
        el('div', { class: 'table-scroll' }, el('table', { class: 'grid bulk-ip-table' },
          el('thead', {}, el('tr', {}, ['IP', 'Version', 'Country', 'ASN / holder', 'Reverse DNS', 'Flags'].map((h) => el('th', { scope: 'col' }, h)))),
          el('tbody', {}, tableRows.length ? tableRows : el('tr', {}, el('td', { colspan: '6', class: 'muted' }, 'No rows match this filter.'))))),
        el('div', { class: 'card-foot link-row' },
          copyButton(csv, 'Copy results as CSV', 'Copy CSV'),
          el('button', { type: 'button', class: 'btn btn-secondary btn-sm', id: 'bulk-ip-download', 'aria-label': 'Download results as CSV', onclick: download }, iconEl('download', 16), 'Download CSV')));
      resultsHost.append(table);
    };

    const paint = () => {
      out.replaceChildren();
      if (!extraction) return;
      out.append(extractionSummary(extraction));
      if (progress.textContent) out.append(progress);
      out.append(resultsHost);
      paintResults();
    };

    const stop = () => { runId += 1; };

    const run = async () => {
      stop();
      const id = runId;
      extraction = extractIps(input.value);
      rows = extraction.ips.map((i) => emptyRow(i.value, i.version));
      query = ''; chip = 'all'; sortKey = 'ip'; sortDir = 'asc';
      progress.textContent = rows.length ? `Checking 0 / ${rows.length}` : '';
      paint();
      announce(extraction.unique ? `Found ${extraction.unique} unique IP addresses` : 'No IP addresses found');
      if (!rows.length) return;

      const local = [];
      const remote = [];
      rows.forEach((r, i) => (r.local ? local : remote).push(i));
      let done = 0;
      const bump = () => {
        done += 1;
        progress.textContent = `Checking ${done} / ${rows.length}`;
        paintResults();
      };
      for (const i of local) {
        if (id !== runId) return;
        rows[i] = await lookupBulkIp(rows[i].ip);
        bump();
      }
      await mapPool(remote, async (i) => {
        if (id !== runId) return rows[i];
        const result = await lookupBulkIp(rows[i].ip);
        if (id !== runId) return result;
        rows[i] = result;
        bump();
        return result;
      }, { isCancelled: () => id !== runId });
      if (id !== runId) return;
      progress.textContent = `Checked ${rows.length} / ${rows.length}`;
      paint();
      announce(`Checked ${rows.length} IP address${rows.length === 1 ? '' : 'es'}`);
    };

    input.addEventListener('keydown', (e) => { if (e.key === 'Enter' && (e.ctrlKey || e.metaKey)) { e.preventDefault(); run(); } });

    body.append(
      el('article', { class: 'card enc-card' },
        el('label', { class: 'card-title', for: 'bulk-ip-input' }, 'IP list'),
        input,
        el('p', { class: 'caption' }, `Up to ${IP_CAP} unique addresses. Private, reserved and bogon IPs are labelled locally and are not sent to RDAP, DNS or RIPEstat.`),
        el('div', { class: 'link-row' },
          el('button', { type: 'button', class: 'btn btn-primary', id: 'bulk-ip-go', onclick: run }, iconEl('search', 18), 'Look up'),
          el('button', { type: 'button', class: 'btn btn-secondary', id: 'bulk-ip-sample', onclick: () => { input.value = SAMPLE; run(); } }, 'Load example'),
          el('button', { type: 'button', class: 'btn btn-secondary', id: 'bulk-ip-clear', onclick: () => { stop(); input.value = ''; extraction = null; rows = []; progress.textContent = ''; resultsHost.replaceChildren(); out.replaceChildren(); input.focus(); } }, 'Clear'))),
      out,
    );
  },
};
