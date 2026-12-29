// KEV feed: the newest additions to CISA's Known Exploited Vulnerabilities catalogue.
// The whole public catalogue is downloaded; searches stay in the browser.
import { el, iconEl, factCard, factGrid, callout, extLink, pill, loading, mono, announce, copyButton, fmtNum } from '../js/ui.js';
import { loadKev, filterKev, vendorsOf, melbourneDay, dueStatus, KEV_SITE, PAGE_SIZE } from '../js/kev.js';

const dayFmt = new Intl.DateTimeFormat('en-AU', { day: 'numeric', month: 'short', year: 'numeric', timeZone: 'UTC' });
const stampFmt = new Intl.DateTimeFormat('en-AU', {
  day: 'numeric', month: 'short', year: 'numeric', hour: 'numeric', minute: '2-digit',
  timeZone: 'Australia/Melbourne', timeZoneName: 'short',
});
const day = (s) => (s ? dayFmt.format(new Date(`${s}T00:00:00Z`)) : 'Not given');
const cveHref = (id) => `#${new URLSearchParams({ q: id, tool: 'cve-lookup' })}`;

function entryNode(e, today) {
  const due = dueStatus(e.due, today);
  const details = el('details', { class: 'raw kev-details' },
    el('summary', {}, 'What happened and what to do', el('span', { class: 'sr-only' }, ` for ${e.id}`)),
    el('div', { class: 'kev-body' },
      el('p', {}, el('strong', {}, 'Description: '), e.description || 'No description given.'),
      el('p', {}, el('strong', {}, 'Required action: '), e.action || 'No action given.')));
  return el('li', { class: 'kev-entry', 'data-cve': e.id },
    el('div', { class: 'kev-main' },
      el('div', { class: 'kev-top' }, mono(e.id), pill('high', 'Known exploited'),
        e.ransomware === 'Known' ? pill('high', 'Used by ransomware') : null),
      el('h4', { class: 'kev-name' }, e.name || e.id),
      el('p', { class: 'caption' }, [e.vendor, e.product].filter(Boolean).join(' · ') || 'Vendor not given'),
      details,
      el('div', { class: 'link-row' },
        el('a', { href: cveHref(e.id), class: 'ext kev-open', 'aria-label': `Look up ${e.id} in the toolkit` }, 'Look up CVE', iconEl('arrow-right', 14)),
        extLink(`https://nvd.nist.gov/vuln/detail/${encodeURIComponent(e.id)}`, 'NVD'))),
    el('dl', { class: 'kev-dates' },
      el('div', {}, el('dt', {}, 'Added'), el('dd', {}, day(e.added))),
      el('div', {}, el('dt', {}, 'CISA due date'), el('dd', {}, day(e.due)), el('dd', { class: 'caption' }, e.due ? due : null))));
}

export default {
  id: 'kev-feed',
  name: 'KEV feed',
  icon: 'calendar-clock',
  accepts: [],
  inputs: ['Vendor', 'Product', 'CVE'],
  summary: 'The latest vulnerabilities CISA has seen exploited in the wild, with patch due dates and ransomware flags. Patch these first.',
  source: 'CISA Known Exploited Vulnerabilities catalogue · official GitHub mirror',

  panel(body) {
    const out = el('div', { class: 'section-stack' });
    body.append(out);

    async function load(force = false) {
      out.setAttribute('aria-busy', 'true');
      out.replaceChildren(loading('Fetching the latest bugs that need a patch…'));
      let data;
      try {
        data = await loadKev({ force });
      } catch (err) {
        out.setAttribute('aria-busy', 'false');
        out.replaceChildren(callout('unknown', 'KEV feed unavailable', err.message,
          el('div', { class: 'link-row' },
            el('button', { type: 'button', class: 'btn btn-secondary', id: 'kev-retry', onclick: () => load(true) }, 'Try again'),
            extLink(KEV_SITE, 'Open the catalogue on CISA', { button: true }))));
        announce('KEV feed unavailable');
        return;
      }
      out.setAttribute('aria-busy', 'false');
      show(data, force);
    }

    function show(data, focus) {
      const entries = data.entries;
      let limit = PAGE_SIZE;
      const search = el('input', { id: 'kev-search', class: 'bulk-search', type: 'search', autocomplete: 'off', spellcheck: 'false', autocapitalize: 'off', placeholder: 'Try Microsoft, Chrome or a CVE ID' });
      const vendor = el('select', { id: 'kev-vendor', class: 'pv-select' },
        el('option', { value: '' }, 'All vendors'),
        vendorsOf(entries).map((v) => el('option', { value: v }, v)));
      const ransom = el('input', { id: 'kev-ransom', type: 'checkbox' });
      const reset = el('button', { type: 'button', class: 'btn btn-secondary', id: 'kev-reset', disabled: true, onclick: () => {
        search.value = ''; vendor.value = ''; ransom.checked = false;
        limit = PAGE_SIZE; paint(); search.focus();
      } }, 'Reset filters');
      const count = el('p', { class: 'caption', id: 'kev-count', role: 'status' });
      const results = el('ul', { class: 'plain kev-list', id: 'kev-list' });
      let shown = [];

      const more = el('button', { type: 'button', class: 'btn btn-secondary', id: 'kev-more', onclick: () => {
        const before = shown.length;
        limit += PAGE_SIZE;
        paint();
        // Move keyboard focus to the first newly shown entry.
        const next = results.children[before];
        if (next) { next.setAttribute('tabindex', '-1'); next.focus(); }
      } }, `Show ${PAGE_SIZE} older entries`);

      let debounce;
      function paint() {
        clearTimeout(debounce);
        const filters = { query: search.value.trim(), vendor: vendor.value, ransomware: ransom.checked };
        const active = !!(filters.query || filters.vendor || filters.ransomware);
        reset.disabled = !active;
        const matches = filterKev(entries, filters);
        shown = matches.slice(0, limit);
        const today = melbourneDay();
        results.replaceChildren(...shown.map((e) => entryNode(e, today)));
        more.hidden = shown.length >= matches.length;
        if (!matches.length) {
          count.textContent = entries.length
            ? 'No matches. Even Sherlock came up empty sometimes. Try another vendor or product.'
            : 'The catalogue is empty right now. Try refreshing later.';
        } else {
          count.textContent = `Showing ${fmtNum(shown.length)} of ${fmtNum(matches.length)} ${active ? 'matching ' : ''}entries, newest first.`;
        }
      }

      search.addEventListener('input', () => {
        clearTimeout(debounce);
        debounce = setTimeout(() => { limit = PAGE_SIZE; paint(); }, 200);
      });
      const changed = () => { limit = PAGE_SIZE; paint(); };
      vendor.addEventListener('change', changed);
      ransom.addEventListener('change', changed);

      const recent = entries.slice(0, PAGE_SIZE);
      const ransomCount = recent.filter((e) => e.ransomware === 'Known').length;
      const released = data.released ? stampFmt.format(new Date(data.released)) : 'Not given';

      out.replaceChildren(
        factGrid(
          factCard({ label: 'Catalogue', figure: fmtNum(entries.length), caption: 'Vulnerabilities CISA has confirmed as exploited.' }),
          factCard({ label: 'Latest addition', figure: day(entries[0]?.added), small: true, caption: `Catalogue released: ${released}` }),
          factCard({ label: 'Ransomware', figure: fmtNum(ransomCount), status: ransomCount ? 'high' : null, statusText: ransomCount ? 'Ransomware' : null,
            caption: `Of the latest ${recent.length} entries, known to be used in ransomware campaigns.` }),
        ),
        el('article', { class: 'card enc-card' },
          el('div', { class: 'kev-filters', role: 'search', 'aria-label': 'Filter the KEV catalogue' },
            el('div', { class: 'kev-field kev-field-search' }, el('label', { for: 'kev-search', class: 'label' }, 'Search vendor, product or CVE'), search),
            el('div', { class: 'kev-field' }, el('label', { for: 'kev-vendor', class: 'label' }, 'Vendor'), vendor)),
          el('div', { class: 'kev-options' },
            el('label', { class: 'kev-check', for: 'kev-ransom' }, ransom, 'Ransomware only'),
            reset),
          el('p', { class: 'caption' }, 'Searching looks through the whole catalogue. Your search stays in your browser.')),
        el('article', { class: 'card' },
          el('h3', { class: 'card-title' }, 'Patch me first'),
          count,
          results,
          el('div', { class: 'kev-more' }, more),
          el('div', { class: 'card-foot' },
            el('p', { class: 'caption kev-note' }, 'CISA due dates apply to US federal agencies; everyone else can use them as a hint. The catalogue is kept for one hour in this tab. ',
              data.cached ? 'Loaded from this tab\'s cache.' : ''),
            el('div', { class: 'link-row' },
              copyButton(() => shown.map((e) => e.id).join('\n'), 'Copy shown CVE IDs', 'Copy CVE IDs'),
              el('button', { type: 'button', class: 'btn btn-secondary btn-sm', id: 'kev-refresh', onclick: () => load(true) }, 'Refresh'),
              extLink(KEV_SITE, 'CISA KEV catalogue')))),
      );
      paint();
      if (focus) search.focus();
    }

    load();
  },
};
