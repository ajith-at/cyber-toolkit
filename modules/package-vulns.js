// Package vulnerabilities: known advisories for open-source package versions from OSV.dev (no key).
// Standalone panel for one package or a pasted / chosen manifest, plus smart-input routing for GHSA advisory IDs.
// Manifests are parsed in the browser; only package names and versions (and advisory IDs) are sent to api.osv.dev.
import { el, iconEl, factCard, factGrid, detailsTable, listTable, rawJson, callout, extLink, pill, loading, announce, fmtDate } from '../js/ui.js';
import {
  ECOSYSTEMS, MAX_DETAILS, osvQuery, osvBatch, osvVulns, osvVuln, osvUrl, ghsaUrl, parsePackageSpec, parseManifest,
  fixedFor, severityOfVuln, worstSeverity, dedupeVulns, upgradeTarget, SEVERITY_ORDER,
} from '../js/osv.js';

const CARDS_SHOWN = 40;
const REFS_SHOWN = 8;
const SAMPLE = `flask==2.0.1
jinja2==2.10
requests==2.32.3
urllib3==1.26.4
pyyaml>=5.4`;

const title = (s) => (s ? s[0] + s.slice(1).toLowerCase() : s);
export const sevStatus = (level) => (level === 'CRITICAL' || level === 'HIGH' ? 'high' : 'caution');
const sevPill = (sev) => pill(sev.level ? sevStatus(sev.level) : 'unknown', sev.level ? `${title(sev.level)}${sev.score != null ? ` ${sev.score}` : ''}` : 'Not rated');

const cveChip = (c) => el('span', { class: 'cve-item' }, c,
  el('a', { href: `#${new URLSearchParams({ q: c, tool: 'cve-lookup' })}`, class: 'cve-open', title: `Look up ${c} in the toolkit`, 'aria-label': `Look up ${c} in the toolkit` }, iconEl('arrow-right', 14)));
const aliasChips = (v) => {
  const al = (Array.isArray(v.aliases) ? v.aliases : []).filter((a) => typeof a === 'string');
  return al.length ? el('div', { class: 'chip-cloud' }, al.slice(0, 6).map((a) => (/^CVE-\d{4}-\d+$/.test(a) ? cveChip(a) : el('span', { class: 'chip-static mono' }, a)))) : null;
};

/** Pure: one row per package with advisories, sorted worst first. */
export function summarise(pkgs, vulnLists) {
  return pkgs.map((pkg, i) => {
    const vulns = dedupeVulns(vulnLists[i] || []).map((v) => ({ v, sev: severityOfVuln(v), fixed: v.affected ? fixedFor(v, pkg) : null }));
    vulns.sort((a, b) => SEVERITY_ORDER.indexOf(a.sev.level) - SEVERITY_ORDER.indexOf(b.sev.level) || (b.sev.score ?? -1) - (a.sev.score ?? -1));
    return { pkg, vulns, worst: worstSeverity(vulns.map((x) => x.sev.level)), upgrade: upgradeTarget(vulns.map((x) => x.fixed)) };
  });
}

function packageCard(row) {
  const { pkg, vulns, upgrade } = row;
  const rows = vulns.map(({ v, sev, fixed }) => ({
    id: el('div', { class: 'pv-adv' }, extLink(osvUrl(v.id), v.id), v.summary ? el('span', { class: 'caption' }, v.summary) : null, aliasChips(v)),
    sev: sevPill(sev),
    fixed: fixed ? el('span', { class: 'mono' }, fixed) : (v.affected ? 'No fix listed' : null),
  }));
  const card = listTable(`${pkg.name}@${pkg.version}`, [{ key: 'id', label: 'Advisory' }, { key: 'sev', label: 'Severity' }, { key: 'fixed', label: 'Fixed in' }], rows,
    el('div', { class: 'card-foot' }, el('p', { class: 'caption' },
      [`${pkg.ecosystem} · ${vulns.length} advisor${vulns.length === 1 ? 'y' : 'ies'}`, upgrade ? `upgrade to ${upgrade} or later` : null, pkg.note].filter(Boolean).join(' · '))));
  card.dataset.pkg = `${pkg.name}@${pkg.version}`;
  card.querySelector('table').classList.add('pv-table');
  return card;
}

/** Build the report cards. Returns { nodes, status, text, facts }. */
export function renderReport(rows, { kind, skipped = [], truncated = false, missing = 0 } = {}) {
  const hit = rows.filter((r) => r.vulns.length).sort((a, b) => SEVERITY_ORDER.indexOf(a.worst) - SEVERITY_ORDER.indexOf(b.worst) || b.vulns.length - a.vulns.length);
  const clean = rows.filter((r) => !r.vulns.length);
  const total = hit.reduce((n, r) => n + r.vulns.length, 0);
  const worst = worstSeverity(hit.map((r) => r.worst));
  const status = !hit.length ? 'low' : worst ? sevStatus(worst) : 'caution';
  const single = rows.length === 1 && !kind;
  const text = !hit.length ? 'No known advisories' : `${total} advisor${total === 1 ? 'y' : 'ies'}`;
  const heading = single
    ? (hit.length ? `${rows[0].pkg.name}@${rows[0].pkg.version} has ${text.toLowerCase()}` : `No known advisories for ${rows[0].pkg.name}@${rows[0].pkg.version}`)
    : `${hit.length} of ${rows.length} package${rows.length === 1 ? '' : 's'} with known advisories`;
  const counts = SEVERITY_ORDER.map((s) => [s, hit.flatMap((r) => r.vulns).filter((x) => x.sev.level === s).length]).filter(([, n]) => n);

  const nodes = [el('article', { class: 'card pv-summary', 'aria-live': 'polite' },
    el('div', { class: 'fact-top' }, el('h3', { class: 'card-title' }, heading), pill(status, hit.length ? (worst ? `Worst: ${title(worst)}` : 'Not rated') : 'None known')),
    counts.length ? el('div', { class: 'pill-row' }, counts.map(([s, n]) => el('span', { class: 'chip-static' }, `${s ? title(s) : 'Not rated'} ${n}`))) : null,
    el('p', { class: 'caption' }, [kind ? `Read as ${kind}.` : null, 'Only package names and versions were sent to api.osv.dev.'].filter(Boolean).join(' ')),
    truncated ? el('p', { class: 'caption' }, 'Only the first 1,000 packages were checked.') : null,
    missing ? el('p', { class: 'caption' }, `${missing} advisor${missing === 1 ? 'y' : 'ies'} shown by ID only; open them on OSV for details.`) : null)];

  nodes.push(...hit.slice(0, CARDS_SHOWN).map(packageCard));
  if (hit.length > CARDS_SHOWN) nodes.push(el('p', { class: 'caption' }, `Showing the ${CARDS_SHOWN} worst of ${hit.length} affected packages.`));
  if (clean.length && !single) {
    nodes.push(el('article', { class: 'card' }, el('details', { class: 'raw pv-clean' },
      el('summary', {}, `${clean.length} package${clean.length === 1 ? '' : 's'} with no known advisories`),
      el('div', { class: 'chip-cloud' }, clean.slice(0, 300).map((r) => el('span', { class: 'chip-static mono' }, `${r.pkg.name}@${r.pkg.version}`))))));
  }
  if (skipped.length) {
    nodes.push(el('article', { class: 'card' }, el('details', { class: 'raw pv-skipped' },
      el('summary', {}, `${skipped.length} not checked (no exact version)`),
      el('ul', { class: 'plain' }, skipped.slice(0, 200).map((s) => el('li', {}, el('span', { class: 'mono' }, `${s.name} ${s.spec}`), ` · ${s.reason}`))))));
  }
  const facts = [['Packages checked', String(rows.length)], ['With advisories', String(hit.length)], ['Advisories', String(total)], ['Worst severity', worst ? title(worst) : '—'],
    ...hit.map((r) => [`${r.pkg.name}@${r.pkg.version}`, `${r.vulns.map((x) => x.v.id).join(', ')}${r.upgrade ? ` (upgrade to ${r.upgrade})` : ''}`])];
  return { nodes, status, text, facts };
}

async function checkPackages(pkgs) {
  if (pkgs.length === 1) return [await osvQuery(pkgs[0])];
  const idLists = await osvBatch(pkgs);
  const ids = [...new Set(idLists.flat())];
  const records = await osvVulns(ids.slice(0, MAX_DETAILS));
  const lists = idLists.map((l) => l.map((id) => records.get(id) || { id }));
  return Object.assign(lists, { missing: ids.length - [...records.values()].filter(Boolean).length });
}

function affectedLines(v) {
  return (Array.isArray(v.affected) ? v.affected : []).slice(0, 12).map((a) => {
    const evs = (a.ranges || []).filter((r) => r.type !== 'GIT').flatMap((r) => r.events || []).map((e) => Object.entries(e).map(([k, x]) => `${k.replace('_', ' ')} ${x}`)).flat();
    return `${a.package?.ecosystem || '?'} ${a.package?.name || '?'}${evs.length ? `: ${evs.join(', ')}` : ''}`;
  });
}

export default {
  id: 'package-vulns',
  name: 'Package vulnerabilities',
  icon: 'package-search',
  accepts: ['ghsa'],
  inputs: ['Package', 'Manifest', 'GHSA'],
  summary: 'Check an open-source package version, or a package.json, package-lock.json, requirements.txt or go.mod, for known vulnerabilities and the version that fixes them.',
  source: 'OSV.dev open source vulnerability database',

  // GHSA advisory IDs from the smart input.
  async render(q, { body, setStatus }) {
    const id = q.value;
    const links = el('p', { class: 'caption link-row' }, extLink(osvUrl(id), 'Open on OSV'), extLink(ghsaUrl(id), 'Open on GitHub'));
    let v;
    try { v = await osvVuln(id); } catch (err) {
      setStatus('unknown', 'Unavailable');
      body.append(callout('unknown', 'Lookup unavailable', err.message, links));
      return { facts: [['Advisory', id], ['Record', 'Unavailable']] };
    }
    if (!v || !v.id) {
      setStatus('unknown', 'Not found');
      body.append(callout('unknown', 'No record for this advisory', `${id} is not in OSV.dev. Check the ID, or open it on GitHub.`, links));
      return { facts: [['Advisory', id], ['Record', 'Not found']] };
    }
    const sev = severityOfVuln(v);
    if (v.withdrawn) setStatus('unknown', 'Withdrawn');
    else setStatus(sev.level ? sevStatus(sev.level) : 'caution', sev.level ? title(sev.level) : 'Not rated');
    const details = typeof v.details === 'string' ? v.details.trim() : '';
    const lead = details.split(/\n\s*\n/)[0].slice(0, 600);
    const aliases = Array.isArray(v.aliases) ? v.aliases : [];
    const cwes = v.database_specific?.cwe_ids || [];
    const pkgs = (v.affected || []).map((a) => a.package?.name).filter(Boolean);
    const refs = (Array.isArray(v.references) ? v.references : []).map((r) => r?.url).filter((u) => /^https?:\/\//i.test(u || ''));

    body.append(el('article', { class: 'card cve-head' },
      el('h3', { class: 'card-title' }, v.summary || v.id),
      lead ? el('p', { class: 'cve-desc' }, lead) : null,
      details.length > lead.length ? el('details', { class: 'raw' }, el('summary', {}, 'Full details'), el('pre', { class: 'pv-details' }, details.slice(0, 20000))) : null,
      v.withdrawn ? el('p', { class: 'caption' }, `Withdrawn ${fmtDate(new Date(v.withdrawn)) || v.withdrawn}.`) : null));
    body.append(factGrid(
      factCard({ label: 'Severity', figure: sev.score != null ? String(sev.score) : sev.level ? title(sev.level) : '—', small: sev.score == null,
        status: sev.level ? sevStatus(sev.level) : null, statusText: sev.level ? title(sev.level) : null, caption: sev.score != null ? 'CVSS 3 base score' : sev.vector ? 'CVSS 4 vector only' : 'No score in the record.' }),
      factCard({ label: 'Packages', figure: String(pkgs.length), caption: [...new Set(pkgs)].slice(0, 3).join(', ') || null }),
      factCard({ label: 'Published', figure: fmtDate(new Date(v.published)) || '—', small: true, caption: v.modified ? `Updated ${fmtDate(new Date(v.modified))}` : null }),
    ));
    body.append(detailsTable('Details', [
      ['Affected', affectedLines(v).length ? el('ul', { class: 'plain' }, affectedLines(v).map((l) => el('li', { class: 'mono' }, l))) : null],
      ['Aliases', aliases.length ? aliasChips(v) : null],
      ['Weakness (CWE)', cwes.length ? cwes.join(', ') : null],
      sev.vector ? ['Vector', sev.vector, { mono: true }] : null,
      ['References', refs.length ? el('ul', { class: 'plain ref-list' }, refs.slice(0, REFS_SHOWN).map((u) => el('li', {}, extLink(u, u.replace(/^https?:\/\//, '').slice(0, 70))))) : null],
    ], el('div', { class: 'card-foot' }, el('p', { class: 'caption' }, 'Only the advisory ID was sent to api.osv.dev.'), rawJson('View raw OSV record', v), links)));
    return {
      facts: [['Advisory', v.id], ['Summary', v.summary || '—'], ['Severity', sev.level ? `${title(sev.level)}${sev.score != null ? ` (CVSS ${sev.score})` : ''}` : 'Not rated'],
        ['Aliases', aliases], ['Affected', affectedLines(v)], ['Published', v.published ? String(v.published).slice(0, 10) : '—']],
      raw: v,
    };
  },

  panel(body) {
    const out = el('div', { class: 'section-stack pv-out' });
    const busy = (btn, on) => { btn.disabled = on; };
    const show = (...nodes) => { out.replaceChildren(...nodes); announce(out.querySelector('.card-title, .callout-title')?.textContent || ''); };
    const run = async (pkgs, meta, btn) => {
      busy(btn, true);
      show(loading(pkgs.length === 1 ? 'Checking OSV.dev…' : `Checking ${pkgs.length} packages on OSV.dev…`));
      try {
        const lists = await checkPackages(pkgs);
        const r = renderReport(summarise(pkgs, lists), { ...meta, missing: lists.missing || 0 });
        show(...r.nodes);
      } catch (err) {
        show(callout('unknown', 'OSV.dev unavailable', err.message || 'The check could not be completed.'));
      } finally { busy(btn, false); }
    };

    const eco = el('select', { id: 'pv-eco', class: 'pv-select', 'aria-label': 'Ecosystem' }, ECOSYSTEMS.map((e) => el('option', { value: e }, e)));
    const name = el('input', { id: 'pv-pkg', class: 'pw-input mono', type: 'text', autocomplete: 'off', spellcheck: 'false', autocapitalize: 'off', placeholder: 'lodash@4.17.15', 'aria-label': 'Package and version' });
    const checkBtn = el('button', { type: 'submit', class: 'btn btn-primary', id: 'pv-check' }, iconEl('search', 18), 'Check');
    const form = el('form', { class: 'pv-row', onsubmit: (e) => {
      e.preventDefault();
      const spec = parsePackageSpec(name.value);
      if (!spec) { show(callout('caution', 'Add a version', 'Use name@version, for example lodash@4.17.15 or requests@2.31.0.')); name.focus(); return; }
      run([{ ...spec, ecosystem: eco.value }], {}, checkBtn);
    } }, eco, el('div', { class: 'pw-field' }, name), checkBtn);

    const text = el('textarea', { id: 'pv-manifest', class: 'textbox mono', rows: '8', spellcheck: 'false', autocapitalize: 'off', placeholder: 'Paste package.json, package-lock.json, requirements.txt or go.mod' });
    const manBtn = el('button', { type: 'button', class: 'btn btn-primary', id: 'pv-scan' }, iconEl('package-search', 18), 'Check manifest');
    const scan = (content, filename) => {
      const m = parseManifest(content, filename);
      if (m.error) { show(callout('caution', 'Nothing to check', m.error)); return; }
      if (!m.packages.length) { show(callout('caution', 'Nothing to check', 'No package has an exact version.'), ...renderReport([], m).nodes.slice(1)); return; }
      run(m.packages, m, manBtn);
    };
    manBtn.addEventListener('click', () => scan(text.value));
    const fileInput = el('input', { type: 'file', id: 'pv-file', class: 'sr-only', accept: '.json,.txt,.mod,.in', onchange: async () => {
      const f = fileInput.files[0];
      fileInput.value = '';
      if (!f) return;
      if (f.size > 20 * 1024 * 1024) { show(callout('caution', 'File too large', 'Choose a manifest under 20 MB.')); return; }
      scan(await f.text(), f.name);
    } });

    body.append(
      el('article', { class: 'card enc-card' }, el('label', { class: 'card-title', for: 'pv-pkg' }, 'Package'), form),
      el('article', { class: 'card enc-card' },
        el('label', { class: 'card-title', for: 'pv-manifest' }, 'Manifest'),
        text,
        el('div', { class: 'link-row' },
          manBtn,
          el('label', { class: 'btn btn-secondary pv-file' }, iconEl('file-search', 18), 'Choose a file', fileInput),
          el('button', { type: 'button', class: 'btn btn-secondary', id: 'pv-sample', onclick: () => { text.value = SAMPLE; scan(SAMPLE); } }, 'Load example'),
          el('button', { type: 'button', class: 'btn btn-secondary', id: 'pv-clear', onclick: () => { text.value = ''; name.value = ''; out.replaceChildren(); } }, 'Clear')),
        el('p', { class: 'caption' }, 'Files are read in your browser. Only package names and versions are sent.')),
      out,
    );
  },
};
