// Package vulnerabilities (OSV.dev): single package, manifest paste and file, GHSA smart input, not found / outage,
// in-app CVE links, request contents, a live check, light, dark and mobile, no console errors.
// Usage: python3 -m http.server 8811 &  then  node tests/package-vulns.js [baseUrl] [--shots]
const { chromium } = require('playwright');
const fs = require('fs');
const path = require('path');
const BASE = process.argv.find((a) => a.startsWith('http')) || 'http://localhost:8811/';
const SHOTS = process.argv.includes('--shots');
const shotDir = path.join(__dirname, '..', 'screenshots');
const CORS = { 'access-control-allow-origin': '*', 'content-type': 'application/json' };
const LODASH = fs.readFileSync(path.join(__dirname, 'fixtures', 'osv-lodash-4.17.15.json'), 'utf8');
const GHSA = fs.readFileSync(path.join(__dirname, 'fixtures', 'osv-GHSA-29mw-wpgm-hmr9.json'), 'utf8');
const rec = (id, pkg, eco, fixed, sev, aliases = []) => ({ id, summary: `${pkg} issue ${id}`, aliases, database_specific: sev ? { severity: sev } : undefined,
  affected: [{ package: { name: pkg, ecosystem: eco }, ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed }] }] }] });
const RECORDS = {
  'GHSA-462w-v97r-4m45': rec('GHSA-462w-v97r-4m45', 'jinja2', 'PyPI', '2.10.1', 'HIGH', ['CVE-2019-10906', 'PYSEC-2019-217']),
  'PYSEC-2019-217': rec('PYSEC-2019-217', 'jinja2', 'PyPI', '2.10.1', null, ['CVE-2019-10906', 'GHSA-462w-v97r-4m45']),
  'GHSA-h5c8-rqwp-cp95': rec('GHSA-h5c8-rqwp-cp95', 'jinja2', 'PyPI', '3.1.3', 'MODERATE', ['CVE-2024-22195']),
  'GHSA-q2x7-8rv6-6q7h': rec('GHSA-q2x7-8rv6-6q7h', 'urllib3', 'PyPI', '1.26.5', 'MODERATE', ['CVE-2021-33503']),
};
const BATCH = { flask: [], jinja2: ['GHSA-462w-v97r-4m45', 'GHSA-h5c8-rqwp-cp95', 'PYSEC-2019-217'], requests: [], urllib3: ['GHSA-q2x7-8rv6-6q7h'], lodash: ['GHSA-29mw-wpgm-hmr9'] };

(async () => {
  const browser = await chromium.launch({ channel: process.env.PW_CHANNEL || 'chrome' });
  let fails = 0;
  const fail = (m) => { fails++; console.log('FAIL:', m); };

  async function open(opts, mock = true) {
    const ctx = await browser.newContext(opts);
    const page = await ctx.newPage();
    const errs = []; const bodies = []; const urls = [];
    page.on('pageerror', (e) => errs.push(e.message));
    page.on('console', (m) => { if (m.type() === 'error' && !/Failed to load resource/.test(m.text())) errs.push(m.text()); });
    page.on('request', (r) => { if (r.url().startsWith('https://api.osv.dev/')) { urls.push(r.url()); if (r.postData()) bodies.push(r.postData()); } });
    const st = { query: () => ({ status: 200, headers: CORS, body: LODASH }), vuln: (id) => (id === 'GHSA-29mw-wpgm-hmr9' ? { status: 200, headers: CORS, body: GHSA } : RECORDS[id] ? { status: 200, headers: CORS, body: JSON.stringify(RECORDS[id]) } : { status: 404, headers: CORS, body: '{"code":5,"message":"Bug not found."}' }) };
    if (mock) {
      await page.route('https://api.osv.dev/v1/query', (r) => r.fulfill(st.query()));
      await page.route('https://api.osv.dev/v1/querybatch', (r) => {
        const q = JSON.parse(r.request().postData()).queries;
        r.fulfill({ status: 200, headers: CORS, body: JSON.stringify({ results: q.map((x) => ({ vulns: (BATCH[x.package.name] || []).map((id) => ({ id, modified: '2026-01-01T00:00:00Z' })) })) }) });
      });
      await page.route('https://api.osv.dev/v1/vulns/**', (r) => r.fulfill(st.vuln(decodeURIComponent(r.request().url().split('/').pop()))));
    }
    return { ctx, page, errs, bodies, urls, st };
  }
  const outText = (page) => page.evaluate(() => document.querySelector('.pv-out').innerText);
  async function single(page, spec, eco = 'npm') {
    await page.selectOption('#pv-eco', eco);
    await page.fill('#pv-pkg', spec);
    await page.click('#pv-check');
    await page.waitForSelector('.pv-out .pv-summary, .pv-out .callout', { timeout: 30000 });
    return outText(page);
  }
  async function ghsa(page, q) {
    await page.goto(`${BASE}#q=${encodeURIComponent(q)}`);
    await page.waitForSelector('#mod-package-vulns');
    await page.waitForFunction(() => document.querySelector('#mod-package-vulns').getAttribute('aria-busy') !== 'true', null, { timeout: 30000 });
    return page.evaluate(() => {
      const s = document.querySelector('#mod-package-vulns');
      return { status: s.querySelector('.section-status .pill')?.dataset.status, pill: s.querySelector('.section-status').textContent.trim(), text: s.innerText,
        badge: document.querySelector('.summary .type-badge')?.textContent.trim(), modules: [...document.querySelectorAll('#results section.module')].map((m) => m.id) };
    });
  }

  // ---- desktop light: home card, single package ----
  const d = await open({ viewport: { width: 1440, height: 900 }, colorScheme: 'light' });
  await d.page.goto(BASE);
  if (!(await d.page.textContent('.tool-grid')).includes('Package vulnerabilities')) fail('home card missing');
  await d.page.goto(`${BASE}#tool=package-vulns`);
  await d.page.waitForSelector('#pv-pkg');
  let t = await single(d.page, 'lodash@4.17.15');
  for (const s of ['lodash@4.17.15 has 5 advisories', 'GHSA-29mw-wpgm-hmr9', 'CVE-2020-28500', 'Worst: High', 'upgrade to', 'Only package names and versions were sent to api.osv.dev']) if (!t.includes(s)) fail(`single: missing "${s}"`);
  if (d.bodies.length !== 1 || JSON.parse(d.bodies[0]).package.name !== 'lodash' || JSON.parse(d.bodies[0]).version !== '4.17.15' || Object.keys(JSON.parse(d.bodies[0])).join() !== 'package,version') fail(`single request body: ${d.bodies}`);
  const href = await d.page.getAttribute('.pv-out .cve-open', 'href');
  if (!/q=CVE-\d{4}-\d+&tool=cve-lookup/.test(href)) fail(`in-app CVE link ${href}`);
  const safe = await d.page.evaluate(() => [...document.querySelectorAll('.pv-out a[target=_blank]')].every((a) => /noopener/.test(a.rel) && /^https:\/\/osv\.dev\//.test(a.href)));
  if (!safe) fail('external links must open safely in a new tab');
  console.log('ok: single package shows advisories, severity, fix and in-app CVE links; only name and version sent');
  if (SHOTS) {
    const h = await d.page.evaluate(() => document.querySelector('.main')?.scrollHeight || document.body.scrollHeight);
    await d.page.setViewportSize({ width: 1440, height: Math.max(900, h + 40) });
    await d.page.screenshot({ path: path.join(shotDir, 'package-vulns-light.png'), fullPage: true });
    await d.page.setViewportSize({ width: 1440, height: 900 });
  }

  // ---- bad input, outage ----
  t = await single(d.page, 'lodash');
  if (!t.includes('Add a version')) fail('missing version message');
  d.st.query = () => ({ status: 503, headers: CORS, body: 'busy' });
  t = await single(d.page, 'lodash@4.17.15');
  if (!t.includes('OSV.dev unavailable') || !t.includes('HTTP 503')) fail(`outage: ${t.slice(0, 120)}`);
  d.st.query = () => ({ status: 200, headers: CORS, body: '{}' });
  t = await single(d.page, 'left-pad@1.3.0');
  if (!t.includes('No known advisories for left-pad@1.3.0')) fail(`clean: ${t.slice(0, 120)}`);
  console.log('ok: missing version, OSV outage and clean package explain themselves');

  // ---- manifest: example (requirements.txt) ----
  d.bodies.length = 0; d.urls.length = 0;
  await d.page.click('#pv-sample');
  await d.page.waitForSelector('.pv-out .pv-summary');
  t = await outText(d.page);
  for (const s of ['2 of 4 packages with known advisories', 'Read as requirements.txt', 'jinja2@2.10', 'urllib3@1.26.4', 'upgrade to 3.1.3', '1 not checked']) if (!t.includes(s)) fail(`manifest: missing "${s}"`);
  const advIds = await d.page.evaluate(() => [...document.querySelectorAll('.pv-out .pv-adv > a')].map((a) => a.textContent.replace(/\(opens.*$/, '').trim()));
  if (advIds.some((x) => x.startsWith('PYSEC-2019-217')) || advIds.length !== 3) fail(`PYSEC alias of a GHSA should be folded: ${advIds}`);
  const sent = d.bodies.map((b) => JSON.parse(b));
  if (sent.length !== 1 || sent[0].queries.length !== 4 || sent[0].queries.some((q) => Object.keys(q).join() !== 'package,version')) fail(`batch body ${d.bodies}`);
  if (d.urls.some((u) => /vulns\//.test(u) && !/vulns\/(GHSA|PYSEC)-/.test(u))) fail(`detail requests ${d.urls}`);
  const order = await d.page.evaluate(() => [...document.querySelectorAll('.pv-out [data-pkg]')].map((c) => c.dataset.pkg));
  if (order[0] !== 'jinja2@2.10') fail(`worst package first: ${order}`);
  console.log('ok: pasted requirements.txt batch-checks names and versions only, folds aliases, lists unpinned lines');

  // ---- manifest: package.json file ----
  await d.page.setInputFiles('#pv-file', { name: 'package.json', mimeType: 'application/json', buffer: Buffer.from(JSON.stringify({ name: 'app', dependencies: { lodash: '^4.17.15', express: '4.18.2', x: 'latest' } })) });
  await d.page.waitForFunction(() => /Read as package\.json/.test(document.querySelector('.pv-out')?.innerText || ''));
  t = await outText(d.page);
  if (!t.includes('1 of 2 packages') || !t.includes('checked at its lowest version')) fail(`package.json file: ${t.slice(0, 200)}`);
  await d.page.setInputFiles('#pv-file', { name: 'Gemfile.lock', mimeType: 'text/plain', buffer: Buffer.from('GEM\n') });
  await d.page.waitForFunction(() => /Supported files/.test(document.querySelector('.pv-out')?.innerText || ''));
  console.log('ok: package.json file read in the browser; unsupported file explained');

  // ---- GHSA through the smart input ----
  let r = await ghsa(d.page, 'ghsa-29mw-wpgm-hmr9');
  if (r.badge !== 'Advisory' || r.modules.join() !== 'mod-package-vulns') fail(`GHSA routing: ${r.badge} ${r.modules}`);
  if (r.status !== 'caution' || r.pill !== 'Medium') fail(`GHSA status ${r.status} "${r.pill}"`);
  for (const s of ['Regular Expression Denial of Service', 'All versions of package lodash prior to 4.17.21', 'Full details', 'CVE-2020-28500', 'CWE-1333', 'npm lodash', 'fixed 4.17.21', 'Open on GitHub']) if (!r.text.includes(s)) fail(`GHSA: missing "${s}"`);
  // the summary chip keeps the advisory view rather than switching to the panel
  await d.page.goto(`${BASE}#q=GHSA-29mw-wpgm-hmr9&tool=package-vulns`);
  await d.page.waitForSelector('#mod-package-vulns .cve-head');
  r = await ghsa(d.page, 'GHSA-2222-3333-4444');
  if (r.pill !== 'Not found' || !/not in OSV\.dev/.test(r.text)) fail(`GHSA not found: ${r.pill}`);
  console.log('ok: GHSA IDs route to the advisory view; unknown IDs say so');
  if (d.errs.length) fail(`desktop console errors: ${d.errs.join(' | ')}`);

  // ---- dark ----
  r = await ghsa(d.page, 'GHSA-29mw-wpgm-hmr9');
  await d.page.click('[data-theme-toggle]');
  if (await d.page.getAttribute('html', 'data-theme') !== 'dark') fail('dark mode');
  if (SHOTS) {
    await d.page.setViewportSize({ width: 1440, height: 1100 });
    await d.page.waitForTimeout(300);
    await d.page.screenshot({ path: path.join(shotDir, 'package-vulns-ghsa-dark.png') });
  }
  await d.page.goto(`${BASE}#tool=package-vulns`);
  await d.page.click('#pv-sample');
  await d.page.waitForSelector('.pv-out .pv-summary');
  if (SHOTS) {
    const h = await d.page.evaluate(() => document.querySelector('.main')?.scrollHeight || document.body.scrollHeight);
    await d.page.setViewportSize({ width: 1440, height: Math.max(900, h + 40) });
    await d.page.waitForTimeout(300);
    await d.page.screenshot({ path: path.join(shotDir, 'package-vulns-dark.png'), fullPage: true });
  }
  if (d.errs.length) fail(`dark console errors: ${d.errs.join(' | ')}`);
  console.log('ok: dark mode');
  await d.ctx.close();

  // ---- mobile, light and dark ----
  for (const scheme of ['light', 'dark']) {
    const m = await open({ viewport: { width: 390, height: 844 }, deviceScaleFactor: 2, isMobile: true, hasTouch: true, colorScheme: scheme });
    await m.page.goto(`${BASE}#tool=package-vulns`);
    await m.page.waitForSelector('#pv-pkg');
    if (scheme === 'dark' && await m.page.getAttribute('html', 'data-theme') !== 'dark') await m.page.click('[data-theme-toggle]');
    await single(m.page, 'lodash@4.17.15');
    const over = await m.page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth);
    if (over > 1) fail(`mobile ${scheme}: overflow ${over}px`);
    const tap = await m.page.evaluate(() => Math.min(...[...document.querySelectorAll('#pv-check, #pv-eco, #pv-scan, #pv-sample')].map((b) => b.getBoundingClientRect().height)));
    if (tap < 44) fail(`mobile ${scheme}: tap target ${tap}px`);
    if (SHOTS) await m.page.screenshot({ path: path.join(shotDir, `package-vulns-mobile-${scheme}.png`), fullPage: true });
    if (m.errs.length) fail(`mobile ${scheme} console errors: ${m.errs.join(' | ')}`);
    console.log(`ok: mobile ${scheme} fits, no overflow, 44px targets`);
    await m.ctx.close();
  }

  // ---- live ----
  const l = await open({ viewport: { width: 1280, height: 900 } }, false);
  try {
    await l.page.goto(`${BASE}#tool=package-vulns`);
    await l.page.waitForSelector('#pv-pkg');
    t = await single(l.page, 'lodash@4.17.15');
    if (/unavailable/.test(t)) console.log('warn: live OSV unavailable:', t.slice(0, 120));
    else if (!/lodash@4\.17\.15 has \d+ advisor/.test(t)) fail(`live single: ${t.slice(0, 120)}`);
    else console.log('ok: live OSV query', t.split('\n')[0]);
    await l.page.fill('#pv-manifest', 'jinja2==2.10\nrequests==2.32.3');
    await l.page.click('#pv-scan');
    await l.page.waitForFunction(() => /packages? with known advisories|unavailable/.test(document.querySelector('.pv-out')?.innerText || ''), null, { timeout: 45000 });
    t = await outText(l.page);
    if (!/[12] of 2 packages/.test(t) || !t.includes('jinja2@2.10')) fail(`live batch: ${t.slice(0, 160)}`); else console.log('ok: live OSV batch', t.split('\n')[0]);
    r = await ghsa(l.page, 'GHSA-29mw-wpgm-hmr9');
    if (!/lodash/i.test(r.text)) fail(`live GHSA: ${r.pill}`); else console.log('ok: live GHSA', r.pill);
    if (l.errs.length) fail(`live console errors: ${l.errs.join(' | ')}`);
  } catch (e) { console.log('warn: live check skipped:', e.message); }
  await l.ctx.close();

  await browser.close();
  console.log(fails ? `${fails} failure(s)` : 'All package vulnerability tests passed');
  process.exit(fails ? 1 : 0);
})();
