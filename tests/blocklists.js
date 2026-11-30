// Mail blocklists (DNSBL via DNS-over-HTTPS): mocked listed / clean / resolver-blocked / unexpected / failing answers,
// Copy as Markdown and Download JSON, IPv6 and private (no request), a live check of the standard 127.0.0.2 test entry,
// live 8.8.8.8, light, dark and mobile. Usage: python3 -m http.server 8811 &  then  node tests/blocklists.js [baseUrl] [--shots]
const { chromium } = require('playwright');
const path = require('path');
const fs = require('fs');
const BASE = process.argv.find((a) => a.startsWith('http')) || 'http://localhost:8811/';
const SHOTS = process.argv.includes('--shots');
const shotDir = path.join(__dirname, '..', 'docs', 'screenshots');
const CORS = { 'access-control-allow-origin': '*', 'content-type': 'application/json' };
const ZONES = ['bl.spamcop.net', 'b.barracudacentral.org', 'psbl.surriel.com', 'bl.mailspike.net', 'dnsbl-1.uceprotect.net'];

// Mocked answers per IP: zone -> { a: [...] } (NOERROR with A records), 'nx', 'servfail' or 'http503'.
const MOCK = {
  '203.0.114.50': { 'bl.spamcop.net': { a: ['127.0.0.2'] }, 'b.barracudacentral.org': { a: ['127.0.0.2'] }, 'dnsbl-1.uceprotect.net': { a: ['127.0.0.2'] } },
  '203.0.114.51': {},
  '203.0.114.52': { 'psbl.surriel.com': { a: ['127.0.0.2'] }, 'dnsbl-1.uceprotect.net': { a: ['127.255.255.254'] }, 'bl.mailspike.net': 'servfail', 'bl.spamcop.net': { a: ['198.51.100.7'] } },
  '203.0.114.53': Object.fromEntries(ZONES.map((z) => [z, 'http503'])),
};
const rev = (ip) => ip.split('.').reverse().join('.');

function answer(url) {
  const name = new URL(url).searchParams.get('name') || '';
  for (const [ip, zones] of Object.entries(MOCK)) {
    const zone = ZONES.find((z) => name === `${rev(ip)}.${z}`);
    if (!zone) continue;
    const m = zones[zone] || 'nx';
    if (m === 'http503') return { status: 503, headers: CORS, body: 'busy' };
    const Status = m === 'nx' ? 3 : m === 'servfail' ? 2 : 0;
    return { status: 200, headers: CORS, body: JSON.stringify({ Status, Answer: (m.a || []).map((d) => ({ name: `${name}.`, type: 1, TTL: 300, data: d })) }) };
  }
  return { status: 200, headers: CORS, body: JSON.stringify({ Status: 3 }) };
}

async function tallShot(page, file) {
  await page.waitForTimeout(300);
  const h = await page.evaluate(() => Math.max(document.querySelector('.main')?.scrollHeight || 0, document.body.scrollHeight));
  const vp = page.viewportSize();
  await page.setViewportSize({ width: vp.width, height: Math.max(vp.height, h + 40) });
  await page.screenshot({ path: path.join(shotDir, file), fullPage: true });
  await page.setViewportSize(vp);
}

(async () => {
  const browser = await chromium.launch({ channel: process.env.PW_CHANNEL || 'chrome' });
  let fails = 0;
  const fail = (m) => { fails++; console.log('FAIL:', m); };

  async function open(opts, mock = true) {
    const ctx = await browser.newContext(opts);
    const page = await ctx.newPage();
    const errs = []; const reqs = [];
    page.on('pageerror', (e) => errs.push(e.message));
    page.on('console', (m) => { if (m.type() === 'error') errs.push(m.text()); });
    page.on('request', (r) => { if (/^https:\/\/(dns\.google|cloudflare-dns\.com)\//.test(r.url()) && ZONES.some((z) => r.url().includes(z))) reqs.push(r.url()); });
    if (mock) {
      await page.route('https://dns.google/resolve**', (route) => route.fulfill(answer(route.request().url())));
      await page.route('https://cloudflare-dns.com/dns-query**', (route) => route.fulfill(answer(route.request().url())));
    }
    return { ctx, page, errs, reqs };
  }
  async function look(page, q, tool = 'blocklists') {
    await page.goto(`${BASE}#q=${encodeURIComponent(q)}${tool ? `&tool=${tool}` : ''}`);
    await page.waitForSelector('#mod-blocklists');
    await page.waitForFunction(() => document.querySelector('#mod-blocklists').getAttribute('aria-busy') !== 'true', null, { timeout: 30000 });
    return page.evaluate(() => {
      const s = document.querySelector('#mod-blocklists');
      const rows = Object.fromEntries([...s.querySelectorAll('table.kv tr')].map((tr) => [tr.querySelector('th').textContent.trim(), tr.querySelector('.pill')?.textContent.trim()]));
      const links = [...s.querySelectorAll('a.ext')];
      return { status: s.querySelector('.section-status .pill')?.dataset.status, pill: s.querySelector('.section-status').textContent.trim(), text: s.innerText, rows,
        safeLinks: links.length > 0 && links.every((a) => a.target === '_blank' && /noopener/.test(a.rel) && a.href.startsWith('https://')) };
    });
  }

  // ---- desktop light, mocked ----
  const d = await open({ viewport: { width: 1440, height: 900 }, colorScheme: 'light', acceptDownloads: true, permissions: ['clipboard-read', 'clipboard-write'] });

  let r = await look(d.page, '203.0.114.50');
  if (r.status !== 'caution' || r.pill !== 'Listed on 3 lists') fail(`listed: ${r.status} "${r.pill}"`);
  if (r.rows.SpamCop !== 'Listed' || r.rows.Barracuda !== 'Listed' || r.rows.PSBL !== 'Not listed' || r.rows['UCEPROTECT Level 1'] !== 'Listed') fail(`listed rows ${JSON.stringify(r.rows)}`);
  for (const t of ['bl.spamcop.net → 127.0.0.2', 'Check or delist on SpamCop', 'Check on Spamhaus', 'More lists on MXToolbox']) if (!r.text.includes(t)) fail(`listed: missing "${t}"`);
  if (!r.safeLinks) fail('listed: external links must open safely in a new tab');
  console.log('ok: listed on 3 lists = Caution', JSON.stringify(r.rows));

  // export on the full IP view (InternetDB mocked so its 'not seen' 404 does not log a console error)
  await d.page.route('https://internetdb.shodan.io/**', (route) => route.fulfill({ status: 200, headers: CORS, body: JSON.stringify({ ip: '203.0.114.50', ports: [25], hostnames: [], tags: [], cpes: [], vulns: [] }) }));
  await look(d.page, '203.0.114.50', null);
  await d.page.waitForFunction(() => ![...document.querySelectorAll('section.module')].some((s) => s.getAttribute('aria-busy') === 'true'), null, { timeout: 45000 });
  await d.page.click('.summary-export button[aria-label="Copy results as Markdown"]');
  await d.page.waitForTimeout(300);
  const clip = await d.page.evaluate(() => navigator.clipboard.readText());
  for (const t of ['Mail blocklists', '`Listed on 3 of 5 checked: SpamCop, Barracuda, UCEPROTECT Level 1`', '| SpamCop (bl.spamcop.net) | `Listed (127.0.0.2)`']) if (!clip.includes(t)) fail(`markdown missing "${t}"`);
  const [dl] = await Promise.all([d.page.waitForEvent('download'), d.page.click('.summary-export button[aria-label="Download results as JSON"]')]);
  const json = JSON.parse(fs.readFileSync(await dl.path(), 'utf8'));
  const bl = json.results.find((x) => x.id === 'blocklists');
  if (!bl || bl.status !== 'caution' || bl.facts['PSBL (psbl.surriel.com)'] !== 'Not listed') fail(`json ${JSON.stringify(bl)}`);
  console.log('ok: Copy as Markdown and Download JSON include the blocklist facts');

  r = await look(d.page, '203.0.114.51');
  if (r.status !== 'low' || r.pill !== 'Not listed' || Object.values(r.rows).some((v) => v !== 'Not listed')) fail(`clean: ${r.status} "${r.pill}" ${JSON.stringify(r.rows)}`);
  if (SHOTS) await tallShot(d.page, 'blocklists-clean-light.png');
  console.log('ok: clean IP = Low, all Not listed');

  r = await look(d.page, '203.0.114.52');
  if (r.status !== 'caution' || r.pill !== 'Listed on 1 list') fail(`mixed: ${r.status} "${r.pill}"`);
  const want = { SpamCop: 'Not checked', Barracuda: 'Not listed', PSBL: 'Listed', Mailspike: 'Not checked', 'UCEPROTECT Level 1': 'Not checked (resolver blocked)' };
  for (const [k, v] of Object.entries(want)) if (r.rows[k] !== v) fail(`mixed: ${k} is "${r.rows[k]}", want "${v}"`);
  for (const t of ['refused to answer this public DNS resolver', 'unexpected answer', 'SERVFAIL']) if (!r.text.includes(t)) fail(`mixed: missing "${t}"`);
  if (SHOTS) await tallShot(d.page, 'blocklists-light.png');
  console.log('ok: 127.255.255.x = "Not checked (resolver blocked)", non-127 answer and SERVFAIL = "Not checked", 1 listing = Caution');

  r = await look(d.page, '203.0.114.53');
  if (r.status !== 'unknown' || r.pill !== 'Not checked' || !/No list could be checked/.test(r.text)) fail(`outage: ${r.status} "${r.pill}"`);
  console.log('ok: full DoH outage = Unknown / Not checked');

  const before = d.reqs.length;
  r = await look(d.page, '2606:4700:4700::1111');
  if (!/IPv4 addresses only/.test(r.text)) fail('IPv6 message');
  r = await look(d.page, '192.168.1.1');
  if (!/private/.test(r.text) || r.pill !== 'Not available') fail('private message');
  r = await look(d.page, '127.0.0.2');
  if (r.pill !== 'Not available') fail('loopback should be Not available');
  if (d.reqs.length !== before) fail(`IPv6/private/loopback made ${d.reqs.length - before} DNSBL request(s)`);
  console.log('ok: IPv6, private and loopback addresses are "Not available" with no request');

  // dark (mocked)
  await look(d.page, '203.0.114.52');
  await d.page.click('.switch-rail');
  if (await d.page.getAttribute('html', 'data-theme') !== 'dark') fail('dark mode did not switch');
  if (SHOTS) await tallShot(d.page, 'blocklists-dark.png');
  const ov = await d.page.evaluate(() => document.documentElement.scrollWidth > document.documentElement.clientWidth);
  if (ov) fail('desktop horizontal overflow');
  await d.page.click('.switch-rail');
  // The deliberate 503 responses are logged by the browser; those are expected.
  const errs = d.errs.filter((e) => !/status of 503/.test(e));
  if (errs.length) fail(`desktop console errors:\n  ${errs.join('\n  ')}`);
  await d.ctx.close();

  // ---- live ----
  const l = await open({ viewport: { width: 1440, height: 900 }, colorScheme: 'light' }, false);
  await l.page.goto(BASE);
  // 127.0.0.2 is every DNSBL's standard "always listed" test entry. The UI refuses loopback, so call the checker directly.
  const live = await l.page.evaluate(async () => {
    const m = await import('./modules/blocklists.js');
    const res = await m.checkDnsbls('127.0.0.2');
    return { res: res.map((x) => ({ name: x.name, state: x.state, codes: x.codes })), status: m.assessDnsbl(res).text };
  });
  const listedLive = live.res.filter((x) => x.state === 'listed').length;
  if (listedLive < 4) fail(`live 127.0.0.2 test entry: only ${listedLive} of 5 lists answered Listed ${JSON.stringify(live.res)}`);
  console.log(`ok: live 127.0.0.2 test entry: ${listedLive}/5 Listed`, live.res.map((x) => `${x.name}=${x.state}${x.codes.length ? `(${x.codes.join(',')})` : ''}`).join(' '));
  r = await look(l.page, '8.8.8.8');
  if (!['low', 'caution'].includes(r.status)) fail(`live 8.8.8.8: ${r.status} "${r.pill}"`);
  console.log('ok: live 8.8.8.8', r.pill, JSON.stringify(r.rows));
  if (l.errs.length) fail(`live console errors:\n  ${l.errs.join('\n  ')}`);
  await l.ctx.close();

  // ---- mobile light and dark ----
  for (const scheme of ['light', 'dark']) {
    const m = await open({ viewport: { width: 390, height: 844 }, deviceScaleFactor: 2, isMobile: true, hasTouch: true, colorScheme: scheme });
    await look(m.page, '203.0.114.52');
    const w = await m.page.evaluate(() => document.documentElement.scrollWidth);
    if (w > 390) fail(`mobile ${scheme}: page is ${w}px wide`);
    const small = await m.page.evaluate(() => [...document.querySelectorAll('#mod-blocklists a.ext')].filter((a) => a.getBoundingClientRect().height < 44).length);
    if (small) fail(`mobile ${scheme}: ${small} link(s) under 44px tall`);
    if (SHOTS) await tallShot(m.page, `blocklists-mobile-${scheme}.png`);
    if (m.errs.length) fail(`mobile ${scheme} console errors:\n  ${m.errs.join('\n  ')}`);
    console.log(`ok: mobile ${scheme} layout (${w}px)`);
    await m.ctx.close();
  }

  await browser.close();
  console.log(fails ? `\n${fails} FAILURE(S)` : '\nALL PASSED');
  process.exit(fails ? 1 : 0);
})();
