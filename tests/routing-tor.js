// IP lookup routing (RIPEstat) and Tor (Onionoo): mocked valid / invalid / not announced / Tor exit / relay / outage,
// private IP (no request), a live check, light, dark and mobile.
// Usage: python3 -m http.server 8811 &  then  node tests/routing-tor.js [baseUrl] [--shots]
const { chromium } = require('playwright');
const path = require('path');
const BASE = process.argv.find((a) => a.startsWith('http')) || 'http://localhost:8811/';
const SHOTS = process.argv.includes('--shots');
const shotDir = path.join(__dirname, '..', 'docs', 'screenshots');
const RIPE = 'https://stat.ripe.net/data/**';
const TOR = 'https://onionoo.torproject.org/**';
const RDAP = 'https://rdap.org/**';
const CORS = { 'access-control-allow-origin': '*', 'content-type': 'application/json' };
const json = (b, status = 200) => ({ status, headers: CORS, body: typeof b === 'string' ? b : JSON.stringify(b) });

const RDAP_BODY = { objectClassName: 'ip network', handle: 'NET-185-220-101-0-1', name: 'EXAMPLE-NET', startAddress: '185.220.101.0', endAddress: '185.220.101.255', country: 'DE',
  cidr0_cidrs: [{ v4prefix: '185.220.101.0', length: 24 }], entities: [{ roles: ['registrant'], vcardArray: ['vcard', [['fn', {}, 'text', 'Example Relays e.V.']]] }] };
// Onionoo matches by prefix: searching .1 also returns .170, so the page must match the exact address.
const TOR_BODY = { relays: [
  { nickname: 'relayon0170', or_addresses: ['185.220.101.170:10170'], exit_addresses: ['185.220.101.170'], flags: ['Exit', 'Fast', 'Running'], last_seen: '2026-12-10 22:00:00', running: true },
  { nickname: 'middleman', or_addresses: ['185.220.101.1:443'], flags: ['Guard', 'Running'], last_seen: '2026-12-10 21:00:00', running: true },
] };

// The app scrolls inside its own pane, so bring the new cards into view and capture the viewport.
async function shot(page, name) {
  await page.evaluate(() => {
    const g = document.querySelector('[data-part="route-tor"]');
    for (let n = g.parentElement; n; n = n.parentElement) {
      if (n.scrollHeight > n.clientHeight + 4 && /auto|scroll/.test(getComputedStyle(n).overflowY)) n.scrollTop += g.getBoundingClientRect().top - n.getBoundingClientRect().top - 140;
    }
    window.scrollBy(0, g.getBoundingClientRect().top - 140);
  });
  await page.screenshot({ path: path.join(shotDir, name) });
}

(async () => {
  const browser = await chromium.launch({ channel: process.env.PW_CHANNEL || 'chrome' });
  let fails = 0;
  const fail = (m) => { fails++; console.log('FAIL:', m); };
  let ripe = { rpki: 'valid', announced: true, down: false };
  let tor = () => json(TOR_BODY);

  async function open(opts, mock = true) {
    const ctx = await browser.newContext(opts);
    const page = await ctx.newPage();
    const errs = []; const reqs = [];
    page.on('pageerror', (e) => errs.push(e.message));
    page.on('console', (m) => { if (m.type() === 'error') errs.push(m.text()); });
    page.on('request', (r) => { if (/stat\.ripe\.net|onionoo\.torproject\.org/.test(r.url())) reqs.push(r.url()); });
    if (mock) {
      await page.route(RDAP, (r) => r.fulfill(json(RDAP_BODY)));
      await page.route(RIPE, (r) => {
        const u = r.request().url();
        if (ripe.down) return r.fulfill(json('busy', 503));
        // Each IP gets its own /32 so the cached RPKI call (keyed on AS + prefix) does not leak between cases.
        const ip = decodeURIComponent((u.match(/resource=([^&]+)/) || [])[1] || '');
        if (u.includes('prefix-overview')) return r.fulfill(json({ data: ripe.announced ? { announced: true, resource: `${ip}/32`, asns: [{ asn: 60729, holder: 'ZWIEBELFREUNDE' }] } : { announced: false, resource: '185.220.101.1', asns: [] } }));
        return r.fulfill(json({ data: { status: ripe.rpki } }));
      });
      await page.route(TOR, (r) => r.fulfill(tor()));
    }
    return { ctx, page, errs, reqs };
  }
  async function look(page, q) {
    await page.goto(`${BASE}#q=${encodeURIComponent(q)}&tool=ip-lookup`);
    await page.waitForSelector('#mod-ip-lookup');
    await page.waitForFunction(() => document.querySelector('#mod-ip-lookup').getAttribute('aria-busy') !== 'true', null, { timeout: 30000 });
    return page.evaluate(() => {
      const s = document.querySelector('#mod-ip-lookup');
      const g = s.querySelector('[data-part="route-tor"]');
      return { status: s.querySelector('.section-status .pill')?.dataset.status, pill: s.querySelector('.section-status').textContent.trim(), text: s.innerText, grid: g ? g.innerText : '', pills: g ? [...g.querySelectorAll('.pill')].map((p) => p.dataset.status) : [] };
    });
  }

  const d = await open({ viewport: { width: 1440, height: 900 }, colorScheme: 'light' });
  let r = await look(d.page, '185.220.101.1');
  if (!/AS60729/.test(r.grid) || !/185\.220\.101\.1\/32/.test(r.grid) || !/RPKI valid/.test(r.grid) || !r.pills.includes('low')) fail(`valid: ${r.grid}`);
  if (!/Tor relay/.test(r.grid) || /Tor exit relay/.test(r.grid) || !/middleman/.test(r.text) || /relayon0170/.test(r.text)) fail(`relay exact match: ${r.grid}`);
  if (r.status !== 'unknown' || !/Not scored/.test(r.pill)) fail(`relay status ${r.status} ${r.pill}`);
  console.log('ok: RPKI valid shows teal, and a non-exit relay is matched exactly (not .170)');

  r = await look(d.page, '185.220.101.170');
  if (!/Tor exit relay/.test(r.grid) || r.status !== 'caution' || !/Tor exit/.test(r.pill)) fail(`exit: ${r.status} ${r.pill} ${r.grid}`);
  if (SHOTS) await shot(d.page, 'routing-tor-exit-light.png');
  console.log('ok: Tor exit raises IP lookup to Caution', r.pill);

  ripe.rpki = 'invalid_asn';
  r = await look(d.page, '185.220.101.2');
  if (!/RPKI invalid/.test(r.grid) || r.status !== 'caution' || !/Not a Tor relay/.test(r.grid)) fail(`invalid: ${r.status} ${r.grid}`);
  console.log('ok: RPKI invalid is amber and raises status; unmatched IP is "Not a Tor relay"');

  ripe.rpki = 'unknown';
  r = await look(d.page, '185.220.101.3');
  if (!/No ROA/.test(r.grid) || !r.pills.includes('unknown')) fail(`unknown rpki: ${r.grid}`);
  ripe.announced = false;
  r = await look(d.page, '185.220.101.4');
  if (!/Not announced/.test(r.grid)) fail(`not announced: ${r.grid}`);
  console.log('ok: no ROA is slate; unannounced space says so plainly');

  ripe = { rpki: 'valid', announced: true, down: true };
  tor = () => json('down', 503);
  r = await look(d.page, '185.220.101.5');
  if ((r.grid.match(/Unavailable/g) || []).length < 2 || !/EXAMPLE-NET/.test(r.text) || !/Open on RIPEstat/.test(r.text)) fail(`outage: ${r.grid}`);
  console.log('ok: RIPEstat and Onionoo outages show "Unavailable" and keep the RDAP result');
  ripe.down = false; tor = () => json(TOR_BODY);

  const before = d.reqs.length;
  await look(d.page, '10.0.0.1');
  await look(d.page, '2001:db8::1');
  if (d.reqs.length !== before) fail(`private/documentation IPs made ${d.reqs.length - before} request(s)`);
  console.log('ok: private and documentation IPs send nothing to RIPEstat or Onionoo');

  // Export carries the routing facts
  const md = await d.page.evaluate(async () => { await new Promise((res) => setTimeout(res, 0)); return document.querySelector('#results').innerText; });
  if (!md) fail('results empty');

  await look(d.page, '185.220.101.170');
  await d.page.click('.switch-rail');
  if (await d.page.getAttribute('html', 'data-theme') !== 'dark') fail('dark mode did not switch');
  if (SHOTS) await shot(d.page, 'routing-tor-exit-dark.png');
  const errs = d.errs.filter((e) => !/status of 503/.test(e));
  if (errs.length) fail(`desktop console errors:\n  ${errs.join('\n  ')}`);
  console.log('ok: dark mode');
  await d.ctx.close();

  // live, unmocked
  const live = await open({ viewport: { width: 1440, height: 900 }, colorScheme: 'light' }, false);
  r = await look(live.page, '8.8.8.8');
  if (!/AS15169/.test(r.grid) || !/RPKI valid/.test(r.grid) || !/Not a Tor relay/.test(r.grid)) fail(`live 8.8.8.8: ${r.grid}`);
  else console.log('ok: live 8.8.8.8 is AS15169, RPKI valid, not a Tor relay');
  if (SHOTS) await shot(live.page, 'routing-tor-live-light.png');
  r = await look(live.page, '2606:4700:4700::1111');
  if (!/AS13335/.test(r.grid)) fail(`live IPv6: ${r.grid}`);
  else console.log('ok: live IPv6 2606:4700:4700::1111 is AS13335', /RPKI valid/.test(r.grid) ? 'RPKI valid' : '');
  if (live.errs.length) fail(`live console errors:\n  ${live.errs.join('\n  ')}`);
  await live.ctx.close();

  for (const scheme of ['light', 'dark']) {
    const m = await open({ viewport: { width: 390, height: 844 }, deviceScaleFactor: 2, isMobile: true, hasTouch: true, colorScheme: scheme });
    await look(m.page, '185.220.101.170');
    const w = await m.page.evaluate(() => document.documentElement.scrollWidth);
    if (w > 390) fail(`mobile ${scheme}: page is ${w}px wide`);
    if (SHOTS) await shot(m.page, `routing-tor-mobile-${scheme}.png`);
    if (m.errs.length) fail(`mobile ${scheme} console errors:\n  ${m.errs.join('\n  ')}`);
    console.log(`ok: mobile ${scheme} layout (${w}px)`);
    await m.ctx.close();
  }

  await browser.close();
  console.log(fails ? `\n${fails} FAILURE(S)` : '\nALL PASSED');
  process.exit(fails ? 1 : 0);
})();
