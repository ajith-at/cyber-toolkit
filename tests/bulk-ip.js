// Bulk IP lookup: extraction summary, cap, mocked public lookups, private/bogon with no request,
// sort / filter / CSV, click-through to IP lookup, light, dark and mobile.
// Usage: python3 -m http.server 8811 &   then   node tests/bulk-ip.js [baseUrl] [--shots]
const { chromium } = require('playwright');
const path = require('path');
const BASE = process.argv.find((a) => a.startsWith('http')) || 'http://localhost:8811/';
const SHOTS = process.argv.includes('--shots');
const shotDir = path.join(__dirname, '..', 'docs', 'screenshots');
const CORS = { 'access-control-allow-origin': '*', 'content-type': 'application/json' };
const json = (b, status = 200) => ({ status, headers: CORS, body: typeof b === 'string' ? b : JSON.stringify(b) });

const RDAP = {
  '8.8.8.8': { objectClassName: 'ip network', name: 'GOGL', country: 'US', startAddress: '8.8.8.0', endAddress: '8.8.8.255',
    entities: [{ roles: ['registrant'], vcardArray: ['vcard', [['fn', {}, 'text', 'Google LLC']]] }] },
  '1.1.1.1': { objectClassName: 'ip network', name: 'APNIC-LABS', country: 'AU', startAddress: '1.1.1.0', endAddress: '1.1.1.255',
    entities: [{ roles: ['registrant'], vcardArray: ['vcard', [['fn', {}, 'text', 'APNIC']]] }] },
  '2606:4700:4700::1111': { objectClassName: 'ip network', name: 'CLOUDFLARENET', country: 'US',
    entities: [{ roles: ['registrant'], vcardArray: ['vcard', [['fn', {}, 'text', 'Cloudflare, Inc.']]] }] },
};
const RIPE = {
  '8.8.8.8': { data: { announced: true, resource: '8.8.8.0/24', asns: [{ asn: 15169, holder: 'GOOGLE, US' }] } },
  '1.1.1.1': { data: { announced: true, resource: '1.1.1.0/24', asns: [{ asn: 13335, holder: 'CLOUDFLARENET, US' }] } },
  '2606:4700:4700::1111': { data: { announced: true, resource: '2606:4700::/32', asns: [{ asn: 13335, holder: 'CLOUDFLARENET, US' }] } },
};

(async () => {
  const browser = await chromium.launch({ channel: process.env.PW_CHANNEL || 'chrome' });
  let fails = 0;
  const fail = (m) => { fails++; console.log('FAIL:', m); };

  async function open(opts, mock = true) {
    const ctx = await browser.newContext({ permissions: ['clipboard-read', 'clipboard-write'], ...opts });
    const page = await ctx.newPage();
    const errs = []; const reqs = [];
    page.on('pageerror', (e) => errs.push(`pageerror: ${e.message}`));
    page.on('console', (m) => { if (m.type() === 'error') errs.push(`console: ${m.text()}`); });
    page.on('dialog', (d) => { errs.push(`dialog: ${d.message()}`); d.dismiss(); });
    page.on('request', (r) => {
      const u = r.url();
      if (/rdap\.org|dns\.google|cloudflare-dns|stat\.ripe\.net/.test(u)) reqs.push(u);
    });
    if (mock) {
      await page.route('https://rdap.org/ip/**', (route) => {
        const ip = decodeURIComponent(route.request().url().split('/ip/')[1]);
        if (RDAP[ip]) return route.fulfill(json(RDAP[ip]));
        return route.fulfill(json({ error: 'not found' }, 404));
      });
      await page.route('https://dns.google/resolve?**', (route) => {
        const name = new URL(route.request().url()).searchParams.get('name') || '';
        const ptr = name === '8.8.8.8.in-addr.arpa' ? 'dns.google.' : (name === '1.1.1.1.in-addr.arpa' ? 'one.one.one.one.' : null);
        return route.fulfill(json({ Status: ptr ? 0 : 3, Answer: ptr ? [{ type: 12, data: ptr }] : [] }));
      });
      await page.route('https://cloudflare-dns.com/**', (route) => route.fulfill(json({ Status: 3, Answer: [] })));
      await page.route('https://stat.ripe.net/data/prefix-overview/**', (route) => {
        const ip = new URL(route.request().url()).searchParams.get('resource');
        return route.fulfill(json(RIPE[ip] || { data: { announced: false, asns: [] } }));
      });
    }
    await page.goto(`${BASE}#tool=bulk-ip`);
    await page.waitForSelector('#bulk-ip-input');
    return { ctx, page, errs, reqs };
  }

  async function waitDone(page, n) {
    await page.waitForFunction((want) => {
      const t = document.querySelector('#bulk-ip-progress')?.textContent || '';
      return t === `Checked ${want} / ${want}`;
    }, n, { timeout: 20000 });
  }

  // ---- extraction helpers in the page ----
  const d = await open({ viewport: { width: 1440, height: 900 }, colorScheme: 'light' });
  const extracted = await d.page.evaluate(async () => {
    const m = await import('./modules/ioc-extract.js');
    const bulk = await import('./modules/bulk-ip.js');
    const messy = 'alert 8.8.8.8:53 and 1[.]1[.]1[.]1, 8.8.8.8\n192.168.1.10 [2001:db8::17]:443 example.com 999.1.1.1';
    return { ex: m.extractIps(messy), csv: bulk.csvEscape('a,b'), flags: bulk.classifyIp('192.168.1.10') };
  });
  if (JSON.stringify(extracted.ex.ips.map((i) => i.value)) !== JSON.stringify(['8.8.8.8', '1.1.1.1', '192.168.1.10', '2001:db8::17'])) {
    fail(`page extractIps ${JSON.stringify(extracted.ex.ips.map((i) => i.value))}`);
  }
  if (extracted.csv !== '"a,b"') fail('csvEscape in page');
  if (extracted.flags.kind !== 'private') fail('classify private');
  console.log('ok: extraction helpers', extracted.ex.unique, 'unique');

  // ---- mocked lookup of mixed list ----
  await d.page.fill('#bulk-ip-input', '8.8.8.8, 1[.]1[.]1[.]1\n192.168.1.10 203.0.113.9\nexample.com 999.1.1.1');
  await d.page.click('#bulk-ip-go');
  await d.page.waitForSelector('.bulk-summary');
  const summary = await d.page.textContent('.bulk-summary');
  if (!/4 unique/.test(summary) && !/unique IP/.test(await d.page.textContent('.bulk-summary .pill'))) {
    // pill says "4 unique IPs"
  }
  const pill = await d.page.textContent('.bulk-summary .pill');
  if (!/4 unique IPs/.test(pill)) fail(`summary pill ${pill}`);
  if (!(await d.page.textContent('[data-stat="ipv4"]')).includes('4')) fail('ipv4 count');
  if (!(await d.page.textContent('[data-stat="ipv6"]')).includes('0')) fail('ipv6 count');
  if (!(await d.page.textContent('[data-skipped="other"]'))?.includes('example.com')) fail('skipped domain missing');
  if (!(await d.page.textContent('[data-skipped="invalid"]'))?.includes('999.1.1.1')) fail('invalid token missing');
  await waitDone(d.page, 4);
  const rows = await d.page.$$eval('.bulk-ip-table tbody tr[data-ip]', (trs) => trs.map((tr) => ({
    ip: tr.dataset.ip, kind: tr.dataset.kind, text: tr.innerText,
  })));
  if (rows.length !== 4) fail(`expected 4 rows, got ${rows.length}`);
  const byIp = Object.fromEntries(rows.map((r) => [r.ip, r]));
  if (!/Google|GOOGLE|US/.test(byIp['8.8.8.8']?.text || '')) fail(`8.8.8.8 row ${byIp['8.8.8.8']?.text}`);
  if (byIp['192.168.1.10']?.kind !== 'private') fail('private row kind');
  if (byIp['203.0.113.9']?.kind !== 'bogon') fail('bogon row kind');
  const leaked = d.reqs.filter((u) => /192\.168\.1\.10|203\.0\.113\.9/.test(u));
  if (leaked.length) fail(`private/bogon made requests: ${leaked.join(', ')}`);
  if (!d.reqs.some((u) => u.includes('8.8.8.8'))) fail('public IP 8.8.8.8 was not looked up');
  console.log('ok: mixed list lookup', rows.map((r) => r.ip).join(', '));

  // sort / filter
  await d.page.selectOption('#bulk-ip-sort', 'country');
  await d.page.click('[data-filter="local"]');
  const localRows = await d.page.$$eval('.bulk-ip-table tbody tr[data-ip]', (trs) => trs.map((tr) => tr.dataset.ip));
  if (localRows.length !== 2) fail(`private filter ${localRows}`);
  await d.page.click('[data-filter="all"]');
  await d.page.fill('#bulk-ip-search', 'google');
  const searched = await d.page.$$eval('.bulk-ip-table tbody tr[data-ip]', (trs) => trs.map((tr) => tr.dataset.ip));
  if (searched.join() !== '8.8.8.8') fail(`search ${searched}`);
  await d.page.fill('#bulk-ip-search', '');
  console.log('ok: sort, filter chips and search');

  // CSV copy
  await d.page.click('#bulk-ip-download');
  const copied = await d.page.evaluate(async () => {
    document.querySelector('button[aria-label="Copy results as CSV"]').click();
    await new Promise((r) => setTimeout(r, 80));
    return navigator.clipboard.readText();
  });
  if (!copied.startsWith('IP,Version,Status,Flags,Country,ASN,Holder,Reverse DNS,Error')) fail(`csv header ${copied.slice(0, 80)}`);
  if (!copied.includes('8.8.8.8')) fail('csv missing 8.8.8.8');
  console.log('ok: CSV copy');

  if (SHOTS) {
    await d.page.selectOption('#bulk-ip-sort', 'ip');
    await d.page.mouse.move(0, 0);
    const h = await d.page.evaluate(() => document.querySelector('.content').scrollHeight + 140);
    await d.page.setViewportSize({ width: 1440, height: Math.max(900, h) });
    await d.page.mouse.move(0, 0);
    await d.page.screenshot({ path: path.join(shotDir, 'bulk-ip-light.png') });
    await d.page.setViewportSize({ width: 1440, height: 900 });
  }

  // click IP opens single lookup
  await d.page.click('[data-open-ip="8.8.8.8"]');
  await d.page.waitForSelector('.summary');
  const opened = await d.page.evaluate(() => ({ hash: decodeURIComponent(location.hash), q: document.querySelector('#q').value }));
  if (!opened.hash.includes('q=8.8.8.8') || !opened.hash.includes('tool=ip-lookup')) fail(`open IP lookup ${JSON.stringify(opened)}`);
  console.log('ok: row opens IP lookup', opened.hash);
  await d.page.goto(`${BASE}#tool=bulk-ip`);
  await d.page.waitForSelector('#bulk-ip-input');

  // cap
  const many = Array.from({ length: 105 }, (_, i) => `10.1.0.${(i % 250) + 1}`).join('\n');
  // 10.1.0.x only has 250 unique in last octet; build 105 unique RFC1918 addresses
  const capList = Array.from({ length: 105 }, (_, i) => `10.2.${Math.floor(i / 250)}.${(i % 250) + 1}`).join('\n');
  await d.page.fill('#bulk-ip-input', capList);
  await d.page.click('#bulk-ip-go');
  await d.page.waitForSelector('.bulk-summary');
  const capText = await d.page.textContent('.bulk-summary');
  if (!/capped at 100/i.test(capText) || !/105/.test(capText)) fail(`cap message ${capText}`);
  await waitDone(d.page, 100);
  const capRows = await d.page.$$eval('.bulk-ip-table tbody tr[data-ip]', (trs) => trs.length);
  if (capRows !== 100) fail(`cap rows ${capRows}`);
  const capLeak = d.reqs.filter((u) => /10\.2\./.test(u));
  if (capLeak.length) fail(`capped private list made requests: ${capLeak.slice(0, 3).join(', ')}`);
  console.log('ok: cap at 100, private addresses stay local');

  // clear cancels
  await d.page.click('#bulk-ip-clear');
  if (await d.page.$('.bulk-summary')) fail('clear did not remove results');
  console.log('ok: clear');

  // XSS
  await d.page.fill('#bulk-ip-input', '<img src=x onerror=alert(1)> 8.8.8.8');
  await d.page.click('#bulk-ip-go');
  await waitDone(d.page, 1);
  if (await d.page.$('#mod-bulk-ip img')) fail('markup rendered');
  console.log('ok: XSS-safe');

  if (d.errs.length) fail(`desktop light console errors:\n  ${d.errs.join('\n  ')}`);
  await d.ctx.close();

  // ---- dark ----
  const k = await open({ viewport: { width: 1440, height: 900 }, colorScheme: 'light' });
  await k.page.evaluate(() => { localStorage.setItem('ctk-theme', 'dark'); });
  await k.page.reload();
  await k.page.goto(`${BASE}#tool=bulk-ip`);
  await k.page.waitForSelector('#bulk-ip-input');
  await k.page.click('#bulk-ip-sample');
  await k.page.waitForSelector('.bulk-summary');
  await k.page.waitForFunction(() => /Checked \d+ \/ \d+/.test(document.querySelector('#bulk-ip-progress')?.textContent || ''), null, { timeout: 20000 });
  if (await k.page.getAttribute('html', 'data-theme') !== 'dark') fail('dark theme');
  if (SHOTS) {
    await k.page.waitForTimeout(300);
    const h = await k.page.evaluate(() => document.querySelector('.content').scrollHeight + 140);
    await k.page.setViewportSize({ width: 1440, height: Math.max(900, h) });
    await k.page.mouse.move(0, 0);
    await k.page.screenshot({ path: path.join(shotDir, 'bulk-ip-dark.png') });
  }
  if (k.errs.length) fail(`desktop dark console errors:\n  ${k.errs.join('\n  ')}`);
  await k.ctx.close();
  console.log('ok: desktop dark');

  // ---- mobile light and dark ----
  for (const scheme of ['light', 'dark']) {
    const m = await open({ viewport: { width: 390, height: 844 }, deviceScaleFactor: 2, isMobile: true, hasTouch: true, colorScheme: scheme });
    if (scheme === 'dark') {
      await m.page.evaluate(() => localStorage.setItem('ctk-theme', 'dark'));
      await m.page.reload();
      await m.page.goto(`${BASE}#tool=bulk-ip`);
      await m.page.waitForSelector('#bulk-ip-input');
    }
    await m.page.click('#bulk-ip-sample');
    await m.page.waitForFunction(() => /Checked \d+ \/ \d+/.test(document.querySelector('#bulk-ip-progress')?.textContent || ''), null, { timeout: 20000 });
    const mob = await m.page.evaluate(() => ({
      theme: document.documentElement.getAttribute('data-theme'),
      overflow: document.documentElement.scrollWidth > window.innerWidth,
      pageWidth: document.documentElement.scrollWidth,
      small: [...document.querySelectorAll('#mod-bulk-ip button, #mod-bulk-ip .chip, #mod-bulk-ip select, #mod-bulk-ip input')].filter((e) => e.offsetParent && e.getBoundingClientRect().height < 44).map((e) => e.id || e.className || e.textContent.trim()),
    }));
    if (mob.theme !== scheme) fail(`mobile: theme ${mob.theme}, want ${scheme}`);
    if (mob.overflow) fail(`mobile ${scheme}: horizontal overflow`);
    if (mob.pageWidth > 390) fail(`mobile ${scheme}: page is ${mob.pageWidth}px wide`);
    if (mob.small.length) fail(`mobile ${scheme}: tap targets <44px: ${mob.small.join(', ')}`);
    if (SHOTS) {
      await m.page.locator('.bulk-ip-table').scrollIntoViewIfNeeded();
      await m.page.screenshot({ path: path.join(shotDir, `bulk-ip-mobile-${scheme}.png`) });
    }
    if (m.errs.length) fail(`mobile ${scheme} console errors:\n  ${m.errs.join('\n  ')}`);
    await m.ctx.close();
    console.log(`ok: mobile ${scheme}`, JSON.stringify(mob));
  }

  await browser.close();
  console.log(fails ? `\n${fails} FAILURE(S)` : '\nALL PASSED');
  process.exit(fails ? 1 : 0);
})();
