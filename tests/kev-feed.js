// KEV feed: sorting, filters, cache, fallback, safe rendering and live catalogue in light, dark and mobile views.
// Usage: python3 -m http.server 8811 &   then   node tests/kev-feed.js [baseUrl] [--shots]
const { chromium } = require('playwright');
const assert = require('assert/strict');
const fs = require('fs');
const path = require('path');
const BASE = process.argv.find((a) => a.startsWith('http')) || 'http://localhost:8811/';
const SHOTS = process.argv.includes('--shots');
const shotDir = path.join(__dirname, '..', 'docs', 'screenshots');
const API = 'https://raw.githubusercontent.com/cisagov/kev-data/**';
const CORS = { 'access-control-allow-origin': '*', 'content-type': 'application/json' };
const LOG4J = fs.readFileSync(path.join(__dirname, 'fixtures', 'cve-2021-44228.json'), 'utf8');

const entries = Array.from({ length: 45 }, (_, i) => ({
  cveID: 'CVE-2026-' + (10000 + i),
  vendorProject: i % 2 ? 'Microsoft' : 'Google',
  product: i % 2 ? 'Windows' : 'Chrome',
  vulnerabilityName: 'Example vulnerability ' + i,
  dateAdded: '2026-11-' + String(Math.floor(i / 2) + 1).padStart(2, '0'),
  dueDate: i === 0 ? '' : '2026-12-30',
  shortDescription: 'Example description ' + i,
  requiredAction: 'Apply updates per vendor instructions.',
  knownRansomwareCampaignUse: i % 3 === 0 ? 'Known' : 'Unknown',
}));
entries[1].shortDescription = '<img src=x onerror=alert(1)>';
entries.push({
  cveID: 'CVE-2021-44228', vendorProject: 'Apache', product: 'Log4j2', vulnerabilityName: 'Apache Log4j2 vulnerability',
  dateAdded: '2021-12-10', dueDate: '2021-12-24', shortDescription: 'JNDI lookup', requiredAction: 'Apply updates.',
  knownRansomwareCampaignUse: 'Known',
});
const catalogue = { dateReleased: '2026-12-27T20:00:00Z', vulnerabilities: entries };
const sorted = [...entries].sort((a, b) => b.dateAdded.localeCompare(a.dateAdded));

(async () => {
  const browser = await chromium.launch({ channel: process.env.PW_CHANNEL || 'chrome' });
  let fails = 0;
  const opened = [];

  async function open(opts, { live = false, mode = 'ok', dark = false } = {}) {
    const ctx = await browser.newContext({ permissions: ['clipboard-read', 'clipboard-write'], ...opts });
    if (dark) await ctx.addInitScript(() => localStorage.setItem('ctk-theme', 'dark'));
    const page = await ctx.newPage();
    page.setDefaultTimeout(20000);
    const t = { ctx, page, errs: [], reqs: [], mode, body: catalogue };
    opened.push(t);
    page.on('pageerror', (e) => t.errs.push('pageerror: ' + e.message));
    page.on('dialog', (d) => { t.errs.push('dialog: ' + d.message()); d.dismiss(); });
    page.on('console', (m) => {
      if (m.type() !== 'error' && m.type() !== 'warning') return;
      // Browsers themselves log failed HTTP and network requests; allow only those from a simulated outage.
      const loc = m.location().url || '';
      if (m.type() === 'error' && t.mode !== 'ok' && loc.startsWith('https://raw.githubusercontent.com/') && /Failed to load resource/.test(m.text())) return;
      t.errs.push(m.type() + ': ' + m.text());
    });
    page.on('request', (r) => { if (r.url().startsWith('https://raw.githubusercontent.com/')) t.reqs.push(r.url()); });
    if (!live) {
      await page.route(API, (route) => {
        if (t.mode === 'network') return route.abort('failed');
        if (t.mode === '429') return route.fulfill({ status: 429, headers: CORS, body: 'slow down' });
        if (t.mode === 'bad') return route.fulfill({ status: 200, headers: CORS, body: '<html>not json</html>' });
        return route.fulfill({ status: 200, headers: CORS, body: JSON.stringify(t.body) });
      });
      await page.route('https://vulnerability.circl.lu/**', (route) => route.fulfill({ status: 200, headers: CORS, body: LOG4J }));
      await page.route('https://api.first.org/**', (route) => route.fulfill({
        status: 200, headers: CORS, body: JSON.stringify({ data: [{ cve: 'CVE-2021-44228', epss: '0.94', percentile: '0.99' }] }),
      }));
    }
    await page.goto(BASE + '#tool=kev-feed');
    return t;
  }

  const ready = (t) => t.page.waitForSelector('#kev-search');
  const ids = (t) => t.page.$$eval('.kev-entry', (n) => n.map((e) => e.dataset.cve));
  async function expectIds(t, want) {
    try {
      await t.page.waitForFunction((w) => JSON.stringify([...document.querySelectorAll('.kev-entry')].map((e) => e.dataset.cve)) === JSON.stringify(w), want, { timeout: 5000 });
    } catch {
      assert.deepEqual(await ids(t), want);
    }
  }
  const id = (a) => a.map((e) => e.cveID);
  async function run(name, fn) {
    try { await fn(); console.log('ok:', name); } catch (e) { fails++; console.log('FAIL:', name, '\n', e.message); }
  }
  async function close(t, name) {
    assert.deepEqual(t.errs, [], name + ' console errors');
    await t.ctx.close();
  }

  const views = [
    { name: 'light', opts: { viewport: { width: 1440, height: 900 }, colorScheme: 'light' } },
    { name: 'dark', dark: true, opts: { viewport: { width: 1440, height: 900 }, colorScheme: 'dark' } },
    { name: 'mobile-light', mobile: true, opts: { viewport: { width: 390, height: 844 }, deviceScaleFactor: 1, isMobile: true, hasTouch: true, colorScheme: 'light' } },
    { name: 'mobile-dark', mobile: true, dark: true, opts: { viewport: { width: 390, height: 844 }, deviceScaleFactor: 1, isMobile: true, hasTouch: true, colorScheme: 'dark' } },
  ];

  for (const v of views) {
    await run(v.name + ': feed, filters, details, cache and CVE link', async () => {
      const t = await open(v.opts, { dark: v.dark });
      await ready(t);
      assert.equal(await t.page.getAttribute('html', 'data-theme'), v.dark ? 'dark' : 'light');
      await expectIds(t, id(sorted.slice(0, 20)));
      const first = await t.page.locator('.kev-entry').first().innerText();
      assert.match(first, /Known exploited/);
      assert.match(first, /23 Nov 2026/);
      assert.match(first, /30 Dec 2026/);
      assert.match(await t.page.textContent('#mod-kev-feed'), /28 Dec 2026/);

      await t.page.click('#kev-more');
      await expectIds(t, id(sorted.slice(0, 40)));
      await t.page.click('#kev-more');
      await expectIds(t, id(sorted));
      assert.equal(await t.page.isHidden('#kev-more'), true);
      const missing = t.page.locator('[data-cve="CVE-2026-10000"]');
      assert.match(await missing.innerText(), /CISA due date\s+Not given/);
      const injected = t.page.locator('[data-cve="CVE-2026-10001"]');
      await injected.locator('summary').click();
      assert.match(await injected.innerText(), /<img src=x onerror=alert\(1\)>/);
      assert.equal(await t.page.locator('#mod-kev-feed img').count(), 0);

      await t.page.selectOption('#kev-vendor', 'Microsoft');
      await expectIds(t, id(sorted.filter((e) => e.vendorProject === 'Microsoft').slice(0, 20)));
      await t.page.locator('.kev-check').click();
      await expectIds(t, id(sorted.filter((e) => e.vendorProject === 'Microsoft' && e.knownRansomwareCampaignUse === 'Known')));
      await t.page.click('#kev-reset');
      await expectIds(t, id(sorted.slice(0, 20)));

      await t.page.fill('#kev-search', 'no such product');
      await expectIds(t, []);
      assert.match(await t.page.textContent('#kev-count'), /No matches/);

      await t.page.fill('#kev-search', 'LOG4J');
      await expectIds(t, ['CVE-2021-44228']);
      assert.match(await t.page.locator('.kev-entry').innerText(), /Used by ransomware/);

      if (v.mobile) {
        const layout = await t.page.evaluate(() => ({
          overflow: document.documentElement.scrollWidth > window.innerWidth,
          small: [...document.querySelectorAll('#mod-kev-feed button, #mod-kev-feed select, #mod-kev-feed input[type=search], #mod-kev-feed .kev-check, #mod-kev-feed a, #mod-kev-feed summary')]
            .filter((e) => e.offsetParent && e.getBoundingClientRect().height < 44).map((e) => e.id || e.textContent.trim()),
        }));
        assert.equal(layout.overflow, false, 'horizontal overflow');
        assert.deepEqual(layout.small, [], 'small tap targets');
      }

      await t.page.click('button[aria-label="Copy shown CVE IDs"]');
      await t.page.waitForFunction(() => document.querySelector('button[aria-label="Copy shown CVE IDs"]').textContent.includes('Copied'));
      assert.equal(await t.page.evaluate(() => navigator.clipboard.readText()), 'CVE-2021-44228');
      assert.equal(t.reqs.length, 1);

      await t.page.click('.kev-open');
      await t.page.waitForSelector('#mod-cve-lookup[aria-busy="false"]');
      assert.match(await t.page.innerText('#mod-cve-lookup'), /Log4j/);

      await t.page.goto(BASE + '#tool=kev-feed');
      await ready(t);
      assert.equal(await t.page.inputValue('#kev-search'), 'LOG4J');
      await t.page.reload();
      await ready(t);
      await expectIds(t, id(sorted.slice(0, 20)));
      assert.equal(t.reqs.length, 1, 'reload should use session cache');

      await t.page.click('#kev-refresh');
      await t.page.waitForSelector('#kev-refresh');
      await t.page.waitForFunction(() => !document.querySelector('#mod-kev-feed').textContent.includes("this tab's cache"));
      await ready(t);
      assert.equal(t.reqs.length, 2);
      await close(t, v.name);
    });
  }

  for (const mode of ['429', 'network', 'bad']) {
    await run('fallback and retry: ' + mode, async () => {
      const t = await open(views[2].opts, { mode });
      await t.page.waitForSelector('#kev-retry');
      assert.match(await t.page.innerText('#mod-kev-feed'), /KEV feed unavailable/);
      if (mode === '429') assert.match(await t.page.innerText('#mod-kev-feed'), /limiting requests/);
      const link = t.page.locator('#mod-kev-feed a');
      assert.equal(await link.getAttribute('href'), 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog');
      assert.match(await link.getAttribute('rel'), /noopener/);
      t.mode = 'ok';
      await t.page.click('#kev-retry');
      await ready(t);
      await expectIds(t, id(sorted.slice(0, 20)));
      await close(t, mode);
    });
  }

  await run('blocked storage and empty catalogue', async () => {
    const t = await open(views[0].opts, {});
    await ready(t);
    await t.ctx.addInitScript(() => {
      Storage.prototype.setItem = function () { throw new Error('blocked'); };
      Object.defineProperty(window, 'sessionStorage', { get() { throw new Error('blocked'); } });
    });
    t.body = { vulnerabilities: [] };
    await t.page.reload();
    await ready(t);
    assert.match(await t.page.textContent('#kev-count'), /catalogue is empty/);
    await close(t, 'blocked storage');
  });

  for (const v of views) {
    await run(v.name + ': live CISA catalogue', async () => {
      const t = await open(v.opts, { live: true, dark: v.dark });
      await ready(t);
      assert.equal((await ids(t)).length, 20);
      assert.equal(await t.page.evaluate(() => !!sessionStorage.getItem('ctk-kev-v1')), true, 'live catalogue should fit in session storage');
      assert.equal(await t.page.evaluate(() => document.documentElement.scrollWidth > window.innerWidth), false);
      if (SHOTS) {
        await t.page.evaluate(() => document.fonts.ready);
        if (v.mobile) await t.page.locator('.kev-entry').first().scrollIntoViewIfNeeded();
        else await t.page.setViewportSize({ width: 1440, height: 1500 });
        await t.page.mouse.move(0, 0);
        await t.page.waitForTimeout(300);
        await t.page.screenshot({ path: path.join(shotDir, 'kev-feed-' + v.name + '.png') });
      }
      await close(t, v.name + ' live');
    });
  }

  await browser.close();
  console.log(fails ? '\n' + fails + ' FAILURE(S)' : '\nALL PASSED');
  process.exit(fails ? 1 : 0);
})();
