// Software support: product search, version matching, dates, cache and fallback in light, dark and mobile views.
// Usage: python3 -m http.server 8811 &   then   node tests/software-support.js [baseUrl] [--shots]
const { chromium } = require('playwright');
const assert = require('assert/strict');
const path = require('path');
const BASE = process.argv.find((a) => a.startsWith('http')) || 'http://localhost:8811/';
const SHOTS = process.argv.includes('--shots');
const shotDir = path.join(__dirname, '..', 'docs', 'screenshots');
const API = 'https://endoflife.date/api/v1/products';
const CORS = { 'access-control-allow-origin': '*', 'content-type': 'application/json' };

function offset(n) {
  const today = new Intl.DateTimeFormat('en-CA', { timeZone: 'Australia/Melbourne', year: 'numeric', month: '2-digit', day: '2-digit' }).format(new Date());
  return new Date(Date.parse(today + 'T00:00:00Z') + n * 86400000).toISOString().slice(0, 10);
}
const rel = (name, extra = {}) => ({
  name, label: name, releaseDate: '2021-11-25', isEol: false, eolFrom: offset(400), isEoas: true, eoasFrom: '2023-11-25',
  latest: { name: name + '.3', date: '2026-11-20', link: 'https://example.com/changes' }, ...extra,
});
const products = [
  { name: 'php', label: 'PHP', aliases: [] },
  { name: 'ubuntu', label: 'Ubuntu', aliases: [] },
  { name: 'windows', label: 'Microsoft Windows', aliases: [] },
  { name: 'windows-server', label: 'Microsoft Windows Server', aliases: [] },
];
const php = [
  rel('9.4'),
  rel('9.3', { eolFrom: offset(30) }),
  rel('9.2', { isEol: true, eolFrom: '2025-12-31', eoesFrom: '2028-12-31' }),
  rel('9.1', { isEol: null, eolFrom: null, latest: null }),
  rel('9.0', { label: '<img src=x onerror=alert(1)>', latest: { name: '9.0.1', link: 'javascript:alert(1)' } }),
  ...Array.from({ length: 8 }, (_, i) => rel('5.' + i, { isEol: true, eolFrom: null })),
];
const details = {
  php: { name: 'php', label: 'PHP', releases: php, labels: { eoas: 'Active Support', eol: 'Security Support', eoes: 'Extended Support' }, links: { releasePolicy: 'https://example.com/policy' } },
  ubuntu: { name: 'ubuntu', label: 'Ubuntu', releases: [rel('24.04', { codename: 'Noble Numbat', label: '24.04 (Noble Numbat)' })] },
  windows: { name: 'windows', label: 'Microsoft Windows', releases: [rel('11-24h2-e', { label: '11 24H2 (E)' }), rel('11-24h2-w', { label: '11 24H2 (W)' })] },
};

(async () => {
  const browser = await chromium.launch({ channel: process.env.PW_CHANNEL || 'chrome' });
  let fails = 0;

  async function open(v, { live = false, mode = 'ok', blocked = false } = {}) {
    const ctx = await browser.newContext({ permissions: ['clipboard-read', 'clipboard-write'], ...v.opts });
    if (v.dark) await ctx.addInitScript(() => localStorage.setItem('ctk-theme', 'dark'));
    if (blocked) await ctx.addInitScript(() => { Object.defineProperty(window, 'sessionStorage', { get() { throw new Error('blocked'); } }); });
    const page = await ctx.newPage();
    page.setDefaultTimeout(20000);
    const t = { ctx, page, errs: [], reqs: [], mode, failProduct: false };
    page.on('pageerror', (e) => t.errs.push('pageerror: ' + e.message));
    page.on('dialog', (d) => { t.errs.push('dialog: ' + d.message()); d.dismiss(); });
    page.on('console', (m) => {
      if (m.type() !== 'error' && m.type() !== 'warning') return;
      const loc = m.location().url || '';
      if (m.type() === 'error' && t.simulated && loc.startsWith('https://endoflife.date/') && /Failed to load resource/.test(m.text())) return;
      t.errs.push(m.type() + ': ' + m.text());
    });
    if (mode !== 'ok') t.simulated = true;
    page.on('request', (r) => { if (r.url().startsWith(API)) t.reqs.push(r.url()); });
    if (!live) {
      await page.route(API + '**', (route) => {
        const url = new URL(route.request().url());
        const name = url.pathname.split('/').filter(Boolean)[3];
        if (t.mode !== 'ok' && (!t.failProduct || name)) {
          if (t.mode === 'network') return route.abort('failed');
          if (t.mode === '429') return route.fulfill({ status: 429, headers: CORS, body: 'slow down' });
          if (t.mode === 'bad') return route.fulfill({ status: 200, headers: CORS, body: '<html>not json</html>' });
        }
        const body = name ? { result: details[name] } : { result: products };
        return route.fulfill({ status: 200, headers: CORS, body: JSON.stringify(body) });
      });
    }
    await page.goto(BASE + '#tool=software-support');
    await page.waitForSelector('#eol-product');
    return t;
  }

  async function check(t, product, version = '') {
    await t.page.fill('#eol-product', product);
    await t.page.fill('#eol-version', version);
    await t.page.click('#eol-check');
    await t.page.waitForFunction(() => document.querySelector('#eol-out')?.getAttribute('aria-busy') === 'false' && document.querySelector('#eol-out').children.length > 0);
  }
  const selected = (t) => t.page.getAttribute('#eol-selected', 'data-status');
  async function run(name, fn) {
    try { await fn(); console.log('ok:', name); } catch (e) { fails++; console.log('FAIL:', name, '\n', e.message); }
  }
  async function close(t, name) {
    assert.deepEqual(t.errs, [], name + ' console errors');
    await t.ctx.close();
  }
  async function layout(t, mobile) {
    const r = await t.page.evaluate(() => ({
      overflow: document.documentElement.scrollWidth > window.innerWidth,
      small: [...document.querySelectorAll('#mod-software-support button, #mod-software-support input, #mod-software-support a')]
        .filter((e) => e.offsetParent && e.getBoundingClientRect().height < 44).map((e) => e.id || e.textContent.trim()),
    }));
    assert.equal(r.overflow, false, 'horizontal overflow');
    if (mobile) assert.deepEqual(r.small, [], 'small tap targets');
  }

  const views = [
    { name: 'light', opts: { viewport: { width: 1440, height: 900 }, colorScheme: 'light' } },
    { name: 'dark', dark: true, opts: { viewport: { width: 1440, height: 900 }, colorScheme: 'dark' } },
    { name: 'mobile-light', mobile: true, opts: { viewport: { width: 390, height: 844 }, deviceScaleFactor: 1, isMobile: true, hasTouch: true, colorScheme: 'light' } },
    { name: 'mobile-dark', mobile: true, dark: true, opts: { viewport: { width: 390, height: 844 }, deviceScaleFactor: 1, isMobile: true, hasTouch: true, colorScheme: 'dark' } },
  ];

  for (const v of views) {
    await run(v.name + ': search, support status, unknown data and cache', async () => {
      const t = await open(v);
      await t.page.waitForFunction(() => document.querySelector('#eol-product-hint').textContent.includes('Search 4 products'));
      assert.equal(await t.page.getAttribute('html', 'data-theme'), v.dark ? 'dark' : 'light');

      await t.page.fill('#eol-product', 'php');
      await layout(t, v.mobile);
      await t.page.click('#eol-suggestions [data-product="php"]');
      assert.equal(await t.page.inputValue('#eol-product'), 'PHP');
      assert.equal(t.reqs.length, 1, 'searching stays in the browser');
      await t.page.fill('#eol-version', '9.4.2');
      await t.page.press('#eol-version', 'Enter');
      await t.page.waitForSelector('#eol-selected');
      assert.equal(await selected(t), 'low');
      const text = await t.page.innerText('#eol-selected');
      assert.match(text, /PHP 9\.4/);
      assert.match(text, /25 Nov 2021/);
      assert.match(text, /9\.4\.3/);
      assert.match(await t.page.innerText('#mod-software-support'), /extended support can differ/);
      assert.equal(await t.page.locator('#eol-selected .pill-teal').count(), 1);
      await layout(t, v.mobile);

      await t.page.click('button[aria-label="Copy support summary"]');
      await t.page.waitForFunction(() => document.querySelector('button[aria-label="Copy support summary"]').textContent.includes('Copied'));
      assert.match(await t.page.evaluate(() => navigator.clipboard.readText()), /PHP 9\.4: Supported/);

      await check(t, 'PHP 9.3');
      assert.equal(await selected(t), 'caution');
      assert.equal(await t.page.locator('#eol-selected .pill-amber').count(), 1);
      await check(t, 'PHP', '9.2.1');
      assert.equal(await selected(t), 'high');
      assert.equal(await t.page.locator('#eol-selected .pill-rose').count(), 1);
      assert.match(await t.page.innerText('#eol-selected'), /31 Dec 2025/);

      await check(t, 'PHP', '9.1');
      assert.equal(await selected(t), 'unknown');
      await check(t, 'PHP', '99');
      assert.match(await t.page.innerText('#eol-unknown'), /Unknown version/);
      assert.equal(await t.page.locator('#eol-selected').count(), 0);

      await check(t, 'PHP', '9.0');
      assert.match(await t.page.innerText('#eol-selected'), /<img src=x onerror=alert\(1\)>/);
      assert.equal(await t.page.locator('#mod-software-support img, #mod-software-support a[href^="javascript:"]').count(), 0);

      await check(t, 'PHP');
      assert.equal(await t.page.locator('.eol-cycle').count(), 10);
      await t.page.click('#eol-more');
      assert.equal(await t.page.locator('.eol-cycle').count(), 13);
      assert.equal(await t.page.isHidden('#eol-more'), true);

      assert.deepEqual(t.reqs, [API, API + '/php'], 'only the product name is sent');

      await check(t, 'Windows', '11');
      assert.match(await t.page.innerText('#eol-unknown'), /choose a release cycle/);
      await t.page.locator('.eol-pick').first().click();
      assert.match(await t.page.innerText('#eol-selected'), /Microsoft Windows 11 24H2 \(E\)/);

      const before = t.reqs.length;
      await check(t, 'nonexistent product');
      assert.match(await t.page.innerText('#eol-unknown'), /Unknown product/);
      assert.equal(t.reqs.length, before);
      await check(t, 'wind');
      assert.match(await t.page.innerText('#eol-unknown'), /several products match/);

      const count = t.reqs.length;
      await t.page.reload();
      await check(t, 'PHP', '9.4');
      assert.equal(await selected(t), 'low');
      assert.equal(t.reqs.length, count, 'reload uses session cache');
      await t.page.click('#eol-refresh');
      await t.page.waitForSelector('#eol-selected');
      assert.equal(t.reqs.length, count + 1);
      await close(t, v.name);
    });

    await run(v.name + ': product failure and retry', async () => {
      const t = await open(v);
      await t.page.waitForFunction(() => document.querySelector('#eol-product-hint').textContent.includes('Search 4 products'));
      t.failProduct = true; t.simulated = true; t.mode = 'network';
      await check(t, 'PHP', '9.4');
      assert.match(await t.page.innerText('#eol-out'), /Software support unavailable/);
      assert.equal(await t.page.locator('#eol-selected').count(), 0);
      await layout(t, v.mobile);
      t.mode = 'ok';
      await t.page.click('#eol-retry');
      await t.page.waitForSelector('#eol-selected');
      assert.equal(await selected(t), 'low');
      await close(t, v.name + ' failure');
    });
  }

  for (const mode of ['429', 'network', 'bad']) {
    await run('initial fallback and retry: ' + mode, async () => {
      const t = await open(views[2], { mode });
      await t.page.waitForSelector('#eol-retry');
      if (mode === '429') assert.match(await t.page.innerText('#eol-out'), /limiting requests/);
      assert.equal(await t.page.locator('#eol-out a').getAttribute('rel'), 'noopener noreferrer');
      t.mode = 'ok';
      await t.page.click('#eol-retry');
      await t.page.waitForFunction(() => document.querySelector('#eol-product-hint').textContent.includes('Search 4 products'));
      await check(t, 'Ubuntu', 'noble');
      assert.match(await t.page.innerText('#eol-selected'), /Ubuntu 24\.04/);
      await close(t, mode);
    });
  }

  await run('blocked storage', async () => {
    const t = await open(views[0], { blocked: true });
    await check(t, 'PHP 9.4');
    assert.equal(await selected(t), 'low');
    await close(t, 'blocked storage');
  });

  for (const v of views) {
    await run(v.name + ': live endoflife.date', async () => {
      const t = await open(v, { live: true });
      await check(t, 'PHP', '8.1');
      assert.match(await t.page.innerText('#eol-selected'), /PHP 8\.1/);
      assert.match(await t.page.innerText('#eol-selected'), /31 Dec 2025/);
      assert.equal(await selected(t), 'high');
      await layout(t, v.mobile);
      if (SHOTS) {
        await t.page.evaluate(() => window.scrollTo(0, 0));
        await check(t, 'Ubuntu', '24.04');
        await t.page.waitForSelector('#eol-selected');
        await t.page.evaluate(() => document.fonts.ready);
        if (v.mobile) await t.page.locator('#eol-selected').scrollIntoViewIfNeeded();
        else await t.page.setViewportSize({ width: 1440, height: 1500 });
        await t.page.mouse.move(0, 0);
        await t.page.waitForTimeout(300);
        await t.page.screenshot({ path: path.join(shotDir, 'software-support-' + v.name + '.png') });
      }
      await close(t, v.name + ' live');
    });
  }

  await browser.close();
  console.log(fails ? '\n' + fails + ' FAILURE(S)' : '\nALL PASSED');
  process.exit(fails ? 1 : 0);
})();
