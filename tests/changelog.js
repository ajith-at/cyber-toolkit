// Feature list & changelog view. Usage:
//   python3 -m http.server 8811 &   then
//   NODE_PATH=/workspace/sim/.tooling/node_modules node tests/changelog.js [baseUrl] [--shots]
// Screenshots (with --shots) go to /workspace/sim/cyber-toolkit-screens/
const { chromium } = require('playwright');
const path = require('path');
const fs = require('fs');
const BASE = process.argv.find((a) => a.startsWith('http')) || 'http://localhost:8811/';
const SHOTS = process.argv.includes('--shots');
const shotDir = '/workspace/sim/cyber-toolkit-screens';

(async () => {
  const { BUILD, CHANGELOG, changelogLabel } = await import('../js/changelog-data.js');
  const label = changelogLabel();
  const browser = await chromium.launch({ channel: process.env.PW_CHANNEL || 'chrome' });
  let fails = 0;
  const fail = (m) => { fails++; console.log('FAIL:', m); };
  if (SHOTS) fs.mkdirSync(shotDir, { recursive: true });

  async function newPage(opts) {
    const ctx = await browser.newContext(opts);
    const page = await ctx.newPage();
    const errs = [];
    page.on('pageerror', (e) => errs.push(`pageerror: ${e.message}`));
    page.on('console', (m) => { if (m.type() === 'error') errs.push(`console: ${m.text()}`); });
    page.on('response', (r) => { if (r.status() >= 400) errs.push(`http ${r.status()}: ${r.url()}`); });
    page.on('dialog', (d) => { errs.push(`dialog: ${d.message()}`); d.dismiss(); });
    return { ctx, page, errs };
  }

  async function linksUnderGithub(page, listSel) {
    return page.evaluate((sel) => {
      const items = [...document.querySelectorAll(sel)];
      const texts = items.map((a) => a.textContent.replace(/\s+/g, ' ').trim());
      const i = texts.findIndex((t) => t === 'Source on GitHub');
      const next = i >= 0 ? items[i + 1] : null;
      return {
        githubIndex: i,
        next: next && {
          href: next.getAttribute('href'),
          target: next.getAttribute('target'),
          text: next.textContent.replace(/\s+/g, ' ').trim(),
          current: next.getAttribute('aria-current'),
        },
        count: items.filter((a) => a.hasAttribute('data-changelog-link')).length,
      };
    }, listSel);
  }

  async function checkView(page) {
    await page.waitForSelector('#changelog');
    return page.evaluate(() => {
      const root = document.querySelector('#changelog');
      const groups = [...root.querySelectorAll('.feature-group h3')].map((h) => h.textContent.trim());
      const items = [...root.querySelectorAll('.feature-group li')].map((li) => li.textContent.trim());
      const builds = [...root.querySelectorAll('.change')].map((li) => ({
        build: li.getAttribute('data-build'),
        badge: li.querySelector('.change-build')?.textContent.trim(),
        date: li.querySelector('time')?.getAttribute('datetime'),
        dated: li.querySelector('time')?.textContent.trim(),
        summary: li.querySelector('.change-body p')?.textContent.trim(),
      }));
      const heroHidden = document.querySelector('.hero')?.hidden === true;
      const title = document.querySelector('#view-title')?.textContent.trim();
      const caption = document.querySelector('#view-caption')?.textContent.trim();
      const back = document.querySelector('.changelog-back a');
      return { groups, items, builds, heroHidden, title, caption, back: back && { href: back.getAttribute('href'), text: back.textContent.trim() } };
    });
  }

  // ---- desktop light ----
  const d = await newPage({ viewport: { width: 1440, height: 900 }, colorScheme: 'light' });
  await d.page.goto(BASE);
  await d.page.evaluate(() => localStorage.clear());
  await d.page.reload();

  const rail = await linksUnderGithub(d.page, '.rail-links a');
  if (rail.githubIndex < 0) fail('desktop: Source on GitHub missing from sidebar');
  else if (!rail.next) fail('desktop: nothing under Source on GitHub in the sidebar');
  else {
    if (rail.next.href !== '#changelog') fail(`desktop sidebar href ${rail.next.href}`);
    if (rail.next.target) fail('desktop sidebar changelog link should stay in the same tab');
    if (rail.next.text !== label) fail(`desktop sidebar label "${rail.next.text}" (expected "${label}")`);
    console.log('ok: sidebar link under Source on GitHub', JSON.stringify(rail.next));
  }
  const foot = await linksUnderGithub(d.page, '.foot-links a');
  if (!foot.next || foot.next.href !== '#changelog' || foot.next.text !== label) {
    fail(`desktop footer link ${JSON.stringify(foot.next)} (expected ${label})`);
  } else console.log('ok: footer link under Source on GitHub');

  if (SHOTS) { await d.page.mouse.move(0, 0); await d.page.screenshot({ path: path.join(shotDir, 'changelog-link-light.png') }); }

  await d.page.click('.rail-links a[data-changelog-link]');
  const view = await checkView(d.page);
  if (!view.heroHidden) fail('desktop: search hero should be hidden on the changelog');
  if (view.title !== 'Feature list & changelog') fail(`desktop title: ${view.title}`);
  if (view.caption !== `Build #${BUILD}`) fail(`desktop caption: ${view.caption}`);
  if (view.back?.text !== 'Back to tools' || (view.back.href !== '#' && view.back.href !== BASE && !view.back.href.endsWith('/#'))) {
    fail(`desktop back link ${JSON.stringify(view.back)}`);
  }
  const needed = ['IP lookup', 'Bulk IP lookup', 'Mail blocklists', 'Domain lookup', 'DNS & email security', 'Certificates', 'Reputation', 'CVE lookup', 'KEV feed', 'Software support', 'Hash & encode', 'Extract indicators'];
  for (const t of needed) if (!view.items.some((i) => i.includes(t))) fail(`desktop feature list missing "${t}"`);
  if (view.groups.length < 4) fail(`desktop feature groups: ${view.groups.join(', ')}`);
  if (view.builds.length !== BUILD) fail(`desktop changelog has ${view.builds.length} entries, expected ${BUILD}`);
  if (view.builds[0].build !== String(BUILD) || view.builds[0].badge !== `Build #${BUILD}`) {
    fail(`desktop newest build ${JSON.stringify(view.builds[0])}`);
  }
  if (view.builds[view.builds.length - 1].build !== '1') fail('desktop: Build 1 should be last');
  if (!view.builds[0].summary.includes(CHANGELOG[0].summary.slice(0, 40))) fail('desktop: newest build should show its summary');
  if (!view.builds.some((b) => b.build === '16' && b.summary.toLowerCase().includes('changelog'))) fail('desktop: Build 16 should mention the changelog');
  const active = await d.page.getAttribute('.rail-links a[data-changelog-link]', 'aria-current');
  if (active !== 'page') fail(`desktop changelog link aria-current=${active}`);
  const stillOn = await d.page.$$eval('.nav-item.active, .chips .chip.active', (els) => els.map((e) => e.dataset.tool || e.className));
  if (stillOn.length) fail(`desktop: tool still selected on changelog: ${stillOn.join(', ')}`);
  console.log('ok: desktop light changelog view', `groups=${view.groups.length} builds=${view.builds.length}`);

  if (SHOTS) {
    await d.page.mouse.move(0, 0);
    const h = await d.page.evaluate(() => document.querySelector('.content').scrollHeight + 140);
    await d.page.setViewportSize({ width: 1440, height: Math.max(900, h) });
    await d.page.mouse.move(0, 0);
    await d.page.waitForTimeout(200);
    await d.page.screenshot({ path: path.join(shotDir, 'changelog-view-light.png') });
    await d.page.setViewportSize({ width: 1440, height: 900 });
  }

  await d.page.click('.changelog-back a');
  await d.page.waitForFunction(() => !document.querySelector('#changelog'));
  if (await d.page.isVisible('.hero')) console.log('ok: back to tools restores the home view');
  else fail('desktop: back link did not return to the home view');

  if (d.errs.length) fail(`desktop light console errors:\n  ${d.errs.join('\n  ')}`);
  await d.ctx.close();

  // ---- desktop dark ----
  const k = await newPage({ viewport: { width: 1440, height: 900 }, colorScheme: 'light' });
  await k.page.goto(BASE);
  await k.page.evaluate(() => { localStorage.clear(); localStorage.setItem('ctk-theme', 'dark'); });
  await k.page.reload();
  await k.page.goto(`${BASE}#changelog`);
  await k.page.waitForSelector('#changelog');
  if (await k.page.getAttribute('html', 'data-theme') !== 'dark') fail('desktop dark: theme not applied');
  const dark = await checkView(k.page);
  if (dark.builds[0].badge !== `Build #${BUILD}`) fail('desktop dark: missing current build');
  if (SHOTS) {
    await k.page.mouse.move(0, 0);
    const h = await k.page.evaluate(() => document.querySelector('.content').scrollHeight + 140);
    await k.page.setViewportSize({ width: 1440, height: Math.max(900, h) });
    await k.page.mouse.move(0, 0);
    await k.page.waitForTimeout(200);
    await k.page.screenshot({ path: path.join(shotDir, 'changelog-view-dark.png') });
  }
  if (k.errs.length) fail(`desktop dark console errors:\n  ${k.errs.join('\n  ')}`);
  await k.ctx.close();
  console.log('ok: desktop dark changelog view');

  // ---- mobile ----
  const m = await newPage({ viewport: { width: 390, height: 844 }, deviceScaleFactor: 2, isMobile: true, hasTouch: true, colorScheme: 'light' });
  await m.page.goto(BASE);
  await m.page.evaluate(() => localStorage.clear());
  await m.page.reload();
  const railHidden = await m.page.evaluate(() => getComputedStyle(document.querySelector('.rail')).display === 'none');
  if (!railHidden) fail('mobile: sidebar should hide');
  const mfoot = await linksUnderGithub(m.page, '.foot-links a');
  if (!mfoot.next || mfoot.next.href !== '#changelog' || mfoot.next.text !== label) {
    fail(`mobile footer link ${JSON.stringify(mfoot.next)}`);
  } else console.log('ok: mobile footer link under Source on GitHub');
  const small = await m.page.evaluate(() => {
    const a = document.querySelector('.foot-links a[data-changelog-link]');
    return a && Math.round(a.getBoundingClientRect().height);
  });
  if (small != null && small < 44) fail(`mobile: footer changelog tap target ${small}px`);
  if (SHOTS) await m.page.screenshot({ path: path.join(shotDir, 'changelog-link-mobile.png') });

  await m.page.click('.foot-links a[data-changelog-link]');
  const mv = await checkView(m.page);
  if (mv.builds.length !== BUILD) fail(`mobile changelog has ${mv.builds.length} entries`);
  const pageWidth = await m.page.evaluate(() => document.documentElement.scrollWidth);
  if (pageWidth > 390) fail(`mobile: page is ${pageWidth}px wide on a 390px screen`);
  const mStill = await m.page.$$eval('.chips .chip.active', (els) => els.map((e) => e.dataset.tool));
  if (mStill.length) fail(`mobile: tool still selected on changelog: ${mStill.join(', ')}`);
  if (SHOTS) {
    await m.page.locator('#features-title').scrollIntoViewIfNeeded();
    await m.page.waitForTimeout(200);
    await m.page.screenshot({ path: path.join(shotDir, 'changelog-view-mobile.png') });
    await m.page.click('.switch-compact');
    await m.page.waitForTimeout(300);
    await m.page.locator('#features-title').scrollIntoViewIfNeeded();
    await m.page.screenshot({ path: path.join(shotDir, 'changelog-view-mobile-dark.png') });
  }
  if (m.errs.length) fail(`mobile console errors:\n  ${m.errs.join('\n  ')}`);
  await m.ctx.close();
  console.log('ok: mobile changelog view');

  // ---- laptop / short desktop: the sidebar changelog link must stay on screen ----
  {
    const l = await newPage({ viewport: { width: 1366, height: 768 }, colorScheme: 'light' });
    await l.page.goto(BASE);
    await l.page.evaluate(() => localStorage.clear());
    await l.page.reload();
    const rail = await l.page.evaluate(() => {
      const a = document.querySelector('.rail-links a[data-changelog-link]');
      const r = a.getBoundingClientRect();
      const shell = document.querySelector('.shell').getBoundingClientRect();
      const mid = { x: r.left + r.width / 2, y: r.top + r.height / 2 };
      const top = document.elementFromPoint(mid.x, mid.y);
      return {
        inView: r.top >= 0 && r.bottom <= window.innerHeight && r.height > 0,
        clipped: r.bottom - 1 > shell.bottom || r.top + 1 < shell.top,
        top: Math.round(r.top),
        bottom: Math.round(r.bottom),
        shellBottom: Math.round(shell.bottom),
        coveredBy: top && (a.contains(top) || top === a) ? 'self' : (top && top.tagName),
      };
    });
    if (!rail.inView || rail.clipped || rail.coveredBy !== 'self') {
      fail(`laptop 768px: sidebar changelog link not clickable ${JSON.stringify(rail)}`);
    } else console.log('ok: laptop 768px sidebar changelog link is visible', JSON.stringify(rail));
    await l.page.click('.rail-links a[data-changelog-link]');
    await l.page.waitForSelector('#changelog');
    if (!(await l.page.$('#features-title'))) fail('laptop 768px: changelog view did not open from the sidebar');
    if (l.errs.length) fail(`laptop 768px console errors:\n  ${l.errs.join('\n  ')}`);
    await l.ctx.close();
  }

  // ---- footer click must scroll the changelog into view (desktop + mobile) ----
  async function clickFooterAndCheck(label, opts) {
    const c = await newPage(opts);
    await c.page.goto(BASE);
    await c.page.evaluate(() => localStorage.clear());
    await c.page.reload();
    await c.page.locator('.foot-links a[data-changelog-link]').scrollIntoViewIfNeeded();
    await c.page.click('.foot-links a[data-changelog-link]');
    await c.page.waitForSelector('#changelog');
    try {
      await c.page.waitForFunction(() => {
        const el = document.querySelector('#features-title') || document.querySelector('#changelog');
        if (!el) return false;
        const r = el.getBoundingClientRect();
        return r.height > 0 && r.top < window.innerHeight && r.bottom > 0 && r.top >= -20;
      }, null, { timeout: 3000 });
    } catch {
      const pos = await c.page.evaluate(() => {
        const el = document.querySelector('#features-title') || document.querySelector('#changelog');
        const r = el?.getBoundingClientRect();
        return { top: r && r.top, bottom: r && r.bottom, winY: window.scrollY, mainY: document.querySelector('.main')?.scrollTop, vh: window.innerHeight };
      });
      fail(`${label}: changelog did not scroll into view after footer click ${JSON.stringify(pos)}`);
    }
    if (c.errs.length) fail(`${label} footer-click console errors:\n  ${c.errs.join('\n  ')}`);
    else console.log(`ok: ${label} footer click scrolls the changelog into view`);
    await c.ctx.close();
  }
  await clickFooterAndCheck('desktop', { viewport: { width: 1366, height: 768 }, colorScheme: 'light' });
  await clickFooterAndCheck('mobile', { viewport: { width: 390, height: 844 }, deviceScaleFactor: 2, isMobile: true, hasTouch: true, colorScheme: 'light' });

  await browser.close();
  console.log(fails ? `\n${fails} FAILURE(S)` : '\nALL PASSED');
  process.exit(fails ? 1 : 0);
})();
