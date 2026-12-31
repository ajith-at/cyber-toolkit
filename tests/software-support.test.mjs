import test from 'node:test';
import assert from 'node:assert/strict';
import { parseProducts, parseProduct, searchProducts, resolveProduct, matchVersion, supportStatus, createEolLoader, EOL_TTL } from '../js/eol.js';

const products = parseProducts({ result: [
  { name: 'php', label: 'PHP', aliases: [] },
  { name: 'ubuntu', label: 'Ubuntu', aliases: ['ubuntu-linux'] },
  { name: 'windows', label: 'Microsoft Windows', aliases: [] },
  { name: 'windows-server', label: 'Microsoft Windows Server', aliases: [] },
  { name: 'nodejs', label: 'Node.js', aliases: ['node'] },
] });
const rel = (name, extra = {}) => ({ name, label: name, releaseDate: '2021-11-25', isEol: false, eolFrom: '2028-12-31', ...extra });
const data = (releases) => ({ result: { name: 'php', label: 'PHP', releases } });

test('products resolve by name, alias and combined version', () => {
  assert.equal(resolveProduct(products, 'php').product.name, 'php');
  assert.equal(resolveProduct(products, 'Node').product.name, 'nodejs');
  const c = resolveProduct(products, 'PHP 8.1');
  assert.equal(c.product.name, 'php'); assert.equal(c.version, '8.1');
  const w = resolveProduct(products, 'Microsoft Windows Server 2022');
  assert.equal(w.product.name, 'windows-server'); assert.equal(w.version, '2022');
  assert.deepEqual(searchProducts(products, 'wind').map((p) => p.name), ['windows', 'windows-server']);
  assert.equal(resolveProduct(products, 'nothing here').kind, 'none');
  assert.equal(resolveProduct(products, '').kind, 'empty');
});

test('versions match release cycles on component boundaries', () => {
  const { releases } = parseProduct(data([
    rel('8.1'), rel('8.10'), rel('7.4'), rel('24.04', { codename: 'Noble Numbat' }),
  ]));
  const name = (v, r = releases) => { const m = matchVersion(r, v); return m.kind === 'found' ? m.matches[0].name : m.kind; };
  assert.equal(name('8.1'), '8.1');
  assert.equal(name('v8.1.30'), '8.1');
  assert.equal(name('8.10.2'), '8.10');
  assert.equal(name('8.2'), 'none');
  assert.equal(name('8.1<script>'), 'none');
  assert.equal(name('8'), 'ambiguous');
  assert.equal(name('noble'), '24.04');
  assert.equal(name('24.04.1 LTS'), '24.04');
  assert.equal(name(''), 'all');
  const win = parseProduct(data([rel('11-24h2-e', { label: '11 24H2 (E)' }), rel('11-24h2-w', { label: '11 24H2 (W)' }), rel('8'), rel('8.1')])).releases;
  assert.equal(name('11', win), 'ambiguous');
  assert.equal(name('11 24H2 (E)', win), '11-24h2-e');
  assert.equal(name('8', win), '8');
  assert.equal(name('8.1.2', win), '8.1');
});

test('support status uses the 90-day warning window and never guesses', () => {
  const today = '2027-01-01';
  const st = (extra) => supportStatus(parseProduct(data([rel('1', extra)])).releases[0], today).level;
  assert.equal(st({ eolFrom: '2026-12-31' }), 'high');
  assert.equal(st({ isEol: true, eolFrom: null, isMaintained: true, eoesFrom: '2030-01-01' }), 'high');
  assert.equal(st({ eolFrom: today }), 'caution');
  assert.equal(st({ eolFrom: '2027-04-01' }), 'caution'); // 90 days
  assert.equal(st({ eolFrom: '2027-04-02' }), 'low');
  assert.equal(st({ eolFrom: null }), 'low');
  assert.equal(st({ isEol: undefined }), 'unknown');
  assert.equal(st({ eolFrom: '2027-02-30' }), 'unknown');
  assert.equal(st({ eolFrom: 'soon' }), 'unknown');
  assert.equal(st({ releaseDate: '2027-02-01' }), 'unknown');
  assert.equal(supportStatus(null, today).level, 'unknown');
});

test('parser rejects unreadable data and unsafe links', () => {
  assert.throws(() => parseProducts({}));
  assert.throws(() => parseProduct({ result: {} }));
  const p = parseProduct(data([rel('1', { latest: { name: '1.1', link: 'javascript:alert(1)' } })]));
  assert.equal(p.releases[0].latestLink, '');
  assert.equal(parseProducts({ result: [{ name: '../x' }, { name: 'php' }] }).length, 1);
});

test('loader caches for an hour, shares requests and does not cache failures', async () => {
  const store = new Map();
  const storage = { getItem: (k) => store.get(k) ?? null, setItem: (k, v) => store.set(k, v), removeItem: (k) => store.delete(k) };
  let t = 1000, calls = 0, fail = false;
  const opts = {
    storage: () => storage, now: () => t,
    fetchFn: async () => { calls++; return fail ? new Response('no', { status: 429 }) : new Response(JSON.stringify({ result: [{ name: 'php', label: 'PHP' }] })); },
  };
  const a = createEolLoader(opts);
  await Promise.all([a.products(), a.products()]);
  assert.equal(calls, 1);
  await createEolLoader(opts).products();
  assert.equal(calls, 1, 'new loader reads session storage');
  t += EOL_TTL;
  fail = true;
  await assert.rejects(a.products(), /limiting requests/);
  fail = false;
  await a.products();
  assert.equal(calls, 3);
  const blocked = createEolLoader({ ...opts, storage: () => { throw new Error('blocked'); } });
  assert.equal((await blocked.products()).length, 1);
  assert.equal((await blocked.products()).length, 1);
  assert.equal(calls, 4);
});
