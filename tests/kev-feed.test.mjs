import test from 'node:test';
import assert from 'node:assert/strict';
import { parseKev, filterKev, vendorsOf, melbourneDay, dueStatus, createKevLoader, validDay, KEV_URL, KEV_CACHE, KEV_TTL } from '../js/kev.js';

const item = (id, vendorProject, product, dateAdded, extra = {}) => ({
  cveID: id, vendorProject, product, dateAdded, vulnerabilityName: vendorProject + ' ' + product,
  dueDate: '2026-12-30', knownRansomwareCampaignUse: 'Unknown', shortDescription: 'Description', requiredAction: 'Apply updates.', ...extra,
});
const data = {
  dateReleased: '2026-12-27T20:00:00.0000Z',
  vulnerabilities: [
    item('CVE-2021-44228', 'Apache', 'Log4j2', '2021-12-10', { knownRansomwareCampaignUse: 'Known' }),
    item('CVE-2026-10001', 'Microsoft', 'Windows', '2026-12-27'),
    item('CVE-2026-10002', 'Google', 'Chrome', '2026-12-26', { knownRansomwareCampaignUse: 'Known' }),
    item('CVE-2026-10003', 'Microsoft', 'Office', '2026-12-25'),
  ],
};
const ok = (body = data) => ({ ok: true, status: 200, json: async () => body });

function mem() {
  const m = new Map();
  return { getItem: (k) => m.get(k) ?? null, setItem: (k, v) => m.set(k, v), removeItem: (k) => m.delete(k) };
}

test('KEV catalogue is sorted newest first and invalid or duplicate entries are dropped', () => {
  const p = parseKev({ ...data, vulnerabilities: [...data.vulnerabilities, null, {}, data.vulnerabilities[0],
    item('javascript:alert(1)', 'X', 'Y', '2026-12-28'), item('CVE-2026-9999', 'X', 'Y', '2026-02-30')] });
  assert.deepEqual(p.entries.map((e) => e.id), ['CVE-2026-10001', 'CVE-2026-10002', 'CVE-2026-10003', 'CVE-2021-44228']);
  assert.deepEqual(vendorsOf(p.entries), ['Apache', 'Google', 'Microsoft']);
  assert.equal(validDay('2026-02-28'), true);
  assert.throws(() => parseKev({}), /could not be read/);
  assert.throws(() => parseKev({ vulnerabilities: [{}] }), /could not be read/);
  assert.deepEqual(parseKev({ vulnerabilities: [] }).entries, []);
});

test('KEV filters combine search, vendor and ransomware', () => {
  const { entries } = parseKev(data);
  const ids = (f) => filterKev(entries, f).map((e) => e.id);
  assert.deepEqual(ids({ query: 'apache LOG4J' }), ['CVE-2021-44228']);
  assert.deepEqual(ids({ query: 'cve–2026–10002' }), ['CVE-2026-10002']);
  assert.equal(ids({ vendor: 'Microsoft' }).length, 2);
  assert.deepEqual(ids({ vendor: 'Google', ransomware: true }), ['CVE-2026-10002']);
  assert.deepEqual(ids({ vendor: 'Microsoft', ransomware: true }), []);
  assert.equal(ids({ ransomware: true }).length, 2);
});

test('KEV due dates use the Melbourne calendar day', () => {
  assert.equal(melbourneDay(new Date('2026-12-28T13:30:00Z')), '2026-12-29');
  assert.equal(dueStatus('2026-12-28', '2026-12-29'), 'Due date passed');
  assert.equal(dueStatus('2026-12-29', '2026-12-29'), 'Due today');
  assert.equal(dueStatus('2026-12-30', '2026-12-29'), 'Upcoming');
  assert.equal(dueStatus('', '2026-12-29'), 'Date not given');
});

test('KEV cache lasts one hour, survives reloads and supports refresh', async () => {
  const s = mem();
  let t = 1000000, calls = 0;
  const opts = {
    storage: () => s, now: () => t,
    fetchFn: async (url, init) => {
      calls++;
      assert.equal(url, KEV_URL);
      assert.equal(init.credentials, 'omit');
      assert.equal(init.referrerPolicy, 'no-referrer');
      return ok();
    },
  };
  const load = createKevLoader(opts);
  const [a, b] = await Promise.all([load(), load()]);
  assert.equal(calls, 1);
  assert.equal(a.cached, false);
  assert.deepEqual(a.entries, b.entries);
  assert.equal((await load()).cached, true);
  const reloaded = await createKevLoader(opts)();
  assert.equal(reloaded.cached, true);
  assert.deepEqual(reloaded.entries, a.entries);
  assert.equal(calls, 1);
  t += KEV_TTL;
  assert.equal((await load()).cached, false);
  assert.equal(calls, 2);
  await load({ force: true });
  assert.equal(calls, 3);
  s.setItem(KEV_CACHE, 'corrupt');
  assert.equal((await createKevLoader(opts)()).cached, false);
});

test('KEV works when storage is blocked and does not cache failures', async () => {
  let mode = '429', calls = 0;
  const load = createKevLoader({
    storage: () => { throw new Error('blocked'); },
    fetchFn: async () => {
      calls++;
      if (mode === '429') return { ok: false, status: 429 };
      if (mode === 'network') throw new TypeError('failed');
      if (mode === 'json') return { ok: true, json: async () => { throw new SyntaxError('bad'); } };
      if (mode === 'timeout') return new Promise(() => { throw Object.assign(new Error('timeout'), { name: 'AbortError' }); });
      return ok();
    },
  });
  await assert.rejects(load(), /limiting requests/);
  mode = 'network';
  await assert.rejects(load(), /could not be reached/);
  mode = 'json';
  await assert.rejects(load(), /could not be read/);
  mode = 'ok';
  assert.equal((await load()).entries.length, 4);
  assert.equal((await load()).cached, true);
  assert.equal(calls, 4);

  const slow = createKevLoader({
    storage: () => null, timeout: 10,
    fetchFn: (_u, { signal }) => new Promise((_resolve, reject) => signal.addEventListener('abort', () => reject(Object.assign(new Error('aborted'), { name: 'AbortError' })))),
  });
  await assert.rejects(slow(), /took too long/);
});
