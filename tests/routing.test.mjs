import test from 'node:test';
import assert from 'node:assert/strict';
import { canonicalIp, stripPort, parsePrefixOverview, parseRpki, matchTor } from '../js/routing.js';

test('routing and Tor helpers are pure', async (t) => {
  t.mock.method(globalThis, 'fetch', () => { throw new Error('Unexpected network request'); });

  await t.test('canonicalIp makes IPv6 forms comparable', () => {
    assert.equal(canonicalIp('2a0b:f4c2:1::170'), canonicalIp('2A0B:F4C2:0001:0000:0000:0000:0000:0170'));
    assert.equal(canonicalIp('[::1]'), '0000:0000:0000:0000:0000:0000:0000:0001');
    assert.equal(canonicalIp('185.220.101.1'), '185.220.101.1');
  });

  await t.test('stripPort handles IPv4 and bracketed IPv6', () => {
    assert.equal(stripPort('185.220.101.170:10170'), '185.220.101.170');
    assert.equal(stripPort('[2a0b:f4c2:1::170]:10170'), '2a0b:f4c2:1::170');
  });

  await t.test('parsePrefixOverview reads announced and unannounced space', () => {
    const a = parsePrefixOverview({ data: { announced: true, resource: '8.8.8.0/24', asns: [{ asn: 15169, holder: 'GOOGLE - Google LLC' }] } });
    assert.deepEqual(a, { announced: true, prefix: '8.8.8.0/24', asns: [{ asn: 15169, holder: 'GOOGLE - Google LLC' }], block: null });
    const n = parsePrefixOverview({ data: { announced: false, resource: '192.0.2.1', asns: [] } });
    assert.equal(n.announced, false);
    assert.equal(n.prefix, null);
  });

  await t.test('parseRpki maps RIPEstat words', () => {
    assert.equal(parseRpki({ data: { status: 'valid' } }), 'valid');
    assert.equal(parseRpki({ data: { status: 'invalid_asn' } }), 'invalid');
    assert.equal(parseRpki({ data: { status: 'unknown' } }), 'unknown');
    assert.equal(parseRpki({}), 'unknown');
  });

  await t.test('matchTor keeps only the exact address (Onionoo matches by prefix)', () => {
    const json = { relays: [
      { nickname: 'exit170', or_addresses: ['185.220.101.170:10170', '[2a0b:f4c2:1::170]:10170'], exit_addresses: ['185.220.101.170'], flags: ['Exit', 'Running'], last_seen: '2026-12-10 22:00:00', running: true },
      { nickname: 'mid1', or_addresses: ['185.220.101.1:443'], flags: ['Guard', 'Running'], last_seen: '2026-12-10 21:00:00', running: true },
      { nickname: 'hidden-exit', or_addresses: ['198.18.0.5:9001'], exit_addresses: ['185.220.101.99'], flags: ['Running'] },
    ] };
    assert.equal(matchTor(json, '185.220.101.1').kind, 'relay');
    assert.equal(matchTor(json, '185.220.101.1').relays.length, 1);
    assert.equal(matchTor(json, '185.220.101.170').kind, 'exit');
    assert.equal(matchTor(json, '2a0b:f4c2:1:0::170').kind, 'exit');
    assert.equal(matchTor(json, '185.220.101.99').kind, 'exit');
    assert.equal(matchTor(json, '185.220.101.17').kind, 'none');
    assert.equal(matchTor({ relays: [] }, '8.8.8.8').kind, 'none');
    assert.equal(matchTor(json, '185.220.101.170').lastSeen, '2026-12-10 22:00:00');
  });
});
