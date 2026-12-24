import test from 'node:test';
import assert from 'node:assert/strict';
import { extractIps, findInvalidIps, IP_CAP } from '../modules/ioc-extract.js';
import { classifyIp, csvEscape, resultsToCsv, sortRows, filterRows, lookupBulkIp } from '../modules/bulk-ip.js';

test('Bulk IP lookup helpers never access the network', async (t) => {
  t.mock.method(globalThis, 'fetch', () => { throw new Error('Unexpected network request'); });

  await t.test('extractIps reuses Extract indicators: defang, ports, brackets, dedupe, IPv4/IPv6 only', () => {
    const text = `
      SOC: 8.8.8.8 and 8.8.8.8:53 again
      defanged 1[.]1[.]1[.]1
      IPv6 [2001:db8::17]:443 and 2001:db8::17
      also example.com and soc@example.org
      version v2.4.1.9 is ignored
    `;
    const ex = extractIps(text);
    assert.deepEqual(ex.ips.map((i) => i.value), ['8.8.8.8', '1.1.1.1', '2001:db8::17']);
    assert.equal(ex.ipv4, 2);
    assert.equal(ex.ipv6, 1);
    assert.equal(ex.unique, 3);
    assert.ok(ex.duplicatesRemoved >= 2, `duplicates ${ex.duplicatesRemoved}`);
    assert.ok(ex.other.some((o) => o.value === 'example.com'));
    assert.ok(ex.other.some((o) => o.type === 'email'));
    assert.equal(ex.truncated, false);
  });

  await t.test('extractIps reports invalid IP-shaped tokens and caps at 100 unique addresses', () => {
    const invalid = extractIps('bad 999.1.1.1 and 256.0.0.1 plus 8.8.8.8');
    assert.deepEqual(invalid.ips.map((i) => i.value), ['8.8.8.8']);
    assert.ok(invalid.invalid.includes('999.1.1.1'));
    assert.ok(invalid.invalid.includes('256.0.0.1'));
    assert.deepEqual(findInvalidIps('999.1.1.1 8.8.8.8'), ['999.1.1.1']);

    const many = Array.from({ length: 105 }, (_, i) => `1.0.0.${i + 1}`).join('\n');
    const capped = extractIps(many);
    assert.equal(capped.unique, 105);
    assert.equal(capped.ips.length, IP_CAP);
    assert.equal(capped.truncated, true);
    assert.equal(capped.truncatedCount, 5);
    assert.equal(capped.ips[0].value, '1.0.0.1');
    assert.equal(capped.ips[99].value, '1.0.0.100');
  });

  await t.test('CSV export escapes commas, quotes and newlines', () => {
    assert.equal(csvEscape('plain'), 'plain');
    assert.equal(csvEscape('a,b'), '"a,b"');
    assert.equal(csvEscape('say "hello"'), '"say ""hello"""');
    assert.equal(csvEscape('line\nbreak'), '"line\nbreak"');
    const csv = resultsToCsv([{
      ip: '8.8.8.8', version: 4, statusLabel: 'Public', flags: ['Public'],
      country: 'US', asn: 15169, holder: 'Google LLC, US', ptr: ['dns.google'], error: '',
    }]);
    assert.match(csv, /^IP,Version,Status,Flags,Country,ASN,Holder,Reverse DNS,Error\r\n/);
    assert.match(csv, /"Google LLC, US"/);
    assert.match(csv, /AS15169/);
  });

  await t.test('private, reserved and bogon addresses are classified locally and skip fetch', async () => {
    assert.equal(classifyIp('192.168.1.10').kind, 'private');
    assert.equal(classifyIp('192.168.1.10').local, true);
    assert.ok(classifyIp('192.168.1.10').flags.includes('Private'));
    assert.equal(classifyIp('10.0.0.5').local, true);
    assert.ok(classifyIp('203.0.113.9').flags.includes('Bogon'));
    assert.equal(classifyIp('203.0.113.9').local, true);
    assert.ok(classifyIp('2001:db8::17').flags.includes('Bogon'));
    assert.equal(classifyIp('127.0.0.1').kind, 'reserved');
    assert.equal(classifyIp('8.8.8.8').kind, 'public');
    assert.equal(classifyIp('8.8.8.8').local, false);

    const priv = await lookupBulkIp('192.168.1.10');
    assert.equal(priv.local, true);
    assert.equal(priv.kind, 'private');
    assert.equal(priv.error, null);
    const doc = await lookupBulkIp('203.0.113.9');
    assert.equal(doc.local, true);
    assert.ok(doc.flags.includes('Bogon'));
  });

  await t.test('sort and filter helpers', () => {
    const rows = [
      { ip: '8.8.8.8', country: 'US', asn: 15169, holder: 'Google', flags: ['Public'], statusLabel: 'Public', kind: 'public', ptr: ['dns.google'] },
      { ip: '1.1.1.1', country: 'AU', asn: 13335, holder: 'Cloudflare', flags: ['Public'], statusLabel: 'Public', kind: 'public', ptr: [] },
      { ip: '192.168.0.1', country: '', asn: null, holder: '', flags: ['Private'], statusLabel: 'Private', kind: 'private', ptr: [] },
      { ip: '9.9.9.9', country: '', asn: null, holder: '', flags: ['Public'], statusLabel: 'Error', kind: 'public', error: 'timeout', ptr: [] },
    ];
    assert.deepEqual(sortRows(rows, 'ip').map((r) => r.ip), ['1.1.1.1', '8.8.8.8', '9.9.9.9', '192.168.0.1']);
    assert.deepEqual(sortRows(rows, 'country').map((r) => r.country), ['', '', 'AU', 'US']);
    assert.deepEqual(sortRows(rows, 'asn').map((r) => r.asn), [13335, 15169, null, null]);
    assert.equal(filterRows(rows, { chip: 'public' }).length, 2);
    assert.equal(filterRows(rows, { chip: 'local' }).length, 1);
    assert.equal(filterRows(rows, { chip: 'errors' }).length, 1);
    assert.equal(filterRows(rows, { query: 'cloudflare' }).length, 1);
  });
});
