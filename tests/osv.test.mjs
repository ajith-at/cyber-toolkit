// Package vulnerabilities (OSV.dev): pure helpers. No network.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { detect } from '../js/detect.js';
import { parsePackageSpec, parseManifest, compareVersions, cvss3Score, severityOfVuln, fixedFor, dedupeVulns, upgradeTarget } from '../js/osv.js';
import { summarise } from '../modules/package-vulns.js';

const fixture = async (f) => JSON.parse(await readFile(new URL(`./fixtures/${f}`, import.meta.url), 'utf8'));

test('package vulnerability helpers never access the network', async (t) => {
  t.mock.method(globalThis, 'fetch', () => { throw new Error('Unexpected network request'); });

  await t.test('GHSA IDs are detected and normalised', () => {
    assert.deepEqual([detect('GHSA-29MW-WPGM-HMR9').type, detect('GHSA-29MW-WPGM-HMR9').value], ['ghsa', 'GHSA-29mw-wpgm-hmr9']);
    assert.equal(detect('ghsa-29mw-wpgm-hmr9').value, 'GHSA-29mw-wpgm-hmr9');
    assert.notEqual(detect('GHSA-29mw-wpgm-hmr').type, 'ghsa');
    assert.notEqual(detect('GHSA-aaaa-bbbb-cccc').type, 'ghsa'); // a, b are not in the GHSA alphabet
  });

  await t.test('package specs', () => {
    for (const [s, name, version] of [['lodash@4.17.15', 'lodash', '4.17.15'], ['@babel/core@7.0.0', '@babel/core', '7.0.0'], ['requests==2.31.0', 'requests', '2.31.0'],
      ['golang.org/x/text@v0.3.7', 'golang.org/x/text', 'v0.3.7'], ['lodash 4.17.15', 'lodash', '4.17.15'], ['org.apache.logging.log4j:log4j-core@2.14.1', 'org.apache.logging.log4j:log4j-core', '2.14.1']]) {
      assert.deepEqual(parsePackageSpec(s), { name, version }, s);
    }
    for (const s of ['lodash', '@scope/pkg', '', 'a b c']) assert.equal(parsePackageSpec(s), null, s);
  });

  await t.test('version order', () => {
    for (const [a, b, r] of [['1.0', '1.0rc1', 1], ['2.10', '2.10.1', -1], ['1.0.0-beta', '1.0.0', -1], ['v0.3.7', 'v0.3.8', -1], ['4.17.21', '4.17.15', 1], ['1.2.3', 'v1.2.3', 0], ['10.0.0', '9.9.9', 1]]) {
      assert.equal(compareVersions(a, b), r, `${a} vs ${b}`);
    }
    assert.equal(upgradeTarget(['4.17.19', '4.17.21', null, '4.17.12']), '4.17.21');
  });

  await t.test('CVSS 3 base scores', () => {
    assert.equal(cvss3Score('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H'), 10);
    assert.equal(cvss3Score('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'), 9.8);
    assert.equal(cvss3Score('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L'), 5.3);
    assert.equal(cvss3Score('CVSS:3.0/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N'), 5.5);
    assert.equal(cvss3Score('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N'), 0);
    assert.equal(cvss3Score('CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N'), null);
    assert.equal(cvss3Score('garbage'), null);
  });

  await t.test('lodash 4.17.15 fixture: severity, fixes, upgrade target', async () => {
    const { vulns } = await fixture('osv-lodash-4.17.15.json');
    const pkg = { name: 'lodash', version: '4.17.15', ecosystem: 'npm' };
    const [row] = summarise([pkg], [vulns]);
    assert.ok(row.vulns.length >= 5);
    assert.equal(row.worst, 'HIGH');
    assert.equal(row.vulns[0].sev.level, 'HIGH');
    const redos = row.vulns.find((x) => x.v.id === 'GHSA-29mw-wpgm-hmr9');
    assert.deepEqual([redos.sev.level, redos.sev.score, redos.fixed], ['MEDIUM', 5.3, '4.17.21']);
    assert.ok(compareVersions(row.upgrade, '4.17.21') >= 0);
  });

  await t.test('severity labels and aliases', () => {
    assert.equal(severityOfVuln({ database_specific: { severity: 'MODERATE' } }).level, 'MEDIUM');
    assert.equal(severityOfVuln({ severity: [{ type: 'CVSS_V3', score: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' }] }).level, 'CRITICAL');
    assert.equal(severityOfVuln({ id: 'X' }).level, null);
    const kept = dedupeVulns([{ id: 'PYSEC-2019-217', aliases: ['CVE-2019-10906', 'GHSA-462w-v97r-4m45'] }, { id: 'GHSA-462w-v97r-4m45', aliases: ['CVE-2019-10906'] }, { id: 'PYSEC-2021-66' }]);
    assert.deepEqual(kept.map((v) => v.id), ['GHSA-462w-v97r-4m45', 'PYSEC-2021-66']);
    const v = { affected: [{ package: { ecosystem: 'PyPI', name: 'Jinja2' }, ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed: '2.10.1' }] }] }] };
    assert.equal(fixedFor(v, { name: 'jinja2', version: '2.10', ecosystem: 'PyPI' }), '2.10.1');
    assert.equal(fixedFor(v, { name: 'jinja2', version: '2.11', ecosystem: 'PyPI' }), null);
  });

  await t.test('manifests', () => {
    const req = parseManifest('flask==2.0.1\nrequests>=2\n# note\njinja2[i18n]==2.10 ; python_version > "3" \\\n    --hash=sha256:abc\n-r other.txt\nflask==2.0.1');
    assert.equal(req.kind, 'requirements.txt');
    assert.deepEqual(req.packages.map((p) => `${p.ecosystem}:${p.name}@${p.version}`), ['PyPI:flask@2.0.1', 'PyPI:jinja2@2.10']);
    assert.deepEqual(req.skipped.map((s) => s.name), ['requests']);

    const go = parseManifest('module example.com/x\n\ngo 1.21\n\nrequire (\n\tgolang.org/x/text v0.3.7 // indirect\n\tgithub.com/a/b v1.2.3\n)\nrequire c.d/e v0.1.0\n');
    assert.equal(go.kind, 'go.mod');
    assert.deepEqual(go.packages.map((p) => p.name), ['golang.org/x/text', 'github.com/a/b', 'c.d/e']);

    const pj = parseManifest(JSON.stringify({ dependencies: { lodash: '^4.17.15', x: 'latest' }, devDependencies: { y: '1.2.3', z: 'github:a/b' } }));
    assert.equal(pj.kind, 'package.json');
    assert.deepEqual(pj.packages.map((p) => `${p.name}@${p.version}`), ['lodash@4.17.15', 'y@1.2.3']);
    assert.match(pj.packages[0].note, /\^4\.17\.15/);
    assert.deepEqual(pj.skipped.map((s) => s.name), ['x', 'z']);

    const lock = parseManifest(JSON.stringify({ lockfileVersion: 3, packages: { '': { name: 'app' }, 'node_modules/lodash': { version: '4.17.15' }, 'node_modules/a/node_modules/@s/b': { version: '1.0.0' }, 'node_modules/l': { link: true } } }), 'package-lock.json');
    assert.deepEqual(lock.packages.map((p) => `${p.name}@${p.version}`), ['lodash@4.17.15', '@s/b@1.0.0']);
    const v1 = parseManifest(JSON.stringify({ lockfileVersion: 1, dependencies: { a: { version: '1.0.0', dependencies: { b: { version: '2.0.0' } } } } }));
    assert.equal(v1.packages.length, 2);

    assert.ok(parseManifest('hello world').error);
    assert.ok(parseManifest('{bad').error);
    assert.ok(parseManifest('x', 'Gemfile.lock').error);
    const big = parseManifest(Array.from({ length: 1200 }, (_, i) => `p${i}==1.0`).join('\n'));
    assert.equal(big.packages.length, 1000);
    assert.equal(big.truncated, true);
  });
});
