/**
 * Chain Guard checks that need no network: input handling and verdict rules.
 * Run: node tests/test.mjs
 */
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
const require = createRequire(import.meta.url);
const { normalizeDomain, isPrivateAddress, parseInfoAccess } = require('../api/check.js');

const rejects = ['10.0.0.1', '::1', 'localhost', 'not_a_domain', 'a@b.com', '', 'x'.repeat(300) + '.com'];
for (const input of rejects) {
  assert.throws(() => normalizeDomain(input), undefined, 'should reject: ' + input);
}

assert.equal(normalizeDomain('EXAMPLE.COM.'), 'example.com');
assert.equal(normalizeDomain('http://example.com/path?x=1'), 'example.com');
assert.equal(normalizeDomain('example.com:8443'), 'example.com');
assert.equal(normalizeDomain('  example.com  '), 'example.com');
assert.equal(normalizeDomain('مثال.إختبار'), 'xn--mgbh0fb.xn--kgbechtv');

// AIA parsing: Node 22 hands back an object keyed by access method, older builds a string.
assert.deepEqual(parseInfoAccess({ 'CA Issuers - URI': ['http://ye2.i.lencr.org/'], 'OCSP - URI': ['http://ocsp.example'] }), ['http://ye2.i.lencr.org/']);
assert.deepEqual(parseInfoAccess({ 'CA Issuers - URI': 'http://ca.example/root.crt' }), ['http://ca.example/root.crt']);
assert.deepEqual(parseInfoAccess('OCSP - URI:http://ocsp.example\nCA Issuers - URI:http://ca.example/a.crt\n'), ['http://ca.example/a.crt']);
assert.deepEqual(parseInfoAccess(null), []);
assert.deepEqual(parseInfoAccess({}), []);

// Address guard: mapped, NAT64, 6to4, benchmarking and documentation ranges must not pass.
const blocked = ['::ffff:7f00:1', '::ffff:a9fe:a9fe', '::ffff:c0a8:101', '0:0:0:0:0:ffff:7f00:1', '::1', '::',
  '10.0.0.1', '172.16.5.4', '192.168.1.1', '169.254.169.254', '100.64.0.1', '198.18.0.5', '192.0.0.5',
  '192.0.2.5', '198.51.100.5', '203.0.113.5', '224.0.0.1', '255.255.255.255', '64:ff9b::1.2.3.4',
  '2002:c0a8:101::1', 'ff02::1', 'fc00::1', 'fe80::1'];
for (const ip of blocked) assert.equal(isPrivateAddress(ip), true, 'should block ' + ip);
const allowed = ['8.8.8.8', '1.1.1.1', '104.154.89.105', '2606:4700::1111', '2a00:1450:4001::1'];
for (const ip of allowed) assert.equal(isPrivateAddress(ip), false, 'should allow ' + ip);

console.log('ok: ' + (rejects.length + 5 + 5 + blocked.length + allowed.length) + ' cases');
