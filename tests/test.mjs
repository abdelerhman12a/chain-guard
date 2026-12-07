/**
 * Chain Guard checks that need no network: input handling and verdict rules.
 * Run: node tests/test.mjs
 */
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
const require = createRequire(import.meta.url);
const { normalizeDomain, isPrivateAddress, parseInfoAccess, buildVerdict } = require('../api/check.js');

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

// Verdict rules. The trust error decides whether a chain may be called safe: only a
// missing intermediate can, and only when the rebuilt chain verifies.
const leaf = { isCA: false, keyType: 'RSA', bits: 2048, selfSigned: false, validTo: '2027-06-01T00:00:00Z', cn: 'example.com' };
const inter = { isCA: true, keyType: 'RSA', bits: 3072, selfSigned: false, validTo: '2030-01-01T00:00:00Z', cn: 'Intermediate' };
const root = { isCA: true, keyType: 'RSA', bits: 4096, selfSigned: true, validTo: '2035-01-01T00:00:00Z', cn: 'Root' };
const chain = [leaf, inter, root];

assert.equal(
  buildVerdict(chain, { validated: false, rebuiltOk: true, code: 'UNABLE_TO_GET_ISSUER_CERT_LOCALLY', reason: 'the issuer certificate is missing from the chain' }).risk,
  'safe',
  'a missing intermediate with a rebuilt, verifying chain is the incomplete-chain case'
);
assert.equal(
  buildVerdict(chain, { validated: false, rebuiltOk: true, code: 'ERR_TLS_CERT_ALTNAME_INVALID', reason: 'the certificate does not match this domain name' }).risk,
  'inconclusive',
  'a hostname mismatch must never be green, even when the rebuilt chain verifies'
);
assert.equal(
  buildVerdict(chain, { validated: false, rebuiltOk: true, code: 'CERT_HAS_EXPIRED', reason: 'the certificate has expired' }).risk,
  'inconclusive',
  'an expired certificate must never be green'
);
assert.equal(
  buildVerdict(chain, { validated: false, rebuiltOk: false, code: 'UNABLE_TO_VERIFY_LEAF_SIGNATURE', reason: 'signed by a root this machine does not trust' }).risk,
  'inconclusive',
  'an untrusted root is inconclusive, not safe'
);
assert.equal(buildVerdict(chain, { validated: true, rebuiltOk: true, code: null, reason: null }).risk, 'safe');
const p256ca = [{ ...leaf }, { ...inter, keyType: 'EC', curve: 'P-256' }, root];
assert.equal(buildVerdict(p256ca, { validated: true, rebuiltOk: true, code: null, reason: null }).risk, 'breaks', 'a P-256 CA is a break');

console.log('ok: ' + (rejects.length + 5 + 5 + blocked.length + allowed.length + 6) + ' cases');
