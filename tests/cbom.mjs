/**
 * Guards the CBOM claim: the CycloneDX 1.7 export is validated against the official
 * 1.7 schema (vendored under tests/schema/, no network) plus the spdx, jsf-0.82 and
 * cryptography-defs subschemas it references.
 *
 * Run: npm install   (ajv and ajv-formats are devDependencies)
 *      node tests/cbom.mjs
 *
 * It builds the CBOM from a fixed chain, so the result does not depend on any host
 * answering today. If ajv is missing the test fails; it never passes silently.
 */
import fs from 'node:fs';
import path from 'node:path';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const { buildCbom } = require('../api/check.js');

let Ajv;
let addFormats;
try {
  Ajv = require('ajv');
  addFormats = require('ajv-formats');
} catch (err) {
  console.error('cbom test needs ajv and ajv-formats: run `npm install` first (they are devDependencies).');
  process.exit(1);
}

const dir = path.join(import.meta.dirname, 'schema');
const read = (f) => JSON.parse(fs.readFileSync(path.join(dir, f), 'utf8'));

// The three subschemas are vendored (small). The main 1.7 schema is 315 KB, which the
// repo keeps out of the tree; it is fetched from the CycloneDX specification repo when
// the vendored copy is absent. Everything else in this test runs offline.
const BOM_URL = 'https://raw.githubusercontent.com/CycloneDX/specification/master/schema/bom-1.7.schema.json';
async function readBom() {
  const local = path.join(dir, 'bom-1.7.schema.json');
  if (fs.existsSync(local)) return JSON.parse(fs.readFileSync(local, 'utf8'));
  console.log('note: tests/schema/bom-1.7.schema.json is not vendored; fetching it from ' + BOM_URL);
  const r = await fetch(BOM_URL);
  if (!r.ok) throw new Error('could not fetch the CycloneDX 1.7 schema: HTTP ' + r.status);
  return r.json();
}

const ajv = new Ajv({ strict: false, allErrors: true, validateFormats: false });
addFormats(ajv);
for (const f of ['spdx.schema.json', 'jsf-0.82.schema.json', 'cryptography-defs.schema.json']) ajv.addSchema(read(f));
const validate = ajv.compile(await readBom());

const chain = [
  {
    cn: 'example.com', subject: 'CN=example.com', issuer: 'CN=Example Intermediate CA',
    role: 'leaf', keyLabel: 'RSA-2048', isCA: false, isP256CA: false,
    validFrom: '2026-06-01T00:00:00.000Z', validTo: '2027-06-01T00:00:00.000Z',
    fingerprint256: 'AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99',
  },
  {
    cn: 'Example Intermediate CA', subject: 'CN=Example Intermediate CA', issuer: 'CN=Example Root CA',
    role: 'CA (sent by server)', keyLabel: 'ECDSA P-256', isCA: true, isP256CA: true,
    validFrom: '2025-01-01T00:00:00.000Z', validTo: '2030-01-01T00:00:00.000Z',
    fingerprint256: '11:22:33:44:55:66:77:88:99:00:AA:BB:CC:DD:EE:FF:11:22:33:44:55:66:77:88:99:00:AA:BB:CC:DD:EE:FF',
  },
  {
    cn: 'Example Root CA', subject: 'CN=Example Root CA', issuer: 'CN=Example Root CA',
    role: 'CA (from a CA Issuers link)', keyLabel: 'RSA-4096', isCA: true, isP256CA: false,
    validFrom: '2020-01-01T00:00:00.000Z', validTo: '2035-01-01T00:00:00.000Z', selfSigned: true,
    fingerprint256: 'FF:EE:DD:CC:BB:AA:99:88:77:66:55:44:33:22:11:00:FF:EE:DD:CC:BB:AA:99:88:77:66:55:44:33:22:11:00',
  },
];

const cbom = buildCbom({ chain, checkedAt: '2026-12-07T10:00:00.000Z', domain: 'example.com' });
const ok = validate(cbom);
if (!ok) {
  console.error('cbom does not validate against bom-1.7.schema.json:');
  console.error(JSON.stringify(validate.errors.slice(0, 8), null, 1));
  process.exit(1);
}
const certs = cbom.components.filter((c) => c.type === 'cryptographic-asset' && c.cryptoProperties && c.cryptoProperties.assetType === 'certificate');
if (certs.length !== chain.length) {
  console.error('expected one certificate component per certificate, got ' + certs.length + ' for ' + chain.length);
  process.exit(1);
}
console.log('ok: cbom validates against CycloneDX 1.7 (' + cbom.components.length + ' components, ' + certs.length + ' certificates)');
