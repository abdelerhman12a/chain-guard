/**
 * The portfolio CSV export, checked where it is easy to get wrong: commas, quotes,
 * newlines and empty cells. Run: node tests/csv.mjs
 */
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
const require = createRequire(import.meta.url);
const csv = require('../csv.js');

const rows = [
  { domain: 'a.com', risk: 'breaks', headline: 'Breaks, with a comma', p256: ['WE2', 'Old CA'], trust: 'validates', expires: '2027-01-26', caCount: 3, checkedAt: '2026-12-07T10:00:00.000Z' },
  { domain: 'b.com', risk: 'error', error: 'He said "no"\nand left', trust: '', expires: '' },
  { domain: 'c.com', risk: 'safe', headline: '', p256: [], trust: 'incomplete chain', expires: '2027-05-01', caCount: 2, checkedAt: '2026-12-07T10:00:01.000Z' },
];

const out = csv.of(rows);
const lines = out.split('\r\n').filter(Boolean);

assert.equal(lines.length, 4, 'header plus one line per row');
assert.equal(lines[0], '"domain","verdict","headline","p256_ca_certificates","trust","leaf_expires","ca_certificates_read","checked_at"');
assert.ok(lines[1].includes('"Breaks, with a comma"'), 'a comma inside a cell stays inside the quotes');
assert.ok(lines[1].includes('"WE2; Old CA"'), 'several CAs join with a semicolon');
assert.ok(lines[2].includes('"He said ""no""'), 'quotes are doubled');
assert.ok(out.endsWith('\r\n'), 'ends with a newline');
assert.equal(csv.cell(null), '""');
assert.equal(csv.cell(0), '"0"');

console.log('ok: csv export, ' + lines.length + ' lines, escaping checked');
