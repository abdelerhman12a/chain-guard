# Chain Guard

A free check for the Chrome P-256 CA deadline: on 15 March 2027 (Chrome 164+) Chrome plans to
stop trusting TLS certificate chains that include a CA certificate with an ECDSA P-256 key.

Enter a domain. Chain Guard opens a real TLS connection, reads the chain the server sends,
follows the CA Issuers links up to the root, and reports every CA certificate whose key is P-256,
plus what to ask the CA for instead.

## How it is built

- `api/check.js` - serverless probe (Node). Three TLS connections (public trust store, empty trust store so the chain is the one on the wire, and an X25519MLKEM768 offer), CA Issuers chase, verdict, CycloneDX CBOM. One 18 second budget covers the whole check.
- `index.html`, `style.css`, `app.js` - the page. No framework, no build step, phone first.
- `audit-data.js` / `AUDIT.md` - the audit log shown in the app. `AUDIT.md` is generated from `audit-data.js`.
- `tests/test.mjs` - offline regression tests for input handling, the address guard, AIA parsing and the verdict rules: `node tests/test.mjs` (51 cases).
- `tests/cbom.mjs` - validates the CycloneDX 1.7 CBOM against the official schema: `npm install`, then `node tests/cbom.mjs`.
- `tests/csv.mjs` - checks the portfolio CSV escaping: `node tests/csv.mjs`.
- `csv.js` - the portfolio CSV writer, shared by the page and the test.

## Portfolio

The **Portfolio** tab takes up to 25 domains, checks them one at a time, and shows verdict, P-256 CA, trust and leaf expiry per row, with a link to each one-page report and a CSV export. The list stays in your browser; the probe stores nothing. Below 620px wide the table becomes one card per domain, so nothing scrolls sideways on a phone.

## One-page report

Any result has a **One-page report** button, and `?report=example.com` opens one directly. The page is built in the browser from the live result, prints on white (A4), and states what to ask the CA, who to ask, and by when. A shared link re-runs the check when it is opened, so it never shows a stale verdict.

## Limits

One probe from one location, once. The key-exchange row comes from that same location and is skipped when the first connection is slow. Rate limiting is per serverless instance. Not a compliance opinion.

## Sources

- Google Security Blog, 3 Dec 2026: https://blog.google/security/keeping-https-connections-safe-in-chrome/
- Chrome Root Program notice to CCADB, 3 Dec 2026: https://groups.google.com/a/ccadb.org/g/public/c/E4M_IG6VT_o
- NIST IR 8547 (Oct 2026): https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf
