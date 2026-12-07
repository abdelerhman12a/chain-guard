# Chain Guard

A free check for the Chrome P-256 CA deadline: on 15 March 2027 (Chrome 164+) Chrome plans to
stop trusting TLS certificate chains that include a CA certificate with an ECDSA P-256 key.

Enter a domain. Chain Guard opens a real TLS connection, reads the chain the server sends,
follows the CA Issuers links up to the root, and reports every CA certificate whose key is P-256,
plus what to ask the CA for instead.

- `api/check.js` - serverless probe (Node). One TLS handshake, chain walk, AIA chase, verdict.
- `index.html`, `style.css`, `app.js` - the page. No framework, no build step, phone first.
- `audit-data.js`, `AUDIT.md` - the audit log shown in the app.

Sources: Google Security Blog 3 Dec 2026, Chrome Root Program CCADB notice 3 Dec 2026, NIST IR 8547.
