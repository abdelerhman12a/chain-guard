# Chain Guard - audit log

Each stage is checked before the next one starts. Entries are what the check found, not what was hoped for.

## Stage 0 - Claim check before any code (7 Dec 2026)

- **pass** Chrome P-256 CA deadline verified in two primary sources: the Google Security Blog post of 3 Dec 2026 and the Chrome Root Program notice to the CCADB the same day. The rule covers roots and subordinate CAs; leaf (subscriber) keys are explicitly not affected.
- **pass** Supporting standards in the report verified as real: NIST IR 8547 (final, Oct 2026), RFC 10024 (X25519MLKEM768, Aug 2026), HQC selected 11 Mar 2025 as the backup KEM.
- **fixed** The report proposes a Go CLI plus eBPF telemetry. That cannot run on a phone browser, which is the delivery constraint. Rebuilt as a hosted check with a small serverless probe and a phone-first page.
- **fixed** A static page cannot read another site's TLS chain: browsers expose no certificate data. Rejected the Certificate Transparency route (crt.sh returned 502s under load and sends no CORS headers), so the chain is read by a real TLS handshake on the server side.

## Stage 1 - Probe and verdict (7 Dec 2026)

- **pass** Probe reads the chain the server actually sends, then follows CA Issuers (AIA) links up to the root, so a P-256 root is not missed when the server omits it.
- **fixed** Audit of the first live run (google.com) caught the leaf certificate being labelled as a P-256 CA. Only CA certificates count under Chrome's rule; the leaf is now reported separately.
- **pass** Live results are real: google.com chains through WE2 (ECDSA P-256, affected); letsencrypt.org chains through YE2 to ISRG Root X2 (P-384, not affected).
- **fixed** Added a private-address guard so the public probe cannot be pointed at internal networks (10/8, 172.16/12, 192.168/16, loopback, link-local, IPv6 ULA).
- **note** The verdict says "inconclusive" rather than "safe" whenever the root could not be reached.

## Stage 2 - CycloneDX 1.7 CBOM export (7 Dec 2026)

- **pass** Every result now carries a CycloneDX 1.7 CBOM built from the chain that was actually read: one certificate component per certificate, one algorithm component per key, dependency edges between them.
- **pass** Validated with the official schema fetched from the CycloneDX specification repo, including the spdx, jsf-0.82 and cryptography-defs subschemas it references. letsencrypt.org and google.com both validate.
- **fixed** First validation run failed: the certificate fingerprint was a string, but the schema wants a hash object. Now emitted as {alg: SHA-256, content: hex}.
- **fixed** RSA components claimed algorithmFamily "RSA", which is not in the schema enum. Labelling them RSASSA-PKCS1 would assert a padding mode this check never reads, so the family is omitted and the key size carries the information instead.

## Stage 3 - Hybrid key exchange check (7 Dec 2026)

- **pass** The report also asks whether a server supports X25519MLKEM768. Added a second handshake that offers only that group, so the answer is a real accept or refuse, not a guess.
- **pass** Control test: apple.com and letsencrypt.org accept the group; github.com and amazon.com answer with a handshake failure, which is the refuse case.
- **fixed** The first version printed the ephemeral key type as "undefined" for hybrid handshakes, because ML-KEM has no ECDH key to report. It now says non-ECDH.
- **note** A refusal is reported as what it is: this probe, from this location, was not offered the group. CDN nodes can differ by region.

## Stage 4 - Independent audit round 1: defects fixed (7 Dec 2026)

An independent audit ran against the live stage-1 build. Every item below is a real defect it found, and what changed.

- **fixed (blocker)** CA Issuers (AIA) following never ran. `toLegacyObject().infoAccess` is an object keyed "CA Issuers - URI" in Node 22, not a string, so the parser returned nothing for every certificate and the page told users a chain "stops there" when it did not. The parser now handles the object form and the older string form, with regression tests for both. Verified live: google.com now reaches GlobalSign Root CA through AIA, letsencrypt.org reaches ISRG Root X1.
- **fixed** Certificates were labelled "CA (sent by server)" even when Node took them from the local trust store. The probe now makes a second handshake with an empty trust store, so the chain it reads is the one the server actually sent, and roles say "sent by server" or "from a CA Issuers link".
- **fixed** A chain that does not validate could come back green. The verdict now carries a trust row: validated, incomplete chain on the server, or untrusted. The probe rebuilds the chain and checks every signature, and compares the root fingerprint with Node's trust store, so "missing intermediates" and "untrusted root" are different answers.
- **fixed** On a phone the verdict header sat under the sticky tab bar. The scroll offset moved from the verdict card to the result container.
- **fixed** Below 420px the header hid its label and left an unexplained amber number. It now says "days left".
- **fixed** The private-address guard could be bypassed with IPv4-mapped IPv6 (`::ffff:7f00:1`), NAT64, 6to4, and missed 198.18/15, 192.0.0/24, documentation ranges and multicast. Addresses are now expanded to eight groups before classification, with tests for each case.
- **fixed** The guard validated a DNS answer and then connected by name, which resolves again. The probe now connects to the address it validated, with the hostname kept as SNI, and tries each validated address in turn.
- **fixed** The AIA fetcher had no address guard and followed redirects, so a hostile certificate could have pointed it at an internal address. It now resolves and validates every hop, including redirects, and connects to the validated address.
- **fixed** The committed probe was at `api/api/check.js` while the page calls `/api/check`. The repo path now matches the deployed function.
- **fixed** Internal resolver text reached users ("getaddrinfo EBUSY metadata.google.internal"). DNS and TLS failures are mapped to plain sentences.
- **fixed** No rate limit, and CORS was `*`. Now 12 checks a minute per address, and CORS is an origin allow-list (the GitHub Pages site and the Vercel site).
- **fixed** The AIA budget could exceed the function limit and return a 504 with no JSON. The probe now has an 18 second budget, three hops maximum, 2.5 seconds per fetch, and stops the chase when the budget is spent, with a note saying so.
