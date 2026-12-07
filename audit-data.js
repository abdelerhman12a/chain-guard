/* Audit log data. Kept in sync with AUDIT.md in the repo. */
window.CHAIN_GUARD_AUDIT = [
  {
    stage: 'Stage 0 - Claim check before any code',
    when: '7 Dec 2026',
    items: [
      { tag: 'pass', text: 'Chrome P-256 CA deadline verified in two primary sources: the Google Security Blog post of 3 Dec 2026 and the Chrome Root Program notice to the CCADB the same day. Rule covers roots and subordinate CAs; leaf keys are explicitly not affected.' },
      { tag: 'pass', text: 'Supporting standards in the report verified as real: NIST IR 8547 (final, Oct 2026), RFC 10024 (X25519MLKEM768, Aug 2026), HQC selected 11 Mar 2025 as the backup KEM.' },
      { tag: 'fixed', text: 'The report proposes a Go CLI plus eBPF telemetry. That cannot run on a phone browser, which is the delivery constraint. Rebuilt as a hosted check with a small serverless probe and a phone-first page.' },
      { tag: 'fixed', text: 'A static page cannot read another site\'s TLS chain: browsers expose no certificate data. Rejected the Certificate Transparency route (crt.sh returned 502s under load and sends no CORS headers), so the chain is read by a real TLS handshake on the server side.' }
    ]
  },
  {
    stage: 'Stage 1 - Probe and verdict',
    when: '7 Dec 2026',
    items: [
      { tag: 'pass', text: 'Probe reads the chain the server actually sends, then follows CA Issuers (AIA) links up to the root, so a P-256 root is not missed when the server omits it.' },
      { tag: 'fixed', text: 'Audit of the first live run (google.com) caught the leaf certificate being labelled as a P-256 CA. Only CA certificates count under Chrome\'s rule; the leaf is now reported separately.' },
      { tag: 'pass', text: 'Live results are real: google.com chains through WE2 (ECDSA P-256, affected), letsencrypt.org chains through YE2 to ISRG Root X2 (P-384, not affected).' },
      { tag: 'fixed', text: 'Added a private-address guard so the public probe cannot be pointed at internal networks (10/8, 172.16/12, 192.168/16, loopback, link-local, IPv6 ULA).' },
      { tag: 'note', text: 'Verdict says "inconclusive" rather than "safe" whenever the root could not be reached.' }
    ]
  },
  {
    stage: 'Stage 2 - CycloneDX 1.7 CBOM export',
    when: '7 Dec 2026',
    items: [
      { tag: 'pass', text: 'Every result now carries a CycloneDX 1.7 CBOM built from the chain that was actually read: one certificate component per certificate, one algorithm component per key, dependency edges between them.' },
      { tag: 'pass', text: 'Validated with the official schema fetched from the CycloneDX specification repo, including the spdx, jsf-0.82 and cryptography-defs subschemas it references. letsencrypt.org and google.com both validate.' },
      { tag: 'fixed', text: 'First validation run failed: the certificate fingerprint was a string, but the schema wants a hash object. Now emitted as {alg: SHA-256, content: hex}.' },
      { tag: 'fixed', text: 'RSA components claimed algorithmFamily "RSA", which is not in the schema enum. Labelling them RSASSA-PKCS1 would assert a padding mode this check never reads, so the family is omitted and the key size carries the information instead.' }
    ]
  },
  {
    stage: 'Stage 3 - Hybrid key exchange check',
    when: '7 Dec 2026',
    items: [
      { tag: 'pass', text: 'The report also asks whether a server supports X25519MLKEM768. Added a second handshake that offers only that group, so the answer is a real accept or refuse, not a guess.' },
      { tag: 'pass', text: 'Control test: apple.com and letsencrypt.org accept the group; github.com and amazon.com answer with a handshake failure, which is the refuse case.' },
      { tag: 'fixed', text: 'The first version printed the ephemeral key type as "undefined" for hybrid handshakes, because ML-KEM has no ECDH key to report. It now says non-ECDH.' },
      { tag: 'note', text: 'A refusal is reported as what it is: this probe, from this location, was not offered the group. CDN nodes can differ by region.' }
    ]
  },
  {
    stage: 'Stage 4 - Independent audit round 1: defects fixed',
    when: '7 Dec 2026',
    items: [
      { tag: 'fixed', text: 'Blocker: CA Issuers (AIA) following never ran. Node hands back an object keyed "CA Issuers - URI", not a string, so the parser returned nothing and the page claimed chains "stop there" when they did not. Fixed with tests for both shapes; google.com now reaches GlobalSign Root CA, letsencrypt.org reaches ISRG Root X1.' },
      { tag: 'fixed', text: 'Certificates were labelled "sent by server" even when Node took them from the local trust store. A second handshake with an empty trust store now gives the chain the server actually sent.' },
      { tag: 'fixed', text: 'A chain that does not validate could come back green. The verdict now carries a trust row, and the probe rebuilds the chain, checks every signature and compares the root with the trust store, so missing intermediates and an untrusted root are different answers.' },
      { tag: 'fixed', text: 'On a phone the verdict header sat under the sticky tab bar; the scroll offset was on the wrong element.' },
      { tag: 'fixed', text: 'Below 420px the header hid its label and left an unexplained amber number. It now reads "days left".' },
      { tag: 'fixed', text: 'The private-address guard could be bypassed with IPv4-mapped IPv6, NAT64 and 6to4, and missed benchmarking, documentation and multicast ranges. Addresses are expanded to eight groups before classification, with a test per case.' },
      { tag: 'fixed', text: 'The guard validated one DNS answer and then connected by name, which resolves again. The probe now connects to the address it validated, keeping the hostname as SNI, and tries each validated address.' },
      { tag: 'fixed', text: 'The AIA fetcher had no address guard and followed redirects, so a hostile certificate could have aimed it at an internal address. Every hop is now resolved, validated and connected by address.' },
      { tag: 'fixed', text: 'The committed probe sat at api/api/check.js while the page calls /api/check. Repo path now matches the deployed function.' },
      { tag: 'fixed', text: 'Internal resolver text reached users. DNS and TLS failures now come back as plain sentences.' },
      { tag: 'fixed', text: 'No rate limit and CORS was open to every origin. Now 12 checks a minute per address, and an origin allow-list covering the GitHub Pages site and the Vercel site.' },
      { tag: 'fixed', text: 'The AIA budget could outlast the function limit and return a 504 with no JSON. The probe now runs an 18 second budget, three hops, 2.5 seconds per fetch, and says so when it stops.' }
    ]
  }
];
