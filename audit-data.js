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
      { tag: 'fixed', text: 'Blocker: CA Issuers (AIA) following never ran. Node hands back an object keyed "CA Issuers - URI", not a string, so the parser returned nothing and the page claimed chains "stop there" when they did not. Fixed with a regression test for both shapes in tests/test.mjs (run with node tests/test.mjs); google.com now reaches GlobalSign Root CA, letsencrypt.org reaches ISRG Root X1.' },
      { tag: 'fixed', text: 'Certificates were labelled "sent by server" even when Node took them from the local trust store. A second handshake with an empty trust store now gives the chain the server actually sent.' },
      { tag: 'fixed', text: 'A chain that does not validate could come back green. The verdict now carries a trust row, and the probe rebuilds the chain, checks every signature and compares the root with the trust store, so missing intermediates and an untrusted root are different answers.' },
      { tag: 'fixed', text: 'On a phone the verdict header sat under the sticky tab bar; the scroll offset was on the wrong element.' },
      { tag: 'fixed', text: 'Below 420px the header hid its label and left an unexplained amber number. It now reads "days left".' },
      { tag: 'fixed', text: 'The private-address guard could be bypassed with IPv4-mapped IPv6, NAT64 and 6to4, and missed benchmarking, documentation and multicast ranges. Addresses are expanded to eight groups before classification, with a test per case.' },
      { tag: 'fixed', text: 'The guard validated one DNS answer and then connected by name, which resolves again. The probe now connects to the address it validated, keeping the hostname as SNI, and tries each validated address.' },
      { tag: 'fixed', text: 'The AIA fetcher had no address guard and followed redirects, so a hostile certificate could have aimed it at an internal address. Every hop is now resolved, validated and connected by address.' },
      { tag: 'fixed', text: 'The committed probe sat at api/api/check.js with stage-1 bytes while the page calls /api/check. Round 1 recorded this as fixed when it was not: the fixed probe was still a numbered root file. Round 2 caught the false entry. The fixed probe now sits at api/check.js and the stale copies are deleted.' },
      { tag: 'fixed', text: 'Internal resolver text reached users. DNS and TLS failures now come back as plain sentences.' },
      { tag: 'fixed', text: 'No rate limit and CORS was open to every origin. Now 30 checks in a 60 second window per address (the audit measured 30), and an origin allow-list covering the GitHub Pages site and the Vercel site. The counter is per serverless instance: it resets when an instance is recycled and is not shared between instances, which is a limit of running with no hosted store.' },
      { tag: 'fixed', text: 'The AIA budget could outlast the function limit and return a 504 with no JSON. The probe now runs an 18 second budget, three hops, 2.5 seconds per fetch, and says so when it stops.' }
    ]
  },
  {
    stage: 'Stage 5 - Independent audit round 2: defects fixed',
    when: '7 Dec 2026',
    items: [
      { tag: 'fixed', text: 'False green. wrong.host.badssl.com came back green ("no P-256 CA key") and reported a missing intermediate, when the real failure was a hostname mismatch the API itself had reported as validated:false with the chain rebuilding fine. The incomplete-chain branch now runs only when the trust error is UNABLE_TO_GET_ISSUER_CERT or UNABLE_TO_VERIFY_LEAF_SIGNATURE. Every other trust error shows the trust row and stays inconclusive. Regression tests cover hostname mismatch, expiry, missing intermediate and untrusted root.' },
      { tag: 'fixed', text: 'Timeout regression. Three connections each had a 6 second timeout and no retry, so incomplete-chain.badssl.com answered 1 time in 4 and expired.badssl.com 0 in 4. One 18 second budget now covers the whole check, a timed-out handshake is retried once, the key-exchange test is skipped when the first connection used most of the budget, and a 25 second hard stop returns JSON instead of a 504.' },
      { tag: 'fixed', text: 'The About tab said the check does not test key exchange while every result showed a key-exchange row. Corrected to describe the third connection, and that a slow host can leave it untested.' },
      { tag: 'fixed', text: 'A 429 now carries Retry-After: 60. The counter is per instance: it holds for the life of a serverless instance, resets when the instance is recycled, and is not shared between instances. A shared counter needs a store this project does not have.' },
      { tag: 'fixed', text: 'The example domain chips were about 27px tall. They are now a 44px tap target.' },
      { tag: 'fixed', text: 'The repo served a different build: index.html, app.js, style.css, audit-data.js, AUDIT.md and README.md were stage-1 files, the fixed build existed only as numbered root files, api/api/check.js was byte-identical to stage 1, and the tests sat at tests/tests/. The canonical paths now hold the fixed files, the numbered copies and the stale directory are deleted, and README and this log describe the current build.' },
      { tag: 'fixed', text: 'Three statements in the Stage 4 entry were false: the repo path claim, "12 checks a minute" (the code sets 30 in 60 seconds), and the tests claim (tests/tests/test.mjs did not run). Corrected in Stage 4 above.' },
      { tag: 'pass', text: 'Re-checked on the live endpoint after deploy: incomplete-chain, expired, wrong.host and untrusted-root on badssl.com, plus google.com and letsencrypt.org, with the timings and the verdict for each recorded in the report for this round.' }
    ]
  },
  {
    stage: 'Stage 6 - One-page readiness report, and the CBOM claim guarded by a test',
    when: '7 Dec 2026',
    items: [
      { tag: 'pass', text: 'Any result can be turned into a one-page readiness report: the verdict, the P-256 CA certificate found, the trust row, the key-exchange row, the leaf expiry, what to ask the CA and by when, the chain as read, and the sources. It is built in the browser from the live result. A ?report=domain link re-runs the check when it is opened, so a shared link never shows a stale verdict.' },
      { tag: 'pass', text: 'The report prints on white with the site header, tabs, footer and buttons hidden (A4, 12mm margins, rows kept off page breaks). Checked at a 390x844 phone viewport and in the browser print rules. Page breaks on a physical printer have not been checked.' },
      { tag: 'fixed', text: 'The key-exchange row said "the test handshake failed" for a probe that never got an answer. It now says "could not be tested" and gives the reason, so a timeout is not reported as a refusal.' },
      { tag: 'pass', text: 'The CBOM claim is now guarded by a committed test. tests/cbom.mjs validates the export with ajv against the CycloneDX 1.7 schema and its spdx, jsf-0.82 and cryptography-defs subschemas, building the CBOM from a fixed chain so no host has to answer. The three subschemas are vendored under tests/schema/. The 315 KB bom-1.7.schema.json is not in the tree: the test fetches it from the CycloneDX specification repo when the vendored copy is absent, and says so when it does. Run: npm install, then node tests/cbom.mjs. It fails when ajv is missing instead of skipping.' },
      { tag: 'note', text: 'The rate-limit counter is per serverless instance. A shared counter needs a hosted store, which the no-spend rule rules out, so the limit is documented rather than claimed away.' }
    ]
  },
  {
    stage: 'Stage 7 - Portfolio view over a list of domains, with CSV export',
    when: '7 Dec 2026',
    items: [
      { tag: 'pass', text: 'The Batch tab is now Portfolio: paste up to 25 domains, checked one at a time, with a table of verdict, P-256 CA certificate, trust, leaf expiry and a per-row link to the one-page report, a one-line summary of the list, and a CSV export. The list is kept in this browser (localStorage) and nowhere else; the probe stores nothing.' },
      { tag: 'fixed', text: 'The trust column said "incomplete chain" for wrong.host.badssl.com because its chain rebuilds cleanly, which contradicted the inconclusive verdict in the same row. Caught in the live check of this stage, not by reading the code. The column now reads hostname mismatch, expired, untrusted root or incomplete chain, and "incomplete chain" only when the verdict is safe.' },
      { tag: 'pass', text: 'CSV escaping is guarded by a committed test, tests/csv.mjs: commas inside a cell, doubled quotes, embedded newlines, empty cells, the header row and the trailing newline. The export lives in csv.js so the test can load it without a browser.' },
      { tag: 'note', text: '25 domains per run because the probe allows 30 checks in a 60 second window per address. Running the same list twice straight away can hit that limit; the affected rows then say so instead of showing a verdict.' },
      { tag: 'pass', text: 'Verified live on the deployed build with a mixed list: google.com (breaks, WE2, leaf 2027-01-26), letsencrypt.org (clear, 2027-03-05), wrong.host.badssl.com (inconclusive, hostname mismatch, 2027-03-01), expired.badssl.com (inconclusive, expired, 2015-04-12), untrusted-root.badssl.com (inconclusive, untrusted root, 2028-11-30). Summary line read "5 domains: 1 break on 15 Mar 2027 - 1 clear - 3 inconclusive". A dead domain added to the list came back as an error row, "that domain does not resolve", not as a verdict.' },
      { tag: 'fixed', text: 'One deploy went out with a syntax error in this audit data (an unescaped apostrophe in a new entry), which emptied the Audit log tab for about a minute. My own post-deploy check caught it, the string was reworded, and the next deploy restored it. Recorded here rather than left out.' },
      { tag: 'fixed', text: 'On a phone the portfolio was a 560px table you had to drag sideways, which is the wrong shape for the device he actually uses. Below 620px each domain is now a card: the domain as a heading, then verdict, P-256 CA, trust, leaf expiry and the report link as labelled rows. Verified in the browser at a 390x844 mobile viewport with a three-domain list; the cards read top to bottom with no sideways scrolling.' }
    ]
  }
];
