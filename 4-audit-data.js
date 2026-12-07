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
  }
];
