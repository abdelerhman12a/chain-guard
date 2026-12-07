'use strict';
/**
 * Chain Guard probe.
 *
 * Reads the TLS certificate chain a server actually sends, follows the CA Issuers
 * (AIA) links up to the root, and reports whether any CA certificate in that chain
 * uses an ECDSA P-256 key - the keys Chrome plans to stop trusting from 2027-03-15.
 *
 * Two handshakes per check: one against the public trust store to learn whether the
 * chain validates, and one with an empty trust store so the chain we read is the one
 * the server sent, not one assembled from local roots.
 */
const tls = require('node:tls');
const crypto = require('node:crypto');
const dns = require('node:dns').promises;
const net = require('node:net');
const http = require('node:http');
const https = require('node:https');

const DEADLINE_ISO = '2027-03-15T00:00:00Z';
const HANDSHAKE_TIMEOUT_MS = 4500;
const AIA_TIMEOUT_MS = 2500;
const AIA_MAX_HOPS = 3;
const PROBE_BUDGET_MS = 18000;
const HARD_STOP_MS = 25000;
const MAX_CERTS = 8;
const RATE_WINDOW_MS = 60000;
const RATE_MAX = 30;
const ALLOWED_ORIGINS = [
  'https://abdelerhman12a.github.io',
  'https://chain-guard-chi.vercel.app',
  'https://chain-guard-mw663308-9556.vercel.app',
];

const CURVE_LABEL = {
  prime256v1: 'P-256',
  secp256r1: 'P-256',
  secp384r1: 'P-384',
  secp521r1: 'P-521',
  secp224r1: 'P-224',
};

/* ------------------------------------------------------------------ addresses */

function isPrivateIPv4(ip) {
  const p = ip.split('.').map(Number);
  if (p.length !== 4 || p.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return true;
  const [a, b, c] = p;
  if (a === 0) return true; // 0.0.0.0/8
  if (a === 10) return true; // 10/8
  if (a === 100 && b >= 64 && b <= 127) return true; // 100.64/10 CGNAT
  if (a === 127) return true; // loopback
  if (a === 169 && b === 254) return true; // link local
  if (a === 172 && b >= 16 && b <= 31) return true; // 172.16/12
  if (a === 192 && b === 0 && (c === 0 || c === 2)) return true; // 192.0.0/24, 192.0.2/24
  if (a === 192 && b === 88 && c === 99) return true;
  if (a === 192 && b === 168) return true; // 192.168/16
  if (a === 198 && (b === 18 || b === 19)) return true; // 198.18/15 benchmarking
  if (a === 198 && b === 51 && c === 100) return true; // documentation
  if (a === 203 && b === 0 && c === 113) return true; // documentation
  if (a >= 224) return true; // multicast, reserved, broadcast
  return false;
}

/** Expand any IPv6 spelling (including ::ffff:7f00:1) into eight 16-bit groups. */
function expandIPv6(ip) {
  let s = String(ip).toLowerCase().split('%')[0];
  const v4 = s.match(/^(.*:)(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})$/);
  if (v4) {
    const p = v4[2].split('.').map(Number);
    if (p.length !== 4 || p.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return null;
    s = v4[1] + ((p[0] << 8) | p[1]).toString(16) + ':' + ((p[2] << 8) | p[3]).toString(16);
  }
  let groups;
  if (s.includes('::')) {
    const [left, right] = s.split('::');
    const l = left ? left.split(':').filter(Boolean) : [];
    const r = right ? right.split(':').filter(Boolean) : [];
    const missing = 8 - l.length - r.length;
    if (missing < 0) return null;
    groups = l.concat(new Array(missing).fill('0'), r);
  } else {
    groups = s.split(':');
  }
  if (groups.length !== 8) return null;
  const out = groups.map((g) => parseInt(g || '0', 16));
  if (out.some((n) => !Number.isInteger(n) || n < 0 || n > 0xffff)) return null;
  return out;
}

function isPrivateIPv6(ip) {
  const g = expandIPv6(ip);
  if (!g) return true;
  const allZero = g.every((n) => n === 0);
  if (allZero) return true; // ::
  const loopback = g.slice(0, 7).every((n) => n === 0) && g[7] === 1;
  if (loopback) return true; // ::1
  // IPv4-mapped ::ffff:0:0/96 and IPv4-compatible
  if (g.slice(0, 5).every((n) => n === 0) && (g[5] === 0xffff || g[5] === 0)) {
    const v4 = [g[6] >> 8, g[6] & 0xff, g[7] >> 8, g[7] & 0xff].join('.');
    if (g[5] === 0xffff || !(g[6] === 0 && g[7] === 0)) return isPrivateIPv4(v4);
  }
  if ((g[0] & 0xfe00) === 0xfc00) return true; // fc00::/7 unique local
  if ((g[0] & 0xffc0) === 0xfe80) return true; // fe80::/10 link local
  if ((g[0] & 0xff00) === 0xff00) return true; // ff00::/8 multicast
  if (g[0] === 0x0064 && g[1] === 0xff9b) return true; // 64:ff9b::/96 NAT64
  if (g[0] === 0x2001 && g[1] === 0x0db8) return true; // documentation
  if (g[0] === 0x2002) {
    // 6to4 embeds an IPv4 address in groups 1 and 2
    const v4 = [g[1] >> 8, g[1] & 0xff, g[2] >> 8, g[2] & 0xff].join('.');
    return isPrivateIPv4(v4);
  }
  return false;
}

function isPrivateAddress(ip) {
  if (net.isIPv4(ip)) return isPrivateIPv4(ip);
  if (net.isIPv6(ip)) return isPrivateIPv6(ip);
  return true;
}

/** Resolve a host and refuse anything that points inside a private network. */
async function resolvePublic(host) {
  let addrs;
  try {
    addrs = await dns.lookup(host, { all: true, verbatim: true });
  } catch (_) {
    throw new Error('that domain does not resolve');
  }
  const usable = addrs.filter((a) => !isPrivateAddress(a.address));
  if (!addrs.length) throw new Error('that domain does not resolve');
  if (!usable.length) throw new Error('that domain points to a private address, so it is not probed');
  const seen = new Set();
  return usable.filter((a) => (seen.has(a.address) ? false : (seen.add(a.address), true)));
}

/* ------------------------------------------------------------------- x509 read */

function normName(dn) {
  if (!dn) return '';
  return dn.split('\n').map((s) => s.trim()).filter(Boolean).join(', ');
}

function cnOf(dn) {
  if (!dn) return '';
  const line = dn.split('\n').find((l) => l.trim().startsWith('CN='));
  return line ? line.trim().slice(3) : normName(dn).split(',')[0] || '';
}

function describeKey(x509) {
  const pk = x509.publicKey;
  const det = (pk && pk.asymmetricKeyDetails) || {};
  const type = (pk && pk.asymmetricKeyType) || 'unknown';
  if (type === 'ec') {
    const curve = CURVE_LABEL[det.namedCurve] || det.namedCurve || 'unknown curve';
    return { keyType: 'EC', curve, bits: null, label: `ECDSA ${curve}` };
  }
  if (type === 'rsa' || type === 'rsa-pss') {
    const bits = det.modulusLength || null;
    return { keyType: 'RSA', curve: null, bits, label: bits ? `RSA-${bits}` : 'RSA' };
  }
  if (type === 'ed25519' || type === 'ed448') {
    return { keyType: type.toUpperCase(), curve: null, bits: null, label: type === 'ed25519' ? 'Ed25519' : 'Ed448' };
  }
  return { keyType: String(type).toUpperCase(), curve: null, bits: null, label: String(type) };
}

function isP256(entry) {
  return entry.keyType === 'EC' && entry.curve === 'P-256';
}

function certInfo(x509, source) {
  const key = describeKey(x509);
  const subject = normName(x509.subject);
  const issuer = normName(x509.issuer);
  return {
    subject,
    issuer,
    cn: cnOf(x509.subject),
    issuerCN: cnOf(x509.issuer),
    keyType: key.keyType,
    curve: key.curve,
    bits: key.bits,
    keyLabel: key.label,
    isCA: x509.ca === true,
    selfSigned: subject === issuer,
    validFrom: x509.validFrom ? new Date(x509.validFrom).toISOString() : null,
    validTo: x509.validTo ? new Date(x509.validTo).toISOString() : null,
    serial: x509.serialNumber || null,
    fingerprint256: x509.fingerprint256 || null,
    source: source || 'server',
  };
}

/** CA Issuers URLs from an infoAccess value: an object keyed by access method, or the older string form. */
function parseInfoAccess(ia) {
  const urls = [];
  const push = (v) => {
    if (typeof v === 'string' && /^https?:\/\//i.test(v.trim())) urls.push(v.trim());
  };
  if (!ia) return urls;
  if (typeof ia === 'string') {
    for (const line of ia.split('\n')) {
      const m = line.match(/CA Issuers\s*-\s*URI:(\S+)/i);
      if (m) push(m[1]);
    }
    return urls;
  }
  for (const [key, value] of Object.entries(ia)) {
    if (!/CA Issuers/i.test(key)) continue;
    if (Array.isArray(value)) value.forEach(push);
    else push(value);
  }
  return urls;
}

function aiaIssuerUrls(x509) {
  let legacy;
  try {
    legacy = x509.toLegacyObject();
  } catch (_) {
    return [];
  }
  return parseInfoAccess(legacy && legacy.infoAccess);
}

/* --------------------------------------------------------------- guarded fetch */

function getBinary(url, redirectsLeft = 1) {
  return new Promise((resolve, reject) => {
    let parsed;
    try {
      parsed = new URL(url);
    } catch (_) {
      return reject(new Error('bad url'));
    }
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return reject(new Error('unsupported protocol'));
    resolvePublic(parsed.hostname)
      .then((addrs) => {
        const mod = parsed.protocol === 'https:' ? https : http;
        const req = mod.request(
          {
            host: addrs[0].address,
            port: parsed.port || (parsed.protocol === 'https:' ? 443 : 80),
            path: parsed.pathname + parsed.search,
            method: 'GET',
            servername: parsed.hostname,
            rejectUnauthorized: false,
            headers: { host: parsed.host, 'user-agent': 'chain-guard/1.0', accept: 'application/pkix-cert,application/x-x509-ca-cert,*/*' },
            timeout: AIA_TIMEOUT_MS,
          },
          (res) => {
            if (res.statusCode >= 300 && res.statusCode < 400 && res.headers.location && redirectsLeft > 0) {
              res.resume();
              const next = new URL(res.headers.location, parsed).toString();
              return resolve(getBinary(next, redirectsLeft - 1));
            }
            if (res.statusCode !== 200) {
              res.resume();
              return reject(new Error('HTTP ' + res.statusCode));
            }
            const chunks = [];
            let size = 0;
            res.on('data', (c) => {
              size += c.length;
              if (size > 65536) {
                req.destroy(new Error('response too large'));
                return;
              }
              chunks.push(c);
            });
            res.on('end', () => resolve(Buffer.concat(chunks)));
          }
        );
        req.on('timeout', () => req.destroy(new Error('timeout')));
        req.on('error', reject);
        req.end();
      })
      .catch(reject);
  });
}

function toDer(buf) {
  const text = buf.toString('latin1');
  if (text.includes('-----BEGIN CERTIFICATE-----')) {
    const b64 = text
      .replace(/-----BEGIN CERTIFICATE-----/, '')
      .replace(/-----END CERTIFICATE-----/, '')
      .replace(/[^A-Za-z0-9+/=]/g, '');
    return Buffer.from(b64, 'base64');
  }
  return buf;
}

/* ------------------------------------------------------------------- handshake */

function handshake(host, address, wireOnly, timeoutMs) {
  return new Promise((resolve, reject) => {
    const started = Date.now();
    const socket = tls.connect(
      {
        host: address,
        port: 443,
        servername: host,
        rejectUnauthorized: false,
        ALPNProtocols: ['h2', 'http/1.1'],
        timeout: timeoutMs || HANDSHAKE_TIMEOUT_MS,
        ...(wireOnly ? { ca: [] } : {}),
      },
      () => {
        const info = {
          protocol: socket.getProtocol(),
          cipher: socket.getCipher() ? socket.getCipher().name : null,
          alpn: socket.alpnProtocol || null,
          authorized: socket.authorized,
          authError: socket.authorizationError || null,
          ms: Date.now() - started,
          peer: socket.getPeerCertificate(true),
        };
        socket.end();
        resolve(info);
      }
    );
    socket.on('timeout', () => {
      socket.destroy();
      reject(new Error('the TLS connection timed out'));
    });
    socket.on('error', (err) => {
      const m = String((err && err.message) || '');
      if (/ECONNRESET|socket hang up/i.test(m)) reject(new Error('the server closed the connection during the TLS handshake'));
      else if (/ECONNREFUSED/i.test(m)) reject(new Error('nothing is listening on port 443 for that domain'));
      else if (/ENOTFOUND|EAI_AGAIN|EBUSY|ENODATA/i.test(m)) reject(new Error('that domain does not resolve'));
      else if (/handshake failure/i.test(m)) reject(new Error('the server rejected the TLS handshake'));
      else reject(new Error('the TLS handshake failed'));
    });
  });
}

/** One handshake, with a single retry when the first attempt times out. */
async function handshakeWithRetry(host, address, wireOnly, deadline) {
  let lastErr = null;
  for (let attempt = 0; attempt < 3; attempt++) {
    const left = deadline - Date.now();
    if (left < 1200) break;
    try {
      return await handshake(host, address, wireOnly, Math.min(HANDSHAKE_TIMEOUT_MS, left));
    } catch (err) {
      lastErr = err;
      // Only a timeout is worth another attempt. A refused connection or a rejected
      // certificate answers the same way twice. Three attempts fit inside the budget.
      if (!/timed out/i.test(String((err && err.message) || ''))) break;
    }
  }
  throw lastErr || new Error('the TLS connection timed out');
}

function chainFromPeer(peer) {
  const out = [];
  const seen = new Set();
  let cur = peer;
  while (cur && cur.raw && out.length < MAX_CERTS) {
    const fp = cur.fingerprint256 || crypto.createHash('sha256').update(cur.raw).digest('hex');
    if (seen.has(fp)) break;
    seen.add(fp);
    out.push(new crypto.X509Certificate(cur.raw));
    cur = cur.issuerCertificate && cur.issuerCertificate.raw ? cur.issuerCertificate : null;
    if (cur && cur.fingerprint256 === out[0].fingerprint256) break;
  }
  return out;
}

async function followAia(chain, budget) {
  const extra = [];
  const notes = [];
  let top = chain[chain.length - 1];
  for (let hop = 0; hop < AIA_MAX_HOPS; hop++) {
    if (Date.now() > budget) {
      notes.push('Stopped following CA Issuers links: the time budget for this check ran out.');
      break;
    }
    const info = certInfo(top, 'aia');
    if (info.selfSigned) break;
    const urls = aiaIssuerUrls(top);
    if (!urls.length) {
      notes.push(`No CA Issuers (AIA) link on "${info.cn}", so the chain stops at that certificate.`);
      break;
    }
    let fetched = null;
    for (const url of urls.slice(0, 2)) {
      if (Date.now() > budget) break;
      try {
        const buf = await getBinary(url);
        fetched = new crypto.X509Certificate(toDer(buf));
        break;
      } catch (_) {
        /* try the next URL */
      }
    }
    if (!fetched) {
      notes.push(`Could not fetch the parent certificate for "${info.cn}" from its CA Issuers link.`);
      break;
    }
    if (chain.concat(extra).some((c) => c.fingerprint256 === fetched.fingerprint256)) break;
    extra.push(fetched);
    top = fetched;
  }
  return { extra, notes };
}

/** Does the server accept the hybrid X25519MLKEM768 group (RFC 10024)? */
function probeKeyExchange(host, address, deadline) {
  return new Promise((resolve) => {
    const socket = tls.connect(
      {
        host: address,
        port: 443,
        servername: host,
        rejectUnauthorized: false,
        ecdhCurve: 'X25519MLKEM768',
        minVersion: 'TLSv1.3',
        timeout: Math.max(1500, Math.min(HANDSHAKE_TIMEOUT_MS, (deadline || Date.now() + HANDSHAKE_TIMEOUT_MS) - Date.now())),
      },
      () => {
        const proto = socket.getProtocol();
        const eph = socket.getEphemeralKeyInfo();
        socket.end();
        resolve({
          group: 'X25519MLKEM768',
          supported: proto === 'TLSv1.3',
          protocol: proto,
          ephemeral: eph && eph.type ? eph.type + (eph.name ? ' ' + eph.name : '') : 'non-ECDH',
        });
      }
    );
    socket.on('timeout', () => {
      socket.destroy();
      resolve({ group: 'X25519MLKEM768', supported: null, error: 'timed out' });
    });
    socket.on('error', (err) => {
      const m = String((err && err.message) || '');
      resolve({
        group: 'X25519MLKEM768',
        supported: /handshake failure|alert number 40/i.test(m) ? false : null,
        error: /handshake failure|alert number 40/i.test(m) ? 'the server did not accept X25519MLKEM768' : 'could not be tested from here',
      });
    });
  });
}

/* --------------------------------------------------------------------- verdict */

function plainTrustError(err) {
  const m = String(err || '');
  if (/DEPTH_ZERO_SELF_SIGNED_CERT|SELF_SIGNED_CERT_IN_CHAIN|UNABLE_TO_VERIFY_LEAF_SIGNATURE/.test(m)) {
    return 'signed by a root this machine does not trust';
  }
  if (/CERT_HAS_EXPIRED/.test(m)) return 'the certificate has expired';
  if (/ERR_TLS_CERT_ALTNAME_INVALID/.test(m)) return 'the certificate does not match this domain name';
  if (/UNABLE_TO_GET_ISSUER_CERT/.test(m)) return 'the issuer certificate is missing from the chain';
  if (/CERT_REVOKED/.test(m)) return 'the certificate was revoked';
  return m ? 'the chain did not validate (' + m + ')' : 'the chain did not validate';
}

function buildVerdict(entries, trust) {
  const leaf = entries[0];
  const caEntries = entries.slice(1);
  const p256 = caEntries.filter(isP256);
  const rootSeen = entries.length > 1 && entries[entries.length - 1].selfSigned;
  const rsa2048 = caEntries.filter((e) => e.keyType === 'RSA' && e.bits && e.bits <= 2048);
  const recommendations = [];
  const broken = !trust.validated && !trust.rebuiltOk;
  // A missing intermediate is the only trust error that can still describe a healthy
  // chain: the server simply did not send the intermediate. Every other trust error
  // (hostname mismatch, expired, revoked, self-signed root) is a real failure and must
  // never reach a green verdict, however complete the rebuilt chain looks.
  const chainGapError = /UNABLE_TO_GET_ISSUER_CERT|UNABLE_TO_VERIFY_LEAF_SIGNATURE/.test(String(trust.code || ''));
  const chainGap = !trust.validated && trust.rebuiltOk && chainGapError;
  const leafExpired = !!(leaf && leaf.validTo && Date.parse(leaf.validTo) < Date.now());
  let risk;
  let headline;

  if (p256.length > 0) {
    risk = 'breaks';
    headline = 'This chain breaks in Chrome on 15 March 2027';
    recommendations.push('Ask your CA or hosting provider for a chain whose CA certificates use RSA-3072+ or ECDSA P-384. Your leaf key can stay as it is.');
    recommendations.push('If the CA cannot re-issue on a compliant chain, move the domain to a CA that can.');
  } else if (broken) {
    risk = 'inconclusive';
    headline = 'No P-256 CA key found, but this chain is not trusted';
    recommendations.push('Fix the trust problem first: ' + trust.reason + '. Until it is fixed the P-256 answer does not matter, because browsers already reject this chain.');
  } else if (leafExpired) {
    risk = 'inconclusive';
    headline = 'No P-256 CA key found, but the leaf certificate has expired';
    recommendations.push('Renew the certificate, then check again. An expired certificate fails in every browser today.');
  } else if (chainGap) {
    risk = 'safe';
    headline = 'No P-256 CA key in this chain';
    recommendations.push('Your server is not sending the intermediate certificates, so browsers have to fetch them (or fail). Ask your host to send the full chain.');
  } else if (!trust.validated) {
    risk = 'inconclusive';
    headline = 'No P-256 CA key found, but this chain does not validate';
    recommendations.push('Fix the trust problem first: ' + trust.reason + '. Browsers reject this chain today, so the P-256 answer changes nothing until it is fixed.');
  } else if (caEntries.length === 0) {
    risk = 'inconclusive';
    headline = 'The server sent no CA certificate with this chain';
    recommendations.push('Ask your host to send the intermediate certificates, then check again.');
  } else if (!rootSeen) {
    risk = 'inconclusive';
    headline = 'No P-256 CA key in the certificates we could reach';
    recommendations.push('The root was not reachable from here, so a P-256 root cannot be ruled out. Check the chain your CA publishes, or re-run later.');
  } else {
    risk = 'safe';
    headline = 'No P-256 CA key in this chain';
    recommendations.push('Nothing to do for the 15 March 2027 Chrome change. Re-check after your next certificate renewal.');
  }

  if (leaf && leaf.validTo && Date.parse(leaf.validTo) < Date.now()) {
    recommendations.unshift('The leaf certificate on this server expired on ' + String(leaf.validTo).slice(0, 10) + '. Renew it before looking at the CA chain.');
  }
  if (leaf && leaf.keyType === 'EC' && leaf.curve === 'P-256') {
    recommendations.push('Your leaf certificate uses a P-256 key. That is allowed by this change, but Chrome also asks operators to move server keys off P-256.');
  }
  if (rsa2048.length) {
    recommendations.push('A CA certificate here uses RSA-2048. It survives this rule, but it is below CNSA 1.0 (RSA-3072 or P-384). Plan the upgrade with your next renewal.');
  }

  const daysLeft = Math.max(0, Math.ceil((Date.parse(DEADLINE_ISO) - Date.now()) / 86400000));
  return {
    risk,
    headline,
    deadline: '2027-03-15',
    daysLeft,
    trust,
    affectedCAs: p256.map((e) => ({ cn: e.cn, subject: e.subject, keyLabel: e.keyLabel })),
    caCount: caEntries.length,
    rootSeen,
    recommendations,
  };
}

/* -------------------------------------------------------------- cbom (stage 2) */

const ALGO_DETAIL = {
  'ECDSA P-256': { primitive: 'signature', algorithmFamily: 'ECDSA', parameterSetIdentifier: '256', curve: 'P-256', classicalSecurityLevel: 128, nistQuantumSecurityLevel: 0 },
  'ECDSA P-384': { primitive: 'signature', algorithmFamily: 'ECDSA', parameterSetIdentifier: '384', curve: 'P-384', classicalSecurityLevel: 192, nistQuantumSecurityLevel: 0 },
  'ECDSA P-521': { primitive: 'signature', algorithmFamily: 'ECDSA', parameterSetIdentifier: '521', curve: 'P-521', classicalSecurityLevel: 256, nistQuantumSecurityLevel: 0 },
};

function algoRef(label) {
  return 'crypto:alg:' + label.toLowerCase().replace(/[^a-z0-9]+/g, '-');
}

function algoComponent(label) {
  const known = ALGO_DETAIL[label] || (/^RSA-/.test(label)
    ? {
        primitive: 'signature',
        parameterSetIdentifier: label.replace('RSA-', ''),
        classicalSecurityLevel: Number(label.replace('RSA-', '')) >= 3072 ? 128 : 112,
        nistQuantumSecurityLevel: 0,
      }
    : { primitive: 'signature', classicalSecurityLevel: 0, nistQuantumSecurityLevel: 0 });
  return {
    type: 'cryptographic-asset',
    'bom-ref': algoRef(label),
    name: label,
    cryptoProperties: { assetType: 'algorithm', algorithmProperties: known },
  };
}

function buildCbom(result) {
  const components = [];
  const dependencies = [];
  const seenAlgo = new Set();
  for (const c of result.chain) {
    const fp = (c.fingerprint256 || '').replace(/:/g, '').toLowerCase().slice(0, 16);
    const certRef = 'crypto:cert:' + (fp || c.cn);
    if (!seenAlgo.has(c.keyLabel)) {
      seenAlgo.add(c.keyLabel);
      components.push(algoComponent(c.keyLabel));
    }
    const expired = c.validTo && Date.parse(c.validTo) < Date.now();
    components.push({
      type: 'cryptographic-asset',
      'bom-ref': certRef,
      name: c.cn || c.subject,
      description: c.role + (c.isP256CA ? ' - CA certificate with an ECDSA P-256 key: Chrome plans to stop trusting chains that include it on 2027-03-15' : ''),
      cryptoProperties: {
        assetType: 'certificate',
        certificateProperties: {
          subjectName: c.subject,
          issuerName: c.issuer,
          notValidBefore: c.validFrom,
          notValidAfter: c.validTo,
          certificateFormat: 'X.509',
          fingerprint: c.fingerprint256 ? { alg: 'SHA-256', content: c.fingerprint256.replace(/:/g, '').toLowerCase() } : undefined,
          certificateState: [{ state: expired ? 'expired' : 'active' }],
          subjectPublicKeyRef: algoRef(c.keyLabel),
        },
      },
    });
    dependencies.push({ ref: certRef, dependsOn: [algoRef(c.keyLabel)] });
  }
  return {
    bomFormat: 'CycloneDX',
    specVersion: '1.7',
    version: 1,
    metadata: {
      timestamp: result.checkedAt,
      tools: { components: [{ type: 'application', name: 'chain-guard', version: '1.1.0' }] },
      component: { type: 'application', name: result.domain, 'bom-ref': 'application:' + result.domain },
    },
    components,
    dependencies,
  };
}

/* ----------------------------------------------------------------------- probe */

async function probe(rawDomain) {
  const domain = normalizeDomain(rawDomain);
  const started = Date.now();
  // One budget for the whole check: the two handshakes, the CA Issuers chase and the
  // key-exchange test all draw from it, so a slow or dead host cannot run past it.
  const budget = started + PROBE_BUDGET_MS;

  const addrs = await resolvePublic(domain);

  let trust = null;
  let address = null;
  let lastErr = null;
  const t0 = Date.now();
  for (const a of addrs) {
    if (budget - Date.now() < 1500) break;
    try {
      trust = await handshakeWithRetry(domain, a.address, false, budget);
      address = a.address;
      break;
    } catch (err) {
      lastErr = err;
    }
  }
  if (!trust) throw lastErr || new Error('the TLS handshake failed');
  const firstHandshakeMs = Date.now() - t0;

  let wire = null;
  let wireFallback = null;
  try {
    // One attempt only: the first connection already proved the host answers, and a
    // retry here would eat the time the CA Issuers chase needs.
    wire = await handshake(domain, address, true, Math.max(1500, Math.min(HANDSHAKE_TIMEOUT_MS, budget - Date.now())));
  } catch (err) {
    // The wire chain is the point of the second connection. If it will not complete
    // inside the budget, say so plainly instead of failing the whole check.
    wire = trust;
    wireFallback = 'The second connection timed out, so this chain may include certificates Node added from its own trust store rather than only the ones the server sent.';
  }

  const wireChain = chainFromPeer(wire.peer);
  if (!wireChain.length) throw new Error('the server sent no certificate');

  const entries = wireChain.map((x, i) => certInfo(x, i === 0 ? 'leaf' : 'server'));
  const aiaStarted = Date.now();
  const { extra, notes } = await followAia(wireChain, budget);
  const aiaMs = Date.now() - aiaStarted;
  if (wireFallback) notes.push(wireFallback);
  for (const x of extra) {
    const info = certInfo(x, 'aia');
    if (!entries.some((e) => e.fingerprint256 === info.fingerprint256)) entries.push(info);
  }

  // Skip the optional key-exchange handshake when the first one already used most of
  // the budget: a slow host should still get a chain answer.
  let keyExchange;
  if (firstHandshakeMs > 5000 || budget - Date.now() < 3000) {
    keyExchange = {
      group: 'X25519MLKEM768',
      supported: null,
      error: 'not tested: the first TLS connection used most of this check\'s time budget',
    };
  } else {
    const kexStarted = Date.now();
    keyExchange = await probeKeyExchange(domain, address, budget);
    var kexMs = Date.now() - kexStarted;
  }

  const rebuilt = checkRebuiltChain(wireChain.concat(extra));
  const trustInfo = {
    validated: trust.authorized === true,
    reason: trust.authorized === true ? null : plainTrustError(trust.authError),
    code: trust.authError ? String(trust.authError) : null,
    rebuiltOk: rebuilt.complete && rebuilt.rootTrusted,
    rootTrusted: rebuilt.rootTrusted,
  };
  const verdict = buildVerdict(entries, trustInfo);
  if (keyExchange.supported === false) {
    verdict.recommendations.push('This server did not accept the hybrid X25519MLKEM768 group. Ask your host or CA to enable it at the next renewal; it is the group Chrome already uses for its own connections.');
  }
  if (entries.length === 1) {
    notes.push('The server sent only its leaf certificate, without intermediates. Some older clients will fail to build the chain.');
  }
  notes.push('Roles: "sent by server" certificates came over the wire; "from a CA Issuers link" ones were fetched from the URL inside the certificate.');

  const checkedAt = new Date().toISOString();
  const chain = entries.map((e) => ({
    role: e.source === 'leaf' ? 'leaf' : e.source === 'aia' ? 'CA (from a CA Issuers link)' : 'CA (sent by server)',
    cn: e.cn,
    subject: e.subject,
    issuer: e.issuer,
    keyLabel: e.keyLabel,
    isP256CA: e.isCA && isP256(e),
    leafP256: !e.isCA && isP256(e),
    isCA: e.isCA,
    validFrom: e.validFrom,
    validTo: e.validTo,
    selfSigned: e.selfSigned,
    fingerprint256: e.fingerprint256,
  }));

  return {
    ok: true,
    domain,
    checkedAt,
    elapsedMs: Date.now() - started,
    handshakeMs: trust.ms,
    timings: {
      trustMs: firstHandshakeMs,
      wireMs: wire && wire.ms ? wire.ms : null,
      aiaMs,
      keyExchangeMs: typeof kexMs === 'number' ? kexMs : null,
      totalMs: Date.now() - started,
    },
    tls: { version: trust.protocol, cipher: trust.cipher, alpn: trust.alpn, addresses: addrs.map((a) => a.address) },
    keyExchange,
    chain,
    verdict,
    cbom: buildCbom({ chain, checkedAt, domain }),
    notes,
    limits: [
      'One probe from one location. A CDN can serve a different chain elsewhere.',
      'The key-exchange test asks for X25519MLKEM768 alone; a node can answer differently from another region.',
      'This is not a legal or compliance opinion. Confirm the change in the Chrome Root Program notice before you act.',
    ],
  };
}

/* ------------------------------------------------------------ rebuilt chain check */

let ROOT_STORE = null;
function rootStoreFingerprints() {
  if (ROOT_STORE) return ROOT_STORE;
  ROOT_STORE = new Set();
  for (const pem of tls.rootCertificates || []) {
    try {
      ROOT_STORE.add(new crypto.X509Certificate(pem).fingerprint256);
    } catch (_) {
      /* ignore unreadable roots */
    }
  }
  return ROOT_STORE;
}

/** Do the certificates we assembled actually form a signed chain up to a root we know? */
function checkRebuiltChain(x509s) {
  if (x509s.length === 0) return { complete: false, signaturesOk: false, rootTrusted: false };
  let signaturesOk = true;
  for (let i = 0; i < x509s.length - 1; i++) {
    try {
      if (!x509s[i].checkIssued(x509s[i + 1]) || !x509s[i].verify(x509s[i + 1].publicKey)) {
        signaturesOk = false;
        break;
      }
    } catch (_) {
      signaturesOk = false;
      break;
    }
  }
  const root = x509s[x509s.length - 1];
  let selfSigned = false;
  try {
    selfSigned = root.subject === root.issuer && root.verify(root.publicKey);
  } catch (_) {
    selfSigned = false;
  }
  const rootTrusted = rootStoreFingerprints().has(root.fingerprint256);
  return { complete: selfSigned && signaturesOk, signaturesOk, rootTrusted, root: root.subject };
}

/* ------------------------------------------------------------------ input/rate */

function normalizeDomain(input) {
  if (typeof input !== 'string') throw new Error('domain required');
  let d = input.trim().toLowerCase();
  d = d.replace(/^https?:\/\//, '').replace(/\/.*$/, '').replace(/:\d+$/, '').replace(/\.$/, '');
  if (d.includes('@')) throw new Error('that looks like an email address, not a domain');
  if (/[^\x00-\x7f]/.test(d)) {
    try {
      d = new URL('http://' + d).hostname;
    } catch (_) {
      throw new Error('invalid domain');
    }
  }
  if (d.length === 0 || d.length > 253) throw new Error('invalid domain');
  if (net.isIP(d)) throw new Error('enter a domain name, not an IP address');
  if (!/^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$/.test(d)) {
    throw new Error('invalid domain');
  }
  return d;
}

/** Stop a probe that overruns the whole budget and answer with JSON, never a bare 504. */
function withDeadline(promise, ms) {
  let timer;
  const stop = new Promise((_, reject) => {
    timer = setTimeout(
      () => reject(new Error('the check took longer than ' + Math.round(ms / 1000) + ' seconds and was stopped. Try again, or try a domain that answers faster.')),
      ms
    );
  });
  return Promise.race([promise, stop]).finally(() => clearTimeout(timer));
}

// Per-instance counter: it survives for the life of this serverless instance and is
// reset when the instance is recycled. A shared counter would need a store this
// project does not have.
const hits = new Map();

function rateLimited(ip) {
  const now = Date.now();
  const list = (hits.get(ip) || []).filter((t) => now - t < RATE_WINDOW_MS);
  if (list.length >= RATE_MAX) {
    hits.set(ip, list);
    return true;
  }
  list.push(now);
  hits.set(ip, list);
  if (hits.size > 5000) {
    for (const [k, v] of hits) if (!v.some((t) => now - t < RATE_WINDOW_MS)) hits.delete(k);
  }
  return false;
}

module.exports = async function handler(req, res) {
  const origin = req.headers.origin;
  if (origin && ALLOWED_ORIGINS.includes(origin)) {
    res.setHeader('access-control-allow-origin', origin);
    res.setHeader('vary', 'origin');
  }
  res.setHeader('access-control-allow-methods', 'GET,POST,OPTIONS');
  res.setHeader('access-control-allow-headers', 'content-type');
  res.setHeader('cache-control', 'no-store');
  res.setHeader('x-content-type-options', 'nosniff');
  if (req.method === 'OPTIONS') {
    res.status(204).end();
    return;
  }

  const ip = String((req.headers['x-forwarded-for'] || '').split(',')[0] || req.socket && req.socket.remoteAddress || 'unknown').trim();
  if (rateLimited(ip)) {
    res.setHeader('retry-after', '60');
    res.status(429).json({ ok: false, error: 'too many checks from this address. Wait a minute and try again.' });
    return;
  }

  let domain = '';
  try {
    if (req.method === 'POST') {
      let body = req.body;
      if (typeof body === 'string') body = JSON.parse(body || '{}');
      if (body && body.domain) domain = body.domain;
    } else if (req.method === 'GET') {
      domain = (req.query && req.query.domain) || '';
    }
    if (!domain) {
      res.status(400).json({ ok: false, error: 'Pass a domain, for example ?domain=example.com' });
      return;
    }
    const result = await withDeadline(probe(domain), HARD_STOP_MS);
    res.status(200).json(result);
  } catch (err) {
    res.status(200).json({ ok: false, error: err && err.message ? err.message : 'the check failed', domain });
  }
};

module.exports.probe = probe;
module.exports.buildVerdict = buildVerdict;
module.exports.buildCbom = buildCbom;
module.exports.normalizeDomain = normalizeDomain;
module.exports.isPrivateAddress = isPrivateAddress;
module.exports.aiaIssuerUrls = aiaIssuerUrls;
module.exports.parseInfoAccess = parseInfoAccess;
