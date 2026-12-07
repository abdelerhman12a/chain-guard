'use strict';
/**
 * Chain Guard probe API.
 * Reads the TLS certificate chain a server actually sends, follows the
 * CA Issuers (AIA) links up to the root, and reports whether any CA
 * certificate in the chain uses an ECDSA P-256 key - the keys Chrome
 * intends to stop trusting from 2027-03-15 (Chrome 164+).
 */
const tls = require('node:tls');
const crypto = require('node:crypto');
const dns = require('node:dns').promises;
const net = require('node:net');

const DEADLINE_ISO = '2027-03-15T00:00:00Z';
const CONNECT_TIMEOUT_MS = 8000;
const AIA_TIMEOUT_MS = 4000;
const MAX_AIA_HOPS = 3;
const MAX_CERTS = 8;

const CURVE_LABEL = {
  prime256v1: 'P-256',
  secp256r1: 'P-256',
  secp384r1: 'P-384',
  secp521r1: 'P-521',
  secp224r1: 'P-224',
};

const OID_LABEL = {
  '1.2.840.113549.1.1.1': 'RSA',
  '1.2.840.10045.2.1': 'EC',
  '1.3.101.112': 'Ed25519',
  '1.3.101.113': 'Ed448',
  '2.16.840.1.101.3.4.3.17': 'ML-DSA-65',
  '2.16.840.1.101.3.4.3.18': 'ML-DSA-87',
};

function normName(dn) {
  if (!dn) return '';
  return dn
    .split('\n')
    .map((s) => s.trim())
    .filter(Boolean)
    .join(', ');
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
    return { keyType: 'EC', curve, label: `ECDSA ${curve}` };
  }
  if (type === 'rsa' || type === 'rsa-pss') {
    const bits = det.modulusLength || null;
    return { keyType: 'RSA', bits, label: bits ? `RSA-${bits}` : 'RSA' };
  }
  if (type === 'ed25519' || type === 'ed448') {
    return { keyType: type.toUpperCase(), label: type === 'ed25519' ? 'Ed25519' : 'Ed448' };
  }
  return { keyType: String(type).toUpperCase(), label: OID_LABEL[type] || String(type) };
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
    curve: key.curve || null,
    bits: key.bits || null,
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

function aiaIssuerUrls(x509) {
  let legacy;
  try {
    legacy = x509.toLegacyObject();
  } catch (_) {
    return [];
  }
  const raw = legacy && legacy.infoAccess;
  if (!raw || typeof raw !== 'string') return [];
  const urls = [];
  for (const line of raw.split('\n')) {
    const m = line.match(/CA Issuers\s*-\s*URI:(\S+)/i);
    if (m) urls.push(m[1].trim());
  }
  return urls;
}

function httpGetBinary(url, redirectsLeft = 2) {
  return new Promise((resolve, reject) => {
    let parsed;
    try {
      parsed = new URL(url);
    } catch (_) {
      return reject(new Error('bad url'));
    }
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      return reject(new Error('unsupported protocol'));
    }
    const mod = parsed.protocol === 'https:' ? require('node:https') : require('node:http');
    const req = mod.get(
      parsed,
      { timeout: AIA_TIMEOUT_MS, headers: { 'user-agent': 'chain-guard/1.0', accept: 'application/pkix-cert,application/x-x509-ca-cert,*/*' } },
      (res) => {
        if (res.statusCode >= 300 && res.statusCode < 400 && res.headers.location && redirectsLeft > 0) {
          res.resume();
          const next = new URL(res.headers.location, parsed).toString();
          return resolve(httpGetBinary(next, redirectsLeft - 1));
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

function isPrivateAddress(ip) {
  if (net.isIPv4(ip)) {
    const p = ip.split('.').map(Number);
    if (p[0] === 10 || p[0] === 127 || p[0] === 0) return true;
    if (p[0] === 172 && p[1] >= 16 && p[1] <= 31) return true;
    if (p[0] === 192 && p[1] === 168) return true;
    if (p[0] === 169 && p[1] === 254) return true;
    if (p[0] === 100 && p[1] >= 64 && p[1] <= 127) return true;
    return false;
  }
  if (net.isIPv6(ip)) {
    const v = ip.toLowerCase();
    if (v === '::1' || v === '::') return true;
    if (v.startsWith('fe80') || v.startsWith('fc') || v.startsWith('fd')) return true;
    const mapped = v.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/);
    if (mapped) return isPrivateAddress(mapped[1]);
    return false;
  }
  return true;
}

function normalizeDomain(input) {
  if (typeof input !== 'string') throw new Error('domain required');
  let d = input.trim().toLowerCase();
  d = d.replace(/^https?:\/\//, '').replace(/\/.*$/, '').replace(/:\d+$/, '').replace(/\.$/, '');
  if (d.includes('@')) throw new Error('that looks like an email address, not a domain');
  if (d.length === 0 || d.length > 253) throw new Error('invalid domain');
  if (net.isIP(d)) throw new Error('enter a domain name, not an IP address');
  if (!/^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$/.test(d)) {
    throw new Error('invalid domain');
  }
  return d;
}

async function handshake(domain) {
  const addrs = await dns.lookup(domain, { all: true });
  if (!addrs.length) throw new Error('domain does not resolve');
  for (const a of addrs) {
    if (isPrivateAddress(a.address)) throw new Error('refusing to probe a private address');
  }
  return new Promise((resolve, reject) => {
    const started = Date.now();
    const socket = tls.connect(
      {
        host: domain,
        port: 443,
        servername: domain,
        rejectUnauthorized: false,
        ALPNProtocols: ['h2', 'http/1.1'],
        timeout: CONNECT_TIMEOUT_MS,
      },
      () => {
        const peer = socket.getPeerCertificate(true);
        const info = {
          protocol: socket.getProtocol(),
          cipher: socket.getCipher() ? socket.getCipher().name : null,
          alpn: socket.alpnProtocol || null,
          authorised: socket.authorized,
          authError: socket.authorizationError || null,
          ms: Date.now() - started,
          peer,
          addresses: addrs.map((a) => a.address),
        };
        socket.end();
        resolve(info);
      }
    );
    socket.on('timeout', () => {
      socket.destroy();
      reject(new Error('TLS connection timed out'));
    });
    socket.on('error', (err) => reject(new Error('TLS error: ' + err.message)));
  });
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

async function followAia(chain) {
  const extra = [];
  const notes = [];
  let top = chain[chain.length - 1];
  for (let hop = 0; hop < MAX_AIA_HOPS; hop++) {
    const info = certInfo(top, 'aia');
    if (info.selfSigned) break;
    const urls = aiaIssuerUrls(top);
    if (!urls.length) {
      notes.push(`No CA Issuers (AIA) link on "${info.cn}", so the chain stops there.`);
      break;
    }
    let fetched = null;
    for (const url of urls.slice(0, 2)) {
      try {
        const buf = await httpGetBinary(url);
        fetched = new crypto.X509Certificate(toDer(buf));
        break;
      } catch (_) {
        /* try the next URL */
      }
    }
    if (!fetched) {
      notes.push(`Could not fetch the parent certificate for "${info.cn}" from its AIA link.`);
      break;
    }
    const fp = fetched.fingerprint256;
    if (chain.concat(extra).some((c) => c.fingerprint256 === fp)) break;
    extra.push(fetched);
    top = fetched;
  }
  return { extra, notes };
}

function buildVerdict(entries) {
  const leaf = entries[0];
  const caEntries = entries.slice(1).filter((e) => e.isCA || !e.selfSigned);
  const p256 = caEntries.filter(isP256);
  const rootSeen = entries.length > 1 && entries[entries.length - 1].selfSigned;
  const rsa2048 = caEntries.filter((e) => e.keyType === 'RSA' && e.bits && e.bits <= 2048);
  const recommendations = [];

  let risk;
  let headline;
  if (p256.length > 0) {
    risk = 'breaks';
    headline = 'This chain breaks in Chrome on 15 March 2027';
    recommendations.push(
      'Ask your CA or hosting provider for a certificate chain whose CA certificates use RSA-3072+ or ECDSA P-384. Your leaf key can stay as it is.'
    );
    recommendations.push(
      'If the CA cannot re-issue on a compliant chain, move the domain to a CA that can (for example an ACME CA that offers RSA or P-384 chains).'
    );
  } else if (caEntries.length === 0) {
    risk = 'inconclusive';
    headline = 'Could not see any CA certificate in this chain';
    recommendations.push('The server sent no intermediates. Ask your host to send the full chain, then check again.');
  } else if (!rootSeen) {
    risk = 'inconclusive';
    headline = 'No P-256 CA found in the certificates we could see';
    recommendations.push('We could not reach the root certificate, so a P-256 root cannot be ruled out. Check the chain your CA publishes, or re-run later.');
  } else {
    risk = 'safe';
    headline = 'No P-256 CA key in this chain';
    recommendations.push('Nothing to do for the 15 March 2027 Chrome change. Re-check after your next certificate renewal.');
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
    affectedCAs: p256.map((e) => ({ cn: e.cn, subject: e.subject, keyLabel: e.keyLabel })),
    caCount: caEntries.length,
    rootSeen,
    recommendations,
  };
}

async function probe(rawDomain) {
  const domain = normalizeDomain(rawDomain);
  const hs = await handshake(domain);
  const serverChain = chainFromPeer(hs.peer);
  if (!serverChain.length) throw new Error('the server sent no certificate');
  const entries = serverChain.map((x, i) => certInfo(x, i === 0 ? 'leaf' : 'server'));
  const { extra, notes } = await followAia(serverChain);
  for (const x of extra) {
    const info = certInfo(x, 'aia');
    if (!entries.some((e) => e.fingerprint256 === info.fingerprint256)) entries.push(info);
  }
  const verdict = buildVerdict(entries);
  if (serverChain.length === 1) {
    notes.push('The server sent only its leaf certificate, without intermediates. Some older clients will fail to build the chain.');
  }
  if (hs.authorised === false && hs.authError && String(hs.authError).includes('self signed')) {
    notes.push('The certificate did not validate against the public trust store from this probe.');
  }
  return {
    ok: true,
    domain,
    checkedAt: new Date().toISOString(),
    handshakeMs: hs.ms,
    tls: { version: hs.protocol, cipher: hs.cipher, alpn: hs.alpn, addresses: hs.addresses },
    chain: entries.map((e) => ({
      role: e.source === 'leaf' ? 'leaf' : e.source === 'aia' ? 'CA (fetched from AIA link)' : 'CA (sent by server)',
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
    })),
    verdict,
    notes,
    limits: [
      'We probe from one location, one handshake. A CDN can serve a different chain elsewhere.',
      'Key exchange (for example X25519MLKEM768) is not tested by this check.',
      'This is not a legal or compliance opinion. Confirm the change in the Chrome Root Program notice before you act.',
    ],
  };
}

module.exports = async function handler(req, res) {
  res.setHeader('access-control-allow-origin', '*');
  res.setHeader('access-control-allow-methods', 'GET,POST,OPTIONS');
  res.setHeader('access-control-allow-headers', 'content-type');
  res.setHeader('cache-control', 'no-store');
  if (req.method === 'OPTIONS') {
    res.status(204).end();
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
    const result = await probe(domain);
    res.status(200).json(result);
  } catch (err) {
    res.status(200).json({ ok: false, error: err && err.message ? err.message : 'probe failed', domain });
  }
};

module.exports.probe = probe;
module.exports.normalizeDomain = normalizeDomain;
