import tls from 'node:tls';
import dns from 'node:dns/promises';
import net from 'node:net';
import { X509Certificate } from 'node:crypto';
import { domainToASCII } from 'node:url';

const DEADLINE = '2027-03-15';
const TIMEOUT_MS = 8000;

export function normaliseHost(input) {
  let s = String(input || '').trim().toLowerCase();
  s = s.replace(/^[a-z][a-z0-9+.-]*:\/\//, '');
  s = s.split(/[\/?#]/)[0];
  s = s.replace(/^.*@/, '');
  s = s.replace(/:\d+$/, '');
  s = s.replace(/\.$/, '');
  s = domainToASCII(s);
  if (!s || s.length > 253 || net.isIP(s)) return null;
  const label = '[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?';
  if (!new RegExp(`^(?:${label}\\.)+[a-z][a-z0-9-]{1,62}$`).test(s)) return null;
  if (/\.(local|localhost|internal|lan|home|corp|invalid)$/.test(s)) return null;
  return s;
}

export function isPrivateAddress(ip) {
  if (net.isIPv4(ip)) {
    const [a, b] = ip.split('.').map(Number);
    return (
      a === 0 || a === 10 || a === 127 || a >= 224 ||
      (a === 100 && b >= 64 && b <= 127) ||
      (a === 169 && b === 254) ||
      (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 168) ||
      (a === 192 && b === 0) ||
      (a === 198 && (b === 18 || b === 19))
    );
  }
  const g = ipv6Groups(ip);
  if (g.length !== 8 || g.some(Number.isNaN)) return true;
  const embedded = `${g[6] >> 8}.${g[6] & 255}.${g[7] >> 8}.${g[7] & 255}`;
  const zeros = (from, to) => g.slice(from, to).every((x) => x === 0);

  if (zeros(0, 6)) return true;
  if (zeros(0, 5) && g[5] === 0xffff) return isPrivateAddress(embedded);
  if (g[0] === 0x64 && g[1] === 0xff9b) return g[2] === 0 && zeros(2, 6) ? isPrivateAddress(embedded) : true;
  if (g[0] === 0x2002) return true;
  if (g[0] === 0x2001 && (g[1] === 0 || g[1] === 0xdb8)) return true;
  return (g[0] & 0xfe00) === 0xfc00 || (g[0] & 0xffc0) === 0xfe80 || (g[0] & 0xffc0) === 0xfec0 || (g[0] & 0xff00) === 0xff00;
}

function ipv6Groups(ip) {
  let v = ip.toLowerCase().split('%')[0];
  const dotted = /(\d+)\.(\d+)\.(\d+)\.(\d+)$/.exec(v);
  if (dotted) {
    const [a, b, c, d] = dotted.slice(1).map(Number);
    v = `${v.slice(0, dotted.index)}${((a << 8) | b).toString(16)}:${((c << 8) | d).toString(16)}`;
  }
  const [head, tail] = v.split('::');
  const h = head ? head.split(':') : [];
  const t = tail ? tail.split(':') : [];
  const fill = tail === undefined ? [] : Array(Math.max(0, 8 - h.length - t.length)).fill('0');
  return [...h, ...fill, ...t].map((x) => parseInt(x, 16));
}

function describeCert(raw, index) {
  const x = new X509Certificate(raw);
  const k = x.publicKey;
  const d = k.asymmetricKeyDetails || {};
  let type = k.asymmetricKeyType;
  let label;
  let p256 = false;
  if (type === 'ec') {
    const curve = d.namedCurve;
    if (curve === 'prime256v1' || curve === 'P-256') { label = 'EC P-256'; p256 = true; }
    else if (curve === 'secp384r1' || curve === 'P-384') label = 'EC P-384';
    else if (curve === 'secp521r1' || curve === 'P-521') label = 'EC P-521';
    else label = `EC ${curve}`;
  } else if (type === 'rsa') label = `RSA ${d.modulusLength}`;
  else if (type === 'rsa-pss') label = `RSA-PSS ${d.modulusLength}`;
  else label = String(type).toUpperCase();

  const cn = (dn) => (/CN=([^\n]+)/.exec(dn) || [])[1] || (/O=([^\n]+)/.exec(dn) || [])[1] || dn.replace(/\n/g, ', ');
  return {
    role: index === 0 ? 'leaf' : 'ca',
    subject: cn(x.subject),
    issuer: cn(x.issuer),
    selfSigned: x.subject === x.issuer,
    key: label,
    p256,
    validFrom: new Date(x.validFrom).toISOString().slice(0, 10),
    validTo: new Date(x.validTo).toISOString().slice(0, 10),
    lifetimeDays: Math.round((new Date(x.validTo) - new Date(x.validFrom)) / 86400000),
    fingerprint: x.fingerprint256,
  };
}

function walkChain(leaf) {
  const out = [];
  const seen = new Set();
  let c = leaf;
  while (c && c.raw && !seen.has(c.fingerprint256)) {
    seen.add(c.fingerprint256);
    out.push(describeCert(c.raw, out.length));
    const next = c.issuerCertificate;
    if (!next || next === c) break;
    c = next;
  }
  return out;
}

function handshake(host, ip) {
  return new Promise((resolve) => {
    let done = false;
    let socket;
    const finish = (r) => {
      if (done) return;
      done = true;
      try { socket && socket.destroy(); } catch {}
      resolve(r);
    };
    try {
      socket = tls.connect(
        { host: ip, port: 443, servername: host, rejectUnauthorized: false },
        () => {
          try {
            const chain = walkChain(socket.getPeerCertificate(true));
            finish({ ok: true, protocol: socket.getProtocol(), chain });
          } catch (e) {
            finish({ ok: false, error: 'Could not read the certificate chain' });
          }
        },
      );
      socket.setTimeout(TIMEOUT_MS, () => finish({ ok: false, error: 'Timed out connecting' }));
      socket.on('error', (e) => finish({ ok: false, error: e.code || e.message }));
    } catch (e) {
      finish({ ok: false, error: e.message });
    }
  });
}

export async function checkHost(rawInput) {
  const host = normaliseHost(rawInput);
  if (!host) return { verdict: 'error', error: 'Enter a public hostname such as example.com' };

  let addrs;
  try {
    addrs = await dns.lookup(host, { all: true });
  } catch {
    return { verdict: 'error', host, error: `Could not find ${host} in DNS` };
  }
  const pub = addrs.filter((a) => !isPrivateAddress(a.address));
  if (!pub.length) return { verdict: 'error', host, error: `${host} does not resolve to a public address` };
  const ip = (pub.find((a) => a.family === 4) || pub[0]).address;

  const main = await handshake(host, ip);
  if (!main.ok) return { verdict: 'error', host, error: `Could not complete a TLS connection to ${host} (${main.error})` };

  const caP256 = main.chain.filter((c) => c.role === 'ca' && c.p256);

  return {
    verdict: caP256.length ? 'affected' : 'ok',
    host,
    checkedAt: new Date().toISOString(),
    deadline: DEADLINE,
    chain: main.chain,
    protocol: main.protocol,
  };
}
