import { checkHost, normaliseHost, isPrivateAddress } from '../lib/probe.mjs';

const assert = (cond, msg) => { if (!cond) { console.error('FAIL', msg); process.exitCode = 1; } else console.log('ok  ', msg); };

assert(normaliseHost('https://Example.com/a/b?x=1') === 'example.com', 'strips scheme/path');
assert(normaliseHost('example.com:8443') === 'example.com', 'ignores port');
assert(normaliseHost('127.0.0.1') === null, 'rejects raw IPv4');
assert(normaliseHost('[::1]') === null, 'rejects IPv6 literal');
assert(normaliseHost('localhost') === null, 'rejects localhost');
assert(normaliseHost('foo.internal') === null, 'rejects .internal');
assert(normaliseHost('') === null, 'rejects empty');
for (const ip of ['10.1.2.3', '127.0.0.1', '169.254.169.254', '172.16.0.1', '192.168.1.1', '100.64.0.1', '::1', 'fd00::1', '::ffff:10.0.0.1'])
  assert(isPrivateAddress(ip), `private: ${ip}`);
for (const ip of ['8.8.8.8', '1.1.1.1', '2606:4700:4700::1111'])
  assert(!isPrivateAddress(ip), `public: ${ip}`);

const hosts = process.argv.slice(2);
for (const h of hosts) {
  const r = await checkHost(h);
  console.log(`\n=== ${h}  ->  ${r.verdict}${r.error ? ' (' + r.error + ')' : ''}`);
  for (const c of r.chain || []) console.log(`  ${c.role.padEnd(4)} ${c.key.padEnd(10)} ${c.subject}  <- ${c.issuer}  exp ${c.validTo}${c.role === 'ca' && c.p256 ? '  [P-256 CA]' : ''}`);
}
