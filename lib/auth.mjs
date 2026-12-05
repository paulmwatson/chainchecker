import { createHash, timingSafeEqual } from 'node:crypto';

const digest = (value) => createHash('sha256').update(value).digest();

export function isAuthorised(req, password) {
  if (!password) return false;
  const [scheme, encoded] = (req.headers.get('authorization') || '').split(' ');
  if (scheme !== 'Basic' || !encoded) return false;
  const given = Buffer.from(encoded, 'base64').toString('utf8');
  const supplied = given.slice(given.indexOf(':') + 1);
  return timingSafeEqual(digest(supplied), digest(password));
}

export function challenge() {
  return new Response('Authentication required', {
    status: 401,
    headers: { 'www-authenticate': 'Basic realm="Checked sites", charset="UTF-8"', 'cache-control': 'no-store' },
  });
}
