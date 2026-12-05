import { getStore } from '@netlify/blobs';
import { isAuthorised, challenge } from '../../lib/auth.mjs';
import { CACHE_STORE, readIndex } from '../../lib/summary.mjs';

const headers = { 'cache-control': 'no-store, private', 'x-robots-tag': 'noindex' };

export default async (req) => {
  if (!isAuthorised(req, process.env.CHECKED_PASSWORD)) {
    return process.env.CHECKED_PASSWORD ? challenge() : new Response('Not found', { status: 404 });
  }

  const host = new URL(req.url).searchParams.get('host');
  if (host) {
    const blob = await getStore(CACHE_STORE).get(host, { type: 'json' });
    return Response.json(blob || { error: 'Not found' }, { status: blob ? 200 : 404, headers });
  }

  const index = await readIndex();
  const entries = Object.values(index).sort((a, b) => String(b.checkedAt).localeCompare(String(a.checkedAt)));
  return Response.json({ entries }, { headers });
};

export const config = {
  path: '/checked/data',
  rateLimit: { windowLimit: 30, windowSize: 60, aggregateBy: ['ip', 'domain'] },
};
