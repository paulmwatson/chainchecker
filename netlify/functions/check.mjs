import { getStore } from '@netlify/blobs';
import { checkHost, normaliseHost } from '../../lib/probe.mjs';
import { CACHE_STORE, recordInIndex } from '../../lib/summary.mjs';

const TTL_MS = 60 * 60 * 1000;
const MIN_RECHECK_MS = 30 * 1000;

const json = (body, status = 200) =>
  Response.json(body, { status, headers: { 'cache-control': 'no-store' } });

export default async (req) => {
  const params = new URL(req.url).searchParams;
  const fresh = params.get('fresh') === '1';
  const host = normaliseHost(params.get('host'));
  if (!host) return json({ verdict: 'error', error: 'Enter a public hostname such as example.com' }, 400);

  let store = null;
  try { store = getStore(CACHE_STORE); } catch {}

  if (store) {
    try {
      const hit = await store.get(host, { type: 'json' });
      if (hit && hit.checkedAt) {
        const age = Date.now() - Date.parse(hit.checkedAt);
        if (age < MIN_RECHECK_MS || (!fresh && age < TTL_MS)) return json({ ...hit, cached: true });
      }
    } catch {}
  }

  const result = await checkHost(host);
  if (store && result.verdict !== 'error') {
    try {
      await store.setJSON(host, result);
      await recordInIndex(result);
    } catch {}
  }
  return json({ ...result, cached: false }, result.verdict === 'error' ? 400 : 200);
};

export const config = {
  path: '/api/check',
  rateLimit: { windowLimit: 30, windowSize: 60, aggregateBy: ['ip', 'domain'] },
};
