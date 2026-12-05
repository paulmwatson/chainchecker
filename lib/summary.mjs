import { getStore } from '@netlify/blobs';

export const CACHE_STORE = 'cert-chain-cache';
const INDEX_STORE = 'cert-chain-index';
const INDEX_KEY = 'entries';

export function summarise(result) {
  const leaf = (result.chain || [])[0] || {};
  return { host: result.host, verdict: result.verdict, checkedAt: result.checkedAt, expires: leaf.validTo, key: leaf.key };
}

export async function recordInIndex(result) {
  const store = getStore(INDEX_STORE);
  const entries = (await store.get(INDEX_KEY, { type: 'json' })) || {};
  entries[result.host] = summarise(result);
  await store.setJSON(INDEX_KEY, entries);
}

export async function readIndex() {
  const store = getStore(INDEX_STORE);
  const saved = await store.get(INDEX_KEY, { type: 'json' });
  if (saved) return saved;

  const cache = getStore(CACHE_STORE);
  const { blobs } = await cache.list();
  const rebuilt = {};
  await Promise.all(
    blobs.map(async ({ key }) => {
      const result = await cache.get(key, { type: 'json' }).catch(() => null);
      if (result && result.host) rebuilt[key] = summarise(result);
    }),
  );
  if (Object.keys(rebuilt).length) await store.setJSON(INDEX_KEY, rebuilt);
  return rebuilt;
}
