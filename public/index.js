if (new URLSearchParams(location.search).has('host')) document.documentElement.dataset.pending = '';

const $ = (id) => document.getElementById(id);
const form = $('form'), go = $('go'), result = $('result');

const DEADLINE = '2027-03-15';
const days = new Intl.NumberFormat('en-GB', { style: 'unit', unit: 'day', unitDisplay: 'long' });
const relative = new Intl.RelativeTimeFormat('en-GB', { numeric: 'always' });

const VERDICTS = {
  ok:    { tone: 'ok',   icon: '✓', title: (h) => `Not affected: ${h}`,                        text: () => 'No P-256 CA keys in the chain.' },
  watch: { tone: 'warn', icon: '!', title: (h) => `Probably fine, but worth a re-check: ${h}`, text: (leaf) => `P-256 CA key in chain; Chrome stops trusting these from 15 March 2027. Certificate expires ${leaf.validTo}, before then.` },
  act:   { tone: 'bad',  icon: '✕', title: (h) => `Affected: ${h}`,                            text: (leaf) => `P-256 CA key in chain, and the certificate is valid past 15 March 2027 (expires ${leaf.validTo}). Chrome intends to reject it then.` },
};

function fromTemplate(id, slots = {}) {
  const node = $(id).content.firstElementChild.cloneNode(true);
  fill(node, slots);
  return node;
}

function fill(node, slots) {
  for (const [name, value] of Object.entries(slots)) {
    node.querySelector(`[data-slot="${name}"]`).textContent = value;
  }
}

function stateOf(r) {
  if (r.verdict === 'ok') return 'ok';
  return r.chain[0].validTo < DEADLINE ? 'watch' : 'act';
}

function certRow(c, state) {
  const isLeaf = c.role === 'leaf';
  const bad = !isLeaf && c.p256;
  const row = fromTemplate('t-cert', {
    role: isLeaf ? 'Site' : 'CA',
    name: c.subject,
    key: c.key,
    issuer: c.issuer + (c.selfSigned ? ' (self-signed root)' : ''),
    expires: c.validTo,
  });
  row.classList.toggle('end', isLeaf || c.selfSigned);
  row.classList.toggle('flagged', bad);
  row.querySelector('[data-slot="key"]').classList.toggle('bad', bad);
  row.querySelector('[data-slot="flag"]').hidden = !bad;
  row.querySelectorAll('[data-leaf]').forEach((f) => { f.hidden = !isLeaf; });

  if (isLeaf) {
    fill(row, { from: c.validFrom, lifetime: days.format(c.lifetimeDays) });
    if (state !== 'ok') {
      row.querySelector('[data-slot="expires"]').classList.add(c.validTo < DEADLINE ? 't-ok' : 't-bad');
      row.querySelector('[data-slot="lifetime"]').classList.add(c.lifetimeDays <= 90 ? 't-ok' : 't-warn');
    }
  }
  return row;
}

function freshness(r) {
  const seconds = Math.max(0, Math.round((Date.now() - Date.parse(r.checkedAt)) / 1000));
  const when = seconds < 60
    ? 'just now'
    : seconds < 3600
      ? relative.format(-Math.round(seconds / 60), 'minute')
      : relative.format(-Math.round(seconds / 3600), 'hour');
  const text = r.cached && when !== 'just now' ? `Checked ${when}.` : `Checked ${when} (live) · ${r.protocol}`;
  const node = fromTemplate('t-freshness', { text });
  node.querySelector('button').addEventListener('click', () => check(r.host, true));
  return node;
}

function render(r) {
  if (r.verdict === 'error') {
    result.replaceChildren(fromTemplate('t-error', { text: r.error || 'Something went wrong.' }));
    return;
  }
  const state = stateOf(r);
  const v = VERDICTS[state];
  const banner = fromTemplate('t-verdict', { icon: v.icon, title: v.title(r.host), text: v.text(r.chain[0]) });
  banner.classList.add(v.tone);

  const card = fromTemplate('t-chain');
  card.querySelector('ol').append(...r.chain.map((c) => certRow(c, state)));

  result.replaceChildren(banner, card, freshness(r));
}

async function check(host, fresh = false) {
  go.disabled = true;
  go.textContent = 'Checking…';
  result.replaceChildren(fromTemplate('t-loading'));
  try {
    const url = new URL('/api/check', location.origin);
    url.searchParams.set('host', host);
    if (fresh) url.searchParams.set('fresh', '1');
    const res = await fetch(url, { signal: AbortSignal.timeout(30_000) });
    const data = await res.json().catch(() => ({
      verdict: 'error',
      error: res.status === 429 ? 'Too many checks, try again in a minute.' : 'The checker returned an unexpected response.',
    }));
    render(data);
    if (data.host) {
      const here = new URL(location.href);
      here.searchParams.set('host', data.host);
      history.replaceState(null, '', here);
    }
  } catch {
    render({ verdict: 'error', error: 'Could not reach the checker. Try again.' });
  } finally {
    delete document.documentElement.dataset.pending;
    go.disabled = false;
    go.textContent = 'Check';
  }
}

form.addEventListener('submit', (e) => {
  e.preventDefault();
  const host = new FormData(form).get('host').trim();
  if (host) check(host);
});

const initial = new URLSearchParams(location.search).get('host');
if (initial) {
  form.elements.host.value = initial;
  check(initial);
} else {
  form.elements.host.focus();
}
