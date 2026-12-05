const out = document.getElementById('out');
const LABEL = { ok: 'Not affected', affected: 'P-256 CA key' };
const timestamp = new Intl.DateTimeFormat('en-GB', { dateStyle: 'medium', timeStyle: 'short', timeZone: 'UTC' });

function item(e) {
  const li = document.getElementById('t-item').content.firstElementChild.cloneNode(true);
  const host = li.querySelector('[data-slot="host"]');
  host.textContent = e.host;
  host.href = '/?' + new URLSearchParams({ host: e.host });
  li.querySelector('.raw').href = '/checked/data?' + new URLSearchParams({ host: e.host });
  li.querySelector('[data-slot="summary"]').textContent =
    [LABEL[e.verdict] ?? e.verdict, e.key, e.expires && `expires ${e.expires}`].filter(Boolean).join(' · ');
  const when = li.querySelector('[data-slot="when"]');
  when.dateTime = e.checkedAt;
  when.textContent = `${timestamp.format(new Date(e.checkedAt))} UTC`;
  return li;
}

try {
  const res = await fetch('/checked/data', { signal: AbortSignal.timeout(30_000) });
  if (!res.ok) throw new Error(String(res.status));
  const { entries } = await res.json();
  if (entries.length) {
    const card = document.getElementById('t-list').content.firstElementChild.cloneNode(true);
    card.querySelector('ul').append(...entries.map(item));
    out.replaceChildren(card);
  } else {
    out.replaceChildren('Nothing checked yet.');
  }
} catch {
  out.replaceChildren('Could not load the list.');
}
