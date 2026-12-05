# Certificate Chain Check

Checks a website's TLS certificate chain for ECDSA P-256 CA keys, which Chrome plans to stop trusting from 15 March 2027 ([Chrome Security Team announcement](https://blog.google/security/keeping-https-connections-safe-in-chrome/)). Shows each certificate's key type, issuer and expiry.

Plain HTML, CSS and JavaScript with no framework, plus two Netlify Functions. Node 20 or later.

## Run locally

```sh
npm install
cp .env.example .env   # optional, see below
netlify dev
```

`netlify dev` loads `.env` automatically. Open the address it prints.

## Layout

| Path | Purpose |
| --- | --- |
| `public/` | The site: `index.html`, `index.js`, `style.css`, `favicon.svg`, `og.png` |
| `public/checked/` | Private page listing every checked site |
| `lib/probe.mjs` | Connects over TLS, reads the chain, flags P-256 CA keys. Includes the guard that refuses private addresses |
| `lib/auth.mjs` | Basic auth for `/checked/data` |
| `lib/summary.mjs` | Keeps a one-entry-per-site index so `/checked/` doesn't read every saved result |
| `netlify/functions/check.mjs` | `GET /api/check?host=example.com`. Reuses a saved result for an hour; `&fresh=1` forces a re-check (not sooner than 30 seconds after the last one). Rate limited |
| `netlify/functions/data.mjs` | `GET /checked/data` (list) and `?host=` (one saved result). Needs the password |
| `scripts/test.mjs` | `npm test` runs the hostname and address checks. `node scripts/test.mjs example.com` also checks a site live |

## Private page

`/checked/` lists every site anyone has checked, newest first, with links back to the tool and to the saved JSON.

Set `CHECKED_PASSWORD` to enable it. Any username works. If the variable is unset, the data endpoint returns 404.

- **Netlify:** `netlify env:set CHECKED_PASSWORD "<password>"`, and mark it as a secret in the dashboard.
- **Local:** put it in `.env` (git-ignored). `.env.example` shows the format.

The page itself is an empty shell. All the data sits behind the password.

## Storage

Results are cached in Netlify Blobs: store `cert-chain-cache` (one full result per hostname) and store `cert-chain-index` (a single summary object used by the list page). The index rebuilds itself from the cache if it is missing.

## Security notes

- The checker connects out to hostnames users supply. It resolves them first, refuses private, loopback, link-local and similar addresses (IPv4 and IPv6, including mapped and NAT64 forms), then connects to the resolved address only on port 443.
- Pages use no inline scripts or styles, and `netlify.toml` sets a strict `Content-Security-Policy` along with other headers.
- Certificate details are inserted as text, never as HTML.

## Deploy

```sh
netlify deploy --prod
```

The social preview tags in `public/index.html` assume the site lives at `https://chaincheck.paulmwatson.com`. Change them if it moves.

By Paul Watson, [paulmwatson.com](https://paulmwatson.com).
