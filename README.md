# Krypto Quant

Post-quantum defense tools in one site:

- **Vault**: encrypt, decrypt, sign and verify in the browser. X-Wing hybrid key exchange
  (ML-KEM-768 + X25519, FIPS 203) with AES-256-GCM, and ML-DSA-65 signatures (FIPS 204).
  Keys never leave the browser.
- **Wallet check**: is a Bitcoin, Ethereum/EVM or Solana address's public key exposed to a
  future quantum attack? Offline analysis of the address type, plus an optional live on-chain lookup.
- **Site scan**: does a website accept post-quantum hybrid TLS key exchange (X25519MLKEM768)?
  Graded A / C / D.
- **Mosca's rule calculator**: how long are your secrets exposed?

## Run it

Needs Node 24 or newer (for OpenSSL 3.5's ML-KEM TLS groups).

```powershell
npm install
npm run build   # bundles src/kq.js into site/kq.js
npm test        # crypto round-trips, tamper detection, wallet address parsing
npm start       # http://localhost:8787
```

## Layout

| Path | What it is |
|------|------------|
| `src/kq.js` | Crypto and wallet-analysis library (bundled to `site/kq.js`) |
| `site/index.html`, `site/app.js` | The website and its page logic (no inline scripts, so the CSP can forbid them) |
| `site/spec.html` | Vault byte-format spec at `/spec`; a test rebuilds every object from it |
| `site/privacy.html` | Privacy policy at `/privacy` |
| `server.mjs` | Static server + `/api/scan` scanner, with SSRF guard, rate limit and cache |
| `test/` | Node tests |

## Deploying

The vault, wallet check and calculator are static: `site/` works on any static host.
The **site scanner needs `server.mjs` running** on a Node 24+ host.

**Render (live at https://krypto-quant.onrender.com):** a Node web service on the `main`
branch, auto-deploying on every push. Build command `npm ci && npm run build && npm test`,
start command `npm start`. Node 24 comes from `.node-version`. The server detects Render by
itself (`RENDER=true`) and rate-limits by Cloudflare's `True-Client-IP` header, which
visitors can't forge. `/healthz` reports which source it used. `render.yaml` holds the same
settings for a Blueprint deploy.

Other hosts (Railway, Fly.io, a VPS) work the same way: run `npm ci && npm run build`, then
`npm start` with `PORT` set, and `TRUST_PROXY=1` if it sits behind exactly one proxy that
appends to `X-Forwarded-For` (the rightmost entry is used).

Server protections: refuses private and reserved addresses (SSRF guard), only scans ports
443 and 8443, 10 scans per visitor per minute and 120 in total, at most 8 at once, and
caches results for 10 minutes.

The live wallet lookup calls public APIs from the visitor's browser: mempool.space (Bitcoin),
PublicNode (Ethereum and Solana). For real traffic, get your own RPC keys and update
`liveCheck()` in `src/kq.js` and the `connect-src` CSP in `server.mjs`.

## Before a public launch

- Get an independent security review of `src/kq.js` and `server.mjs`.
- Add a privacy policy: the scanner logs nothing, but your host may.
- The cryptography comes from the open-source noble libraries by Paul Miller.
