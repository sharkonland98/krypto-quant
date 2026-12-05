# Krypto Quant

![Krypto Quant: post-quantum defense tools](site/og.png)

**Use it: https://krypto-quant.onrender.com** · free, open source (MIT), nothing to install, no account.

A large enough quantum computer could break the public-key cryptography that protects today's
internet traffic and crypto wallets, and encrypted data recorded now could be decrypted then.
Krypto Quant is a set of free tools to see your exposure and start protecting against it:

- **Vault**: encrypt, decrypt, sign and verify text messages in your browser. X-Wing hybrid key
  exchange (ML-KEM-768 + X25519, FIPS 203) with AES-256-GCM, and ML-DSA-65 signatures (FIPS 204).
  Keys never leave your browser, and it keeps working offline once the page has loaded.
- **Wallet check**: is a Bitcoin, Ethereum/EVM or Solana address's public key already visible to a
  future quantum attacker? It analyses the address type offline. An optional live lookup reads
  public chain data: Bitcoin spends, and sent transactions on Ethereum, Base, Arbitrum, Optimism
  and BNB Chain.
- **Site scan**: does a website accept post-quantum hybrid TLS key exchange (X25519MLKEM768)?
  Graded A / C / D.
- **Mosca's rule calculator**: how long are your secrets exposed?

## Security status

**Experimental, and not yet independently audited.** Until it has been, don't make the vault the
only thing protecting a secret whose exposure would seriously harm you. What's in place:

- **Standard algorithms only**, from the widely used open-source
  [noble](https://github.com/paulmillr/noble-post-quantum) libraries by Paul Miller. No home-made
  cryptography.
- **A complete byte-level spec** of the vault's format, with its known limits:
  [/spec](https://krypto-quant.onrender.com/spec). A test rebuilds and decrypts every object from
  the spec alone, so the code and the spec can't drift apart.
- **Tests** for round trips, tamper detection, wrong keys, secret-key typos, and wallet address
  parsing against BIP test vectors.
- **A hardened site**: a strict Content Security Policy that blocks inline scripts. The scanner
  refuses private and reserved addresses (SSRF guard), only scans ports 443 and 8443, and is
  rate-limited per visitor.
- **No tracking**: no cookies, no analytics, no accounts.
  [Privacy policy](https://krypto-quant.onrender.com/privacy).

**Reviews are welcome.** The core is one file, [`src/kq.js`](src/kq.js), about 300 lines.

**Found a vulnerability?** Please report it privately to **DevEmail1022@proton.me** (also in
[security.txt](https://krypto-quant.onrender.com/.well-known/security.txt)) rather than in a
public issue, so it can be fixed first.

## Run it locally

Needs Node 24 or newer (for OpenSSL 3.5's ML-KEM TLS groups).

```powershell
npm install
npm run build   # bundles src/kq.js into site/kq.js
npm test        # crypto round trips, spec conformance, tamper detection, wallet parsing
npm start       # http://localhost:8787
```

## Layout

| Path | What it is |
|------|------------|
| `src/kq.js` | Crypto and wallet-analysis library (bundled to `site/kq.js`) |
| `site/index.html`, `site/app.js` | The website and its page logic (no inline scripts, so the CSP can forbid them) |
| `site/spec.html` | Vault byte-format spec, served at `/spec` |
| `site/privacy.html` | Privacy policy, served at `/privacy` |
| `server.mjs` | Static server and the `/api/scan` scanner, with SSRF guard, rate limit and cache |
| `test/` | Node tests |
| `tools/licenses.mjs` | Writes `site/third-party-licenses.txt` during the build |

## Deploying

The vault, wallet check and calculator are static, so `site/` works on any static host. The
**site scanner needs `server.mjs` running** on a Node 24+ host.

**Render (how the live site runs):** a Node web service on the `main` branch, redeploying on every
push. Build command `npm ci && npm run build && npm test`, start command `npm start`; Node 24 comes
from `.node-version`. The server detects Render by itself (`RENDER=true`) and rate-limits by
Cloudflare's `True-Client-IP` header, which visitors can't forge. `/healthz` reports which source
it used. `render.yaml` holds the same settings for a Blueprint deploy.

Other hosts (Railway, Fly.io, a VPS) work the same way: run `npm ci && npm run build`, then
`npm start` with `PORT` set. Add `TRUST_PROXY=1` if the server sits behind exactly one proxy
that appends to `X-Forwarded-For` (the rightmost entry is used).

Scanner limits: 10 scans per visitor per minute and 120 in total, at most 8 at once, and results
cached for 10 minutes.

The live wallet lookup calls public APIs from the visitor's browser: mempool.space for Bitcoin,
PublicNode for the EVM chains and Solana. For heavy traffic, use your own RPC endpoints: update
`liveCheck()` and `EVM_CHAINS` in `src/kq.js`, and `LIVE_HOSTS` in `server.mjs` (a test checks the
two lists match).

## License

[MIT](LICENSE). The bundled cryptography libraries (noble-post-quantum, noble-curves,
noble-hashes and scure-base by Paul Miller) are MIT-licensed too. `npm run build` collects their
licenses into `site/third-party-licenses.txt`, served at
[/third-party-licenses.txt](https://krypto-quant.onrender.com/third-party-licenses.txt).
