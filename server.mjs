// Krypto Quant server: serves site/ and the website quantum scanner at /api/scan.
//   npm start            -> http://localhost:8787
//   PORT=3000 npm start
// Needs Node 24+ (OpenSSL 3.5 for the ML-KEM TLS groups).

import http from "node:http";
import tls from "node:tls";
import net from "node:net";
import dns from "node:dns/promises";
import fs from "node:fs/promises";
import path from "node:path";
import { X509Certificate } from "node:crypto";
import { fileURLToPath } from "node:url";

const PORT = Number(process.env.PORT) || 8787;
// Set TRUST_PROXY=1 when running behind a hosting proxy (Railway, Fly...) so rate limits
// see each visitor's IP instead of the proxy's, and HSTS is sent. Render is detected
// automatically: it sets RENDER=true in every service.
const ON_RENDER = process.env.RENDER === "true";
const TRUST_PROXY = process.env.TRUST_PROXY === "1" || ON_RENDER;
const SITE = path.join(path.dirname(fileURLToPath(import.meta.url)), "site");
const PQ_GROUPS = "X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024";
// Only standard TLS web ports, so the scanner can't be used as a port scanner.
const PORTS = new Set([443, 8443]);

// ---------- SSRF guard: never scan private or special addresses ----------
const blocked = new net.BlockList();
for (const [a, p] of [["0.0.0.0", 8], ["10.0.0.0", 8], ["100.64.0.0", 10], ["127.0.0.0", 8], ["169.254.0.0", 16],
  ["172.16.0.0", 12], ["192.0.0.0", 24], ["192.168.0.0", 16], ["198.18.0.0", 15], ["224.0.0.0", 4], ["240.0.0.0", 4]]) blocked.addSubnet(a, p, "ipv4");
// (No ::ffff:0:0/96 here: BlockList matches plain IPv4 against it. Mapped addresses are unwrapped below.)
for (const [a, p] of [["::", 128], ["::1", 128], ["fc00::", 7], ["fe80::", 10], ["ff00::", 8], ["64:ff9b::", 96], ["2001:db8::", 32]]) blocked.addSubnet(a, p, "ipv6");
function isBlocked(address, family) {
  const mapped = address.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/i);
  if (mapped) return blocked.check(mapped[1], "ipv4");
  return blocked.check(address, family === 6 ? "ipv6" : "ipv4");
}

function parseTarget(input) {
  let s = String(input || "").trim().toLowerCase();
  s = s.replace(/^[a-z]+:\/\//, "").split(/[/?#]/)[0];
  let port = 443;
  const m = s.match(/^(.*):(\d{1,5})$/);
  if (m) { s = m[1]; port = Number(m[2]); }
  if (!/^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/.test(s)) throw new Error("Enter a public domain name, like example.com.");
  if (!PORTS.has(port)) throw new Error("Krypto Quant only scans websites on port 443 or 8443.");
  return { host: s, port };
}

async function resolvePublic(host) {
  const addrs = await dns.lookup(host, { all: true }).catch(() => { throw new Error(`Couldn't find ${host}. Check the spelling.`); });
  const ok = addrs.filter((a) => !isBlocked(a.address, a.family));
  if (!ok.length || ok.length !== addrs.length) throw new Error("That name points to a private or reserved address, which Krypto Quant won't scan.");
  return ok.find((a) => a.family === 4) || ok[0];
}

function handshake(ip, host, port, opts) {
  return new Promise((resolve) => {
    const s = tls.connect({ host: ip.address, port, servername: host, rejectUnauthorized: false, timeout: 8000, ...opts }, () => {
      const cert = s.getPeerCertificate(true);
      resolve({
        ok: true, protocol: s.getProtocol(), group: s.getEphemeralKeyInfo()?.name || null,
        cipher: s.getCipher()?.name, authorized: s.authorized, authError: s.authorizationError || null,
        raw: cert?.raw || null,
      });
      s.end();
    });
    s.on("error", (e) => resolve({ ok: false, error: e.code || e.message }));
    s.on("timeout", () => { s.destroy(); resolve({ ok: false, error: "timeout" }); });
  });
}

function describeCert(raw) {
  if (!raw) return null;
  const c = new X509Certificate(raw);
  const k = c.publicKey;
  const d = k.asymmetricKeyDetails || {};
  const key = k.asymmetricKeyType === "rsa" ? `RSA ${d.modulusLength}`
    : k.asymmetricKeyType === "ec" ? `ECDSA ${d.namedCurve === "prime256v1" ? "P-256" : d.namedCurve === "secp384r1" ? "P-384" : d.namedCurve}`
    : k.asymmetricKeyType;
  const pq = /^ml-dsa|^slh-dsa/i.test(k.asymmetricKeyType || "");
  return {
    key, pq,
    signature: c.signatureAlgorithm,
    issuer: (c.issuer.match(/O=([^\n]+)/) || [])[1] || c.issuer.split("\n")[0],
    validTo: c.validToDate.toISOString().slice(0, 10),
  };
}

async function scan(input) {
  const { host, port } = parseTarget(input);
  const ip = await resolvePublic(host);
  const [pq, def] = await Promise.all([
    handshake(ip, host, port, { ecdhCurve: PQ_GROUPS, minVersion: "TLSv1.3" }),
    handshake(ip, host, port, {}),
  ]);
  if (!pq.ok && !def.ok) throw new Error(`Couldn't make a secure connection to ${host}:${port} (${def.error}).`);
  const base = def.ok ? def : pq;
  const cert = describeCert(base.raw || pq.raw);

  let grade, verdict;
  if (pq.ok) { grade = "A"; verdict = "Quantum-safe key exchange. Traffic recorded today stays protected even against a future quantum computer."; }
  else if (base.protocol === "TLSv1.3") { grade = "C"; verdict = "Modern TLS, but classical key exchange only. Anyone recording this traffic now could decrypt it if a large enough quantum computer is built."; }
  else { grade = "D"; verdict = `Only ${base.protocol || "old TLS"}: post-quantum key exchange is impossible until the server supports TLS 1.3.`; }

  const findings = [];
  findings.push(pq.ok
    ? { ok: true, text: `Negotiates ${pq.group}, a hybrid of classical and ML-KEM (FIPS 203) key exchange.` }
    : { ok: false, text: "Rejects every post-quantum hybrid key exchange group (X25519MLKEM768 and friends)." });
  findings.push(base.protocol === "TLSv1.3" ? { ok: true, text: "Uses TLS 1.3." } : { ok: false, text: `Uses ${base.protocol}; TLS 1.3 is required for post-quantum key exchange.` });
  if (cert) findings.push(cert.pq
    ? { ok: true, text: `Post-quantum certificate key (${cert.key}).` }
    : { ok: null, text: `Certificate key is ${cert.key}, which is classical. That's normal today: browsers don't support post-quantum certificates yet, and a forged certificate needs a quantum computer at the moment of the attack, not later.` });
  if (!base.authorized && base.authError) findings.push({ ok: false, text: `Certificate problem: ${base.authError}.` });

  return {
    host, port, ip: ip.address, grade, verdict,
    pq: pq.ok, protocol: base.protocol, group: pq.ok ? pq.group : base.group, cipher: base.cipher,
    cert, findings, scannedAt: new Date().toISOString(),
  };
}

// ---------- tiny rate limit + cache ----------
const hits = new Map();
const cache = new Map();
function allowed(ip) {
  const now = Date.now();
  const h = (hits.get(ip) || []).filter((t) => now - t < 60000);
  h.push(now); hits.set(ip, h);
  const all = (hits.get("*") || []).filter((t) => now - t < 60000);
  all.push(now); hits.set("*", all);
  return h.length <= 10 && all.length <= 120;
}
// Drop old rate-limit and cache entries so memory stays flat.
setInterval(() => {
  const now = Date.now();
  for (const [k, h] of hits) if (!h.some((t) => now - t < 60000)) hits.delete(k);
  for (const [k, c] of cache) if (now - c.t > 10 * 60000) cache.delete(k);
}, 60000).unref();
let inFlight = 0;
const MAX_IN_FLIGHT = 8;

// Which address a request is rate-limited by. Visitors can send their own X-Forwarded-For,
// and proxies add to it rather than replace it, so only the rightmost entry (added by our
// own proxy) is trustworthy. On Render, Cloudflare sits in front and sets True-Client-IP,
// replacing any value the visitor sent.
function clientIpInfo(req) {
  if (ON_RENDER) {
    const t = String(req.headers["true-client-ip"] || "").trim();
    if (t) return { ip: t, source: "true-client-ip" };
  }
  if (TRUST_PROXY) {
    const parts = String(req.headers["x-forwarded-for"] || "").split(",").map((s) => s.trim()).filter(Boolean);
    if (parts.length) return { ip: parts[parts.length - 1], source: "x-forwarded-for" };
  }
  return { ip: req.socket.remoteAddress, source: "socket" };
}
const clientIp = (req) => clientIpInfo(req).ip;

// ---------- static files ----------
const TYPES = { ".html": "text/html; charset=utf-8", ".js": "text/javascript; charset=utf-8", ".css": "text/css; charset=utf-8",
  ".png": "image/png", ".svg": "image/svg+xml", ".ico": "image/x-icon", ".json": "application/json", ".txt": "text/plain; charset=utf-8" };
// Scripts only from this site: no inline scripts, so injected markup can't run code.
// connect-src lists the public blockchain APIs the wallet check calls (kq.js liveHosts).
const LIVE_HOSTS = [
  "https://mempool.space", "https://solana-rpc.publicnode.com", "https://ethereum-rpc.publicnode.com",
  "https://base-rpc.publicnode.com", "https://arbitrum-one-rpc.publicnode.com", "https://optimism-rpc.publicnode.com",
  "https://bsc-rpc.publicnode.com",
];
const CSP = [
  "default-src 'self'", "script-src 'self'", "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com",
  "font-src https://fonts.gstatic.com", "img-src 'self' data:",
  "connect-src 'self' " + LIVE_HOSTS.join(" "),
  "frame-ancestors 'none'", "base-uri 'none'", "form-action 'none'", "object-src 'none'",
].join("; ");

const SECURITY = {
  "content-security-policy": CSP, "x-content-type-options": "nosniff", "referrer-policy": "no-referrer",
  "x-frame-options": "DENY", "cross-origin-opener-policy": "same-origin",
  "permissions-policy": "camera=(), microphone=(), geolocation=(), payment=(), usb=()",
  ...(TRUST_PROXY ? { "strict-transport-security": "max-age=31536000; includeSubDomains" } : {}),
};

async function handle(req, res) {
  const url = new URL(req.url, "http://x");
  const json = (code, body) => {
    res.writeHead(code, { "content-type": "application/json", "access-control-allow-origin": "*", "cache-control": "no-store" });
    res.end(JSON.stringify(body));
  };

  // ipSource says which header rate limits use for this request (never the address itself).
  if (url.pathname === "/healthz") return json(200, { ok: true, ipSource: clientIpInfo(req).source });

  if (url.pathname === "/api/scan") {
    if (!allowed(clientIp(req))) return json(429, { error: "Too many scans. Try again in a minute." });
    const target = url.searchParams.get("host") || "";
    const key = target.trim().toLowerCase();
    const c = cache.get(key);
    if (c && Date.now() - c.t < 10 * 60000) return json(200, c.r);
    if (inFlight >= MAX_IN_FLIGHT) return json(503, { error: "The scanner is busy. Try again in a few seconds." });
    inFlight++;
    try {
      const r = await scan(target);
      cache.set(key, { t: Date.now(), r });
      return json(200, r);
    } catch (e) {
      return json(400, { error: e.message });
    } finally { inFlight--; }
  }

  if (req.method !== "GET" && req.method !== "HEAD") { res.writeHead(405); return res.end(); }
  let rel = url.pathname === "/" ? "index.html" : decodeURIComponent(url.pathname).replace(/^\/+/, "");
  if (!path.extname(rel)) rel += ".html"; // clean URLs: /privacy serves privacy.html
  const file = path.resolve(SITE, rel);
  if (!file.startsWith(SITE + path.sep)) { res.writeHead(403); return res.end(); }
  try {
    const body = await fs.readFile(file);
    res.writeHead(200, { "content-type": TYPES[path.extname(file)] || "application/octet-stream", ...SECURITY });
    res.end(req.method === "HEAD" ? undefined : body);
  } catch {
    res.writeHead(404, { "content-type": "text/plain" }); res.end("Not found");
  }
}

const server = http.createServer((req, res) => {
  handle(req, res).catch(() => {
    if (!res.headersSent) res.writeHead(400, { "content-type": "text/plain" });
    res.end("Bad request");
  });
});

server.listen(PORT, () => console.log(`Krypto Quant running at http://localhost:${PORT}`));
