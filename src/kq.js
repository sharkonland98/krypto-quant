// Krypto Quant core: post-quantum vault + wallet quantum-exposure analysis.
// Built into site/kq.js (global `KQ`) by `npm run build`.
//
// Vault crypto
//   Key exchange: X-Wing = ML-KEM-768 (FIPS 203) + X25519 hybrid. Safe if EITHER holds.
//   Signatures:   ML-DSA-65 (FIPS 204).
//   Payload:      HKDF-SHA256 -> AES-256-GCM (WebCrypto), header + KEM ciphertext as AAD.
// Secret key = two 32-byte seeds (KEM, DSA) + version + checksum, so it stays short.

import { ml_kem768_x25519 as xwing } from "@noble/post-quantum/hybrid.js";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { ed25519 } from "@noble/curves/ed25519.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { keccak_256 } from "@noble/hashes/sha3.js";
import { hkdf } from "@noble/hashes/hkdf.js";
import { randomBytes, utf8ToBytes, bytesToHex, concatBytes } from "@noble/hashes/utils.js";
import { base58, base58check as mk58check, base64, base64urlnopad, bech32, bech32m } from "@scure/base";

const VER = 1;
const MAGIC = Uint8Array.of(0x4b, 0x51); // "KQ"
const T_PUB = 0x50, T_MSG = 0x4d, T_SIG = 0x53;
const KEM_SEED = 32, DSA_SEED = 32;
const L = {
  kemPK: xwing.lengths.publicKey,
  kemCT: xwing.lengths.cipherText,
  dsaPK: ml_dsa65.lengths.publicKey,
  dsaSig: ml_dsa65.lengths.signature,
};
const FP_LEN = 10;
const NONCE = 12;
const INFO = utf8ToBytes("KryptoQuant/v1/aes-256-gcm");
const subtle = globalThis.crypto.subtle;

const header = (type) => concatBytes(MAGIC, Uint8Array.of(VER, type));
const fail = (msg) => { throw new Error(msg); };

// ---------- armor ----------
function armor(label, bytes) {
  const b = base64.encode(bytes).match(/.{1,64}/g).join("\n");
  return `-----BEGIN KRYPTO QUANT ${label}-----\n${b}\n-----END KRYPTO QUANT ${label}-----`;
}
function dearmor(label, text, what) {
  const m = String(text || "").match(new RegExp(`-----BEGIN KRYPTO QUANT ${label}-----([\\s\\S]*?)-----END KRYPTO QUANT ${label}-----`));
  if (!m) fail(`That doesn't look like a Krypto Quant ${what}. Paste the whole block, including the BEGIN and END lines.`);
  let bytes;
  try { bytes = base64.decode(m[1].replace(/\s+/g, "")); } catch { fail(`The ${what} is damaged: some characters were changed or cut off.`); }
  return bytes;
}
function checkHeader(bytes, type, what) {
  if (bytes.length < 4 || bytes[0] !== MAGIC[0] || bytes[1] !== MAGIC[1] || bytes[3] !== type) fail(`That isn't a Krypto Quant ${what}.`);
  if (bytes[2] !== VER) fail(`This ${what} was made by a newer version of Krypto Quant.`);
}

function fingerprintOf(pubBytes) {
  return bytesToHex(sha256(pubBytes).slice(0, FP_LEN)).toUpperCase().match(/.{4}/g).join(" ");
}

// ---------- identities ----------
function identityFromSeeds(seeds) {
  const kem = xwing.keygen(seeds.slice(0, KEM_SEED));
  const dsa = ml_dsa65.keygen(seeds.slice(KEM_SEED, KEM_SEED + DSA_SEED));
  const pubBytes = concatBytes(header(T_PUB), kem.publicKey, dsa.publicKey);
  const body = concatBytes(Uint8Array.of(VER), seeds);
  const secret = "kq-secret-" + base64urlnopad.encode(concatBytes(body, sha256(body).slice(0, 4)));
  return {
    secret,
    publicKey: armor("PUBLIC KEY", pubBytes),
    fingerprint: fingerprintOf(pubBytes),
    _kemSK: kem.secretKey,
    _dsaSK: dsa.secretKey,
    _dsaPK: dsa.publicKey,
    _pubBytes: pubBytes,
  };
}

export function createIdentity() {
  return identityFromSeeds(randomBytes(KEM_SEED + DSA_SEED));
}

export function loadSecret(text) {
  const t = String(text || "").trim();
  if (!t.startsWith("kq-secret-")) fail("A Krypto Quant secret key starts with kq-secret-.");
  let raw;
  try { raw = base64urlnopad.decode(t.slice(10)); } catch { fail("That secret key is damaged: check you copied all of it."); }
  if (raw.length !== 1 + KEM_SEED + DSA_SEED + 4) fail("That secret key is the wrong length: check you copied all of it.");
  const body = raw.slice(0, -4);
  const chk = sha256(body).slice(0, 4);
  if (raw.slice(-4).some((b, i) => b !== chk[i])) fail("That secret key has a typo: its checksum doesn't match.");
  if (body[0] !== VER) fail("This secret key was made by a newer version of Krypto Quant.");
  return identityFromSeeds(body.slice(1));
}

export function parsePublicKey(text) {
  const bytes = dearmor("PUBLIC KEY", text, "public key");
  checkHeader(bytes, T_PUB, "public key");
  if (bytes.length !== 4 + L.kemPK + L.dsaPK) fail("That public key is the wrong length: check you copied all of it.");
  return {
    kemPK: bytes.slice(4, 4 + L.kemPK),
    dsaPK: bytes.slice(4 + L.kemPK),
    fingerprint: fingerprintOf(bytes),
  };
}

// ---------- encrypt / decrypt ----------
async function aesKey(sharedSecret, salt, usage) {
  const k = hkdf(sha256, sharedSecret, salt, INFO, 32);
  return subtle.importKey("raw", k, "AES-GCM", false, [usage]);
}

export async function encrypt(publicKeyText, message) {
  const { kemPK, fingerprint } = parsePublicKey(publicKeyText);
  const h = header(T_MSG);
  const { cipherText, sharedSecret } = xwing.encapsulate(kemPK);
  const nonce = randomBytes(NONCE);
  const key = await aesKey(sharedSecret, h, "encrypt");
  const ct = new Uint8Array(await subtle.encrypt(
    { name: "AES-GCM", iv: nonce, additionalData: concatBytes(h, cipherText) }, key, utf8ToBytes(message)));
  const out = concatBytes(h, cipherText, nonce, ct);
  return { armored: armor("MESSAGE", out), bytes: out.length, recipient: fingerprint };
}

export async function decrypt(identity, armored) {
  const bytes = dearmor("MESSAGE", armored, "encrypted message");
  checkHeader(bytes, T_MSG, "encrypted message");
  if (bytes.length < 4 + L.kemCT + NONCE + 16) fail("That encrypted message is cut short.");
  const h = bytes.slice(0, 4);
  const kemCT = bytes.slice(4, 4 + L.kemCT);
  const nonce = bytes.slice(4 + L.kemCT, 4 + L.kemCT + NONCE);
  const ct = bytes.slice(4 + L.kemCT + NONCE);
  const ss = xwing.decapsulate(kemCT, identity._kemSK);
  const key = await aesKey(ss, h, "decrypt");
  try {
    const pt = await subtle.decrypt({ name: "AES-GCM", iv: nonce, additionalData: concatBytes(h, kemCT) }, key, ct);
    return new TextDecoder().decode(pt);
  } catch {
    fail("Couldn't decrypt. Either this message was encrypted to a different key, or it was changed after encryption.");
  }
}

// ---------- sign / verify ----------
export function sign(identity, message) {
  const sig = ml_dsa65.sign(utf8ToBytes(message), identity._dsaSK);
  const fp = sha256(identity._pubBytes).slice(0, FP_LEN);
  return armor("SIGNATURE", concatBytes(header(T_SIG), fp, sig));
}

export function verify(publicKeyText, message, sigText) {
  const pub = parsePublicKey(publicKeyText);
  const bytes = dearmor("SIGNATURE", sigText, "signature");
  checkHeader(bytes, T_SIG, "signature");
  if (bytes.length !== 4 + FP_LEN + L.dsaSig) fail("That signature is the wrong length: check you copied all of it.");
  const signer = bytesToHex(bytes.slice(4, 4 + FP_LEN)).toUpperCase().match(/.{4}/g).join(" ");
  if (signer !== pub.fingerprint) {
    return { valid: false, signer, reason: `Signed by a different key (${signer}), not the public key you pasted (${pub.fingerprint}).` };
  }
  const valid = ml_dsa65.verify(bytes.slice(4 + FP_LEN), utf8ToBytes(message), pub.dsaPK);
  return { valid, signer, reason: valid ? "" : "The message doesn't match the signature: it was changed after signing, or this is the wrong message." };
}

// ---------- wallet quantum exposure ----------
const b58check = mk58check(sha256);
const SHOR = "A large enough quantum computer running Shor's algorithm could work out the private key from a visible public key, then move the funds.";
// Addresses whose public key is public through a route the address itself doesn't show.
const KNOWN_EXPOSED = {
  "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa": "This is the address of Bitcoin's first block. That block paid its reward straight to the public key (a pay-to-public-key output), so the key has been public since January 2009, and anything sent to this address is exposed.",
};
// EVM chains checked by the live lookup (same address on each). PublicNode endpoints.
const EVM_CHAINS = [["Ethereum", "ethereum-rpc"], ["Base", "base-rpc"], ["Arbitrum", "arbitrum-one-rpc"], ["Optimism", "optimism-rpc"], ["BNB Chain", "bsc-rpc"]];
export const liveHosts = [
  "https://mempool.space", "https://solana-rpc.publicnode.com",
  ...EVM_CHAINS.map(([, s]) => `https://${s}.publicnode.com`),
];

function ethChecksumOk(addr) {
  const hex = addr.slice(2);
  if (hex === hex.toLowerCase() || hex === hex.toUpperCase()) return true;
  const h = bytesToHex(keccak_256(utf8ToBytes(hex.toLowerCase())));
  for (let i = 0; i < 40; i++) {
    const c = hex[i];
    if (/[a-f]/i.test(c) && (parseInt(h[i], 16) >= 8) !== (c === c.toUpperCase())) return false;
  }
  return true;
}

function onEd25519Curve(bytes) {
  try { ed25519.Point.fromBytes(bytes); return true; } catch { return false; }
}

export function analyzeAddress(input) {
  const a = String(input || "").trim();
  if (!a) return { exposure: "invalid", label: "Paste an address", detail: "Paste a Bitcoin, Ethereum (or other EVM chain) or Solana address." };

  // Ethereum and EVM chains
  if (/^0x[0-9a-fA-F]{40}$/.test(a)) {
    if (!ethChecksumOk(a)) return { exposure: "invalid", chain: "Ethereum / EVM", label: "Checksum doesn't match", detail: "The mix of capital letters is wrong, which usually means a typo. Copy the address again." };
    return {
      chain: "Ethereum / EVM", type: "Account address", address: a, exposure: "depends", live: "eth",
      label: "Hidden until it signs anything",
      detail: "An EVM address is a hash of the public key. Its first signature reveals the public key for good: a transaction on any EVM chain (Ethereum, Base, Arbitrum and others share the same address), or a signed message such as a \"Sign in\" prompt or a token permit. " + SHOR,
      advice: ["If this address has sent transactions or signed messages anywhere, treat its key as exposed: keep long-term savings in a fresh address that only receives.", "Smart-contract wallets (like Safe) depend on their owner keys, which follow the same rule."],
    };
  }

  // Bitcoin bech32 / bech32m
  if (/^(bc1|tb1)[0-9a-z]+$/i.test(a)) {
    const lower = a.toLowerCase();
    const net = lower.startsWith("tb1") ? "Bitcoin testnet" : "Bitcoin";
    let dec, ver;
    for (const coder of [bech32, bech32m]) {
      try {
        const d = coder.decode(lower, 90);
        const v = d.words[0];
        if ((v === 0 && coder === bech32) || (v >= 1 && coder === bech32m)) { dec = d; ver = v; break; }
      } catch {}
    }
    if (!dec) return { exposure: "invalid", chain: net, label: "Not a valid address", detail: "The checksum fails, which usually means a typo." };
    const prog = bech32.fromWords(dec.words.slice(1));
    const base = { chain: net, address: lower, live: net === "Bitcoin" ? "btc" : null };
    if (ver === 1 && prog.length === 32) return {
      ...base, type: "Taproot (P2TR)", exposure: "exposed", label: "Public key visible now",
      detail: "Taproot addresses put a public key directly in the address, so it is visible to anyone before you ever spend. " + SHOR,
      advice: ["For long-term holdings, a SegWit (bc1q…) address that has never spent keeps the key behind a hash.", "Watch for Bitcoin's post-quantum upgrade proposals (such as BIP-360) and move funds when wallets support them."],
    };
    if (ver === 0 && prog.length === 20) return {
      ...base, type: "Native SegWit (P2WPKH)", exposure: "depends", label: "Hidden until you spend",
      detail: "Only a hash of the public key is visible. Spending from this address, or signing a message with it, reveals the key, and anything left behind is then exposed. " + SHOR,
      advice: ["Never reuse an address after spending from it: send change to a fresh address.", "This is the safest common Bitcoin address type today, as long as it has never spent."],
    };
    if (ver === 0 && prog.length === 32) return {
      ...base, type: "SegWit script (P2WSH)", exposure: "depends", label: "Hidden until you spend",
      detail: "The script (often a multisig) is hidden behind a hash until the first spend, which reveals the public keys inside it. " + SHOR,
      advice: ["Don't reuse the address after spending from it."],
    };
    return { ...base, type: `SegWit v${ver}`, exposure: "depends", label: "Unusual address type", detail: "This is a future or uncommon SegWit version, so its exposure isn't known." };
  }

  // Bitcoin legacy base58
  if (/^[13mn2][1-9A-HJ-NP-Za-km-z]{25,34}$/.test(a)) {
    try {
      const raw = b58check.decode(a);
      if (raw.length === 21 && [0x00, 0x05, 0x6f, 0xc4].includes(raw[0])) {
        const p2sh = raw[0] === 0x05 || raw[0] === 0xc4;
        const net = raw[0] === 0x00 || raw[0] === 0x05 ? "Bitcoin" : "Bitcoin testnet";
        const type = p2sh ? "Script hash (P2SH)" : "Legacy (P2PKH)";
        const base = { chain: net, address: a, live: net === "Bitcoin" ? "btc" : null, type };
        if (KNOWN_EXPOSED[a]) return { ...base, exposure: "exposed", label: "Public key visible now", detail: KNOWN_EXPOSED[a] + " " + SHOR, advice: ["Never send coins to this address: it's a famous landmark, not a safe place."] };
        return {
          ...base, exposure: "depends", label: "Hidden until you spend",
          detail: (p2sh ? "The script and its keys are" : "The public key is") + " hidden behind a hash until the first spend, or a signed message, reveals it. " + SHOR,
          advice: [
            "Don't reuse the address after spending from it.",
            "If it held coins before August 2017, spending them on a fork such as Bitcoin Cash also revealed the key.",
            p2sh ? "Multisig helps against theft today but not against a quantum attacker who sees all the keys." : "Coins mined in 2009–2011 were often paid straight to a public key (P2PK), which is exposed whatever the address shows.",
          ],
        };
      }
    } catch {}
  }

  // Solana
  if (/^[1-9A-HJ-NP-Za-km-z]{32,44}$/.test(a)) {
    let raw;
    try { raw = base58.decode(a); } catch {}
    if (raw && raw.length === 32) {
      if (!onEd25519Curve(raw)) return {
        chain: "Solana", type: "Program-derived address", address: a, exposure: "safe", live: "sol",
        label: "No private key to steal",
        detail: "This address is off the Ed25519 curve, so no private key exists for it: only its program can move funds. Its risk is whatever keys control that program.",
        advice: ["Check who holds the program's upgrade authority: that key is a normal Ed25519 key."],
      };
      return {
        chain: "Solana", type: "Wallet (Ed25519 public key)", address: a, exposure: "exposed", live: "sol",
        label: "Public key visible now",
        detail: "On Solana the address is the public key itself, so every Solana wallet's key is visible from the day it's created. " + SHOR,
        advice: ["There's no hashed address type to hide behind on Solana today.", "Opt-in quantum-resistant vaults using hash-based signatures exist for Solana; consider one for large, long-term holdings, and follow Solana's post-quantum roadmap."],
      };
    }
  }

  return { exposure: "invalid", label: "Address not recognised", detail: "Krypto Quant checks Bitcoin, Ethereum and other EVM chains, and Solana. Check for typos or extra characters." };
}

// Live on-chain check. Only works where the page may call these public APIs
// (the hosted site), not inside a sandboxed preview.
export async function liveCheck(r) {
  const timeout = (ms) => AbortSignal.timeout(ms);
  if (r.live === "btc") {
    const j = await (await fetch(`https://mempool.space/api/address/${r.address}`, { signal: timeout(10000) })).json();
    const cs = j.chain_stats, ms = j.mempool_stats;
    const spent = cs.spent_txo_count + ms.spent_txo_count;
    const bal = (cs.funded_txo_sum - cs.spent_txo_sum + ms.funded_txo_sum - ms.spent_txo_sum) / 1e8;
    const txs = cs.tx_count + ms.tx_count;
    if (r.exposure === "exposed") return { exposed: true, facts: [`${txs} transactions`, `${bal} BTC at this address`] };
    if (spent > 0) return { exposed: true, facts: [`${txs} transactions`, `Has spent ${spent} times: public key revealed`, `${bal} BTC at this address`] };
    return { exposed: false, facts: [`${txs} transactions`, "No spends from this address on Bitcoin", `${bal} BTC at this address`,
      "Not visible here: a message signed with this address, or a spend on a fork such as Bitcoin Cash. Either one would also reveal the key."] };
  }
  if (r.live === "eth") {
    const rpc = async (sub, method, params) => {
      const res = await fetch(`https://${sub}.publicnode.com`, {
        method: "POST", headers: { "content-type": "application/json" }, signal: timeout(10000),
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
      });
      const j = await res.json();
      if (j.error) throw new Error(j.error.message);
      return j.result;
    };
    const [code, bal, ...nonces] = await Promise.allSettled([
      rpc("ethereum-rpc", "eth_getCode", [r.address, "latest"]), rpc("ethereum-rpc", "eth_getBalance", [r.address, "latest"]),
      ...EVM_CHAINS.map(([, sub]) => rpc(sub, "eth_getTransactionCount", [r.address, "latest"]))]);
    const ethBal = bal.status === "fulfilled" ? [`${(Number(BigInt(bal.value)) / 1e18).toFixed(4)} ETH on Ethereum mainnet`] : [];
    if (code.status === "fulfilled" && code.value && code.value !== "0x")
      return { exposed: null, facts: ["Smart-contract wallet: exposure depends on its owner keys", ...ethBal] };
    const sent = [], clean = [], failed = [];
    nonces.forEach((n, i) => {
      const name = EVM_CHAINS[i][0];
      if (n.status !== "fulfilled") failed.push(name);
      else if (parseInt(n.value, 16) > 0) sent.push(`${name} (${parseInt(n.value, 16)})`);
      else clean.push(name);
    });
    if (!sent.length && !clean.length) throw new Error("No EVM chain answered.");
    const facts = sent.length ? [`Sent transactions on ${sent.join(", ")}: public key revealed`] : [`No transactions sent on ${clean.join(", ")}`];
    if (failed.length) facts.push(`Couldn't check ${failed.join(", ")} just now`);
    facts.push(...ethBal);
    if (!sent.length) facts.push("Not visible here: signed messages (\"Sign in\" prompts, token permits) and other EVM chains. If this address has signed anything, treat its key as exposed.");
    return { exposed: sent.length > 0, facts };
  }
  if (r.live === "sol") {
    const res = await fetch("https://solana-rpc.publicnode.com", {
      method: "POST", headers: { "content-type": "application/json" }, signal: timeout(10000),
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "getBalance", params: [r.address] }),
    });
    const j = await res.json();
    if (j.error) throw new Error(j.error.message);
    return { exposed: r.exposure === "exposed", facts: [`${(j.result.value / 1e9).toFixed(4)} SOL at this address`] };
  }
  throw new Error("No live check for this network.");
}

export const sizes = { ...L, secretChars: identityFromSeeds(new Uint8Array(64)).secret.length };
