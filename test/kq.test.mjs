// Run with: npm test
import { test } from "node:test";
import assert from "node:assert/strict";
import { ed25519 } from "@noble/curves/ed25519.js";
import { base58 } from "@scure/base";
import * as KQ from "../src/kq.js";

test("encrypt -> decrypt round trip, and wrong key fails", async () => {
  const alice = KQ.createIdentity();
  const bob = KQ.createIdentity();
  const msg = "Harvest now, decrypt later? Not this one. 🔐";
  const { armored, recipient } = await KQ.encrypt(bob.publicKey, msg);
  assert.equal(recipient, bob.fingerprint);
  assert.equal(await KQ.decrypt(bob, armored), msg);
  await assert.rejects(KQ.decrypt(alice, armored), /Couldn't decrypt/);
});

test("tampered ciphertext is rejected", async () => {
  const bob = KQ.createIdentity();
  const { armored } = await KQ.encrypt(bob.publicKey, "hello");
  const lines = armored.split("\n");
  const i = lines.length - 2;
  const c = lines[i][5];
  lines[i] = lines[i].slice(0, 5) + (c === "A" ? "B" : "A") + lines[i].slice(6);
  await assert.rejects(KQ.decrypt(bob, lines.join("\n")));
});

test("secret key reloads to the same identity, typo is caught", () => {
  const id = KQ.createIdentity();
  const again = KQ.loadSecret(id.secret);
  assert.equal(again.publicKey, id.publicKey);
  assert.equal(again.fingerprint, id.fingerprint);
  const s = id.secret;
  const bad = s.slice(0, 20) + (s[20] === "a" ? "b" : "a") + s.slice(21);
  assert.throws(() => KQ.loadSecret(bad), /typo|damaged/);
});

test("sign -> verify, tamper and wrong key detected", () => {
  const alice = KQ.createIdentity();
  const eve = KQ.createIdentity();
  const sig = KQ.sign(alice, "I approve payment #42");
  assert.equal(KQ.verify(alice.publicKey, "I approve payment #42", sig).valid, true);
  assert.equal(KQ.verify(alice.publicKey, "I approve payment #43", sig).valid, false);
  const wrong = KQ.verify(eve.publicKey, "I approve payment #42", sig);
  assert.equal(wrong.valid, false);
  assert.match(wrong.reason, /different key/);
});

test("wallet analysis", () => {
  const cases = [
    ["1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2", "Bitcoin", "depends", /P2PKH/],
    // Genesis address: key public since 2009 through a pay-to-public-key output.
    ["1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa", "Bitcoin", "exposed", /P2PKH/],
    ["3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy", "Bitcoin", "depends", /P2SH/],
    ["bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4", "Bitcoin", "depends", /P2WPKH/],
    ["bc1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3qccfmv3", "Bitcoin", "depends", /P2WSH/],
    ["bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0", "Bitcoin", "exposed", /P2TR/],
    ["0xde0B295669a9FD93d5F28D9Ec85E40f4cb697BAe", "Ethereum / EVM", "depends", /Account/],
  ];
  for (const [addr, chain, exposure, type] of cases) {
    const r = KQ.analyzeAddress(addr);
    assert.equal(r.chain, chain, addr);
    assert.equal(r.exposure, exposure, addr);
    assert.match(r.type, type, addr);
  }
  assert.equal(KQ.analyzeAddress("0xde0b295669a9FD93d5F28D9Ec85E40f4cb697BAe").exposure, "invalid");
  assert.equal(KQ.analyzeAddress("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t5").exposure, "invalid");
  assert.equal(KQ.analyzeAddress("hello").exposure, "invalid");

  const sol = base58.encode(ed25519.getPublicKey(ed25519.utils.randomSecretKey()));
  const r = KQ.analyzeAddress(sol);
  assert.equal(r.chain, "Solana");
  assert.equal(r.exposure, "exposed");

  // find an off-curve 32-byte value: a program-derived address
  let off;
  for (let i = 1; i < 200 && !off; i++) {
    const b = new Uint8Array(32).fill(i); b[31] = 0x7f & (i * 7);
    try { ed25519.Point.fromBytes(b); } catch { off = b; }
  }
  assert.equal(KQ.analyzeAddress(base58.encode(off)).exposure, "safe");
});

test("server CSP allows every live-lookup host and forbids inline scripts", async () => {
  const { readFile } = await import("node:fs/promises");
  const server = await readFile(new URL("../server.mjs", import.meta.url), "utf8");
  for (const h of KQ.liveHosts) assert.ok(server.includes(`"${h}"`), `CSP is missing ${h}`);
  assert.ok(server.includes(`"script-src 'self'"`));
  const html = await readFile(new URL("../site/index.html", import.meta.url), "utf8");
  assert.equal((html.match(/<script>/g) || []).length, 0, "index.html has an inline script");
});

// Rebuilds every object from the published spec (site/spec.html) alone, so the spec can't drift.
test("vault bytes match the published spec", async () => {
  const { ml_kem768_x25519: xwing } = await import("@noble/post-quantum/hybrid.js");
  const { ml_dsa65 } = await import("@noble/post-quantum/ml-dsa.js");
  const { sha256 } = await import("@noble/hashes/sha2.js");
  const { hkdf } = await import("@noble/hashes/hkdf.js");
  const { base64, base64urlnopad } = await import("@scure/base");
  const enc = (s) => new TextEncoder().encode(s);
  const unarmor = (label, text) => {
    const lines = text.trim().split("\n");
    assert.equal(lines[0], `-----BEGIN KRYPTO QUANT ${label}-----`);
    assert.equal(lines.at(-1), `-----END KRYPTO QUANT ${label}-----`);
    for (const l of lines.slice(1, -2)) assert.equal(l.length, 64);
    return base64.decode(lines.slice(1, -1).join(""));
  };
  const id = KQ.createIdentity();

  // Secret key: "kq-secret-" || base64url(01 || kem_seed || dsa_seed || sha256(...)[0:4])
  assert.equal(id.secret.length, 102);
  const raw = base64urlnopad.decode(id.secret.slice(10));
  assert.equal(raw[0], 1);
  assert.deepEqual(raw.slice(65), sha256(raw.slice(0, 65)).slice(0, 4));
  const kem = xwing.keygen(raw.slice(1, 33)), dsa = ml_dsa65.keygen(raw.slice(33, 65));

  // Public key: header(50) || X-Wing pk (1216) || ML-DSA-65 pk (1952) = 3172; fingerprint = sha256[0:10]
  const pk = unarmor("PUBLIC KEY", id.publicKey);
  assert.equal(pk.length, 3172);
  assert.deepEqual([...pk.slice(0, 4)], [0x4b, 0x51, 1, 0x50]);
  assert.deepEqual(pk.slice(4, 1220), kem.publicKey);
  assert.deepEqual(pk.slice(1220), dsa.publicKey);
  assert.equal(id.fingerprint, Buffer.from(sha256(pk).slice(0, 10)).toString("hex").toUpperCase().match(/.{4}/g).join(" "));

  // Message: header(4D) || kem_ct (1120) || nonce (12) || AES-GCM(ct || tag); decrypt independently
  const msg = "spec check ✓";
  const m = unarmor("MESSAGE", (await KQ.encrypt(id.publicKey, msg)).armored);
  assert.equal(m.length, 1152 + enc(msg).length);
  assert.deepEqual([...m.slice(0, 4)], [0x4b, 0x51, 1, 0x4d]);
  const h = m.slice(0, 4), ct = m.slice(4, 1124), nonce = m.slice(1124, 1136);
  const key = hkdf(sha256, xwing.decapsulate(ct, kem.secretKey), h, enc("KryptoQuant/v1/aes-256-gcm"), 32);
  const k = await crypto.subtle.importKey("raw", key, "AES-GCM", false, ["decrypt"]);
  const pt = await crypto.subtle.decrypt({ name: "AES-GCM", iv: nonce, additionalData: m.slice(0, 1124) }, k, m.slice(1136));
  assert.equal(new TextDecoder().decode(pt), msg);

  // Signature: header(53) || signer fingerprint (10) || ML-DSA-65 sig (3309), pure, empty context
  const s = unarmor("SIGNATURE", KQ.sign(id, msg));
  assert.equal(s.length, 3323);
  assert.deepEqual([...s.slice(0, 4)], [0x4b, 0x51, 1, 0x53]);
  assert.deepEqual(s.slice(4, 14), sha256(pk).slice(0, 10));
  assert.ok(ml_dsa65.verify(s.slice(14), enc(msg), dsa.publicKey));
});

test("security.txt has the fields RFC 9116 requires", async () => {
  const { readFile } = await import("node:fs/promises");
  const txt = await readFile(new URL("../site/.well-known/security.txt", import.meta.url), "utf8");
  assert.match(txt, /^Contact: mailto:\S+@\S+$/m);
  const exp = txt.match(/^Expires: (\S+)$/m);
  assert.ok(exp && !isNaN(Date.parse(exp[1])), "Expires must be an ISO date");
  // Don't fail the build when it lapses; just say so in the build log.
  if (Date.parse(exp[1]) - Date.now() < 30 * 864e5) console.warn("security.txt expires soon: update its Expires line");
});

test("sizes", () => {
  console.log(KQ.sizes);
  assert.ok(KQ.sizes.kemPK > 1000 && KQ.sizes.dsaSig > 3000);
});
