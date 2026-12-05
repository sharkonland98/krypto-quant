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
    ["1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa", "Bitcoin", "depends", /P2PKH/],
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

test("sizes", () => {
  console.log(KQ.sizes);
  assert.ok(KQ.sizes.kemPK > 1000 && KQ.sizes.dsaSig > 3000);
});
