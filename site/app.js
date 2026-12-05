// Krypto Quant page logic (kept out of index.html so the CSP can forbid inline scripts).
{
const $ = (s) => document.querySelector(s);
const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const say = (el, kind, text) => { el.className = "status " + kind; el.textContent = text; };

// ---------- crystal picture ----------
{
  const svg = $("#cluster");
  let seed = 7;
  const rnd = () => (seed = seed * 16807 % 2147483647) / 2147483647;
  const crystal = (cx, by, w, h, ang) => {
    const tip = w * 0.85, L = cx - w / 2, R = cx + w / 2, T = by - h;
    return `<g transform="rotate(${ang} ${cx} ${by})">
      <polygon points="${L},${by} ${cx},${by + 6} ${cx},${T + 6} ${L},${T}" fill="url(#fl)"/>
      <polygon points="${cx},${by + 6} ${R},${by} ${R},${T} ${cx},${T + 6}" fill="url(#fr)"/>
      <polygon points="${L},${by} ${cx},${by + 6} ${cx},${T + 6} ${L},${T}" fill="url(#lat)"/>
      <polygon points="${L},${T} ${cx},${T + 6} ${cx},${T - tip}" fill="#8dffc4"/>
      <polygon points="${cx},${T + 6} ${R},${T} ${cx},${T - tip}" fill="#2fcf7c"/>
      <polyline points="${L},${T} ${cx},${T - tip} ${R},${T}" fill="none" stroke="#d9ffe9" stroke-width="2" stroke-opacity=".7"/>
      <line x1="${cx}" y1="${T + 6}" x2="${cx}" y2="${by + 6}" stroke="#d9ffe9" stroke-opacity=".35" stroke-width="1.5"/>
    </g>`;
  };
  const groups = [["vault", 200, 1], ["wallet", 600, 2], ["scan", 1000, 3]].map(([id, x, k]) => {
    const base = 318;
    const big = k === 2 ? 210 : 170;
    let g = "";
    const side = [[-62, 0.55, -24], [58, 0.6, 20], [-28, 0.42, -10], [92, 0.35, 34]];
    for (const [dx, s, a] of side) g += crystal(x + dx, base + 4, 46 + rnd() * 14, big * s + rnd() * 20, a + rnd() * 6);
    g += crystal(x, base, 86, big, -4 + rnd() * 8);
    return `<a href="#${id}" aria-label="Open ${id}"><circle class="gl pulse p${k}" cx="${x}" cy="${base - big * 0.55}" r="${big * 0.95}" fill="url(#glow)"/>${g}</a>`;
  }).join("");
  svg.innerHTML = `<defs>
    <radialGradient id="glow"><stop offset="0" stop-color="#46f29a" stop-opacity=".55"/><stop offset="1" stop-color="#46f29a" stop-opacity="0"/></radialGradient>
    <linearGradient id="fl" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#6dffb0"/><stop offset="1" stop-color="#1aa865"/></linearGradient>
    <linearGradient id="fr" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#16955a"/><stop offset="1" stop-color="#0a4d2c"/></linearGradient>
    <pattern id="lat" width="14" height="14" patternUnits="userSpaceOnUse"><circle cx="7" cy="7" r="1.6" fill="#eafff3" fill-opacity=".45"/></pattern>
    <linearGradient id="rock" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#173126"/><stop offset="1" stop-color="#040d09"/></linearGradient>
  </defs>
  ${groups}
  <path d="M0 330 C 120 300 240 316 330 322 S 520 296 600 314 S 800 330 880 316 S 1080 300 1200 322 V360 H0Z" fill="url(#rock)"/>
  <path d="M0 330 C 120 300 240 316 330 322 S 520 296 600 314 S 800 330 880 316 S 1080 300 1200 322" fill="none" stroke="#2f5a46" stroke-width="2"/>`;
}

// ---------- tabs + hash routing ----------
const TABS = ["vault", "wallet", "scan"];
function show(id, scroll) {
  for (const t of TABS) {
    $("#t-" + t).setAttribute("aria-selected", t === id);
    $("#" + t).hidden = t !== id;
  }
  if (scroll) $("#tools").scrollIntoView({ behavior: matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth" });
}
for (const t of TABS) $("#t-" + t).addEventListener("click", () => { history.replaceState(null, "", "#" + t); show(t, false); });
const route = (scroll) => { const h = location.hash.slice(1); if (TABS.includes(h)) show(h, scroll); else if (h === "why") $("#why").scrollIntoView(); };
window.addEventListener("hashchange", () => route(true));
show(TABS.includes(location.hash.slice(1)) ? location.hash.slice(1) : "vault", false);
if (TABS.includes(location.hash.slice(1))) requestAnimationFrame(() => route(true));

// ---------- copy buttons ----------
document.addEventListener("click", async (e) => {
  const b = e.target.closest("[data-copy]");
  if (!b) return;
  const el = $("#" + b.dataset.copy);
  const old = b.textContent;
  try { await navigator.clipboard.writeText(el.value); b.textContent = "Copied"; }
  catch { el.type === "password" && (el.type = "text"); el.select(); b.textContent = "Press Ctrl+C"; }
  setTimeout(() => (b.textContent = old), 1600);
});

// ---------- vault ----------
let me;
function useIdentity(id) {
  me = id;
  $("#fp").textContent = id.fingerprint;
  $("#pub").value = id.publicKey;
  $("#sec").value = id.secret;
}
async function demo() {
  useIdentity(KQ.createIdentity());
  $("#to").value = me.publicKey;
  $("#vpub").value = me.publicKey;
  const r = await KQ.encrypt(me.publicKey, $("#plain").value);
  $("#encout").value = r.armored;
  $("#encin").value = r.armored;
  say($("#encstat"), "info", `Example: encrypted to your own key (${r.bytes.toLocaleString()} bytes).`);
  $("#sig").value = KQ.sign(me, $("#smsg").value);
  say($("#sigstat"), "info", "Example: the message above is signed with your key. Press Verify, or edit the message first to see tampering caught.");
}
$("#newkeys").addEventListener("click", () => {
  useIdentity(KQ.createIdentity());
  say($("#keystat"), "ok", "New keys made. Save the secret key before you leave this page.");
});
$("#showsec").addEventListener("click", (e) => {
  const s = $("#sec"); const hid = s.type === "password";
  s.type = hid ? "text" : "password"; e.target.textContent = hid ? "Hide" : "Show";
});
$("#loadbtn").addEventListener("click", () => {
  try { useIdentity(KQ.loadSecret($("#loadsec").value)); $("#loadsec").value = ""; say($("#keystat"), "ok", "Secret key loaded. Fingerprint above."); }
  catch (e) { say($("#keystat"), "err", e.message); }
});
$("#toself").addEventListener("click", () => { $("#to").value = me.publicKey; });
$("#encbtn").addEventListener("click", async () => {
  try {
    if (!$("#plain").value) throw new Error("Type a message to encrypt.");
    const r = await KQ.encrypt($("#to").value, $("#plain").value);
    $("#encout").value = r.armored;
    say($("#encstat"), "ok", `Encrypted for key ${r.recipient} (${r.bytes.toLocaleString()} bytes). Only the matching secret key can open it.`);
  } catch (e) { say($("#encstat"), "err", e.message); }
});
$("#decbtn").addEventListener("click", async () => {
  try {
    $("#decout").value = await KQ.decrypt(me, $("#encin").value);
    say($("#decstat"), "ok", "Decrypted and verified untouched.");
  } catch (e) { $("#decout").value = ""; say($("#decstat"), "err", e.message); }
});
$("#signbtn").addEventListener("click", () => {
  try { $("#sig").value = KQ.sign(me, $("#smsg").value); $("#vpub").value = me.publicKey; say($("#sigstat"), "ok", `Signed with key ${me.fingerprint}.`); }
  catch (e) { say($("#sigstat"), "err", e.message); }
});
$("#verbtn").addEventListener("click", () => {
  try {
    const r = KQ.verify($("#vpub").value, $("#smsg").value, $("#sig").value);
    say($("#sigstat"), r.valid ? "ok" : "err", r.valid ? `Valid signature from key ${r.signer}.` : r.reason);
  } catch (e) { say($("#sigstat"), "err", e.message); }
});

// ---------- wallet check ----------
const EX = [
  ["Bitcoin Taproot", "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0"],
  ["Bitcoin SegWit", "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"],
  ["Ethereum", "0xde0B295669a9FD93d5F28D9Ec85E40f4cb697BAe"],
  ["Solana", "9WzDXwBbmkg8ZTbNMqUxvQRAyrZzDsGYdLVL9zYtAWWM"],
];
$("#examples").innerHTML = EX.map(([n], i) => `<button class="chip" data-w="${i}">${esc(n)}</button>`).join("");
$("#examples").addEventListener("click", (e) => { const b = e.target.closest("[data-w]"); if (b) { $("#addr").value = EX[b.dataset.w][1]; checkAddr(); } });
const BADGE = { exposed: "!", depends: "?", safe: "✓", invalid: "–" };
function checkAddr() {
  const r = KQ.analyzeAddress($("#addr").value);
  const meta = [r.chain, r.type].filter(Boolean).map(esc).join(" · ");
  $("#wres").innerHTML = `<div class="verdict v-${r.exposure}"><div class="badge" aria-hidden="true">${BADGE[r.exposure]}</div>
    <h3>${esc(r.label)}</h3><div class="sub">${meta}</div></div>
    <p style="margin-top:14px">${esc(r.detail)}</p>
    ${r.advice ? `<ul class="facts">${r.advice.map((a) => `<li>${esc(a)}</li>`).join("")}</ul>` : ""}
    ${r.live ? `<div class="row"><button class="b o" id="livebtn">Check on-chain now</button></div><div class="status" id="livestat"></div><ul class="facts" id="livefacts"></ul>` : ""}`;
  if (r.live) $("#livebtn").addEventListener("click", async () => {
    const st = $("#livestat");
    say(st, "info", "Looking up public blockchain data…");
    try {
      const L = await KQ.liveCheck(r);
      say(st, L.exposed ? "err" : L.exposed === false ? "ok" : "info",
        L.exposed ? "On-chain: the public key is exposed." : L.exposed === false ? "No exposure found in the on-chain data we checked. See the notes below." : "On-chain result below.");
      $("#livefacts").innerHTML = L.facts.map((f) => `<li>${esc(f)}</li>`).join("");
    } catch (e) {
      say(st, "err", "Couldn't reach the public blockchain lookup. Some previews block network calls; on the hosted site this works.");
    }
  });
}
$("#addrbtn").addEventListener("click", checkAddr);
$("#addr").addEventListener("keydown", (e) => { if (e.key === "Enter") checkAddr(); });

// ---------- site scan ----------
const SAMPLES = [
  {"host":"cloudflare.com","grade":"A","verdict":"Quantum-safe key exchange. Traffic recorded today stays protected even against a future quantum computer.","pq":true,"protocol":"TLSv1.3","group":"X25519MLKEM768","cipher":"TLS_AES_256_GCM_SHA384","cert":{"key":"ECDSA P-256","signature":"ecdsa-with-SHA256","issuer":"Google Trust Services","validTo":"2027-02-01"},"findings":[{"ok":true,"text":"Negotiates X25519MLKEM768, a hybrid of classical and ML-KEM (FIPS 203) key exchange."},{"ok":true,"text":"Uses TLS 1.3."},{"ok":null,"text":"Certificate key is ECDSA P-256, which is classical. That's normal today: browsers don't support post-quantum certificates yet, and a forged certificate needs a quantum computer at the moment of the attack, not later."}]},
  {"host":"github.com","grade":"C","verdict":"Modern TLS, but classical key exchange only. Anyone recording this traffic now could decrypt it once quantum computers are strong enough.","pq":false,"protocol":"TLSv1.3","group":"X25519","cipher":"TLS_AES_128_GCM_SHA256","cert":{"key":"ECDSA P-256","signature":"ecdsa-with-SHA256","issuer":"Sectigo Limited","validTo":"2027-01-27"},"findings":[{"ok":false,"text":"Rejects every post-quantum hybrid key exchange group (X25519MLKEM768 and friends)."},{"ok":true,"text":"Uses TLS 1.3."},{"ok":null,"text":"Certificate key is ECDSA P-256, which is classical. That's normal today: browsers don't support post-quantum certificates yet, and a forged certificate needs a quantum computer at the moment of the attack, not later."}]},
];
function renderScan(r, sample) {
  const cls = r.findings.map((f) => f.ok === true ? "y" : f.ok === false ? "n" : "");
  $("#sres").innerHTML = `<div class="verdict v-${esc(r.grade)}"><div class="badge" aria-hidden="true">${esc(r.grade)}</div>
    <h3>${esc(r.host)}</h3><div class="sub">${sample ? "Example scan, 4 Dec 2026 · " : ""}${esc(r.verdict)}</div></div>
    <div class="kv"><div><span>Key exchange</span><b>${esc(r.group || "unknown")}</b></div><div><span>Protocol</span><b>${esc(r.protocol || "unknown")}</b></div>
    <div><span>Certificate</span><b>${esc(r.cert ? r.cert.key : "unknown")}</b></div><div><span>Issuer</span><b>${esc(r.cert ? r.cert.issuer : "unknown")}</b></div></div>
    <ul class="facts">${r.findings.map((f, i) => `<li class="${cls[i]}">${esc(f.text)}</li>`).join("")}</ul>`;
}
document.querySelectorAll("[data-ex]").forEach((b) => b.addEventListener("click", () => { say($("#scanstat"), "info", ""); renderScan(SAMPLES[b.dataset.ex], true); }));
async function runScan() {
  const host = $("#host").value.trim();
  const st = $("#scanstat");
  if (!host) return say(st, "err", "Type a website, like example.com.");
  say(st, "info", `Connecting to ${host}…`);
  $("#scanbtn").disabled = true;
  try {
    const res = await fetch("/api/scan?host=" + encodeURIComponent(host), { signal: AbortSignal.timeout(30000) });
    const j = await res.json();
    if (!res.ok) throw Object.assign(new Error(j.error || "Scan failed."), { shown: true });
    say(st, "", "");
    renderScan(j, false);
  } catch (e) {
    say(st, "err", e.shown ? e.message : "The scanner server isn't reachable from this page. It runs on the hosted Krypto Quant site; the examples above are real scans.");
  } finally { $("#scanbtn").disabled = false; }
}
$("#scanbtn").addEventListener("click", runScan);
$("#host").addEventListener("keydown", (e) => { if (e.key === "Enter") runScan(); });
renderScan(SAMPLES[0], true);

// ---------- Mosca calculator ----------
const NOW = new Date().getFullYear(), SPAN = 40;
function mosca() {
  const x = +$("#mx").value, y = +$("#my").value, z = +$("#mz").value;
  const yrs = (n) => `${n} year${n === 1 ? "" : "s"}`;
  $("#ox").textContent = yrs(x); $("#oy").textContent = yrs(y); $("#oz").textContent = yrs(z);
  const pct = (n) => Math.min(100, (n / SPAN) * 100);
  const gap = x + y - z;
  const safeEnd = Math.min(x + y, Math.max(z, y));
  const lab = (n, long, short) => n >= 6 ? long : n >= 3 ? short : "";
  $("#lane1").innerHTML = `<div class="seg" title="Upgrading: ${yrs(y)}" style="left:0;width:${pct(y)}%;background:#7aa894">${lab(y, "Upgrading", "Upgr.")}</div>
    <div class="seg" title="Secret and safe" style="left:${pct(y)}%;width:${pct(safeEnd - y)}%;background:var(--kr)">${lab(safeEnd - y, "Secret, safe", "Safe")}</div>
    ${gap > 0 ? `<div class="seg" title="Secret but exposed: ${yrs(Math.min(gap, x))}" style="left:${pct(Math.max(z, y))}%;width:${pct(x + y - Math.max(z, y))}%;background:var(--bad)">${lab(x + y - Math.max(z, y), "Exposed", "Exp.")}</div>` : ""}`;
  $("#lane2").innerHTML = `<div class="seg" style="left:0;width:${pct(z)}%;background:#163628;color:var(--mute)">Safe for now</div><div class="qline" style="left:calc(${pct(z)}% - 1px)"></div>`;
  $("#axis").innerHTML = [0, 10, 20, 30, 40].map((d) => `<span>${NOW + d}</span>`).join("");
  const r = $("#risk"), t = $("#riskt");
  if (gap > 0) {
    r.className = "risk bad"; r.textContent = `Exposed for ${yrs(gap)}`;
    t.textContent = `Data you encrypt today with classical keys could be read from ${NOW + z} while it still needs to be secret until ${NOW + x + y}. Start using post-quantum encryption now.`;
  } else {
    r.className = "risk good"; r.textContent = gap === 0 ? "Right on the edge" : `Safe by ${yrs(-gap)}`;
    t.textContent = gap === 0
      ? `Your data stops needing protection in the same year quantum computers arrive. Any delay in upgrading tips you into exposure.`
      : `On these numbers you finish upgrading before quantum computers arrive, with ${yrs(-gap)} to spare. Shrink the estimate to see how fast that margin goes.`;
  }
}
for (const id of ["mx", "my", "mz"]) $("#" + id).addEventListener("input", mosca);
mosca();

demo().catch((e) => say($("#encstat"), "err", e.message));
}
