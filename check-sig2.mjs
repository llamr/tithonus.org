// Independent check of both signatures. Uses nothing from the Worker: Node's own Ed25519, SHA-256,
// and a separate ML-DSA-87 library (pinned in package.json).
//
//   node check-sig2.mjs                      checks https://tithonus.org
//   node check-sig2.mjs http://localhost:8787
//   node check-sig2.mjs https://tithonus.org <key 2 fingerprint>   also fails if key 2 is not the one you expect
//
// Exit code 0 = every check passed. 1 = at least one failed (each is listed).
import { createPublicKey, verify, createHash } from "node:crypto";

let ml;
try {
  ml = (await import("@noble/post-quantum/ml-dsa.js")).ml_dsa87;
} catch (_) {
  console.error("One thing is missing. Run this, then run check-sig2.mjs again:\n\n  npm install\n");
  process.exit(1);
}

const origin = (process.argv[2] || "https://tithonus.org").replace(/\/+$/, "");
const pin = (process.argv[3] || "").toLowerCase();
const sha256 = (u) => createHash("sha256").update(u).digest("hex");
const problems = [];
const passed = [];
const check = (ok, what) => (ok ? passed : problems).push(what);
const get = async (path) => {
  const r = await fetch(origin + path, { headers: { "user-agent": "tithonus-check-sig2" } });
  return await r.text();
};

// ---- /keys ----
const keys = await get("/keys");
const k1 = (/^key 1 ed25519 ([A-Za-z0-9_-]{43})$/m.exec(keys) || [])[1];
const k2m = /^key ([0-9]+) ml-dsa-87 ([A-Za-z0-9_-]+)$/m.exec(keys);
const k2id = k2m ? k2m[1] : null;
const pub2 = k2m ? new Uint8Array(Buffer.from(k2m[2], "base64url")) : null;
const fpLine = k2id ? (new RegExp(`^key ${k2id} sha256 ([0-9a-f]{64})$`, "m").exec(keys) || [])[1] : null;
const spare = (/^spare ml-dsa-87 sha256 ([0-9a-f]{64})$/m.exec(keys) || [])[1];
check(!!k1, "/keys lists key 1 (ed25519)");
check(!!pub2 && pub2.length === 2592, "/keys lists key 2 (ml-dsa-87, 2592-byte public key)");
const fp = pub2 ? sha256(pub2) : null;
check(!!fp && fp === fpLine, "key 2 fingerprint on /keys equals sha256 of its public key");
if (pin) check(fp === pin, `key 2 fingerprint equals the one you expect (${pin.slice(0, 12)}...)`);
check(!!spare, "/keys commits a spare key by hash");
check(/^revoked none$/m.test(keys), "/keys reports no revocation");
if (!k1 || !pub2) {
  console.log("PROBLEMS:\n- " + problems.join("\n- "));
  process.exit(1);
}
const pub1 = createPublicKey({ key: { kty: "OKP", crv: "Ed25519", x: k1 }, format: "jwk" });

// ---- a signed statement: bytes before "sig " are signed by key 1 (sig) and key 2 (sig2) ----
function checkStatement(name, body) {
  const at = body.indexOf("\nsig ");
  if (at < 0) return check(false, `${name} has a sig line`), null;
  const head = Buffer.from(body.slice(0, at + 1));
  const after = body.slice(at + 1).split("\n");
  const sig = Buffer.from(after[0].slice(4), "base64url");
  check(verify(null, head, pub1, sig), `${name}: sig verifies with key 1 (ed25519)`);
  const line2 = after[1] && after[1].startsWith("sig2 ") ? after[1].slice(5) : null;
  if (!line2) return check(false, `${name}: has a sig2 line straight after sig`), head.toString();
  const sig2 = new Uint8Array(Buffer.from(line2, "base64url"));
  let ok = false;
  try {
    ok = sig2.length === 4627 && ml.verify(sig2, new Uint8Array(head), pub2);
  } catch (_) {}
  check(ok, `${name}: sig2 verifies with key 2 (ml-dsa-87)`);
  const changed = new Uint8Array(head);
  changed[changed.length - 2] ^= 1;
  let fooled = true;
  try {
    fooled = ml.verify(sig2, changed, pub2);
  } catch (_) {
    fooled = false;
  }
  check(!fooled, `${name}: sig2 fails on a changed statement`);
  return head.toString();
}

const batches = await get("/batches");
const bHead = checkStatement("/batches", batches);
if (bHead) check(bHead.includes(`\nkey2 ${k2id} ml-dsa-87 sha256 ${fp}\n`), "/batches: the signed lines name key 2 by fingerprint");

const stats = await get("/~" + Date.now().toString(36) + "/stats");
const sHead = checkStatement("/stats", stats);
if (sHead) {
  check(sHead.includes(`public key ${k2id} ml-dsa-87 sha256 ${fp} `), "/stats: the signed lines name key 2 by fingerprint");
  check(sHead.includes(`spare key ml-dsa-87 sha256 ${spare} `), "/stats: the signed lines name the spare by hash");
}

const canary = await get("/canary");
if (canary.startsWith("err ")) {
  console.log(`note: no canary yet (${canary.trim()}). The hourly run makes the first one; run this again after it.`);
} else if (!canary.includes("\nsig2 ") && !canary.includes(" ml-dsa-87 sha256 ")) {
  console.log("note: the newest canary was made before key 2 existed. The hourly run (7 minutes past each hour) makes one with sig2; run this again after it.");
} else {
  const cHead = checkStatement("/canary", canary);
  const at = canary.indexOf("\nsig ");
  const through = canary.slice(0, canary.indexOf("\n", at + 1) + 1);
  const named = (/^canary ([0-9a-f]{64})$/m.exec(canary) || [])[1];
  check(sha256(Buffer.from(through)) === named, "/canary: its hash is sha256 of every byte through the sig line");
  if (cHead) check(cHead.includes(`public key ${k2id} ml-dsa-87 sha256 ${fp} `), "/canary: the signed lines name key 2 by fingerprint");
}

for (const p of passed) console.log("pass  " + p);
if (problems.length) {
  console.log("\nPROBLEMS:\n- " + problems.join("\n- "));
  process.exit(1);
}
console.log(`\nok: ${passed.length} checks passed at ${origin}\nkey 2 fingerprint ${fp}`);
