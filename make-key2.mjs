// Run once: node make-key2.mjs
// Makes key 2 (ML-DSA-87) and a spare, saves both OUTSIDE this folder, and stores what the Worker
// needs as Cloudflare secrets. It never prints a private key and never overwrites an existing one.
//
//   ~/tithonus-keys/org/key2.json    key 2: the Worker signs with it (also stored as secret SIGNING_KEY_2)
//   ~/tithonus-keys/org/spare.json   the spare: stays offline. Only its hash is published (secret SPARE_KEY_HASH)
//
// Flags: --no-upload  make and save the keys, but do not call wrangler
import { createHash, randomBytes } from "node:crypto";
import { mkdirSync, existsSync, writeFileSync, readFileSync, chmodSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import { spawnSync } from "node:child_process";

const DIR = join(homedir(), "tithonus-keys", "org");
const upload = !process.argv.includes("--no-upload");
const b64u = (u) => Buffer.from(u).toString("base64url");
const sha256 = (u) => createHash("sha256").update(u).digest("hex");

// The public key for a 32-byte seed, by FIPS 204 key generation. Uses the pinned library in package.json.
async function publicKeyFor(seed) {
  let lib;
  try {
    lib = await import("@noble/post-quantum/ml-dsa.js");
  } catch (_) {
    console.error("One thing is missing. Run this, then run make-key2.mjs again:\n\n  npm install\n");
    process.exit(1);
  }
  const kp = lib.ml_dsa87.keygen(seed);
  // self-test: a signature made with this key must verify, and must fail on a changed message
  const msg = new TextEncoder().encode("tithonus key self-test\n");
  const sig = lib.ml_dsa87.sign(msg, kp.secretKey);
  const bad = new Uint8Array(msg);
  bad[0] ^= 1;
  if (!lib.ml_dsa87.verify(sig, msg, kp.publicKey) || lib.ml_dsa87.verify(sig, bad, kp.publicKey)) {
    console.error("Self-test failed. No key was saved. Stop and report this.");
    process.exit(1);
  }
  return kp.publicKey;
}

async function makeOrLoad(name) {
  const file = join(DIR, name);
  if (existsSync(file)) {
    console.log(`kept existing ${file}`);
    return JSON.parse(readFileSync(file, "utf8"));
  }
  const seed = new Uint8Array(randomBytes(32));
  const pub = await publicKeyFor(seed);
  const jwk = { kty: "AKP", alg: "ML-DSA-87", pub: b64u(pub), priv: b64u(seed) };
  writeFileSync(file, JSON.stringify(jwk) + "\n", { mode: 0o600 });
  chmodSync(file, 0o600);
  console.log(`made ${file}`);
  return jwk;
}

function putSecret(name, value) {
  const r = spawnSync("npx", ["wrangler", "secret", "put", name], { input: value, stdio: ["pipe", "inherit", "inherit"] });
  if (r.status !== 0) {
    console.error(`\nCould not store ${name}. The key files are safe in ${DIR}. Fix the problem above and run make-key2.mjs again.`);
    process.exit(1);
  }
}

mkdirSync(DIR, { recursive: true, mode: 0o700 });
const key2 = await makeOrLoad("key2.json");
const spare = await makeOrLoad("spare.json");
const fp = sha256(Buffer.from(key2.pub, "base64url"));
const spareHash = sha256(Buffer.from(spare.pub, "base64url"));

if (upload) {
  putSecret("SIGNING_KEY_2", JSON.stringify(key2));
  putSecret("SPARE_KEY_HASH", spareHash);
}

console.log(`
key 2 fingerprint (sha256 of its public key):
  ${fp}
spare key hash:
  ${spareHash}
${upload ? "Both are stored as Cloudflare secrets." : "Nothing was uploaded (--no-upload)."}
Copy ${DIR} to your backup stick. Whoever holds key2.json can sign as key 2.`);
