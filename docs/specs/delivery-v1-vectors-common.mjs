// What dek-delivery-v1-vectors.mjs and secret-delivery-v1-vectors.mjs share:
// the `openssl` command, the byte helpers, and ML-KEM-1024 and ML-DSA-87
// with fixed seeds and randomness. Each format's layout, labels and
// reference opener stay in its own generator.
//
// Needs Node 24.7 or later and an `openssl` 3.5 or later on PATH (set
// OPENSSL to use another binary).
import { execFileSync } from "node:child_process";
import { createHash, createPrivateKey, createPublicKey, decapsulate } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const OPENSSL = process.env.OPENSSL || "openssl";
const version = execFileSync(OPENSSL, ["version"]).toString().trim();
const [major, minor] = version.split(" ")[1].split(".").map(Number);
if (major < 3 || (major === 3 && minor < 5)) throw new Error(`needs OpenSSL 3.5 or later, found: ${version}`);

const work = mkdtempSync(join(tmpdir(), "delivery-vectors-"));
process.on("exit", () => rmSync(work, { recursive: true, force: true }));
let fileCounter = 0;
const tmp = (bytes) => { const p = join(work, `f${fileCounter++}`); if (bytes) writeFileSync(p, bytes); return p; };
const openssl = (...args) => execFileSync(OPENSSL, args, { stdio: ["ignore", "pipe", "pipe"] });

export const hex = (b) => Buffer.from(b).toString("hex");
export const sha256 = (b) => createHash("sha256").update(b).digest();
export const shake256 = (b, len) => createHash("shake256", { outputLength: len }).update(b).digest();
export const u16le = (n) => { const b = Buffer.alloc(2); b.writeUInt16LE(n); return b; };
export const u32be = (n) => { const b = Buffer.alloc(4); b.writeUInt32BE(n); return b; };
export const u64le = (n) => { const b = Buffer.alloc(8); b.writeBigUInt64LE(BigInt(n)); return b; };
export const seq = (len, start) => Buffer.from(Array.from({ length: len }, (_, i) => (start + i) & 0xff));

// ---- Sizes (dek-delivery-v1 §4.1) ----
export const EK_LEN = 1568, SIGNER_PK_LEN = 2592, KEM_CT_LEN = 1568, SIG_LEN = 4627, SPKI_PREFIX_LEN = 22;
// The DER SubjectPublicKeyInfo prefix for id-ml-dsa-87 (RFC 9881; dek-delivery-v1 §8.5).
export const ML_DSA_87_SPKI_PREFIX = Buffer.from("30820a32300b060960864801650304031303820a2100", "hex");

// ---- Keys, from seeds, by OpenSSL ----
export function kemKey(seed) {
  const pem = tmp();
  openssl("genpkey", "-algorithm", "ML-KEM-1024", "-pkeyopt", `hexseed:${hex(seed)}`, "-out", pem);
  const pubPem = tmp();
  openssl("pkey", "-in", pem, "-pubout", "-out", pubPem);
  const der = openssl("pkey", "-in", pem, "-pubout", "-outform", "DER");
  if (der.length !== SPKI_PREFIX_LEN + EK_LEN) throw new Error("unexpected ML-KEM-1024 SPKI length");
  return { pem, pubPem, ek: der.subarray(SPKI_PREFIX_LEN), node: createPrivateKey(readFileSync(pem)) };
}
export function dsaKey(seed) {
  const pem = tmp();
  openssl("genpkey", "-algorithm", "ML-DSA-87", "-pkeyopt", `hexseed:${hex(seed)}`, "-out", pem);
  const der = openssl("pkey", "-in", pem, "-pubout", "-outform", "DER");
  if (der.length !== SPKI_PREFIX_LEN + SIGNER_PK_LEN) throw new Error("unexpected ML-DSA-87 SPKI length");
  if (!der.subarray(0, SPKI_PREFIX_LEN).equals(ML_DSA_87_SPKI_PREFIX)) throw new Error("unexpected ML-DSA-87 SPKI prefix");
  return { pem, der, pk: der.subarray(SPKI_PREFIX_LEN), node: createPublicKey({ key: der, format: "der", type: "spki" }) };
}

// ML-KEM-1024.Encaps(ek) with the randomness m fixed (FIPS 203 Algorithm 17's m).
export function encapsulate(kem, m) {
  const ct = tmp(), ss = tmp();
  openssl("pkeyutl", "-encap", "-pubin", "-inkey", kem.pubPem, "-out", ct, "-secret", ss, "-pkeyopt", `hexikme:${hex(m)}`);
  const out = { ct: readFileSync(ct), ss: readFileSync(ss) };
  // Cross-check with Node's own decapsulation.
  if (!decapsulate(kem.node, out.ct).equals(out.ss)) throw new Error("decapsulation disagrees");
  return out;
}

// ML-DSA-87.Sign, deterministic variant (rnd = 0^32), pure, with `ctx`.
export function sign(signer, message, ctx = Buffer.alloc(0)) {
  const args = ["pkeyutl", "-sign", "-inkey", signer.pem, "-in", tmp(message), "-rawin", "-pkeyopt", "deterministic:1"];
  if (ctx.length) args.push("-pkeyopt", `hexcontext-string:${hex(ctx)}`);
  return openssl(...args);
}
// The same, given only the 64-byte message representative mu.
export function signMu(signer, mu) {
  return openssl("pkeyutl", "-sign", "-inkey", signer.pem, "-in", tmp(mu), "-rawin", "-pkeyopt", "deterministic:1", "-pkeyopt", "mu:1");
}

// The "generator" value a vector file records: the script and the tools that ran it.
export const generatedBy = (script) =>
  `${script} (Node ${process.versions.node} crypto / ${version.split(" ").slice(0, 2).join(" ")})`;
