import { BitArray } from "./gleam.mjs";
import * as crypto from "node:crypto";

// DER headers that turn a raw 32-byte Ed25519 key into PKCS#8 / SPKI.
const PKCS8 = Buffer.from("302e020100300506032b657004220420", "hex");
const SPKI = Buffer.from("302a300506032b6570032100", "hex");

function privateKey(seed) {
  const der = Buffer.concat([PKCS8, seed.rawBuffer]);
  return crypto.createPrivateKey({ key: der, format: "der", type: "pkcs8" });
}

export function ed25519_sign(seed, msg) {
  const sig = crypto.sign(null, msg.rawBuffer, privateKey(seed));
  return new BitArray(new Uint8Array(sig));
}

export function ed25519_verify(pub, msg, sig) {
  try {
    const der = Buffer.concat([SPKI, pub.rawBuffer]);
    const key = crypto.createPublicKey({ key: der, format: "der", type: "spki" });
    return crypto.verify(null, msg.rawBuffer, key, sig.rawBuffer);
  } catch {
    return false;
  }
}

export function ed25519_public_key(seed) {
  const der = crypto.createPublicKey(privateKey(seed)).export({ format: "der", type: "spki" });
  return new BitArray(new Uint8Array(der.subarray(SPKI.length)));
}
