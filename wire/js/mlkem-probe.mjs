// Cross-implementation ML-KEM-768 probe: encapsulate in Node.js to a public key produced by a
// different implementation, so the other side can decapsulate with its own private key.
//
//   node wire/js/mlkem-probe.mjs <public-key-hex>
//
// Prints one JSON object: {"ciphertext_hex":..., "shared_secret_hex":...}.
// This is what a server-side second implementation does in the handshake (the client only
// decapsulates); the handshake itself proves the reverse direction (a Node.js client
// decapsulating the Python node's ciphertext).

import crypto from 'node:crypto';
import { promisify } from 'node:util';

import { MLKEM_PUBLIC_BYTES, MLKEM_CIPHERTEXT_BYTES, MLKEM_SHARED_SECRET_BYTES, hex, unhex }
  from './p2p.mjs';

const encapsulate = promisify(crypto.encapsulate);
const SPKI_PREFIX = Buffer.from('308204b2300b0609608648016503040402038204a100', 'hex');

async function main() {
  const text = process.argv[2];
  if (!text) {
    console.error('usage: node wire/mlkem-probe.mjs <public-key-hex>');
    process.exit(2);
  }
  const raw = unhex(text, 'public key');
  if (raw.length !== MLKEM_PUBLIC_BYTES) {
    console.error(`expected a ${MLKEM_PUBLIC_BYTES}-byte ML-KEM-768 public key, got ${raw.length}`);
    process.exit(2);
  }
  const publicKey = crypto.createPublicKey({
    key: Buffer.concat([SPKI_PREFIX, raw]), format: 'der', type: 'spki',
  });
  const { sharedKey, ciphertext } = await encapsulate(publicKey);
  if (ciphertext.length !== MLKEM_CIPHERTEXT_BYTES || sharedKey.length !== MLKEM_SHARED_SECRET_BYTES) {
    console.error('the platform returned unexpected ML-KEM sizes');
    process.exit(1);
  }
  process.stdout.write(`${JSON.stringify({
    ciphertext_hex: hex(ciphertext),
    shared_secret_hex: hex(sharedKey),
  })}\n`);
}

main().catch((error) => {
  console.error(`mlkem probe failed: ${error.stack || error.message}`);
  process.exit(1);
});
