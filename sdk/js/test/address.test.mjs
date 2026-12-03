/**
 * Offline tests for the JS SDK: no node, no network.
 *
 * Address verification is the one operation an SDK must get right *before* it
 * spends anything, so it is tested here against synthetically constructed
 * addresses (the lattice keys are not decoded by the SDK; the checksum and
 * canonical base64url encoding are what these tests pin down).
 */

import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { test } from 'node:test';
import {
  AddressFormatError,
  InsecureTransportError,
  RadixClient,
  expectedAddressLength,
  verifyAddress,
} from '../src/index.js';

const NETWORK_PREFIXES = { testnet: 'gram', devnet: 'grmd', stagenet: 'grms', mainnet: 'grmn' };
const META_PREFIXES = { testnet: 'gramm', devnet: 'grmdm', stagenet: 'grmsm', mainnet: 'grmnm' };
const PAYLOAD_BYTES = 2048;
const META_PAYLOAD_BYTES = 2048 + 512 + 1184;
const CHECKSUM_BYTES = 9;
const PLAIN_DOMAIN = 'radix/address/checksum/v1';
const META_DOMAIN = 'radix/meta-address/checksum/v1';

const canonicalChars = (bytes) => Math.ceil((bytes * 4) / 3);

function checksumText(domain, token, version, payloadText) {
  return createHash('sha256')
    .update(
      Buffer.concat([
        Buffer.from(domain, 'ascii'),
        Buffer.from([0]),
        Buffer.from(token, 'ascii'),
        Buffer.from([0]),
        Buffer.from([version]),
        Buffer.from(payloadText, 'ascii'),
      ]),
    )
    .digest()
    .subarray(0, CHECKSUM_BYTES)
    .toString('base64url');
}

function buildAddress(kind, { network = 'testnet', seed = 1 } = {}) {
  const prefix = (kind === 'meta' ? META_PREFIXES : NETWORK_PREFIXES)[network];
  const size = kind === 'meta' ? META_PAYLOAD_BYTES : PAYLOAD_BYTES;
  const blob = Buffer.alloc(size);
  for (let index = 0; index < size; index += 1) blob[index] = (index * seed) % 251;
  const payloadText = blob.toString('base64url');
  const domain = kind === 'meta' ? META_DOMAIN : PLAIN_DOMAIN;
  return `${prefix}1${1}${payloadText}${checksumText(domain, prefix, 1, payloadText)}`;
}

test('a synthetic meta-address verifies with the documented length', () => {
  const address = buildAddress('meta');
  const verified = verifyAddress(address);
  assert.equal(verified.kind, 'meta');
  assert.equal(verified.payloadBytes, META_PAYLOAD_BYTES);
  assert.equal(address.length, 5011);
  assert.equal(expectedAddressLength('meta'), 5011);
});

test('a synthetic payment address verifies with the documented length', () => {
  const address = buildAddress('payment');
  const verified = verifyAddress(address);
  assert.equal(verified.kind, 'payment');
  assert.equal(address.length, 2749);
  assert.equal(expectedAddressLength('payment'), 2749);
});

test('a single-character mutation fails the 72-bit checksum', () => {
  const address = buildAddress('meta');
  const mutated = address.slice(0, -1) + (address.endsWith('A') ? 'B' : 'A');
  assert.throws(() => verifyAddress(mutated), AddressFormatError);
});

test('a short transaction id is not an address, and the error says why', () => {
  assert.throws(
    () => verifyAddress('gram18e69fc339405fbe3'),
    (error) => error instanceof AddressFormatError && /2749/.test(error.message),
  );
});

test('an address from another network is named in the error', () => {
  assert.throws(
    () => verifyAddress(buildAddress('payment', { network: 'devnet' })),
    (error) => error instanceof AddressFormatError && /devnet/.test(error.message),
  );
});

test('a token over cleartext to a remote host is refused before any request', async () => {
  const client = new RadixClient('http://192.0.2.10:8642', 'x'.repeat(43));
  await assert.rejects(() => client.status(), InsecureTransportError);
});

test('the client refuses a base URL with a path', () => {
  assert.throws(() => new RadixClient('http://127.0.0.1:8642/rpc/v1', 'x'));
  assert.throws(() => new RadixClient('ftp://127.0.0.1:8642', 'x'));
});
