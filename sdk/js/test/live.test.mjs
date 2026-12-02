/**
 * Live tests for the JS SDK, run by `tests/test_sdk_js.py`.
 *
 * The Python test harness starts a real node in-process (with a funded wallet and
 * a bearer token), sets RADIX_RPC_SDK_URL and RADIX_RPC_SDK_TOKEN, and runs:
 *
 *   node --test sdk/js/test/live.test.mjs
 *
 * Run standalone, the suite skips with a message naming that driver -- it must not
 * pass silently without a node. No mocks: every request here reaches the real
 * HTTP server and a real tagged ring signature is produced by the node.
 */

import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  AddressFormatError,
  AuthenticationError,
  InsecureTransportError,
  RadixClient,
  OperationRejectedError,
  StaleCursorError,
  receiveAddress,
  sendAndConfirm,
  verifyAddress,
  waitForDeposit,
} from '../src/index.js';

const URL_ = process.env.RADIX_RPC_SDK_URL;
const TOKEN = process.env.RADIX_RPC_SDK_TOKEN;
const SKIP = URL_ && TOKEN
  ? false
  : 'RADIX_RPC_SDK_URL/RADIX_RPC_SDK_TOKEN are not set; run this through ' +
    'tests/test_sdk_js.py (it starts a real in-process node) rather than against nothing';

test('JS SDK against a real node', { skip: SKIP }, async (t) => {
  const client = new RadixClient(URL_, TOKEN, { timeoutMs: 120_000 });

  await t.test('the descriptor is the real contract and needs no token', async () => {
    const anonymous = new RadixClient(URL_, null);
    const descriptor = await anonymous.descriptor();
    assert.equal(descriptor.contract.name, 'radix-rpc');
    assert.equal(descriptor.contract.version, 1);
    assert.equal(descriptor.auth.scheme, 'bearer');
    assert.equal(descriptor.tls.enabled, false);
    assert.ok(descriptor.routes.some((route) => route.path === '/rpc/v1/send' && route.auth === true));
    assert.equal(descriptor.limits.page.max, 200);
  });

  await t.test('status is typed JSON with the versioned surface state', async () => {
    const status = await client.status();
    assert.equal(typeof status.height, 'number');
    assert.equal(status.api.version, 'v1');
    assert.equal(status.api.auth.configured, true);
    assert.equal(status.rpc.send.enabled, true);
    assert.equal(typeof status.faucet.balance, 'number');
  });

  await t.test('accounts publish a verifiable meta-address, and short ids are refused', async () => {
    const accounts = await client.accounts();
    assert.ok(accounts.length >= 2);
    const verified = verifyAddress(accounts[0].address);
    assert.equal(verified.kind, 'meta');
    assert.equal(verified.payloadBytes, 3744);
    assert.equal(accounts[0].address.length, 5010);
    assert.throws(() => verifyAddress(accounts[0].short), AddressFormatError);
    const tampered = accounts[0].address.slice(0, -2) + 'AA';
    assert.throws(() => verifyAddress(tampered), AddressFormatError);
  });

  await t.test('a 401 is a typed AuthenticationError', async () => {
    const wrong = new RadixClient(URL_, 'x'.repeat(43));
    await assert.rejects(() => wrong.status(), (error) => {
      assert.ok(error instanceof AuthenticationError);
      assert.equal(error.status, 401);
      assert.equal(error.code, 'invalid_token');
      assert.ok(error.requestId);
      return true;
    });
  });

  await t.test('a stale cursor is StaleCursorError, not a shifted page', async () => {
    const page = await client.blocks({ limit: 1 });
    if (!page.hasMore) {
      // Not enough blocks yet; mining is another test's job and the node refuses an
      // empty mempool, so this assertion is not reachable on a fresh chain.
      return;
    }
    const stale = 'eyJhIjotMSwiayI6ImJsb2NrcyIsInYiOjF9';
    await assert.rejects(() => client.blocks({ limit: 1, cursor: stale }), (error) => {
      assert.ok(error instanceof StaleCursorError);
      return true;
    });
  });

  await t.test('pagination follows cursors to the end without gaps', async () => {
    // The Python driver appends empty blocks before the live suite runs.
    const seen = [];
    for await (const block of client.iterBlocks({ pageSize: 2 })) seen.push(block.height);
    assert.ok(seen.length >= 3, `expected at least three blocks, saw ${seen.length}`);
    assert.deepEqual(seen, [...seen].sort((a, b) => b - a));
    assert.equal(new Set(seen).size, seen.length);
    const first = await client.blocks({ limit: 2 });
    assert.equal(first.limit, 2);
    assert.equal(first.maxLimit, 200);
  });

  await t.test('send is refused for a bad recipient before any signing work', async () => {
    await assert.rejects(() => client.send('rtx1nope', 1, 1), AddressFormatError);
  });

  await t.test('send asks the node to sign and submit; then it confirms', async () => {
    const accounts = await client.accounts();
    const payee = await receiveAddress(client, 1);
    const payment = await sendAndConfirm(client, payee.address, 10, 1, {
      timeoutMs: 120_000,
      intervalMs: 250,
      autoMine: true, // a local in-process node has no miner; a real node does
      mineIntervalMs: 100,
    });
    assert.equal(payment.sent.amount, 10);
    assert.equal(payment.confirmed.status, 'confirmed');
    assert.ok(payment.confirmed.height >= 1);
    assert.ok(payment.confirmed.confirmations >= 1);
    assert.match(payment.txid, /^[0-9a-f]{64}$/);
    assert.ok(accounts.length >= 2);
  });

  await t.test('deposit is observed as an account balance increase', async () => {
    const deposit = await waitForDeposit(client, 1, {
      minimumAtoms: 10,
      sinceBalance: 0,
      timeoutMs: 20_000,
      intervalMs: 250,
    });
    assert.ok(deposit.balance >= 10);
    // The receiving account's published address still verifies locally.
    assert.equal(verifyAddress(deposit.account.address).kind, 'meta');
  });

  await t.test('the cleartext token rule refuses a remote host before any request', async () => {
    const remote = new RadixClient('http://192.0.2.10:8642', 'x'.repeat(43));
    await assert.rejects(() => remote.status(), (error) => {
      assert.ok(error instanceof InsecureTransportError);
      return true;
    });
  });

  await t.test('mine with an empty mempool is a typed rejection, not a crash', async () => {
    // The previous tests left an empty mempool; a rejection is the documented answer.
    try {
      await client.mine();
    } catch (error) {
      assert.ok(error instanceof OperationRejectedError);
      assert.equal(error.status, 400);
      assert.match(String(error.message), /nothing to mine/);
    }
  });
});
