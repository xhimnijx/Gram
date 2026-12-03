/**
 * The executable form of `docs/QUICKSTART.md`, in JavaScript.
 *
 * Usage:
 *   node sdk/js/examples/quickstart.mjs http://127.0.0.1:8642 .radix-demo/rpc-token
 *
 * Start the funded development node with:
 *   python sdk/python/examples/dev_node.py --data-dir .radix-demo
 */

import {
  RadixClient,
  RadixError,
  receiveAddress,
  sendAndConfirm,
  verifyAddress,
  waitForDeposit,
} from '../src/index.js';

const [baseUrl = 'http://127.0.0.1:8642', tokenFile] = process.argv.slice(2);
// Against the dev launcher (which auto-mines) this can stay off; against a plain
// node pass `--auto-mine` so the SDK mines while waiting, or the payment has no
// block to confirm in.
const autoMine = process.argv.includes('--auto-mine');
if (!tokenFile || tokenFile.startsWith('--')) {
  console.error('usage: node sdk/js/examples/quickstart.mjs <url> <token-file>');
  process.exit(2);
}

async function main() {
  const client = RadixClient.fromTokenFile(tokenFile, baseUrl);
  const descriptor = await client.descriptor();
  console.log(`1. node speaks ${descriptor.contract.name} v${descriptor.contract.version}`);

  const status = await client.status();
  console.log(`2. height ${status.height}, mempool ${status.mempool}, backend ${status.backend}`);
  console.log(`   wallet balance ${status.faucet.balance} atoms over ${status.faucet.notes} notes`);
  if (status.faucet.balance <= 0) {
    console.error('   no spendable balance: start the node with examples/dev_node.py');
    return 1;
  }

  const receiving = await receiveAddress(client, 0);
  const verified = verifyAddress(receiving.address);
  console.log(`3. receive address verified locally: ${verified.kind}, ${receiving.address.length} chars`);

  const payee = await receiveAddress(client, 1);
  console.log(`4. sending 10 atoms to account 1: ${payee.address.slice(0, 32)}...`);
  const payment = await sendAndConfirm(client, payee.address, 10, 1, {
    timeoutMs: 120_000,
    intervalMs: 500,
    autoMine,
  });
  console.log(`   confirmed in block ${payment.confirmed.height}: ${payment.txid}`);

  const deposit = await waitForDeposit(client, 1, {
    minimumAtoms: 10,
    sinceBalance: 0,
    timeoutMs: 30_000,
    intervalMs: 500,
  });
  console.log(`5. deposit seen on account 1: ${deposit.balance} atoms (+${deposit.received})`);
  console.log('done: deposit, payment and confirmation all went through /rpc/v1');
  console.log('NOTE: no secret left this process; the node signed the transaction.');
  return 0;
}

try {
  process.exitCode = await main();
} catch (error) {
  if (error instanceof RadixError) {
    console.error(`refused: ${error.message}`);
    if (error.requestId) console.error(`X-Request-Id: ${error.requestId} (see node.log)`);
    process.exitCode = 1;
  } else {
    throw error;
  }
}
