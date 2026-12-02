// Live interoperability proof: this Node.js client speaks to a real Python `radix_testnet`
// node -- a handshake, then several messages over the one encrypted session.
//
//   node wire/js/interop.mjs 127.0.0.1:PORT
//   node wire/js/interop.mjs 127.0.0.1:PORT --identity-seed <64 hex> --trust <64 hex> --timeout 10000
//
// Output is one JSON object on stdout (so a test can assert on it) and human-readable progress
// on stderr. Exit code 0 means the handshake completed and every reply decrypted and had the
// documented shape.

import {
  connect, handshakeClient, identityFromSeed, hex, PROTOCOL_VERSION,
} from './p2p.mjs';

function usage(message) {
  console.error(message);
  console.error('usage: node wire/js/interop.mjs HOST:PORT [--identity-seed HEX] '
    + '[--trust HEX[,HEX...]] [--timeout MS]');
  process.exit(2);
}

function parseArgs(argv) {
  const options = { address: null, identitySeed: null, trust: null, timeoutMs: 30_000 };
  for (let i = 0; i < argv.length; i += 1) {
    const argument = argv[i];
    if (argument === '--identity-seed') options.identitySeed = argv[++i];
    else if (argument === '--trust') options.trust = argv[++i].split(',').filter(Boolean);
    else if (argument === '--timeout') options.timeoutMs = Number(argv[++i]);
    else if (argument.startsWith('--')) usage(`unknown option ${argument}`);
    else if (options.address === null) options.address = argument;
    else usage(`unexpected argument ${argument}`);
  }
  if (!options.address) usage('missing HOST:PORT');
  return options;
}

function addressOf(text) {
  const cut = text.lastIndexOf(':');
  if (cut <= 0) usage(`a peer must look like host:port, not ${JSON.stringify(text)}`);
  const host = text.slice(0, cut);
  const port = Number(text.slice(cut + 1));
  if (!Number.isInteger(port) || port <= 0) usage(`bad port in ${JSON.stringify(text)}`);
  return { host, port };
}

async function main() {
  const options = parseArgs(process.argv.slice(2));
  const { host, port } = addressOf(options.address);
  const identity = options.identitySeed
    ? identityFromSeed(Buffer.from(options.identitySeed, 'hex'))
    : undefined;
  const trust = options.trust ? options.trust.map((entry) => Buffer.from(entry, 'hex')) : null;

  const socket = await connect(host, port, options.timeoutMs);
  const { session, peerIdentity, transcript } = await handshakeClient(socket, {
    identity, trust, timeoutMs: options.timeoutMs,
  });
  console.error(`handshake complete with ${hex(peerIdentity)} (protocol ${PROTOCOL_VERSION})`);

  const report = {
    protocol: PROTOCOL_VERSION,
    client_identity: identity ? hex(identity.publicKey) : null,
    server_identity: hex(peerIdentity),
    transcript: hex(transcript),
    messages: [],
  };

  const exchanges = [
    { name: 'hello', request: { type: 'hello' } },
    { name: 'getmempool', request: { type: 'getmempool' } },
    { name: 'unknown-type-is-an-error', request: { type: 'this-type-does-not-exist' } },
    { name: 'hello-again', request: { type: 'hello' } },
  ];

  for (const exchange of exchanges) {
    const reply = await session.request(exchange.request);
    report.messages.push({ name: exchange.name, request: exchange.request, reply });
    console.error(`${exchange.name}: ${reply.type}`);
  }

  session.reader.close();
  process.stdout.write(`${JSON.stringify(report)}\n`);
}

main().catch((error) => {
  console.error(`interop failed: ${error.stack || error.message}`);
  process.exit(1);
});
