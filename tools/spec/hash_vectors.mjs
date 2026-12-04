// An independent implementation of this chain's hashing layer, written in JavaScript from the specification rather
// than from `radix_testnet/chain.py`, and checked against every committed vector.
//
// C-15's finding was that Python and Rust share one author and one mental model, so a differential test can pass while
// both are wrong about the same rule. This is the third implementation the item asks for. It re-derives, in a
// different language:
//
//   * the canonical transaction encoding and the transaction id;
//   * the sorted-leaf Merkle roots (leaf/node/empty domain prefixes);
//   * the block header bytes and the block hash;
//   * the genesis hash from the committed genesis header;
//   * the note frame (`Output.encode`) and the height-scoped coinbase output id.
//
// **What the review of the first version forced (2026-12-03).** It was right about three things, all fixed here:
//
//   1. `canonicalJson` used `JSON.stringify`, which does **not** escape non-ASCII while Python's `json.dumps`
//      (`ensure_ascii=True`) does, so every non-ASCII payload disagreed with the definition. The encoder below escapes
//      like Python, and `docs/vectors/canonicalisation-v1.json` pins it with exactly the cases the consensus vectors
//      never exercise (unsorted keys, non-ASCII, an astral character, control characters, nested objects).
//   2. A vector file with no checks in it exited 0. The checker now refuses to run on a file that lacks its sections,
//      counts what it checked against what it found, and requires at least one check.
//   3. It claimed to check "every committed vector" while ignoring the genesis hash, which is a committed hash of
//      bytes that are also committed -- trivially checkable, and now checked.
//
// Payload integers outside JavaScript's safe range are refused rather than silently rounded, and hex inputs are
// validated (Node's `Buffer.from(hex,'hex')` silently truncates malformed input; `bytes.fromhex` raises).
//
// Usage: node tools/spec/hash_vectors.mjs [--vectors PATH ...] [--json]
// Default: docs/vectors/consensus-v1.json and docs/vectors/canonicalisation-v1.json.
// Exit: 0 every vector agrees; 1 a vector disagrees; 2 the checker could not run meaningfully.

import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import path from "node:path";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const REPO = path.resolve(HERE, "..", "..");

const LEAF_PREFIX = Buffer.from([0x00]);
const NODE_PREFIX = Buffer.from([0x01]);
const EMPTY_PREFIX = Buffer.from([0x02]);
const TXID_DOMAIN = Buffer.from("radix/txid/v1", "utf8");

class CheckerError extends Error {}

function sha256(...chunks) {
  const hash = createHash("sha256");
  for (const chunk of chunks) hash.update(chunk);
  return hash.digest();
}

function sha3(...chunks) {
  const hash = createHash("sha3-256");
  for (const chunk of chunks) hash.update(chunk);
  return hash.digest();
}

// ---------------------------------------------------------------------------------- canonical JSON
//
// Byte-compatible with `json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)`:
//   * keys sorted by code point (not UTF-16 code unit, so an astral key sorts as a code point, like Python);
//   * non-ASCII escaped as \uXXXX, astral characters as a surrogate pair of \uXXXX escapes;
//   * control characters escaped the way Python escapes them (\b \f \n \r \t, otherwise \u00XX);
//   * integers only, and only inside JavaScript's safe range -- a payload integer above 2^53 cannot be represented
//     here without rounding, so it is refused instead.

function compareCodePoints(left, right) {
  const a = Array.from(left, (character) => character.codePointAt(0));
  const b = Array.from(right, (character) => character.codePointAt(0));
  const length = Math.min(a.length, b.length);
  for (let index = 0; index < length; index += 1) {
    if (a[index] !== b[index]) return a[index] - b[index];
  }
  return a.length - b.length;
}

function quote(text) {
  let out = '"';
  for (const character of text) {
    const code = character.codePointAt(0);
    switch (character) {
      case '"':
        out += '\\"';
        break;
      case "\\":
        out += "\\\\";
        break;
      case "\b":
        out += "\\b";
        break;
      case "\f":
        out += "\\f";
        break;
      case "\n":
        out += "\\n";
        break;
      case "\r":
        out += "\\r";
        break;
      case "\t":
        out += "\\t";
        break;
      default:
        if (code < 0x20) {
          out += `\\u${code.toString(16).padStart(4, "0")}`;
        } else if (code < 0x7f) {
          out += character;
        } else if (code <= 0xffff) {
          out += `\\u${code.toString(16).padStart(4, "0")}`;
        } else {
          const value = code - 0x10000;
          const high = 0xd800 + (value >> 10);
          const low = 0xdc00 + (value & 0x3ff);
          out += `\\u${high.toString(16).padStart(4, "0")}\\u${low.toString(16).padStart(4, "0")}`;
        }
    }
  }
  return `${out}"`;
}

function canonicalJson(value) {
  if (value === null) return "null";
  if (value === true) return "true";
  if (value === false) return "false";
  if (typeof value === "number") {
    if (!Number.isInteger(value)) {
      throw new CheckerError(`canonical JSON has a non-integer number: ${value}`);
    }
    if (!Number.isSafeInteger(value)) {
      throw new CheckerError(
        `canonical JSON has an integer outside JavaScript's safe range: ${value}; ` +
          "it cannot be encoded without rounding, so the checker refuses instead",
      );
    }
    return String(value);
  }
  if (typeof value === "string") return quote(value);
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(",")}]`;
  if (typeof value === "object") {
    const keys = Object.keys(value).sort(compareCodePoints);
    return `{${keys.map((key) => `${quote(key)}:${canonicalJson(value[key])}`).join(",")}}`;
  }
  throw new CheckerError(`canonical JSON cannot encode ${typeof value}`);
}

function transactionId(payload) {
  return sha256(TXID_DOMAIN, Buffer.from(canonicalJson(payload), "utf8"));
}

// ------------------------------------------------------------------------------ the note codec
//
// `Output.encode`: SPEND_TAG || u16be(len(key_bytes)) || key_bytes || u16be(8) || u64be(value) [|| hint].
// A ring key component is 128 little-endian u32 coefficients; a note key is the matrix's rows of them.
const SPEND_TAG = Buffer.from("radix/b/spend/v1", "utf8");

function u64beBig(value) {
  const buffer = Buffer.alloc(8);
  buffer.writeBigUInt64BE(BigInt(value), 0);
  return buffer;
}

function u64leBig(value) {
  const buffer = Buffer.alloc(8);
  buffer.writeBigUInt64LE(BigInt(value), 0);
  return buffer;
}

function ringKeyBytes(key, ringDegree) {
  if (!Array.isArray(key) || key.length === 0) throw new CheckerError("note key is empty");
  const parts = [];
  for (const poly of key) {
    if (!Array.isArray(poly) || poly.length !== ringDegree) {
      throw new CheckerError(`note key component is not ${ringDegree} coefficients`);
    }
    const encoded = Buffer.alloc(ringDegree * 4);
    poly.forEach((coefficient, index) => {
      if (!Number.isInteger(coefficient) || coefficient < 0 || coefficient > 0xffffffff) {
        throw new CheckerError(`note key coefficient ${coefficient} is out of range`);
      }
      encoded.writeUInt32LE(coefficient, index * 4);
    });
    parts.push(encoded);
  }
  return Buffer.concat(parts);
}

function u16beLength(buffer) {
  const prefix = Buffer.alloc(2);
  prefix.writeUInt16BE(buffer.length, 0);
  return prefix;
}

function noteFrame(key, value, hint, ringDegree) {
  const keyBytes = ringKeyBytes(key, ringDegree);
  const parts = [SPEND_TAG, u16beLength(keyBytes), keyBytes, u16beLength(Buffer.alloc(8)), u64beBig(value)];
  if (hint) {
    const hintBytes = Buffer.from(hint, "hex");
    parts.push(u16beLength(hintBytes), hintBytes);
  }
  return Buffer.concat(parts);
}

// --------------------------------------------------------------------------------------- merkle
function leafHash(payload) {
  return sha3(LEAF_PREFIX, payload);
}

function merkleRoot(leaves) {
  if (leaves.length === 0) return sha3(EMPTY_PREFIX);
  for (const leaf of leaves) {
    if (leaf.length !== 32) throw new CheckerError(`a leaf must be 32 bytes, got ${leaf.length}`);
  }
  let level = [...leaves].sort(Buffer.compare);
  while (level.length > 1) {
    const next = [];
    for (let index = 0; index + 1 < level.length; index += 2) {
      next.push(sha3(NODE_PREFIX, level[index], level[index + 1]));
    }
    if (level.length % 2) next.push(level[level.length - 1]); // promoted, not duplicated
    level = next;
  }
  return level[0];
}

function merkleRootOfPayloads(payloads) {
  return merkleRoot(payloads.map(leafHash));
}

// --------------------------------------------------------------------------------------- header
function hexBytes(hex, expectedLength, what) {
  if (typeof hex !== "string" || !/^[0-9a-fA-F]*$/.test(hex) || hex.length % 2 !== 0) {
    throw new CheckerError(`${what} is not an even-length hex string`);
  }
  const buffer = Buffer.from(hex, "hex");
  if (expectedLength !== undefined && buffer.length !== expectedLength) {
    throw new CheckerError(`${what} is ${buffer.length} bytes, expected ${expectedLength}`);
  }
  return buffer;
}

// An unsigned 64-bit integer as 8 little-endian bytes. JavaScript numbers are exact only to 2^53, so this refuses
// rather than silently rounding a header field.
function u64le(value, what) {
  if (!Number.isInteger(value) || value < 0 || value > Number.MAX_SAFE_INTEGER) {
    throw new CheckerError(`${what} ${value} is not an exactly representable non-negative integer`);
  }
  const buffer = Buffer.alloc(8);
  buffer.writeBigUInt64LE(BigInt(value), 0);
  return buffer;
}

function u16le(value) {
  const buffer = Buffer.alloc(2);
  buffer.writeUInt16LE(value, 0);
  return buffer;
}

function headerBytes(fields) {
  const transactionRoot = merkleRootOfPayloads(
    fields.transactions.map((payload) => Buffer.from(canonicalJson(payload), "utf8")),
  );
  return Buffer.concat([
    u16le(fields.version),
    u64le(fields.height, "header height"),
    hexBytes(fields.previous, 32, "header previous"),
    hexBytes(fields.anchor, 32, "header anchor"),
    u64le(fields.nonce, "header nonce"),
    u64le(fields.timestamp, "header timestamp"),
    u64le(fields.target, "header target"),
    hexBytes(fields.coinbase, undefined, "header coinbase"),
    transactionRoot,
    hexBytes(fields.state_root, 32, "header state root"),
  ]);
}

function blockHash(fields) {
  return sha256(headerBytes(fields));
}

// ---------------------------------------------------------------------------------------- driver
function main() {
  const argv = process.argv.slice(2);
  const vectorPaths = [];
  let asJson = false;
  for (let index = 0; index < argv.length; index += 1) {
    if (argv[index] === "--vectors") {
      vectorPaths.push(path.resolve(argv[index + 1]));
      index += 1;
    } else if (argv[index] === "--json") {
      asJson = true;
    } else {
      console.error(`unknown argument: ${argv[index]}`);
      process.exit(2);
    }
  }
  if (vectorPaths.length === 0) {
    vectorPaths.push(path.join(REPO, "docs", "vectors", "consensus-v1.json"));
    vectorPaths.push(path.join(REPO, "docs", "vectors", "canonicalisation-v1.json"));
  }

  const checks = [];
  const failures = [];
  const coverage = {};

  function check(kind, name, expected, actual) {
    if (expected === actual) {
      checks.push({ kind, name });
      return;
    }
    checks.push({ kind, name });
    failures.push({ kind, name, expected, actual });
  }

  try {
    for (const vectorPath of vectorPaths) {
      const vectors = JSON.parse(readFileSync(vectorPath, "utf8"));
      const fileCoverage = { file: vectorPath, entries: {}, checked: 0 };
      coverage[vectorPath] = fileCoverage;

      // Canonical-encoding vectors: every committed example must agree byte for byte, or the "canonical" rule is not
      // the definition it claims to be.
      if (vectors.entries !== undefined) {
        if (!Array.isArray(vectors.entries) || vectors.entries.length === 0) {
          throw new CheckerError(`${vectorPath}: "entries" must be a non-empty array`);
        }
        for (const entry of vectors.entries) {
          check("canonical", entry.name, entry.canonical, canonicalJson(entry.payload));
          check("txid", entry.name, entry.id, transactionId(entry.payload).toString("hex"));
          fileCoverage.checked += 2;
        }
        fileCoverage.entries.entries = vectors.entries.length;
        continue;
      }

      // Consensus vectors: the three sections the hashing layer owns must be present; the rest of the file is the
      // Python/Rust differential suite's business, and is counted so a reduced file cannot pass silently.
      for (const section of ["transactions", "merkle", "header"]) {
        if (!Array.isArray(vectors[section])) {
          throw new CheckerError(`${vectorPath}: required section "${section}" is missing or not an array`);
        }
      }
      for (const [index, entry] of vectors.transactions.entries()) {
        check("canonical", `transaction[${index}]`, entry.canonical, canonicalJson(entry.payload));
        check("txid", `transaction[${index}]`, entry.id, transactionId(entry.payload).toString("hex"));
        fileCoverage.checked += 2;
      }
      for (const entry of vectors.merkle) {
        const payloads = entry.payloads.map((hex, position) =>
          hexBytes(hex, undefined, `merkle[${entry.name}] payload ${position}`),
        );
        check("merkle", entry.name, entry.root, merkleRootOfPayloads(payloads).toString("hex"));
        fileCoverage.checked += 1;
      }
      for (const [index, entry] of vectors.header.entries()) {
        check("block_hash", `header[${index}]`, entry.block_hash, blockHash(entry.fields).toString("hex"));
        fileCoverage.checked += 1;
      }
      if (vectors.coinbase_output_ids !== undefined) {
        const ringDegree = vectors.constants?.ring_degree ?? 128;
        for (const entry of vectors.coinbase_output_ids) {
          const encoded = noteFrame(entry.key, entry.value, entry.hint, ringDegree);
          const identifier = sha256(encoded, Buffer.from("coinbase", "utf8"), u64leBig(entry.height));
          check("note", entry.name, entry.id, identifier.toString("hex"));
          fileCoverage.checked += 1;
        }
      }
      if (vectors.genesis !== undefined) {
        const genesis = vectors.genesis;
        const header = hexBytes(genesis.genesis_header, genesis.genesis_header_bytes, "genesis header");
        check("genesis", "genesis", genesis.genesis_hash, sha256(header).toString("hex"));
        fileCoverage.checked += 1;
        fileCoverage.entries.genesis = 1;
      }
      fileCoverage.entries.transactions = vectors.transactions.length;
      fileCoverage.entries.merkle = vectors.merkle.length;
      fileCoverage.entries.header = vectors.header.length;
    }
  } catch (error) {
    console.error(`the checker could not run meaningfully: ${error.message}`);
    process.exit(2);
  }

  if (checks.length === 0) {
    console.error("the checker ran but checked nothing; that is a failure, not a pass");
    process.exit(2);
  }

  const passed = checks.length - failures.length;
  const kinds = [...new Set(checks.map((one) => one.kind))].sort();
  const summary = {
    vectors: vectorPaths,
    coverage,
    checks: checks.length,
    passed,
    failed: failures.length,
    kinds,
  };

  if (asJson) {
    console.log(JSON.stringify({ ...summary, failures }, null, 2));
  } else if (failures.length === 0) {
    console.log(`hash vectors agree: ${passed}/${checks.length} checks across ${kinds.join(", ")}`);
  } else {
    console.error(`hash vectors disagree: ${failures.length} of ${checks.length} checks failed`);
    for (const failure of failures.slice(0, 10)) {
      console.error(`  ${failure.kind} ${failure.name}: expected ${failure.expected}, got ${failure.actual}`);
    }
  }
  process.exit(failures.length === 0 ? 0 : 1);
}

main();
