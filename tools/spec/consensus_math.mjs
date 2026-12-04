// An independent implementation of this chain's **consensus arithmetic**, in JavaScript from
// `docs/CONSENSUS.md` and `docs/LWMA-REVIEW.md`, checked against the committed `consensus-v1.json` vectors.
//
// This is the part of C-15's "agrees on all vectors" clause that no third implementation had: the emission
// schedule, the miner/treasury split, block work, median time past, and the LWMA difficulty rule with both D13 input
// guards. Everything here is pure integer arithmetic -- no cryptography -- so a second implementation is cheap and a
// transcription error is exactly the kind of thing a second implementation catches.
//
// Deliberately BigInt throughout: `MAX_TARGET = 2^64 - 1` and `WORK_UNIT // target = 2^256 / target` do not fit in a
// JavaScript Number, and the rounding section exists because a float spelling of the target formula disagreed with
// the integer one on ~35% of realistic inputs (AUDIT-2 M-5). The vector JSON stores `MAX_TARGET` as a JSON number,
// which JavaScript cannot represent exactly, so the `work` section's targets are read from the raw text as decimal
// strings (the one place the JSON reader is bypassed, and it is named here rather than hidden).
//
// Usage: node tools/spec/consensus_math.mjs [--vectors PATH] [--json]
// Exit: 0 every vector agrees; 1 a vector disagrees; 2 the checker could not run meaningfully.

import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import path from "node:path";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const REPO = path.resolve(HERE, "..", "..");

const GENESIS_TARGET = 1n << 50n;
const GENESIS_TIME = 1_700_000_000;
const BOOTSTRAP_BLOCKS = 4_000;
const BOOTSTRAP_STEP = 100;
const TARGET_INTERVAL = 120;
const SOLVE_CLAMP = 6;
const LWMA_WINDOW = 90;
const MEDIAN_WINDOW = 11;
const MIN_TARGET = 1n << 32n;
const MAX_TARGET = (1n << 64n) - 1n;
const WORK_UNIT = 1n << 256n;
const INITIAL_REWARD_ATOMS = 2_000;
const TAIL_REWARD_ATOMS = 60;
const DECAY_BLOCKS = 525_600;
const TAIL_END_BLOCKS = 1_000_104;
const TREASURY_BPS = 1_000;

const checks = [];
const failures = [];

function check(kind, name, expected, actual) {
  if (expected === actual) {
    checks.push({ kind, name });
  } else {
    checks.push({ kind, name });
    failures.push({ kind, name, expected: String(expected).slice(0, 120), actual: String(actual).slice(0, 120) });
  }
}

class CheckerError extends Error {}

function big(value) {
  return typeof value === "bigint" ? value : BigInt(value);
}

// ------------------------------------------------------------------ emission and the reward split
function emission(height) {
  if (height < 0) throw new CheckerError("height must not be negative");
  if (height >= TAIL_END_BLOCKS) return 0n;
  if (height >= DECAY_BLOCKS) return big(TAIL_REWARD_ATOMS);
  const span = INITIAL_REWARD_ATOMS - TAIL_REWARD_ATOMS;
  return big(INITIAL_REWARD_ATOMS) - (big(span) * big(height)) / big(DECAY_BLOCKS);
}

function splitReward(height) {
  const total = emission(height);
  const treasury = (total * big(TREASURY_BPS)) / 10_000n;
  return { miner: total - treasury, treasury };
}

function blockReward(height, fees) {
  const split = splitReward(height);
  return { miner: split.miner + (fees > 0 ? big(fees) : 0n), treasury: split.treasury };
}

// ------------------------------------------------------------------------------------- work and median
function blockWork(target) {
  const value = big(target);
  if (value <= 0n) return 0n;
  return WORK_UNIT / value;
}

function medianTimePast(timestamps) {
  const recent = timestamps.slice(-MEDIAN_WINDOW).map(Number).sort((left, right) => left - right);
  if (recent.length === 0) return 0;
  return recent[Math.floor(recent.length / 2)];
}

// ------------------------------------------------------------------------------------ the LWMA rule
function bootstrapTarget(nextHeight) {
  if (nextHeight >= BOOTSTRAP_BLOCKS) return null;
  const halvings = Math.floor(nextHeight / BOOTSTRAP_STEP);
  const scheduled = GENESIS_TARGET >> BigInt(halvings);
  return scheduled < MIN_TARGET ? MIN_TARGET : scheduled;
}

// `blocks` is the chain from genesis: { timestamp, target }. `next_target` is asked of the tip.
function nextTarget(blocks) {
  if (blocks.length < 2) return GENESIS_TARGET;
  const window = Math.min(LWMA_WINDOW, blocks.length - 1);
  const history = blocks.slice(-(window + 1));
  let weighted = 0n;
  let weights = 0n;
  let previous = history[0].timestamp;
  for (let position = 1; position <= window; position += 1) {
    // D13 monotone sanitisation: a timestamp not strictly after its predecessor becomes previous + 1.
    const current = Math.max(history[position].timestamp, previous + 1);
    const solve = Math.min(SOLVE_CLAMP * TARGET_INTERVAL, current - previous);
    weighted += big(position) * big(solve);
    weights += big(position);
    previous = current;
  }
  const base = big(history[history.length - 1].target);
  const scaled = weights > 0n ? (base * weighted) / (weights * big(TARGET_INTERVAL)) : base / 2n;
  let clamped = scaled;
  if (clamped < base / 2n) clamped = base / 2n;
  if (clamped > base * 2n) clamped = base * 2n;
  if (clamped < MIN_TARGET) clamped = MIN_TARGET;
  if (clamped > MAX_TARGET) clamped = MAX_TARGET;
  const schedule = bootstrapTarget(blocks.length);
  if (schedule !== null && clamped > schedule) clamped = schedule;
  return clamped;
}

// ------------------------------------------------------------------------------- chain constructions
function mineDifficultyCase(spacing, count) {
  const chain = [{ timestamp: GENESIS_TIME, target: GENESIS_TARGET }];
  const targets = [];
  let stamp = GENESIS_TIME;
  for (let mined = 0; mined < count; mined += 1) {
    stamp += spacing;
    const target = nextTarget(chain);
    chain.push({ timestamp: stamp, target });
    targets.push(target);
  }
  const cumulativeWork = chain.reduce((total, block) => total + blockWork(block.target), 0n);
  return { targets, nextTarget: nextTarget(chain), cumulativeWork };
}

function syntheticChain(tipTarget, fillerBlocks, intervals) {
  const chain = [{ timestamp: GENESIS_TIME, target: big(tipTarget) }];
  let stamp = GENESIS_TIME;
  for (let filled = 0; filled < fillerBlocks; filled += 1) {
    stamp += TARGET_INTERVAL;
    chain.push({ timestamp: stamp, target: big(tipTarget) });
  }
  for (const interval of intervals) {
    stamp += Number(interval);
    chain.push({ timestamp: stamp, target: big(tipTarget) });
  }
  return chain;
}

// The `work` vectors include MAX_TARGET as a JSON number, which JavaScript rounds; read them as strings.
function workVectorsFromRaw(raw) {
  const start = raw.indexOf('"work"');
  if (start < 0) return null;
  const open = raw.indexOf("[", start);
  const close = raw.indexOf("]", open);
  const section = raw.slice(open, close);
  const targets = [...section.matchAll(/"target":\s*(\d+)/g)].map((match) => BigInt(match[1]));
  const works = [...section.matchAll(/"work":\s*"(\d+)"/g)].map((match) => BigInt(match[1]));
  return targets.map((target, index) => ({ target, work: works[index] }));
}

// ------------------------------------------------------------------------------------------ driver
const argv = process.argv.slice(2);
let vectorsPath = path.join(REPO, "docs", "vectors", "consensus-v1.json");
let asJson = false;
for (let index = 0; index < argv.length; index += 1) {
  if (argv[index] === "--vectors") {
    vectorsPath = path.resolve(argv[index + 1]);
    index += 1;
  } else if (argv[index] === "--json") {
    asJson = true;
  } else {
    console.error(`unknown argument: ${argv[index]}`);
    process.exit(2);
  }
}

let raw;
let vectors;
try {
  raw = readFileSync(vectorsPath, "utf8");
  vectors = JSON.parse(raw);
} catch (error) {
  console.error(`the checker could not run meaningfully: ${error.message}`);
  process.exit(2);
}

try {
  if (!vectors.emission) throw new CheckerError("missing emission vectors");
  for (const entry of vectors.emission) {
    check("emission", `height ${entry.height}`, big(entry.atoms), emission(entry.height));
  }

  if (!vectors.rewards) throw new CheckerError("missing reward vectors");
  for (const entry of vectors.rewards) {
    const split = blockReward(entry.height, entry.fees);
    check("reward", `miner h${entry.height} f${entry.fees}`, big(entry.miner), split.miner);
    check("reward", `treasury h${entry.height} f${entry.fees}`, big(entry.treasury), split.treasury);
  }

  const works = workVectorsFromRaw(raw);
  if (works === null || works.length === 0) throw new CheckerError("missing work vectors");
  for (const entry of works) {
    check("work", `target ${entry.target}`, entry.work, blockWork(entry.target));
  }

  if (!vectors.median) throw new CheckerError("missing median vectors");
  for (const entry of vectors.median) {
    check("median", entry.name, entry.median, medianTimePast(entry.timestamps));
  }

  if (!vectors.difficulty) throw new CheckerError("missing difficulty vectors");
  for (const entry of vectors.difficulty) {
    const result = mineDifficultyCase(entry.spacing, entry.targets.length);
    check("difficulty", `${entry.name} targets`, entry.targets.map(String).join(","), result.targets.map(String).join(","));
    check("difficulty", `${entry.name} next`, big(entry.next_target), result.nextTarget);
    check("difficulty", `${entry.name} work`, BigInt(entry.cumulative_work), result.cumulativeWork);
  }

  if (!vectors.difficulty_rounding) throw new CheckerError("missing difficulty_rounding vectors");
  for (const entry of vectors.difficulty_rounding) {
    const chain = syntheticChain(entry.tip_target, entry.filler_blocks, entry.intervals);
    const expected = big(entry.integer_target ?? entry.next_target);
    check("rounding", entry.name ?? "integer_rounding", expected, nextTarget(chain));
  }

  if (!vectors.difficulty_guards) throw new CheckerError("missing difficulty_guards vectors");
  for (const [name, entry] of Object.entries(vectors.difficulty_guards)) {
    if (name === "note") continue;
    if (name === "time_warp_1_in_6") {
      // A seed chain, then the recorded timestamps/targets: the rule is asked for the next target.
      const chain = [{ timestamp: GENESIS_TIME, target: big(entry.seed_target) }];
      let stamp = GENESIS_TIME;
      for (let filled = 1; filled < entry.seed_blocks; filled += 1) {
        stamp += Number(entry.seed_interval);
        chain.push({ timestamp: stamp, target: big(entry.seed_target) });
      }
      entry.timestamps.forEach((timestamp, index) => {
        chain.push({ timestamp: Number(timestamp), target: big(entry.targets[index]) });
      });
      check("guard", name, big(entry.next_target), nextTarget(chain));
      continue;
    }
    const chain = syntheticChain(entry.tip_target, entry.filler_blocks, entry.intervals);
    check("guard", name, big(entry.next_target), nextTarget(chain));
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
const kinds = [...new Set(checks.map((entry) => entry.kind))].sort();
if (asJson) {
  console.log(JSON.stringify({ checks: checks.length, passed, failed: failures.length, kinds, failures }, null, 2));
} else if (failures.length === 0) {
  console.log(`consensus arithmetic agrees: ${passed}/${checks.length} checks across ${kinds.join(", ")}`);
} else {
  console.error(`consensus arithmetic disagrees: ${failures.length} of ${checks.length} checks failed`);
  for (const failure of failures.slice(0, 12)) {
    console.error(`  ${failure.kind} ${failure.name}: expected ${failure.expected}, got ${failure.actual}`);
  }
}
process.exit(failures.length === 0 ? 0 : 1);
