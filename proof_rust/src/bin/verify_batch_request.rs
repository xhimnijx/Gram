//! Batch verifier as a subprocess: read N proofs, answer N verdicts, in one process.
//!
//! Why this exists
//! ---------------
//! `verify_request` verifies one proof per process. A block carries up to eight proofs, so the
//! node pays Python serialisation of the public keys, the matrix and a 1024-member ring, plus a
//! process start, once *per proof*. The keys and the matrix do not change between proofs of the
//! same parameter set, so a batch request carries them once and the proofs are checked
//! concurrently. There is no algebraic batching: every stage of a verification depends on that
//! proof's own challenge, so the shared work is exactly the decode and the setup (see
//! `verifier.rs` and `bench_batch`).
//!
//! Request layout, all little-endian:
//!
//! ```text
//! magic        : 8 bytes, b"RADIXVB1"
//! header       : u32 depth | u32 rows | u32 cols | u32 kappa | u32 width
//!                | u32 range_count | u32 carry_count | u32 proof_count | u32 reserved (0)
//! rows0        : kappa * width polys
//! rows         : (rows + 2*depth + 1) * width polys
//! range_rows   : range_count * width polys
//! carry_rows   : carry_count * width polys
//! matrix       : rows * cols polys
//! per proof    : u32 message_len | message
//!                ring : 32^depth * rows polys
//!                u32 relation_count
//!                  per relation: u32 weight_count | weight_count polys
//!                                | weight_count * i32 positions
//!                                | u8 has_constant | optional constant poly
//!                u32 proof_len | proof bytes
//! ```
//!
//! Verdicts are printed one per line, in request order: `1` verified, `0` did not. A proof whose
//! bytes cannot be decoded is `0`, not a request error: one malformed proof in a block must not
//! hide the verdicts of the others. Exit code 2 means the *request* was malformed (bad magic,
//! truncated, wrong shape), matching `verify_request`'s distinction between "the proof is wrong"
//! and "the input was wrong".
//!
//! Usage:
//!     verify_batch_request <request.bin> [--threads N] [--stats]
//!
//! `--threads 0` (default) uses the machine's available parallelism. `--stats` prints one JSON
//! line to stderr with wall-clock totals and, for the first decodable proof, the time spent in
//! each verifier stage. Verdicts on stdout do not depend on `--threads` or `--stats`.

use radix_lattice::codec::{decode_poly, ProofWire};
use radix_lattice::statement::{commitment_count, masking_width, Keys, Statement, CHALLENGE_DIM};
use radix_lattice::verifier::{
    verify_batch, verify_observed, BatchEntry, BatchItem, LinearRelation,
};
use radix_lattice::{Poly, D, SLOTS};
use std::time::Instant;

const MAGIC: &[u8; 8] = b"RADIXVB1";

// ------------------------------------------------------------------------------------- reader
struct Reader<'a> {
    data: &'a [u8],
    cursor: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, count: usize) -> Result<&'a [u8], String> {
        let end = self
            .cursor
            .checked_add(count)
            .ok_or_else(|| "request length overflows".to_string())?;
        if end > self.data.len() {
            return Err(format!(
                "truncated request: need {count} bytes at offset {}, have {}",
                self.cursor,
                self.data.len()
            ));
        }
        let slice = &self.data[self.cursor..end];
        self.cursor = end;
        Ok(slice)
    }

    fn u32(&mut self) -> Result<u32, String> {
        let bytes = self.take(4)?;
        Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    fn i32(&mut self) -> Result<i32, String> {
        let bytes = self.take(4)?;
        Ok(i32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    fn byte(&mut self) -> Result<u8, String> {
        Ok(self.take(1)?[0])
    }

    fn poly(&mut self) -> Result<Poly, String> {
        let start = self.cursor;
        self.take(D * 4)?;
        decode_poly(self.data, start).map_err(|error| format!("malformed polynomial: {error}"))
    }

    fn polys(&mut self, count: usize) -> Result<Vec<Poly>, String> {
        let mut out = Vec::with_capacity(count);
        for _ in 0..count {
            out.push(self.poly()?);
        }
        Ok(out)
    }
}

// ------------------------------------------------------------------------------------- request
/// A parsed batch request. Owns everything the verdicts borrow, so `items()` can hand out
/// borrows without a self-referential struct.
struct Request {
    keys: Keys,
    statements: Vec<Statement>,
    proofs: Vec<Option<ProofWire>>,
    messages: Vec<Vec<u8>>,
    relations: Vec<Vec<LinearRelation>>,
    invalid_count: usize,
    /// Shape echo for the stats line; not used for verification.
    depth: usize,
    rows: usize,
}

impl Request {
    fn len(&self) -> usize {
        self.statements.len()
    }

    fn items(&self) -> Vec<BatchItem<'_>> {
        (0..self.len())
            .map(|index| match &self.proofs[index] {
                Some(proof) => BatchItem::Entry(BatchEntry {
                    statement: &self.statements[index],
                    proof,
                    message: &self.messages[index],
                    relations: &self.relations[index],
                }),
                None => BatchItem::Invalid,
            })
            .collect()
    }

    fn first_valid(&self) -> Option<BatchEntry<'_>> {
        (0..self.len()).find_map(|index| {
            self.proofs[index].as_ref().map(|proof| BatchEntry {
                statement: &self.statements[index],
                proof,
                message: &self.messages[index],
                relations: &self.relations[index],
            })
        })
    }
}

/// Decode the whole request. Every structural problem is an error (exit 2); a single proof whose
/// bytes do not decode is an `Invalid` item (verdict 0) and does not affect the others.
fn parse_request(data: &[u8]) -> Result<Request, String> {
    let mut reader = Reader { data, cursor: 0 };
    let magic = reader.take(8)?;
    if magic != MAGIC {
        return Err("not a RADIXVB1 batch request".to_string());
    }
    let depth = reader.u32()? as usize;
    let rows = reader.u32()? as usize;
    let cols = reader.u32()? as usize;
    let kappa = reader.u32()? as usize;
    let width = reader.u32()? as usize;
    let range_count = reader.u32()? as usize;
    let carry_count = reader.u32()? as usize;
    let proof_count = reader.u32()? as usize;
    let reserved = reader.u32()?;
    if reserved != 0 {
        return Err(format!("reserved header word is {reserved}, expected 0"));
    }
    if kappa != CHALLENGE_DIM {
        return Err(format!(
            "kappa is {kappa} but this build is built for CHALLENGE_DIM={CHALLENGE_DIM}"
        ));
    }
    if depth < 2 {
        return Err(format!("depth is {depth}, must be at least 2"));
    }
    if rows < 1 {
        return Err(format!("rows is {rows}, must be at least 1"));
    }
    let expected_width = masking_width(depth, rows)
        .map_err(|error| format!("the declared statement shape is invalid: {error}"))?
        as usize;
    if width != expected_width {
        return Err(format!(
            "declared width is {width}, but this shape requires {expected_width}"
        ));
    }
    if proof_count > 1_000_000 {
        return Err(format!("proof_count is {proof_count}, above any plausible batch"));
    }

    let mut rows0 = Vec::with_capacity(kappa);
    for _ in 0..kappa {
        rows0.push(reader.polys(width)?);
    }
    let mut b_rows = Vec::with_capacity(rows + 2 * depth + 1);
    for _ in 0..rows + 2 * depth + 1 {
        b_rows.push(reader.polys(width)?);
    }
    let mut range_rows = Vec::with_capacity(range_count);
    for _ in 0..range_count {
        range_rows.push(reader.polys(width)?);
    }
    let mut carry_rows = Vec::with_capacity(carry_count);
    for _ in 0..carry_count {
        carry_rows.push(reader.polys(width)?);
    }
    let mut matrix = Vec::with_capacity(rows);
    for _ in 0..rows {
        matrix.push(reader.polys(cols)?);
    }
    let keys = Keys::new(rows0, b_rows, depth, rows)
        .and_then(|keys| keys.with_range_rows(range_rows))
        .and_then(|keys| keys.with_carry_rows(carry_rows))
        .map_err(|error| format!("bad keys: {error}"))?;

    let ring_size = SLOTS.pow(depth as u32);
    let commitment = commitment_count(rows, depth) + range_count + carry_count;

    let mut statements = Vec::with_capacity(proof_count);
    let mut proofs = Vec::with_capacity(proof_count);
    let mut messages = Vec::with_capacity(proof_count);
    let mut relations = Vec::with_capacity(proof_count);
    let mut invalid_count = 0usize;

    for _ in 0..proof_count {
        let message_len = reader.u32()? as usize;
        if message_len > data.len() {
            return Err(format!("message_len {message_len} is larger than the request"));
        }
        let message = reader.take(message_len)?.to_vec();
        let mut ring = Vec::with_capacity(ring_size);
        for _ in 0..ring_size {
            ring.push(reader.polys(rows)?);
        }
        let relation_count = reader.u32()? as usize;
        if relation_count > 4096 {
            return Err(format!("relation_count {relation_count} is implausible"));
        }
        let mut entry_relations = Vec::with_capacity(relation_count);
        for _ in 0..relation_count {
            let weight_count = reader.u32()? as usize;
            if weight_count > data.len() {
                return Err(format!("relation weight_count {weight_count} is implausible"));
            }
            let mut weights = Vec::with_capacity(weight_count);
            for _ in 0..weight_count {
                weights.push(reader.poly()?);
            }
            let mut positions = Vec::with_capacity(weight_count);
            for _ in 0..weight_count {
                positions.push(reader.i32()? as i64);
            }
            let has_constant = reader.byte()?;
            let constant = if has_constant != 0 {
                Some(reader.poly()?)
            } else {
                None
            };
            entry_relations.push(LinearRelation {
                weights,
                positions,
                constant,
            });
        }
        let proof_len = reader.u32()? as usize;
        if proof_len > data.len() {
            return Err(format!("proof_len {proof_len} is larger than the request"));
        }
        let proof_bytes = reader.take(proof_len)?;

        let statement = Statement::new(matrix.clone(), ring, depth)
            .map_err(|error| format!("bad statement in the batch: {error}"))?;
        let proof = ProofWire::decode(proof_bytes, commitment, cols, width).ok();
        if proof.is_none() {
            invalid_count += 1;
        }
        statements.push(statement);
        proofs.push(proof);
        messages.push(message);
        relations.push(entry_relations);
    }
    if reader.cursor != data.len() {
        return Err(format!(
            "request has {} trailing bytes after {proof_count} proofs",
            data.len() - reader.cursor
        ));
    }
    Ok(Request {
        keys,
        statements,
        proofs,
        messages,
        relations,
        invalid_count,
        depth,
        rows,
    })
}

// -------------------------------------------------------------------------------------- main
struct Arguments {
    request: String,
    threads: usize,
    stats: bool,
}

fn parse_arguments() -> Result<Arguments, String> {
    let mut args = std::env::args().skip(1);
    let request = args.next().ok_or("a request path is required")?;
    let mut threads = 0usize;
    let mut stats = false;
    while let Some(argument) = args.next() {
        match argument.as_str() {
            "--threads" => {
                let value = args.next().ok_or("--threads needs a value")?;
                threads = value
                    .parse()
                    .map_err(|_| format!("--threads: not a non-negative integer: {value:?}"))?;
            }
            "--stats" => stats = true,
            other => return Err(format!("unknown argument {other:?}")),
        }
    }
    Ok(Arguments {
        request,
        threads,
        stats,
    })
}

fn main() {
    let arguments = match parse_arguments() {
        Ok(arguments) => arguments,
        Err(error) => {
            eprintln!("verify_batch_request: {error}");
            std::process::exit(2);
        }
    };
    let data = match std::fs::read(&arguments.request) {
        Ok(data) => data,
        Err(error) => {
            eprintln!("verify_batch_request: cannot read request: {error}");
            std::process::exit(2);
        }
    };
    let started = Instant::now();
    let request = match parse_request(&data) {
        Ok(request) => request,
        Err(error) => {
            eprintln!("verify_batch_request: bad request: {error}");
            std::process::exit(2);
        }
    };
    let parsed_at = Instant::now();
    let total = request.len();
    let cores = std::thread::available_parallelism()
        .map(|value| value.get())
        .unwrap_or(1);
    let threads = if arguments.threads == 0 {
        cores
    } else {
        arguments.threads.max(1).min(total.max(1))
    };

    let items = request.items();
    let verdicts = verify_batch(&request.keys, &items, threads);
    let verified_at = Instant::now();

    // One verdict per line, request order. This text does not depend on the thread count.
    let mut text = String::with_capacity(total * 2);
    for verdict in &verdicts {
        text.push(if *verdict { '1' } else { '0' });
        text.push('\n');
    }
    print!("{text}");

    if arguments.stats {
        // Profile the first decodable proof on this thread. Its stage split is what says whether
        // there is any algebraic work a batch check could amortise (there is not: every stage
        // after `units` depends on that proof's own challenge).
        let mut stage_times: Vec<(&'static str, f64)> = Vec::new();
        let mut last = Instant::now();
        if let Some(entry) = request.first_valid() {
            let _ = verify_observed(
                &request.keys,
                entry.statement,
                entry.proof,
                entry.message,
                entry.relations,
                &mut |name| {
                    let now = Instant::now();
                    stage_times.push((name, now.duration_since(last).as_secs_f64() * 1000.0));
                    last = now;
                },
            );
        }
        let detail = stage_times
            .iter()
            .map(|(name, milliseconds)| format!("{{\"stage\":{name:?},\"ms\":{milliseconds:.3}}}"))
            .collect::<Vec<_>>()
            .join(",");
        let parse_ms = (parsed_at - started).as_secs_f64() * 1000.0;
        let verify_ms = (verified_at - parsed_at).as_secs_f64() * 1000.0;
        eprintln!(
            "{{\"cores\":{cores},\"threads\":{threads},\"items\":{total},\"invalid\":{},\
             \"depth\":{},\"rows\":{},\"parse_ms\":{parse_ms:.3},\"verify_ms\":{verify_ms:.3},\
             \"stages\":[{detail}]}}",
            request.invalid_count, request.depth, request.rows,
        );
    }
}
