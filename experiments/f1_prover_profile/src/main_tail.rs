// ---------------------------------------------------------------- F-1 profile main
//
// Appended to the generated `lib.rs` by make_profile_sources.py. It reads a real
// proving request (the same file format `prove_request.exe` reads), runs the
// instrumented prover on it, and prints one JSON object with:
//
//   * per-run wall time, attempt count, in-process verification result;
//   * per-stage nanoseconds and per-stage ring-multiplication counts;
//   * allocation count / bytes / peak live bytes for one proof (counting allocator);
//   * primitive microbenchmarks on the same statement, including a hot-cache and a
//     cold-cache multiplication, so the compute-bound and memory-bound components can
//     be separated.
//
// The JSON is consumed by experiments/f1_prover_profile.py.

use std::time::Instant;

use crate::codec::decode_poly;
use crate::profiled::{prove as prove_profiled, Attempts, Rng};
use crate::statement::{Keys, Statement, CHALLENGE_DIM};
use crate::verifier::verify;
// Poly / D / Q / SLOTS are crate-root items (inherited from the generated lib.rs copy),
// so referring to them here needs no import.

#[global_allocator]
static ALLOCATOR: crate::profile::CountingAllocator = crate::profile::CountingAllocator;

struct Shape {
    depth: usize,
    rows: usize,
    cols: usize,
    kappa: usize,
    width: usize,
    index: usize,
    message_len: usize,
    range_count: usize,
    carry_count: usize,
    request_bytes: usize,
}

struct Reader<'a> {
    data: &'a [u8],
    cursor: usize,
}

impl<'a> Reader<'a> {
    fn u32(&mut self) -> u32 {
        let value = u32::from_le_bytes([
            self.data[self.cursor],
            self.data[self.cursor + 1],
            self.data[self.cursor + 2],
            self.data[self.cursor + 3],
        ]);
        self.cursor += 4;
        value
    }

    fn bytes(&mut self, count: usize) -> &'a [u8] {
        let slice = &self.data[self.cursor..self.cursor + count];
        self.cursor += count;
        slice
    }

    fn poly(&mut self) -> Poly {
        let poly = decode_poly(self.data, self.cursor).expect("poly");
        self.cursor += D * 4;
        poly
    }

    fn polys(&mut self, count: usize) -> Vec<Poly> {
        (0..count).map(|_| self.poly()).collect()
    }
}

struct Request {
    keys: Keys,
    statement: Statement,
    secret: Vec<Poly>,
    index: usize,
    message: Vec<u8>,
    shape: Shape,
}

fn parse_request(path: &str) -> Request {
    let data = std::fs::read(path).expect("read request");
    let mut reader = Reader { data: &data, cursor: 0 };

    let depth = reader.u32() as usize;
    let rows = reader.u32() as usize;
    let cols = reader.u32() as usize;
    let kappa = reader.u32() as usize;
    let width = reader.u32() as usize;
    let index = reader.u32() as usize;
    let message_len = reader.u32() as usize;
    let range_count = reader.u32() as usize;
    let carry_count = reader.u32() as usize;
    let shape = Shape {
        depth, rows, cols, kappa, width, index, message_len, range_count, carry_count,
        request_bytes: data.len(),
    };
    assert_eq!(kappa, CHALLENGE_DIM, "kappa must match the manifest");
    let message = reader.bytes(message_len).to_vec();

    let mut rows0 = Vec::with_capacity(kappa);
    for _ in 0..kappa {
        rows0.push(reader.polys(width));
    }
    let mut b_rows = Vec::with_capacity(rows + 2 * depth + 1);
    for _ in 0..rows + 2 * depth + 1 {
        b_rows.push(reader.polys(width));
    }
    let mut range_rows = Vec::with_capacity(range_count);
    for _ in 0..range_count {
        range_rows.push(reader.polys(width));
    }
    let mut carry_rows = Vec::with_capacity(carry_count);
    for _ in 0..carry_count {
        carry_rows.push(reader.polys(width));
    }
    let mut matrix = Vec::with_capacity(rows);
    for _ in 0..rows {
        matrix.push(reader.polys(cols));
    }
    let ring_size = SLOTS.pow(depth as u32);
    let mut ring = Vec::with_capacity(ring_size);
    for _ in 0..ring_size {
        ring.push(reader.polys(rows));
    }
    let secret = reader.polys(cols);

    let keys = Keys::new(rows0, b_rows, depth, rows)
        .and_then(|keys| keys.with_range_rows(range_rows))
        .and_then(|keys| keys.with_carry_rows(carry_rows))
        .expect("keys");
    let statement = Statement::new(matrix, ring, depth).expect("statement");
    Request { keys, statement, secret, index, message, shape }
}

fn json_u64_array(values: &[u64]) -> String {
    let parts: Vec<String> = values.iter().map(|value| value.to_string()).collect();
    format!("[{}]", parts.join(","))
}

fn json_f64_array(values: &[f64]) -> String {
    let parts: Vec<String> = values.iter().map(|value| format!("{value:.3}")).collect();
    format!("[{}]", parts.join(","))
}

fn json_map(names: &[&str], values: &[u64]) -> String {
    let parts: Vec<String> = names
        .iter()
        .zip(values.iter())
        .map(|(name, value)| format!("\"{name}\":{value}"))
        .collect();
    format!("{{{}}}", parts.join(","))
}

fn median(mut values: Vec<f64>) -> f64 {
    values.sort_by(|left, right| left.partial_cmp(right).expect("no NaN"));
    let middle = values.len() / 2;
    if values.len() % 2 == 0 {
        (values[middle - 1] + values[middle]) / 2.0
    } else {
        values[middle]
    }
}

fn ns_to_ms(value: u64) -> f64 {
    value as f64 / 1_000_000.0
}

/// Microbenchmarks on the same statement, with real operands from it.
fn micro_benchmarks(keys: &Keys, statement: &Statement, challenge_prime: &[i64; D]) -> String {
    let mut rng = Rng::from_seed_for_tests(9_000_001);
    let left = statement.matrix[0][0];
    let right = statement.keys[123][0];

    // Hot cache: same two operands, so the whole working set stays in L1/L2.
    let rounds = 2000usize;
    let start = Instant::now();
    for _ in 0..rounds {
        std::hint::black_box(crate::mul_crt(&left, &right));
    }
    let hot_us = start.elapsed().as_secs_f64() * 1e6 / rounds as f64;

    // Cold: a 32 MiB array of polynomials (> this machine's 16 MiB L3), each multiplied
    // by the same operand. This is the memory-sensitivity measurement: the same
    // instruction sequence as the hot loop, but every operand comes from DRAM.
    let count = 32_768usize; // 32,768 x 1 KiB = 32 MiB
    let mut cold: Vec<Poly> = Vec::with_capacity(count);
    for _ in 0..count {
        let mut poly = [0u64; D];
        for value in poly.iter_mut() {
            *value = rng.next_u64() % Q;
        }
        cold.push(poly);
    }
    let start = Instant::now();
    for poly in cold.iter() {
        std::hint::black_box(crate::mul_crt(&left, poly));
    }
    let cold_us = start.elapsed().as_secs_f64() * 1e6 / count as f64;
    drop(cold);

    // The two internal transforms, separately, so `mul_crt`'s cost is attributable.
    let residues = crate::slots(&left);
    let start = Instant::now();
    for _ in 0..rounds {
        std::hint::black_box(crate::slots(&left));
    }
    let slots_us = start.elapsed().as_secs_f64() * 1e6 / rounds as f64;
    let start = Instant::now();
    for _ in 0..rounds {
        std::hint::black_box(crate::glue_crt(&residues));
    }
    let glue_us = start.elapsed().as_secs_f64() * 1e6 / rounds as f64;

    // SHAKE256: the ring digest hashes every ring key, so this is the hashing term.
    let buffer = vec![7u8; 1 << 20];
    let mut digest = [0u8; 32];
    let start = Instant::now();
    for _ in 0..8 {
        crate::sha3::shake256(&buffer, &mut digest);
    }
    let shake_mb_s = 8.0 / start.elapsed().as_secs_f64();

    // Gaussian sampling: the prover draws W x d + 13 x d mask coefficients per attempt.
    let samples = 200_000usize;
    let start = Instant::now();
    for _ in 0..samples {
        std::hint::black_box(crate::gaussian_profiled::sample(&mut rng, 30));
    }
    let gaussian_ns = start.elapsed().as_secs_f64() * 1e9 / samples as f64;

    // The dominant stage, called directly on the real statement and a real challenge.
    let lifted = crate::lift_challenge(challenge_prime);
    let start = Instant::now();
    for _ in 0..3 {
        std::hint::black_box(crate::proof::set_matrix(&lifted, statement));
    }
    let set_matrix_ms = start.elapsed().as_secs_f64() * 1e3 / 3.0;

    let start = Instant::now();
    for _ in 0..3 {
        std::hint::black_box(crate::statement::ring_digest(statement));
    }
    let ring_digest_ms = start.elapsed().as_secs_f64() * 1e3 / 3.0;

    // A dot of the prover's width (the w / commitment / a_values work).
    let row = keys.rows0[0].clone();
    let vector: Vec<Poly> = (0..row.len())
        .map(|_| {
            let mut poly = [0u64; D];
            for value in poly.iter_mut() {
                *value = rng.next_u64() % Q;
            }
            poly
        })
        .collect();
    let start = Instant::now();
    for _ in 0..20 {
        std::hint::black_box(crate::sample::dot(&row, &vector));
    }
    let dot_ms = start.elapsed().as_secs_f64() * 1e3 / 20.0;

    format!(
        "{{\"mul_crt_hot_us\":{hot_us:.3},\"mul_crt_cold_32mib_us\":{cold_us:.3},\
\"slots_us\":{slots_us:.3},\"glue_us\":{glue_us:.3},\"shake_mb_per_s\":{shake_mb_s:.1},\
\"gaussian_ns_per_sample\":{gaussian_ns:.1},\"set_matrix_ms\":{set_matrix_ms:.3},\
\"ring_digest_ms\":{ring_digest_ms:.3},\"dot_width{}_ms\":{dot_ms:.3}}}",
        keys.rows0[0].len()
    )
}

fn main() {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    if arguments.len() < 1 {
        eprintln!("usage: f1_profile <request.bin> [runs] [base_seed]");
        std::process::exit(2);
    }
    let request = parse_request(&arguments[0]);
    let runs: usize = arguments.get(1).and_then(|value| value.parse().ok()).unwrap_or(3);
    let base_seed: u64 = arguments.get(2).and_then(|value| value.parse().ok()).unwrap_or(77_000);

    // Warm up: initialises the CRT root tables, the Gaussian tables and the file cache.
    // Every measured run below is warm, which is the steady-state device cost.
    {
        let mut rng = Rng::from_seed_for_tests(base_seed);
        let proof = prove_profiled(
            &request.keys,
            &request.statement,
            &request.secret,
            request.index,
            &request.message,
            &mut rng,
        )
        .expect("warm-up proof");
        let _ = proof.encode().len();
    }

    let mut run_records: Vec<String> = Vec::new();
    let mut totals_ms: Vec<f64> = Vec::new();
    let mut verify_ms: Vec<f64> = Vec::new();
    let mut proof_bytes = 0usize;
    let mut all_verified = true;
    let mut last_challenge_prime: [i64; D] = [0i64; D];

    for run in 0..runs {
        crate::profile::reset();
        Attempts::reset();
        let mut rng = Rng::from_seed_for_tests(base_seed.wrapping_add(run as u64 + 1));
        let start = Instant::now();
        let proof = prove_profiled(
            &request.keys,
            &request.statement,
            &request.secret,
            request.index,
            &request.message,
            &mut rng,
        )
        .expect("proof");
        let elapsed_ns = start.elapsed().as_nanos() as u64;
        let attempts = Attempts::get();

        let stage_ns = crate::profile::snapshot_ns();
        let enters = crate::profile::snapshot_enters();
        let muls = crate::profile::snapshot_muls();
        let slots = crate::profile::snapshot_slots();
        let glue = crate::profile::snapshot_glue();
        let alloc = crate::profile::alloc_snapshot();

        proof_bytes = proof.encode().len();
        last_challenge_prime = proof.challenge_prime;

        let verify_start = Instant::now();
        let verified = verify(
            &request.keys,
            &request.statement,
            &proof,
            &request.message,
        )
        .unwrap_or(false);
        let verify_ns = verify_start.elapsed().as_nanos() as u64;
        all_verified &= verified;

        totals_ms.push(ns_to_ms(elapsed_ns));
        verify_ms.push(ns_to_ms(verify_ns));

        run_records.push(format!(
            "{{\"run\":{run},\"total_ms\":{total_ms:.3},\"attempts\":{attempts},\
\"verified\":{verified},\"proof_bytes\":{proof_bytes},\"stage_ns\":{stage_ns},\
\"stage_enters\":{enters},\"stage_muls\":{muls},\"stage_slots\":{slots},\
\"stage_glue\":{glue},\
\"alloc_calls\":{alloc0},\"alloc_bytes\":{alloc1},\"alloc_peak_live_bytes\":{alloc3},\
\"verify_ms\":{verify_ms:.3}}}",
            total_ms = ns_to_ms(elapsed_ns),
            stage_ns = json_u64_array(&stage_ns),
            enters = json_u64_array(&enters),
            muls = json_u64_array(&muls),
            slots = json_u64_array(&slots),
            glue = json_u64_array(&glue),
            alloc0 = alloc[0],
            alloc1 = alloc[1],
            alloc3 = alloc[3],
            verify_ms = ns_to_ms(verify_ns),
        ));
    }

    let stage_names: Vec<String> = crate::profile::STAGE_NAMES
        .iter()
        .map(|name| format!("\"{name}\""))
        .collect();
    let shape = format!(
        "{{\"depth\":{},\"rows\":{},\"cols\":{},\"kappa\":{},\"width\":{},\"index\":{},\
\"message_len\":{},\"range_count\":{},\"carry_count\":{},\"request_bytes\":{}}}",
        request.shape.depth,
        request.shape.rows,
        request.shape.cols,
        request.shape.kappa,
        request.shape.width,
        request.shape.index,
        request.shape.message_len,
        request.shape.range_count,
        request.shape.carry_count,
        request.shape.request_bytes,
    );

    println!(
        "{{\"shape\":{shape},\"stage_names\":[{}],\"runs\":[{}],\
\"median_total_ms\":{median_total:.3},\"median_verify_ms\":{median_verify:.3},\
\"proof_bytes\":{proof_bytes},\"all_verified\":{all_verified},\
\"micro\":{micro}}}",
        stage_names.join(","),
        run_records.join(","),
        median_total = median(totals_ms),
        median_verify = median(verify_ms),
        micro = micro_benchmarks(&request.keys, &request.statement, &last_challenge_prime),
    );
}
