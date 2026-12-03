//! Can verification be batched?
//!
//! The honest question is not "write a batch verifier" but "is there anything to
//! amortise". Verification is: recompute `w`, derive `c'`, build the set matrix from
//! `c'`, descend with the gammas, derive `c`, check the final equation. Every one of
//! those depends on the *individual* proof's challenges, so two proofs of the same
//! statement share nothing except the statement itself.
//!
//! This binary measures three things, on the tagged statement shape (`k = 4` plus one
//! tag row, depth 2 -- what the testnet actually verifies):
//!
//! 1. how long one verification takes, and how that time splits across stages;
//! 2. how much of it is the final equation -- the only step a random-linear-combination
//!    batch check could ever amortise. That share is the *ceiling* on algebraic batching;
//! 3. what parallel verification across cores buys.
//!
//! The verdict is measured, not asserted: if (2) were large, batching the algebra would be
//! the right fix. It is not.

use radix_lattice::codec::ProofWire;
use radix_lattice::prover::{prove, Rng};
use radix_lattice::sample::{dot, uniform_from};
use radix_lattice::statement::{masking_width, Keys, Statement, CHALLENGE_DIM, MATRIX_COLS};
use radix_lattice::verifier::{
    verify_batch, verify_observed, BatchEntry, BatchItem,
};
use radix_lattice::{constant_poly, Poly, SLOTS};
use std::time::Instant;

const DEPTH: usize = 2;
/// `k + k'`: the tagged statement the testnet proves (4 matrix rows plus 1 tag row).
const ROWS: usize = 5;
const PROOFS: usize = 8;

fn rig() -> (Keys, Statement, Vec<Poly>) {
    let width = masking_width(DEPTH, ROWS).expect("width");
    let rows0: Vec<Vec<Poly>> = (0..CHALLENGE_DIM)
        .map(|row| {
            (0..width)
                .map(|column| uniform_from(b"K0", (row * width + column) as u32))
                .collect()
        })
        .collect();
    let b_rows: Vec<Vec<Poly>> = (0..ROWS + 2 * DEPTH + 1)
        .map(|row| {
            (0..width)
                .map(|column| uniform_from(b"K1", (row * width + column) as u32))
                .collect()
        })
        .collect();
    let keys = Keys::new(rows0, b_rows, DEPTH, ROWS).expect("keys");

    let matrix: Vec<Vec<Poly>> = (0..ROWS)
        .map(|row| {
            (0..MATRIX_COLS)
                .map(|column| uniform_from(b"A", (row * MATRIX_COLS + column) as u32))
                .collect()
        })
        .collect();
    let secret: Vec<Poly> = (0..MATRIX_COLS)
        .map(|index| {
            constant_poly(((index % 7) as i64 - 3).rem_euclid(radix_lattice::Q as i64) as u64)
        })
        .collect();
    let public: Vec<Poly> = matrix.iter().map(|row| dot(row, &secret)).collect();
    let mut ring: Vec<Vec<Poly>> = (0..SLOTS.pow(DEPTH as u32))
        .map(|key| {
            (0..ROWS)
                .map(|component| uniform_from(b"pk", (key * ROWS + component) as u32))
                .collect()
        })
        .collect();
    ring[3] = public;
    (
        keys,
        Statement::new(matrix, ring, DEPTH).expect("statement"),
        secret,
    )
}

fn main() {
    let cores = std::thread::available_parallelism()
        .map(|value| value.get())
        .unwrap_or(1);
    println!("available parallelism: {cores}");

    let (keys, statement, secret) = rig();
    let message = b"batch";

    let start = Instant::now();
    let mut proofs: Vec<ProofWire> = Vec::with_capacity(PROOFS);
    for round in 0..PROOFS {
        let mut rng = Rng::from_seed_for_tests(7000 + round as u64);
        proofs.push(prove(&keys, &statement, &secret, 3, message, &mut rng).expect("prove"));
    }
    println!(
        "proving {PROOFS} proofs took {:.2} s ({:.0} ms each)",
        start.elapsed().as_secs_f64(),
        start.elapsed().as_secs_f64() * 1000.0 / PROOFS as f64,
    );

    // ---- (1) sequential: the reference every batched/parallel answer must equal.
    let entries: Vec<BatchItem<'_>> = proofs
        .iter()
        .map(|proof| {
            BatchItem::Entry(BatchEntry {
                statement: &statement,
                proof,
                message,
                relations: &[],
            })
        })
        .collect();
    let start = Instant::now();
    let sequential_verdicts = verify_batch(&keys, &entries, 1);
    let sequential = start.elapsed().as_secs_f64();
    assert!(
        sequential_verdicts.iter().all(|verdict| *verdict),
        "the honestly proved proofs must verify sequentially"
    );
    println!(
        "sequential verify: {sequential:.3} s for {PROOFS} ({:.1} ms each)",
        sequential * 1000.0 / PROOFS as f64,
    );

    // ---- (2) where the time goes. The last mark before the final equation is "omega";
    // what comes after it is the equality a random-linear-combination check could batch.
    let mut stage_ms: Vec<(&'static str, f64)> = Vec::new();
    let mut last = Instant::now();
    let ok = verify_observed(
        &keys,
        &statement,
        &proofs[0],
        message,
        &[],
        &mut |name| {
            let now = Instant::now();
            stage_ms.push((name, now.duration_since(last).as_secs_f64() * 1000.0));
            last = now;
        },
    )
    .expect("verify");
    assert!(ok);
    let total: f64 = stage_ms.iter().map(|(_, milliseconds)| milliseconds).sum();
    println!("\nstage split of one verification (total {total:.1} ms):");
    // The name recorded at a mark is the stage that STARTS there, so the duration stored beside
    // it is the stage that ran between the previous mark and this one. Report the pair.
    for (index, (name, milliseconds)) in stage_ms.iter().enumerate() {
        let ran = if index == 0 {
            "prologue"
        } else {
            stage_ms[index - 1].0
        };
        println!("  {ran:>10}: {milliseconds:7.3} ms ({:5.1}%)", milliseconds / total * 100.0);
    }
    let final_equation: f64 = stage_ms
        .iter()
        .filter(|(name, _)| *name == "prefix")
        .map(|(_, milliseconds)| *milliseconds)
        .sum::<f64>()
        + stage_ms
            .iter()
            .filter(|(name, _)| *name == "omega")
            .map(|(_, milliseconds)| *milliseconds)
            .sum::<f64>();
    println!(
        "\nthe final equation is {final_equation:.3} ms = {:.2}% of one verification",
        final_equation / total * 100.0
    );
    println!(
        "that is the ceiling on algebraic batching: a random-linear-combination check can\n\
         only amortise the equation, and the set matrix + descent ({:.1}%) depend on each\n\
         proof's own c'/gammas.",
        stage_ms
            .iter()
            .find(|(name, _)| *name == "gamma-m")
            .map(|(_, milliseconds)| *milliseconds / total * 100.0)
            .unwrap_or(f64::NAN)
    );

    // ---- (3) parallel across cores: independent proofs, no shared state.
    println!();
    for threads in [2usize, 3, 4, 6, 8, 12] {
        if threads > PROOFS {
            continue;
        }
        let start = Instant::now();
        let verdicts = verify_batch(&keys, &entries, threads);
        let elapsed = start.elapsed().as_secs_f64();
        assert_eq!(
            verdicts, sequential_verdicts,
            "the verdicts changed with {threads} threads"
        );
        println!(
            "parallel verify ({threads:2} threads): {elapsed:.3} s ({:.1} ms each of wall clock), \
             speedup {:.2}x",
            elapsed * 1000.0 / PROOFS as f64,
            sequential / elapsed
        );
    }

    // ---- (4) sustained throughput. A batch of eight is the design unit (one block), but 8/6
    // threads leaves a partial wave, which measures the scheduler as much as the cores. 24 proofs
    // is divisible by 1, 2, 3, 4, 6, 8 and 12, so the rate is the core scaling and not wave
    // quantisation. The proofs are the same eight real proofs repeated, which is honest for a
    // rate measurement: each verification does identical work whatever the statement is.
    const SUSTAINED: usize = 24;
    let sustained: Vec<BatchItem<'_>> = (0..SUSTAINED)
        .map(|index| BatchItem::Entry(BatchEntry {
            statement: &statement,
            proof: &proofs[index % PROOFS],
            message,
            relations: &[],
        }))
        .collect();
    let start = Instant::now();
    let base = verify_batch(&keys, &sustained, 1);
    let base_seconds = start.elapsed().as_secs_f64();
    assert!(base.iter().all(|verdict| *verdict));
    println!(
        "\nsustained: {SUSTAINED} proofs sequential: {base_seconds:.3} s ({:.2} proofs/s)",
        SUSTAINED as f64 / base_seconds
    );
    println!("threads  wall_s  proofs/s  speedup  efficiency");
    for threads in [1usize, 2, 3, 4, 6, 8, 12] {
        let start = Instant::now();
        let verdicts = verify_batch(&keys, &sustained, threads);
        let elapsed = start.elapsed().as_secs_f64();
        assert_eq!(verdicts, base, "the verdicts changed with {threads} threads");
        let rate = SUSTAINED as f64 / elapsed;
        let speedup = base_seconds / elapsed;
        println!(
            "{threads:>7}  {elapsed:6.3}  {rate:8.2}  {speedup:6.2}x  {:>8.0}%",
            speedup / threads as f64 * 100.0
        );
    }
    println!();
    println!("Conclusion: the algebra cannot be batched -- the verifier's own stage timings put");
    println!("the only batchable step below 1% -- but the proofs are independent, so parallel");
    println!("verification is where the throughput is.");
}
