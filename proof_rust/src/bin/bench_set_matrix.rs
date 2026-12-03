//! The set matrix, both ways, on the shipped shape.
//!
//! `P` is the largest single computation in the prover and verifier
//! (`docs/PROOF-BUDGET.md` section 2.4: 83% of verification, 54.8% of one profiled
//! proof). The Python reference builds it in the slot domain and measured 3.63x on
//! that stage; this binary measures the same change in Rust.
//!
//! Both constructions are run alternately on the same statement so frequency drift and
//! cache warm-up hit them equally:
//!
//! * `old_set_matrix` is the pre-optimisation `slots(neg(mul_crt(c', pk)))`, kept
//!   verbatim here (the shipped test `tests/set_matrix_identity.rs` keeps the same
//!   copy as its differential oracle);
//! * `set_matrix` is the shipped slot-domain construction.
//!
//! The digests are asserted equal before any timing, so this cannot report a speedup
//! for different bytes.
//!
//!     cargo run --release --bin bench_set_matrix [rows]

use radix_lattice::proof::set_matrix;
use radix_lattice::sample::uniform_from;
use radix_lattice::sha3::shake256;
use radix_lattice::statement::{draw_ternary, Statement, MATRIX_COLS, PROOF_TAG};
use radix_lattice::transcript::Transcript;
use radix_lattice::{
    lift_challenge, mul_crt, slots, sub, zero, Poly, Quartic, D, Q, SLOTS,
};
use std::hint::black_box;
use std::time::Instant;

/// The pre-optimisation construction, verbatim from `proof_rust/src/proof.rs` before
/// the slot-domain port.
fn old_set_matrix(c_prime: &Poly, statement: &Statement) -> Vec<Vec<Quartic>> {
    let rows = statement.matrix.len();
    let columns = statement.keys.len();
    let mut out = vec![vec![[0u64; 4]; columns]; rows * SLOTS];
    for (column, key) in statement.keys.iter().enumerate() {
        for component in 0..rows {
            let product = mul_crt(c_prime, &key[component]);
            let negated = sub(&zero(), &product);
            let residues = slots(&negated);
            for slot in 0..SLOTS {
                out[component * SLOTS + slot][column] = residues[slot];
            }
        }
    }
    out
}

fn digest_matrix(matrix: &[Vec<Quartic>]) -> String {
    let mut bytes = Vec::with_capacity(matrix.len() * matrix[0].len() * 32);
    for row in matrix {
        for entry in row {
            for value in entry {
                bytes.extend_from_slice(&(*value as u32).to_le_bytes());
            }
        }
    }
    let mut out = [0u8; 16];
    shake256(&bytes, &mut out);
    out.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn median(values: &mut [f64]) -> f64 {
    values.sort_by(|left, right| left.partial_cmp(right).expect("no NaN"));
    let middle = values.len() / 2;
    if values.len().is_multiple_of(2) {
        (values[middle - 1] + values[middle]) / 2.0
    } else {
        values[middle]
    }
}

fn main() {
    let rows: usize = std::env::args()
        .nth(1)
        .and_then(|value| value.parse().ok())
        .unwrap_or(5);
    let ring_size = SLOTS * SLOTS; // depth 2
    let rounds: usize = std::env::args()
        .nth(2)
        .and_then(|value| value.parse().ok())
        .unwrap_or(7);

    let matrix: Vec<Vec<Poly>> = (0..rows)
        .map(|row| {
            (0..MATRIX_COLS)
                .map(|column| uniform_from(b"A", (row * MATRIX_COLS + column) as u32))
                .collect()
        })
        .collect();
    let keys: Vec<Vec<Poly>> = (0..ring_size)
        .map(|key| {
            (0..rows)
                .map(|component| uniform_from(b"pk", (key * rows + component) as u32))
                .collect()
        })
        .collect();
    let statement = Statement::new(matrix, keys, 2).expect("statement");

    // A real ternary challenge, drawn the way the prover draws one.
    let mut transcript = Transcript::new(PROOF_TAG);
    transcript.absorb(b"message", b"bench");
    let c_prime = lift_challenge(&draw_ternary(&mut transcript, b"c-prime"));

    let old_digest = digest_matrix(&old_set_matrix(&c_prime, &statement));
    let new_digest = digest_matrix(&set_matrix(&c_prime, &statement));
    assert_eq!(old_digest, new_digest, "the two constructions disagree");
    println!(
        "q = {Q}, d = {D}, rows = {rows}, ring = {ring_size}, entries = {}",
        rows * SLOTS * ring_size
    );
    println!("matrix digest (both constructions): {old_digest}");

    let entries = (rows * SLOTS * ring_size) as f64;
    let mut old_ms = Vec::with_capacity(rounds);
    let mut new_ms = Vec::with_capacity(rounds);
    for _ in 0..rounds {
        let start = Instant::now();
        black_box(old_set_matrix(&c_prime, &statement));
        old_ms.push(start.elapsed().as_secs_f64() * 1e3);

        let start = Instant::now();
        black_box(set_matrix(&c_prime, &statement));
        new_ms.push(start.elapsed().as_secs_f64() * 1e3);
    }

    let old_median = median(&mut old_ms);
    let new_median = median(&mut new_ms);
    let old_min = old_ms.iter().cloned().fold(f64::INFINITY, f64::min);
    let new_min = new_ms.iter().cloned().fold(f64::INFINITY, f64::min);
    println!("old  coefficient-domain: {old_median:8.3} ms median ({old_min:8.3} ms min)  {:.3} us/entry", old_median * 1e3 / entries);
    println!("new  slot-domain       : {new_median:8.3} ms median ({new_min:8.3} ms min)  {:.3} us/entry", new_median * 1e3 / entries);
    println!("speedup: {:.2}x (median), {:.2}x (min)", old_median / new_median, old_min / new_min);
}
