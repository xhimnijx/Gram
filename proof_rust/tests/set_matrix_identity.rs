//! Byte identity for the slot-domain set matrix (lever 1).
//!
//! `proof::set_matrix` used to be `slots(neg(mul_crt(c', pk)))`: `mul_crt` transforms
//! both operands to the slot domain, multiplies the 32 quartics and glues back to
//! coefficient form, and `set_matrix` then negated that and called `slots()` again to
//! store the slot vector it had already had. The shipped form multiplies the negated
//! challenge slots directly against the key slots, so it pays one transform per key
//! component instead of three transforms, a glue and a negation.
//!
//! This is a pure optimisation and the bytes must not change. The tests here:
//!
//! 1. compare the shipped path against the **old implementation, kept verbatim**, on
//!    the real shapes and on adversarial inputs (`old_set_matrix` below);
//! 2. pin the result to the **Python reference** (`setmembership._set_matrix`, the
//!    measured oracle) by digest, for the same inputs;
//! 3. pin the **whole proof** produced from a fixed seed to the pre-optimisation build,
//!    which is stronger than any individual matrix check: the set matrix moves `x`,
//!    the commitments and every downstream challenge, so one changed entry changes the
//!    whole proof.
//!
//! The input construction mirrors `experiments/port_vectors.py` exactly, the same way
//! the other cross-language vectors do.

use radix_lattice::proof::{e1, set_matrix};
use radix_lattice::prover::{prove, Rng};
use radix_lattice::sample::{dot, uniform_from};
use radix_lattice::sha3::shake256;
use radix_lattice::statement::{
    commitment_count, masking_width, Keys, Statement, CHALLENGE_DIM, MATRIX_COLS,
};
use radix_lattice::{
    constant_poly, lift_challenge, mul_crt, slots, sub, zero, Poly, Quartic, D, Q, SLOTS,
};

// ---------------------------------------------------------------- old implementation

/// The pre-optimisation construction, kept verbatim as the differential oracle.
///
/// Do not "improve" this: its whole value is being the code that shipped before. It is
/// `slots(neg(mul_crt(c', key)))`, i.e. coefficient-domain multiplication followed by a
/// second decomposition into the form the output is stored in.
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

// ---------------------------------------------------------------- fixture builders

fn digest_matrix(matrix: &[Vec<Quartic>]) -> String {
    let mut bytes = Vec::new();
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

fn digest(data: &[u8]) -> String {
    let mut out = [0u8; 16];
    shake256(data, &mut out);
    out.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn matrix_of(rows: usize, cols: usize, label: &[u8]) -> Vec<Vec<Poly>> {
    (0..rows)
        .map(|row| {
            (0..cols)
                .map(|column| uniform_from(label, (row * cols + column) as u32))
                .collect()
        })
        .collect()
}

fn uniform_ring(rows: usize, component_stride: u32) -> Vec<Vec<Poly>> {
    (0..SLOTS * SLOTS)
        .map(|key| {
            (0..rows)
                .map(|component| uniform_from(b"pk", key as u32 * component_stride + component as u32))
                .collect()
        })
        .collect()
}

fn zero_ring(rows: usize) -> Vec<Vec<Poly>> {
    vec![vec![zero(); rows]; SLOTS * SLOTS]
}

fn maximal_ring(rows: usize) -> Vec<Vec<Poly>> {
    let maximal = [Q - 1; D];
    vec![vec![maximal; rows]; SLOTS * SLOTS]
}

/// The ternary challenge `(index % 3 - 1)`, lifted exactly as `draw_ternary` lifts.
fn ternary_challenge() -> Poly {
    let mut values = [-1i64; D];
    for (index, value) in values.iter_mut().enumerate() {
        *value = (index % 3) as i64 - 1;
    }
    lift_challenge(&values)
}

/// `rows` and the key-sampling stride are separate because the Python oracle fixtures
/// were generated with `uniform_from(b"pk", key * stride + component)`.
fn uniform_statement(rows: usize, component_stride: u32) -> Statement {
    Statement::new(
        matrix_of(rows, MATRIX_COLS, b"A"),
        uniform_ring(rows, component_stride),
        2,
    )
    .expect("statement")
}

fn statement_with(rows: usize, keys: Vec<Vec<Poly>>) -> Statement {
    Statement::new(matrix_of(rows, MATRIX_COLS, b"A"), keys, 2).expect("statement")
}

// ---------------------------------------------------------------- identity tests

/// The shipped slot-domain path must reproduce the old coefficient-domain path entry for
/// entry, on every adversarial input, not just the benign one.
fn assert_identical(label: &str, c_prime: &Poly, statement: &Statement) -> String {
    let optimised = set_matrix(c_prime, statement);
    let reference = old_set_matrix(c_prime, statement);
    assert_eq!(
        optimised.len(),
        reference.len(),
        "{label}: row count differs"
    );
    for (row, (new, old)) in optimised.iter().zip(reference.iter()).enumerate() {
        assert_eq!(new.len(), old.len(), "{label}: row {row} width differs");
        for (column, (new, old)) in new.iter().zip(old.iter()).enumerate() {
            assert_eq!(
                new, old,
                "{label}: entry ({row}, {column}) differs: {new:?} != {old:?}"
            );
        }
    }
    digest_matrix(&optimised)
}

#[test]
fn the_uniform_shape_is_byte_identical_and_matches_python() {
    let c_prime = uniform_from(b"c-prime", 0);
    let digest = assert_identical("uniform rows=4", &c_prime, &uniform_statement(4, 4));
    assert_eq!(digest, "7fdce86f489050132eb684d39faa5239");
}

#[test]
fn the_shipped_tagged_shape_is_byte_identical_and_matches_python() {
    let c_prime = ternary_challenge();
    let digest = assert_identical("uniform rows=5", &c_prime, &uniform_statement(5, 5));
    assert_eq!(digest, "a6238bf7936a05d3145afc8d7704bade");
}

#[test]
fn zero_keys_and_a_zero_challenge_are_byte_identical_and_match_python() {
    let statement = statement_with(5, zero_ring(5));
    let digest = assert_identical("zero keys / zero c'", &zero(), &statement);
    // Every product of -c' and a zero key is zero, so the whole matrix is zero.
    assert_eq!(digest, "ca7a095ee3c145c222947e82c5b20303");
}

#[test]
fn maximal_key_coefficients_are_byte_identical_and_match_python() {
    let statement = statement_with(5, maximal_ring(5));
    let digest = assert_identical("maximal keys", &ternary_challenge(), &statement);
    assert_eq!(digest, "d9b741e9f2dcb56b1282db7fc3f27635");
}

#[test]
fn the_minimum_matrix_width_is_byte_identical_and_matches_python() {
    let statement = statement_with(1, uniform_ring(1, 5));
    let digest = assert_identical("rows=1", &ternary_challenge(), &statement);
    assert_eq!(digest, "22cd373e6cd7213ad3038cdddfa9c836");
}

#[test]
fn maximal_challenge_coefficients_are_byte_identical_and_match_python() {
    let statement = uniform_statement(5, 5);
    let mut values = [-1i64; D];
    values.iter_mut().for_each(|value| *value = -1);
    let c_prime = lift_challenge(&values);
    let digest = assert_identical("maximal c'", &c_prime, &statement);
    assert_eq!(digest, "dcb8673a5a3d93f4c3b8183972ee0b8d");
}

#[test]
fn a_unit_challenge_against_zero_keys_is_byte_identical_and_matches_python() {
    let statement = statement_with(5, zero_ring(5));
    let digest = assert_identical("zero keys / e1 c'", &e1(), &statement);
    assert_eq!(digest, "ca7a095ee3c145c222947e82c5b20303");
}

// ---------------------------------------------------------------- whole-proof pin

const DEPTH: usize = 2;
const ROWS: usize = 4;
const HONEST: usize = 7;
const MESSAGE: &[u8] = b"hello from rust";

/// The same deterministic rig `tests/round_trip.rs` proves against.
fn proof_rig() -> (Keys, Statement, Vec<Poly>) {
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
    let matrix = matrix_of(ROWS, MATRIX_COLS, b"A");
    let secret: Vec<Poly> = (0..MATRIX_COLS)
        .map(|index| constant_poly(((index % 7) as i64 - 3).rem_euclid(Q as i64) as u64))
        .collect();
    let public: Vec<Poly> = matrix.iter().map(|row| dot(row, &secret)).collect();
    let mut ring = uniform_ring(ROWS, ROWS as u32);
    ring[HONEST] = public;
    let statement = Statement::new(matrix, ring, DEPTH).expect("statement");
    (keys, statement, secret)
}

#[test]
fn a_fixed_seed_proof_is_byte_identical_to_the_pre_optimisation_build() {
    let (keys, statement, secret) = proof_rig();
    let mut rng = Rng::from_seed_for_tests(1);
    let proof = prove(&keys, &statement, &secret, HONEST, MESSAGE, &mut rng).expect("prove");
    let bytes = proof.encode();
    // Pinned on the coefficient-domain implementation BEFORE the slot-domain port; the
    // set matrix feeds the descent, the commitments and every challenge, so if any byte
    // of `P` moved this digest moves. Regenerate only for a deliberate protocol change.
    //
    // RE-BASELINED 2026-12-03 for a deliberate change: C-10 finding C1 removed the seeded RNG
    // constructor (the seed travelled on the prover child's command line and a captured seed
    // recovers the spend secret), so the mask stream is now keyed by the proving transcript and
    // every fixed-seed proof's bytes differ. The invariant this test protects is unchanged: from
    // this baseline, a proof must stay byte-identical under any optimisation of the same
    // construction. The new digest is the post-C1 baseline, not a relaxation.
    assert_eq!(bytes.len(), commitment_count(ROWS, DEPTH) * D * 4 + 2 * D * 4 + MATRIX_COLS * D * 2 + masking_width(DEPTH, ROWS).unwrap() * D * 2 + 2 * D);
    let pinned = digest(&bytes);
    assert_eq!(
        pinned, "d29204e25511cddb0b2e22fb4366e435",
        "the proof bytes changed from the pre-optimisation baseline"
    );
}
