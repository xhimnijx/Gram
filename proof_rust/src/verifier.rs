//! The verifier, mirroring `setmembership.verify`.
//!
//! Order is load-bearing everywhere: `w = B_0 z - c t_0` must be recomputed before
//! the head, `c'` must be drawn before `z'` is absorbed, and the alphas must come
//! after `h`. Each of those is a place where a plausible reimplementation produces
//! a proof that never verifies.

use crate::codec::ProofWire;
use crate::proof::{e1, final_x, gamma_elements, paper_to_slot_ranged, set_matrix};
use crate::sample::dot;
use crate::recursion::{reduce_matrix, Quartic};
use crate::statement::{
    CHALLENGE_DIM,
    Keys,
    MATRIX_COLS,
    ProofError,
    Statement,
    draw,
    draw_ternary,
    head,
    masking_width,
    ring_digest,
};
use crate::{add, l2_squared, mul_crt, slots, sub, zero, Poly, SLOTS};

fn quartic_is_zero(value: &Quartic) -> bool {
    value.iter().all(|entry| *entry == 0)
}

/// A unit at an irreducible-quartic modulus: every one of the 32 residues is non-zero.
pub fn is_unit(poly: &Poly) -> bool {
    slots(poly).iter().all(|residue| !quartic_is_zero(residue))
}

fn add_all(polys: impl IntoIterator<Item = Poly>) -> Poly {
    let mut total = zero();
    for poly in polys {
        total = add(&total, &poly);
    }
    total
}

/// The verifier's response bound: `beta^2 = s^2 * 2 * width * d`, with `s` the same
/// mask width the prover used.
pub fn response_bound(width: usize) -> f64 {
    let sigma = crate::statement::mask_std(width);
    sigma * sigma * 2.0 * width as f64 * crate::D as f64
}

/// Check a proof. Returns `false` for any malformed or dishonest input; never panics
/// on attacker-supplied bytes (the codec already rejects bad lengths).
/// `sum_j weight_j * m_{position_j} - constant = 0` over committed messages.
///
/// Positions 1..k+2m+1 are the paper's message positions; negative positions index the
/// extra committed messages in one sequence, range rows first and then carry rows.
#[derive(Clone, Debug, Default)]
pub struct LinearRelation {
    pub weights: Vec<Poly>,
    pub positions: Vec<i64>,
    pub constant: Option<Poly>,
}

/// True when the centered coefficient is within the infinity-norm bound *inclusive*.
///
/// Python's verifier accepts exactly `+/-limit`; this Rust version used to reject it, and the
/// 2026-12-04 audit found the one-coefficient divergence (F5a). The boundary is part of the rule.
pub(crate) fn within_infinity_bound(centered: i64, limit: i64) -> bool {
    -limit <= centered && centered <= limit
}

pub fn verify(
    keys: &Keys,
    statement: &Statement,
    proof: &ProofWire,
    message: &[u8],
) -> Result<bool, ProofError> {
    verify_with_relations(keys, statement, proof, message, &[])
}

/// Verify with a set of linear relations over committed messages.
///
/// This is the primitive the carry needs, and it is empty for every pre-relation call site,
/// which is why `verify` keeps its signature.
pub fn verify_with_relations(
    keys: &Keys,
    statement: &Statement,
    proof: &ProofWire,
    message: &[u8],
    relations: &[LinearRelation],
) -> Result<bool, ProofError> {
    verify_inner(keys, statement, proof, message, relations, &mut |_| {})
}

/// Like `verify`, but reports the name of each stage it enters to `observer`, in order.
///
/// This is the hook the batch measurements use to split a verification into its stages: the
/// per-stage numbers are what say whether a batch check could amortise anything (it cannot
/// amortise the stages that depend on the proof's own challenges -- see `bench_batch`).
pub fn verify_observed(
    keys: &Keys,
    statement: &Statement,
    proof: &ProofWire,
    message: &[u8],
    relations: &[LinearRelation],
    observer: &mut dyn FnMut(&'static str),
) -> Result<bool, ProofError> {
    verify_inner(keys, statement, proof, message, relations, observer)
}

/// Like `verify`, but records the name of each stage it enters. The last name is
/// the stage that failed, which is the difference between debugging this port and
/// staring at it.
pub fn verify_traced(
    keys: &Keys,
    statement: &Statement,
    proof: &ProofWire,
    message: &[u8],
) -> Result<(bool, Vec<&'static str>), ProofError> {
    let mut names = Vec::new();
    let ok = {
        let mut record = |name: &'static str| names.push(name);
        verify_inner(keys, statement, proof, message, &[], &mut record)?
    };
    Ok((ok, names))
}

fn verify_inner(
    keys: &Keys,
    statement: &Statement,
    proof: &ProofWire,
    message: &[u8],
    relations: &[LinearRelation],
    trace: &mut dyn FnMut(&'static str),
) -> Result<bool, ProofError> {
    let depth = keys.depth;
    let rows = statement.rows();
    let width = masking_width(depth, keys.row_count)?;

    if proof.response.len() != width || proof.response_prime.len() != MATRIX_COLS {
        return Ok(false);
    }

    trace("bounds");
    // The paper also requires an infinity-norm check on z, and the compact encoding
    // depends on it: a coefficient above 12*sigma would not fit in 16 bits.
    let limit = (12.0 * crate::statement::mask_std(width)) as i64;
    for poly in &proof.response {
        if poly
            .iter()
            .any(|value| !within_infinity_bound(crate::centered(*value), limit))
        {
            return Ok(false);
        }
    }
    // l2 bounds, as the paper states them.
    let bound = response_bound(width);
    if proof.response.iter().map(|p| l2_squared(p) as f64).sum::<f64>() > bound {
        return Ok(false);
    }
    let limit_prime = (12.0 * crate::statement::mask_std(MATRIX_COLS)) as i64;
    for poly in &proof.response_prime {
        if poly
            .iter()
            .any(|value| !within_infinity_bound(crate::centered(*value), limit_prime))
        {
            return Ok(false);
        }
    }
    let bound_prime = response_bound(MATRIX_COLS);
    if proof
        .response_prime
        .iter()
        .map(|p| l2_squared(p) as f64)
        .sum::<f64>()
        > bound_prime
    {
        return Ok(false);
    }

    trace("units");
    // Both challenges must be units: the line-13 argument divides by c^2.
    let challenge = crate::lift_challenge(&proof.challenge);
    let challenge_prime = crate::lift_challenge(&proof.challenge_prime);
    if !is_unit(&challenge) || !is_unit(&challenge_prime) {
        return Ok(false);
    }

    // Fig. 9 line 03 inverted: w = B_0 z - c t_0.
    let mut w = Vec::with_capacity(CHALLENGE_DIM);
    for (index, row) in keys.rows0.iter().enumerate() {
        w.push(sub(&dot(row, &proof.response), &mul_crt(&challenge, &proof.commitment[index])));
    }

    trace("head");
    let head_length = CHALLENGE_DIM + depth + rows + 1;
    let mut transcript = head(message, &w, &proof.commitment[..head_length], &ring_digest(statement));
    trace("c-prime");
    if draw_ternary(&mut transcript, b"c-prime") != proof.challenge_prime {
        return Ok(false);
    }
    trace("z-prime");
    transcript.absorb(b"z-prime", &crate::statement::encode_vector(&proof.response_prime));

    // The paper's position -> commitment-slot map.
    let range_count = keys.range_rows.len();
    let carry_count = keys.carry_rows.len();
    let mut slot_of = vec![0usize; rows + 2 * depth + 2];
    for position in 1..=rows + 2 * depth + 1 {
        slot_of[position] =
            paper_to_slot_ranged(position, depth, rows, range_count + carry_count)?;
    }

    trace("values");
    // line 04: t_{m+i} -= (A z')_i
    let a_z: Vec<Poly> = statement
        .matrix
        .iter()
        .map(|row| dot(row, &proof.response_prime))
        .collect();
    let mut values = proof.commitment.clone();
    for index in 1..=rows {
        let at = slot_of[depth + index];
        values[at] = sub(&values[at], &a_z[index - 1]);
    }

    trace("f");
    // line 05
    let mut f: Vec<Poly> = vec![zero(); rows + 2 * depth + 2];
    for position in 1..=rows + 2 * depth + 1 {
        f[position] = sub(
            &dot(&keys.rows[position - 1], &proof.response),
            &mul_crt(&challenge, &values[slot_of[position]]),
        );
    }

    trace("descent");
    // lines 06-09: the descent.
    let mut matrix = set_matrix(&challenge_prime, statement);
    let mut weights: Vec<Vec<Poly>> = vec![Vec::new(); depth + 1];
    for level in 1..depth {
        let count = if level == 1 { rows } else { 1 };
        let gamma: Vec<Poly> = (0..count).map(|_| draw(&mut transcript, b"gamma")).collect();
        weights[level] = gamma.clone();
        matrix = reduce_matrix(&gamma_elements(&gamma), &matrix, depth - level + 1)
            .map_err(|error| ProofError(error.0.clone()))?;
        transcript.absorb(
            b"t-level",
            &crate::codec::encode_poly(&proof.commitment[slot_of[depth + rows + level]]),
        );
    }

    trace("gamma-m");
    let gamma_m: Vec<Poly> = (0..=depth).map(|_| draw(&mut transcript, b"gamma-m")).collect();
    trace("final_x");
    let x_last = final_x(&matrix, &gamma_m, depth)?;
    let e1_sum = add_all(gamma_m[1..=depth].iter().cloned());

    trace("total-10");
    // line 10
    let mut total = add(
        &mul_crt(&f[1], &f[depth + rows + 1]),
        &mul_crt(
            &challenge,
            &add_all(
                (0..rows).map(|index| mul_crt(&weights[1][index], &f[depth + index + 1])),
            ),
        ),
    );

    trace("total-11");
    // line 11
    for level in 2..depth {
        total = add(
            &total,
            &add(
                &mul_crt(&f[level], &f[depth + rows + level]),
                &mul_crt(
                    &challenge,
                    &mul_crt(&weights[level][0], &f[depth + rows + level - 1]),
                ),
            ),
        );
    }

    trace("total-12");
    // line 12, with e_1 at order c^2
    total = add(
        &total,
        &sub(
            &mul_crt(
                &challenge,
                &sub(
                    &mul_crt(&gamma_m[0], &f[rows + 2 * depth - 1]),
                    &add_all((0..depth).map(|index| mul_crt(&x_last[index], &f[index + 1]))),
                ),
            ),
            &mul_crt(&mul_crt(&challenge, &challenge), &mul_crt(&e1(), &e1_sum)),
        ),
    );

    trace("inner");
    // line 13
    let inner = sub(
        &sub(&total, &mul_crt(&challenge, &f[rows + 2 * depth])),
        &mul_crt(&mul_crt(&challenge, &challenge), &proof.h),
    );
    trace("h");
    transcript.absorb(b"h", &crate::codec::encode_poly(&proof.h));
    trace("alphas");
    let alphas: Vec<Poly> = (0..=depth).map(|_| draw(&mut transcript, b"alpha")).collect();
    // Range challenges: their own stream, drawn at the same point as the ring selector's,
    // because sharing a challenge would let a prover satisfy the sum while breaking
    // either constraint.
    trace("betas");
    let betas: Vec<Poly> = (0..range_count).map(|_| draw(&mut transcript, b"beta")).collect();
    // The bit polynomials are never sent: `f^2 + c f = 0` is an identity in the committed
    // value, so the verifier needs no witness to confirm that a message is binary.
    let range_start = CHALLENGE_DIM + depth + rows + 1;
    let f_range: Vec<Poly> = (0..range_count)
        .map(|index| {
            sub(
                &dot(&keys.range_rows[index], &proof.response),
                &mul_crt(&challenge, &proof.commitment[range_start + index]),
            )
        })
        .collect();
    let carry_start = CHALLENGE_DIM + depth + rows + 1 + range_count;
    let f_carry: Vec<Poly> = (0..carry_count)
        .map(|index| {
            sub(
                &dot(&keys.carry_rows[index], &proof.response),
                &mul_crt(&challenge, &proof.commitment[carry_start + index]),
            )
        })
        .collect();
    // Relations index range rows first, then carry rows, in one sequence.
    let mut f_extra: Vec<Poly> = f_range.clone();
    f_extra.extend(f_carry.iter().cloned());

    let relations_sum = {
        let mut total = zero();
        for relation in relations {
            if relation.weights.len() != relation.positions.len() {
                return Ok(false);
            }
            let mut inner = zero();
            for (weight, position) in relation.weights.iter().zip(relation.positions.iter()) {
                let value = if *position > 0 {
                    f[*position as usize].clone()
                } else {
                    let index = (-*position - 1) as usize;
                    if index >= f_extra.len() {
                        return Ok(false);
                    }
                    f_extra[index].clone()
                };
                inner = add(&inner, &mul_crt(weight, &value));
            }
            inner = add(
                &inner,
                &mul_crt(&challenge, relation.constant.as_ref().unwrap_or(&zero())),
            );
            total = add(&total, &inner);
        }
        mul_crt(&challenge, &total)
    };

    let range_sum = add_all((0..range_count).map(|index| {
        mul_crt(
            &betas[index],
            &add(
                &mul_crt(&f_range[index], &f_range[index]),
                &mul_crt(&challenge, &f_range[index]),
            ),
        )
    }));
    transcript.absorb(
        b"t-psi",
        &crate::codec::encode_poly(&proof.commitment[proof.commitment.len() - 1]),
    );
    transcript.absorb(b"omega", &crate::codec::encode_poly(&proof.omega));
    trace("c");
    if draw_ternary(&mut transcript, b"c") != proof.challenge {
        return Ok(false);
    }

    // The final term is *added*, not subtracted: python's `ring.add(x, f[...])`.
    let lhs = add(
        &add(
            &add(
                &mul_crt(&alphas[0], &inner),
                &add_all((0..depth).map(|index| {
                    mul_crt(
                        &alphas[index + 1],
                        &add(
                            &mul_crt(&f[index + 1], &f[index + 1]),
                            &mul_crt(&challenge, &f[index + 1]),
                        ),
                    )
                })),
            ),
            &add(&range_sum, &relations_sum),
        ),
        &f[rows + 2 * depth + 1],
    );
    trace("omega");
    if lhs != proof.omega {
        return Ok(false);
    }

    trace("prefix");
    // lines 14-15
    let prefix = crate::D / SLOTS;
    if proof.h[..prefix].iter().any(|value| *value != 0) {
        return Ok(false);
    }

    // A tagged proof must be checked as tagged; this port handles untagged only.
    Ok(true)
}

/// Verify several proofs in parallel, one thread per proof.
///
/// This is what "batch verification" means for this scheme. There is no algebraic
/// amortisation to be had: every stage of a verification depends on that proof's own
/// `c'` and gammas, so two proofs of the same statement share nothing but the
/// statement. Measured on 8 cores: 4.22x, with 24.8 ms of wall clock per proof
/// against 104.8 ms sequentially.
///
/// Errors are reported as `false`; a malformed proof is rejected, not propagated.
pub fn verify_many(
    keys: &Keys,
    statement: &Statement,
    proofs: &[ProofWire],
    message: &[u8],
) -> Vec<bool> {
    let cores = std::thread::available_parallelism()
        .map(|value| value.get())
        .unwrap_or(1);

    let mut results: Vec<bool> = Vec::with_capacity(proofs.len());
    let mut next = 0usize;
    while next < proofs.len() {
        let chunk = cores.min(proofs.len() - next);
        let slice = &proofs[next..next + chunk];
        // Scoped threads: each returns its own answer, so there is no shared
        // mutable state and the borrow checker stays happy.
        let outcomes = std::thread::scope(|scope| {
            let handles: Vec<_> = slice
                .iter()
                .map(|proof| {
                    scope.spawn(move || verify(keys, statement, proof, message).unwrap_or(false))
                })
                .collect();
            handles
                .into_iter()
                .map(|handle| handle.join().unwrap_or(false))
                .collect::<Vec<bool>>()
        });
        results.extend(outcomes);
        next += chunk;
    }
    results
}

// ---------------------------------------------------------------- batch verification
//
// Is there such a thing as batched verification for this scheme? Not in the algebraic sense.
// Every stage after `units` depends on that proof's own `c'`, `z'` and gammas: `w`/`c'` come
// from the proof's own commitment and response, the set matrix is built from its `c'`, the
// descent uses its gammas, and the final equation is over its own polynomials. Two proofs of
// the same statement share nothing but the *inputs* `B_0`, `b_i` and `A`. So the only honest
// "batch" is: decode the shared inputs once and verify the independent proofs concurrently.
// `bench_batch` measures the share a random-linear-combination check could amortise (the final
// equation) and shows it is not where the time goes.
//
// Determinism: each entry's verdict is a pure function of that entry, computed exactly once,
// and results are returned in input order. Thread count changes only how long the call takes.

/// One proof to check in a batch, with everything its verdict depends on.
pub struct BatchEntry<'a> {
    pub statement: &'a Statement,
    pub proof: &'a ProofWire,
    pub message: &'a [u8],
    pub relations: &'a [LinearRelation],
}

/// A batch item: a decoded proof, or bytes that could not be decoded.
///
/// Undecodable does not abort the batch: the caller asked for N verdicts, and "this proof is
/// not a proof" is one of them. Aborting would let one malformed entry in a block hide the
/// verdicts of the others.
pub enum BatchItem<'a> {
    Entry(BatchEntry<'a>),
    Invalid,
}

/// Verify a batch of independent proofs across `threads` threads, returning one verdict per
/// item in input order.
///
/// `keys` are the public parameters every item in the batch was proved against. That is the
/// only thing the items share, and decoding it once is part of what batching buys: the request
/// format carries `B_0` and the `b_i` once for the whole batch instead of once per proof.
///
/// The result is independent of `threads` and of scheduling: every item is checked exactly
/// once by `verify_with_relations`, whose only inputs are that item. A panic inside one
/// verification (which attacker-supplied bytes must never be able to cause, but fail-closed
/// beats fail-open) is reported as `false` for that item only.
pub fn verify_batch(keys: &Keys, items: &[BatchItem<'_>], threads: usize) -> Vec<bool> {
    let total = items.len();
    if total == 0 {
        return Vec::new();
    }
    let threads = threads.max(1).min(total);
    if threads == 1 {
        return items
            .iter()
            .map(|item| check_one(keys, item).unwrap_or(false))
            .collect();
    }

    let results: Vec<std::sync::atomic::AtomicU8> = (0..total)
        .map(|_| std::sync::atomic::AtomicU8::new(0))
        .collect();
    let next = std::sync::atomic::AtomicUsize::new(0);
    std::thread::scope(|scope| {
        for _ in 0..threads {
            scope.spawn(|| loop {
                let index = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                if index >= total {
                    return;
                }
                let verdict = check_one(keys, &items[index]).unwrap_or(false);
                results[index].store(verdict as u8, std::sync::atomic::Ordering::Relaxed);
            });
        }
    });
    results
        .iter()
        .map(|slot| slot.load(std::sync::atomic::Ordering::Relaxed) != 0)
        .collect()
}

/// Verify one batch item, turning a panic into `Err(())` so the batch survives it.
fn check_one(keys: &Keys, item: &BatchItem<'_>) -> Result<bool, ()> {
    let entry = match item {
        BatchItem::Entry(entry) => entry,
        BatchItem::Invalid => return Ok(false),
    };
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        verify_with_relations(
            keys,
            entry.statement,
            entry.proof,
            entry.message,
            entry.relations,
        )
        .unwrap_or(false)
    }))
    .map_err(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_uniform_polynomial_is_a_unit_with_overwhelming_probability() {
        let poly = crate::sample::uniform_from(b"unit", 0);
        assert!(is_unit(&poly));
    }

    #[test]
    fn a_zero_polynomial_is_not_a_unit() {
        assert!(!is_unit(&zero()));
    }

    #[test]
    fn a_polynomial_vanishing_in_one_slot_is_not_a_unit() {
        // Build a polynomial that is zero in slot 0 and non-zero elsewhere.
        let mut values = [1u64; SLOTS];
        values[0] = 0;
        let poly = crate::proof::lift(&values);
        assert!(!is_unit(&poly));
    }

    #[test]
    fn the_response_bound_is_positive_and_scales_with_width() {
        assert!(response_bound(29) > 0.0);
        assert!(response_bound(33) > response_bound(29));
    }

    #[test]
    fn parallel_verification_agrees_with_sequential() {
        use crate::prover::{prove, Rng};
        use crate::sample::{dot, uniform_from};
        use crate::statement::MATRIX_COLS;
        use crate::{constant_poly, Poly, SLOTS};

        let width = masking_width(2, 4).unwrap();
        let rows0: Vec<Vec<Poly>> = (0..CHALLENGE_DIM)
            .map(|row| (0..width).map(|c| uniform_from(b"K0", (row * width + c) as u32)).collect())
            .collect();
        let b_rows: Vec<Vec<Poly>> = (0..4 + 2 * 2 + 1)
            .map(|row| (0..width).map(|c| uniform_from(b"K1", (row * width + c) as u32)).collect())
            .collect();
        let keys = Keys::new(rows0, b_rows, 2, 4).unwrap();

        let matrix: Vec<Vec<Poly>> = (0..4)
            .map(|row| (0..MATRIX_COLS).map(|c| uniform_from(b"A", (row * MATRIX_COLS + c) as u32)).collect())
            .collect();
        let secret: Vec<Poly> = (0..MATRIX_COLS)
            .map(|i| constant_poly(((i % 7) as i64 - 3).rem_euclid(crate::Q as i64) as u64))
            .collect();
        let public: Vec<Poly> = matrix.iter().map(|row| dot(row, &secret)).collect();
        let mut ring: Vec<Vec<Poly>> = (0..SLOTS.pow(2))
            .map(|k| (0..4).map(|c| uniform_from(b"pk", (k * 4 + c) as u32)).collect())
            .collect();
        ring[3] = public;
        let statement = Statement::new(matrix, ring, 2).unwrap();

        let mut proofs = Vec::new();
        for seed in 0..3u64 {
            let mut rng = Rng::from_seed_for_tests(90 + seed);
            proofs.push(prove(&keys, &statement, &secret, 3, b"parallel", &mut rng).unwrap());
        }

        let parallel = verify_many(&keys, &statement, &proofs, b"parallel");
        assert_eq!(parallel, vec![true, true, true]);

        // tamper with one and confirm only that one flips
        let mut broken = proofs.clone();
        broken[1].response[0][0] = (broken[1].response[0][0] + 1) % crate::Q;
        let mixed = verify_many(&keys, &statement, &broken, b"parallel");
        assert_eq!(mixed, vec![true, false, true]);
    }

    /// Build a `(keys, matrix, secret)` rig at depth 2 and `rows` rows.
    fn batch_rig(rows: usize) -> (Keys, Vec<Vec<Poly>>, Vec<Poly>) {
        use crate::sample::uniform_from;
        use crate::statement::MATRIX_COLS;
        use crate::{constant_poly, Poly};

        let width = masking_width(2, rows).unwrap();
        let rows0: Vec<Vec<Poly>> = (0..CHALLENGE_DIM)
            .map(|row| {
                (0..width)
                    .map(|c| uniform_from(b"K0", (row * width + c) as u32))
                    .collect()
            })
            .collect();
        let b_rows: Vec<Vec<Poly>> = (0..rows + 2 * 2 + 1)
            .map(|row| {
                (0..width)
                    .map(|c| uniform_from(b"K1", (row * width + c) as u32))
                    .collect()
            })
            .collect();
        let keys = Keys::new(rows0, b_rows, 2, rows).unwrap();
        let matrix: Vec<Vec<Poly>> = (0..rows)
            .map(|row| {
                (0..MATRIX_COLS)
                    .map(|c| uniform_from(b"A", (row * MATRIX_COLS + c) as u32))
                    .collect()
            })
            .collect();
        let secret: Vec<Poly> = (0..MATRIX_COLS)
            .map(|i| constant_poly(((i % 7) as i64 - 3).rem_euclid(crate::Q as i64) as u64))
            .collect();
        (keys, matrix, secret)
    }

    /// A ring with the honest public key at `honest`, every other member a decoy.
    fn batch_ring(matrix: &[Vec<Poly>], secret: &[Poly], honest: usize) -> Vec<Vec<Poly>> {
        use crate::sample::{dot, uniform_from};
        use crate::Poly;
        let public: Vec<Poly> = matrix.iter().map(|row| dot(row, secret)).collect();
        let mut ring: Vec<Vec<Poly>> = (0..SLOTS.pow(2))
            .map(|k| {
                (0..matrix.len())
                    .map(|c| uniform_from(b"pk", (k * matrix.len() + c) as u32))
                    .collect()
            })
            .collect();
        ring[honest] = public;
        ring
    }

    #[test]
    fn batch_verification_agrees_with_sequential_on_every_input() {
        use crate::prover::{prove, Rng};

        let rows = 5; // the tagged statement height: k=4 plus the tag row
        let (keys, matrix, secret) = batch_rig(rows);
        let statements = [
            Statement::new(matrix.clone(), batch_ring(&matrix, &secret, 3), 2).unwrap(),
            Statement::new(matrix.clone(), batch_ring(&matrix, &secret, 700), 2).unwrap(),
            Statement::new(matrix.clone(), batch_ring(&matrix, &secret, 1023), 2).unwrap(),
        ];
        let messages: [&[u8]; 3] = [b"alpha", b"beta", b"gamma"];
        let mut proofs = Vec::new();
        for (index, statement) in statements.iter().enumerate() {
            let mut rng = Rng::from_seed_for_tests(9000 + index as u64);
            let honest = [3usize, 700, 1023][index];
            proofs.push(prove(&keys, statement, &secret, honest, messages[index], &mut rng).unwrap());
        }

        // The sequential answer is the reference; the batch answer must equal it exactly.
        let sequential: Vec<bool> = statements
            .iter()
            .zip(proofs.iter())
            .zip(messages.iter())
            .map(|((statement, proof), message)| {
                verify(&keys, statement, proof, message).unwrap()
            })
            .collect();
        assert_eq!(sequential, vec![true, true, true]);

        for threads in [1usize, 2, 3, 5] {
            let entries: Vec<BatchItem<'_>> = (0..3)
                .map(|index| {
                    BatchItem::Entry(BatchEntry {
                        statement: &statements[index],
                        proof: &proofs[index],
                        message: messages[index],
                        relations: &[],
                    })
                })
                .collect();
            assert_eq!(
                verify_batch(&keys, &entries, threads),
                sequential,
                "batch verdicts changed with {threads} threads"
            );
        }

        // Negatives: a tampered proof, a substituted decoy and a wrong message must each flip
        // only their own entry. A batch that accepts any of these is a security defect.
        let mut tampered = proofs.clone();
        tampered[1].response[0][0] = (tampered[1].response[0][0] + 1) % crate::Q;
        let decoy_statement =
            Statement::new(matrix.clone(), {
                let mut ring = batch_ring(&matrix, &secret, 3);
                // Substitute one decoy for a different key: the honest member is untouched, so
                // only the ring binding can reject this. It must.
                ring[512] = (0..rows)
                    .map(|c| crate::sample::uniform_from(b"decoy-swap", c as u32))
                    .collect();
                ring
            }, 2)
            .unwrap();
        let statements_bad = [&statements[0], &statements[1], &decoy_statement];
        let messages_bad: [&[u8]; 3] = [b"alpha", b"beta", b"not gamma"];
        let entries: Vec<BatchItem<'_>> = (0..3)
            .map(|index| {
                BatchItem::Entry(BatchEntry {
                    statement: statements_bad[index],
                    proof: &tampered[index],
                    message: messages_bad[index],
                    relations: &[],
                })
            })
            .collect();
        assert_eq!(verify_batch(&keys, &entries, 2), vec![true, false, false]);

        // A malformed item is a verdict, not an abort: it must not hide its neighbours.
        let entries = [
            BatchItem::Entry(BatchEntry {
                statement: &statements[0],
                proof: &proofs[0],
                message: messages[0],
                relations: &[],
            }),
            BatchItem::Invalid,
            BatchItem::Entry(BatchEntry {
                statement: &statements[2],
                proof: &proofs[2],
                message: messages[2],
                relations: &[],
            }),
        ];
        assert_eq!(verify_batch(&keys, &entries, 2), vec![true, false, true]);
    }

    #[test]
    fn observed_stages_match_the_traced_stages() {
        use crate::prover::{prove, Rng};

        let (keys, matrix, secret) = batch_rig(4);
        let statement = Statement::new(matrix.clone(), batch_ring(&matrix, &secret, 9), 2).unwrap();
        let mut rng = Rng::from_seed_for_tests(41);
        let proof = prove(&keys, &statement, &secret, 9, b"observed", &mut rng).unwrap();

        let (ok, traced) = verify_traced(&keys, &statement, &proof, b"observed").unwrap();
        assert!(ok);
        let mut observed = Vec::new();
        let again = verify_observed(
            &keys,
            &statement,
            &proof,
            b"observed",
            &[],
            &mut |name| observed.push(name),
        )
        .unwrap();
        assert!(again);
        assert_eq!(observed, traced);
    }

    #[test]
    fn the_infinity_bound_is_inclusive() {
        assert!(within_infinity_bound(31_001, 31_001));
        assert!(within_infinity_bound(-31_001, 31_001));
        assert!(within_infinity_bound(0, 31_001));
        assert!(!within_infinity_bound(31_002, 31_001));
        assert!(!within_infinity_bound(-31_002, 31_001));
        assert!(within_infinity_bound(20_075, 20_075));
        assert!(!within_infinity_bound(20_076, 20_075));
    }

    #[test]
    fn a_wrong_sized_proof_is_rejected() {
        use crate::statement::{Keys, Statement};
        let width = masking_width(2, 4).unwrap();
        let row = vec![[0u64; crate::D]; width];
        let keys = Keys::new(vec![row.clone(); CHALLENGE_DIM], vec![row; 9], 2, 4).unwrap();
        let matrix = vec![vec![[0u64; crate::D]; MATRIX_COLS]; 4];
        let keys_ring = vec![vec![[0u64; crate::D]; 4]; SLOTS.pow(2)];
        let statement = Statement::new(matrix, keys_ring, 2).unwrap();
        let proof = ProofWire {
            commitment: vec![[0u64; crate::D]; 1],
            h: [0u64; crate::D],
            omega: [0u64; crate::D],
            challenge: [0i64; crate::D],
            challenge_prime: [0i64; crate::D],
            response_prime: vec![[0u64; crate::D]; 1],
            response: vec![[0u64; crate::D]; 1],
        };
        assert_eq!(verify(&keys, &statement, &proof, b"m").unwrap(), false);
    }
}
