//! Prover as a subprocess: read a request on **stdin**, write a proof file.
//!
//! The request carries the spend secret in the clear (the ring's secret polynomial), so it must not exist on
//! disk. It used to be written to a 0600 file inside a 0700 temporary directory and deleted afterwards, which
//! left two residual problems (C-10 M2, M3): on Windows the file was protected only by whatever ACL `%TEMP%`
//! inherited and `TEMP`/`TMP` could redirect that, and a hard kill between write and delete left the secret
//! behind. A pipe has neither problem, and the child is already a separate process, so nothing else changes.
//!
//! A subprocess rather than FFI because there are no crates available offline for
//! `pyo3`, and because the boundary is one call per proof: ~40 ms of process start
//! against ~500 ms of proving is not worth a build dependency.
//!
//! Request layout, all little-endian:
//!
//! ```text
//! u32 depth | u32 rows | u32 cols | u32 kappa | u32 width | u32 index | u32 message_len
//! message
//! rows0   : kappa * width polys
//! rows    : (rows + 2*depth + 1) * width polys
//! matrix  : rows * cols polys
//! ring    : 32^depth * rows polys
//! secret  : cols polys
//! ```
//!
//! The matrix and ring are passed **extended** when the caller wants a tagged
//! proof: `A_ext = [A; A']` and `(pk_j, T)` for every member. The prover does not
//! need to know that; it proves the statement it is given.

use radix_lattice::codec::{decode_poly, encode_challenge, encode_poly};
use radix_lattice::prover::{prove, Attempts, Rng};
use radix_lattice::sample::uniform_from;
use radix_lattice::statement::{Keys, Statement, CHALLENGE_DIM};
use radix_lattice::{Poly, D, SLOTS};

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

fn main() {
    let mut args = std::env::args().skip(1);
    // One argument: where to write the proof. The request arrives on stdin, because it holds the spend
    // secret and a pipe is the only place it can be that is not a file. There is no seed argument and never
    // will be again: the mask stream used to be seeded by a 64-bit value passed here, and a captured seed
    // plus a published proof recovers the spend secret (C-10 C1). `Rng::from_transcript` below derives the
    // stream from the request itself instead.
    let output_path = match args.next() {
        Some(path) => {
            if args.next().is_some() {
                eprintln!("usage: prove_request <proof-output-path>   (request on stdin)");
                std::process::exit(2);
            }
            path
        }
        None => {
            eprintln!("usage: prove_request <proof-output-path>   (request on stdin)");
            std::process::exit(2);
        }
    };

    let mut data = Vec::new();
    std::io::Read::read_to_end(&mut std::io::stdin(), &mut data).expect("read request from stdin");
    let mut reader = Reader {
        data: &data,
        cursor: 0,
    };

    let depth = reader.u32() as usize;
    let rows = reader.u32() as usize;
    let cols = reader.u32() as usize;
    let kappa = reader.u32() as usize;
    let width = reader.u32() as usize;
    let index = reader.u32() as usize;
    let message_len = reader.u32() as usize;
    let range_count = reader.u32() as usize;
    // `carry_count` was missing here while `verify_request.rs` read it, so this binary parsed a
    // request four bytes out of step with the verifier and could not consume one the verifier
    // accepted. One writer, two readers, two layouts -- the reader was wrong.
    let carry_count = reader.u32() as usize;
    let message = reader.bytes(message_len).to_vec();

    assert_eq!(kappa, CHALLENGE_DIM, "kappa must match the manifest");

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

    Attempts::reset();
    // The whole request keys the stream: the secret, the message, the matrix and the ring are all in
    // `data`, so no two different spends share a mask and nothing secret has to cross the process
    // boundary except the request file itself.
    let mut rng = Rng::from_transcript(&[b"radix/domain/tagged-signature", &data]);
    let proof = match prove(&keys, &statement, &secret, index, &message, &mut rng) {
        Ok(proof) => proof,
        Err(error) => {
            eprintln!("prove failed: {error}");
            std::process::exit(2);
        }
    };

    std::fs::write(&output_path, proof.encode()).expect("write proof");
    // C-10 M7: the request buffer holds the spend secret in the clear, and `secret` is that secret parsed. Neither
    // has any use after the proof is written, so both are wiped rather than left for the allocator to reuse.
    radix_lattice::zero::wipe(&mut data);
    let mut secret = secret;
    radix_lattice::zero::wipe_polys(&mut secret);
    eprintln!(
        "proved in {} attempts, {} bytes -> {output_path}",
        Attempts::get(),
        proof.encode().len()
    );

    // Silence unused-import warnings for helpers kept for symmetry with the tests.
    let _ = encode_challenge;
    let _ = encode_poly;
    let _ = uniform_from;
}
