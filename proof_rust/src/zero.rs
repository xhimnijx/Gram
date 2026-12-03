//! Best-effort wiping of secret-bearing buffers (C-10 finding M7).
//!
//! Rust makes no promise that a dead buffer stays where it was: the allocator may reuse it, and the compiler may
//! remove a write it thinks nobody reads. `wipe` therefore writes through a volatile pointer and follows it with a
//! compiler fence, which is the standard cost/benefit point for "do not leave this in memory" without taking on a
//! dependency.
//!
//! **What this is not.** It cannot wipe a copy the operating system made: a core dump, a swap page, or a register
//! spill are all outside the program's control. That is why the process also drops `RLIMIT_CORE` and (on Linux) its
//! dumpable flag before it holds a secret -- see `radix_testnet/hardening.py`. This is the part the program can do;
//! the rest is stated rather than pretended.

/// Overwrite `bytes` with zeros in a way the optimizer is not allowed to remove.
///
/// Volatile stores are the only place a "write that must happen" can be expressed in stable Rust without a
/// dependency. The fence stops the compiler from reordering the wipe before the last read of the buffer.
pub fn wipe(bytes: &mut [u8]) {
    for byte in bytes.iter_mut() {
        // SAFETY: `byte` is a valid, aligned, exclusively-borrowed u8 for the duration of this store.
        unsafe {
            std::ptr::write_volatile(byte, 0);
        }
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

/// Wipe a vector of ring elements, which is how this crate stores the spending secret and the masks.
pub fn wipe_polys(polys: &mut [crate::Poly]) {
    for poly in polys.iter_mut() {
        for coefficient in poly.iter_mut() {
            // SAFETY: as above; `coefficient` is a valid, aligned, exclusively-borrowed u64.
            unsafe {
                std::ptr::write_volatile(coefficient, 0);
            }
        }
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wipe_really_clears_the_buffer() {
        let mut secret = *b"a passphrase and a spend secret";
        wipe(&mut secret);
        assert!(secret.iter().all(|byte| *byte == 0), "the buffer still holds a secret");
    }

    #[test]
    fn wipe_accepts_an_empty_buffer() {
        let mut nothing: [u8; 0] = [];
        wipe(&mut nothing);
    }

    #[test]
    fn wipe_polys_clears_every_coefficient() {
        let mut polys = [[0u64; crate::D], [0u64; crate::D]];
        for (index, poly) in polys.iter_mut().enumerate() {
            for (slot, coefficient) in poly.iter_mut().enumerate() {
                *coefficient = (index * 1000 + slot) as u64;
            }
        }
        wipe_polys(&mut polys);
        assert!(polys.iter().all(|poly| poly.iter().all(|value| *value == 0)));
    }
}
