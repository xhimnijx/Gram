//! Instrumentation for the F-1 prover profile.
//!
//! This module is not part of the protocol and nothing in a proof reads it. It exists
//! so the *shipped* prover logic (compiled again here with stage timers, see
//! `make_profile_sources.py`) can report where one real proof spends its time, and so
//! the counting allocator can report how much memory the proof actually needs.
//!
//! Two independent signals are recorded:
//!
//! * **time per stage**, via `start` / `mark` / `abort` / `finish` around the same
//!   statements the shipped `prover.rs` is split into. `mark(n)` means "we are now
//!   entering stage n", so the elapsed time since the previous mark is charged to the
//!   stage that was running.
//! * **quartic products per stage**, counted inside the crate's own `quartic_multiply`
//!   (the shipped `lib.rs` arithmetic compiled here, plus one relaxed atomic increment per
//!   product). Every ring multiplication is 32 of these: `mul_crt` runs 32, and the
//!   slot-domain set matrix calls `quartic_multiply` directly. The counter used to sit on
//!   `mul_crt`, which is why the slot-domain stage reported zero.
//!
//! The stage indices are shared with `profiled.rs`; they are generated together and the
//! names below are the contract. A mismatch would show up as a stage that never gets a
//! multiplication, not as a silent timing error, because every mark is exercised by a
//! valid proof.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

/// Number of accounted stages. `IDLE` is out of range and means "not inside an attempt".
pub const STAGES: usize = 13;
pub const IDLE: usize = STAGES;

pub const STAGE_NAMES: [&str; STAGES] = [
    "setup_public_check",
    "sampling",
    "w_dots",
    "commitment_dots",
    "ring_digest_head_cprime",
    "zprime_product",
    "set_matrix",
    "x1",
    "descent",
    "final_x_h_alphas",
    "a_values_dots",
    "psi_omega",
    "final_challenge_response",
];

static STAGE_NS: [AtomicU64; STAGES] = [const { AtomicU64::new(0) }; STAGES];
static STAGE_ENTERS: [AtomicU64; STAGES] = [const { AtomicU64::new(0) }; STAGES];
static STAGE_MULS: [AtomicU64; STAGES] = [const { AtomicU64::new(0) }; STAGES];
static STAGE_SLOTS: [AtomicU64; STAGES] = [const { AtomicU64::new(0) }; STAGES];
static STAGE_GLUE: [AtomicU64; STAGES] = [const { AtomicU64::new(0) }; STAGES];

thread_local! {
    static CURRENT: Cell<usize> = const { Cell::new(IDLE) };
    static LAST: Cell<Option<Instant>> = const { Cell::new(None) };
}

fn charge(current: usize, now: Instant) {
    if current < STAGES {
        LAST.with(|last| {
            if let Some(previous) = last.get() {
                let ns = now.saturating_duration_since(previous).as_nanos() as u64;
                STAGE_NS[current].fetch_add(ns, Ordering::Relaxed);
            }
            last.set(Some(now));
        });
    }
}

/// Begin a new attempt: stage 0 is running and the clock starts here.
pub fn start() {
    CURRENT.with(|current| current.set(0));
    LAST.with(|last| last.set(Some(Instant::now())));
    STAGE_ENTERS[0].fetch_add(1, Ordering::Relaxed);
}

/// Enter `stage`. The elapsed time is charged to the stage that was running.
pub fn mark(stage: usize) {
    let now = Instant::now();
    let current = CURRENT.with(|value| value.get());
    charge(current, now);
    if stage < STAGES {
        STAGE_ENTERS[stage].fetch_add(1, Ordering::Relaxed);
    }
    CURRENT.with(|value| value.set(stage));
}

fn stop() {
    let now = Instant::now();
    let current = CURRENT.with(|value| value.get());
    charge(current, now);
    CURRENT.with(|value| value.set(IDLE));
    LAST.with(|last| last.set(None));
}

/// A rejection return: charge the time spent on the rejection test to the stage that
/// ran, then leave the attempt. The next attempt calls `start` again.
pub fn abort() {
    stop();
}

/// The accepted return: charge the final stage, then leave the attempt.
pub fn finish() {
    stop();
}

fn count(stage_counts: &[AtomicU64; STAGES]) {
    let current = CURRENT.with(|value| value.get());
    if current < STAGES {
        stage_counts[current].fetch_add(1, Ordering::Relaxed);
    }
}

pub fn count_mul() {
    count(&STAGE_MULS);
}

pub fn count_slots() {
    count(&STAGE_SLOTS);
}

pub fn count_glue() {
    count(&STAGE_GLUE);
}

fn read(values: &[AtomicU64; STAGES]) -> Vec<u64> {
    values.iter().map(|value| value.load(Ordering::Relaxed)).collect()
}

pub fn snapshot_ns() -> Vec<u64> {
    read(&STAGE_NS)
}

pub fn snapshot_enters() -> Vec<u64> {
    read(&STAGE_ENTERS)
}

pub fn snapshot_muls() -> Vec<u64> {
    read(&STAGE_MULS)
}

pub fn snapshot_slots() -> Vec<u64> {
    read(&STAGE_SLOTS)
}

pub fn snapshot_glue() -> Vec<u64> {
    read(&STAGE_GLUE)
}

// ------------------------------------------------------------------ allocation

static ALLOC_CALLS: AtomicU64 = AtomicU64::new(0);
static ALLOC_BYTES: AtomicU64 = AtomicU64::new(0);
static LIVE_BYTES: AtomicU64 = AtomicU64::new(0);
static PEAK_LIVE: AtomicU64 = AtomicU64::new(0);

fn note_alloc(size: u64) {
    ALLOC_CALLS.fetch_add(1, Ordering::Relaxed);
    ALLOC_BYTES.fetch_add(size, Ordering::Relaxed);
    let live = LIVE_BYTES.fetch_add(size, Ordering::Relaxed) + size;
    let mut peak = PEAK_LIVE.load(Ordering::Relaxed);
    while live > peak {
        match PEAK_LIVE.compare_exchange_weak(peak, live, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => break,
            Err(actual) => peak = actual,
        }
    }
}

fn note_free(size: u64) {
    let _ = LIVE_BYTES.try_update(Ordering::Relaxed, Ordering::Relaxed, |live| {
        Some(live.saturating_sub(size))
    });
}

/// A pass-through allocator that counts calls and bytes. Peak *live* bytes is a lower
/// bound on the prover's heap requirement, measured rather than estimated.
pub struct CountingAllocator;

unsafe impl GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let pointer = System.alloc(layout);
        if !pointer.is_null() {
            note_alloc(layout.size() as u64);
        }
        pointer
    }

    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        System.dealloc(pointer, layout);
        note_free(layout.size() as u64);
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        let pointer = System.alloc_zeroed(layout);
        if !pointer.is_null() {
            note_alloc(layout.size() as u64);
        }
        pointer
    }

    unsafe fn realloc(&self, pointer: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        let moved = System.realloc(pointer, layout, new_size);
        if !moved.is_null() {
            if new_size >= layout.size() {
                note_alloc((new_size - layout.size()) as u64);
            } else {
                note_free((layout.size() - new_size) as u64);
            }
        }
        moved
    }
}

/// `(alloc_calls, alloc_bytes, live_bytes, peak_live_bytes)` since the last reset.
pub fn alloc_snapshot() -> [u64; 4] {
    [
        ALLOC_CALLS.load(Ordering::Relaxed),
        ALLOC_BYTES.load(Ordering::Relaxed),
        LIVE_BYTES.load(Ordering::Relaxed),
        PEAK_LIVE.load(Ordering::Relaxed),
    ]
}

/// Zero every counter. Called between proofs, so the reported peak belongs to one proof.
pub fn reset() {
    for table in [&STAGE_NS, &STAGE_ENTERS, &STAGE_MULS, &STAGE_SLOTS, &STAGE_GLUE] {
        for value in table.iter() {
            value.store(0, Ordering::Relaxed);
        }
    }
    ALLOC_CALLS.store(0, Ordering::Relaxed);
    ALLOC_BYTES.store(0, Ordering::Relaxed);
    LIVE_BYTES.store(0, Ordering::Relaxed);
    PEAK_LIVE.store(0, Ordering::Relaxed);
    CURRENT.with(|value| value.set(IDLE));
    LAST.with(|last| last.set(None));
}
