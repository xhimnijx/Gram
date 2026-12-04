"""AI role-play experiment — launch-relevant attack/negative checks against shipped P0-1b.

WHAT THIS IS
============
A self-contained reproduction of the small, launch-relevant attack and negative checks an
internal auditor can run without a full prover. It imports the *real* shipped model
(`radix_core.candidate_b.lattice`, `radix_testnet.tagged`, `radix_testnet.chain`) rather
than reimplementing it, and it reports one PASS/FAIL line per check.

    AI ROLE-PLAY EXPERIMENT — not an audit by a human, not a third-party audit, no
    security guarantee, no value. The checks below are evidence about this tree only.

WHAT IS CHECKED
===============
1. `value-class-derivation`   -- the class components (P0-1b zero-row filter) are a function
                                 of the anchor ledger, and a spend's own forged class list is
                                 discarded by `TaggedSpend.value_bound` (the seam the chain uses).
2. `zero-row-no-witness`      -- the proved matrix's class rows are identically zero; a member
                                 stamped with the constant 1 is outside the image of `M`, and
                                 the relaxed extractor relation `0 = c*·b` would force `c* = 0`
                                 for `b = 1` (a unit), which the extractor excludes.
3. `non-canonical-component`  -- a class component that is not the *constant* 0 or 1 (e.g. `X`,
                                 the vector `(1,1,...,1)`, `2`, a wrong-length tuple) is refused
                                 by the verifier API. This is the "non-canonical / off-constant-
                                 slot" case the 2026-12-03 boundary defect required fixing.
4. `statement-separation`     -- the attacker's lying statement (all class bits 0) produces a
                                 different statement digest from the chain-derived statement, so
                                 a genuine proof over the lie cannot be replayed as the chain's
                                 statement. (The full end-to-end version, with a genuine forged
                                 proof, is `tests/test_testnet_inflation_regression.py`; it
                                 takes real proofs and is run separately, not here.)
5. `tag-double-spend`         -- tags are a deterministic function of the witness; the chain's
                                 real `_check_spend` refuses a recorded tag, refuses one tag twice
                                 in one spend, and does not refuse a first-use tag on that rule.
6. `f1-knowledge-error-floor` -- recompute the SMILE extraction floor `32·p^{d/ell}` at the
                                 paper's `p ≈ 2^-31.4`, `d/ell = 4`: ≈2^-120.6, i.e. the "128-bit"
                                 framing is unsupported and the claim band is ~121–124 bits.
7. `f5a-infinity-boundary`    -- Python's inclusive `|centered| <= limit` rule agrees with the
                                 Rust verifier's *source* predicate. (The built Rust binary in
                                 this checkout is older than `verifier.rs`, so runtime parity
                                 cannot be executed here; the script says so rather than skipping
                                 silently.)
8. `f7-duck-typed-output`     -- a duck-typed output object is refused at construction, so the
                                 payload verified cannot differ from the payload serialised.
9. `f5b-statement-seam`       -- the Rust wrapper uses `TaggedSpend.statement_rings()`, and the
                                 chain's `value_bound` clears `proof_rings`, so a peer cannot
                                 choose the statement its signature is checked against.

WHAT THIS SCRIPT CANNOT MODEL (documented honestly)
====================================================
* **A genuinely forged proof.** The strongest end-to-end attack — the attacker builds a real
  SMILE proof over their own lying statement (`class = 0` for their key) and the chain derives
  `class = 1` — needs the prover. One depth-2 Python proof costs ~1–2 minutes, so it is out of
  this script's <1 minute budget. The repository test for it is
  `tests/test_testnet_inflation_regression.py` (real proofs, both backends; the Rust leg skips
  when the Rust binary is stale/absent). This script checks the statement-derivation seam that
  makes that attack fail, not the forged proof itself.
* **Breaking the tag reduction.** Showing that a second, different tag for the same key needs
  an M-SIS solution is a reduction, not a runnable attack at these parameters; nothing here
  claims to have found one.
* **A class component of value 1 that opens.** No witness exists (that is check 2); producing
  one would be a break of the construction, so it cannot be "run".
* **A Rust-vs-Python differential on a real proof.** `proof_rust/target/release/*.exe` exist in
  this checkout but are older than `proof_rust/src/verifier.rs` (the 2026-12-04 F5 fixes), so
  `rust_backend.available()` is False. The check below compares predicates at source level only.

Run from the repository root:

    python experiments/ai_only/audit_attacks.py

Exit status: 0 when every check PASSes (the expected state of this tree), 1 if any FAILs —
a FAIL means an attack or a regression the report must escalate, not a script error.
"""

from __future__ import annotations

import math
import random
import sys
import time
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from radix_core.candidate_b.lattice import ring
from radix_core.candidate_b.lattice import ring_signature as RS
from radix_core.candidate_b.lattice import setmembership as S
from radix_core.candidate_b.lattice import value_binding as VB
from radix_core.candidate_b.lattice import params as lattice_params
from radix_core.candidate_b.lattice.params import SMILE
from radix_core.candidate_b.lattice.spend import Output
from radix_testnet import chain as C
from radix_testnet import params as P
from radix_testnet import rust_backend
from radix_testnet import tagged as T

ZERO = (0,) * SMILE.ring_degree
ONE = (1,) + (0,) * (SMILE.ring_degree - 1)
X = (0, 1) + (0,) * (SMILE.ring_degree - 2)
ALL_ONES = (1,) * SMILE.ring_degree

RESULTS: list[tuple[str, bool, str]] = []


def check(name: str, passed: bool, detail: str) -> None:
    RESULTS.append((name, passed, detail))


def _cheap_key(rng: random.Random, forbidden: set) -> tuple:
    """A well-formed 4-polynomial key tuple. No preimage is needed for these checks."""
    while True:
        key = tuple(ring.sample_uniform(rng, SMILE) for _ in range(SMILE.matrix_rows))
        if key not in forbidden:
            forbidden.add(key)
            return key


def run() -> None:
    started = time.time()
    params = P.parameters()
    rng = random.Random(20261204)
    D = SMILE.ring_degree

    # One real key pair (used for tag derivation and as the "own" member); the other 1,023
    # members are random keys: no secret is needed for the statements these checks build.
    secret, public = RS.keygen(params, random.Random(20261204))
    _recipient_secret, recipient_public = RS.keygen(params, random.Random(31))
    seen = {public}
    ring_keys = tuple(_cheap_key(rng, seen) for _ in range(params.ring_size - 1)) + (public,)
    own = ring_keys.index(public)
    anchor = b"\x11" * 32

    # ------------------------------------------------------------------ 1. class derivation
    honest_ledger = {public: {1}}                      # the ledger records 1 atom for our key
    honest_bits = VB.class_components(ring_keys, 1, honest_ledger)
    lying_declared = 1_000_000_000
    lying_bits = VB.class_components(ring_keys, lying_declared, honest_ledger)

    outputs = (Output(key=recipient_public, value=lying_declared - 1),)
    forged = T.TaggedSpend(
        anchor=anchor,
        input_values=(lying_declared,),
        rings=(ring_keys,),
        outputs=outputs,
        fee=1,
        signatures=(None,),
        tags=((ZERO,),),
        # The lie: the attacker supplies class components saying "my member holds the value".
        class_bits=(tuple((ZERO,) for _ in ring_keys),),
    )
    bound = T.value_bound(forged, honest_ledger)

    check(
        "value-class-derivation",
        honest_bits[own][0] == ZERO
        and all(bit[0] == ONE for i, bit in enumerate(honest_bits) if i != own)
        and all(bit[0] == ONE for bit in lying_bits)
        and bound.class_bits is not None
        and bound.class_bits[0][own][0] == ONE
        and bound.class_bits[0] != forged.class_bits[0],
        "ledger derives class 0 for the honest holder and 1 otherwise; the spend's own forged "
        "list is discarded and the attacker's member is stamped 1 for the lying value",
    )

    # ------------------------------------------------------------------ 2. zero row / no witness
    tag = RS.tag_of(params, secret)
    class_rows = params.extended[len(params.matrix) + len(params.tag_matrix):]
    members = RS._members(params, ring_keys, tag, lying_bits)
    target = members[own]
    # Target layout: key (4) + tag (1) + class component (1); the class component is last
    # when the statement has exactly one class row (the shipped configuration).
    target_class = target[-1]
    # For every witness w, the class block of M·w is sum over the identically-zero class rows;
    # so a member whose class component is 1 is not in the image of M.
    no_witness = target_class == ONE
    # The relaxed extractor relation gives 0 = c*·b_iota. For b_iota = 1 that reads c* = 0,
    # because 1 is a unit: multiplying by any c keeps it c, so c·1 = 0 forces c = 0.
    c_sample = tuple(rng.randrange(1, SMILE.modulus) for _ in range(D))
    one_is_a_unit = S._is_unit(ONE, SMILE)
    zero_row_forces_cstar_zero = ring.mul(c_sample, ONE, SMILE) == c_sample
    check(
        "zero-row-no-witness",
        all(all(coefficient == 0 for coefficient in poly) for row in class_rows for poly in row)
        and no_witness
        and one_is_a_unit
        and zero_row_forces_cstar_zero
        and not S._is_unit(ZERO, SMILE),
        "class rows are identically zero; a stamped-1 member has no witness in the image of M; "
        "0 = c* times 1 forces c* = 0 (1 is a unit and the extractor excludes c* = 0)",
    )

    # ------------------------------------------------------------------ 3. non-canonical component
    refused = {}
    for label, bad in (
        ("X (off the constant slot)", X),
        ("(1,1,...,1) [NOT the constant 1]", ALL_ONES),
        ("2", (2,) + (0,) * (D - 1)),
        ("wrong length", (0,) * (D - 1)),
    ):
        try:
            RS._members(params, ring_keys, tag, ((bad,),) * len(ring_keys))
            refused[label] = "ACCEPTED"
        except RS.RingSignatureError:
            refused[label] = "refused"
    try:
        RS._members(params, ring_keys, tag, None)
        none_refused = False
    except RS.RingSignatureError:
        none_refused = True
    public_api_refuses = RS.verify_tagged(
        params, ring_keys, tag, b"message", None,
        class_bits=((X,),) * len(ring_keys),
    ) is False
    check(
        "non-canonical-component",
        all(state == "refused" for state in refused.values())
        and none_refused
        and public_api_refuses,
        "the verifier API refuses non-constant class components: "
        + ", ".join(f"{label}: {state}" for label, state in refused.items())
        + "; None class bits refused; public verify_tagged returns False",
    )

    # ------------------------------------------------------------------ 4. statement separation
    lying_statement = S.Statement(
        matrix=params.extended,
        keys=RS._members(params, ring_keys, tag, forged.class_bits[0]),
        depth=params.depth,
    )
    derived_statement = S.Statement(
        matrix=params.extended,
        keys=RS._members(params, ring_keys, tag, bound.class_bits[0]),
        depth=params.depth,
    )
    lying_digest = S.ring_digest(lying_statement, SMILE)
    derived_digest = S.ring_digest(derived_statement, SMILE)
    check(
        "statement-separation",
        lying_digest != derived_digest and bound.proof_rings is None,
        "the attacker's lie and the chain-derived statement have different ring digests "
        f"({lying_digest[:6].hex()} != {derived_digest[:6].hex()}); value_bound clears proof_rings",
    )

    # ------------------------------------------------------------------ 5. tag / double spend
    # The tag is T = A'·s: deterministic in the witness.
    tag_twice = RS.tag_of(params, secret)
    other_secret, _other_public = RS.keygen(params, random.Random(32))
    other_tag = RS.tag_of(params, other_secret)
    the_chain = C.Chain(parameters=params, depth=P.DEPTH)
    the_chain.genesis([(public, 1)])

    def chain_refusal(tag_value, tag_value_2=None) -> str:
        spend_tags = (tag_value,) if tag_value_2 is None else (tag_value, tag_value_2)
        values = (1,) * len(spend_tags)
        rings = (ring_keys[:1],) * len(spend_tags)
        outputs = (Output(key=recipient_public, value=len(values) - 1),)
        spend = T.TaggedSpend(
            anchor=the_chain.anchor,
            input_values=values,
            rings=rings,
            outputs=outputs,
            fee=1,
            signatures=(None,) * len(spend_tags),
            tags=spend_tags,
        )
        try:
            the_chain._check_spend(spend)  # the real ledger rule; signatures are never reached
        except C.ChainError as error:
            return str(error)
        return "no error"

    first_use = chain_refusal(tag_twice)
    the_chain.spent_tags.add(T.TaggedSpend.tag_bytes(T.TaggedSpend(
        anchor=the_chain.anchor,
        input_values=(1,),
        rings=(ring_keys[:1],),
        outputs=(Output(key=recipient_public, value=0),),
        fee=1,
        signatures=(None,),
        tags=(tag_twice,),
    ))[0])
    second_use = chain_refusal(tag_twice)
    # A fresh tag (not in spent_tags) so the earlier double-spend check cannot mask this one.
    duplicate_in_one_spend = chain_refusal(other_tag, other_tag)
    check(
        "tag-double-spend",
        tag_twice == tag
        and other_tag != tag
        and "double spend" not in first_use
        and "double spend" in second_use
        and "same tag twice" in duplicate_in_one_spend,
        "tag deterministic in the witness; first use passes the double-spend rule "
        f"(got: {first_use!r}); second use refused ({second_use!r}); one spend reusing a tag "
        f"refused ({duplicate_in_one_spend!r})",
    )

    # ------------------------------------------------------------------ 6. F1 floor
    p = 2.0 ** -31.4  # SMILE Lemma A.1 at q ≈ 2^32 and d/ell = 4 (paper's value)
    floor_bits = math.log2(32 * p ** 4)
    per_challenge_bits = math.log2(2 * p ** 4 + SMILE.modulus ** -4)
    check(
        "f1-knowledge-error-floor",
        -121.0 < floor_bits < -120.0
        and -125.0 < per_challenge_bits < -123.0
        and lattice_params.SECURITY_BITS == 128,
        f"32*p^(d/ell) = 2^{floor_bits:.3f}; per-challenge term = 2^{per_challenge_bits:.3f}; "
        f"source flag SECURITY_BITS={lattice_params.SECURITY_BITS}. The proven level is the "
        "121-124-bit band, not 128",
    )

    # ------------------------------------------------------------------ 7. F5a boundary parity
    inclusive = (
        S.within_infinity_bound(31_001, 31_001, SMILE.modulus)
        and S.within_infinity_bound(SMILE.modulus - 31_001, 31_001, SMILE.modulus)
        and not S.within_infinity_bound(31_002, 31_001, SMILE.modulus)
        and not S.within_infinity_bound(SMILE.modulus - 31_002, 31_001, SMILE.modulus)
    )
    verifier_rs = (REPO / "proof_rust" / "src" / "verifier.rs").read_text(encoding="utf-8")
    rust_inclusive = "-limit <= centered && centered <= limit" in verifier_rs
    rust_reason = rust_backend.stale()
    rust_runtime_note = (
        "runtime Rust/Python parity NOT executed here: " + rust_reason
        if rust_reason
        else "Rust binary is current; pytest tests/test_differential_rust.py exercises runtime parity"
    )
    check(
        "f5a-infinity-boundary",
        inclusive and rust_inclusive,
        "Python accepts exactly +/-limit and refuses +/-(limit+1); the Rust source has the same "
        f"inclusive predicate. {rust_runtime_note}",
    )

    # ------------------------------------------------------------------ 8. F7 duck typing
    class NotAnOutput:
        value = 1

    try:
        T.TaggedSpend(
            anchor=anchor,
            input_values=(1,),
            rings=(ring_keys[:1],),
            outputs=(NotAnOutput(),),
            fee=0,
            signatures=(None,),
            tags=(tag,),
        )
        duck_refused = False
    except T.SpendError:
        duck_refused = True
    check(
        "f7-duck-typed-output",
        duck_refused,
        "a non-Output note object is refused at TaggedSpend construction (F7), so verification "
        "and serialisation cannot see different payloads",
    )

    # ------------------------------------------------------------------ 9. F5b statement seam
    changed_poly = (1,) + (0,) * (D - 1)
    override_ring = (tuple(changed_poly for _ in range(SMILE.matrix_rows)),)
    seam_spend = T.TaggedSpend(
        anchor=anchor,
        input_values=(1,),
        rings=(ring_keys[:1],),
        outputs=(Output(key=recipient_public, value=0),),
        fee=1,
        signatures=(None,),
        tags=(tag,),
        proof_rings=(override_ring,),
    )
    seam = (
        seam_spend.statement_rings() == (override_ring,)
        and rust_backend._statement_rings(seam_spend) == seam_spend.statement_rings()
        and T.value_bound(seam_spend, {public: {1}}).proof_rings is None
    )
    check(
        "f5b-statement-seam",
        seam,
        "the Rust wrapper honours TaggedSpend.statement_rings() (F5b), and the chain's "
        "value_bound clears proof_rings so a peer cannot choose its verifier statement",
    )

    elapsed = time.time() - started
    failures = [name for name, passed, _detail in RESULTS if not passed]
    print(f"AI ROLE-PLAY EXPERIMENT - not an audit, no security guarantee. Model: commit "
          f"{_git_head()} (working tree may differ).")
    print(f"checks: {len(RESULTS)}  runtime: {elapsed:.1f}s")
    for name, passed, detail in RESULTS:
        print(f"RESULT {'PASS' if passed else 'FAIL'} {name}: {detail}")
    print(f"RESULT {'ALL PASS' if not failures else 'FAILURES: ' + ', '.join(failures)} "
          f"({len(RESULTS) - len(failures)}/{len(RESULTS)})")
    raise SystemExit(0 if not failures else 1)


def _git_head() -> str:
    """The commit the checks ran against, when git is available; never fatal."""
    try:
        import subprocess
        return subprocess.run(
            ["git", "-C", str(REPO), "rev-parse", "--short", "HEAD"],
            capture_output=True, text=True, check=False, timeout=10,
        ).stdout.strip() or "unknown"
    except Exception:  # noqa: BLE001 - diagnostics only
        return "unknown"


if __name__ == "__main__":
    run()
