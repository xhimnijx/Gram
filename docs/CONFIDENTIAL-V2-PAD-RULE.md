# CONFIDENTIAL-V2-PAD-RULE — fresh, independent pads for coin anonymity

**Status: normative wallet rule for the Confidential V2 programme (D15); design only, not implemented, not activated,
not reviewed, not a claim.** It records finding D1 of the independent review
([`docs/AUDITS/2026-12-04-confidential-v2-design-review.md`](AUDITS/2026-12-04-confidential-v2-design-review.md) §2.D),
tracked as PLAN C-30. It constrains `docs/CONFIDENTIAL-V2-COIN-BINDING.md` §3 and serves `docs/ANONYMITY-V2.md` §2.1,
whose anonymity criteria are **conditional** on a wallet obeying it. Nothing here is enforced by consensus or the
verifier, and this document adds no proof and no measurement.

## 1. The pad, and the rule

A note's ledger coin is `C_iota = (t_0,iota, u_iota)` with `t_0,iota = B_c·rho_iota` and
`u_iota = <b_c,rho_iota> + v_iota·e` (`docs/CONFIDENTIAL-V2-DESIGN.md` §2; `rho_iota` = `ρ_ι`). The proof adds, per
coin, a secret pad block `rho_tilde_c` (`ρ̃_c`) inside the proof commitment opening and publishes only

```
T_0,c = B_c · rho_tilde_c                 (commitment to zero)
t'_c  = <b_c, rho_tilde_c> + A_c          (commitment to the amount A_c)
```

with witnessed difference `rho_w := rho_iota - rho_tilde_in` (`rho_w` is `ρ_w`). The verifier derives, per ring member
`j`, the component `(t_0,j - T_0,in, u_j - t'_in)` and checks the relation of COIN-BINDING §3.3 against it.

**The rule.** For every input coin the wallet/prover MUST choose `rho_tilde_in` by a fresh draw from the declared short
pad distribution, and that draw MUST be:

1. **fresh** — a new CSPRNG draw for every proof, never replayed across coins, inputs or transactions;
2. **independent** — statistically independent of the note opening `rho_iota`, the note value `v_iota`, the key
   secret `s`, the KDF output/note salt and the transaction contents;
3. **sampled as specified** — from the short distribution the parameter set fixes (the "short as selected" requirement
   of `docs/CONFIDENTIAL-V2-COIN-BINDING.md` §4.3: a uniform *opening* would break the response bound and M-LWE hiding);
   not zero, not a constant;
4. **never `rho_iota` and never a deterministic function of it** — not `rho_iota`, not `KDF(rho_iota, ...)`, not
   `rho_iota + delta`, not a hash-to-opening or any other computable map of the note opening.

For output coins the byte rule of COIN-BINDING §3.5 requires `rho_tilde_out = rho_out`, the recipient's KDF opening,
so the recipient's scan succeeds and the output is spendable. That equality is a different requirement, on a
different coin, and is not the failure mode below: `rho_out` is not the input note's opening. It does not license an
input pad derived from that input's opening.

## 2. Why `rho_w = 0` / `rho_tilde = rho_iota` is prohibited

With `rho_tilde_in = rho_iota` (equivalently `rho_w = 0`, the shortest response, always in bounds) and the honest
amount message `A_in = v_iota·e`, the public components satisfy

```
T_0,in = B_c·rho_iota = t_0,iota        and        t'_in = <b_c,rho_iota> + v_iota·e = u_iota
```

so the true member's verifier-derived component `(t_0,iota - T_0,in, u_iota - t'_in)` is **identically zero** while,
except with negligible probability, every other member's is not. Any observer recomputes this from the wire and the
anchor: the index is published, the effective set is 1, entropy is 0 bits. The choice is natural — the shortest
response, needing no randomness — which is why review D1 rates the gap HIGH.

Two consequences make the prohibition a rule, not a preference. `rho_w = 0` is not the only leaking choice: any
deterministic function of `rho_iota` landing on the same public components, or one an adversary who learns the opening
can reproduce, singles the member out or breaks the independence the symmetry argument of COIN-BINDING §5 assumes.
And the pad is the *only* member-shifting public value; if it is a function of the member, the per-member components
stop being ledger data shifted by a member-independent mask.

## 3. A wallet rule the verifier cannot check

The pad is a witness coordinate. The verifier receives only `T_0,c` and `t'_c`; any short `rho_tilde_c` produces an
accepting proof, and no relation binds the pad to its generating distribution. **The verifier cannot distinguish a
fresh pad from `rho_tilde_in = rho_iota`** — it does not know `rho_iota` — so no consensus rule, proof check or
Python/Rust parity test can enforce this. Anonymity is therefore conditional on wallet behaviour, as review D1 and
`docs/ANONYMITY-V2.md` §2.1 record. Decoy selection has the same shape (`docs/ANONYMITY-V2.md` §2.5), but the pad is
worse: the failure is publicly detectable *after the fact* and gives the index with certainty.

## 4. Where it must be implemented

1. **Wallet note-opening selection.** When assembling a spend, the wallet draws one fresh pad block per input coin from
   an independent CSPRNG before building the proof witness, and keeps no state that would let the draw be repeated. It
   MUST NOT derive the pad from the note opening, salt, shared secret, amount, message or any deterministic counter an
   observer or counterparty can reproduce.
2. **Proof-witness builder.** The builder that assembles `r_comm` and `rho_w` is the last mechanical hold: it MUST
   reject an absent pad, a zero pad, a pad equal to `rho_iota` and a pad reused from a previous proof, and MUST sample
   the pad itself rather than accept a caller-supplied block. The output-coin builder uses the §3.5 rule
   (`rho_tilde_out = rho_out`) instead.

Both sites are wallet/test code, not consensus code. A frozen vector embedding an input pad must satisfy the rule; a
vector whose pad equals the note opening is a leak fixture, not a reference vector.

## 5. How a test catches it

The failure is arithmetic, so a negative test catches it without a lattice computation:

* Build a toy coin ring: per-member openings `rho_j`, public components `t_0,j = B_c·rho_j` and
  `u_j = <b_c,rho_j> + v_j·e` over a small field.
* **Negative case:** set `rho_tilde = rho_iota`, compute `T_0 = B_c·rho_tilde` and `t' = <b_c,rho_tilde> + v_iota`,
  and run the zero-component detector: it MUST return exactly `(iota,)`, `rho_w` MUST be all-zero, and the modelled
  effective set MUST be 1 (0 bits).
* **Positive case:** a fresh short pad MUST give an empty detector result and a non-zero `rho_w`.

The executable evidence is `pad_rule_leak_indices` in
`experiments/confidential_v2/anonymity_simulation.py`, exercised by `tests/test_ring_policy_v2.py`. It is a model over
a toy field, not a lattice or statistical test: it shows the failure mode and that the intended construction avoids
it, not that any wallet obeyed the rule.

## 6. Residual leakage if a wallet breaks it

The index is revealed to everyone who can read the ledger, permanently: statement history is public, so the leak
cannot be withdrawn. Effective set 1 = 0 bits; the broken spend is linkable to its change, timing and graph, and an
adversary gains a certain anchor for de-anonymising that wallet's other spends. Other wallets' spends are unaffected
(the rule is per spend), so the leak is invisible in aggregate figures and never averages out. An honest pad does
**not** by itself deliver the ring (§7).

## 7. Pool share: the effective set is `(1-f)·min(R,P)` (review D3)

A uniform ring over the eligible set `E` of size `P`, with ring limit `R = 1,024`, gives an adversary that controls (or
can attribute) a fraction `f` of the ring only

```
E_eff(f) = (1 - f) · min(R, P)
```

plausible members. `f = 0` gives `min(R,P)`, the number the ring-policy helpers report; `f = 1` gives 0; the function
decreases in `f`, is non-decreasing in `P`, and has entropy `log2(E_eff)`. The helpers in
`radix_testnet/ring_policy_v2.py` publish the `f = 0` value; a report must state the adversary share it assumes, or the
worst observed share. `experiments/confidential_v2/anonymity_simulation.py` sweeps `f` and `P`; its output is
**arithmetic over a model, not a measurement** of any chain.

## 8. Fee wording (review D6)

The earlier phrasing "reveals shape and the presence of change, not amounts" understates the public data. The fee is
public, and every transaction certifies one exact linear equation over the hidden values (balance:
`e·(A_in,1 + A_in,2 − A_out,1 − A_out,2 − fee) = 0`). Corrected wording: **the fee is public and each transaction
certifies one exact linear balance equation among hidden amounts, so public data reveals the fee value and one exact
relation over hidden values — not the hidden values themselves.** The pad rule removes the index channel; it does not
touch the fee channel, change/timing patterns or ring overlap.

## 9. What this rule does not establish

It is a wallet convention, not a protocol property, and it is not measured or proved. Fresh pads leave the anonymity
conclusion conditional on hiding commitments, on coin binding not naming the input coin, and on the caveats of
`docs/ANONYMITY-V2.md` §2-§3. No anonymity claim is made here.
