# Confidential V2 slice review — mint/conservation arithmetic

**Target:** `75b510c` (`work/v2-slices`): `radix_testnet/v2_conservation.py`, `tests/test_v2_conservation.py`. **Spec:** `docs/CONFIDENTIAL-V2-MINT.md` §1–§5, `docs/BLOCKED.md` D16, `chain.py`. No module/test file modified.

**Evidence:** `python -m pytest -q tests/test_v2_conservation.py -o addopts=""` → `10 passed in 2.70s`; repros are `python -c` from the repo root.

**Result: 10 findings — 3 high, 3 medium, 4 low.** F1–F3 affect quotable claims; fix F1–F6 before any wiring.

## Findings

**F1 — HIGH — `created` counts the burnt treasury as created value.** `v2_conservation.py:63-65,80`; pinned at `tests/test_v2_conservation.py:26-27`.
It claims "`created = E + fees` is the amount of new value the block introduces", but §1.1 defines `R(B) = E_cb − T + F`; §3.2 `created(h) = R(B)`; §5.5 says the treasury is "subtracted from creation". `T` is burnt, so height 1 creates 1800, not 2000; `miner + treasury == created` is the V1 split, not the V2 identity.
Repro: `python -c "from radix_testnet.v2_conservation import block_reward_v2 as b; r=b(1); print(r.miner, r.created)"` → `1800 2000`.
Fix: `created=miner`; check `created + treasury == emission + fees`; update `tests/test_v2_conservation.py:27`.

**F2 — HIGH — MINT-5 reward range / block fee cap not enforced.** `v2_conservation.py:60-81`; no test.
MINT-5 (mint lines 68–70) requires "`0 ≤ R(B) < MAX_ATOM_V2 = 2^30`" and, with a coinbase, "`F(B) < 2^30 − (E(h) − T(h))`; at height 1, `F ≤ 1,073,740,023`", but nothing rejects an out-of-range reward: the note value `R = miner` can be ≥ 2^30, defeating range induction A10; FEE-1's per-transaction bound is also absent.
Repro: `python -c "from radix_testnet.v2_conservation import block_reward_v2 as b, MAX_ATOM_V2 as M; print(b(1, fees=1073740024).miner >= M)"` → `True`.
Fix: raise unless `0 <= miner < MAX_ATOM_V2`; test 1,073,740,023 (miner = M−1) and +1.

**F3 — HIGH — `chain_halts_early` is not true of the shipped chain; contradicts MINT-4/§5.3.** `v2_conservation.py:156-169,172-187`; `tests/test_v2_conservation.py:98-100`.
It claims "The shipped constants exceed the cap before the tail end (D16)" and `"chain_halts_early": True`. The scan counts `emission(0)=2000`, but genesis mints nothing (§5.3: "`minted = treasury = burned = 0` ... `emission(0)` is not created"; MINT-4 `E_cb` requires a coinbase). `Chain._apply` mints only inside `if block.coinbase and block.height > 0` (chain.py:2847–2853) and genesis never sets `minted`; summing heights 1..1,000,103 gives exactly 570,100,000 = cap, and `check_supply` refuses only `>` (chain.py:830). No shipped path halts at 1,000,070; the halt sentence in `docs/BLOCKED.md:87-91`/mint §5.4 is the inconsistency.
Repro: `python -c "from radix_testnet import chain as C; print(sum(map(C.emission, range(1,C.TAIL_END_BLOCKS))) == C.SUPPLY_CAP_ATOMS)"` → `True`; `check_supply` accepts that value.
Fix: split `schedule_total_atoms` (heights 0..), `minted_path_total_atoms = total − emission(0)`, `schedule_exceeds_cap = total > cap` (True), `chain_halts_early = minted_path_total > cap` (False); expose 570,100,020 @ 1,000,070; note no cap raise is needed unless genesis emission is counted.

**F4 — MEDIUM — empty-coinbase mint/burn cannot be expressed.** `v2_conservation.py:60-81` (no coinbase parameter or burn path).
It has no coinbase parameter, but MINT-3 says "a miner wanting no reward writes an empty header coinbase, which mints nothing and burns its fees"; §1.1 `E_cb(B)`/`burned(B)` and FEE-4 depend on coinbase presence. The only reward function always credits `emission − treasury + fees`, so for an empty coinbase it would create a forbidden reward and never record the burn. The doc's §1.1 empty case is itself inconsistent (`created = −T`); V1 does no minted/treasury and `burned_atoms += F` (chain.py:2842–2843).
Repro: `python -c "import inspect; from radix_testnet.v2_conservation import block_reward_v2 as b; print(inspect.signature(b)); print(b(1, fees=100).miner)"` → no coinbase flag; miner `1900`.
Fix: add `coinbase_present: bool = True` (absent → miner = created = treasury = 0, fee burn exposed, or `block_burn_v2`); test both ways; record the doc correction.

**F5 — MEDIUM — `conservation_residual` silently folds treasury into `burned_atoms`.** `v2_conservation.py:84-101`.
It computes "`unspent_atoms - (genesis_atoms + minted_atoms - burned_atoms)` ... minus everything burned," but §3.3 has separate terms: "`Σ unspent = genesis + minted − treasury − burned`." Passing V1's `chain.burned_atoms` (fees only) is off by `treasury`; §1.1's `burned(B)` includes T, so the word means two things.
Repro: `python -c "from radix_testnet.v2_conservation import conservation_residual as r; print(r(5800,4000,2000,0), r(5800,4000,2000,200))"` → `-200 0`.
Fix: add a `treasury_atoms` argument, or rename to `destroyed_atoms = treasury + fee-burn`; test with T > 0.

**F6 — MEDIUM — `MAX_INPUTS_V2 = 3` collides with the doc's recommended constant 2.** `v2_conservation.py:27-29,135-145`; `tests/test_v2_conservation.py:85-90`.
It claims "Shape bounds that make the no-wrap inequality sound" and calls them "The consensus shape constants the V2 rules need," with `MAX_INPUTS_V2 = 3`. But §4.2 gives 3-in as the arithmetic maximum while recommending "`MAX_INPUTS_V2 = 2`" (lines 191–193), and §7 item 2 leaves 3-in subject to a size/verification re-estimate — an open owner decision.
Repro: `python -c "from radix_testnet.v2_conservation import MAX_INPUTS_V2 as A, RECOMMENDED_INPUTS as R; print(A, R)"` → `3 2`.
Fix: `ARITHMETIC_MAX_INPUTS_V2 = 3`, `MAX_INPUTS_V2 = 2` (or omit); label arithmetic vs recommended in `shape_limits()`; cite §7.2.

**F7 — LOW — undocumented `max_atom >= q/2` guard rejects shapes §4.2 accepts.** `v2_conservation.py:121-122`; `tests/test_v2_conservation.py:73-75`.
It returns `False, "max_atom must be below q/2"` when `max_atom >= SMILE.modulus // 2`, but §4.2's exact rule is the two inequalities. At `max_atom = q//2 = 2,147,483,168`, `1*(M−1) = 2,147,483,167 < q` and `2*(M−1) = 4,294,966,334 < q`, yet it refuses; its docstring only says "Both must be `< q`".
Repro: `python -c "from radix_core.candidate_b.lattice.params import SMILE as S; from radix_testnet.v2_conservation import no_wrap_ok as w; M=S.modulus//2; print(w(1,1,max_atom=M))"` → `(False, 'max_atom must be below q/2')`.
Fix: drop the guard or document it as a separate cited precondition; test the exact inequality; note `max_atom != MAX_ATOM_V2` is a consensus change (§4.5).

**F8 — LOW — height 0 is presented as a payable reward; no "note written" signal.** `v2_conservation.py:60-81`; `tests/test_v2_conservation.py:22-27`.
It returns `block_reward_v2(0)` → miner `1800`, treasury `200`, created `2000`, but §5.3 says genesis mints nothing and "`emission(0) = 2000` is not created"; V1 refuses a genesis coinbase (chain.py:1042–1043). It also cannot signal MINT-2's `R > 0` note rule.
Repro: `python -c "from radix_testnet.v2_conservation import block_reward_v2 as b; print(b(0).miner, b(0).treasury, b(1000104).miner)"` → `1800 200 0`.
Fix: mark height 0 as schedule arithmetic only (or reject citing §5.3); expose `note_written = miner > 0`.

**F9 — LOW — validation style and test-vector coverage.** `v2_conservation.py:40-45`; `tests/test_v2_conservation.py:60-70`.
`_require_int` raises `ConservationError` for `type(value) is not int`, while project style is `TypeError` for wrong types and `ValueError` for values (`units.py:77-79`; `ring_policy_v2._require_count`). The test at 67–68 calls `no_wrap_ok(2,3)` "The mint document's W2 vector", but W2 is 1-in/3-out, input 955, fee M−1 (`D = 955 − 3(M−1) − (M−1) = −q`, §4.3); W1/W3, the positive headroom `q − 3(M−1) = 1,073,740,868`, MINT-5, coinbase and wrong-type cases are untested.
Repro: `python -c "print(955-4*((1<<30)-1))"` → `-4294966337`.
Fix: split `_require_int` (TypeError vs `ConservationError`); add W1–W3/boundary/MINT-5/coinbase tests.

**F10 — LOW — the stated public-fee leak is not recorded.** `v2_conservation.py` (no `fee-1`, `leak`, `anonymity`).
The module is silent on fee privacy, but mint §2.1–§2.3 state the fee is "the one public amount in V2 ... a stated leak", and FEE-1 bounds `0 ≤ fee < MAX_ATOM_V2`; a slice claiming to be the executable form of the checkable mint rules should carry both.
Repro: `python -c "import pathlib; t=pathlib.Path('radix_testnet/v2_conservation.py').read_text().lower(); print('leak' in t, 'anonymity' in t, 'fee-1' in t)"` → `False False False`.
Fix: add `FEE_PUBLIC_NOTE` citing §2.3, plus the fee bound from F2.

## What matches (checked)

- `miner = emission − treasury + fees` is the §1.1 reward for a non-empty coinbase; fees go 100% to the miner (FEE-3); `treasury = emission // 10` exactly (§1.1/§5.5).
- No consensus constant changed; `MAX_ATOM_V2 = 2^30`, `q = SMILE.modulus = 4,294,966,337` match §4.2; the module is marked experimental (D15) and the AST test passes, so no product path imports it.
- D16 sums are right: schedule total 570,102,000, excess 2,000, first excess 1,000,070 (cumulative 570,100,020), matching `docs/BLOCKED.md:87-91` and `tests/test_testnet_supply_cap.py:33-37`; F3 is about which counter the halt claim applies to.
- No-wrap arithmetic is exact: `3(M−1) = 3,221,225,469 < q`, `4(M−1) = q + 955`; 3-in passes/4-in fails; the fee-inclusive `(n_out+1)` term makes 2-out pass/3-out fail; W2's `D = −q` reproduces; `conservation_residual` matches §3.3 when `burned_atoms` is treasury + fee-burn (F5).
