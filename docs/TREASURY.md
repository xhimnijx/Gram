# The treasury

**Item:** E-1's treasury clause and W-7. **Decision:** `docs/DECISIONS.md` D10.

## What it is

Every block mints its emission — 20 units at launch, decaying to 0.6 at the tail. **10% of that emission is
booked into a `treasury` entry keyed by the height that credited it.** Fees are not involved: fees go entirely
to the miner.

## What it is not

**It is not a fund.** No rule can spend it, no key holds it, no script guards it, and there is no owner. It is
not a note and never becomes one. `chain.py` calls it "auditable, unspendable", which is accurate in the way
that "unspendable" is accurate about a hole in the ground you have been putting coins into.

The practical effect: **10% of every unit ever emitted is permanently removed from circulation.** The atoms
inflate `supply.minted` and appear in the conservation identity while being unusable forever.

## Why it is still reported

The figure is real and auditable, and it grows until the emission schedule completes at block 1,000,104, so it is exposed and watchable. `/api/status` carries a
`burned` object:

```json
"burned": {
  "atoms": 123400,
  "units": "1234.00",
  "spendable": false,
  "policy": "burned",
  "what": "10% of every block's emission is booked to a treasury entry that NO RULE CAN SPEND ...",
  "by_height": 617
}
```

The wording is deliberately blunt. A field called `treasury` invites the assumption that a fund exists with
someone holding the keys; the only honest way to prevent that inference is to contradict it in the payload as
well as the docs.

## Why the decision was this rather than multisig

Threshold control (W-7 proper) would create a pot with an owner: real cryptographic work, plus a governance
question about who holds the keys — and whoever does becomes a target. The owner's answer was to keep the
figure and not the fund, which changes **no consensus rule**: the accrual, the split and the conservation
identity are untouched.

## What this does to E-1

E-1 asks that "every parameter is consensus-enforced". Accrual is enforced; **expenditure is not**, because
there is no expenditure to enforce. That clause therefore stays open by decision rather than by omission, and
this document is the record that it was chosen rather than forgotten.

If the treasury ever becomes spendable, this is a new decision with a new owner and a new threat model — not an
increment to this one.
