"""Draft the STATUS.addition for the round's later batch (applied after #21 merges)."""

from __future__ import annotations

import pathlib

SECTION = """
## Later on 2026-12-03

The table above was written in the morning. These landed during the rest of the day, in the order they matter:

| Item | Where it stands now |
|---|---|
| **The critical review finding** | A fourth review of the signer/verifier boundary found a **critical** defect the first three missed: the Rust prover's mask seed travelled on the child's command line, and a captured seed plus a published proof recovers the spend secret. Reproduced end to end, then fixed by removing the seed from the process boundary -- the stream is keyed by the proving transcript. |
| **The proving request** | C-10 M2 (Windows temp-file ACL) and M3 (hard-kill leftovers) are both closed by the same change: the request travels on the child's stdin. There is no file holding the spend secret, so there is nothing to protect or sweep. Child argv is `[binary, proof]`. |
| **Documentation** | `scripts/check_docs_truth.py` derives the figures documents quote from the code and fails a current document that states a superseded one; a dated record is exempt. The site is gated too: its figures are checked and its absolute GitHub links are resolved against the checkout. Documentation-only changes run a one-minute workflow instead of the 11-minute matrix. |
| **Applications** | Three separate desktop programs -- wallet, node, miner -- for Windows, macOS and Linux, each with its own data directory and none starting, finding or talking to another. CI builds a zip, a dmga and a deb, then **installs each and runs its self-test**. They are unsigned prototypes and deliberately not releases. The wallet window is read-only: in this build the node is the signer (`gram signer`, PLAN W-4, is the designed separation). |
| **Confidential amounts** | Still blocked, but now precisely and with the halves separated by measurement: the **balance** half can be a public check on the homomorphic BDLOP commitments (`experiments/confidential_balance_feasibility.py`), and the **range** half is the wall -- it needs the proof primitive this system does not have. `docs/ZK-CONSTRAINTS.md` is the attack brief. |
| **F-1 evidence** | Still quarantined, and the reason is now measured rather than guessed: the profiler reuses one request, and since the C1 fix the prover is deterministic per request, so its attempt "distribution" is a single point. Recording it as a distribution was the error; the fix is to sample distinct requests. |

**What has not changed:** no audit, no security claim, no value, and the release gate is closed.
"""


def main() -> int:
    p = pathlib.Path("STATUS.md")
    text = p.read_text(encoding="utf-8")
    if "Later on 2026-12-03" in text:
        print("already applied")
        return 0
    # Insert after the changes table, before the next top-level section.
    marker = "\n## "
    index = text.find(marker, text.find("| **Milestone**"))
    if index < 0:
        raise SystemExit("REFUSING: insertion point not found")
    p.write_text(text[:index] + "\n" + SECTION + text[index:], encoding="utf-8", newline="\n")
    print("STATUS.md: later work recorded")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
