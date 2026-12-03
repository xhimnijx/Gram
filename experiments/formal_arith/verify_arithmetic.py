"""T-11 arithmetic verification runner.

    python experiments/formal_arith/verify_arithmetic.py            # all checks
    python experiments/formal_arith/verify_arithmetic.py --fast     # the pytest subset
    python experiments/formal_arith/verify_arithmetic.py M2 F3      # selected checks

Exit status 0 means every selected check passed.  The report is deliberately
printed, not stored: it is evidence for `docs/FORMAL-ARITHMETIC.md`, and a
generated file would drift from it.
"""

from __future__ import annotations

import argparse
import sys
import time
import traceback
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from experiments.formal_arith import checks  # noqa: E402


def _summary(evidence: dict) -> str:
    for key in ("check", "note", "verdict"):
        if key in evidence:
            return f"{key}: {evidence[key]}"
    if evidence:
        first = next(iter(evidence.items()))
        return f"{first[0]}: {first[1]}"
    return ""


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fast", action="store_true", help="only the pytest-subset checks")
    parser.add_argument(
        "selected", nargs="*", help="check ids to run (default: all selected by --fast)"
    )
    arguments = parser.parse_args(argv)

    wanted = {identifier.split()[0] for identifier in arguments.selected}
    selected = [
        (identifier, claim, function)
        for identifier, claim, fast, function in checks.CHECKS
        if (not wanted or identifier.split()[0] in wanted) and (not arguments.fast or fast)
    ]
    if not selected:
        print("no checks selected", file=sys.stderr)
        return 2

    failures = 0
    print("=" * 100)
    print("T-11: machine checks of the Candidate-B ring arithmetic")
    print("=" * 100)
    for identifier, claim, function in selected:
        start = time.perf_counter()
        try:
            evidence = function()
        except Exception as error:  # noqa: BLE001 - the report must show every failure
            failures += 1
            print(f"\n[FAIL] {identifier}: {claim}")
            print(f"       {type(error).__name__}: {error}")
            if not isinstance(error, AssertionError):
                traceback.print_exc(limit=2)
            continue
        elapsed = time.perf_counter() - start
        print(f"\n[PASS] {identifier}  ({elapsed:.3f}s)")
        print(f"       claim: {claim}")
        print(f"       evidence: {_summary(evidence)}")
        for key, value in evidence.items():
            if key in ("check", "note", "verdict"):
                continue
            print(f"         - {key}: {value}")

    print("\n" + "=" * 100)
    if failures:
        print(f"VERDICT: {failures} of {len(selected)} checks FAILED")
        return 1
    print(f"VERDICT: all {len(selected)} selected checks passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
