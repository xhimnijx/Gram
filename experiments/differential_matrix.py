"""Generate (or check) `docs/DIFFERENTIAL.md` from the T-4 rule registry.

The matrix is the deliverable of PLAN T-4: it maps every consensus rule in
`docs/CONSENSUS-SPEC.md` to where Python implements it, whether Rust implements it, which
test cross-checks it, and a verdict. It is generated from
`tests/differential_consensus_support.py` so the prose and the tests cannot drift; the test
suite fails if the committed file does not match the registry.

    python experiments/differential_matrix.py            # rewrite the document
    python experiments/differential_matrix.py --check    # fail if it is stale
"""

from __future__ import annotations

import argparse
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

import differential_consensus_support as D  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--check", action="store_true",
        help="compare the committed file with the registry instead of writing it",
    )
    args = parser.parse_args()

    rendered = D.render_markdown()
    if args.check:
        if not D.MATRIX_PATH.exists():
            print(f"{D.MATRIX_PATH} does not exist; run without --check", file=sys.stderr)
            return 1
        committed = D.MATRIX_PATH.read_text(encoding="utf-8")
        if committed != rendered:
            print(
                f"{D.MATRIX_PATH} is stale: the rule registry and the matrix disagree.\n"
                "Run `python experiments/differential_matrix.py`.",
                file=sys.stderr,
            )
            return 1
        print(f"{D.MATRIX_PATH} is current ({len(D.RULES)} rules).")
        return 0

    D.MATRIX_PATH.write_text(rendered, encoding="utf-8", newline="\n")
    counts = D.summary_counts()
    print(f"wrote {D.MATRIX_PATH} ({counts['rules']} rules)")
    print(
        f"  cross-implementation: {counts['cross_implementation']} "
        f"(Rust full {counts['rust_full']}, Rust partial {counts['rust_partial']}, "
        f"independent spec {counts['independent_spec']}); "
        f"behavioural spec {counts['behavioural_spec']}; "
        f"Python-only {counts['python_only']}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
