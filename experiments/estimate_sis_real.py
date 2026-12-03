"""C-2: run the real lattice estimator against this project's actual M-SIS instances.

`experiments/estimate_sis.py` computes a **root-Hermite delta model**: it solves for the block size
whose delta reaches the target, then prices the block with a named Core-SVP constant. That is an
estimate of an estimate. `docs/PAPER.md` says so plainly ("No estimator run"), and this script exists
to replace it with a measurement.

The instances are the same two relations the delta model uses, with the same dimensions and the same
response bounds, taken from the code rather than remembered:

  A   k rows over ell columns   solution-lattice dimension ell*d, determinant q^(k*d)
  B0  kappa rows over W columns solution-lattice dimension W*d,   determinant q^(kappa*d)

Both are run under BOTH cost models, because the estimator's default (MATZOV) is a quantum-gate
model while most published figures people compare against are classical ADPS16. Reporting one without
saying which is how the 2^158/2^167 numbers became ambiguous in the first place.

Run inside WSL where sage and fpylll exist:
    micromamba run -n est python experiments/estimate_sis_real.py
"""

import json
import math
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from estimator import SIS, RC  # noqa: E402
from sage.all import log  # noqa: E402

import radix_core.candidate_b.lattice.setmembership as S  # noqa: E402
import radix_core.candidate_b.lattice.params as P  # noqa: E402
from radix_testnet import params as TP  # noqa: E402


def instances():
    """The two M-SIS relations, with this project's real dimensions and bounds."""
    parameters = TP.parameters()
    sm = P.SMILE
    d = sm.ring_degree
    q = sm.modulus

    rows_k = len(parameters.matrix)
    columns = len(parameters.matrix[0])
    width = S.masking_width(parameters.depth, sm, rows_k + parameters.tag_rows + parameters.class_rows)

    beta = math.sqrt(S._response_bound(width, sm))
    beta_prime = math.sqrt(S._response_bound(sm.matrix_cols, sm))

    return [
        {
            "label": "A",
            "n": rows_k * d,          # rows of the SIS matrix
            "m": columns * d,         # columns = solution-lattice dimension
            "q": q,
            "length_bound": 2.0 * beta_prime,
            "note": "extraction against 2*beta' (the z' mask over MATRIX_COLS)",
        },
        {
            "label": "B0",
            "n": sm.challenge_dim * d,
            "m": width * d,
            "q": q,
            "length_bound": 8.0 * d * beta,
            "note": "the main mask over the full width",
        },
    ]


def run(instance):
    params = SIS.Parameters(
        n=instance["n"],
        m=instance["m"],
        q=instance["q"],
        length_bound=instance["length_bound"],
        norm=2,
    )
    out = {"label": instance["label"], "n": instance["n"], "m": instance["m"],
           "note": instance["note"],
           "log2_length_bound": math.log2(instance["length_bound"])}
    for model_name, model in (("ADPS16_classical", RC.ADPS16), ("MATZOV_quantum", RC.MATZOV)):
        try:
            result = SIS.estimate(params, red_cost_model=model, deny_list=(), quiet=True)
        except Exception as error:                      # noqa: BLE001 - reported, not hidden
            out[model_name] = f"ERROR: {type(error).__name__}: {error}"
            continue
        best = None
        for name, cost in result.items():
            try:
                rop = cost["rop"]
                bits = float(log(rop, 2))
            except Exception:                            # noqa: BLE001
                continue
            if best is None or bits < best[1]:
                best = (name, bits)
        out[model_name] = (
            None if best is None else {"attack": best[0], "log2_rop": round(best[1], 2)}
        )
    return out


def main():
    print("M-SIS estimator run against this project's parameters")
    print("estimator commit:", _git_commit())
    results = [run(instance) for instance in instances()]
    for row in results:
        print(f"\n{row['label']}: n={row['n']} m={row['m']} "
              f"log2(bound)={row['log2_length_bound']:.2f}")
        print(f"  {row['note']}")
        for model in ("ADPS16_classical", "MATZOV_quantum"):
            value = row[model]
            if isinstance(value, dict):
                print(f"  {model:18s} 2^{value['log2_rop']:.1f}  via {value['attack']}")
            else:
                print(f"  {model:18s} {value}")

    target = ROOT / "docs" / "vectors" / "estimator-sis.json"
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps({"estimator_commit": _git_commit(), "instances": results},
                                 indent=2, sort_keys=True), encoding="utf-8")
    print(f"\nwrote {target}")


def _git_commit(path="/opt/lattice-estimator"):
    """The ESTIMATOR's commit, not this repository's.

    Recording our own commit would say nothing about reproducibility: the number depends entirely on
    which estimator version produced it, and the cost models change between releases.
    """
    import subprocess

    try:
        return subprocess.run(
            ["git", "rev-parse", "--short", "HEAD"],
            cwd=path, capture_output=True, text=True, timeout=10,
        ).stdout.strip() or "unknown"
    except Exception:                                    # noqa: BLE001
        return "unknown"


if __name__ == "__main__":
    main()
