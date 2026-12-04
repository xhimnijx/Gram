"""PLAN C-35 / D17 prerequisite: price the Confidential V2 M-SIS instances.

`experiments/estimate_sis_real.py` (C-2) prices the two **shipped** instances `A` and `B0` and writes
`docs/vectors/estimator-sis.json`. This script does the same measurement for the **Confidential V2** instances
named in `docs/CONFIDENTIAL-V2-PRICING.md` sections 2 and 6, and writes a **separate** artifact,
`docs/vectors/estimator-sis-v2.json`. The shipped artifact is only ever read here (by `--verify-shipped`); it is
never opened for writing, because `scripts/check_docs_truth.py` derives its stale-token checks from it.

Four instances, with the pricing plan's labels:

  label       n x m          target (norm 2)
  B0-V2-C1    1280 x 20736   8 * d * beta'(162) = 1,231,552,512   C-1 2-in/2-out BDLOP mask (D18)
  B0-V2-1x1   1280 x 11648   8 * d * beta'(91)  =   691,798,016   single-descent mask
  B_c         2304 x 2688    PLACEHOLDER 2 * beta'(68) = 1,009,664   note-coin head, 18 rows
  [B_c;b_c]   2432 x 2688    same placeholder                      note-coin head + amount row

The note-coin target is a **placeholder, not a bound**: the A11 extraction step has not supplied the
opening/witness norm (PLAN C-27), so the pricing plan fixes `2 * beta'(68)` as an explicitly labelled sensitivity
target. Every note-coin row says `target_is_placeholder: true`, and the JSON row carries the reason.

`SIS.estimate` can return `rop = +infinity` for a target norm the modelled lattice reduction cannot reach at any
block size. That is the normal outcome at the note-coin placeholder (the target is more than 10 bits below the
Gaussian-heuristic shortest vector of the 2688-dimensional kernel), so the row records `"status": "infinite"`,
`"log2_rop": null` and a `detail` string rather than a made-up number or a non-standard JSON `Infinity`. An
infinite cost is **not** a security level: it means the generic attack has nothing to price in this regime, and
the CB-1 margin remains the heuristic arithmetic it was.

Every dimension comes from the tree, not from this file: `SMILE.modulus`, `SMILE.ring_degree`,
`v2_statement.b0_layout()`, `v2_statement.response_bound()` and the `COIN_HEAD_ROWS` / `AMOUNT_ROWS` /
`COIN_WIDTH` layout constants. Each row is then asserted against the pricing plan's section 2 table
(`PINNED_TARGETS`), so a parameter change fails the run instead of silently leaving a published figure standing
(the D14 failure mode: the estimator was pricing a superseded matrix).

Both cost models are mandatory: ADPS16 (classical, 0.292*b) and MATZOV (quantum, 0.265*b). Reporting one without
saying which is how this project ended up with two `B0` figures for one instance.

Run inside the documented WSL estimator environment (`docs/ESTIMATOR.md`):

    wsl -d Ubuntu -e bash -c "cd /mnt/c/Radix && MAMBA_ROOT_PREFIX=/opt/mamba \\
      PYTHONPATH=/mnt/c/Radix:/opt/lattice-estimator \\
      /opt/bin/micromamba run -n est python experiments/estimate_sis_v2.py"

Options:

* `--timeout-seconds N` -- wall-clock box on each `SIS.estimate` call (default 900; 0 disables). A call that
  exceeds it is recorded as `"status": "timed_out"`, never dropped and never replaced by a guess.
* `--quick` -- smoke test: the two fast note-coin rows only, 120 s per model call, and **no artifact written**.
* `--only LABEL[,LABEL]` -- diagnostic subset; also writes nothing, so a partial run cannot become the artifact.
* `--verify-shipped` -- re-run the two **shipped** rows read-only and compare them with the committed
  `docs/vectors/estimator-sis.json` (environment-integrity check). Nothing is written.

GENERIC ATTACKS ONLY. The estimator prices an unstructured lattice of the given dimension and determinant; it
does not model the module structure or the `Z/256` isometry (C-17), and it is not a soundness proof, not a
security level and not a claim. Quote the numbers with the project's +/-15-bit band.
"""

from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import math
import pathlib
import signal
import sys
import time

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from estimator import RC, SIS  # noqa: E402
from sage.all import log  # noqa: E402

from radix_core.candidate_b.lattice import v2_statement as VS  # noqa: E402
from radix_core.candidate_b.lattice.params import SMILE  # noqa: E402

#: The estimator checkout whose commit the numbers depend on (see `docs/ESTIMATOR.md`).
ESTIMATOR_PATH = "/opt/lattice-estimator"
ARTIFACT_PATH = ROOT / "docs" / "vectors" / "estimator-sis-v2.json"
SHIPPED_ARTIFACT_PATH = ROOT / "docs" / "vectors" / "estimator-sis.json"
SCRIPT_REPOSITORY_PATH = "experiments/estimate_sis_v2.py"

ENVIRONMENT = (
    "WSL2 Ubuntu; micromamba at /opt/mamba, env 'est' (conda-forge SageMath 10.10 + fpylll); "
    "lattice-estimator checkout at /opt/lattice-estimator"
)
COMMAND = (
    'wsl -d Ubuntu -e bash -c "cd /mnt/c/Radix && MAMBA_ROOT_PREFIX=/opt/mamba '
    "PYTHONPATH=/mnt/c/Radix:/opt/lattice-estimator "
    '/opt/bin/micromamba run -n est python experiments/estimate_sis_v2.py"'
)

COST_MODELS = (("ADPS16_classical", RC.ADPS16), ("MATZOV_quantum", RC.MATZOV))

#: The pricing plan's section 2 table, as assertions: `label: (n, m, log2(length_bound))`. The log2 value is
#: compared with a 0.005 tolerance (the table prints two decimals). A parameter change that moves any of these
#: fails the run instead of leaving a stale figure standing.
PINNED_TARGETS = {
    "B0-V2-C1": (1280, 20736, 30.20),
    "B0-V2-1x1": (1280, 11648, 29.37),
    "B_c": (2304, 2688, 19.95),
    "[B_c;b_c]": (2432, 2688, 19.95),
}


class _Timeout(Exception):
    """The per-`SIS.estimate` wall-clock box expired."""


def _raise_timeout(signum, frame):  # noqa: ARG001 - the signal handler signature is the stdlib's
    raise _Timeout


def build_instances() -> list[dict]:
    """The four V2 instances, built from the tree and pinned against the pricing plan's table."""
    d = SMILE.ring_degree
    q = SMILE.modulus
    if (q, d) != (4_294_966_337, 128):
        raise RuntimeError(
            f"the pricing plan pins q = 4,294,966,337 and d = 128; the tree now says q = {q}, d = {d}"
        )
    if (VS.COIN_HEAD_ROWS, VS.COIN_WIDTH, VS.AMOUNT_ROWS) != (18, 21, 1):
        raise RuntimeError(
            "the pricing plan pins the note-coin layout at B_c 18 x 21 plus b_c 1 x 21; "
            f"the tree now says {VS.COIN_HEAD_ROWS} x {VS.COIN_WIDTH} plus {VS.AMOUNT_ROWS}"
        )

    two_in_two_out = VS.b0_layout(inputs=2, outputs=2)
    one_in_one_out = VS.b0_layout(inputs=1, outputs=1)

    # The note-coin placeholder: 2 * beta'(z') with z' = 2 * RELATION_WITNESS = 68 (the 2-in/2-out witness width).
    # It is a sensitivity target fixed by the pricing plan, not a derived witness/pad norm (PLAN C-27).
    z_prime = 2 * VS.RELATION_WITNESS
    placeholder_bound = 2 * VS.response_bound(z_prime)
    placeholder_provenance = (
        "PLACEHOLDER, not a bound: the A11 extraction step has not supplied the opening/witness norm "
        f"(PLAN C-27); 2*beta'({z_prime}) is the pricing plan's labelled sensitivity target "
        "(docs/CONFIDENTIAL-V2-PRICING.md section 2)"
    )

    instances = [
        {
            "label": "B0-V2-C1",
            "object": "V2 BDLOP mask, C-1 2-in/2-out",
            "n": two_in_two_out.rows,
            "m": two_in_two_out.columns,
            "q": q,
            "ring_dimensions": f"{VS.KAPPA}x{two_in_two_out.response_width}",
            "length_bound": two_in_two_out.length_bound,
            "target_formula": f"8*d*beta'({two_in_two_out.response_width})",
            "target_provenance": (
                "v2_statement.b0_layout(inputs=2, outputs=2): the shipped full-mask convention "
                "8*d*beta'(z) at the adopted C-1 response width (D18; docs/CONFIDENTIAL-V2-PRICING.md sections 2, 6)"
            ),
            "target_is_placeholder": False,
            "note": "the C-1 2-in/2-out mask over the full response width",
        },
        {
            "label": "B0-V2-1x1",
            "object": "V2 BDLOP mask, 1-in/1-out",
            "n": one_in_one_out.rows,
            "m": one_in_one_out.columns,
            "q": q,
            "ring_dimensions": f"{VS.KAPPA}x{one_in_one_out.response_width}",
            "length_bound": one_in_one_out.length_bound,
            "target_formula": f"8*d*beta'({one_in_one_out.response_width})",
            "target_provenance": (
                "v2_statement.b0_layout(inputs=1, outputs=1): the single-descent response width, "
                "unchanged by C-1 (docs/CONFIDENTIAL-V2-PRICING.md sections 2, 6)"
            ),
            "target_is_placeholder": False,
            "note": "the single-descent 1-in/1-out mask over the full response width",
        },
        {
            "label": "B_c",
            "object": "note-coin head key",
            "n": VS.COIN_HEAD_ROWS * d,
            "m": VS.COIN_WIDTH * d,
            "q": q,
            "ring_dimensions": f"{VS.COIN_HEAD_ROWS}x{VS.COIN_WIDTH}",
            "length_bound": placeholder_bound,
            "target_formula": f"2*beta'({z_prime}) [placeholder]",
            "target_provenance": placeholder_provenance,
            "target_is_placeholder": True,
            "note": (
                "the 18-row note-coin head: the decisive CB-1 short-kernel instance B_c*h = 0 (review A1). "
                "Priced against a placeholder norm, so it is a sensitivity check, not a price"
            ),
        },
        {
            "label": "[B_c;b_c]",
            "object": "note-coin key plus amount row",
            "n": (VS.COIN_HEAD_ROWS + VS.AMOUNT_ROWS) * d,
            "m": VS.COIN_WIDTH * d,
            "q": q,
            "ring_dimensions": f"{VS.COIN_HEAD_ROWS + VS.AMOUNT_ROWS}x{VS.COIN_WIDTH}",
            "length_bound": placeholder_bound,
            "target_formula": f"2*beta'({z_prime}) [placeholder]",
            "target_provenance": placeholder_provenance,
            "target_is_placeholder": True,
            "note": (
                "the 18+1-row combined kernel: a kernel vector has <b_c,h> = 0 by definition, so this run is "
                "NOT the extraction-path target (CB-1 needs <b_c,h>_0 != 0); priced because the published "
                "heuristic margin cites the 19-row form (review A1; PLAN C-26)"
            ),
        },
    ]

    for instance in instances:
        instance["log2_length_bound"] = round(math.log2(instance["length_bound"]), 2)
        _pin(instance)
    return instances


def _pin(instance: dict) -> None:
    """Fail when an instance no longer matches the pricing plan's table."""
    label = instance["label"]
    expected_n, expected_m, expected_log2 = PINNED_TARGETS[label]
    if (instance["n"], instance["m"]) != (expected_n, expected_m):
        raise RuntimeError(
            f"{label}: the tree builds {instance['n']}x{instance['m']}, but the pricing plan's table says "
            f"{expected_n}x{expected_m}; the table and the code disagree and the run refuses to price either"
        )
    observed_log2 = instance["log2_length_bound"]
    if abs(observed_log2 - expected_log2) > 0.005:
        raise RuntimeError(
            f"{label}: the tree gives log2(length_bound) = {observed_log2:.2f}, but the pricing plan's table "
            f"says {expected_log2:.2f}; correct the document (the run wins) before quoting a figure"
        )


def run_instance(instance: dict, timeout_seconds: int) -> dict:
    """Estimate one instance under both cost models.

    An estimator failure is recorded in the row (`"status": "error"` / `"timed_out"`) rather than raised or
    dropped -- the shipped script's convention, kept because a missing row is worse than an honest one.
    """
    params = SIS.Parameters(
        n=instance["n"],
        m=instance["m"],
        q=instance["q"],
        length_bound=instance["length_bound"],
        norm=2,
    )
    row = dict(instance)
    row["log2_length_bound"] = round(math.log2(instance["length_bound"]), 2)
    statuses = []
    for model_name, model in COST_MODELS:
        started = time.monotonic()
        try:
            result = _estimate(params, model, timeout_seconds)
        except _Timeout:
            row[model_name] = {
                "status": "timed_out",
                "detail": f"exceeded the {timeout_seconds} s wall-clock box",
                "elapsed_seconds": round(time.monotonic() - started, 2),
            }
            statuses.append("timed_out")
            continue
        except Exception as error:  # noqa: BLE001 - recorded in the artifact, not hidden
            row[model_name] = {
                "status": "error",
                "detail": f"{type(error).__name__}: {error}",
                "elapsed_seconds": round(time.monotonic() - started, 2),
            }
            statuses.append("error")
            continue
        best, attacks = _best_attack(result)
        elapsed = round(time.monotonic() - started, 2)
        if best is None:
            infinite = [name for name, value in attacks.items() if value == "infinity"]
            if infinite:
                row[model_name] = {
                    "status": "infinite",
                    "attack": infinite[0],
                    "log2_rop": None,
                    "attacks": attacks,
                    "detail": (
                        "rop = +infinity: the modelled lattice reduction cannot reach the target norm at any "
                        "block size up to the solution-lattice dimension (the target is far below the "
                        "Gaussian-heuristic shortest vector), so there is no finite attack cost to report. "
                        "This is a regime boundary of the generic model, not a security level and not a claim."
                    ),
                    "elapsed_seconds": elapsed,
                }
                statuses.append("infinite")
            else:
                row[model_name] = {
                    "status": "no_attack",
                    "attack": None,
                    "log2_rop": None,
                    "attacks": attacks,
                    "elapsed_seconds": elapsed,
                }
                statuses.append("no_attack")
        else:
            row[model_name] = {
                "status": "ok",
                "attack": best[0],
                "log2_rop": round(best[1], 2),
                "attacks": attacks,
                "elapsed_seconds": elapsed,
            }
            statuses.append("ok")
    if "timed_out" in statuses:
        row["status"] = "timed_out"
    elif "error" in statuses:
        row["status"] = "error"
    elif "no_attack" in statuses:
        row["status"] = "no_attack"
    else:
        row["status"] = "estimated"
    return row


def _estimate(params, model, timeout_seconds: int):
    """One `SIS.estimate` call, optionally inside a wall-clock box."""
    armed = False
    if timeout_seconds:
        signal.signal(signal.SIGALRM, _raise_timeout)
        signal.alarm(timeout_seconds)
        armed = True
    try:
        return SIS.estimate(params, red_cost_model=model, deny_list=(), quiet=True)
    finally:
        if armed:
            signal.alarm(0)


def _best_attack(result) -> tuple[tuple[str, float] | None, dict]:
    """The minimum-log2-ROP attack, plus every attack's log2 (provenance, not a choice).

    A `rop` of +infinity is recorded as the string `"infinity"` so the artifact stays strict JSON and the reader
    can see the model did run: it just has no finite attack to price at this target.
    """
    best = None
    attacks = {}
    for name, cost in result.items():
        try:
            bites = float(log(cost["rop"], 2))
        except Exception:  # noqa: BLE001 - an attack without a usable ROP is not the minimum one
            attacks[name] = None
            continue
        if not math.isfinite(bites):
            attacks[name] = "infinity"
            continue
        attacks[name] = round(bites, 2)
        if best is None or bites < best[1]:
            best = (name, bites)
    return best, attacks


def print_row(row: dict) -> None:
    print(
        f"\n{row['label']}: n={row['n']} m={row['m']} q={row['q']} "
        f"log2(bound)={row['log2_length_bound']:.2f} status={row['status']}"
    )
    note = row.get("note")
    if note:
        print(f"  {note}")
    for model_name, _model in COST_MODELS:
        entry = row[model_name]
        if entry.get("status") == "ok":
            print(
                f"  {model_name:18s} 2^{entry['log2_rop']:.2f}  via {entry['attack']}  "
                f"({entry['elapsed_seconds']:.2f} s)"
            )
        elif entry.get("status") == "infinite":
            print(
                f"  {model_name:18s} 2^inf (no finite cost)  via {entry['attack']}  "
                f"({entry['elapsed_seconds']:.2f} s)"
            )
        else:
            detail = entry.get("detail", entry.get("status"))
            print(f"  {model_name:18s} {entry['status']}: {detail}")


def build_artifact(results: list[dict], timeout_seconds: int) -> dict:
    complete = all(row["status"] == "estimated" for row in results)
    finite = [row["label"] for row in results
              if all(row[model_name]["status"] == "ok" for model_name, _model in COST_MODELS)]
    infinite = [row["label"] for row in results
                if all(row[model_name]["status"] == "infinite" for model_name, _model in COST_MODELS)]
    return {
        "artifact": "docs/vectors/estimator-sis-v2.json",
        "summary": {
            "instances": len(results),
            "with_finite_cost": finite,
            "with_no_finite_cost": infinite,
            "timed_out": [row["label"] for row in results if row["status"] == "timed_out"],
            "errors": [row["label"] for row in results if row["status"] == "error"],
        },
        "what": (
            "Generic-attack cost estimates for the Confidential V2 M-SIS instances "
            "(PLAN C-35; the D17 prerequisite in PLAN C-35 and docs/CONFIDENTIAL-V2-PRICING.md)"
        ),
        "warning": (
            "Generic attacks on an unstructured lattice only. This is not a soundness proof, not a security "
            "level and not a claim; quote it with the project's +/-15-bit band."
        ),
        "band_bits": 15,
        "pinned_by": "docs/CONFIDENTIAL-V2-PRICING.md sections 2 and 6",
        "complete": complete,
        "estimator_commit": _git_commit(),
        "estimator_path": ESTIMATOR_PATH,
        "script": SCRIPT_REPOSITORY_PATH,
        "script_sha256": _script_sha256(),
        "date": datetime.date.today().isoformat(),
        "environment": ENVIRONMENT,
        "command": COMMAND,
        "timeout_seconds_per_model_call": timeout_seconds,
        "conventions": {
            "n": "rows of the SIS matrix, unrolled integer dimensions (rows * ring degree)",
            "m": "columns = solution-lattice dimension, unrolled (columns * ring degree)",
            "q": "the SMILE prototype modulus (SMILE.modulus)",
            "length_bound": "the norm-2 bound on the solution vector",
            "log2_rop": (
                "log2 of the estimated ROP count of the minimum-log2 attack. "
                "ADPS16 = classical 0.292*b; MATZOV = quantum 0.265*b"
            ),
            "status": (
                "per row: estimated = both model calls returned a result (finite or infinite); "
                "timed_out/error are shown honestly and are never dropped. "
                "per model: ok = finite cost, infinite = rop = +infinity (no attack to price at this target), "
                "timed_out/error/no_attack are shown with a detail string"
            ),
        },
        "instances": results,
    }


def verify_shipped(timeout_seconds: int) -> int:
    """Re-run the SHIPPED rows read-only and compare them with the committed artifact.

    The shipped rows were produced by the same estimator commit in this same WSL environment, so reproducing
    them here shows the V2 run used the documented environment. Nothing is written: the committed
    `docs/vectors/estimator-sis.json` is only read.
    """
    sys.path.insert(0, str(ROOT / "experiments"))
    import estimate_sis_real as shipped  # noqa: E402 - the module that produced the shipped rows

    committed = json.loads(SHIPPED_ARTIFACT_PATH.read_text(encoding="utf-8"))
    reference = {row["label"]: row for row in committed["instances"]}
    print("environment check: reproducing the committed shipped rows (read-only)")
    print(f"committed estimator commit: {committed.get('estimator_commit')} | checkout: {_git_commit()}")
    failures = []
    for instance in shipped.instances():
        row = run_instance(instance, timeout_seconds)
        print_row(row)
        expected = reference.get(instance["label"])
        if expected is None:
            failures.append(f"{instance['label']}: not in the committed artifact")
            continue
        for model_name, _model in COST_MODELS:
            observed = row[model_name].get("log2_rop")
            wanted = expected[model_name]["log2_rop"]
            if observed is None:
                failures.append(f"{instance['label']}/{model_name}: no number produced")
            elif abs(observed - wanted) > 0.01:
                failures.append(f"{instance['label']}/{model_name}: {observed} != committed {wanted}")
    if failures:
        print("\nenvironment check FAILED:", file=sys.stderr)
        for failure in failures:
            print(f"  {failure}", file=sys.stderr)
        return 1
    print("\nenvironment check PASSED: the shipped rows reproduce within 0.01 bit; nothing was written")
    return 0


def _git_commit(path: str = ESTIMATOR_PATH) -> str:
    """The ESTIMATOR's commit, not this repository's.

    Recording this repository's commit would say nothing about reproducibility: the number depends on which
    estimator version produced it, and the cost models change between releases.
    """
    import subprocess

    try:
        return subprocess.run(
            ["git", "rev-parse", "--short", "HEAD"],
            cwd=path, capture_output=True, text=True, timeout=10,
        ).stdout.strip() or "unknown"
    except Exception:  # noqa: BLE001
        return "unknown"


def _script_sha256() -> str:
    return hashlib.sha256(pathlib.Path(__file__).read_bytes()).hexdigest()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Price the Confidential V2 M-SIS instances (PLAN C-35).")
    parser.add_argument(
        "--quick",
        action="store_true",
        help="smoke test: the two fast note-coin rows, 120 s per model call, no artifact written",
    )
    parser.add_argument(
        "--only",
        default=None,
        help="comma-separated labels to run; diagnostic only, no artifact written",
    )
    parser.add_argument(
        "--timeout-seconds",
        type=int,
        default=None,
        help="wall-clock box per SIS.estimate call (default 900; 0 disables)",
    )
    parser.add_argument(
        "--verify-shipped",
        action="store_true",
        help="re-run the shipped rows read-only and compare with docs/vectors/estimator-sis.json; writes nothing",
    )
    args = parser.parse_args(argv)

    if args.timeout_seconds is not None and args.timeout_seconds < 0:
        parser.error("--timeout-seconds must be >= 0")
    timeout_seconds = args.timeout_seconds
    if timeout_seconds is None:
        timeout_seconds = 120 if args.quick else 900
    if timeout_seconds and not hasattr(signal, "SIGALRM"):
        parser.error("--timeout-seconds needs POSIX SIGALRM; run this inside the WSL estimator environment")

    if args.verify_shipped:
        return verify_shipped(timeout_seconds)

    print("Confidential V2 M-SIS estimator run (PLAN C-35, D17 prerequisite)")
    print(f"estimator commit: {_git_commit()}  (checkout {ESTIMATOR_PATH})")
    print(f"timeout per SIS.estimate call: {'none' if not timeout_seconds else str(timeout_seconds) + ' s'}")

    all_instances = build_instances()
    labels = [instance["label"] for instance in all_instances]
    if args.only:
        requested = [piece.strip() for piece in args.only.split(",") if piece.strip()]
    elif args.quick:
        requested = ["B_c", "[B_c;b_c]"]
    else:
        requested = labels
    unknown = [label for label in requested if label not in labels]
    if unknown:
        parser.error(f"unknown label(s): {', '.join(unknown)}; known labels: {', '.join(labels)}")
    diagnostic = bool(args.only) or args.quick

    results = [run_instance(instance, timeout_seconds) for instance in all_instances
               if instance["label"] in requested]
    for row in results:
        print_row(row)

    if diagnostic:
        print("\ndiagnostic run (--quick/--only): the artifact was NOT written")
        return 0 if all(row["status"] == "estimated" for row in results) else 2

    artifact = build_artifact(results, timeout_seconds)
    ARTIFACT_PATH.parent.mkdir(parents=True, exist_ok=True)
    ARTIFACT_PATH.write_text(json.dumps(artifact, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"\nwrote {ARTIFACT_PATH}")
    if not artifact["complete"]:
        print(
            "INCOMPLETE: at least one model call produced no number; the row's status says which. "
            "The artifact records the time-boxed result honestly rather than dropping the row.",
            file=sys.stderr,
        )
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
