"""X-4: rehearse the abort/rollback plan on a local chain and time every step.

**Why this exists.** `docs/ABORT-PLAN.md` says what to do when the genesis or the early blocks
are wrong. A plan like that is prose until somebody runs it: O-6's incident drill was written from
memory with invented timings and had to be rewritten after it was actually executed. This script
is the executable half of X-4. It does not prove the plan is *right*; it measures what the
software actually does, on this machine, with a throwaway chain, and it fails loudly when a step
the plan relies on does not behave as documented.

**What it rehearses.** A local single-machine node on the testnet genesis constants -- a devnet in
everything but name, because there is no stagenet (T-8) and a rehearsal cannot fake one. It walks
the two halves of the plan that *are* executable here:

* the **abort** half -- deliberately start from a wrong genesis, notice it, halt, and reseat on the
  published one (fresh directory, and persisted wrong chain on disk);
* the **rollback** half -- a good chain with a verified snapshot, its state file replaced by a
  wrong-genesis chain or its ledger tampered with, detected and restored;
* the **software half** of a genesis disagreement between two operators: two local nodes with
  different block zero, measured through the real p2p `sync_from` refusal;
* the **tooling half** of the new-genesis branch: a changed block-zero input is caught by the
  publication check with the reason named, and a secret-seeded genesis is reproducible from its
  published allocation alone. The decision, the publication edit, the announcement and the
  every-operator reseat are not rehearsed.

**What it deliberately does NOT rehearse**, because a local script cannot: a real multi-operator
disagreement (independent machines and people), a public announcement, an exchange notification,
or the rollback of a chain carrying real value. Those are listed as UNREHEARSED in
`docs/ABORT-PLAN.md`, each with what it would need, and this script's JSON result records the same
list so a reader cannot mistake this run for them.

**Safety.** Every data directory is created under the operating system's temporary directory, and
every path used for a destructive action is checked to be below that directory before the action
runs. No default data directory (`%LOCALAPPDATA%\\RadixTestnet`, `/var/lib/radix`) is read or
written, and the deployment's real environment variables are removed from every child process.

**Honesty rule the script follows.** Each step records what happened (exit code, elapsed seconds,
whether the refusal happened) and the expected outcome it was checked against. The timings are per
operator step on this machine; they are not a promise about a realistic chain, a slower machine,
systemd, or a second process competing for the CPU.

Usage:
    python scripts/abort_drill.py                 # run, print a table, write the JSON result
    python scripts/abort_drill.py --keep          # keep the temporary data directories too
    python scripts/abort_drill.py --json-out <path>

Exit codes: 0 the rehearsal completed and every checked expectation held; 1 a step did not behave
as the plan says (a finding, not a crash); 2 the drill could not run.
"""

from __future__ import annotations

import argparse
import datetime
import json
import os
import pathlib
import platform
import shutil
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts"))

import genesis as G  # noqa: E402  (same directory; the publication record is the source of truth)
from radix_testnet import params as P  # noqa: E402
from radix_testnet import store  # noqa: E402
from radix_testnet.chain import Chain  # noqa: E402

#: The hash the plan treats as correct, read from the published record rather than copied here, so
#: a stale drill cannot pass by hard-coding the wrong expectation.
PUBLISHED = G.load_record()["current"]["genesis_hash"]

#: A second genesis that is wrong for the published network but internally valid. The seed is a
#: drill constant, not a secret and not anyone's launch seed.
WRONG_SEED = "x4-rehearsal-wrong-genesis-seed"

#: Throwaway wallet passphrase. The node refuses an unattended start without the two-key opt-in;
#: this drill uses the same unattended path a CI or systemd launch would, and says so.
PASSPHRASE = "x4-abort-drill-throwaway-passphrase"

#: The wrong genesis this build derives under `WRONG_SEED`, computed by the same tool the record
#: checker uses. Filled in `main` so importing this module has no side effects.
WRONG = ""

GENESIS_TOOL = ROOT / "scripts" / "genesis.py"
CHAIN_TOOL = ROOT / "scripts" / "chain_tool.py"

#: Variables the deployment may have set. They are removed from every child so a rehearsal cannot
#: inherit a real node's seed, expectation, allowlist or passphrase.
SCRUBBED_ENV = (
    "RADIX_GENESIS_SEED",
    "RADIX_EXPECTED_GENESIS_HASH",
    "RADIX_P2P_ALLOWED_KEYS",
    "RADIX_WALLET_PASSPHRASE",
    "RADIX_WALLET_PASSPHRASE_FILE",
    "RADIX_TESTNET_UNATTENDED",
)


class DrillFailure(Exception):
    """An expectation the plan depends on did not hold. This is a finding, not a crash."""


# --------------------------------------------------------------------------- reporting
class Drill:
    """Collects timed steps and scenario summaries into one JSON document."""

    def __init__(self) -> None:
        self.started = time.perf_counter()
        self.scenarios: list[dict] = []
        self.current: dict | None = None
        self.findings: list[str] = []
        self.unrehearsed: list[dict] = []

    def scenario(self, identifier: str, title: str) -> dict:
        self.current = {
            "id": identifier,
            "title": title,
            "steps": [],
            "notes": [],
            "totals_seconds": {},
        }
        self.scenarios.append(self.current)
        return self.current

    def note(self, text: str, *, finding: bool = False) -> None:
        assert self.current is not None
        self.current["notes"].append(text)
        if finding:
            self.findings.append(text)

    def step(
        self,
        identifier: str,
        action: str,
        *,
        command: str = "",
        seconds: float,
        exit_code: int | None = None,
        verdict: str = "",
        output: str = "",
        tail_lines: int = 6,
    ) -> dict:
        assert self.current is not None
        entry = {
            "id": identifier,
            "action": action,
            "command": command,
            "seconds": round(seconds, 3),
            "exit_code": exit_code,
            "verdict": verdict,
            # A short tail is evidence, not a log: the full child output is deliberately not kept
            # because a plan quoting a wall of logs is a plan nobody reads.
            "output_tail": "\n".join(output.strip().splitlines()[-tail_lines:]),
        }
        self.current["steps"].append(entry)
        print(f"  {identifier:42} {seconds:7.2f} s  {verdict}")
        return entry

    def total(self, key: str, seconds: float) -> None:
        assert self.current is not None
        self.current["totals_seconds"][key] = round(seconds, 3)

    def document(self, base: pathlib.Path) -> dict:
        return {
            "record": "x4-abort-drill",
            "plan": "X-4",
            "generated_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "root": str(ROOT),
            "python": sys.version.split()[0],
            "platform": platform.platform(),
            "published_genesis": PUBLISHED,
            "wrong_genesis": WRONG,
            "wrong_seed_description": "a drill seed, not a secret and not a launch seed",
            "temporary_data_root": str(base),
            "scenarios": self.scenarios,
            "findings": self.findings,
            "unrehearsed": self.unrehearsed,
            "warning": (
                "Every timing is one operator step on one machine, against an empty chain. They "
                "are measurements, not targets; a realistic chain, a slower machine or a second "
                "process would change them. The human parts of the plan -- a second operator, a "
                "public announcement, an exchange, a chain with value on it -- were not rehearsed "
                "and are listed under `unrehearsed`."
            ),
            "elapsed_seconds": round(time.perf_counter() - self.started, 3),
        }


def _flush(stream) -> None:  # tiny indirection so `print` can be silenced in one place
    print(stream, flush=True)


# --------------------------------------------------------------------------- environment / subprocess
def base_env() -> dict[str, str]:
    """A clean operator environment for a throwaway local node."""
    env = {key: value for key, value in os.environ.items() if key not in SCRUBBED_ENV}
    env.update(
        {
            "RADIX_TESTNET_UNATTENDED": "1",
            "RADIX_WALLET_PASSPHRASE": PASSPHRASE,
            "PYTHONIOENCODING": "utf-8",
        }
    )
    return env


def env_with(**values: str | None) -> dict[str, str]:
    """A clean environment, plus the named overrides; `None` removes a variable."""
    env = base_env()
    for key, value in values.items():
        if value is None:
            env.pop(key, None)
        else:
            env[key] = value
    return env


def free_port() -> int:
    """A loopback port that is free right now. The race is one process on one machine."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def run_tool(
    drill: Drill,
    scenario_step: str,
    action: str,
    argv: list[str],
    *,
    env: dict[str, str],
    expect_code: int,
    ok_verdict: str | None = None,
    timeout: int = 180,
) -> tuple[subprocess.CompletedProcess, float]:
    """Run an operator command as a subprocess and time it the way the operator waits."""
    if ok_verdict is None:
        ok_verdict = {0: "PASS", 1: "REFUSED", 2: "TOOL-REFUSED"}.get(
            expect_code, f"exit {expect_code}"
        )
    started = time.perf_counter()
    try:
        completed = subprocess.run(
            [sys.executable, *map(str, argv)],
            cwd=str(ROOT),
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
        )
    except subprocess.TimeoutExpired as error:
        raise DrillFailure(f"{scenario_step}: {action} did not finish in {timeout}s") from error
    seconds = time.perf_counter() - started
    output = (completed.stdout or "") + (completed.stderr or "")
    verdict = ok_verdict if completed.returncode == expect_code else "UNEXPECTED"
    entry = drill.step(
        scenario_step,
        action,
        command=" ".join(map(str, argv)),
        seconds=seconds,
        exit_code=completed.returncode,
        verdict=verdict,
        output=output,
    )
    if completed.returncode != expect_code:
        raise DrillFailure(
            f"{scenario_step}: expected exit {expect_code}, got {completed.returncode}.\n"
            f"{output.strip()}"
        )
    return completed, seconds


def node_argv(data_dir: pathlib.Path, port: int) -> list[str]:
    """The same invocation RUNBOOKS.md documents for a local rehearsal node."""
    return [
        sys.executable,
        "-u",
        "-m",
        "radix_testnet.cli",
        "--data-dir",
        str(data_dir),
        "--backend",
        "python",
        "node",
        "--host",
        "127.0.0.1",
        "--port",
        str(port),
        # No peer listener: this is a single-node abort rehearsal, and a listener would create p2p
        # traffic that changes what is being measured.
        "--p2p-port",
        "-1",
    ]


def _status(port: int) -> dict | None:
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/status", timeout=1.0) as reply:
            return json.loads(reply.read().decode("utf-8"))
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError):
        return None


def start_node(
    drill: Drill,
    scenario_step: str,
    action: str,
    data_dir: pathlib.Path,
    *,
    env: dict[str, str],
    expect: str,
    timeout: float = 90.0,
) -> dict:
    """Start a node and measure either the refusal or the time to a serving HTTP endpoint.

    `expect` is ``"serving"`` or ``"refusal"``. A refusal is a non-zero exit; the drill asserts it
    really exited rather than hanging, because a guard that hangs is not a guard.
    """
    port = free_port()
    started = time.perf_counter()
    process = subprocess.Popen(
        node_argv(data_dir, port),
        cwd=str(ROOT),
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    result: dict = {"port": port, "data_dir": str(data_dir)}

    if expect == "refusal":
        try:
            _stdout, stderr = process.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            process.kill()
            process.communicate()
            raise DrillFailure(
                f"{scenario_step}: the node neither refused nor served within {timeout}s; "
                "a guard that hangs is not a guard"
            )
        seconds = time.perf_counter() - started
        output = stderr or ""
        verdict = "REFUSED" if process.returncode != 0 else "STARTED"
        drill.step(
            scenario_step,
            action,
            command=" ".join(map(str, node_argv(data_dir, port))),
            seconds=seconds,
            exit_code=process.returncode,
            verdict=verdict,
            output=output,
            tail_lines=14,
        )
        if process.returncode == 0:
            raise DrillFailure(f"{scenario_step}: expected a startup refusal, the node started")
        result.update({"start_seconds": round(seconds, 3), "exit_code": process.returncode,
                       "output": output, "status": None})
        return result

    # expect == "serving": poll the status route, which is the operator's readiness signal.
    # The status route is unauthenticated in this revision (A-1 secures /rpc/v1, not /api/status).
    status = None
    while time.perf_counter() - started < timeout:
        if process.poll() is not None:
            _stdout, stderr = process.communicate()
            raise DrillFailure(
                f"{scenario_step}: the node exited with {process.returncode} while waiting for "
                f"it to serve instead of staying up:\n{(stderr or '').strip()}"
            )
        status = _status(port)
        if status is not None:
            break
        time.sleep(0.05)
    else:
        process.kill()
        process.communicate()
        raise DrillFailure(f"{scenario_step}: the node never served within {timeout}s")

    serve_seconds = time.perf_counter() - started
    result.update({"start_seconds": round(serve_seconds, 3), "exit_code": None,
                   "status": status, "output": ""})

    stopped = time.perf_counter()
    process.terminate()
    try:
        _stdout, stderr = process.communicate(timeout=20)
    except subprocess.TimeoutExpired:
        process.kill()
        _stdout, stderr = process.communicate()
    stop_seconds = time.perf_counter() - stopped
    result.update({"stop_seconds": round(stop_seconds, 3), "stderr_tail": (stderr or "")})
    drill.step(
        scenario_step,
        action,
        command=" ".join(map(str, node_argv(data_dir, port))),
        seconds=serve_seconds,
        exit_code=None,
        verdict=f"SERVING height={status.get('height')}",
        output=stderr or "",
        tail_lines=3,
    )
    drill.step(
        f"{scenario_step}.stop",
        "stop the rehearsal node (terminate)",
        command="process.terminate()",
        seconds=stop_seconds,
        exit_code=None,
        verdict="STOPPED",
        output=stderr or "",
        tail_lines=2,
    )
    return result


def node_stderr_from_log(data_dir: pathlib.Path, event: str) -> list[str]:
    """Read one JSON log event out of `node.log`, so the drill can prove what the node thought."""
    log = data_dir / "node.log"
    if not log.exists():
        return []
    lines = []
    for line in log.read_text(encoding="utf-8", errors="replace").splitlines():
        if f'"event": "{event}"' in line:
            lines.append(line)
    return lines


# --------------------------------------------------------------------------- data-directory fixtures
def assert_inside(base: pathlib.Path, *paths: pathlib.Path) -> None:
    """Refuse to touch anything outside the drill's temporary root.

    The whole point of this guard is that a rehearsal must not be able to hit a real data
    directory, however the arguments are computed. It is deliberately checked before every
    destructive operation, not only once at startup.
    """
    resolved_base = base.resolve()
    for path in paths:
        resolved = pathlib.Path(path).resolve()
        if not resolved.is_relative_to(resolved_base):
            raise DrillFailure(
                f"refusing to touch {resolved}: it is not under the drill's temporary root "
                f"{resolved_base}. A rehearsal must never operate on a real data directory."
            )


def inspect_dir(drill: Drill, scenario_step: str, data_dir: pathlib.Path, *, note: str) -> list[str]:
    """Record what a directory contains after a step. Not timed: it is evidence, not an action."""
    names = sorted(child.name for child in data_dir.iterdir()) if data_dir.exists() else []
    drill.step(
        scenario_step,
        note,
        command=f"list {data_dir.name}",
        seconds=0.0,
        exit_code=None,
        verdict="FILES " + ", ".join(names),
    )
    return names


def mine_empty_blocks(drill: Drill, data_dir: pathlib.Path, count: int) -> Chain:
    """Build early blocks for the rollback fixture.

    This is *fixture preparation*, not an operator step: the shipped node mines only when its
    mempool has transactions, and a freshly burned genesis has no spendable coins, so a local
    chain cannot grow through the operator API. `Chain.mine(allow_empty=True)` is the same path
    the consensus tests use. The drill labels the timing as fixture time for that reason.
    """
    started = time.perf_counter()
    parameters = P.parameters()
    chain = store.load_chain(data_dir, parameters, lambda *args, **kwargs: True)
    chain.miner_key = tuple(tuple([5] * 128) for _ in range(4))
    for _ in range(count):
        chain.mine(timestamp=chain.tip.timestamp + 120, allow_empty=True)
    store.save_chain(chain, data_dir)
    seconds = time.perf_counter() - started
    drill.step(
        f"rollback.fixture-{count}-blocks",
        f"prepare an early-chain fixture ({count} empty blocks, in-process)",
        command=f"store.load_chain(); Chain.mine(allow_empty=True) x {count}; store.save_chain()",
        seconds=seconds,
        exit_code=0,
        verdict=f"HEIGHT {chain.height}",
    )
    return chain


def tamper_ledger(data_dir: pathlib.Path) -> int:
    """Alter one output's value in a way that opens cleanly but breaks the committed state root.

    This is the same corruption `tests/test_chain_tool.py` uses. It simulates "the early ledger
    content is wrong", not "the consensus code has a defect" -- an important distinction the plan
    makes explicit, because a tampered file is detectable by re-deriving, while a shared code defect
    is much harder and is NOT rehearsed here.
    """
    connection = sqlite3.connect(data_dir / store.STATE_FILE)
    try:
        changed = connection.execute(
            "UPDATE outputs SET value = value + 1000000 WHERE seq = "
            "(SELECT MIN(seq) FROM outputs)"
        ).rowcount
        connection.commit()
    finally:
        # Close EXPLICITLY. Writing a WAL database and leaving the connection to garbage
        # collection keeps `chain.json-wal` open in this process, and the later `restore`
        # subprocess then fails with WinError 32. The drill found that the hard way (see the
        # ABORT-PLAN rehearsal notes); the fix is a `finally`, not a retry.
        connection.close()
    return changed


# --------------------------------------------------------------------------- scenarios
def scenario_baseline(drill: Drill, base: pathlib.Path) -> pathlib.Path:
    """The known-good anchor: the same commands on a correct chain, so the drill times a PASS too."""
    drill.scenario(
        "baseline",
        "Known-good node: the publication check, a correct start, and both integrity commands "
        "passing. Without this, a fast refusal elsewhere proves only that the drill can fail.",
    )
    run_tool(
        drill,
        "baseline.publication-check",
        "publication gate: does this checkout derive the published genesis?",
        [GENESIS_TOOL, "check"],
        env=base_env(),
        expect_code=0,
    )
    data_dir = base / "baseline"
    started = start_node(
        drill,
        "baseline.start",
        "start a correct node (published expectation set)",
        data_dir,
        env=env_with(RADIX_EXPECTED_GENESIS_HASH=PUBLISHED),
        expect="serving",
    )
    status = started["status"]
    if status.get("height") != 0:
        raise DrillFailure(f"baseline: a fresh node is at height {status.get('height')}")
    if status.get("tip") != PUBLISHED:
        raise DrillFailure(
            f"baseline: a fresh node reports tip {status.get('tip')}, not the published genesis"
        )
    drill.note(
        "a correct node served at height 0 with tip == the published genesis, inside the "
        "expected-hash guard"
    )
    identity_events = node_stderr_from_log(data_dir, "genesis.identity")
    if not identity_events or PUBLISHED not in identity_events[-1]:
        raise DrillFailure(
            "baseline: the node did not log its genesis identity, so an operator cannot see from "
            "node.log which network a healthy node is on"
        )
    drill.step(
        "baseline.identity-logged",
        "the start logged the genesis hash and the expected hash (node.log event)",
        command=f"read {data_dir.name}/node.log",
        seconds=0.0,
        exit_code=None,
        verdict="GENESIS.LOGGED",
    )
    run_tool(
        drill,
        "baseline.preflight",
        "identity preflight on the good data directory",
        [GENESIS_TOOL, "preflight", "--data-dir", data_dir],
        env=base_env(),
        expect_code=0,
    )
    run_tool(
        drill,
        "baseline.integrity-check",
        "chain_tool check on the good data directory",
        [CHAIN_TOOL, "check", data_dir],
        env=base_env(),
        expect_code=0,
    )
    return data_dir


def scenario_wrong_fresh(drill: Drill, base: pathlib.Path, wrong: str) -> pathlib.Path:
    """A fresh node started with the wrong seed and the published expectation: refuse, then reseat."""
    drill.scenario(
        "wrong-genesis-fresh",
        "The core abort: a fresh data directory would derive a non-published genesis, the "
        "operator's expectation catches it before anything is persisted, and the fix is a clean "
        "reseat on the published constants.",
    )
    data_dir = base / "wrong-fresh"
    refusal = start_node(
        drill,
        "wrong-fresh.refusal",
        "start with the wrong seed but the published expectation",
        data_dir,
        env=env_with(
            RADIX_GENESIS_SEED=WRONG_SEED, RADIX_EXPECTED_GENESIS_HASH=PUBLISHED
        ),
        expect="refusal",
    )
    output = refusal["output"]
    if WRONG not in output or PUBLISHED not in output:
        raise DrillFailure(
            "wrong-fresh: the refusal message must name BOTH the found and expected hash; "
            f"got:\n{output.strip()}"
        )
    drill.note(
        "the refusal names both hashes, so the operator can tell which side is wrong without "
        "any further command"
    )

    names = inspect_dir(
        drill,
        "wrong-fresh.leavings",
        data_dir,
        note="what a refused first start left on disk",
    )
    if "chain.json" in names:
        raise DrillFailure(
            "wrong-fresh: the node persisted chain state before refusing; the plan's 'refusal "
            "leaves no chain behind' claim would be false"
        )
    if any(name.startswith("wallet") or name == "node.key" for name in names):
        drill.note(
            "a refused first start is NOT an empty directory: the node had already written its "
            "p2p key and wallet keystore before block zero was checked. The chain is untouched, "
            "but the wallet is derived from the wrong seed. The plan therefore reseats a whole "
            "new data directory instead of only deleting chain.json -- otherwise a retry silently "
            "reuses a wallet whose phrase does not match the published seed.",
            finding=True,
        )
    else:
        drill.note("a refused first start left no chain, wallet or key behind")

    # Two secondary detectors a careful operator would use, both run in the SAME environment as the
    # bad start: a check run in a clean shell would pass and prove nothing.
    bad_env = env_with(RADIX_GENESIS_SEED=WRONG_SEED)
    check = run_tool(
        drill,
        "wrong-fresh.publication-check",
        "publication check run with the wrong seed still in its environment",
        [GENESIS_TOOL, "check"],
        env=bad_env,
        expect_code=2,
    )
    if "RADIX_GENESIS_SEED is set" not in ((check[0].stdout or "") + (check[0].stderr or "")):
        raise DrillFailure(
            "wrong-fresh: the publication check exited 2 but did not name the env override, so "
            "the operator learns 'tool error' rather than 'the environment is wrong'"
        )
    drill.note(
        "with RADIX_GENESIS_SEED set, `genesis.py check` exits 2 with a configuration message "
        "rather than a hash diff: the publication tool refuses to guess whether the checkout or "
        "the environment is wrong"
    )

    preflight = run_tool(
        drill,
        "wrong-fresh.preflight-same-env",
        "identity preflight on the chainless directory, with the bad node's environment",
        [GENESIS_TOOL, "preflight", "--data-dir", data_dir],
        env=bad_env,
        expect_code=1,
    )
    preflight_output = (preflight[0].stdout or "") + (preflight[0].stderr or "")
    if WRONG not in preflight_output or PUBLISHED not in preflight_output:
        raise DrillFailure(
            "wrong-fresh: preflight refusal must name both hashes; got:\n" + preflight_output
        )

    # The plan's 'clean shell' trap, recorded rather than assumed: the same preflight with the bad
    # seed removed sees a chainless directory and derives the PUBLISHED genesis, so it PASSES.
    clean_preflight = run_tool(
        drill,
        "wrong-fresh.preflight-clean-env",
        "identity preflight on the chainless directory, from a clean environment",
        [GENESIS_TOOL, "preflight", "--data-dir", data_dir],
        env=base_env(),
        expect_code=0,
    )
    drill.note(
        "the chainless-directory preflight is ENVIRONMENT-SENSITIVE: in a clean shell it derives "
        "the published genesis and PASSES, while the node will be started with the bad seed. The "
        "plan therefore says to run every check with the exact environment the node will see "
        "(the systemd unit's Environment= or the operator's shell), never from an unrelated one.",
        finding=True,
    )
    del clean_preflight

    # Recovery: reseat on a new directory with the published constants.
    reseat_dir = base / "wrong-fresh-reseat"
    served = start_node(
        drill,
        "wrong-fresh.reseat",
        "reseat: start a fresh directory with the shipped seed and the published expectation",
        reseat_dir,
        env=env_with(RADIX_EXPECTED_GENESIS_HASH=PUBLISHED),
        expect="serving",
    )
    if served["status"].get("tip") != PUBLISHED:
        raise DrillFailure(
            f"wrong-fresh: after the reseat the node is on tip {served['status'].get('tip')}"
        )
    run_tool(
        drill,
        "wrong-fresh.verify-preflight",
        "post-reseat identity preflight on the new data directory",
        [GENESIS_TOOL, "preflight", "--data-dir", reseat_dir],
        env=base_env(),
        expect_code=0,
    )
    run_tool(
        drill,
        "wrong-fresh.verify-integrity",
        "post-reseat integrity check on the new data directory",
        [CHAIN_TOOL, "check", reseat_dir],
        env=base_env(),
        expect_code=0,
    )
    steps = {step["id"]: step["seconds"] for step in drill.current["steps"]}
    drill.total(
        "detect_to_verified_restart_seconds",
        sum(
            steps[key]
            for key in (
                "wrong-fresh.refusal",
                "wrong-fresh.reseat",
                "wrong-fresh.verify-preflight",
                "wrong-fresh.verify-integrity",
            )
        ),
    )
    drill.note(
        "detect-to-verified-restart is the refusing start, the clean reseat, and the two checks "
        "that make 'restarted' mean 'verified': identity and integrity on the new directory"
    )
    return reseat_dir


def scenario_wrong_persisted(
    drill: Drill, base: pathlib.Path, wrong: str
) -> pathlib.Path:
    """A wrong-genesis chain already on disk: integrity passes, identity checks refuse, reseat."""
    drill.scenario(
        "wrong-genesis-persisted",
        "A node that already ran on the wrong genesis (the expectation was not set) leaves a "
        "self-consistent but non-published chain. This is the case that distinguishes an "
        "integrity check from a network-identity check.",
    )
    data_dir = base / "wrong-persisted"
    started = start_node(
        drill,
        "wrong-persisted.start-wrong",
        "run a node on the wrong seed with NO expectation set (how the wrong chain gets persisted)",
        data_dir,
        env=env_with(RADIX_GENESIS_SEED=WRONG_SEED, RADIX_EXPECTED_GENESIS_HASH=None),
        expect="serving",
    )
    served_wrong = started["status"].get("tip")
    if served_wrong != wrong:
        raise DrillFailure(
            f"wrong-persisted: the wrong node reported tip {served_wrong}, expected the drill's "
            f"wrong genesis {wrong}"
        )
    if (data_dir / store.STATE_FILE).exists() is False:
        raise DrillFailure("wrong-persisted: the wrong node did not persist chain state")
    drill.note(
        "without RADIX_EXPECTED_GENESIS_HASH the node serves happily on the wrong genesis; the "
        "identity guard is opt-in per process, and an unset expectation is no check"
    )

    check = run_tool(
        drill,
        "wrong-persisted.integrity-check",
        "chain_tool check on the wrong-genesis chain",
        [CHAIN_TOOL, "check", data_dir],
        env=base_env(),
        expect_code=0,
    )
    drill.note(
        "`chain_tool.py check` PASSES a wrong-genesis chain: it verifies that the ledger is "
        "internally consistent, not that block zero is the published identity. It must never be "
        "used as the network-identity check.",
        finding=True,
    )
    del check

    preflight = run_tool(
        drill,
        "wrong-persisted.preflight",
        "identity preflight against the wrong-genesis chain",
        [GENESIS_TOOL, "preflight", "--data-dir", data_dir],
        env=base_env(),
        expect_code=1,
    )
    preflight_output = (preflight[0].stdout or "") + (preflight[0].stderr or "")
    if wrong not in preflight_output or PUBLISHED not in preflight_output:
        raise DrillFailure("wrong-persisted: preflight refusal must name both hashes")

    restart = start_node(
        drill,
        "wrong-persisted.restart-correct-expectation",
        "start the wrong chain with the published expectation set (the node's own refusal)",
        data_dir,
        env=env_with(RADIX_EXPECTED_GENESIS_HASH=PUBLISHED),
        expect="refusal",
    )
    if "does not match RADIX_EXPECTED_GENESIS_HASH" not in restart["output"]:
        raise DrillFailure(
            "wrong-persisted: the startup refusal did not name the expectation guard:\n"
            + restart["output"].strip()
        )
    drill.note(
        "the startup refusal is the same guard as the fresh case; here it is comparing a chain "
        "that was loaded from disk, which is what makes it the local identity check"
    )

    # Evidence capture: the wrong chain must be preserved before it is discarded. `backup` is
    # timed because it is the plan's evidence step -- and it will happily PASS on the wrong chain.
    run_tool(
        drill,
        "wrong-persisted.evidence-backup",
        "capture the wrong chain as evidence with chain_tool backup",
        [CHAIN_TOOL, "backup", data_dir, base / "evidence-wrong-genesis.snapshot"],
        env=base_env(),
        expect_code=0,
    )
    drill.note(
        "`chain_tool backup` also PASSES and writes a snapshot of the wrong-genesis chain: it is "
        "an integrity tool. The snapshot is evidence for the incident, and the plan forbids "
        "restoring it during recovery without re-checking the genesis.",
        finding=True,
    )
    started = time.perf_counter()
    evidence = base / "evidence-wrong-genesis.dir"
    assert_inside(base, data_dir, evidence)
    shutil.copytree(data_dir, evidence)
    drill.step(
        "wrong-persisted.evidence-copy",
        "copy the whole wrong data directory aside as evidence",
        command=f"copytree({data_dir.name}, {evidence.name})",
        seconds=time.perf_counter() - started,
        exit_code=0,
        verdict="COPIED",
    )
    if not (evidence / store.STATE_FILE).exists():
        raise DrillFailure("wrong-persisted: the evidence copy is missing the state file")
    drill.note(
        "the evidence copy includes node.key and wallet.keystore, so the wrong wallet identity is "
        "preserved too; recovery must not copy those files back into the reseated directory"
    )

    reseat_dir = base / "wrong-persisted-reseat"
    served = start_node(
        drill,
        "wrong-persisted.reseat",
        "reseat: a fresh directory with the published constants",
        reseat_dir,
        env=env_with(RADIX_EXPECTED_GENESIS_HASH=PUBLISHED),
        expect="serving",
    )
    if served["status"].get("tip") != PUBLISHED:
        raise DrillFailure(
            f"wrong-persisted: reseated node tip is {served['status'].get('tip')}"
        )
    run_tool(
        drill,
        "wrong-persisted.verify-preflight",
        "post-reseat identity preflight on the new data directory",
        [GENESIS_TOOL, "preflight", "--data-dir", reseat_dir],
        env=base_env(),
        expect_code=0,
    )
    run_tool(
        drill,
        "wrong-persisted.verify-integrity",
        "post-reseat integrity check on the new data directory",
        [CHAIN_TOOL, "check", reseat_dir],
        env=base_env(),
        expect_code=0,
    )
    steps = {step["id"]: step["seconds"] for step in drill.current["steps"]}
    drill.total(
        "detect_to_verified_restart_seconds",
        sum(
            steps[key]
            for key in (
                "wrong-persisted.preflight",
                "wrong-persisted.restart-correct-expectation",
                "wrong-persisted.reseat",
                "wrong-persisted.verify-preflight",
                "wrong-persisted.verify-integrity",
            )
        ),
    )
    drill.total(
        "detect_to_verified_restart_including_evidence_seconds",
        sum(
            steps[key]
            for key in (
                "wrong-persisted.preflight",
                "wrong-persisted.evidence-backup",
                "wrong-persisted.evidence-copy",
                "wrong-persisted.restart-correct-expectation",
                "wrong-persisted.reseat",
                "wrong-persisted.verify-preflight",
                "wrong-persisted.verify-integrity",
            )
        ),
    )
    drill.note(
        "detect-to-verified-restart includes the preflight, the node's refusal, the reseat and the "
        "two verification checks; evidence capture is timed separately because it is a "
        "preservation step, but it is in the critical path -- the drill's JSON also records the "
        "sum including it"
    )
    return reseat_dir


def scenario_rollback(drill: Drill, base: pathlib.Path) -> pathlib.Path:
    """A good early chain, a verified snapshot, then a wrong-genesis file replaces the state."""
    drill.scenario(
        "rollback-restore",
        "The rollback half: a good chain with an early block and a verified snapshot; its state "
        "file is replaced by a wrong-genesis chain (a mis-restored or copied file). Detect, "
        "confirm the restore refusal, force it, verify, restart.",
    )
    data_dir = base / "rollback"
    start_node(
        drill,
        "rollback.setup-start",
        "start a correct node once so the directory has a wallet and a chain file",
        data_dir,
        env=env_with(RADIX_EXPECTED_GENESIS_HASH=PUBLISHED),
        expect="serving",
    )
    good_chain = mine_empty_blocks(drill, data_dir, 2)
    good_tip = good_chain.tip.block_hash().hex()
    drill.note(
        f"the rollback fixture is a real chain at height {good_chain.height} with tip {good_tip[:16]}..."
    )

    snapshot = base / "rollback.snapshot"
    run_tool(
        drill,
        "rollback.backup",
        "make a verified snapshot of the good early chain",
        [CHAIN_TOOL, "backup", data_dir, snapshot],
        env=base_env(),
        expect_code=0,
    )

    # "A wrong chain file got copied over the good one": both are valid state databases, so the
    # defect is the network identity, exactly the class the plan is about.
    wrong_chain_file = base / "wrong-persisted" / store.STATE_FILE
    if not wrong_chain_file.exists():
        raise DrillFailure("rollback: the wrong-genesis fixture from the earlier scenario is missing")
    started = time.perf_counter()
    live_state = data_dir / store.STATE_FILE
    assert_inside(base, live_state, wrong_chain_file)
    shutil.copy2(wrong_chain_file, live_state)
    # The SQLite WAL sidecars belong to the replaced file; leaving them would mix two databases.
    for suffix in ("-wal", "-shm"):
        sidecar = pathlib.Path(str(live_state) + suffix)
        if sidecar.exists():
            sidecar.unlink()
    drill.step(
        "rollback.break",
        "replace the good state file with the wrong-genesis one (simulated mis-restore)",
        command=f"copy {wrong_chain_file.name} over {live_state.name}",
        seconds=time.perf_counter() - started,
        exit_code=0,
        verdict="REPLACED",
    )

    run_tool(
        drill,
        "rollback.detect-preflight",
        "identity preflight notices the replaced chain",
        [GENESIS_TOOL, "preflight", "--data-dir", data_dir],
        env=base_env(),
        expect_code=1,
    )
    restart = start_node(
        drill,
        "rollback.detect-startup",
        "the node refuses to start on the replaced chain",
        data_dir,
        env=env_with(RADIX_EXPECTED_GENESIS_HASH=PUBLISHED),
        expect="refusal",
    )
    if "does not match RADIX_EXPECTED_GENESIS_HASH" not in restart["output"]:
        raise DrillFailure(
            "rollback: the node refused for some reason other than the genesis expectation "
            "(a corrupt database is detected too, but the plan needs the identity refusal here):\n"
            + restart["output"].strip()
        )

    refused = run_tool(
        drill,
        "rollback.restore-without-force",
        "chain_tool restore without --force refuses a different ledger",
        [CHAIN_TOOL, "restore", data_dir, snapshot],
        env=base_env(),
        expect_code=1,
    )
    if "--force" not in ((refused[0].stdout or "") + (refused[0].stderr or "")):
        raise DrillFailure("rollback: the restore refusal did not tell the operator about --force")
    drill.note(
        "restore without --force is REFUSED when the live tip differs from the snapshot's, as the "
        "O-6 drill already found; the refusal names --force and tells the operator to confirm the "
        "existing chain is disposable, which is the right checkpoint before discarding a chain"
    )

    run_tool(
        drill,
        "rollback.restore-force",
        "chain_tool restore --force installs the verified snapshot",
        [CHAIN_TOOL, "restore", data_dir, snapshot, "--force"],
        env=base_env(),
        expect_code=0,
    )
    run_tool(
        drill,
        "rollback.verify-preflight",
        "identity preflight passes after the restore",
        [GENESIS_TOOL, "preflight", "--data-dir", data_dir],
        env=base_env(),
        expect_code=0,
    )
    run_tool(
        drill,
        "rollback.verify-integrity",
        "chain_tool check passes after the restore",
        [CHAIN_TOOL, "check", data_dir],
        env=base_env(),
        expect_code=0,
    )
    served = start_node(
        drill,
        "rollback.restart",
        "restart on the restored chain: same genesis, same height and tip",
        data_dir,
        env=env_with(RADIX_EXPECTED_GENESIS_HASH=PUBLISHED),
        expect="serving",
    )
    if served["status"].get("height") != good_chain.height:
        raise DrillFailure(
            f"rollback: after the restore the node is at height {served['status'].get('height')}, "
            f"not {good_chain.height}"
        )
    if served["status"].get("tip") != good_tip:
        raise DrillFailure(
            f"rollback: after the restore the tip is {served['status'].get('tip')}, not {good_tip}"
        )
    drill.total(
        "detect_to_verified_restart_seconds",
        sum(
            step["seconds"]
            for step in drill.current["steps"]
            if step["id"]
            in (
                "rollback.detect-preflight",
                "rollback.detect-startup",
                "rollback.restore-without-force",
                "rollback.restore-force",
                "rollback.verify-preflight",
                "rollback.verify-integrity",
                "rollback.restart",
            )
        ),
    )
    drill.note(
        "detect-to-verified-restart is the full HALT -> RESTORE -> VERIFY -> RESTART sequence, "
        "not only the two node starts; the per-step rows below show where the half-seconds go"
    )
    return data_dir


def scenario_early_tamper(drill: Drill, base: pathlib.Path, rollback_dir: pathlib.Path) -> None:
    """Early-block ledger damage: integrity fails, startup refuses, same-tip restore works."""
    drill.scenario(
        "early-ledger-damage",
        "An early ledger is altered in a parseable way (the O-6 corruption class). This is "
        "corruption of stored state, NOT a consensus defect in the code -- the plan keeps those "
        "distinct, and the defect half stays UNREHEARSED.",
    )
    data_dir = base / "early-tamper"
    assert_inside(base, rollback_dir, data_dir)
    started = time.perf_counter()
    shutil.copytree(rollback_dir, data_dir)
    drill.step(
        "early-tamper.copy-fixture",
        "copy the restored early chain as the damaged-node fixture",
        command=f"copytree({rollback_dir.name}, {data_dir.name})",
        seconds=time.perf_counter() - started,
        exit_code=0,
        verdict="COPIED",
    )
    changed = tamper_ledger(data_dir)
    if changed != 1:
        raise DrillFailure(f"early-tamper: expected to alter 1 output row, altered {changed}")

    run_tool(
        drill,
        "early-tamper.integrity-check",
        "chain_tool check detects the altered early ledger",
        [CHAIN_TOOL, "check", data_dir],
        env=base_env(),
        expect_code=1,
        ok_verdict="DETECTED",
    )
    # The other direction of the same distinction: the identity check is not an integrity check.
    # A chain whose genesis is right but whose ledger was altered passes preflight, because
    # preflight only recomputes block zero.
    run_tool(
        drill,
        "early-tamper.preflight-pass",
        "identity preflight on the damaged ledger PASSES (it only checks block zero)",
        [GENESIS_TOOL, "preflight", "--data-dir", data_dir],
        env=base_env(),
        expect_code=0,
    )
    drill.note(
        "the two checks are not substitutes: preflight PASSES a damaged ledger whose genesis is "
        "right, and chain_tool check PASSES a wrong-genesis chain that is internally consistent. "
        "The plan's triage step runs BOTH, and names which question each answers.",
        finding=True,
    )

    refusal = start_node(
        drill,
        "early-tamper.node-refusal",
        "the node refuses to start on the altered ledger (state-root check)",
        data_dir,
        env=env_with(RADIX_EXPECTED_GENESIS_HASH=PUBLISHED),
        expect="refusal",
    )
    if "state root" not in refusal["output"]:
        raise DrillFailure(
            "early-tamper: the startup refusal did not mention the committed state root:\n"
            + refusal["output"].strip()
        )
    drill.note(
        "the node's own startup check catches ledger damage before serving: the previous node-o6 "
        "drill's finding that detection is manual still holds for noticing the problem, but the "
        "node will not run on it once started"
    )

    snapshot = base / "rollback.snapshot"
    run_tool(
        drill,
        "early-tamper.restore-without-force",
        "restore the same-tip snapshot WITHOUT --force (the tip hash is unchanged)",
        [CHAIN_TOOL, "restore", data_dir, snapshot],
        env=base_env(),
        expect_code=0,
    )
    drill.note(
        "a ledger-only rollback does NOT require --force when the tip hash is unchanged; "
        "--force is about discarding a DIFFERENT chain, not about every recovery. The plan maps "
        "each recovery to the question 'does this discard a different ledger?' rather than saying "
        "'always use --force'",
        finding=True,
    )
    run_tool(
        drill,
        "early-tamper.verify-integrity",
        "chain_tool check passes after the rollback",
        [CHAIN_TOOL, "check", data_dir],
        env=base_env(),
        expect_code=0,
    )
    served = start_node(
        drill,
        "early-tamper.restart",
        "restart serves the restored early chain again",
        data_dir,
        env=env_with(RADIX_EXPECTED_GENESIS_HASH=PUBLISHED),
        expect="serving",
    )
    drill.total(
        "detect_to_verified_restart_seconds",
        sum(
            step["seconds"]
            for step in drill.current["steps"]
            if step["id"]
            in (
                "early-tamper.integrity-check",
                "early-tamper.node-refusal",
                "early-tamper.restore-without-force",
                "early-tamper.verify-integrity",
                "early-tamper.restart",
            )
        ),
    )
    drill.note(
        "detect-to-verified-restart is the detection check, the node's state-root refusal, the "
        "same-tip restore, the post-restore check and the restart. The identity preflight that "
        "PASSED on the damaged ledger is not part of recovery; it is the other arrow of the "
        "identity-vs-integrity finding."
    )


def scenario_operator_mismatch(drill: Drill, base: pathlib.Path) -> None:
    """Two nodes on one machine with different block zero, refused at the p2p handshake.

    This is the software half of "the genesis differs between operators". The human half -- two
    people, two independent derivations, deciding which is canonical -- cannot be rehearsed by one
    person on one machine, and is marked UNREHEARSED in the plan.
    """
    drill.scenario(
        "operator-genesis-mismatch",
        "Two local nodes derive different block zero; the real p2p sync path refuses the peer. "
        "This demonstrates the software check only -- it is not a multi-operator rehearsal.",
    )
    from radix_testnet import mnemonic as M
    from radix_testnet import p2p
    from radix_testnet.node import Node
    from radix_testnet.wallet import Wallet

    started = time.perf_counter()
    shared = Wallet.from_mnemonic(M.new_phrase(128), P.parameters())
    drill.step(
        "mismatch.fixture-wallet",
        "create a throwaway wallet (in-process fixture)",
        command="Wallet.from_mnemonic(new_phrase(128))",
        seconds=time.perf_counter() - started,
        exit_code=0,
        verdict="WALLET",
    )

    # Node A on the shipped (published) genesis.
    started = time.perf_counter()
    node_a = Node(
        data_dir=base / "mismatch-a",
        persist=False,
        peers=[],
        faucet=shared,
    )
    seconds = time.perf_counter() - started
    drill.step(
        "mismatch.node-a",
        "construct node A on the shipped genesis (in-process)",
        command="Node(persist=False)",
        seconds=seconds,
        exit_code=0,
        verdict=f"GENESIS {node_a.chain.blocks[0].block_hash().hex()[:16]}...",
    )

    # Node B on the wrong-seed genesis. The environment is restored before anything else runs, so
    # a stale override cannot leak into the rest of the drill.
    import contextlib

    @contextlib.contextmanager
    def momentary_env(**values):
        saved = {key: os.environ.get(key) for key in values}
        try:
            for key, value in values.items():
                if value is None:
                    os.environ.pop(key, None)
                else:
                    os.environ[key] = value
            yield
        finally:
            for key, value in saved.items():
                if value is None:
                    os.environ.pop(key, None)
                else:
                    os.environ[key] = value

    started = time.perf_counter()
    with momentary_env(RADIX_GENESIS_SEED=WRONG_SEED, RADIX_EXPECTED_GENESIS_HASH=None):
        node_b = Node(
            data_dir=base / "mismatch-b",
            persist=False,
            peers=[],
            faucet=shared,
        )
    seconds = time.perf_counter() - started
    wrong_zero = node_b.chain.blocks[0].block_hash().hex()
    if wrong_zero != WRONG:
        raise DrillFailure(
            f"mismatch: node B derived {wrong_zero}, the drill's wrong genesis is {WRONG}"
        )
    drill.step(
        "mismatch.node-b",
        "construct node B on the wrong-seed genesis (in-process, same machine)",
        command="Node(persist=False) with RADIX_GENESIS_SEED=<wrong>",
        seconds=seconds,
        exit_code=0,
        verdict=f"GENESIS {wrong_zero[:16]}...",
    )
    drill.note(
        "both nodes are on ONE machine, by ONE author: the different genesis is genuinely derived, "
        "but this demonstrates the refusal, not a real network disagreement"
    )

    server = p2p.Server(node_b, port=0)
    port = server.start()
    try:
        started = time.perf_counter()
        try:
            node_a.sync_from(f"127.0.0.1:{port}")
            raised: BaseException | None = None
        except p2p.PeerError as error:
            raised = error
        seconds = time.perf_counter() - started
        drill.step(
            "mismatch.sync-refusal",
            "sync_from a peer whose block zero differs",
            command=f"node_a.sync_from('127.0.0.1:{port}')",
            seconds=seconds,
            exit_code=None,
            verdict="REFUSED" if raised is not None else "ADOPTED",
            output=str(raised) if raised is not None else "",
        )
        if raised is None or "different chain" not in str(raised):
            raise DrillFailure(
                f"mismatch: expected a PeerError naming a different chain, got {raised!r}; a node "
                "that adopted a peer with different block zero would be catastrophic"
            )
        if node_a.chain.blocks[0].block_hash().hex() != PUBLISHED:
            raise DrillFailure("mismatch: node A's own genesis changed during the refusal")
        drill.note(
            "the peer handshake refuses the mismatch by name ('different chain') and leaves the "
            "local chain untouched; this is the software half of an operator disagreement"
        )
    finally:
        server.stop()


def scenario_regenesis_tooling(drill: Drill, base: pathlib.Path) -> None:
    """The mechanical half of the NEW-GENESIS branch, and only that half.

    If the fix must change the network identity, the plan says: bump the version, add a
    superseded entry to `docs/GENESIS-HASH.md`, re-run the publication tooling, announce, and make
    every operator reseat. What a single-machine drill can rehearse is the tooling: that a changed
    block-zero input is caught by the publication check with the reason named, and that a genesis
    built from a SECRET seed can still be reproduced by a third party from the published
    allocation. The decision, the publication edit, the announcement and the every-operator
    reseat are not rehearsed.
    """
    drill.scenario(
        "regenesis-tooling",
        "The tooling half of 'restart from a new genesis': a hypothetical protocol-version change "
        "is caught and explained by the publication check, and a secret-seeded genesis is "
        "reproducible from its published allocation. The human/publication half is UNREHEARSED.",
    )
    hypothetical = run_tool(
        drill,
        "regenesis.version-change-detected",
        # The shipped version is 3 after P0-1b, so the hypothetical "next" one is 4. The drill must
        # always be one ahead of the tree, or it rehearses a change that has already happened.
        "a hypothetical next protocol version (4) vs the published record: refuse and explain",
        [GENESIS_TOOL, "check", "--protocol-version", "4"],
        env=base_env(),
        expect_code=1,
    )
    output = (hypothetical[0].stdout or "") + (hypothetical[0].stderr or "")
    if "SUPERSEDED" not in output or "protocol version" not in output:
        raise DrillFailure(
            "regenesis: a changed protocol version did not produce the SUPERSEDED explanation:\n"
            + output.strip()
        )
    drill.note(
        "a consensus change that moves block zero is caught by `genesis.py check` BEFORE any "
        "operator is told anything: it names the changed input (here a hypothetical protocol "
        "version 4 -> 3), so the new-genesis branch does not depend on somebody noticing"
    )

    # A launch genesis uses a secret seed. The network must still be reproducible from the
    # published record, so what gets published is the ALLOCATION, never the seed.
    derived_path = base / "regenesis-derived.json"
    seeded = run_tool(
        drill,
        "regenesis.seeded-derivation",
        "derive a hypothetical launch genesis from a secret seed (not published)",
        [
            GENESIS_TOOL,
            "generate",
            "--seed",
            "x4-hypothetical-launch-seed-not-a-secret",
            "--no-record-check",
            "--json",
            "--out",
            derived_path,
        ],
        env=base_env(),
        expect_code=0,
    )
    derived = json.loads(derived_path.read_text(encoding="utf-8"))
    if derived.get("allocation_source") != "operator-seed":
        raise DrillFailure(
            "regenesis: the seeded derivation did not report its allocation source, so a reader "
            "cannot tell a secret-seeded genesis from the shipped one"
        )
    if "x4-hypothetical-launch-seed-not-a-secret" in (seeded[0].stdout or ""):
        raise DrillFailure(
            "regenesis: the tool printed the seed; a launch seed must never be printed or published"
        )
    drill.note(
        f"the seeded genesis is {derived['genesis_hash'][:16]}...; the tool did not print the "
        "seed, which is the property that makes a secret launch seed possible at all"
    )

    reproduced = run_tool(
        drill,
        "regenesis.allocation-reproduction",
        "reproduce the seeded genesis from its published allocation (no seed in the environment)",
        [
            GENESIS_TOOL,
            "generate",
            "--allocation",
            derived_path,
            "--no-record-check",
            "--json",
        ],
        env=env_with(RADIX_GENESIS_SEED=None),
        expect_code=0,
    )
    from_allocation = json.loads(reproduced[0].stdout or "{}")
    if from_allocation.get("genesis_hash") != derived["genesis_hash"]:
        raise DrillFailure(
            "regenesis: the same allocation produced two different hashes: "
            f"{from_allocation.get('genesis_hash')} != {derived['genesis_hash']}"
        )
    drill.note(
        "the allocation alone reproduces the seeded hash: that is what the publication must carry "
        "for a launch whose seed stays private, and what a third party would run. It is tested "
        "here mechanically; whether a THIRD PARTY has run it is E-3/X-2's open claim, not this "
        "drill's."
    )


# --------------------------------------------------------------------------- unrehearsed list
def unrehearsed_list() -> list[dict]:
    """The parts of the plan a local script must not pretend to have rehearsed."""
    return [
        {
            "item": "a real multi-operator genesis disagreement",
            "why_not": (
                "requires two independent people, machines and derivations, and a decision about "
                "which block zero is canonical. This drill's two nodes were built by one author "
                "on one machine; it demonstrates the refusal software, not a disagreement."
            ),
            "what_it_would_need": (
                "at least two independent operators (E-3) deriving the genesis separately, a "
                "multi-machine stagenet (T-8), and a decision channel that does not exist yet "
                "(O-7 / X-5)"
            ),
        },
        {
            "item": "a public announcement / status page during an abort",
            "why_not": "there is no audience, no status page and no channel (X-5 is open).",
            "what_it_would_need": (
                "a staffed status page and disclosure channel, and a rehearsal of the text with "
                "somebody who is not the author acting as the audience"
            ),
        },
        {
            "item": "an exchange or market-maker notification",
            "why_not": "no exchange, listing or market maker exists (E-7 open).",
            "what_it_would_need": (
                "at least one venue operationally ready (E-7), a named contact, and a rehearsal "
                "of their deposit/withdrawal halt flow"
            ),
        },
        {
            "item": "rolling back a chain with real value on it",
            "why_not": (
                "the local chain has no value: the genesis allocation is burned, and the drill "
                "never credited a wallet. A rollback that moves or destroys balances was not "
                "rehearsed and must not be claimed."
            ),
            "what_it_would_need": (
                "a value-bearing stagenet with mainnet parameters (T-8), mainnet-shaped keys, a "
                "compensation/rewrite policy (E-4 / E-5), and a second person to audit the "
                "before/after balances"
            ),
        },
        {
            "item": "the stagenet rehearsal X-4's done-when names",
            "why_not": (
                "there is no stagenet (depends on T-8). This rehearsal is a single local node on "
                "the testnet constants; calling it a stagenet run would be false."
            ),
            "what_it_would_need": (
                "T-8's stagenet with mainnet parameters, several independent operators, real "
                "monitoring (O-4) and a full launch-runbook rehearsal"
            ),
        },
        {
            "item": "a real consensus defect found in the first N blocks",
            "why_not": (
                "the early-ledger scenario corrupted stored state; it did not introduce a defect "
                "in the consensus code or a block that is valid to this build and invalid to the "
                "rules. Those need a mutated build or an independent verifier."
            ),
            "what_it_would_need": (
                "a deliberately defective build (the T-1 mutation method), a second implementation "
                "to detect the divergence (T-4 / C-15), an adversarial stagenet node, and time for "
                "the defect to appear in a real block"
            ),
        },
        {
            "item": "stopping or resuming during an incident with systemd",
            "why_not": (
                "the drill used process terminate on one Windows machine; the shipped deployment "
                "is systemd on Linux (RUNBOOKS 8.1 marks systemctl stop/mask UNTESTED)."
            ),
            "what_it_would_need": "the Ubuntu host or a systemd container, with a service unit and journal",
        },
        {
            "item": "detection time when nobody is watching",
            "why_not": (
                "every timing starts once the operator issues the command. There is no monitoring "
                "(O-4), so the time from a wrong genesis appearing to anybody noticing is "
                "unbounded and unmeasured."
            ),
            "what_it_would_need": (
                "O-4 monitoring/alerting (a genesis expectation check in the health path) and a "
                "rehearsal of the alert reaching a human"
            ),
        },
        {
            "item": "a fork/rollback deeper than the finality window, or changing genesis on a chain with history",
            "why_not": (
                "no reorg command exists beyond adopting a heavier peer chain, and the drill's "
                "chains are 0-2 blocks. Rolling an existing history back, or reseating history "
                "onto a new genesis, is not implemented as a rehearsal here."
            ),
            "what_it_would_need": (
                "a replay/compensation procedure, the finality policy exercised at depth "
                "(FINALITY.md), and a stagenet long enough to have finalised blocks"
            ),
        },
    ]


# --------------------------------------------------------------------------- main
def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--json-out",
        type=pathlib.Path,
        default=ROOT / "experiments" / "x4-results" / "abort-drill.json",
        help="where to write the machine-readable result",
    )
    parser.add_argument("--keep", action="store_true", help="keep the temporary data directories")
    args = parser.parse_args(argv)

    global WRONG
    try:
        WRONG = G.derive(seed=WRONG_SEED)["genesis_hash"]
        if WRONG == PUBLISHED:
            print("abort drill: the drill's wrong seed derives the published genesis", file=sys.stderr)
            return 2
        base = pathlib.Path(tempfile.mkdtemp(prefix="radix-x4-abort-drill-"))
        if not base.resolve().is_relative_to(pathlib.Path(tempfile.gettempdir()).resolve()):
            print(f"abort drill: refusing to run outside the temp directory: {base}", file=sys.stderr)
            return 2
        drill = Drill()
        drill.unrehearsed = unrehearsed_list()
        print(f"X-4 abort drill: temporary data root {base}")
        print(f"  published genesis {PUBLISHED}")
        print(f"  wrong genesis     {WRONG}  (drill seed, not a launch seed)")
        print()

        print("baseline")
        scenario_baseline(drill, base)
        print("wrong-genesis-fresh")
        scenario_wrong_fresh(drill, base, WRONG)
        print("wrong-genesis-persisted")
        scenario_wrong_persisted(drill, base, WRONG)
        print("rollback-restore")
        rollback_dir = scenario_rollback(drill, base)
        print("early-ledger-damage")
        scenario_early_tamper(drill, base, rollback_dir)
        print("regenesis-tooling")
        scenario_regenesis_tooling(drill, base)
        print("operator-genesis-mismatch")
        scenario_operator_mismatch(drill, base)

        document = drill.document(base)
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(
            json.dumps(document, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        print()
        print(f"wrote {args.json_out}")
        print(f"findings ({len(document['findings'])}):")
        for finding in document["findings"]:
            print(f"  - {finding}")
        print()
        print(f"the drill exercised the abort and rollback halves that are executable here.")
        print(f"UNREHEARSED and not claimed: {len(document['unrehearsed'])} items, listed in the")
        print(f"result JSON and in docs/ABORT-PLAN.md (stagenet, multi-operator, value, comms).")
        if args.keep:
            print(f"kept {base}")
        else:
            shutil.rmtree(base, ignore_errors=True)
        return 0
    except DrillFailure as error:
        print(f"\nABORT DRILL FINDING: {error}", file=sys.stderr)
        print("The rehearsal did not complete; the temporary directory is kept for inspection:")
        try:
            print(f"  {base}")
        except NameError:
            pass
        return 1
    except Exception as error:  # noqa: BLE001 - a drill that cannot run exits 2, loudly
        import traceback

        traceback.print_exc()
        print(f"\nabort drill could not run: {type(error).__name__}: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
