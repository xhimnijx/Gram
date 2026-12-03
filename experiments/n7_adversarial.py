"""PLAN N-7 evidence: peer scoring, bans, connection limits and the aggregate inbound bound.

What this file measures, and why each figure is needed:

1. **The aggregate inbound memory bound, by RSS.** N-11 bounded one message per connection and
   stated the remaining gap explicitly (its §7 item 1): the listener caps connections at 64
   and a frame at 16 MiB, so 64 hostile connections could theoretically hold 64 x the
   per-message bound. `measure_inbound_aggregate_attack` runs a real node with a real listener
   in a CHILD process, opens 64 real handshakes, has every connection DECLARE a maximum-size
   frame, sends 15 MiB of it, and stalls. The parent samples the child's RSS every 2 ms. The
   guarded run uses the shipped `InboundByteBudget`; the control run disables it, to show the
   attack is real (RSS grows with the number of connections) rather than merely bounded by a
   claim. The guard's own numbers are in `inbound_bytes` from the child's live stats: how many
   bytes the node had charged in flight, its peak, and how many reservations it refused.
2. **The connection limits.** With the shipped caps, a single /16 prefix (which is what the
   loopback test network is) presenting 64 distinct identities gets `INBOUND_MAX_PER_PREFIX`
   slots and no more; disabling that cap lets all 64 in. The measurement reads the listener's
   own counters, not a code reading.
3. **The ban lifecycle.** A real peer sends malformed messages until it is banned, its next
   handshake is refused, an honest peer is unaffected, and a restarted node loaded from the
   same data directory still has the ban. A single malformed frame is measured separately to
   show it does NOT ban (the "broken peer, not hostile peer" requirement).

Everything here runs against the shipped code with no test-only seams except the deliberately
disabled caps/budget in the two controls, which is stated where it is done.

Nothing in this file is imported by the node. It exists to produce evidence. The test file
`tests/test_testnet_peer_scoring.py` reuses `_ServeChild` and `measure_inbound_aggregate_attack`
so the committed measurement and the assertion cannot disagree.

Run:
    python experiments/n7_adversarial.py --json          # everything, writes the result file
    python experiments/n7_adversarial.py --guarded-only  # skip the 256 MiB control
"""

from __future__ import annotations

import argparse
import json
import os
import pathlib
import select
import shutil
import subprocess
import sys
import tempfile
import time

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

# The child worker needs the unattended wallet path, exactly as the test suite does. Set it
# here too so running this file directly (not through pytest) works.
os.environ.setdefault("RADIX_TESTNET_UNATTENDED", "1")
os.environ.setdefault(
    "RADIX_WALLET_PASSPHRASE", "n7-experiment-unattended-passphrase-not-a-secret"
)

from experiments.n11_memory import (  # noqa: E402 - after ROOT is on sys.path
    CHILD_ENV,
    MIB,
    RssSampler,
    machine_report,
    temp_workdir,
)
from radix_testnet import p2p  # noqa: E402
from radix_testnet.node import MAX_PEER_CONNECTIONS, Node  # noqa: E402

RESULT_MARKER = "@@N7@@"
RESULTS_DIR = ROOT / "experiments" / "n7-results"
RESULT_FILE = "peer-scoring.json"

_TEMP_DIRS: list[pathlib.Path] = []


def _cleanup() -> None:
    for path in _TEMP_DIRS:
        shutil.rmtree(path, ignore_errors=True)


def _workdir(prefix: str) -> pathlib.Path:
    path = pathlib.Path(tempfile.mkdtemp(prefix=prefix))
    _TEMP_DIRS.append(path)
    return path


# --------------------------------------------------------------------------- provenance
def _sha256(path: pathlib.Path) -> str:
    import hashlib

    return hashlib.sha256(path.read_bytes()).hexdigest()


def module_hashes() -> dict:
    names = [
        "radix_testnet/p2p.py",
        "radix_testnet/node.py",
        "experiments/n7_adversarial.py",
        "tests/test_testnet_peer_scoring.py",
    ]
    return {name: _sha256(ROOT / name) for name in names if (ROOT / name).exists()}


# --------------------------------------------------------------------------- worker: serve
def worker_serve(args) -> dict:
    """A real node with a real listener, controlled over stdin, for RSS measurement."""
    node = Node(
        data_dir=pathlib.Path(args.data_dir),
        persist=False,
        config={"log_level": "error", "auto_open_browser": False, "port": 0},
    )
    if args.disable_budget:
        # The CONTROL: no node-wide inbound budget, to measure what the attack would hold.
        node.inbound_budget = p2p.InboundByteBudget(
            capacity=1 << 40, per_identity=1 << 40
        )
    server = p2p.Server(
        node,
        host="127.0.0.1",
        port=0,
        max_connections=int(args.max_connections),
        # 0 disables a dimension: the worst-case attacker owns many identities AND many
        # prefixes, which is what the aggregate byte budget alone must stop.
        max_per_identity=int(args.max_per_identity),
        max_per_prefix=int(args.max_per_prefix),
    )
    port = server.start()
    print(json.dumps({"ready": True, "port": port, "pid": os.getpid()}), flush=True)
    try:
        for line in sys.stdin:
            command = line.strip()
            if command == "stats":
                print(
                    RESULT_MARKER + json.dumps({"stats": server.stats()}, default=str),
                    flush=True,
                )
            elif command == "stop":
                break
    finally:
        server.stop()
    return {}


class _ServeChild:
    """A node-in-a-child-process with a real listener, for RSS sampling and control."""

    def __init__(
        self,
        *,
        max_connections: int = MAX_PEER_CONNECTIONS,
        max_per_identity: int = 0,
        max_per_prefix: int = 0,
        disable_budget: bool = False,
    ) -> None:
        self.data_dir = _workdir("n7-serve-")
        command = [
            sys.executable,
            str(pathlib.Path(__file__).resolve()),
            "--worker",
            "serve",
            "--data-dir",
            str(self.data_dir),
            "--max-connections",
            str(max_connections),
            "--max-per-identity",
            str(max_per_identity),
            "--max-per-prefix",
            str(max_per_prefix),
        ]
        if disable_budget:
            command.append("--disable-budget")
        self.process = subprocess.Popen(
            command,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            cwd=str(ROOT),
            env=CHILD_ENV,
        )
        line = self.process.stdout.readline()
        if not line:
            error = self.process.stderr.read() if self.process.poll() is not None else ""
            raise RuntimeError(f"serve child did not start: {error[-3000:]}")
        self.info = json.loads(line)
        self.port = int(self.info["port"])
        self.sampler = RssSampler(self.process.pid)
        self.sampler.start()

    def stats(self) -> dict:
        """Ask the child for its live listener/budget counters."""
        assert self.process.stdin is not None
        self.process.stdin.write("stats\n")
        self.process.stdin.flush()
        while True:
            line = self.process.stdout.readline()
            if not line:
                raise RuntimeError("serve child closed while stats were requested")
            if line.startswith(RESULT_MARKER):
                return json.loads(line[len(RESULT_MARKER):])["stats"]

    def sample(self):
        baseline = self.sampler.baseline()
        mark = self.sampler.mark()
        return baseline, mark

    def delta(self, baseline: int, mark: int) -> int:
        return max(0, self.sampler.peak_after(mark) - baseline)

    def close(self) -> None:
        self.sampler.stop()
        assert self.process.stdin is not None
        try:
            self.process.stdin.write("stop\n")
            self.process.stdin.flush()
            self.process.stdin.close()
        except OSError:
            pass
        try:
            self.process.wait(timeout=30)
        except subprocess.TimeoutExpired:
            self.process.kill()
            self.process.wait(timeout=10)


def _connect(port: int):
    """One real client: fresh identity, real hybrid handshake, real session."""
    peer = p2p.Peer(
        host="127.0.0.1",
        port=port,
        timeout=30.0,
        key=p2p.NodeKey.generate(),
        trust=p2p.OPEN,
    )
    connection, session = peer.session()
    connection.settimeout(30.0)
    return connection, session


def _honest_hello(port: int) -> dict:
    return p2p.Peer.parse(f"127.0.0.1:{port}", timeout=10.0).call({"type": "hello"})


# =====================================================================================
# 1. The aggregate inbound memory bound (N-11 §7 item 1), measured by RSS
# =====================================================================================
def measure_inbound_aggregate_attack(
    *,
    connections: int = 64,
    partial_mib: int = 15,
    guarded: bool = True,
    settle: float = 0.4,
    message: str = "64 connections, each declares a 16 MiB frame and sends part of it",
) -> dict:
    """One run of the aggregate inbound attack against a real node in a child process.

    Every client connection declares `p2p.MAX_SESSION_MESSAGE` bytes on its FIRST frame and
    then sends `partial_mib` MiB of it and stalls. The node cannot decrypt anything (the frame
    is incomplete), so the measured RSS is the buffered bytes, which is exactly the memory
    N-11's per-message bound does not cover. The node's own live stats record how many bytes it
    agreed to hold (the budget's charge), while the parent's RSS sampler records what the OS
    says the process actually holds.

    `guarded=False` disables the budget in the child: the control that shows the attack grows
    with the number of connections when the guard is absent.
    """
    declared = p2p.MAX_SESSION_MESSAGE
    partial = int(partial_mib * MIB)
    if partial >= declared:
        raise ValueError("the partial body must be shorter than the declared frame")
    child = _ServeChild(
        max_connections=connections,
        max_per_identity=0,
        max_per_prefix=0,
        disable_budget=not guarded,
    )
    sessions: list = []
    result: dict = {
        "connections_attempted": connections,
        "declared_bytes_per_frame": declared,
        "partial_bytes_sent_per_connection": partial,
        "guarded": guarded,
        "scenario": message,
        "bound_bytes": p2p.NODE_INBOUND_MEMORY_BOUND,
        "inflight_budget_bytes": p2p.NODE_INBOUND_INFLIGHT_BYTES,
    }
    try:
        for _ in range(connections):
            sessions.append(_connect(child.port))
        baseline, mark = child.sample()

        # Every connection announces a maximum-size frame. No payload is sent yet: the node
        # charges the DECLARED length before reading (or refuses it) and then blocks.
        for connection, _session in sessions:
            try:
                connection.sendall(p2p.HEADER.pack(declared))
            except OSError:
                pass
        expected_admitted = (
            connections
            if not guarded
            else max(1, p2p.NODE_INBOUND_INFLIGHT_BYTES // declared)
        )
        deadline = time.monotonic() + 10.0
        while time.monotonic() < deadline:
            readable = [
                connection
                for connection, _session in sessions
                if select.select([connection], [], [], 0)[0]
            ]
            if len(readable) >= connections - expected_admitted:
                break
            time.sleep(0.01)
        readable = {
            id(connection)
            for connection, _session in sessions
            if select.select([connection], [], [], 0)[0]
        }
        admitted = [
            (connection, session)
            for connection, session in sessions
            if id(connection) not in readable
        ]
        refused = [
            (connection, session)
            for connection, session in sessions
            if id(connection) in readable
        ]
        result["admitted"] = len(admitted)
        result["refused_at_budget"] = len(refused)

        # Send the partial body only on the admitted connections; the refused ones are
        # already closed by the node and their bytes are never read.
        chunk = b"\x00" * (256 * 1024)
        sent = 0
        for connection, _session in admitted:
            remaining = partial
            while remaining > 0:
                piece = chunk[: min(remaining, len(chunk))]
                try:
                    connection.sendall(piece)
                except OSError:
                    break
                remaining -= len(piece)
                sent += len(piece)
        result["partial_bytes_sent_total"] = sent
        # Let the node read everything and the sampler catch the peak, then read the peak.
        time.sleep(settle)
        peak_sampler = child.delta(baseline, mark)
        server_stats = child.stats()
        result["child_rss_peak_delta_bytes"] = peak_sampler
        result["child_rss_peak_delta_mib"] = round(peak_sampler / MIB, 2)
        result["inbound_bytes"] = server_stats.get("inbound_bytes")
        result["listener_counters"] = server_stats.get("counters")
        result["within_bound"] = peak_sampler <= p2p.NODE_INBOUND_MEMORY_BOUND
        # The charge the node reports should be bounded by the budget and cover what was sent.
        inbound = server_stats.get("inbound_bytes") or {}
        result["charged_inflight_bytes"] = inbound.get("used_bytes")
        result["charged_peak_bytes"] = inbound.get("peak_bytes")
        result["budget_refusals"] = inbound.get("refused")
    finally:
        for connection, _session in sessions:
            try:
                connection.close()
            except OSError:
                pass
        time.sleep(0.2)
        try:
            result["recovered_after_attack"] = _honest_hello(child.port)["type"] == "hello"
            # The honest hello makes its OWN inbound reservation and releases it after replying; poll
            # for quiescence instead of reading the counter in the same millisecond. Bounded, and the
            # settle time is recorded so a genuine leak is visible rather than hidden by the wait.
            settle_deadline = time.monotonic() + 5.0
            after = child.stats().get("inbound_bytes") or {}
            while (
                after.get("used_bytes")
                and time.monotonic() < settle_deadline
            ):
                time.sleep(0.02)
                after = child.stats().get("inbound_bytes") or {}
            result["charged_bytes_after_close"] = after.get("used_bytes")
            result["charged_settle_seconds"] = round(
                max(0.0, 5.0 - (settle_deadline - time.monotonic())), 3
            )
        except (p2p.PeerError, OSError) as error:
            result["recovered_after_attack"] = False
            result["recovery_error"] = str(error)[:160]
        child.close()
    return result


# =====================================================================================
# 2. Connection limits: one key / one prefix cannot take every slot
# =====================================================================================
def measure_connection_limits(*, attempts: int = 64) -> dict:
    """Open `attempts` concurrent connections with distinct identities from one prefix.

    With the shipped caps the node accepts `INBOUND_MAX_PER_PREFIX` of them and closes the
    rest BEFORE the handshake (the loopback test network is one /16). With the per-prefix cap
    disabled (the control), every connection is accepted -- which is the flood the cap stops.
    The per-identity cap is covered separately by the test file (it needs sessions held open).
    """
    out: dict = {
        "attempts": attempts,
        "per_identity_cap": p2p.INBOUND_MAX_PER_IDENTITY,
        "per_prefix_cap": p2p.INBOUND_MAX_PER_PREFIX,
        "total_cap": MAX_PEER_CONNECTIONS,
        "results": {},
    }
    for label, per_prefix in (("shipped_caps", p2p.INBOUND_MAX_PER_PREFIX), ("no_prefix_cap", 0)):
        child = _ServeChild(
            max_connections=MAX_PEER_CONNECTIONS,
            max_per_identity=0,
            max_per_prefix=per_prefix,
        )
        accepted = 0
        failures = 0
        held: list = []
        try:
            for _ in range(attempts):
                try:
                    connection, session = _connect(child.port)
                except (p2p.PeerError, OSError):
                    failures += 1
                    continue
                accepted += 1
                held.append((connection, session))
            # Let the listener finish counting the last handshakes before reading its counters.
            time.sleep(0.2)
            stats = child.stats()
            out["results"][label] = {
                "accepted_handshakes": accepted,
                "refused_or_closed": failures,
                "listener_counters": stats.get("counters"),
                "maximum_connections": MAX_PEER_CONNECTIONS,
                "expected_accept": (
                    attempts if per_prefix == 0
                    else min(attempts, p2p.INBOUND_MAX_PER_PREFIX)
                ),
            }
            # With every available slot held, a NEW connection is refused -- that is the
            # bound, and on loopback the honest peer is in the same /16, which is the stated
            # trade-off of the prefix rule.
            try:
                reply = _honest_hello(child.port)
                out["results"][label]["honest_hello_when_full"] = reply["type"]
            except (p2p.PeerError, OSError) as error:
                out["results"][label]["honest_hello_when_full"] = (
                    f"refused: {str(error)[:80]}"
                )
            for connection, _session in held:
                try:
                    connection.close()
                except OSError:
                    pass
            held = []
            # After the flood releases its slots, the listener serves again: the bound is a
            # slot budget, not a node that stopped working.
            recovered = False
            deadline = time.monotonic() + 10.0
            while time.monotonic() < deadline:
                try:
                    if _honest_hello(child.port)["type"] == "hello":
                        recovered = True
                        break
                except (p2p.PeerError, OSError):
                    pass
                time.sleep(0.05)
            after = child.stats()
            release_deadline = time.monotonic() + 5.0
            while (
                after.get("active_identity_connections")
                and time.monotonic() < release_deadline
            ):
                time.sleep(0.05)
                after = child.stats()
            out["results"][label]["honest_hello_after_release"] = recovered
            out["results"][label]["active_connections_after_release"] = {
                "identities": after.get("active_identities"),
                "identity_connections": after.get("active_identity_connections"),
                "prefixes": after.get("active_prefixes"),
            }
        finally:
            for connection, _session in held:
                try:
                    connection.close()
                except OSError:
                    pass
            child.close()
    return out


# =====================================================================================
# 3. The ban lifecycle: a real misbehaving peer is banned, remembered, and refuses
# =====================================================================================
def measure_ban_lifecycle(data_dir: pathlib.Path | None = None) -> dict:
    """Drive a real listener with a real peer: ban, refusal, honest control, restart."""
    data_dir = data_dir or _workdir("n7-ban-")
    node = Node(
        data_dir=data_dir,
        persist=True,
        peers=[],
        config={"log_level": "error", "auto_open_browser": False, "port": 0},
    )
    server = p2p.Server(
        node,
        host="127.0.0.1",
        port=0,
        max_connections=MAX_PEER_CONNECTIONS,
        max_per_identity=p2p.INBOUND_MAX_PER_IDENTITY,
        max_per_prefix=p2p.INBOUND_MAX_PER_PREFIX,
    )
    address = f"127.0.0.1:{server.start()}"
    out: dict = {
        "threshold": p2p.PEER_SCORE_BAN_THRESHOLD,
        "weights": dict(p2p.PEER_SCORE_WEIGHTS),
        "decay_per_second": p2p.PEER_SCORE_DECAY_PER_SECOND,
        "ban_seconds": p2p.PEER_BAN_SECONDS,
        "single_frame": {},
        "ban": {},
        "honest_control": {},
        "restart": {},
    }
    try:
        # A single malformed frame must NOT ban: the "broken peer, not hostile peer" case.
        one = p2p.NodeKey.generate()
        connection, session = p2p.Peer.parse(address, key=one).session()
        with connection:
            reply = session.request({"type": "nonsense"})
        out["single_frame"] = {
            "reply": reply,
            "score": round(node.peer_scoring.score(one.public), 1),
            "banned": node.ban_store.is_banned(one.public) is not None,
            "events_to_ban": None,
        }

        # Now keep sending malformed messages from one identity until it is banned.
        victim = p2p.NodeKey.generate()
        events = 0
        refusal = None
        connection, session = p2p.Peer.parse(address, key=victim).session()
        with connection:
            for _ in range(64):
                events += 1
                try:
                    session.request({"type": "nonsense"})
                except p2p.PeerError as error:
                    refusal = str(error)[:240]
                    break
        out["single_frame"]["events_to_ban"] = None
        out["ban"] = {
            "events_sent": events,
            "refusal": refusal,
            "score_after_ban": round(node.peer_scoring.score(victim.public), 1),
            "banned": node.ban_store.is_banned(victim.public) is not None,
            "ban_record": node.ban_store.is_banned(victim.public),
            "bans_file_written": (data_dir / p2p.BAN_STORE_FILE).exists(),
        }
        # The ban is real on the wire: the next HANDSHAKE is refused.
        try:
            p2p.Peer.parse(address, key=victim, timeout=10.0).call({"type": "hello"})
            out["ban"]["next_handshake"] = "ACCEPTED (defect: the ban is not enforced)"
        except p2p.PeerError as error:
            out["ban"]["next_handshake"] = f"refused: {str(error)[:200]}"

        # An honest peer is unaffected.
        honest = p2p.NodeKey.generate()
        out["honest_control"] = {
            "hello": p2p.Peer.parse(address, key=honest, timeout=10.0).call(
                {"type": "hello"}
            )["type"],
            "banned": node.ban_store.is_banned(honest.public) is not None,
        }
        status = node.status()["p2p"]
        out["status"] = {
            "scoring": status["scoring"],
            "bans": status["bans"],
            "limits": status["limits"],
        }
    finally:
        server.stop()

    # Restart: a new Node on the same data directory loads the persisted ban.
    restarted = Node(
        data_dir=data_dir,
        persist=True,
        peers=[],
        config={"log_level": "error", "auto_open_browser": False, "port": 0},
    )
    out["restart"] = {
        "banned_after_restart": restarted.ban_store.is_banned(victim.public) is not None,
        "active_bans": restarted.ban_store.report()["active"],
        "duration_seconds": p2p.PEER_BAN_SECONDS,
    }
    return out


# =====================================================================================
# 4. Score decay: one glitch is forgotten, repeated misbehaviour accumulates
# =====================================================================================
def measure_score_decay() -> dict:
    """The threshold/decay arithmetic, on the shipped class, with injected clocks."""
    scoring = p2p.PeerScoring(p2p.BanStore(None, persist=False))
    identity = p2p.NodeKey.generate().public
    one_frame = scoring.record(identity, "frame", detail="single glitch", now=1000.0)
    score_immediately = scoring.score(identity, now=1000.0)
    score_after_200s = scoring.score(identity, now=1200.0)
    banned_single = one_frame is not None
    # Repeated misbehaviour inside the window accumulates to a ban.
    repeated = None
    for index in range(1, 6):
        repeated = scoring.record(identity, "frame", detail="repeat", now=1000.0 + index)
    return {
        "single_frame_points": p2p.PEER_SCORE_WEIGHTS["frame"],
        "single_frame_score_immediately": score_immediately,
        "single_frame_score_after_200s": round(score_after_200s, 3),
        "single_frame_banned": banned_single,
        "five_frames_banned": repeated is not None,
        "threshold": p2p.PEER_SCORE_BAN_THRESHOLD,
        "decay_per_second": p2p.PEER_SCORE_DECAY_PER_SECOND,
    }


# =====================================================================================
# entry point
# =====================================================================================
def run_profile(*, guarded_only: bool = False, out_dir: pathlib.Path | None = None) -> dict:
    started = time.time()
    results: dict = {
        "item": "N-7",
        "title": "peer scoring, bans, connection limits and the aggregate inbound bound",
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "machine": machine_report(),
        "modules": module_hashes(),
        "bounds": {
            "per_message_memory_bound": p2p.MAX_MESSAGE_MEMORY_BOUND,
            "aggregate_inflight_bytes": p2p.NODE_INBOUND_INFLIGHT_BYTES,
            "aggregate_inflight_bytes_per_identity": p2p.PEER_INBOUND_INFLIGHT_BYTES,
            "aggregate_memory_bound": p2p.NODE_INBOUND_MEMORY_BOUND,
            "max_inbound_connections": MAX_PEER_CONNECTIONS,
            "max_inbound_per_identity": p2p.INBOUND_MAX_PER_IDENTITY,
            "max_inbound_per_prefix": p2p.INBOUND_MAX_PER_PREFIX,
            "ban_threshold": p2p.PEER_SCORE_BAN_THRESHOLD,
            "ban_decay_per_second": p2p.PEER_SCORE_DECAY_PER_SECOND,
            "ban_weights": dict(p2p.PEER_SCORE_WEIGHTS),
            "ban_seconds": p2p.PEER_BAN_SECONDS,
            "ban_store_capacity": p2p.BAN_STORE_CAPACITY,
            "protocol_version": p2p.PROTOCOL_VERSION,
        },
    }
    print("[n7] aggregate inbound attack (guarded) ...", flush=True)
    results["aggregate_inbound"] = {
        "guarded": measure_inbound_aggregate_attack(guarded=True),
    }
    if not guarded_only:
        print("[n7] aggregate inbound attack (control: budget disabled) ...", flush=True)
        results["aggregate_inbound"]["control_no_budget"] = (
            measure_inbound_aggregate_attack(guarded=False, partial_mib=4)
        )
        results["aggregate_inbound"]["unbounded_theoretical_bytes"] = (
            64 * p2p.MAX_SESSION_MESSAGE
        )
    print("[n7] connection limits ...", flush=True)
    results["connection_limits"] = measure_connection_limits()
    print("[n7] ban lifecycle ...", flush=True)
    results["ban_lifecycle"] = measure_ban_lifecycle()
    results["score_decay"] = measure_score_decay()
    results["duration_seconds"] = round(time.time() - started, 1)
    target = (out_dir or RESULTS_DIR) / RESULT_FILE
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(results, indent=1, sort_keys=True), encoding="utf-8")
    results["result_file"] = str(target.relative_to(ROOT))
    return results


def _parse_args(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--worker", choices=["serve"], default=None)
    parser.add_argument("--data-dir", default=None)
    parser.add_argument("--max-connections", default=str(MAX_PEER_CONNECTIONS))
    parser.add_argument("--max-per-identity", default="0")
    parser.add_argument("--max-per-prefix", default="0")
    parser.add_argument("--disable-budget", action="store_true")
    parser.add_argument("--guarded-only", action="store_true",
                        help="skip the budget-disabled control (the 256 MiB run)")
    parser.add_argument("--out", default=None)
    parser.add_argument("--json", action="store_true", help="print the full JSON result")
    return parser.parse_args(argv)


def main(argv=None) -> int:
    args = _parse_args(argv)
    if args.worker == "serve":
        worker_serve(args)
        return 0
    results = run_profile(
        guarded_only=args.guarded_only,
        out_dir=pathlib.Path(args.out) if args.out else None,
    )
    if args.json:
        print(json.dumps(results, indent=1, sort_keys=True))
    else:
        guarded = results["aggregate_inbound"]["guarded"]
        print(
            f"[n7] guarded aggregate: {guarded['admitted']} admitted, "
            f"{guarded['refused_at_budget']} refused at the budget, "
            f"RSS peak {guarded['child_rss_peak_delta_mib']} MiB "
            f"(bound {p2p.NODE_INBOUND_MEMORY_BOUND / MIB:.0f} MiB)"
        )
        control = results["aggregate_inbound"].get("control_no_budget")
        if control:
            print(
                f"[n7] control (no budget): {control['admitted']} admitted, "
                f"RSS peak {control['child_rss_peak_delta_mib']} MiB"
            )
        print(f"[n7] result: {results['result_file']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
