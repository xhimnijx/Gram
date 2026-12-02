"""PLAN A-4: the JS/TS SDK against a **real node**, not a mock.

A node is started in-process with `tests/rpc_support.py` (real HTTP server, real
chain, real wallet), funded with `tests/support.py::fund_node`, and given a bearer
token. The JS SDK's own live suite (`sdk/js/test/live.test.mjs`, run with Node's
built-in test runner) is then executed against it, and the documented example
(`sdk/js/examples/quickstart.mjs`) is run as a separate first-session check.

If `node` is not on PATH the tests are **skipped with the reason**, never silently
passed: a missing toolchain must not look like a green SDK.
"""

from __future__ import annotations

import json
import os
import pathlib
import shutil
import subprocess

import pytest

import rpc_support
import support
from radix_testnet import chain as C
from radix_testnet import prover, rust_backend

REPO = pathlib.Path(__file__).resolve().parent.parent
SDK = REPO / "sdk" / "js"


def find_node() -> str | None:
    return shutil.which("node")


@pytest.fixture(scope="module")
def node_binary():
    node = find_node()
    if node is None:
        pytest.skip(
            "node is not on PATH, so the JS SDK's live suite cannot run; install "
            "Node 18+ (the SDK needs global fetch) and re-run tests/test_sdk_js.py. "
            "This is a skip, not a pass."
        )
    return node


@pytest.fixture(scope="module")
def live(tmp_path_factory):
    if not rust_backend.available():
        pytest.skip(
            "the Rust prover is not built, so a real spend would take 1-2 minutes; "
            "build it with: cd proof_rust && cargo build --release --bin prove_request "
            "--bin verify_request"
        )
    previous_backend = prover.BACKEND
    prover.BACKEND = prover.ProverBackend.RUST
    data_dir = tmp_path_factory.mktemp("sdk-js-live")
    rpc_support.configure_token(data_dir)
    node = rpc_support.node_in(data_dir)
    support.fund_node(node)
    with rpc_support.served(node) as (server, node):
        # Two empty blocks so the JS suite's pagination test has multiple pages.
        for _ in range(2):
            node.chain.mine(
                timestamp=node.chain.tip.timestamp + C.TARGET_INTERVAL,
                allow_empty=True,
            )
        try:
            yield {
                "url": rpc_support.base_url(server),
                "token_file": data_dir / rpc_support.TOKEN_FILE,
            }
        finally:
            prover.BACKEND = previous_backend


def test_the_js_sdk_live_suite_passes(live, node_binary):
    environment = dict(os.environ)
    environment["RADIX_RPC_SDK_URL"] = live["url"]
    environment["RADIX_RPC_SDK_TOKEN"] = (
        (live["token_file"]).read_text(encoding="utf-8").splitlines()[0].strip()
    )
    result = subprocess.run(
        [
            node_binary,
            "--test",
            str(SDK / "test" / "live.test.mjs"),
            str(SDK / "test" / "address.test.mjs"),
        ],
        cwd=str(REPO),
        env=environment,
        capture_output=True,
        text=True,
        timeout=300,
    )
    output = result.stdout + result.stderr
    assert result.returncode == 0, output[-6000:]
    assert "skipped 0" in output, (
        "the live suite must run, not skip, when the node environment is supplied: "
        + output[-2000:]
    )
    assert "fail 0" in output, output[-4000:]
    # The live suite's subtests and the offline address tests must all have run.
    assert "skipped 0" in output
    assert "pass " in output and "pass 0" not in output, output[-4000:]


def test_the_documented_js_quickstart_runs(live, node_binary):
    result = subprocess.run(
        [
            node_binary,
            str(SDK / "examples" / "quickstart.mjs"),
            live["url"],
            str(live["token_file"]),
            "--auto-mine",
        ],
        cwd=str(REPO),
        capture_output=True,
        text=True,
        timeout=300,
    )
    output = result.stdout + result.stderr
    assert result.returncode == 0, output[-6000:]
    assert "receive address verified locally" in result.stdout
    assert "confirmed in block" in result.stdout
    assert "deposit seen on account 1" in result.stdout
    assert "the node signed the transaction" in result.stdout


def test_the_js_sdk_ships_typescript_declarations_and_a_build_free_package():
    """The JS SDK is also the TS SDK: no build step, but types must be there."""
    package = json.loads((SDK / "package.json").read_text(encoding="utf-8"))
    assert package["type"] == "module"
    assert ">=18" in package["engines"]["node"]
    assert package["types"] == "./src/index.d.ts"
    assert package["exports"]["."]["types"] == "./src/index.d.ts"
    assert package["dependencies"] == {}, "the SDK must stay dependency-free"
    declarations = (SDK / "src" / "index.d.ts").read_text(encoding="utf-8")
    for exported in (
        "export class RadixClient",
        "export function verifyAddress",
        "export function sendAndConfirm",
        "export function waitForDeposit",
        "export interface Status",
        "export interface HistoryEntry",
    ):
        assert exported in declarations, f"index.d.ts does not declare {exported!r}"
    # The declaration is checked with `tsc --strict --noEmit` against a consumer in
    # the development log; this test keeps the shipped types file from vanishing or
    # being emptied, which is the drift a package can actually suffer.
    assert len(declarations) > 3000


def test_the_js_sdk_is_dependency_free_and_skips_loudly_without_a_node(node_binary):
    """Offline check: no dependencies, and the suite skips with a reason when unset."""
    package = (SDK / "package.json").read_text(encoding="utf-8")
    assert '"dependencies": {}' in package, "the JS SDK must stay dependency-free"
    environment = dict(os.environ)
    environment.pop("RADIX_RPC_SDK_URL", None)
    environment.pop("RADIX_RPC_SDK_TOKEN", None)
    result = subprocess.run(
        [node_binary, "--test", str(SDK / "test" / "live.test.mjs")],
        cwd=str(REPO),
        env=environment,
        capture_output=True,
        text=True,
        timeout=120,
    )
    output = result.stdout + result.stderr
    assert result.returncode == 0, output[-4000:]
    assert "skipped 1" in output, output[-2000:]
    assert "RADIX_RPC_SDK_URL" in output, "the skip reason must name the driver variable"
