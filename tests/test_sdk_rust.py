"""PLAN A-4: the Rust client against a **real node**, not a mock.

A node is started in-process with `tests/rpc_support.py` (real HTTP server, real
chain, real wallet), funded with `tests/support.py::fund_node`, and given a bearer
token. The Rust crate is then built and its tests are run:

* `cargo test` - the offline unit tests, proving the crate builds;
* `cargo test --test live -- --ignored --nocapture` - the live suite against the
  node, including a real signed spend, pagination, auth errors and the deposit
  flow;
* `cargo run --example quickstart` - the documented first session.

If `cargo` is not available the tests are **skipped with the reason**, never
silently passed. The crate needs a first `cargo fetch` (it has normal crates.io
dependencies), so a machine without network access fails this test loudly rather
than reporting success.
"""

from __future__ import annotations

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
SDK = REPO / "sdk" / "rust"


def find_cargo() -> str | None:
    """`cargo` on PATH, or the standard rustup location on Windows/POSIX."""
    found = shutil.which("cargo")
    if found:
        return found
    candidates = [
        pathlib.Path.home() / ".cargo" / "bin" / "cargo",
        pathlib.Path.home() / ".cargo" / "bin" / "cargo.exe",
    ]
    for candidate in candidates:
        if candidate.exists():
            return str(candidate)
    return None


def cargo_environment(cargo: str) -> dict[str, str]:
    environment = dict(os.environ)
    cargo_dir = str(pathlib.Path(cargo).parent)
    environment["PATH"] = cargo_dir + os.pathsep + environment.get("PATH", "")
    return environment


@pytest.fixture(scope="module")
def cargo():
    binary = find_cargo()
    if binary is None:
        pytest.skip(
            "cargo is not installed (looked on PATH and in ~/.cargo/bin), so the Rust "
            "client cannot be built or tested; install Rust 1.99.1 with rustup and re-run "
            "tests/test_sdk_rust.py. This is a skip, not a pass."
        )
    return binary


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
    data_dir = tmp_path_factory.mktemp("sdk-rust-live")
    rpc_support.configure_token(data_dir)
    node = rpc_support.node_in(data_dir)
    support.fund_node(node)
    with rpc_support.served(node) as (server, node):
        # Two empty blocks so the live pagination test covers more than one page.
        for _ in range(2):
            node.chain.mine(
                timestamp=node.chain.tip.timestamp + C.TARGET_INTERVAL,
                allow_empty=True,
            )
        try:
            yield {
                "url": rpc_support.base_url(server),
                "token_file": data_dir / rpc_support.TOKEN_FILE,
                "node": node,
            }
        finally:
            prover.BACKEND = previous_backend


def run_cargo(cargo: str, arguments: list[str], environment: dict[str, str], timeout: int = 600):
    return subprocess.run(
        [cargo, *arguments],
        cwd=str(SDK),
        env=environment,
        capture_output=True,
        text=True,
        timeout=timeout,
    )


def test_the_rust_crate_builds_and_its_unit_tests_pass(cargo):
    environment = cargo_environment(cargo)
    result = run_cargo(cargo, ["test", "--quiet"], environment)
    output = result.stdout + result.stderr
    assert result.returncode == 0, output[-6000:]
    # address-verification unit tests: they run without a node.
    assert "test result: ok" in result.stdout, output[-4000:]
    assert "0 failed" in result.stdout


def test_the_rust_live_suite_passes_against_the_real_node(cargo, live):
    environment = cargo_environment(cargo)
    environment["RADIX_RPC_SDK_URL"] = live["url"]
    environment["RADIX_RPC_SDK_TOKEN_FILE"] = str(live["token_file"])
    result = run_cargo(
        cargo,
        [
            "test",
            "--test",
            "live",
            "--",
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ],
        environment,
    )
    output = result.stdout + result.stderr
    assert result.returncode == 0, output[-8000:]
    assert "test result: ok" in output, output[-4000:]
    assert "0 failed" in output, output[-4000:]
    # The live suite has eight tests; all must have run, not been ignored.
    assert "8 passed" in output, output[-4000:]
    assert "0 ignored" in output, output[-4000:]


def test_the_documented_rust_quickstart_runs(cargo, live):
    environment = cargo_environment(cargo)
    result = run_cargo(
        cargo,
        [
            "run",
            "--quiet",
            "--example",
            "quickstart",
            "--",
            live["url"],
            str(live["token_file"]),
        ],
        environment,
    )
    output = result.stdout + result.stderr
    assert result.returncode == 0, output[-6000:]
    assert "receive address verified locally" in result.stdout, output[-4000:]
    assert "confirmed in block" in result.stdout, output[-4000:]
    assert "deposit seen on account 1" in result.stdout, output[-4000:]
    assert "the node signed the transaction" in result.stdout, output[-4000:]


def test_the_crate_has_no_plugin_build_or_unsafe_code():
    """A client crate should be auditable by reading it; keep it that way."""
    library = (SDK / "src" / "lib.rs").read_text(encoding="utf-8")
    assert "#![forbid(unsafe_code)]" in library
    manifest = (SDK / "Cargo.toml").read_text(encoding="utf-8")
    for dependency in ("ureq", "serde", "serde_json", "sha2", "base64"):
        assert dependency in manifest, f"the Rust SDK should depend on {dependency}"
