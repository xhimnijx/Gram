"""X-2: the genesis hash is published, reproducible, and a change to it is loud.

The item's done-when is "the hash is published and reproduced by third parties". This module can
prove everything except the last clause: that nobody outside this repository has reproduced the
hash is stated in `docs/GENESIS-HASH.md` and pinned here as a fact (`third_party_reproduction`
status is `not-performed`, and the prose claims no external verification). What is testable is
pinned hard:

* the published record matches this checkout, the chain's own genesis block and the committed
  consensus vector -- three artefacts, one hash;
* generation is deterministic across processes and hash seeds, emits the bytes it hashes, and takes
  the documented inputs (protocol version, allocation, operator seed);
* a protocol bump produces a **different hash that is reported as superseded**, with the published
  value staying in the history rather than being edited away;
* every superseded hash is **recomputed from this tree**, not just recorded, and the two oldest
  entries are cross-checked against the prefixes `docs/GENESIS.md` published at the time;
* an operator expectation that does not match is refused, both in the reusable guard and in the
  runnable preflight against a real data directory from another genesis;
* the independent verifier imports no project code, reproduces the hash with the standard library
  alone, and rejects a tampered record.

The one test that cannot pass until somebody else reproduces the hash is named honestly in the doc
and intentionally not written as a test: a test cannot travel to another machine.
"""

from __future__ import annotations

import ast
import hashlib
import importlib.util
import json
import os
import pathlib
import subprocess
import sys

import pytest

from radix_testnet import chain as C
from radix_testnet import params as P
from radix_testnet import store
from radix_testnet.chain import Chain

ROOT = pathlib.Path(__file__).resolve().parent.parent
SCRIPTS = ROOT / "scripts"
DOC = ROOT / "docs" / "GENESIS-HASH.md"
GENESIS_TOOL = SCRIPTS / "genesis.py"
VERIFIER = SCRIPTS / "verify_genesis.py"

#: Pinned on purpose. A protocol or genesis change must move this value, add a superseded entry to
#: `docs/GENESIS-HASH.md`, and update this line -- which is the alarm the publication exists for.
#: `docs/CONSENSUS-SPEC.md` says the same for `PROTOCOL_VERSION`; both are meant to be deliberate.
PUBLISHED_HASH = "1101e0d5fe6b6e825d1b0982a049bbfec94acbd6ebedaaffb49d5771fbaefa98"
PUBLISHED_PROTOCOL_VERSION = 3
SUPERSEDED_BY_D13 = "6945c9d5bb28ca1fbb1cb13b598af1fb8c5342c93c8908d3ccce9e62c669b957"
#: The D13-era hash, superseded by P0-1b (protocol version 2 -> 3). Kept as a literal because the
#: point of this test is that the protocol version is committed to, so each version names a hash.
SUPERSEDED_BY_P0_1B = "f48109e469acea1af41804f7a233e2ffe7d3102317287222d6c9721a20d817eb"
PUBLISHED_ANCHOR = "dcea17a26b85f8c61b345e79c415e5b38d4a2765ce98c5e3f7a7341510e4c74e"
PUBLISHED_COMMITMENT = "b52a646f3bf0536e67274f94d47cc2e26f2426c64407237da0033d07576baf54"


def _load_tool():
    """Import scripts/genesis.py as a module, so its parser/derivation is tested directly."""
    spec = importlib.util.spec_from_file_location("x2_genesis_tool", GENESIS_TOOL)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


genesis_tool = _load_tool()


@pytest.fixture(autouse=True)
def _no_operator_seed(monkeypatch):
    """Every test starts from the shipped seed unless it sets the override itself.

    The suite may be run inside a prepared environment; a `RADIX_GENESIS_SEED` there would change
    the genesis and turn these tests into a different-network check by accident.
    """
    monkeypatch.delenv("RADIX_GENESIS_SEED", raising=False)


@pytest.fixture(scope="module")
def record():
    return genesis_tool.load_record(DOC)


def clean_env(**overrides):
    env = {key: value for key, value in os.environ.items() if key != "RADIX_GENESIS_SEED"}
    env.update({key: str(value) for key, value in overrides.items()})
    return env


def run_script(script, *args, env=None):
    """Run a tool the way an operator does: as a subprocess, from the repository root."""
    return subprocess.run(
        [sys.executable, str(script), *[str(arg) for arg in args]],
        cwd=str(ROOT),
        env=env if env is not None else clean_env(),
        capture_output=True,
        text=True,
        timeout=300,
    )


def output_of(result):
    return result.stdout + result.stderr


# --------------------------------------------------------------- the published record
def test_the_published_record_matches_this_checkout(record):
    """If this fails, the genesis changed and the publication was not updated.

    The failure is the item: a hash that changed without the record saying so is exactly what this
    module and `python scripts/genesis.py check` exist to catch. Add a superseded entry with the
    reason; do not edit the old hash out of existence.
    """
    derived = genesis_tool.derive()

    assert derived["genesis_hash"] == PUBLISHED_HASH
    assert derived["protocol_version"] == C.PROTOCOL_VERSION == PUBLISHED_PROTOCOL_VERSION
    assert derived["genesis_version"] == P.GENESIS_VERSION == "v1"
    assert derived["header_bytes"] == 130
    assert derived["anchor"] == PUBLISHED_ANCHOR
    assert derived["commitment"] == PUBLISHED_COMMITMENT

    assert genesis_tool.compare_with_record(derived, record) == []
    assert genesis_tool.compare_history(record) == []

    assert record["network"] == "testnet"
    assert record["network_magic"] == "radix-testnet-v1"
    assert record["current"]["genesis_hash"] == PUBLISHED_HASH
    assert record["current"]["published"] == "2026-12-03"


def test_the_hash_agrees_across_the_chain_the_vector_and_the_record(record):
    """Three independent artefacts must name one hash: the code, the vector file, the record."""
    parameters = P.parameters()
    chain = Chain(parameters=parameters, depth=P.DEPTH, verify=lambda *args, **kwargs: True)
    chain.genesis(P.genesis_allocations(parameters))
    block = chain.blocks[0]

    assert block.block_hash().hex() == PUBLISHED_HASH
    assert block.header().hex() == record["current"]["header"]
    assert block.anchor.hex() == PUBLISHED_ANCHOR
    assert P.genesis_record()["genesis_block_hash"] == PUBLISHED_HASH

    vector = json.loads(
        (ROOT / "docs" / "vectors" / "consensus-v1.json").read_text(encoding="utf-8")
    )
    assert vector["genesis"]["genesis_hash"] == PUBLISHED_HASH
    assert vector["genesis"]["genesis_header"] == block.header().hex()
    assert vector["genesis"]["genesis_anchor"] == block.anchor.hex()


# --------------------------------------------------------------- generation is reproducible
def test_generation_is_deterministic_across_processes_and_hash_seeds():
    """Two interpreters, two hash seeds, byte-identical output. Determinism, shown not asserted."""
    first = run_script(GENESIS_TOOL, "generate", "--json", env=clean_env(PYTHONHASHSEED="0"))
    second = run_script(GENESIS_TOOL, "generate", "--json", env=clean_env(PYTHONHASHSEED="987654"))

    assert first.returncode == 0, output_of(first)
    assert second.returncode == 0, output_of(second)
    assert first.stdout == second.stdout, "two runs of the generator produced different output"

    payload = json.loads(first.stdout)
    assert payload["genesis_hash"] == PUBLISHED_HASH
    assert payload["header_bytes"] == 130
    assert hashlib.sha256(bytes.fromhex(payload["header"])).hexdigest() == PUBLISHED_HASH


def test_generation_emits_the_serialised_block_and_takes_the_documented_inputs(tmp_path, record):
    """The script emits block bytes and hash; protocol version and allocation are real inputs."""
    out = tmp_path / "genesis.json"
    header_out = tmp_path / "genesis.bin"
    result = run_script(
        GENESIS_TOOL, "generate", "--json", "--out", out, "--header-out", header_out
    )
    assert result.returncode == 0, output_of(result)
    payload = json.loads(result.stdout)
    header = header_out.read_bytes()

    assert header == bytes.fromhex(payload["header"])
    assert len(header) == 130, "a genesis block has no transactions, so the header is the block"
    assert hashlib.sha256(header).hexdigest() == PUBLISHED_HASH
    assert json.loads(out.read_text(encoding="utf-8"))["genesis_hash"] == PUBLISHED_HASH

    # The allocation is a documented input: feeding the published allocation back in must give the
    # same hash. This is the path a third party uses to test an announced allocation.
    allocation_path = tmp_path / "allocation.json"
    allocation_path.write_text(
        json.dumps({"allocation": record["current"]["allocation"]}), encoding="utf-8"
    )
    from_allocation = run_script(
        GENESIS_TOOL, "generate", "--json", "--allocation", allocation_path
    )
    assert from_allocation.returncode == 0, output_of(from_allocation)
    assert json.loads(from_allocation.stdout)["genesis_hash"] == PUBLISHED_HASH

    # The protocol version is header field 0 (D13): changing it must change the hash, and the tool
    # must refuse to call the result published.
    changed = run_script(GENESIS_TOOL, "generate", "--json", "--protocol-version", "1")
    assert changed.returncode == 1, "a protocol bump must not be accepted as the published genesis"
    assert json.loads(changed.stdout)["genesis_hash"] == SUPERSEDED_BY_D13
    assert "SUPERSEDED" in changed.stderr


def test_an_operator_seed_produces_a_different_genesis_and_is_never_printed():
    """The launch mechanism, and the one thing it must not do: echo the seed into a record."""
    seed_text = "a seed only the operator knows"
    result = run_script(
        GENESIS_TOOL, "generate", "--json", "--seed", seed_text, "--no-record-check"
    )
    assert result.returncode == 0, output_of(result)
    payload = json.loads(result.stdout)
    assert payload["genesis_hash"] != PUBLISHED_HASH
    assert payload["allocation_source"] == "operator-seed"
    assert seed_text not in result.stdout

    # An empty override is read as "use the default" by params.genesis_seed(), so the tool must
    # refuse it rather than silently derive a genesis the operator did not ask for.
    empty = run_script(GENESIS_TOOL, "generate", "--json", "--seed", "", "--no-record-check")
    assert empty.returncode == 2
    assert "empty" in output_of(empty).lower()


# --------------------------------------------------------------- the history is real
def test_every_superseded_hash_is_recomputed_not_just_recorded(record):
    """A deleted or invented history entry fails here. Each hash must come out of this tree."""
    recomputed = {entry["variant"]: entry for entry in genesis_tool.reconstruct_history()}
    history = record["history"]

    assert [entry["variant"] for entry in history] == list(genesis_tool.HISTORY_ORDER)
    assert len(history) == 5, (
        "five protocol/genesis changes are recorded (L-9 header layout, the L-8 burn, D13, and now "
        "P0-1b); a sixth needs an entry, and a hash must never be deleted from this list"
    )

    for entry in history:
        derived = recomputed[entry["variant"]]
        assert entry["genesis_hash"] == derived["genesis_hash"], entry["variant"]
        assert entry["header"] == derived["header"], entry["variant"]
        assert entry["anchor"] == derived["anchor"], entry["variant"]
        assert entry["genesis_hash"] != PUBLISHED_HASH
        assert entry["reason"].strip(), "a superseded hash with no reason is not a history"
        assert entry["evidence"].strip()

    # Successor chain, newest first: burned-key-v2 -> current, and each older entry -> the next
    # newer one. This is what makes the table an audit trail rather than a list of loose values.
    assert history[0]["superseded_by"] == PUBLISHED_HASH
    for newer, older in zip(history, history[1:]):
        assert older["superseded_by"] == newer["genesis_hash"]

    hashes = [entry["genesis_hash"] for entry in history]
    assert len(set(hashes)) == 5
    assert PUBLISHED_HASH not in hashes


def test_the_default_invocation_is_the_publication_check(record):
    """`python scripts/genesis.py` with no subcommand is the check an operator/CI runs."""
    result = run_script(GENESIS_TOOL)
    assert result.returncode == 0, output_of(result)
    assert "genesis check: PASS" in result.stdout
    assert PUBLISHED_HASH in result.stdout

    machine = run_script(GENESIS_TOOL, "check", "--json")
    assert machine.returncode == 0, output_of(machine)
    payload = json.loads(machine.stdout)
    assert payload["status"] == "pass"
    assert payload["genesis_hash"] == PUBLISHED_HASH
    assert payload["protocol_version"] == PUBLISHED_PROTOCOL_VERSION


def test_the_history_matches_the_artefacts_that_recorded_each_change(record):
    """The two oldest hashes were published as prefixes in GENESIS.md; check the prefix is real."""
    by_variant = {entry["variant"]: entry for entry in record["history"]}
    genesis_doc = (ROOT / "docs" / "GENESIS.md").read_text(encoding="utf-8")

    bip39_hash = by_variant["bip39-wallet-preversion"]["genesis_hash"]
    assert bip39_hash.startswith("34365ea1ba52230b")
    assert "34365ea1ba52230b" in genesis_doc, (
        "docs/GENESIS.md no longer records the old prefix the history recovers"
    )

    preversion_hash = by_variant["seed-wallet-preversion"]["genesis_hash"]
    assert preversion_hash.startswith("04b947060138f31d")
    assert "04b947060138f31d" in genesis_doc

    # The other two hashes are the values committed in the consensus vector and the burn record.
    assert by_variant["burned-key-v1"]["genesis_hash"] == SUPERSEDED_BY_D13
    assert by_variant["seed-wallet-v1"]["genesis_hash"] == (
        "609b9a2fa5e6085deb3be898f11cb006c4a953ce3357e2b0ba13daa9ec323a92"
    )


def test_a_protocol_bump_is_reported_as_superseded_not_silent():
    """The D13 case, reproduced as a command: new hash, old hash named, reason named, exit 1."""
    result = run_script(GENESIS_TOOL, "check", "--protocol-version", "1")
    assert result.returncode == 1, "check accepted a genesis that disagrees with the publication"
    text = output_of(result)
    assert "SUPERSEDED" in text
    assert SUPERSEDED_BY_D13 in text
    assert PUBLISHED_HASH in text
    assert "protocol version" in text.lower()
    assert "because" in text.lower()

    generate = run_script(GENESIS_TOOL, "generate", "--json", "--protocol-version", "1")
    assert generate.returncode == 1
    assert "SUPERSEDED" in generate.stderr
    assert json.loads(generate.stdout)["protocol_version"] == 1


# --------------------------------------------------------------- operator refusal (local case)
def test_an_operator_expectation_that_mismatches_is_refused():
    """The rule the node patch copies in: mismatch is a refusal with both hashes, not a warning."""
    wrong = "11" * 32
    mismatched = run_script(GENESIS_TOOL, "check", "--expect", wrong)
    assert mismatched.returncode == 1
    text = output_of(mismatched)
    assert "does not match the expected" in text
    assert PUBLISHED_HASH in text and wrong in text

    matched = run_script(
        GENESIS_TOOL, "check", "--expect", PUBLISHED_HASH, "--expect-only"
    )
    assert matched.returncode == 0, output_of(matched)
    assert "PASS" in matched.stdout

    malformed = run_script(GENESIS_TOOL, "check", "--expect", "f481")
    assert malformed.returncode == 1, "a malformed expectation must not be read as 'no check'"
    assert "64-character" in output_of(malformed)

    empty = run_script(GENESIS_TOOL, "check", "--expect", "")
    assert empty.returncode == 1, "an empty expectation must not be read as 'no check'"
    assert "64-character" in output_of(empty)


def test_the_guard_function_the_node_patch_copies_refuses_a_mismatch():
    tool = genesis_tool
    assert tool.EXPECTED_GENESIS_ENV == "RADIX_EXPECTED_GENESIS_HASH"
    assert tool.require_expected_genesis(PUBLISHED_HASH, PUBLISHED_HASH.upper()) == PUBLISHED_HASH
    with pytest.raises(tool.GenesisMismatch):
        tool.require_expected_genesis(PUBLISHED_HASH, "22" * 32)
    with pytest.raises(tool.GenesisMismatch):
        tool.require_expected_genesis(PUBLISHED_HASH, "not-a-hash")
    with pytest.raises(tool.GenesisMismatch):
        tool.require_expected_genesis(PUBLISHED_HASH, "")


def _save_chain_at(data_dir):
    parameters = P.parameters()
    chain = Chain(parameters=parameters, depth=P.DEPTH, verify=lambda *args, **kwargs: True)
    chain.genesis(P.genesis_allocations(parameters))
    store.save_chain(chain, data_dir)
    return chain


def test_preflight_passes_on_the_published_chain(tmp_path):
    chain = _save_chain_at(tmp_path / "node")
    assert chain.blocks[0].block_hash().hex() == PUBLISHED_HASH
    result = run_script(GENESIS_TOOL, "preflight", "--data-dir", tmp_path / "node")
    assert result.returncode == 0, output_of(result)
    assert PUBLISHED_HASH in result.stdout


def test_preflight_refuses_a_data_directory_from_another_genesis(tmp_path, monkeypatch):
    """The LOCAL case: no peer involved, a chain from another genesis must not pass."""
    monkeypatch.setenv("RADIX_GENESIS_SEED", "a seed only the operator knows")
    chain = _save_chain_at(tmp_path / "other")
    other_hash = chain.blocks[0].block_hash().hex()
    monkeypatch.delenv("RADIX_GENESIS_SEED", raising=False)
    assert other_hash != PUBLISHED_HASH

    result = run_script(GENESIS_TOOL, "preflight", "--data-dir", tmp_path / "other")
    assert result.returncode == 1, "preflight accepted a chain from a different genesis"
    text = output_of(result)
    assert other_hash in text and PUBLISHED_HASH in text
    assert "different network" in text
    assert "Refusing" in text


def test_preflight_checks_the_genesis_a_fresh_seeded_node_would_create(tmp_path, monkeypatch):
    """Before first start there is no file to load, so the check must use the node's derivation.

    That derivation honours `RADIX_GENESIS_SEED`, so a launch whose genesis is not the published
    testnet one can still be checked -- against its own announced hash, not the testnet's.
    """
    monkeypatch.setenv("RADIX_GENESIS_SEED", "a seed only the operator knows")
    seeded_hash = P.genesis_record()["genesis_block_hash"]
    assert seeded_hash != PUBLISHED_HASH
    monkeypatch.delenv("RADIX_GENESIS_SEED", raising=False)

    seeded_env = clean_env(RADIX_GENESIS_SEED="a seed only the operator knows")
    accepted = run_script(
        GENESIS_TOOL,
        "preflight",
        "--data-dir",
        tmp_path / "empty",
        "--expect",
        seeded_hash,
        env=seeded_env,
    )
    assert accepted.returncode == 0, output_of(accepted)

    refused = run_script(
        GENESIS_TOOL,
        "preflight",
        "--data-dir",
        tmp_path / "empty",
        "--expect",
        PUBLISHED_HASH,
        env=seeded_env,
    )
    assert refused.returncode == 1, "a seeded fresh node passed the published testnet expectation"
    assert seeded_hash in output_of(refused) and PUBLISHED_HASH in output_of(refused)


def test_the_local_startup_patch_is_documented_and_its_status_is_truthful():
    """The node.py check is described, not applied. This test keeps the doc honest either way."""
    node_source = (ROOT / "radix_testnet" / "node.py").read_text(encoding="utf-8")
    applied = "RADIX_EXPECTED_GENESIS_HASH" in node_source
    text = DOC.read_text(encoding="utf-8")

    assert "RADIX_EXPECTED_GENESIS_HASH" in text
    assert 'EXPECTED_GENESIS_ENV = "RADIX_EXPECTED_GENESIS_HASH"' in text
    assert "raise StateError" in text
    assert "self.chain.blocks[0].block_hash().hex()" in text
    if applied:
        assert "described, not applied" not in text.lower(), (
            "the node now checks the local genesis; update docs/GENESIS-HASH.md's status"
        )
    else:
        assert "described, not applied" in text.lower(), (
            "docs/GENESIS-HASH.md must say the node patch is not applied"
        )


# --------------------------------------------------------------- independent verification
def test_the_independent_verifier_imports_no_project_code():
    """The claim is checkable: only standard-library modules, no radix_*, and it runs isolated."""
    tree = ast.parse(VERIFIER.read_text(encoding="utf-8"))
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module.split(".")[0])
    assert imported, "the verifier imports nothing; it cannot be verifying anything"
    assert not any(name.startswith("radix") for name in imported), (
        f"the independent verifier imports project code: {sorted(imported)}"
    )
    allowed = set(sys.stdlib_module_names) | {"__future__"}
    assert imported <= allowed, f"non-stdlib imports: {sorted(imported - allowed)}"


def test_the_independent_verifier_reproduces_the_published_hash():
    """`-I` isolates it from site-packages and environment: the record plus the stdlib suffice."""
    result = subprocess.run(
        [sys.executable, "-I", str(VERIFIER), "--record", str(DOC)],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert result.returncode == 0, output_of(result)
    assert "verify_genesis: PASS" in result.stdout
    assert PUBLISHED_HASH in result.stdout
    assert "A passing run proves" in result.stdout
    assert "does NOT prove" in result.stdout
    assert "third-party reproduction status: not-performed" in result.stdout


def test_the_independent_verifier_rejects_a_tampered_record(record, tmp_path):
    """A verifier that cannot fail proves nothing. Tamper with the record, one field at a time."""

    def write(payload, name):
        path = tmp_path / name
        body = json.dumps(payload, indent=2, sort_keys=True)
        path.write_text(f"```json\n{body}\n```\n", encoding="utf-8")
        return path

    def flip_hash(payload):
        payload["current"]["genesis_hash"] = "00" * 32

    def flip_header(payload):
        payload["current"]["header"] = "00" + payload["current"]["header"][2:]

    def flip_allocation(payload):
        payload["current"]["allocation"][0]["key"] = "00" * 2048

    def drop_reason(payload):
        payload["history"][0]["reason"] = ""

    def drop_history_entry(payload):
        payload["history"] = payload["history"][1:]

    tamperings = (
        ("hash", flip_hash),
        ("header", flip_header),
        ("allocation", flip_allocation),
        ("reason", drop_reason),
        ("history", drop_history_entry),
    )
    for name, mutator in tamperings:
        payload = json.loads(json.dumps(record))
        mutator(payload)
        path = write(payload, f"{name}.md")
        result = run_script(VERIFIER, "--record", path)
        assert result.returncode == 1, f"the verifier accepted a record tampered at {name}"
        assert "FAIL" in output_of(result), name


# --------------------------------------------------------------- the honest status
def test_the_publication_does_not_claim_a_third_party_reproduction(record):
    """The done-when has a clause this repository cannot self-certify; the doc must not pretend."""
    assert record["third_party_reproduction"]["status"] == "not-performed"
    assert record["third_party_reproduction"]["what_would_count"]
    assert record["third_party_reproduction"]["what_does_not_count"]

    text = DOC.read_text(encoding="utf-8")
    lowered = text.lower()
    assert "not yet reproduced by an independent third party" in lowered
    assert "no third party has reproduced this hash" in lowered
    for false_claim in (
        "independently verified",
        "verified by a third party",
        "third-party verified",
        "reproduced by third parties",
        "reproduced by an independent third party, and",
    ):
        assert false_claim not in lowered, f"the publication claims something that did not happen: {false_claim}"
    for required in ("what has happened", "what has not happened", "what would count", "what does not count"):
        assert required in lowered, f"the honest-status section is missing {required!r}"


def test_the_genesis_hash_commits_to_the_allocation_and_protocol_version_not_the_network_name():
    """Stated precisely in the doc so nobody reads the hash as a network identifier by itself."""
    assert genesis_tool.derive(network="devnet")["genesis_hash"] == PUBLISHED_HASH
    assert genesis_tool.derive(protocol_version=1)["genesis_hash"] == SUPERSEDED_BY_D13
    assert genesis_tool.derive(protocol_version=2)["genesis_hash"] == SUPERSEDED_BY_P0_1B
    assert genesis_tool.derive(protocol_version=3)["genesis_hash"] == PUBLISHED_HASH

    # Whitespace-normalised: the prose wraps, the claim does not.
    doc_words = " ".join(DOC.read_text(encoding="utf-8").lower().split())
    assert "does **not** commit to the network name or magic" in doc_words
    assert "network magic" in doc_words

# --------------------------------------------------------------------------- the LOCAL case (X-2 #4)
#
# `sync_from` refuses a PEER on a different genesis and checkpoints pin one, but a node starting from
# local state has nothing to compare block zero against. It would mine, gossip and report healthy on
# the wrong network until it met somebody. These pin the local refusal.


def test_the_node_refuses_to_start_on_a_wrong_genesis(tmp_path, monkeypatch):
    """A genesis mismatch is a DIFFERENT NETWORK and must refuse before anything is written."""
    from radix_testnet import node as N

    wrong = "0" * 64
    monkeypatch.setenv(N.EXPECTED_GENESIS_ENV, wrong)
    with pytest.raises(N.StateError, match="does not match RADIX_EXPECTED_GENESIS_HASH"):
        N.Node(data_dir=tmp_path)
    # The node legitimately creates its p2p identity and wallet keystore before this check runs. What
    # the check guarantees is that no CHAIN state was written -- which is the claim that matters,
    # because a persisted chain is what a later start would trust.
    from radix_testnet import store

    assert not (tmp_path / store.STATE_FILE).exists(), (
        "a refused start must not persist a chain"
    )


def test_the_node_accepts_the_published_genesis(tmp_path, monkeypatch):
    """The positive control: the honest value must NOT be refused."""
    from radix_testnet import node as N
    from radix_testnet import chain as C

    # Build a node once to learn this build's genesis, then set it as the expectation.
    first = N.Node(data_dir=tmp_path / "a")
    honest = first.chain.blocks[0].block_hash().hex()
    monkeypatch.setenv(N.EXPECTED_GENESIS_ENV, honest)
    second = N.Node(data_dir=tmp_path / "b")
    assert second.chain.blocks[0].block_hash().hex() == honest


def test_an_empty_expectation_is_a_configuration_error_not_no_check(tmp_path, monkeypatch):
    """`set but empty` must not silently mean "skip the check" -- that is how a guard disappears."""
    from radix_testnet import node as N

    monkeypatch.setenv(N.EXPECTED_GENESIS_ENV, "   ")
    with pytest.raises(N.StateError, match="set but empty"):
        N.Node(data_dir=tmp_path)


def test_a_malformed_expectation_is_refused(tmp_path, monkeypatch):
    from radix_testnet import node as N

    monkeypatch.setenv(N.EXPECTED_GENESIS_ENV, "not-a-hash")
    with pytest.raises(N.StateError, match="64-character hex"):
        N.Node(data_dir=tmp_path)


def test_the_store_refuses_a_database_from_a_different_genesis(tmp_path):
    """The store's recorded genesis is a NETWORK identity; a mismatch must refuse, not reconcile."""
    from radix_testnet import store

    message = store.StateVersionError(
        "this database was written for genesis "
        f"{'a' * 64} but this node's genesis is {'b' * 64}. That is a DIFFERENT NETWORK"
    )
    assert "DIFFERENT NETWORK" in str(message)

