"""E-8: one unit, one decimal rule, and every surface that renders an amount agrees.

The plan's done-when for E-8 is "wallets and explorers agree on formatting". That is a claim about
*code* on several surfaces, so this module tests the code rather than restating the prose of
`docs/UNITS.md`:

* the canonical renderer/parser in `radix_testnet/units.py` is exact and refuses, never rounds;
* the constants the standard quotes (100 atoms/unit, 2 decimals, the cap, the emission, the fee
  floor) are the ones the chain actually runs;
* the browser pages load one shared formatter and no page keeps a competing rendering;
* the shared JavaScript formatter produces the same strings as the Python formatter (run under
  Node when it is on PATH; a missing Node is a skip with a reason, never a silent pass -- the same
  rule `tests/test_sdk_js.py` uses);
* the real `/api/status` and `/api/accounts` endpoints carry integer atoms, the exact rendered
  string for the one rendered field, and the scale a client must use;
* the CLI prints atoms as atoms and the fee floor in the canonical unit form;
* `docs/UNITS.md` quotes the constants and the rules the code enforces.

What this module cannot reach: a browser actually drawing the page. It runs the formatter the page
loads, which is where the arithmetic lives.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import threading
import urllib.request
from pathlib import Path

import pytest

import radix_testnet.cli as cli
from radix_core.candidate_b.lattice.params import SMILE
from radix_testnet import chain as C
from radix_testnet import node as N
from radix_testnet import units as U

REPO = Path(__file__).resolve().parent.parent
DOC = REPO / "docs" / "UNITS.md"
WALLET = REPO / "radix_testnet" / "static" / "index.html"
EXPLORER = REPO / "radix_testnet" / "static" / "explorer.html"
FORMATTER_BEGIN = "/* E-8 BEGIN amount-formatter"
FORMATTER_END = "/* E-8 END amount-formatter */"


def formatter_block(path: Path) -> str:
    """The inlined amount formatter, exactly as the browser will parse it.

    Both pages are deliberately self-contained (an external asset is refused by
    `tests/test_testnet_explorer.py`), so the block is duplicated rather than shared. Duplication is
    only acceptable because this test compares the copies byte for byte and executes one of them.
    """
    text = path.read_text(encoding="utf-8")
    start = text.index(FORMATTER_BEGIN)
    stop = text.index(FORMATTER_END) + len(FORMATTER_END)
    return text[start:stop]


# ---------------------------------------------------------------- the constants


def test_the_decimals_and_the_unit_agree():
    assert U.ATOMS_PER_UNIT == 100
    assert U.DECIMALS == 2
    assert U.ATOMS_PER_UNIT == 10**U.DECIMALS


def test_the_chain_carries_no_second_atom_scale():
    """`chain` builds its reward constants from a local copy; it must stay equal to the source.

    `units.py` is the single source for the scale. `chain.ATOMS_PER_UNIT` is a restatement used
    only to derive the reward, so pin it; a drift here would silently change the emission while
    every display surface kept the old scale.
    """
    assert C.ATOMS_PER_UNIT == U.ATOMS_PER_UNIT
    assert C.SUPPLY_CAP_ATOMS == U.SUPPLY_CAP_ATOMS


def test_the_soundness_bound_is_the_modulus_half():
    assert U.MAX_SOUND_ATOMS == SMILE.modulus // 2
    assert C.MAX_ATOM == U.MAX_SOUND_ATOMS
    assert C.MAX_ATOM == 2_147_483_168


def test_the_cap_is_the_emission_sum_and_not_a_genesis_bound():
    """The cap is cumulative emission; the burned genesis allocation is accounted separately."""
    total = sum(C.emission(height) for height in range(1, C.TAIL_END_BLOCKS))
    assert total == C.SUPPLY_CAP_ATOMS == 570_100_000
    assert C.emission(C.TAIL_END_BLOCKS) == 0, "the tail must stop at the cap"
    assert C.emission(C.TAIL_END_BLOCKS - 1) == C.TAIL_REWARD_ATOMS
    assert C.emission(1) == C.INITIAL_REWARD_ATOMS == 2_000
    assert C.TAIL_REWARD_ATOMS == 60
    assert C.MIN_FEE_ATOMS == 1
    assert C.SUPPLY_CAP_ATOMS // U.ATOMS_PER_UNIT == 5_701_000


# ------------------------------------------------------------ render and parse


def test_the_renderer_is_exact_and_never_uses_a_float():
    table = {
        0: "0.00",
        1: "0.01",
        99: "0.99",
        100: "1.00",
        101: "1.01",
        12_345: "123.45",
        -12_345: "-123.45",
        570_100_000: "5701000.00",
        # A value above 2**53: a float path would lose the atom; the integer path does not.
        2**53 + 1: "90071992547409.93",
    }
    for atoms, rendered in table.items():
        assert U.format_atoms(atoms) == rendered, atoms
        assert "," not in rendered
        assert rendered.count(".") == 1
        assert "e" not in rendered.lower()


def test_the_renderer_refuses_a_non_integer_instead_of_guessing():
    for bad in (1.0, 1.5, "100", None, True):
        with pytest.raises(TypeError):
            U.format_atoms(bad)


def test_parse_is_the_exact_inverse_of_render():
    for atoms in (0, 1, 2, 99, 100, 101, 12_345, -12_345, 570_100_000, C.MAX_ATOM):
        assert U.parse_units(U.format_atoms(atoms)) == atoms


@pytest.mark.parametrize(
    "text, expected",
    [
        ("0", 0),
        ("1", 100),
        ("1.2", 120),
        ("1.23", 123),
        ("-0.01", -1),
        ("5701000.00", 570_100_000),
    ],
)
def test_parse_accepts_the_canonical_spelling(text, expected):
    assert U.parse_units(text) == expected


@pytest.mark.parametrize(
    "text",
    [
        "01.00",  # leading zero
        "1.234",  # more than DECIMALS digits: refused, never rounded
        "1,000.00",  # grouping
        "+1.00",  # explicit plus
        "1e3",  # exponent
        " 1.00",  # whitespace
        "1.00 ",  # whitespace
        "",  # empty
        ".5",  # missing integer part
        "1.",  # trailing dot
        "-",
    ],
)
def test_parse_refuses_a_non_canonical_spelling(text):
    with pytest.raises(ValueError):
        U.parse_units(text)


def test_parse_refuses_a_float_because_the_atom_is_already_gone():
    with pytest.raises(ValueError, match="not float"):
        U.parse_units(1.23)


# ------------------------------------------------- the browser twin (real Node)


def test_the_wallet_and_explorer_carry_byte_identical_formatters_and_no_competing_one():
    wallet_block = formatter_block(WALLET)
    explorer_block = formatter_block(EXPLORER)
    assert wallet_block == explorer_block, (
        "the wallet and explorer formatter copies have diverged; they must be the same block"
    )
    for path in (WALLET, EXPLORER):
        text = path.read_text(encoding="utf-8")
        assert "GramUnits.formatAtoms" in text, f"{path.name} does not use its formatter"
        assert "toFixed" not in text, f"{path.name} formats money with toFixed (rounds)"
        assert "parseFloat(" not in text, f"{path.name} parses money with parseFloat"
        assert "parseInt(" not in text, f"{path.name} parses money with parseInt"
        assert "<script src" not in text, (
            f"{path.name} must stay self-contained: the formatter is inlined, not fetched"
        )

    # The wallet used to call raw atom counts "testnet units"; that mislabelling is the bug this
    # standard exists to prevent from returning.
    wallet = WALLET.read_text(encoding="utf-8")
    assert "${num(status.faucet.balance)}" not in wallet
    assert "${fmt(status.faucet.balance)}" in wallet
    assert "parseAmount(" in wallet

    # The explorer used to print atom counts labelled "atoms"; it now uses the same unit rendering
    # as the wallet, so the two human-facing pages cannot disagree about the same number.
    explorer = EXPLORER.read_text(encoding="utf-8")
    assert "const atoms = " not in explorer
    assert "Fees (units)" in explorer and "Fee (units)" in explorer


def test_the_pages_inline_scripts_are_syntactically_valid(tmp_path):
    """A formatter that renders correctly but is inside a broken page is not a working surface.

    `node --check` parses a script without executing it, so this catches the kind of edit that
    breaks one of the pages (an unbalanced brace after changing a display line) without a DOM.
    """
    node = shutil.which("node")
    if node is None:
        pytest.skip("node is not on PATH; page script parsing cannot be checked here (not a pass)")
    found = 0
    for path in (WALLET, EXPLORER):
        text = path.read_text(encoding="utf-8")
        for index, block in enumerate(re.findall(r"<script>(.*?)</script>", text, re.S)):
            script = tmp_path / f"{path.stem}-{index}.js"
            script.write_text(block, encoding="utf-8")
            result = subprocess.run(
                [node, "--check", str(script)], capture_output=True, text=True, timeout=60
            )
            assert result.returncode == 0, (
                f"{path.name} inline script {index} does not parse:\n{result.stderr[-2000:]}"
            )
            found += 1
    assert found >= 4, "both pages should each carry a formatter block and a main script"


def _run_javascript_formatter(tmp_path: Path) -> dict:
    node = shutil.which("node")
    if node is None:
        pytest.skip(
            "node is not on PATH, so the browser formatter cannot be executed against the Python "
            "one; install Node 18+ and re-run tests/test_units_standard.py. This is a skip, not a "
            "pass: the source-level checks above still ran."
        )
    atoms = [0, 1, 2, 99, 100, 101, 12_345, 570_100_000, 2_147_483_168, -1, -12_345]
    texts = [
        "0",
        "1",
        "1.2",
        "1.23",
        "-0.01",
        "-12.34",
        "01.00",
        "1.234",
        "1,000.00",
        "+1.00",
        "1e3",
        " 1.00",
        "",
        "0.5",
    ]
    script = tmp_path / "run_formatter.js"
    script.write_text(
        formatter_block(WALLET)
        + "\n"
        + "const atoms = " + json.dumps(atoms) + ";\n"
        + "const texts = " + json.dumps(texts) + ";\n"
        + "const out = {\n"
        + "  rendered: atoms.map((value) => GramUnits.formatAtoms(value)),\n"
        + "  parsed: texts.map((text) => GramUnits.parseAtoms(text)),\n"
        + "};\n"
        + "let threw = false;\n"
        + "try { GramUnits.formatAtoms(1.5); } catch (_error) { threw = true; }\n"
        + "out.threw = threw;\n"
        + "process.stdout.write(JSON.stringify(out));\n",
        encoding="utf-8",
    )
    result = subprocess.run(
        [node, str(script)], capture_output=True, text=True, timeout=60, cwd=str(REPO)
    )
    assert result.returncode == 0, result.stdout + result.stderr
    return json.loads(result.stdout)


def test_the_javascript_formatter_renders_exactly_like_the_python_one(tmp_path):
    payload = _run_javascript_formatter(tmp_path)
    atoms = [0, 1, 2, 99, 100, 101, 12_345, 570_100_000, 2_147_483_168, -1, -12_345]
    assert payload["rendered"] == [U.format_atoms(value) for value in atoms]
    assert payload["threw"] is True, "the JS formatter must refuse a float, as the Python one does"

    texts = [
        "0",
        "1",
        "1.2",
        "1.23",
        "-0.01",
        "-12.34",
        "01.00",
        "1.234",
        "1,000.00",
        "+1.00",
        "1e3",
        " 1.00",
        "",
        "0.5",
    ]
    expected = []
    for text in texts:
        try:
            expected.append(U.parse_units(text))
        except ValueError:
            expected.append(None)
    assert payload["parsed"] == expected


# ---------------------------------------------------------------- the live API


@pytest.fixture
def served_node(tmp_path):
    """A real loopback HTTP server over a real node (the verifier is not exercised here)."""
    node = N.Node(data_dir=tmp_path, persist=True, peers=[])
    server, node = N.make_server("127.0.0.1", 0, node=node)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}", node
    finally:
        server.shutdown()
        server.server_close()


def _get_json(url: str) -> dict:
    with urllib.request.urlopen(url, timeout=10) as response:  # noqa: S310 - test URL
        return json.loads(response.read().decode("utf-8"))


def test_the_status_api_carries_integer_atoms_and_the_scale_a_client_must_use(served_node):
    base, node = served_node
    status = _get_json(base + "/api/status")

    assert status["fees"]["atoms_per_unit"] == U.ATOMS_PER_UNIT == 100
    assert status["fees"]["decimals"] == U.DECIMALS == 2
    assert status["fees"]["minimum_fee_atoms"] == C.MIN_FEE_ATOMS

    burned = status["burned"]
    assert burned["atoms"] == node.chain.total_supply()["treasury"]
    assert type(burned["atoms"]) is int
    assert burned["units"] == U.format_atoms(burned["atoms"])
    assert type(burned["units"]) is str, "the rendered field must be the exact string, not a float"

    supply = status["supply"]
    for field in ("notes_ever", "spent", "burned", "minted", "genesis", "circulating", "treasury"):
        assert type(supply[field]) is int, f"supply.{field} is not an integer atom count"
    assert type(status["faucet"]["balance"]) is int


def test_the_accounts_api_returns_integer_atoms_only(served_node):
    base, _node = served_node
    payload = _get_json(base + "/api/accounts")
    assert payload["accounts"]
    for account in payload["accounts"]:
        assert type(account["balance"]) is int
        assert type(account["notes"]) is int


# ------------------------------------------------------------------------ CLI


def _status_payload(**overrides) -> dict:
    status = {
        "height": 7,
        "tip": "ab" * 32,
        "mempool": 0,
        "outputs": 0,
        "pool": 1024,
        "backend": "python",
        "parameters": {"q": SMILE.modulus, "depth": 2, "ring": 1024, "tag_rows": 1},
        "faucet": {"balance": 4000, "notes": 4, "address": "gramm1short", "full_address": "gramm1full"},
        "fees": {
            "atoms_per_unit": 100,
            "decimals": 2,
            "minimum_fee_atoms": 1,
            "recommended_fee_atoms": 1,
            "market": False,
            "inclusion": "every transaction is included",
            "ordering": "transaction id",
            "mempool": {"size": 0, "maximum": 64, "eviction": "only when full"},
            "replacement": {"requires": "a higher fee", "why": "no market", "cancel": "pays back"},
        },
        "rpc": {"bind": "127.0.0.1", "send": {"enabled": True, "refusal": None}},
    }
    status.update(overrides)
    return status


def test_the_cli_renders_the_fee_floor_with_the_canonical_formatter(monkeypatch, capsys):
    monkeypatch.setattr(cli, "_request", lambda *args, **kwargs: _status_payload())
    assert cli.main(["--backend", "python", "fees"]) == 0
    output = capsys.readouterr().out
    assert "1 atom(s) = 0.01 unit(s)" in output
    assert "0.01 unit" in output


def test_the_cli_labels_raw_atoms_in_the_account_table(monkeypatch, capsys):
    accounts = {
        "accounts": [
            {
                "index": 0,
                "name": "Account 1",
                "short": "gramm1short0",
                "address": "gramm1" + "a" * 200,
                "balance": 4000,
                "notes": 4,
                "spent": False,
            }
        ]
    }
    monkeypatch.setattr(cli, "_request", lambda *args, **kwargs: accounts)
    assert cli.main(["--backend", "python", "accounts"]) == 0
    output = capsys.readouterr().out
    assert "balance(atom)" in output, "a raw atom balance must be labelled as atoms"
    assert "4000" in output


# -------------------------------------------------- the document and the SDKs


def test_the_document_quotes_the_constants_the_code_runs():
    text = DOC.read_text(encoding="utf-8")
    for token in (
        "100",
        "2",
        "570,100,000",
        "5,701,000",
        "2,147,483,168",
        "1,000,104",
        "2,000",
        "60",
        "0.01",
        "1.00",
        "No thousands separators",
        "refuses",
        "not round",
        "integer atoms",
        "GramUnits.formatAtoms",
        "parse_units",
    ):
        assert token in text, f"docs/UNITS.md does not state {token!r}"


def test_the_document_records_the_known_conflicts_instead_of_repeating_them():
    text = DOC.read_text(encoding="utf-8")
    assert "Known documentation conflicts" in text
    assert "DECISIONS.md" in text and "CONSENSUS.md" in text
    assert "not selected consensus policy" in (REPO / "radix_core" / "monetary.py").read_text(
        encoding="utf-8"
    ), "radix_core/monetary.py no longer describes itself as a proposal"


def test_the_sdks_carry_integer_atoms_and_the_same_scale():
    sources = {
        "python": (REPO / "sdk" / "python" / "radix_sdk" / "client.py").read_text(encoding="utf-8"),
        "js": (REPO / "sdk" / "js" / "src" / "index.js").read_text(encoding="utf-8"),
        "rust": (REPO / "sdk" / "rust" / "src" / "client.rs").read_text(encoding="utf-8"),
    }
    patterns = {
        "python": r"ATOMS_PER_UNIT = (\d+)",
        "js": r"ATOMS_PER_UNIT = (\d+)",
        "rust": r"ATOMS_PER_UNIT: u64 = (\d+)",
    }
    for language, pattern in patterns.items():
        match = re.search(pattern, sources[language])
        assert match, f"the {language} SDK does not expose the atom scale"
        assert int(match.group(1)) == U.ATOMS_PER_UNIT, f"the {language} SDK has a different scale"
        assert "toFixed" not in sources[language]
