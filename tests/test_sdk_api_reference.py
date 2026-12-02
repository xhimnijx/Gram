"""PLAN A-8: the API reference must not become a lie six commits later.

`docs/API-REFERENCE.md` is the client-facing reference for `/rpc/v1`. This test is
the executable form of the claim that the document agrees with the code **and**
with the frozen contract:

* the versioned route table here must equal `radix_testnet/node.py::RPC_V1_ROUTES`
  (path, method, auth, pagination and purpose, one row per method);
* every one of those paths must also be documented in `docs/RPC.md`, the frozen
  contract that `tests/test_testnet_rpc_contract.py` already tests;
* each versioned route must name the `/api` route it mirrors, and that route must
  exist in `RPC_ENDPOINTS` with the same method. The appendix table is compared to
  the *whole* of `RPC_ENDPOINTS`, so the unauthenticated surface cannot drift out
  of the reference either;
* the documented error codes must equal the codes in `docs/RPC.md`;
* the documented constants must equal the constants the build enforces.

No node is started: this is a document/code agreement test, so it can run in
parallel with everything else in a fraction of a second.
"""

from __future__ import annotations

import pathlib
import re

from radix_testnet import node as N

REPO = pathlib.Path(__file__).resolve().parent.parent
REFERENCE = REPO / "docs" / "API-REFERENCE.md"
CONTRACT = REPO / "docs" / "RPC.md"
QUICKSTART = REPO / "docs" / "QUICKSTART.md"

V1_PREFIX = "/rpc/v1"


def cells_of(line: str) -> list[str]:
    """The cells of one Markdown table row (the leading/trailing pipes removed)."""
    return [cell.strip() for cell in line.strip().strip("|").split("|")]


def reference_text() -> str:
    assert REFERENCE.exists(), "docs/API-REFERENCE.md is the A-8 deliverable"
    return REFERENCE.read_text(encoding="utf-8")


def versioned_route_rows() -> list[dict]:
    """The `| Method | Path | Auth | Paginated | /api route | Purpose |` table."""
    rows = []
    for line in reference_text().splitlines():
        if not line.startswith("|"):
            continue
        cells = cells_of(line)
        if len(cells) != 6 or cells[0] not in ("GET", "POST"):
            continue
        if not cells[1].startswith(f"`{V1_PREFIX}"):
            continue
        rows.append(
            {
                "method": cells[0],
                "path": cells[1].strip("`"),
                "auth": cells[2] == "yes",
                "paginated": cells[3] == "yes",
                "legacy": cells[4].strip("`"),
                "purpose": cells[5],
            }
        )
    return rows


def local_route_rows() -> list[dict]:
    """The appendix `| Method | Path | CLI | Purpose |` table."""
    rows = []
    for line in reference_text().splitlines():
        if not line.startswith("|"):
            continue
        cells = cells_of(line)
        if len(cells) != 4 or cells[0] not in ("GET", "POST"):
            continue
        if not cells[1].startswith("`/") or cells[1].startswith(f"`{V1_PREFIX}"):
            continue
        rows.append(
            {
                "method": cells[0],
                "path": cells[1].strip("`"),
                "cli": cells[2].strip("`"),
                "purpose": cells[3],
            }
        )
    return rows


def expected_versioned() -> dict[tuple[str, str], dict]:
    expected = {}
    for suffix, route in N.RPC_V1_ROUTES.items():
        for method in route["methods"]:
            expected[(method, f"{V1_PREFIX}{suffix}")] = {
                "auth": route["auth"],
                "paginated": route["paginated"],
                "purpose": route["purpose"],
                "suffix": suffix,
            }
    return expected


def expected_local() -> dict[tuple[str, str], dict]:
    expected = {}
    for path, endpoint in N.RPC_ENDPOINTS.items():
        for method in endpoint["methods"]:
            expected[(method, path)] = {
                "cli": endpoint["cli"] or "node-only",
                "purpose": endpoint["purpose"],
            }
    return expected


def error_code_table(document: str) -> set[tuple[str, str]]:
    """`(http status, code)` pairs from a `| Status | code | Meaning |` error table."""
    found = set()
    for line in document.splitlines():
        if not line.startswith("|"):
            continue
        cells = cells_of(line)
        if len(cells) != 3:
            continue
        if not re.fullmatch(r"\d{3}", cells[0]) or not cells[1].startswith("`"):
            continue
        found.add((cells[0], cells[1].strip("`")))
    return found


# --------------------------------------------------------------- the route table


def test_the_document_exists_and_has_a_route_table():
    rows = versioned_route_rows()
    assert rows, "docs/API-REFERENCE.md has no /rpc/v1 route table"
    documented = {row["path"] for row in rows}
    assert V1_PREFIX in documented, "the descriptor route must be documented"
    assert len(documented) == len(N.RPC_V1_ROUTES), (
        f"the reference documents {len(documented)} routes; the build serves "
        f"{len(N.RPC_V1_ROUTES)}"
    )


def test_every_documented_versioned_route_is_in_the_route_table():
    expected = expected_versioned()
    documented = {(row["method"], row["path"]) for row in versioned_route_rows()}
    missing = sorted(set(expected) - documented)
    extra = sorted(documented - set(expected))
    assert not missing, f"docs/API-REFERENCE.md does not document: {missing}"
    assert not extra, f"docs/API-REFERENCE.md documents routes the node does not serve: {extra}"


def test_every_documented_route_matches_the_route_table():
    rows = versioned_route_rows()
    expected = expected_versioned()
    failures = []
    for row in rows:
        want = expected[(row["method"], row["path"])]
        if row["auth"] is not want["auth"]:
            failures.append((row["path"], row["method"], "auth", row["auth"], want["auth"]))
        if row["paginated"] is not want["paginated"]:
            failures.append(
                (row["path"], row["method"], "paginated", row["paginated"], want["paginated"])
            )
        if row["purpose"] != want["purpose"]:
            failures.append(
                (row["path"], row["method"], "purpose", row["purpose"], want["purpose"])
            )
    assert not failures, failures


def test_the_reference_names_its_frozen_contract():
    document = reference_text()
    assert "docs/RPC.md" in document, "the reference must name the frozen contract"
    assert "RPC_V1_ROUTES" in document or "RPC_ENDPOINTS" in document, (
        "the reference must name the code tables it agrees with"
    )


# --------------------------------------------------- the /api surface (RPC_ENDPOINTS)


def test_the_appendix_covers_exactly_the_rpc_endpoints_table():
    expected = expected_local()
    documented = {
        (row["method"], row["path"]): row for row in local_route_rows()
    }
    missing = sorted(set(expected) - set(documented))
    extra = sorted(set(documented) - set(expected))
    assert not missing, f"the /api appendix does not document: {missing}"
    assert not extra, f"the /api appendix documents routes RPC_ENDPOINTS does not have: {extra}"
    failures = []
    for key, want in expected.items():
        row = documented[key]
        if row["purpose"] != want["purpose"]:
            failures.append((key, "purpose", row["purpose"], want["purpose"]))
        if row["cli"] != want["cli"]:
            failures.append((key, "cli", row["cli"], want["cli"]))
    assert not failures, failures


def test_every_versioned_route_names_the_api_route_it_mirrors():
    """The versioned surface is a contract over the same operations as `/api`."""
    failures = []
    for row in versioned_route_rows():
        suffix = row["path"][len(V1_PREFIX) :]
        want = "-" if suffix == "" else f"/api{suffix}"
        if row["legacy"] != want:
            failures.append((row["path"], row["legacy"], want))
        if suffix:
            endpoint = N.RPC_ENDPOINTS.get(f"/api{suffix}")
            if endpoint is None:
                failures.append((row["path"], "missing from RPC_ENDPOINTS"))
            elif row["method"] not in endpoint["methods"]:
                failures.append(
                    (row["path"], row["method"], "not in", endpoint["methods"])
                )
    assert not failures, failures


# ----------------------------------------------------------- contract document


def test_every_versioned_route_is_in_the_frozen_contract():
    """`docs/RPC.md` already promises to cover every `RPC_V1_ROUTES` path; keep it so."""
    contract = CONTRACT.read_text(encoding="utf-8")
    missing = [
        row["path"] for row in versioned_route_rows() if f"`{row['path']}`" not in contract
    ]
    assert not missing, f"routes missing from docs/RPC.md: {sorted(set(missing))}"


def test_the_documented_error_codes_equal_the_contract():
    documented = error_code_table(reference_text())
    in_contract = error_code_table(CONTRACT.read_text(encoding="utf-8"))
    assert documented, "docs/API-REFERENCE.md has no error-code table"
    assert documented == in_contract, (
        "the API reference's error table disagrees with docs/RPC.md: "
        f"missing {sorted(in_contract - documented)}, extra {sorted(documented - in_contract)}"
    )


def test_the_documented_constants_are_the_ones_the_build_enforces():
    document = reference_text()
    for value in (
        str(N.RPC_DEFAULT_LIMIT),
        str(N.RPC_MAX_LIMIT),
        str(N.RPC_MAX_CURSOR),
        str(N.RPC_IP_BURST),
        str(N.RPC_IP_PER_MINUTE),
        str(N.RPC_TOKEN_BURST),
        str(N.RPC_TOKEN_PER_MINUTE),
        str(N.MAX_REQUEST_BODY),
        str(N.RPC_TOKEN_MIN_LENGTH),
        str(N.RPC_TOKEN_MAX_LENGTH),
        str(N.RPC_VERSION),
        N.RPC_TOKEN_ENV,
        N.RPC_CONFIG_FILE,
        "X-Radix-RPC-Version",
        "Retry-After",
        "rate_limited",
        "invalid_cursor",
        "token_in_url",
        "unknown_parameter",
        "auth_not_configured",
        "auth_unavailable",
        "rejected",
    ):
        assert value in document, f"docs/API-REFERENCE.md does not state {value!r}"


# ------------------------------------------------------------------ quickstart


def test_the_quickstart_covers_the_first_session_for_all_three_sdks():
    assert QUICKSTART.exists(), "docs/QUICKSTART.md is the A-8 deliverable"
    document = QUICKSTART.read_text(encoding="utf-8")
    for required in (
        "sdk/python/examples/dev_node.py",
        "sdk/python/examples/quickstart.py",
        "sdk/js/examples/quickstart.mjs",
        "cargo run --example quickstart",
        "docs/API-REFERENCE.md",
        "POST /rpc/v1/send",
        "Authorization: Bearer",
    ):
        assert required in document, f"docs/QUICKSTART.md is missing {required!r}"


def test_each_sdk_has_a_readme_that_states_signing_is_on_the_node():
    for directory in ("python", "js", "rust"):
        readme = REPO / "sdk" / directory / "README.md"
        assert readme.exists(), f"sdk/{directory}/README.md is part of A-4"
        text = readme.read_text(encoding="utf-8").lower()
        assert "sign" in text, f"sdk/{directory}/README.md does not say what signs"
        assert "node" in text
