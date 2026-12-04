"""The documentation must stay true, and this is what makes that mechanical.

`scripts/check_docs_truth.py` derives the values documents quote from the code -- proof size, tagged size,
protocol and envelope versions, masking width, the estimator's B0 figures -- and refuses a current document that
states a superseded one. A document that says in its own first lines that it is a dated record is exempt, because
a number that was true on a date is a record, not a lie.

This test is the CI gate. It exists because the alternative -- remembering to sweep 100 markdown files after
every fork -- has now failed eight times in this project, and every failure was found by a reader rather than by
the build.
"""

from __future__ import annotations

import importlib.util
import pathlib

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
CHECKER = REPO / "scripts" / "check_docs_truth.py"


def _checker():
    spec = importlib.util.spec_from_file_location("check_docs_truth", CHECKER)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_no_document_states_a_superseded_figure():
    module = _checker()
    problems = module.find_stale()
    assert not problems, (
        f"{len(problems)} stale figure(s) in the documentation:\n"
        + "\n".join(f"  {path}:{line}  {token} -> {replacement}" for path, line, token, replacement in problems)
        + "\n\nEither update the figure, or say in the document's first lines that it is a dated record."
    )


def test_no_document_names_a_superseded_genesis_as_the_current_one():
    """A wrong genesis hash in a runbook teaches an operator to accept the wrong chain."""
    module = _checker()
    problems = module.find_stale_genesis()
    assert not problems, (
        f"{len(problems)} document(s) quote a superseded genesis hash without saying so:\n"
        + "\n".join(f"  {path}:{line}  {old} -> {new}" for path, line, old, new in problems)
    )


def test_the_checker_derives_its_values_from_the_code():
    """A checker with hardcoded values would drift exactly like the documents it guards."""
    values = _checker()._current_values()
    from radix_core.candidate_b.lattice import ring_signature as RS
    from radix_core.candidate_b.lattice import spend as SP
    from radix_testnet import chain as C
    from radix_testnet import params as P

    assert values["proof_bytes"] == str(SP.encoded_proof_bytes(P.parameters()))
    assert values["tagged_bytes"] == str(
        RS.tagged_size_bytes(P.DEPTH, tag_rows=P.TAG_ROWS, class_rows=P.CLASS_ROWS)
    )
    assert values["protocol_version"] == str(C.PROTOCOL_VERSION)
    assert values["envelope_version"] == str(C.ENVELOPE_VERSION)
    assert values["b0_m"] == "3968"


def test_a_dated_record_is_exempt_and_a_current_document_is_not():
    module = _checker()
    record = REPO / "docs" / "history" / "STATUS-REVISIONS-TO-2026-11-10.md"
    assert module.is_record(record.read_text(encoding="utf-8"), record)

    current = REPO / "README.md"
    assert not module.is_record(current.read_text(encoding="utf-8"), current), (
        "README.md must be a current document; if it has become a record, the checker stops guarding it"
    )


def test_the_only_exemptions_are_declared_records():
    """No file may be exempt by accident: every exempt file must say so in its own text."""
    module = _checker()
    for path in module.markdown_files():
        try:
            text = path.read_text(encoding="utf-8")
        except OSError:
            continue
        relative = path.relative_to(REPO).as_posix()
        if any(relative.startswith(p) for p in module.EXEMPT_PATHS):
            continue
        if module.is_record(text, path):
            head = "\n".join(text.splitlines()[:12])
            assert any(marker in head for marker in module.RECORD_MARKERS), (
                f"{relative} is treated as a record but does not declare it in its first lines"
            )


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-q"]))

def test_the_checker_fires_on_a_regression(tmp_path):
    """A checker that has never failed is indistinguishable from one that cannot fail.

    Each case is a real false claim this project has shipped in a document at some point. The probe lives in a
    temporary directory, not in the repository: writing it into the repo raced other workers under xdist, and a
    test that corrupts its own subject is not testing much.
    """
    module = _checker()
    (tmp_path / "docs").mkdir()
    (tmp_path / "site").mkdir()
    (tmp_path / "index.md").write_text("# index\n", encoding="utf-8")
    scratch = tmp_path / "probe.md"
    cases = [
        "the tagged proof is 22,528 bytes",
        "a 2-in-2-out spend is 109,022 bytes on the wire",
        "the estimator gives 2^154.8 classical",
        # A bare "recorded" used to exempt a line from the stale-figure check; the C-17 audit found a
        # stale figure hiding behind exactly that word.
        "the estimator gives 2^154.8 classical, recorded 2026-12-01",
        "envelope version 5 is current",
        "the genesis block hash is f48109e469acea1af41804f7a233e2ffe7d3102317287222d6c9721a20d817eb",
    ]
    try:
        for case in cases:
            scratch.write_text(f"# probe\n\n{case}\n", encoding="utf-8")
            assert module.find_stale(tmp_path) or module.find_stale_genesis(tmp_path), (
                f"the checker missed a stale claim it is supposed to catch: {case!r}"
            )

        scratch.write_text("# probe\n\nthe tagged proof is 23,808 bytes\n", encoding="utf-8")
        assert not module.find_stale(tmp_path), "the checker flags a correct figure"
    finally:
        scratch.unlink(missing_ok=True)

# ---------------------------------------------------------------- the site
def test_the_site_is_checked_for_stale_figures(tmp_path):
    """The front page quotes the proof size, so it must be held to the same rule as the markdown."""
    module = _checker()
    probe = tmp_path / "index.html"
    probe.write_text("<html><body><p>a proof is 22,528 bytes</p></body></html>", encoding="utf-8")
    assert module.find_stale_site(probe), "the site gate missed a stale proof size"

    probe.write_text("<html><body><p>a proof is 23,296 bytes</p></body></html>", encoding="utf-8")
    assert not module.find_stale_site(probe), "the site gate flags a correct figure"


def test_a_broken_repository_link_on_the_site_is_caught(tmp_path):
    """The site links to documents by absolute GitHub URL; a rename would break the live page silently."""
    module = _checker()
    probe = tmp_path / "index.html"
    probe.write_text(
        '<a href="https://github.com/xhimnijx/Gram/blob/main/docs/DOES-NOT-EXIST.md">x</a>',
        encoding="utf-8",
    )
    problems = module.find_broken_site_links(probe)
    assert problems and "DOES-NOT-EXIST" in problems[0][1]

    probe.write_text(
        '<a href="https://github.com/xhimnijx/Gram/blob/main/README.md">x</a>', encoding="utf-8"
    )
    assert not module.find_broken_site_links(probe)


def test_every_link_on_the_real_site_resolves():
    module = _checker()
    problems = module.find_broken_site_links()
    assert not problems, f"the live site links to {problems} -- a reader would hit a 404"

# ---------------------------------------------------------------- cited evidence
def test_a_stale_closed_count_is_caught(tmp_path):
    """BLOCKED's headline said "102 of 155" while PLAN's own checkboxes said otherwise.

    A count about the plan that nothing computes is a rumour; this makes the gate compute it from the checkboxes.
    """
    module = _checker()
    (tmp_path / "docs").mkdir()
    plan = (
        "# Plan\n\n"
        "- [x] **A-1** done\n"
        "- [ ] **A-2** open\n"
        "- [x] **M0** met milestone\n"
        "- [ ] **M1** open milestone\n"
    )
    (tmp_path / "PLAN.md").write_text(plan, encoding="utf-8")

    blocked = tmp_path / "docs" / "BLOCKED.md"
    blocked.write_text(
        "# Blocked\n\n**1 of 2 tracked items are closed** (plus 2 milestones, 1 of which is met).\n",
        encoding="utf-8",
    )
    assert not module.find_stale_closed_count(tmp_path), "the correct count was flagged"

    blocked.write_text(
        "# Blocked\n\n**2 of 2 tracked items are closed** (plus 1 milestones, 2 of which are met).\n",
        encoding="utf-8",
    )
    assert module.find_stale_closed_count(tmp_path), "a wrong count was accepted"

    # PLAN's own header is checked too: the 2026-12-04 audit found the plan header stale while BLOCKED was right.
    blocked.write_text(
        "# Blocked\n\n**1 of 2 tracked items are closed** (plus 2 milestones, 1 of which is met).\n",
        encoding="utf-8",
    )
    (tmp_path / "PLAN.md").write_text(
        "# Plan\n\n**Status:** **2 of 2 tracked items are closed** (plus 1 milestones, 2 of which are met).\n\n"
        "- [x] **A-1** done\n- [ ] **A-2** open\n- [x] **M0** met\n- [ ] **M1** open\n",
        encoding="utf-8",
    )
    assert module.find_stale_closed_count(tmp_path), "a stale PLAN header was accepted"


def test_a_document_may_not_claim_128_bit_security_without_the_caveat(tmp_path):
    """SMILE's own error floor is ~2^-120.6, so an unqualified "128-bit" claim is unsupported (F1)."""
    module = _checker()
    (tmp_path / "docs").mkdir()
    estimator = tmp_path / "docs" / "ESTIMATOR.md"
    estimator.write_text("# Estimator\n\nThe result clears 128 bits.\n", encoding="utf-8")
    assert module.find_unqualified_security_claims(tmp_path), "an unqualified claim was accepted"

    estimator.write_text("# Estimator\n\nThe result clears 128 bits was the old reading; it does not.\n",
                         encoding="utf-8")
    assert not module.find_unqualified_security_claims(tmp_path)


def test_retired_construction_prose_in_a_normative_document_is_caught(tmp_path):
    """The 2026-12-04 audit found the retired P0-1 shift text still in the normative consensus spec (F3)."""
    module = _checker()
    (tmp_path / "docs").mkdir()
    spec = tmp_path / "docs" / "CONSENSUS-SPEC.md"
    spec.write_text("# Spec\n\nThe forged input's own member is shifted and has no witness.\n", encoding="utf-8")
    problems = module.find_retired_construction_prose(tmp_path)
    assert problems and problems[0][0] == "docs/CONSENSUS-SPEC.md", problems

    spec.write_text("# Spec\n\nThe member stamped `1` has no obtainable witness.\n", encoding="utf-8")
    assert not module.find_retired_construction_prose(tmp_path)


def test_a_retired_address_prefix_is_caught(tmp_path):
    """`rtx`/`rdv`/`rst`/`rmn` were the public identity before the 2026-12-03 rename to Gram.

    A current document that shows one teaches a reader an address that no longer validates. The C-9 audit found the
    drift reached 14 live documents; this guard is what stops it recurring.
    """
    module = _checker()
    (tmp_path / "index.md").write_text("# index\n", encoding="utf-8")
    scratch = tmp_path / "probe.md"

    scratch.write_text("# probe\n\nSend to `rtx1abc` for testnet.\n", encoding="utf-8")
    assert module.find_retired_prefix(tmp_path), "a retired prefix was not caught"

    scratch.write_text("# probe\n\nSend to `gram1abc` for testnet.\n", encoding="utf-8")
    assert not module.find_retired_prefix(tmp_path), "the current prefix was flagged"

    # A dated record may keep the old identifier: it is a true statement about a date.
    scratch.write_text(
        "# Review, 2026-12-03\n\n**Dated record:** the address then began `rtx1`.\n", encoding="utf-8"
    )
    assert not module.find_retired_prefix(tmp_path), "a dated record was flagged"


def test_a_figure_cited_without_its_caveat_is_caught(tmp_path):
    """The C-2 audit's other gap: the gate checked the digits, not the sentence that makes them honest.

    `2^153.9` bounds generic lattice attacks only, within a +/-15-bit band. A document that quotes it as a security
    level without saying either thing is the failure mode this guard exists for.
    """
    module = _checker()
    (tmp_path / "index.md").write_text("# index\n", encoding="utf-8")
    scratch = tmp_path / "probe.md"

    scratch.write_text("# probe\n\nThe estimator gives 2^153.9 classical.\n", encoding="utf-8")
    problems = [name for name, _ in module.find_figure_without_caveat(tmp_path)]
    assert "probe.md" in problems, "a bare figure was not flagged"

    scratch.write_text(
        "# probe\n\nThe estimator gives 2^153.9 classical for **generic** attacks, with a +/-15-bit band.\n",
        encoding="utf-8",
    )
    assert "probe.md" not in [name for name, _ in module.find_figure_without_caveat(tmp_path)]

    # One caveat is not enough.
    scratch.write_text(
        "# probe\n\nThe estimator gives 2^153.9 classical for **generic** attacks.\n", encoding="utf-8"
    )
    assert "probe.md" in [name for name, _ in module.find_figure_without_caveat(tmp_path)]

    # A dated record is exempt: its figure is a true statement about a date.
    scratch.write_text(
        "# Review, 2026-12-03\n\n**Dated record:** the estimator gave 2^153.9 that day.\n", encoding="utf-8"
    )
    assert "probe.md" not in [name for name, _ in module.find_figure_without_caveat(tmp_path)]


def test_the_checker_fires_on_a_false_estimator_negation(tmp_path):
    """The C-2 audit's finding: a green gate sat next to documents saying the estimator had never been run.

    The guard is a phrase check rather than a figure check, because the defect was not a wrong number -- it was the
    absence of a run. Dated records stay exempt through `is_record`, which is how history is kept from contradicting
    the evidence.
    """
    module = _checker()
    (tmp_path / "docs").mkdir()
    (tmp_path / "index.md").write_text("# index\n", encoding="utf-8")
    scratch = tmp_path / "probe.md"

    for phrase in (
        "**No estimator run has been done**, so no security level may be claimed.",
        "The parameters have not been priced; the estimator has not been run.",
        "| **estimator** | Software that computes those costs; **not yet run here** |",
    ):
        scratch.write_text(f"# probe\n\n{phrase}\n", encoding="utf-8")
        assert module.find_false_negations(tmp_path), (
            f"the checker missed a false estimator negation it exists to catch: {phrase}"
        )

    # A dated record is exempt: that is the difference between history and a current claim.
    scratch.write_text(
        "# Review, 2026-12-03\n\n**Dated record:** at the time, no estimator run had been done.\n",
        encoding="utf-8",
    )
    assert not module.find_false_negations(tmp_path), "a dated record was flagged as a current claim"


def test_a_document_citing_a_missing_test_file_is_caught(tmp_path, monkeypatch):
    """A document that says "pinned by tests/test_x.py" and names a file that is not there is citing a rumour."""
    module = _checker()
    probe = tmp_path / "probe.md"
    probe.write_text("This is pinned by `tests/test_does_not_exist.py`.", encoding="utf-8")

    oriignal_markdown_files = module.markdown_files
    monkeypatch.setattr(module, "markdown_files", lambda root=None: [probe])
    try:
        problems = module.find_missing_test_paths()
    finally:
        monkeypatch.setattr(module, "markdown_files", oriignal_markdown_files)

    assert problems and "test_does_not_exist.py" in problems[0][2]

    probe.write_text("This is pinned by `tests/test_docs_truth.py`.", encoding="utf-8")
    monkeypatch.setattr(module, "markdown_files", lambda root=None: [probe])
    assert not module.find_missing_test_paths(), "a real test file must not be flagged"


def test_every_test_file_cited_in_the_repository_exists():
    module = _checker()
    assert not module.find_missing_test_paths()
