"""Keep the documentation true: derive the current values from the code and fail when a document disagrees.

This exists because the same failure has now happened often enough to be a pattern rather than an accident: a
figure is written down when it is true, the code changes, and the document goes on asserting the old value with
total confidence. Eight instances in one project -- proof sizes, protocol versions, estimator figures, an
anonymity claim, a test that had been deleted, a file that no longer existed.

Prose cannot be checked by a machine in general, but a **number** can: the tree knows what the proof size is.
So this checker derives the handful of values that documents quote most often, and refuses a document that
states a superseded one unless the document says, in its own text, that it is a dated record.

Run it directly:

    python scripts/check_docs_truth.py

or through the test that CI runs: `tests/test_docs_truth.py`.
"""

from __future__ import annotations

import json
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent


def _current_values() -> dict[str, str]:
    """Derive the values documents quote, from the code and the committed vectors."""
    sys.path.insert(0, str(ROOT))
    from radix_core.candidate_b.lattice import ring_signature as RS
    from radix_core.candidate_b.lattice import spend as SP
    from radix_testnet import chain as C
    from radix_testnet import params as P

    parameters = P.parameters()
    proof = SP.encoded_proof_bytes(parameters)
    tagged = RS.tagged_size_bytes(
        P.DEPTH, tag_rows=P.TAG_ROWS, class_rows=P.CLASS_ROWS
    )
    width = RS.S.masking_width(parameters.depth, parameters.smile, len(parameters.extended))

    estimator = json.loads((ROOT / "docs" / "vectors" / "estimator-sis.json").read_text(encoding="utf-8"))
    b0 = next(item for item in estimator["instances"] if item["label"] == "B0")
    a_relation = next(item for item in estimator["instances"] if item["label"] == "A")

    return {
        "proof_bytes": str(proof),
        "tagged_bytes": str(tagged),
        "two_proof_bytes": str(2 * proof),
        "three_proof_bytes": str(3 * proof),
        "protocol_version": str(C.PROTOCOL_VERSION),
        "envelope_version": str(C.ENVELOPE_VERSION),
        "masking_width": str(width),
        "b0_m": str(b0["m"]),
        "b0_classical": f"2^{b0['ADPS16_classical']['log2_rop']:.1f}",
        "b0_quantum": f"2^{b0['MATZOV_quantum']['log2_rop']:.1f}",
        "a_classical": f"2^{a_relation['ADPS16_classical']['log2_rop']:.1f}",
        "genesis_hash": _genesis_hash(),
    }


def _genesis_hash() -> str:
    import subprocess

    record = ROOT / "docs" / "GENESIS-HASH.md"
    text = record.read_text(encoding="utf-8")
    match = re.search(r"\*\*Current genesis hash\*\* \| `([0-9a-f]{64})`", text)
    return match.group(1) if match else ""


#: Tokens that were true once and are not now, with what replaced them. Keep this list short and exact: a
#: checker that guesses produces false alarms, and a false alarm is how a checker gets switched off.
STALE_TOKENS = {
    "22,528": "proof_bytes",
    "22528": "proof_bytes",
    "23,040": "tagged_bytes",
    "23040": "tagged_bytes",
    "45,056": "two_proof_bytes",
    "67,584": "three_proof_bytes",
    "45056": "two_proof_bytes",
    "109,022": "wire_2_in_2_out",
    "109022": "wire_2_in_2_out",
    "2^154.8": "b0_classical",
    "2^167": "b0_classical",
    "2^180.3": "b0_quantum",
    "W = 30": "masking_width",
    "W=30": "masking_width",
    "dimension 3840": "b0_m",
    "envelope version 5": "envelope_version",
    "block protocol version is 2": "protocol_version",
    "test_known_broken_value_binding": "a test that was deleted",
    "seeds an LCG": "the Rust RNG history",
}

#: The wire size is a measured end-to-end figure rather than a derived one; it is asserted here so the checker
#: still knows it, and `tests/test_docs_truth.py` asserts it matches the current encoder.
WIRE_2_IN_2_OUT = "111,070"

#: A document that declares itself a record is exempt: its numbers are true statements about a date.
RECORD_MARKERS = (
    "Dated record",
    "SUPERSEDED",
    "CORRECTED 2026-12-03",
    "Scope note 2026-12-03",
    "Historical record",
)

EXEMPT_PATHS = ("docs/history/",)

#: Lines that themselves mark the value as historical are fine inside a current document.
HISTORICAL_LINE = re.compile(
    r"superseded|historical|retired|pre-P0-1b|before P0-1b|used to|no longer|was \d|"
    r"withdrawn|archive|not 2\^|below the 2\^|rather than the|changed from|replaced|up from|untagged shape",
    re.IGNORECASE,
)


#: Genesis hashes that were once current. A document that names one as the current identity is wrong; a
#: document that records it as superseded is a record and is right.
SUPERSEDED_GENESIS = (
    "f48109e469acea1af41804f7a233e2ffe7d3102317287222d6c9721a20d817eb",  # D13 era
    "6945c9d5bb28ca1fbb1cb13b598af1fb8c5342c93c8908d3ccce9e62c669b957",  # before D13
    "609b9a2fa5e6085deb3be898f11cb006c4a953ce3357e2b0ba13daa9ec323a92",  # spendable genesis
)

#: Context that makes a superseded hash a record rather than a claim.
GENESIS_RECORD_CONTEXT = re.compile(
    r"previous|superseded|history|historical|record|was `|earlier|retired|D13|D14|before|"
    r"older|prior|changed|no longer|\u2192|->",
    re.IGNORECASE,
)


def find_stale_genesis(root: pathlib.Path | None = None) -> list[tuple[str, int, str, str]]:
    """A superseded genesis hash quoted without saying it is superseded."""
    root = ROOT if root is None else root
    current = _genesis_hash()
    problems: list[tuple[str, int, str, str]] = []
    for path in markdown_files(root):
        try:
            text = path.read_text(encoding="utf-8")
        except OSError:
            continue
        if is_record(text, path, root):
            continue
        for number, line in enumerate(text.splitlines(), start=1):
            for old in SUPERSEDED_GENESIS:
                if old in line and not GENESIS_RECORD_CONTEXT.search(line):
                    problems.append(
                        (_relative(path, root), number, old[:16] + "...", current[:16] + "...")
                    )
    return problems


def markdown_files(root: pathlib.Path | None = None) -> list[pathlib.Path]:
    """Every markdown file under `root` (the repository by default).

    `root` exists so the checker's own tests can scan a temporary directory instead of writing probe files into
    the repository -- which raced under xdist, since another worker could be mid-scan and see them.
    """
    root = ROOT if root is None else root
    return (
        sorted(root.glob("*.md"))
        + sorted((root / "docs").rglob("*.md"))
        + sorted((root / "site").rglob("*.md"))
    )


def _relative(path: pathlib.Path, root: pathlib.Path) -> str:
    """The path as reported, relative to the scan root when it is inside it."""
    try:
        return path.relative_to(root).as_posix()
    except ValueError:
        return path.as_posix()


def is_record(text: str, path: pathlib.Path, root: pathlib.Path | None = None) -> bool:
    root = ROOT if root is None else root
    try:
        relative = path.relative_to(root).as_posix()
    except ValueError:
        relative = path.name
    if any(relative.startswith(prefix) for prefix in EXEMPT_PATHS):
        return True
    head = "\n".join(text.splitlines()[:12])
    return any(marker in head for marker in RECORD_MARKERS)


def find_stale(root: pathlib.Path | None = None) -> list[tuple[str, int, str, str]]:
    """Every (file, line, token, replacement) where a current document states a superseded value."""
    root = ROOT if root is None else root
    values = _current_values()
    values["wire_2_in_2_out"] = WIRE_2_IN_2_OUT

    problems: list[tuple[str, int, str, str]] = []
    for path in markdown_files(root):
        try:
            text = path.read_text(encoding="utf-8")
        except OSError:
            continue
        if is_record(text, path, root):
            continue
        for number, line in enumerate(text.splitlines(), start=1):
            for token, what in STALE_TOKENS.items():
                if token not in line:
                    continue
                if HISTORICAL_LINE.search(line):
                    continue
                replacement = values.get(what, "?")
                problems.append((_relative(path, root), number, token, replacement))
    return problems



#: The site is the most-read document here, and it quotes figures like every markdown file does.
SITE = ROOT / "site" / "index.html"

#: Absolute links the site uses to point at repository files.
REPO_LINK = re.compile(r"https://github\.com/xhimnijx/Gram/(blob|tree)/main/([A-Za-z0-9_./-]+)")


def site_text(path: pathlib.Path | None = None) -> str:
    """The visible text of the site, so the tags do not hide a stale figure.

    `html.parser` rather than a regex: two rounds of regex fixes were attempts to satisfy a query that keeps being
    right -- a pattern that strips `<script>` is a pattern that eventually meets `<SCRIPT >` or `</script >`. The
    parser handles every spelling by construction, and the text it returns is what a reader would see.
    """
    import html.parser

    class _Text(html.parser.HTMLParser):
        def __init__(self) -> None:
            super().__init__(convert_charrefs=True)
            self.parts: list[str] = []
            self._skip = 0

        def handle_starttag(self, tag, attrs):  # noqa: ARG002 - signature is the stdlib's
            if tag in ("script", "style"):
                self._skip += 1

        def handle_endtag(self, tag):
            if tag in ("script", "style") and self._skip:
                self._skip -= 1

        def handle_data(self, data):
            if not self._skip:
                self.parts.append(data)

    path = SITE if path is None else path
    if not path.exists():
        return ""
    parser = _Text()
    parser.feed(path.read_text(encoding="utf-8"))
    parser.close()
    return "\n".join(parser.parts)


def find_stale_site(path: pathlib.Path | None = None) -> list[tuple[str, int, str, str]]:
    """A stale figure quoted on the site."""
    values = _current_values()
    values["wire_2_in_2_out"] = WIRE_2_IN_2_OUT
    problems: list[tuple[str, int, str, str]] = []
    path = SITE if path is None else path
    for number, line in enumerate(site_text(path).splitlines(), start=1):
        for token, what in STALE_TOKENS.items():
            if token in line and not HISTORICAL_LINE.search(line):
                problems.append(
                    (path.name, number, token, values.get(what, "?"))
                )
    return problems


def find_broken_site_links(path: pathlib.Path | None = None) -> list[tuple[str, str, str]]:
    """A site link naming a repository path that no longer exists.

    The site links to documents by absolute GitHub URL, so a rename breaks the live page without touching the
    site. Resolving against the checkout is the same check the markdown link checker does, one level up.
    """
    path = SITE if path is None else path
    if not path.exists():
        return []
    problems: list[tuple[str, str, str]] = []
    for match in REPO_LINK.finditer(path.read_text(encoding="utf-8")):
        kind, target = match.group(1), match.group(2)
        if target.endswith("/"):
            target = target[:-1]
        local = ROOT / target
        if kind == "blob" and not local.is_file():
            problems.append((path.name, target, "file does not exist"))
        elif kind == "tree" and not local.is_dir():
            problems.append((path.name, target, "directory does not exist"))
    return problems



#: Test files cited as evidence in prose. A document that says "pinned by `tests/test_x.py`" and names a file that does
#: not exist is citing a rumour -- and the markdown link checker cannot see it, because it is a code span.
TEST_PATH = re.compile(r"`(tests/[A-Za-z0-9_.-]+\.py)`")


#: Phrases that assert the estimator has never been run. Current documentation may not say this: it was run on
#: 2026-12-01 and reproduced to the bit on 2026-12-03. Dated records are exempt through `is_record`, which is how the
#: project keeps history without letting it contradict the evidence.
FALSE_NEGATIONS = re.compile(
    r"no estimator run|no lattice estimator has been run|estimator (?:has )?not been run|not yet run here",
    re.IGNORECASE,
)


#: The estimator figures that may only appear with their caveats. `2^153.9` is the headline (the binding relation);
#: `2^158.0` is relation A. Quoting either without "generic" and a band reads as a security level, which it is not.
FIGURE_TOKENS = ("2^153.9", "2^158.0")
CAVEATS = (
    ("generic-attack caveat", re.compile(r"generic", re.IGNORECASE)),
    ("band caveat", re.compile(r"band|\u00b115|\+/-15|15-bit", re.IGNORECASE)),
)


#: `rtx`/`rdv`/`rst`/`rmn` were the public identity before the 2026-12-03 rename to Gram. A current document that
#: shows one teaches a reader an address that does not validate; dated records may keep them.
RETIRED_PREFIX = re.compile(r"\br(?:tx|dv|st|mn)")


def find_retired_prefix(root: pathlib.Path | None = None) -> list[tuple[str, int, str]]:
    """Every current document (or the site) that still shows a retired address prefix."""
    root = ROOT if root is None else root
    problems: list[tuple[str, int, str]] = []

    def inspect(name: str, text: str) -> None:
        for number, line in enumerate(text.splitlines(), start=1):
            match = RETIRED_PREFIX.search(line)
            if match is not None:
                problems.append((name, number, match.group(0)))

    for path in markdown_files(root):
        try:
            text = path.read_text(encoding="utf-8")
        except OSError:
            continue
        if is_record(text, path, root):
            continue
        inspect(_relative(path, root), text)
    inspect("site/index.html", site_text())
    return problems


def find_figure_without_caveat(root: pathlib.Path | None = None) -> list[tuple[str, str]]:
    """Every current document (or the site) that cites an estimator figure without saying what it bounds."""
    root = ROOT if root is None else root
    problems: list[tuple[str, str]] = []

    def inspect(name: str, text: str) -> None:
        if not any(token in text for token in FIGURE_TOKENS):
            return
        for label, pattern in CAVEATS:
            if not pattern.search(text):
                problems.append((name, label))

    for path in markdown_files(root):
        try:
            text = path.read_text(encoding="utf-8")
        except OSError:
            continue
        if is_record(text, path, root):
            continue
        inspect(_relative(path, root), text)

    # The site is people's first view and the place a bare number does the most damage.
    inspect("site/index.html", site_text())
    return problems


#: The closed/open headline in BLOCKED.md, and the PLAN checkboxes it must agree with.
CLOSED_COUNT = re.compile(
    r"(\d+) of (\d+) tracked items are closed\W*\(plus (\d+) milestones, (\d+) of which (?:is|are) met\)"
)
MILESTONE_LINE = re.compile(r"^- \[[ x]\] \*\*M\d+")


def plan_counts(plan_text: str) -> tuple[int, int, int, int]:
    """(tracked_closed, tracked_total, milestones, milestones_met) from PLAN's checkbox lines."""
    lines = plan_text.splitlines()
    items = [line for line in lines if re.match(r"^- \[[ x]\]", line)]
    milestones = [line for line in items if MILESTONE_LINE.match(line)]
    tracked = [line for line in items if not MILESTONE_LINE.match(line)]
    return (
        sum(1 for line in tracked if line.startswith("- [x]")),
        len(tracked),
        len(milestones),
        sum(1 for line in milestones if line.startswith("- [x]")),
    )


def find_stale_closed_count(root: pathlib.Path | None = None) -> list[str]:
    """The headline count does not match the plan it describes."""
    root = ROOT if root is None else root
    plan_path = root / "PLAN.md"
    blocked_path = root / "docs" / "BLOCKED.md"
    if not plan_path.exists() or not blocked_path.exists():
        return []
    plan_text = plan_path.read_text(encoding="utf-8")
    blocked_text = blocked_path.read_text(encoding="utf-8")
    expected = plan_counts(plan_text)
    problems: list[str] = []
    for name, text in (("BLOCKED.md", blocked_text), ("PLAN.md header", plan_text)):
        match = CLOSED_COUNT.search(text)
        if match is None:
            if name == "BLOCKED.md":
                problems.append("BLOCKED.md has no closed/open headline; the plan's state is unstated")
            continue
        stated = tuple(int(group) for group in match.groups())
        if stated != expected:
            problems.append(
                f"{name} says {stated[0]} of {stated[1]} tracked closed (plus {stated[2]} milestones, "
                f"{stated[3]} met); PLAN's checkboxes say {expected[0]} of {expected[1]} "
                f"(plus {expected[2]} milestones, {expected[3]} met)"
            )
    return problems


#: Prose that only makes sense for the retired public-shift construction (P0-1, replaced by P0-1b).
#: A *normative* document that still contains it would lead an implementer to build the retired rule.
RETIRED_CONSTRUCTION = re.compile(
    r"value-adjusted ring|is shifted and has no witness|before the shift|public shift|inhomogeneous module-SIS",
    re.IGNORECASE,
)
NORMATIVE_DOCUMENTS = ("docs/CONSENSUS-SPEC.md", "docs/PAPER.md")


#: An unqualified "128-bit" security claim is unsupported until the F1 decision is signed (BLOCKED.md section 5).
SECURITY_CLAIM = re.compile(
    r"(?:achieves?|delivers?|provides?|gives?|clears?|reaches?|at an?\s+(?:approximately\s+)?)\s*(?:a\s+)?128[- ]bit",
    re.IGNORECASE,
)
SECURITY_CLAIM_QUALIFIER = re.compile(
    r"target|goal|aspir|paper.s claim|projection|paper.s projected|claim|not |no |does not|do not|cannot|"
    r"was |before |floor|unsupported|review found|pre-P0-1b",
    re.IGNORECASE,
)
SECURITY_CLAIM_DOCS = ("docs/ESTIMATOR.md", "docs/CANDIDATE-B-PARAMETERS.md", "docs/STATUS.md",
                       "STATUS.md", "README.md", "site/index.html")


def find_unqualified_security_claims(root: pathlib.Path | None = None) -> list[tuple[str, int, str]]:
    """A live document asserts 128-bit security without the F1 caveat."""
    root = ROOT if root is None else root
    problems = []
    for name in SECURITY_CLAIM_DOCS:
        path = root / name
        if not path.exists():
            continue
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            if SECURITY_CLAIM.search(line) and not SECURITY_CLAIM_QUALIFIER.search(line):
                problems.append((name, number, line.strip()[:140]))
    return problems


def find_retired_construction_prose(root: pathlib.Path | None = None) -> list[tuple[str, int, str]]:
    """A normative document still describes the retired construction as the shipped rule."""
    root = ROOT if root is None else root
    problems = []
    for name in NORMATIVE_DOCUMENTS:
        path = root / name
        if not path.exists():
            continue
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            if RETIRED_CONSTRUCTION.search(line):
                problems.append((name, number, line.strip()[:140]))
    return problems


def find_false_negations(root: pathlib.Path | None = None) -> list[tuple[str, int, str]]:
    """Every current document that still says the estimator has not been run."""
    root = ROOT if root is None else root
    problems: list[tuple[str, int, str]] = []
    for path in markdown_files(root):
        try:
            text = path.read_text(encoding="utf-8")
        except OSError:
            continue
        if is_record(text, path, root):
            continue
        for number, line in enumerate(text.splitlines(), start=1):
            match = FALSE_NEGATIONS.search(line)
            if match is not None:
                problems.append((_relative(path, root), number, match.group(0)))
    return problems


def find_missing_test_paths() -> list[tuple[str, int, str]]:
    """A rejected code span that names a test file which does not exist."""
    problems: list[tuple[str, int, str]] = []
    for path in markdown_files():
        try:
            text = path.read_text(encoding="utf-8")
        except OSError:
            continue
        if is_record(text, path):
            continue
        for number, line in enumerate(text.splitlines(), start=1):
            for match in TEST_PATH.finditer(line):
                target = ROOT / match.group(1)
                if not target.is_file():
                    problems.append((_relative(path, ROOT), number, match.group(1)))
    return problems


def main() -> int:
    problems = find_stale() + find_stale_genesis() + find_stale_site()
    broken_links = find_broken_site_links()
    missing_tests = find_missing_test_paths()
    security_claims = find_unqualified_security_claims()
    retired_construction = find_retired_construction_prose()
    false_negations = find_false_negations()
    uncaveated = find_figure_without_caveat()
    retired = find_retired_prefix()
    stale_count = find_stale_closed_count()
    if stale_count:
        print(f"{len(stale_count)} stale closed-count claim(s):", file=sys.stderr)
        for problem in stale_count:
            print(f"  {problem}", file=sys.stderr)
        return 1

    if retired:
        print(f"{len(retired)} current document line(s) show a retired address prefix:", file=sys.stderr)
        for path, number, token in retired:
            print(f"  {path}:{number}  {token}", file=sys.stderr)
        return 1

    if uncaveated:
        print(
            f"{len(uncaveated)} estimator figure(s) quoted without their caveat:",
            file=sys.stderr,
        )
        for path, label in uncaveated:
            print(f"  {path}: {label} is missing next to 2^153.9/2^158.0", file=sys.stderr)
        return 1

    if security_claims:
        print(f"{len(security_claims)} unqualified 128-bit security claim(s):", file=sys.stderr)
        for name, number, text in security_claims:
            print(f"  {name}:{number}: {text}", file=sys.stderr)
        return 1

    if retired_construction:
        print(f"{len(retired_construction)} retired-construction passage(s) in normative documents:", file=sys.stderr)
        for name, number, text in retired_construction:
            print(f"  {name}:{number}: {text}", file=sys.stderr)
        return 1

    if false_negations:
        print(
            f"{len(false_negations)} document line(s) still claim the estimator has not been run:",
            file=sys.stderr,
        )
        for path, number, phrase in false_negations:
            print(f"  {path}:{number}  {phrase}", file=sys.stderr)
        return 1

    if missing_tests:
        print(f"{len(missing_tests)} document(s) cite a test file that does not exist:", file=sys.stderr)
        for path, number, cited in missing_tests:
            print(f"  {path}:{number}  {cited}", file=sys.stderr)
        return 1

    if broken_links:
        print(f"{len(broken_links)} broken site link(s):", file=sys.stderr)
        for name, target, reason in broken_links:
            print(f"  {name}: {target} ({reason})", file=sys.stderr)
        return 1

    if not problems:
        values = _current_values()
        print(
            "docs are consistent with the code: "
            f"proof {values['proof_bytes']}, tagged {values['tagged_bytes']}, "
            f"protocol {values['protocol_version']}, envelope {values['envelope_version']}, "
            f"B0 {values['b0_classical']}"
        )
        return 0

    print(f"{len(problems)} stale figure(s):", file=sys.stderr)
    for path, number, token, replacement in problems:
        print(f"  {path}:{number}  {token}  ->  {replacement}", file=sys.stderr)
    print(
        "\nEither update the figure, or say in the document (in its first lines) that it is a dated "
        "record -- a number that was true on a date is a record, not a lie.",
        file=sys.stderr,
    )
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
