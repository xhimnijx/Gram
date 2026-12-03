#!/usr/bin/env python3
"""O-10: one release version, in every place that names it (and the tag agrees).

**Why this exists.** The version is written by hand in several files: the Python distribution
metadata, the package itself, the Windows executable's version resource, the release workflow (it
names the wheel's build manifest and the SBOM after the version), the container label and the
citation metadata. A release that bumps one and forgets another produces artefacts whose names,
metadata or SBOM disagree with the package a user installs, and the failure is silent: the build
still succeeds. This script is the mechanical form of `docs/RELEASING.md` §2, so the versioning
scheme is something the tree enforces rather than something a document asks a releaser to remember.

It does **not** decide the version, and it does not create the SBOM: `python
scripts/generate_sbom.py` does that, and its `--check` gate fails if the SBOM for the declared
version is missing or stale.

Usage:
    python scripts/check_release_version.py                 # check the tree's declared version
    python scripts/check_release_version.py --tag v0.2.0    # also require the tag to be v<version>

Exit codes: 0 every declaration agrees, 1 at least one disagrees (printed), 2 the script could not
read its inputs. Standard library only, like the other `scripts/` gates.

Not wired into `release.yml` yet: the workflow files are outside this change's write scope. The
release checklist in `docs/RELEASING.md` calls it, and `tests/test_release_policy.py` runs it, so
it cannot rot; adding the one-line step to `release.yml` is recorded there as outstanding.
"""

from __future__ import annotations

import argparse
import re
import sys
import tomllib
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent

PYPROJECT = Path("pyproject.toml")
PACKAGE_INIT = Path("radix_testnet") / "__init__.py"
VERSION_INFO = Path("packaging") / "version_info.txt"
RELEASE_WORKFLOW = Path(".github") / "workflows" / "release.yml"
REPRODUCIBILITY_DOC = Path("docs") / "REPRODUCIBILITY.md"
DOCKERFILE = Path("Dockerfile")
CITATION = Path("CITATION.cff")
SBOM_DIR = Path("sbom")

SEMVER = re.compile(r"^(?P<major>0|[1-9][0-9]*)\.(?P<minor>0|[1-9][0-9]*)\.(?P<patch>0|[1-9][0-9]*)(?P<pre>[0-9A-Za-z.-]+)?$")


class ToolError(RuntimeError):
    """The script could not read an input (exit 2), not a version mismatch (exit 1)."""


def read(relative: Path) -> str:
    path = REPO_ROOT / relative
    if not path.is_file():
        raise ToolError(f"missing {relative}; the release-version check cannot run")
    return path.read_text(encoding="utf-8")


def declared_version() -> str:
    """The version the Python distribution declares. This is the source of truth."""
    try:
        document = tomllib.loads(read(PYPROJECT))
        version = document["project"]["version"]
    except (KeyError, TypeError) as error:
        raise ToolError(f"{PYPROJECT} has no [project].version: {error!r}") from None
    if not isinstance(version, str) or not SEMVER.match(version):
        raise ToolError(f"{PYPROJECT} version {version!r} is not a semantic version")
    return version


def numeric_version(version: str) -> str:
    """`1.2.3`, `1.2.3rc1` and `1.2.3-alpha.1` all have the numeric base `1.2.3`."""
    match = SEMVER.match(version)
    if match is None:  # declared_version() already refused a non-semver; keep the helper safe
        raise ToolError(f"{version!r} is not a semantic version")
    return f"{match.group('major')}.{match.group('minor')}.{match.group('patch')}"


def pe_version(version: str) -> str:
    """The four-part numeric form a Windows version resource carries."""
    return numeric_version(version) + ".0"


def check_package_version(version: str) -> list[str]:
    text = read(PACKAGE_INIT)
    matches = re.findall(r'^__version__ = "([^"]+)"$', text, re.MULTILINE)
    if not matches:
        return [f"{PACKAGE_INIT} no longer declares __version__"]
    return [
        f"{PACKAGE_INIT} __version__ is {found!r}, expected {version!r}"
        for found in matches
        if found != version
    ]


def check_windows_version_resource(version: str) -> list[str]:
    text = read(VERSION_INFO)
    expected = pe_version(version)
    problems = []
    for field in ("FileVersion", "ProductVersion"):
        found = re.findall(rf"StringStruct\('{field}', '([^']+)'\)", text)
        if not found:
            problems.append(f"{VERSION_INFO} no longer declares {field}")
        for value in found:
            if value != expected:
                problems.append(f"{VERSION_INFO} {field} is {value!r}, expected {expected!r}")
    return problems


def check_release_workflow(version: str) -> list[str]:
    text = read(RELEASE_WORKFLOW)
    problems = []
    for expected, what in (
        (f"radix_core-{version}.build-manifest.json", "the wheel build-manifest asset name"),
        (f"radix-core-{version}.cdx.json", "the SBOM file named in the release notes"),
    ):
        if expected not in text:
            problems.append(f"{RELEASE_WORKFLOW} does not name {expected!r} ({what})")
    # The workflow must still be tag-driven, because that is the published tag convention.
    if not re.search(r'tags:\s*\n\s*-\s*"v\*"', text):
        problems.append(f'{RELEASE_WORKFLOW} is no longer triggered by "v*" tags')
    return problems


def check_sbom(version: str) -> list[str]:
    expected = SBOM_DIR / f"radix-core-{version}.cdx.json"
    if not (REPO_ROOT / expected).is_file():
        return [
            f"{expected} does not exist; the SBOM is generated from the declared version "
            "(run `python scripts/generate_sbom.py`)"
        ]
    if expected.name not in read(REPRODUCIBILITY_DOC):
        return [f"{REPRODUCIBILITY_DOC} does not name {expected} as the SBOM file"]
    return []


def check_container_and_citation(version: str) -> list[str]:
    problems = []
    dockerfile = read(DOCKERFILE)
    label = re.search(r'org\.opencontainers\.image\.version="([^"]+)"', dockerfile)
    if label is None:
        problems.append(f"{DOCKERFILE} has no org.opencontainers.image.version label")
    elif label.group(1) not in (version, numeric_version(version)):
        problems.append(
            f"{DOCKERFILE} image version is {label.group(1)!r}, expected {version!r} "
            f"(or {numeric_version(version)!r} for a pre-release)"
        )
    citation = read(CITATION)
    cited = re.search(r"^version:\s*(\S+)\s*$", citation, re.MULTILINE)
    if cited is None:
        problems.append(f"{CITATION} has no version field")
    elif cited.group(1) != version:
        problems.append(f"{CITATION} version is {cited.group(1)!r}, expected {version!r}")
    return problems


def check_tag(version: str, tag: str) -> list[str]:
    expected = f"v{version}"
    if tag != expected:
        return [
            f"tag {tag!r} does not match the declared version; the convention is v<version>, "
            f"so this release is {expected!r}"
        ]
    return []


def run(tag: str | None = None) -> tuple[list[str], str]:
    """Return (problems, version). Raises ToolError when an input cannot be read."""
    version = declared_version()
    problems: list[str] = []
    problems += check_package_version(version)
    problems += check_windows_version_resource(version)
    problems += check_release_workflow(version)
    problems += check_sbom(version)
    problems += check_container_and_citation(version)
    if tag is not None:
        problems += check_tag(version, tag)
    return problems, version


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--tag",
        default=None,
        help="the release tag about to be pushed, e.g. v0.2.0; it must equal v<declared version>",
    )
    args = parser.parse_args(argv)
    try:
        problems, version = run(args.tag)
    except ToolError as error:
        print(f"[release] ERROR: {error}", file=sys.stderr)
        return 2
    if problems:
        print(f"[release] FAIL: the tree's version declarations disagree with {version!r}:", file=sys.stderr)
        for problem in problems:
            print(f"  - {problem}", file=sys.stderr)
        print(
            "  Every site above must be updated in the same commit; docs/RELEASING.md §2 lists "
            "them and why each exists.",
            file=sys.stderr,
        )
        return 1
    suffix = f" and tag {args.tag!r}" if args.tag is not None else ""
    print(f"[release] OK: every version declaration names {version}{suffix}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
