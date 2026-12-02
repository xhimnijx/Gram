#!/usr/bin/env python3
"""Generate and verify the CycloneDX SBOM for radix-core.

The SBOM is generated from the *locked* dependency set in
``packaging/requirements/*.lock`` - not from whatever happens to be installed on
the developer's machine. That keeps it deterministic, reviewable and cheap to
regenerate on every CI run, and it makes staleness a simple byte comparison:

    python scripts/generate_sbom.py           # rewrite sbom/radix-core-<v>.cdx.json
    python scripts/generate_sbom.py --check   # fail if the committed SBOM is stale

``--check`` detects three kinds of drift:

1. the committed SBOM no longer matches the lock files (a pin changed, a package
   was added/removed, a ``# requires:`` edge changed);
2. the lock files no longer match the dependency declarations in pyproject.toml
   (a dependency was edited without re-pinning);
3. a lock file exists but its SBOM document is missing from sbom/.

The format is CycloneDX 1.5 JSON, which is what ``pip-audit --format
cyclonedx-json`` and most scanners consume. It is written by hand with the
standard library because the alternative - adding cyclonedx-python-lib or
pip-audit to the project's dependency set just to emit a JSON file - is a
dependency the shipped product does not need.

Determinism notes:
* components are sorted by name and every JSON key is sorted;
* the timestamp is pinned to 1980-01-01T00:00:00Z (ZIP minimum) rather than
  "now", so regenerating does not create a diff;
* the serial number is a UUIDv5 derived from the document content.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import tomllib
import uuid
from dataclasses import dataclass
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
PACKAGING_DIR = REPO_ROOT / "packaging"
LOCK_DIR = PACKAGING_DIR / "requirements"
SBOM_DIR = REPO_ROOT / "sbom"

# Deterministic stand-in for "generation time" so the SBOM is reproducible.
SBOM_TIMESTAMP = "1980-01-01T00:00:00Z"
SERIAL_NAMESPACE = uuid.UUID("6f6c5f97-4a52-4a1a-9d0f-8f0d0c0b0a09")


@dataclass(frozen=True)
class Pinned:
    name: str
    version: str
    marker: str | None
    requires: tuple[str, ...]

    @property
    def canonical_name(self) -> str:
        return canonicalise(self.name)

    @property
    def purl(self) -> str:
        return f"pkg:pypi/{self.canonical_name}@{self.version}"


@dataclass(frozen=True)
class Group:
    key: str
    lock_file: str
    scope: str
    description: str


GROUPS: tuple[Group, ...] = (
    Group(
        key="runtime",
        lock_file="runtime.lock",
        scope="required",
        description="shipped in the wheel and the PyInstaller executable",
    ),
    Group(
        key="build",
        lock_file="build.lock",
        scope="excluded",
        description="build toolchain, not shipped in the product",
    ),
    Group(
        key="test",
        lock_file="test.lock",
        scope="excluded",
        description="test toolchain, not shipped in the product",
    ),
)


def canonicalise(name: str) -> str:
    """PEP 503 name normalisation (avoids needing packaging.utils)."""
    return re.sub(r"[-_.]+", "-", name).lower()


def product_metadata() -> dict[str, str]:
    with (REPO_ROOT / "pyproject.toml").open("rb") as handle:
        pyproject = tomllib.load(handle)
    project = pyproject["project"]
    return {
        "name": project["name"],
        "version": project["version"],
        "requires_python": project.get("requires-python", ""),
        "license": project.get("license", ""),
        "build_requires": " ".join(pyproject["build-system"]["requires"]),
    }


def parse_lock(path: Path) -> list[Pinned]:
    """Parse ``name==version[; marker]  # requires: a, b`` lines."""
    pinned: list[Pinned] = []
    for raw in path.read_text(encoding="utf-8").splitlines():
        raw = raw.lstrip("\ufeff")  # tolerate an editor that writes a UTF-8 BOM
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        code, _, comment = raw.partition("#")
        code = code.strip()
        if not code:
            continue
        requires: tuple[str, ...] = ()
        match = re.search(r"requires:\s*(.+)$", comment.strip())
        if match:
            requires = tuple(
                canonicalise(part.strip())
                for part in match.group(1).split(",")
                if part.strip()
            )
        marker = None
        if ";" in code:
            code, marker = (part.strip() for part in code.split(";", 1))
        if "==" not in code:
            raise SystemExit(f"{path}: not an exact pin: {raw!r}")
        name, version = (part.strip() for part in code.split("==", 1))
        pinned.append(Pinned(name=name, version=version, marker=marker, requires=requires))
    if not pinned:
        raise SystemExit(f"{path}: no pinned dependencies")
    names = [entry.canonical_name for entry in pinned]
    if len(names) != len(set(names)):
        raise SystemExit(f"{path}: duplicate dependency names")
    return sorted(pinned, key=lambda entry: entry.canonical_name)


def load_locks() -> dict[str, list[Pinned]]:
    locks: dict[str, list[Pinned]] = {}
    for group in GROUPS:
        path = LOCK_DIR / group.lock_file
        if not path.is_file():
            raise SystemExit(f"missing lock file: {path}")
        entries = parse_lock(path)
        known = {entry.canonical_name for entry in entries}
        for entry in entries:
            for dependency in entry.requires:
                if dependency not in known:
                    raise SystemExit(
                        f"{path.name}: {entry.name} requires {dependency!r}, "
                        "which is not pinned in the same lock file"
                    )
        locks[group.key] = entries
    return locks


def lock_digest(entries: list[Pinned]) -> str:
    """Hash of the semantic content of a lock file (comments do not count)."""
    payload = [
        {
            "name": entry.canonical_name,
            "version": entry.version,
            "marker": entry.marker,
            "requires": list(entry.requires),
        }
        for entry in entries
    ]
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(raw).hexdigest()


def _component(entry: Pinned, group: Group) -> dict[str, object]:
    properties = [
        {"name": "radix:dependency-group", "value": group.key},
        {"name": "radix:group-scope", "value": group.description},
    ]
    if entry.marker:
        properties.append({"name": "radix:environment-marker", "value": entry.marker})
    component: dict[str, object] = {
        "type": "library",
        "bom-ref": entry.purl,
        "name": entry.name,
        "version": entry.version,
        "scope": group.scope,
        "purl": entry.purl,
        "properties": properties,
    }
    return component


def build_document() -> dict[str, object]:
    product = product_metadata()
    locks = load_locks()

    components: list[dict[str, object]] = []
    dependency_map: dict[str, list[str]] = {}
    lock_properties: list[dict[str, str]] = []
    for group in GROUPS:
        entries = locks[group.key]
        lock_properties.append(
            {
                "name": f"radix:lock:{group.lock_file}:sha256",
                "value": lock_digest(entries),
            }
        )
        # Build the full name -> component index first, so an edge is not lost
        # when a dependency sorts after the component that requires it.
        by_name = {entry.canonical_name: entry for entry in entries}
        for entry in entries:
            components.append(_component(entry, group))
            dependency_map[entry.purl] = [
                by_name[dependency].purl
                for dependency in entry.requires
                if dependency in by_name
            ]

    root_ref = f"{product['name']}@{product['version']}"
    dependency_map[root_ref] = [
        entry.purl for entry in locks["runtime"]
    ]

    document: dict[str, object] = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {
            "timestamp": SBOM_TIMESTAMP,
            # CycloneDX 1.5's legacy tool array; the object/component form only
            # exists from 1.6 onwards.
            "tools": [
                {
                    "vendor": "radix",
                    "name": "radix-sbom-generator",
                    "version": "1",
                }
            ],
            "component": {
                "type": "application",
                "bom-ref": root_ref,
                "name": product["name"],
                "version": product["version"],
            },
            "properties": [
                {"name": "radix:python-requires", "value": product["requires_python"]},
                {"name": "radix:build-requires", "value": product["build_requires"]},
                *lock_properties,
            ],
        },
        "components": sorted(components, key=lambda item: str(item["bom-ref"])),
        "dependencies": [
            {"ref": ref, "dependsOn": sorted(dependency_map[ref])}
            for ref in sorted(dependency_map)
        ],
    }
    digest = hashlib.sha256(
        json.dumps(document, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()
    document["serialNumber"] = f"urn:uuid:{uuid.uuid5(SERIAL_NAMESPACE, digest)}"
    return document


def render(document: dict[str, object]) -> str:
    return json.dumps(document, indent=2, sort_keys=True, ensure_ascii=False) + "\n"


def output_path() -> Path:
    product = product_metadata()
    return SBOM_DIR / f"{product['name']}-{product['version']}.cdx.json"


def _declared_pins(pyproject_path: Path) -> dict[str, dict[str, str]]:
    """Return the exact pins declared in pyproject.toml, by dependency group."""
    with pyproject_path.open("rb") as handle:
        pyproject = tomllib.load(handle)
    project = pyproject["project"]
    declared: dict[str, dict[str, str]] = {"runtime": {}, "test": {}, "build": {}}
    for requirement in project.get("dependencies", []):
        name, separator, version = requirement.partition("==")
        if not separator:
            raise SystemExit(
                f"pyproject.toml: runtime dependency {requirement!r} is not `==`-pinned. "
                "O-1 requires runtime dependencies to be pinned."
            )
        declared["runtime"][canonicalise(name.strip())] = version.strip()
    for requirement in project.get("optional-dependencies", {}).get("test", []):
        name, separator, version = requirement.partition("==")
        if separator:
            declared["test"][canonicalise(name.strip())] = version.strip()
    for requirement in pyproject["build-system"]["requires"]:
        name, separator, version = requirement.partition("==")
        if separator:
            declared["build"][canonicalise(name.strip())] = version.strip()
    return declared


def check_pins_against_locks() -> list[str]:
    """Detect pyproject/lock drift that regenerating the SBOM would hide."""
    problems: list[str] = []
    locks = load_locks()
    declared = _declared_pins(REPO_ROOT / "pyproject.toml")
    for group_key, group in ((group.key, group) for group in GROUPS):
        lock_names = {entry.canonical_name for entry in locks[group_key]}
        for name, version in declared.get(group_key, {}).items():
            if name not in lock_names:
                problems.append(
                    f"pyproject.toml declares {name}=={version} in group {group_key!r} "
                    f"but {group.lock_file} does not pin it"
                )
                continue
            locked = {entry.canonical_name: entry.version for entry in locks[group_key]}[name]
            if locked != version:
                problems.append(
                    f"pyproject.toml declares {name}=={version} but {group.lock_file} "
                    f"pins {name}=={locked}"
                )
    runtime_declared = declared.get("runtime", {})
    transitive = {
        dependency
        for entry in locks["runtime"]
        for dependency in entry.requires
    }
    for entry in locks["runtime"]:
        if entry.canonical_name in runtime_declared:
            continue
        # Transitive dependencies are allowed not to appear in pyproject.toml,
        # but they must be reachable from a `# requires:` edge in the lock file.
        if entry.canonical_name in transitive:
            continue
        problems.append(
            f"{LOCK_DIR / 'runtime.lock'} pins {entry.name}=={entry.version}, which is "
            "neither declared in pyproject.toml nor depended on by a pinned runtime package"
        )
    return problems


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--check",
        action="store_true",
        help="verify the committed SBOM and pins are current instead of writing",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=None,
        help="write to this path instead of sbom/<name>-<version>.cdx.json (debugging)",
    )
    args = parser.parse_args(argv)

    document = build_document()
    rendered = render(document)
    target = args.output.resolve() if args.output else output_path()

    if not args.check:
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(rendered, encoding="utf-8", newline="\n")
        print(f"[sbom] wrote {target.relative_to(REPO_ROOT)}")
        print(f"[sbom] {len(document['components'])} components, serial {document['serialNumber']}")
        return 0

    problems = check_pins_against_locks()
    if not target.is_file():
        problems.append(
            f"missing {target.relative_to(REPO_ROOT)}; run `python scripts/generate_sbom.py`"
        )
    else:
        committed = target.read_text(encoding="utf-8")
        if committed != rendered:
            problems.append(
                f"{target.relative_to(REPO_ROOT)} is stale; run "
                "`python scripts/generate_sbom.py` and commit the result"
            )
    if problems:
        for problem in problems:
            print(f"[sbom] FAIL: {problem}", file=sys.stderr)
        return 1
    print(f"[sbom] OK: {target.relative_to(REPO_ROOT)} matches the locked dependency set")
    return 0


if __name__ == "__main__":
    sys.exit(main())
