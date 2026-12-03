#!/usr/bin/env python3
"""Generate ``sdk/python/radix_sdk/generated_client.py`` from the OpenAPI document.

PLAN A-1's SDK clause: the Python client is **generated**, not hand-written. The
generator reads ``docs/rpc/v1.openapi.json`` (itself generated from
``radix_testnet/node.py::RPC_V1_ROUTES`` by ``scripts/generate_rpc_spec.py``) and
emits one method per route/method pair, named from the document's ``operationId``.

The generated class subclasses the existing hand-written transport
(``radix_sdk.client.RadixClient``), so it inherits -- rather than reimplements --
the behaviour that must not be generated ad hoc: bearer-token handling (including a
callable token for rotation), the refusal to send a token over cleartext to a
non-loopback host, TLS verification, typed errors, 429 retry with ``Retry-After``,
and pagination plumbing. The generated file is therefore methods and constants
only; it adds no dependency and no second transport.

Honesty boundaries, identical to the schema's: request parameter schemas are
descriptive for POST bodies (a ``Mapping`` is passed through), so this generator
does not invent typed request fields the node does not enforce. ``limit`` and
``cursor`` *are* validated by the node and are typed here. A 200 body that is not
JSON (``GET /rpc/v1/metrics`` is Prometheus text) returns ``str``.

Usage::

    python scripts/generate_rpc_sdk.py           # write the generated module
    python scripts/generate_rpc_sdk.py --check   # fail if the committed module is stale

Both this script and the spec generator are byte-deterministic: no timestamps, no
environment data, sorted operations. The drift gate is ``tests/test_rpc_codegen.py``.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import textwrap
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SPEC_PATH = REPO_ROOT / "docs" / "rpc" / "v1.openapi.json"
SDK_PATH = REPO_ROOT / "sdk" / "python" / "radix_sdk" / "generated_client.py"
GENERATED_BY = "scripts/generate_rpc_sdk.py"
SPEC_GENERATOR = "scripts/generate_rpc_spec.py"
SOURCE_OF_TRUTH = "radix_testnet/node.py::RPC_V1_ROUTES"
CONTRACT_DOCUMENT = "docs/RPC.md"
MAX_LINE = 88

#: Every HTTP method this generator understands. Anything else in the document is
#: a schema the SDK cannot honestly represent as a method and must fail loudly.
HTTP_METHODS = ("get", "post", "put", "patch", "delete", "head", "options")

#: JSON Schema type -> Python annotation, for validated scalar parameters only.
SCALAR_TYPES = {
    "string": "str",
    "integer": "int",
    "number": "float",
    "boolean": "bool",
}

#: A generated method name must be a legal Python identifier and lowercase, so the
#: same names work in other languages' generators.
IDENTIFIER = re.compile(r"^[a-z][a-z0-9_]*$")

MAPPING = "Mapping[str, Any]"


# --------------------------------------------------------------------- the spec


def load_spec() -> tuple[dict, str]:
    """Read and sanity-check the OpenAPI document, and return ``(spec, sha256)``.

    This is deliberately strict: the generator is only allowed to consume the
    document the spec generator writes. If a hand-written or hand-edited OpenAPI
    document is pointed at it, the provenance marker and structural checks fail
    instead of silently producing a client for a contract the node does not serve.
    """
    if not SPEC_PATH.is_file():
        raise SystemExit(
            f"missing {SPEC_PATH}; run `python {SPEC_GENERATOR}` first"
        )
    raw = SPEC_PATH.read_bytes()
    digest = hashlib.sha256(raw).hexdigest()
    try:
        spec = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as error:
        raise SystemExit(f"{SPEC_PATH} is not JSON: {error}") from error
    if not str(spec.get("openapi", "")).startswith("3.1"):
        raise SystemExit(
            f"{SPEC_PATH}: expected an OpenAPI 3.1 document, got openapi={spec.get('openapi')!r}"
        )
    extension = spec.get("x-gram-spec")
    if not isinstance(extension, dict):
        raise SystemExit(
            f"{SPEC_PATH} has no x-gram-spec provenance section; regenerate it with "
            f"`python {SPEC_GENERATOR}`"
        )
    if extension.get("generated_by") != SPEC_GENERATOR:
        raise SystemExit(
            f"{SPEC_PATH}: x-gram-spec.generated_by is {extension.get('generated_by')!r}, "
            f"expected {SPEC_GENERATOR!r}"
        )
    if extension.get("source_of_truth") != SOURCE_OF_TRUTH:
        raise SystemExit(
            f"{SPEC_PATH}: x-gram-spec.source_of_truth is "
            f"{extension.get('source_of_truth')!r}, expected {SOURCE_OF_TRUTH!r}"
        )
    paths = spec.get("paths")
    if not isinstance(paths, dict) or not paths:
        raise SystemExit(f"{SPEC_PATH}: paths is missing or empty")
    return spec, digest


def operations(spec: dict) -> list[dict]:
    """Every operation in the document, in a deterministic order.

    Sorted by ``(path, method)`` so regeneration is byte-identical regardless of
    the dictionary order a JSON parser happened to produce.
    """
    found = []
    for path in sorted(spec["paths"]):
        item = spec["paths"][path]
        if not isinstance(item, dict):
            raise SystemExit(f"{SPEC_PATH}: paths[{path!r}] is not an object")
        for method in sorted(item):
            normalized = method.lower()
            if normalized not in HTTP_METHODS:
                raise SystemExit(
                    f"{SPEC_PATH}: paths[{path!r}][{method!r}] is not an HTTP method "
                    f"this generator understands ({', '.join(HTTP_METHODS)})"
                )
            operation = item[method]
            _validate_operation(path, normalized.upper(), operation)
            found.append(
                {
                    "method": normalized.upper(),
                    "path": path,
                    "operation": operation,
                    "name": operation["operationId"],
                }
            )
    if not found:
        raise SystemExit(f"{SPEC_PATH}: no operations")
    return found


#: The only query parameters the generated client types. Both are validated by the
#: node, which is why typing them is honest; a new query parameter in the contract
#: must be added here (with a Python annotation) before the spec can describe it.
SCALAR_PARAMETER_NAMES = frozenset({"limit", "cursor"})


def _validate_operation(path: str, method: str, operation: dict) -> None:
    """Refuse a document the generated client could not represent honestly."""
    if not isinstance(operation, dict):
        raise SystemExit(f"{SPEC_PATH}: {method} {path} is not an operation object")
    if "{" in path or "}" in path:
        raise SystemExit(
            f"{SPEC_PATH}: {method} {path} uses a path template; this generator only "
            "handles fixed paths (the /rpc/v1 contract has no path parameters)"
        )
    name = operation.get("operationId")
    if not isinstance(name, str) or not IDENTIFIER.match(name):
        raise SystemExit(
            f"{SPEC_PATH}: {method} {path} has operationId {name!r}, which is not a "
            "lowercase Python identifier"
        )
    responses = operation.get("responses")
    if not isinstance(responses, dict) or "200" not in responses:
        raise SystemExit(f"{SPEC_PATH}: {method} {path} has no 200 response")
    parameters = operation.get("parameters", [])
    if not isinstance(parameters, list):
        raise SystemExit(f"{SPEC_PATH}: {method} {path} parameters is not a list")
    for parameter in parameters:
        if not isinstance(parameter, dict):
            raise SystemExit(f"{SPEC_PATH}: {method} {path} has a non-object parameter")
        if parameter.get("in") != "query":
            raise SystemExit(
                f"{SPEC_PATH}: {method} {path} parameter {parameter.get('name')!r} is "
                "not a query parameter; this generator only handles query parameters"
            )
        if parameter.get("name") not in SCALAR_PARAMETER_NAMES:
            raise SystemExit(
                f"{SPEC_PATH}: {method} {path} parameter {parameter.get('name')!r} is "
                "not one of the contract's typed query parameters "
                f"({', '.join(sorted(SCALAR_PARAMETER_NAMES))}); add support before "
                "describing it here"
            )


def parameter_annotation(parameter: dict) -> str:
    """The Python annotation for one validated scalar query parameter."""
    schema = parameter.get("schema") or {}
    annotation = SCALAR_TYPES.get(schema.get("type"))
    if annotation is None:
        raise SystemExit(
            f"{SPEC_PATH}: query parameter {parameter.get('name')!r} has no scalar "
            f"schema type (got {schema.get('type')!r}); the generated client cannot "
            "type it"
        )
    return annotation


def return_annotation(operation: dict) -> str:
    """The Python return annotation for one operation, from its 200 body type."""
    content = (operation.get("responses") or {}).get("200", {}).get("content") or {}
    if "application/json" in content:
        return "dict[str, Any]"
    if content:
        # e.g. Prometheus text on /rpc/v1/metrics: the existing transport returns
        # the decoded body verbatim, which for text is a str.
        return "str"
    raise SystemExit(
        f"{SPEC_PATH}: operation {operation.get('operationId')!r} has no 200 content"
    )


# ---------------------------------------------------------------- source render


def _docstring(paragraphs: list[str]) -> list[str]:
    """Render a method docstring, wrapped and safe for a triple-quoted literal."""
    indent = "        "
    wrapped: list[list[str]] = []
    for paragraph in paragraphs:
        safe = paragraph.replace("\\", "\\\\").replace('"""', '\\"\\"\\"')
        wrapped.append(textwrap.wrap(safe, width=MAX_LINE - len(indent)) or [""])
    lines = [indent + '"""' + wrapped[0][0]]
    lines.extend(indent + line for line in wrapped[0][1:])
    for paragraph in wrapped[1:]:
        lines.append("")
        lines.extend(indent + line for line in paragraph)
    lines.append(indent + '"""')
    return lines


def _docstring_paragraphs(element: dict, route_summary: str, method: str, path: str) -> list[str]:
    """What a generated method's docstring says: route, auth, paging and coverage."""
    paragraphs = [f"{method} {path} -- {route_summary}."]
    if element["operation"].get("security"):
        paragraphs.append(
            "Requires the bearer token: this client sends the token it was constructed "
            "with under ``Authorization: Bearer <token>``. A node with no token "
            "configured answers ``503 auth_not_configured`` (docs/RPC.md section 3)."
        )
    else:
        paragraphs.append(
            "This is the only route answered without a token: no credential is needed "
            "(docs/RPC.md section 2)."
        )
    if element["operation"].get("x-gram-paginated"):
        paragraphs.append(
            "Paginated: ``limit`` and ``cursor`` are validated by the node; pass the "
            "previous reply's ``page['next_cursor']`` back verbatim and stop when "
            "``page['has_more']`` is false (docs/RPC.md section 7)."
        )
    if method == "POST":
        section = "section 8 (section 8.1 for this route)" if path.endswith("/replace") else "section 8"
        paragraphs.append(
            "The request body is the JSON object documented for this route in docs/RPC.md "
            f"{section}; pass it as a mapping, or ``None`` for an empty object."
        )
    if return_annotation(element["operation"]) == "str":
        paragraphs.append(
            "The 200 body is Prometheus text, not JSON; refusals still use the JSON error "
            "envelope. The metric set and names are documented in docs/O-4-MONITORING.md "
            "and docs/RPC.md section 8 -- descriptive, not schema-validated by the node."
        )
    else:
        paragraphs.append(
            "The 200 body is descriptive, not schema-validated by the node; the documented "
            "shape is in docs/RPC.md section 8."
        )
    return paragraphs


def render_signature(name: str, signature: list[str], return_type: str) -> list[str]:
    """One method signature, wrapped if it would be too long for a readable line."""
    one_line = f"    def {name}({', '.join(signature)}) -> {return_type}:"
    if len(one_line) <= MAX_LINE:
        return [one_line]
    # Split the parameter list over lines; the trailing return annotation stays on the
    # closing line. This keeps generated code readable and diff-friendly.
    lines = [f"    def {name}("]
    current = "        "
    for index, parameter in enumerate(signature):
        piece = parameter + (", " if index + 1 < len(signature) else "")
        if len(current) + len(piece) > MAX_LINE:
            lines.append(current.rstrip())
            current = "        "
        current += piece
    lines.append(current.rstrip())
    lines.append(f"    ) -> {return_type}:")
    return lines


def render_method(element: dict) -> str:
    """The source text of one generated method."""
    method = element["method"]
    path = element["path"]
    name = element["name"]
    operation = element["operation"]
    parameters = list(operation.get("parameters") or [])
    query_names = [parameter["name"] for parameter in parameters]

    signature = ["self"]
    keyword_only = []
    for parameter in parameters:
        annotation = parameter_annotation(parameter)
        keyword_only.append(f"{parameter['name']}: {annotation} | None = None")
    body_parameter = method == "POST"
    if body_parameter:
        if keyword_only:
            keyword_only.append(f"body: {MAPPING} | None = None")
        else:
            signature.append(f"body: {MAPPING} | None = None")
    if keyword_only:
        signature.append("*")
        signature.extend(keyword_only)
    return_type = return_annotation(operation)

    lines = render_signature(name, signature, return_type)
    lines.extend(_docstring(_docstring_paragraphs(element, operation.get("summary", ""), method, path)))

    call_parts = [f'"{method}"', f'"{path}"']
    if query_names:
        pairs = ", ".join(f'"{parameter}": {parameter}' for parameter in query_names)
        call_parts.append(f"params={{{pairs}}}")
    if body_parameter:
        call_parts.append("json_body={} if body is None else dict(body)")
    one_line = "        return self.request(" + ", ".join(call_parts) + ").payload"
    if len(one_line) <= MAX_LINE:
        lines.append(one_line)
    else:
        lines.append("        return self.request(")
        lines.append("            " + ", ".join(call_parts[:2]) + ",")
        lines.extend("            " + part + "," for part in call_parts[2:])
        lines.append("        ).payload")
    return "\n".join(lines)


def render_module(spec: dict, digest: str, found: list[dict]) -> str:
    """The whole ``generated_client.py`` module as text."""
    extension = spec["x-gram-spec"]
    keys = [f'("{element["method"]}", "{element["path"]}")' for element in found]
    width = max(len(key) + 1 for key in keys)
    mapping_lines = [
        f"    {(key + ':'):<{width}} {json.dumps(element['name'])},"  # JSON string == Python literal
        for key, element in zip(keys, found)
    ]

    header = f'''"""Generated Python client for the Gram testnet ``/rpc/v1`` contract.

DO NOT EDIT: this module is generated by ``{GENERATED_BY}`` from
``docs/rpc/v1.openapi.json``, which is generated by ``{SPEC_GENERATOR}`` from
``{SOURCE_OF_TRUTH}``. Regenerate both with::

    python {SPEC_GENERATOR}
    python {GENERATED_BY}

``--check`` fails if either committed file is stale; the drift gate is
``tests/test_rpc_codegen.py``.

One method exists per route/method pair in the frozen contract
(``{CONTRACT_DOCUMENT}``), named from the OpenAPI ``operationId``. The class
subclasses :class:`radix_sdk.client.RadixClient`, so bearer-token handling, the
TLS/cleartext check, typed errors, 429 retries and pagination plumbing are the
existing hand-written transport; only the route methods are generated.

``GENERATED_METHODS`` maps each contract ``(method, path)`` to its generated method
name, so a caller (or the drift gate) can enumerate exactly what this file covers.
"""

from __future__ import annotations

from typing import Any, Mapping

from .client import RadixClient

__all__ = ["GENERATED_METHODS", "GeneratedRpcClient"]

#: The generator and the schema this module was generated from.
GENERATED_BY = "{GENERATED_BY}"
OPENAPI_SPEC = "docs/rpc/v1.openapi.json"
#: SHA-256 of the exact bytes of ``docs/rpc/v1.openapi.json`` this module was generated
#: from; a stale pair is refused by ``{GENERATED_BY} --check``.
SPEC_SHA256 = "{digest}"
#: The integer contract version (``node.py::RPC_VERSION``) the schema describes.
CONTRACT_VERSION = {int(extension["contract"]["version"])}

#: ``(HTTP method, path) -> generated method name``, one entry per route/method pair
#: in the contract. Keys are the same pairs ``RPC_V1_ROUTES`` expands to.
GENERATED_METHODS: dict[tuple[str, str], str] = {{
{chr(10).join(mapping_lines)}
}}


class GeneratedRpcClient(RadixClient):
    """A ``RadixClient`` with one generated method per ``/rpc/v1`` operation.

    Construct it exactly like :class:`radix_sdk.client.RadixClient` -- the
    constructor is inherited, including the token file/environment helpers,
    ``ssl_context`` and ``max_retries``::

        client = GeneratedRpcClient("http://127.0.0.1:8642", token="...")
        status = client.get_status()
        page = client.get_blocks(limit=50)

    Every refusal raises the typed errors from ``radix_sdk.errors``; every 200 body
    is the decoded JSON object (or, for ``GET /rpc/v1/metrics``, the Prometheus text).
    The response schemas are descriptive, not validated by the node: see
    ``{CONTRACT_DOCUMENT}``.
    """
'''
    method_blocks = [render_method(element) for element in found]
    return header + "\n" + "\n\n".join(method_blocks) + "\n"


# ----------------------------------------------------------------------- output


def generate() -> tuple[str, int]:
    """Build the generated module text and return ``(text, operation_count)``."""
    spec, digest = load_spec()
    found = operations(spec)
    names = [element["name"] for element in found]
    if len(names) != len(set(names)):
        duplicates = sorted({name for name in names if names.count(name) > 1})
        raise SystemExit(f"{SPEC_PATH}: duplicate operationIds: {duplicates}")
    extension = spec["x-gram-spec"]
    expected_count = extension.get("operation_count")
    if expected_count is not None and expected_count != len(found):
        raise SystemExit(
            f"{SPEC_PATH}: x-gram-spec.operation_count says {expected_count}, but "
            f"{len(found)} operations are present; regenerate the spec"
        )
    rendered = render_module(spec, digest, found)
    try:
        compile(rendered, str(SDK_PATH), "exec")
    except SyntaxError as error:  # pragma: no cover - a generator bug, not a data state
        raise SystemExit(f"generated source does not compile: {error}") from error
    return rendered, len(found)


def display_path(path: Path) -> str:
    """A path relative to the repository when possible, for readable messages."""
    try:
        return str(path.relative_to(REPO_ROOT))
    except ValueError:
        return str(path)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--check",
        action="store_true",
        help="verify the committed generated client is current instead of writing it",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=None,
        help="write to this path instead of sdk/python/radix_sdk/generated_client.py",
    )
    args = parser.parse_args(argv)

    rendered, operation_count = generate()
    target = args.output.resolve() if args.output is not None else SDK_PATH

    if not args.check:
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(rendered, encoding="utf-8", newline="\n")
        print(f"[rpc-sdk] wrote {display_path(target)}")
        print(
            f"[rpc-sdk] {operation_count} generated methods from "
            f"{display_path(SPEC_PATH)}"
        )
        return 0

    if not target.is_file():
        print(
            f"[rpc-sdk] FAIL: missing {display_path(target)}; run `python {GENERATED_BY}`",
            file=sys.stderr,
        )
        return 1
    committed = target.read_text(encoding="utf-8")
    if committed != rendered:
        print(
            f"[rpc-sdk] FAIL: {display_path(target)} is stale or was edited by hand; run "
            f"`python {GENERATED_BY}` (and `python {SPEC_GENERATOR}` if the spec "
            "changed) and commit the result",
            file=sys.stderr,
        )
        return 1
    print(
        f"[rpc-sdk] OK: {display_path(target)} is current "
        f"({operation_count} generated methods)"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
