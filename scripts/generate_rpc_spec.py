#!/usr/bin/env python3
"""Generate the OpenAPI 3.1 document for the frozen ``/rpc/v1`` contract (PLAN A-1).

The machine-readable half of the A-1 deliverable: the same routes, methods,
authentication requirements, pagination parameters and shared error responses that
``docs/RPC.md`` states in prose, emitted as an OpenAPI document that an SDK
generator can consume. The SDK at ``sdk/python/radix_sdk/generated_client.py`` is
generated from *this file's output* by ``scripts/generate_rpc_sdk.py``; nothing in
the SDK is hand-written.

The route list is **imported** from ``radix_testnet/node.py::RPC_V1_ROUTES``,
which is the single source of truth for dispatch, the descriptor, the prose
document and this schema. There is deliberately no second route list here: the
generator walks the table and fails if an operation cannot be named unambiguously.

What this document claims, and what it does not:

* **Validated by the node** (and therefore stated precisely): the route/method
  set, the bearer-token requirement per route, the ``limit``/``cursor`` query
  parameters on paginated routes (their range and cursor limit are enforced by
  ``rpc_page_params``), the media type of each 200 body, and the shared
  ``401``/``429``/``503`` error responses.
* **Descriptive only**: 200 response bodies and POST request-body field shapes.
  The node documents those shapes (``docs/RPC.md`` sections 7, 8) and does not
  validate responses against a JSON Schema, so the schema objects here are
  described as descriptive, not presented as enforcement.

Usage::

    python scripts/generate_rpc_spec.py           # write docs/rpc/v1.openapi.json
    python scripts/generate_rpc_spec.py --check   # fail if the committed file is stale

The output is deterministic (sorted keys, no timestamps), so ``--check`` is a
byte comparison and a regeneration that changes nothing produces no diff.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from radix_testnet import node as N  # noqa: E402 - after the sys.path setup above

SPEC_PATH = REPO_ROOT / "docs" / "rpc" / "v1.openapi.json"
GENERATED_BY = "scripts/generate_rpc_spec.py"
SDK_GENERATOR = "scripts/generate_rpc_sdk.py"
SOURCE_OF_TRUTH = "radix_testnet/node.py::RPC_V1_ROUTES"
CONTRACT_DOCUMENT = "docs/RPC.md"
OPENAPI_VERSION = "3.1.0"
BANNER = "TESTNET - NO VALUE - NO SECURITY CLAIM"

#: The HTTP methods the versioned surface dispatches. ``rpc_serve_v1`` answers
#: anything else with ``405``; an SWE-generation failure here is deliberate rather
#: than silently writing a route the node will not serve.
HTTP_METHODS = ("GET", "POST")

JSON = "application/json"

#: Header objects repeated on every response. The node sends these on every
#: ``/rpc/v1`` reply (``node.py::rpc_send`` and ``rpc_serve_v1``), including
#: refusals: the contract version, the request id, and the budget the request
#: consumed. They are defined once under ``components.headers`` and referenced.
COMMON_HEADER_REFS = (
    "X-Radix-RPC-Version",
    "X-Request-Id",
    "RateLimit-Limit",
    "RateLimit-Remaining",
    "RateLimit-Reset",
    "RateLimit-Policy",
    "RateLimit-Scope",
)

#: The route table's optional ``content_type`` names the 200 body's media type for
#: a route whose body is not JSON. Anything else is JSON.
DEFAULT_CONTENT_TYPE = JSON


def public_path(suffix: str) -> str:
    """The path of a route on the versioned surface (``""`` is the descriptor)."""
    return f"{N.RPC_ROOT}{N.RPC_CURRENT}{suffix}"


def operation_id(method: str, suffix: str) -> str:
    """A stable, unique method name for one route/method pair.

    The SDK generator uses this name verbatim, so it is part of the schema: the
    root operation is ``get_descriptor`` and the rest are ``<verb>_<path segments>``
    (``get_status``, ``post_addressbook``, ...).
    """
    if not suffix:
        return f"{method.lower()}_descriptor"
    tail = suffix.strip("/").replace("/", "_").replace("-", "_")
    return f"{method.lower()}_{tail}"


def route_response_type(route: dict) -> str:
    """The 200 body media type of a route, as the route table states it."""
    return route.get("content_type", DEFAULT_CONTENT_TYPE)


# --------------------------------------------------------------------- headers


def _headers(*extra: str) -> dict:
    """The common response headers, plus named extras (e.g. ``Retry-After``)."""
    headers = {
        f"{name}": {"$ref": f"#/components/headers/{name}"} for name in COMMON_HEADER_REFS
    }
    for name in extra:
        headers[name] = {"$ref": f"#/components/headers/{name}"}
    return headers


def build_component_headers() -> dict:
    """Definitions for every response header this contract promises."""
    return {
        "X-Radix-RPC-Version": {
            "description": (
                "The integer contract version (X-Radix-RPC-Version), currently "
                f"{N.RPC_VERSION}. It is on every /rpc/v1 reply, including refusals."
            ),
            "schema": {"type": "integer", "const": N.RPC_VERSION},
        },
        "X-Request-Id": {
            "description": (
                "A per-request identifier (16 hex characters). It also appears in the "
                "node's JSONL log for refusals and rate limits, so a support report can "
                "be correlated with a log line. It is not a nonce and carries no order "
                "or replay meaning."
            ),
            "schema": {"type": "string", "minLength": 1, "maxLength": 64},
        },
        "RateLimit-Limit": {
            "description": "Requests per 60-second window for the scope that just consumed a request.",
            "schema": {"type": "integer", "minimum": 1},
        },
        "RateLimit-Remaining": {
            "description": "Whole requests left in that bucket after this request.",
            "schema": {"type": "integer", "minimum": 0},
        },
        "RateLimit-Reset": {
            "description": "Whole seconds until the bucket is full again.",
            "schema": {"type": "integer", "minimum": 0},
        },
        "RateLimit-Policy": {
            "description": "The budget, e.g. `120;w=60` (120 requests per 60-second window).",
            "schema": {"type": "string"},
        },
        "RateLimit-Scope": {
            "description": (
                "Which budget the RateLimit-* numbers describe: `ip` before "
                "authentication, `token` once a request is authenticated."
            ),
            "schema": {"type": "string", "enum": ["ip", "token"]},
        },
        "Retry-After": {
            "description": (
                "Whole seconds to wait before retrying. On 429 it is derived from the "
                "bucket state; a 503 auth failure suggests 60. A client may sleep and retry."
            ),
            "schema": {"type": "integer", "minimum": 1},
        },
        "WWW-Authenticate": {
            "description": 'The bearer challenge sent with a 401: `Bearer realm="radix-rpc"`.',
            "schema": {"type": "string"},
        },
    }


# -------------------------------------------------------------------- schemas


def build_component_schemas() -> dict:
    """The few shapes the node genuinely constructs (the error envelope, a page)."""
    return {
        "ErrorEnvelope": {
            "type": "object",
            "description": (
                "The refusal envelope every /rpc/v1 error uses. Structurally it is "
                "built by node.py::rpc_error_payload and is therefore exact; the set of "
                "codes and their meanings is docs/RPC.md section 4."
            ),
            "required": ["error"],
            "properties": {"error": {"$ref": "#/components/schemas/Error"}},
        },
        "Error": {
            "type": "object",
            "description": (
                "One refusal. `code` is the machine-readable reason, `message` is "
                "human-readable and never contains a token or a traceback (those go to "
                "node.log), and `contract` is the integer contract version."
            ),
            "required": ["code", "message", "contract"],
            "properties": {
                "code": {
                    "type": "string",
                    "description": "The machine-readable error code (docs/RPC.md section 4).",
                },
                "message": {
                    "type": "string",
                    "description": "Human-readable reason; safe to log and to show to an operator.",
                },
                "contract": {
                    "type": "integer",
                    "const": N.RPC_VERSION,
                    "description": "The integer contract version the refusal was made under.",
                },
                "retry_after": {
                    "type": "integer",
                    "minimum": 1,
                    "description": "Present on `rate_limited`; the same value as the Retry-After header.",
                },
                "versions": {
                    "type": "object",
                    "additionalProperties": True,
                    "description": (
                        "Present on `not_found`/`unknown_version`: the path versions this "
                        "node serves (v1 and the deprecated v0 alias), so a client can tell "
                        "'wrong version' from 'wrong path'."
                    ),
                },
            },
        },
        "Page": {
            "type": "object",
            "description": (
                "The `page` object of a paginated reply (docs/RPC.md section 7). "
                "Descriptive: node.py::rpc_page_slice constructs exactly these fields, "
                "but the node does not validate a reply against this schema. A cursor is "
                "opaque; pass `next_cursor` back verbatim and stop when `has_more` is false."
            ),
            "required": ["limit", "count", "has_more", "next_cursor", "max_limit"],
            "properties": {
                "limit": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": N.RPC_MAX_LIMIT,
                    "description": "The page size the node used (the requested limit or the default).",
                },
                "count": {
                    "type": "integer",
                    "minimum": 0,
                    "description": "How many entries are in this page; may be less than `limit` at the end.",
                },
                "has_more": {
                    "type": "boolean",
                    "description": "Whether another page exists.",
                },
                "next_cursor": {
                    "type": ["string", "null"],
                    "description": (
                        "Opaque continuation token, null exactly when `has_more` is false. "
                        "URL-safe base64; never parse or construct it."
                    ),
                },
                "max_limit": {
                    "type": "integer",
                    "const": N.RPC_MAX_LIMIT,
                    "description": "The documented maximum page size, so a client does not hard-code it.",
                },
            },
            "x-gram-schema-coverage": "descriptive",
        },
    }


# ------------------------------------------------------------------ responses


def _error_response(
    description: str,
    codes: list[str],
    example: dict,
    *,
    retry_after: bool = False,
    www_authenticate: bool = False,
) -> dict:
    """One shared error response: the error envelope, its headers and its codes."""
    extras = []
    if retry_after:
        extras.append("Retry-After")
    if www_authenticate:
        extras.append("WWW-Authenticate")
    return {
        "description": description,
        "headers": _headers(*extras),
        "x-gram-error-codes": codes,
        "content": {
            JSON: {
                "schema": {"$ref": "#/components/schemas/ErrorEnvelope"},
                "example": example,
            }
        },
    }


def build_component_responses() -> dict:
    """The shared refusals. The same response object is reused by every operation."""
    return {
        "BadRequest": _error_response(
            (
                "400. The request was refused before it was acted on. Codes: "
                "`bad_request` (malformed JSON body, non-object body, or an unusable page "
                "parameter such as `limit` outside 1.."
                f"{N.RPC_MAX_LIMIT}), `unknown_parameter` (a query parameter this route "
                "does not define -- a typo is refused, not silently ignored), "
                "`token_in_url` (a credential was placed in the query string; the bearer "
                "token belongs in the Authorization header), `invalid_cursor` (a paginated "
                "route: the cursor was not issued by this node for this list, or is stale "
                "after a reorg/eviction), and `rejected` (a write route's operation was "
                "refused; `message` is the node's own reason). A POST without a "
                "Content-Length, or over the request-body limit, is also a 400 `bad_request` "
                "or 413. See docs/RPC.md section 4."
            ),
            ["bad_request", "unknown_parameter", "token_in_url", "invalid_cursor", "rejected"],
            {"error": {"code": "unknown_parameter", "message": "GET /rpc/v1/status defines no query parameter 'limit'", "contract": N.RPC_VERSION}},
        ),
        "Unauthorized": _error_response(
            (
                "401. The route requires a bearer token. `unauthenticated` means no "
                "usable `Authorization: Bearer <token>` header was sent; `invalid_token` "
                "means one was sent and it is not one of this node's tokens. The reply "
                "carries `WWW-Authenticate: Bearer realm=\"radix-rpc\"`. Tokens are "
                "re-read from the token file on every request. See docs/RPC.md section 3."
            ),
            ["unauthenticated", "invalid_token"],
            {"error": {"code": "invalid_token", "message": "the bearer token in the Authorization header is not one of this node's tokens", "contract": N.RPC_VERSION}},
            www_authenticate=True,
        ),
        "RateLimited": _error_response(
            (
                "429. One of the node's two budgets is exhausted: the per-IP budget "
                "(every request, including unauthenticated ones) or the per-token budget "
                f"({N.RPC_TOKEN_PER_MINUTE} requests/minute, burst {N.RPC_TOKEN_BURST}; "
                f"the per-IP budget is {N.RPC_IP_PER_MINUTE}/minute, burst {N.RPC_IP_BURST}). "
                "`Retry-After` is a whole number of seconds derived from the bucket state, "
                "so a client sleeps and retries. A request refused here was not executed. "
                "See docs/RPC.md section 6."
            ),
            ["rate_limited"],
            {"error": {"code": "rate_limited", "message": "the per-token rate limit is exhausted; retry after 7 s", "contract": N.RPC_VERSION, "retry_after": 7}},
            retry_after=True,
        ),
        "AuthUnavailable": _error_response(
            (
                "503. The route requires authentication but the node cannot authenticate "
                "right now. `auth_not_configured` means no token source is configured at "
                "all: the descriptor stays available, but every authenticated route fails "
                "closed -- there is no 'serve the data unauthenticated because no token "
                "was set' fallback. `auth_unavailable` means a configured token source "
                "cannot be read or is unusable right now (fail closed on rotation gone "
                "wrong). The reply suggests `Retry-After: 60`. See docs/RPC.md section 3."
            ),
            ["auth_not_configured", "auth_unavailable"],
            {"error": {"code": "auth_not_configured", "message": "no bearer token is configured on this node", "contract": N.RPC_VERSION}},
            retry_after=True,
        ),
        "WriteUnavailable": _error_response(
            (
                "503. A write route cannot act right now. As on a read route, the auth "
                "codes `auth_not_configured`/`auth_unavailable` fail closed when the node "
                "cannot authenticate the request. In addition `storage_degraded` means the "
                "node's state database cannot be written (for example the disk is full): "
                "mining, sending and replacing are refused while reads are still served, "
                "and the first later successful save clears the mode. A storage_degraded "
                "reply does not send Retry-After (fix the disk, then retry). See "
                "docs/RPC.md section 4 and docs/S-8-CAPACITY.md."
            ),
            ["auth_not_configured", "auth_unavailable", "storage_degraded"],
            {"error": {"code": "storage_degraded", "message": "the node's state database cannot be written", "contract": N.RPC_VERSION}},
            retry_after=True,
        ),
        "RequestTooLarge": _error_response(
            (
                "413. The request body is larger than the node's limit "
                f"({N.MAX_REQUEST_BODY} bytes, 1 MiB). The body is read only after "
                "authentication, so an unauthenticated caller never reaches this check."
            ),
            ["request_too_large"],
            {"error": {"code": "request_too_large", "message": f"the request body is larger than {N.MAX_REQUEST_BODY} bytes", "contract": N.RPC_VERSION}},
        ),
        "UnsupportedMediaType": _error_response(
            (
                "415. A state-changing /rpc/v1 request arrived without "
                "`Content-Type: application/json`. Every POST route requires it."
            ),
            ["unsupported_media_type"],
            {"error": {"code": "unsupported_media_type", "message": "state-changing /rpc/v1 requests require Content-Type: application/json", "contract": N.RPC_VERSION}},
        ),
        "Internal": _error_response(
            (
                "500. The node failed to answer. The traceback is written to node.log, "
                "not to the reply; `X-Request-Id` correlates the two."
            ),
            ["internal"],
            {"error": {"code": "internal", "message": "the node failed to answer; the traceback is in node.log", "contract": N.RPC_VERSION}},
        ),
    }


# ----------------------------------------------------------------- operations


def operation_description(route: dict, method: str, path: str) -> str:
    """The long description of one operation: purpose, auth, paging and honesty note."""
    paragraphs = [f"`{method} {path}` -- {route['purpose']}."]
    if route["auth"]:
        paragraphs.append(
            "Requires `Authorization: Bearer <token>`. One shared token authorises every "
            "authenticated route on this node, including spending from its wallet; there "
            "is no read-only token. With no token configured the node answers "
            "`503 auth_not_configured` and serves only the descriptor. See "
            f"{CONTRACT_DOCUMENT} section 3."
        )
    else:
        paragraphs.append(
            "Answered without a token: the contract descriptor. It carries the contract "
            "name/version, the served path versions, the route list with each route's "
            "auth and pagination flags, the limit budget and whether this deployment has "
            "a token and TLS configured. It carries no chain, wallet, mempool, peer, "
            "settings or address-book data. See "
            f"{CONTRACT_DOCUMENT} section 2."
        )
    if route["paginated"]:
        paragraphs.append(
            "Paginated: `limit` and `cursor` are validated by the node, not clamped "
            f"(`limit` is 1..{N.RPC_MAX_LIMIT}, default {N.RPC_DEFAULT_LIMIT}; `cursor` is "
            f"at most {N.RPC_MAX_CURSOR} bytes and must be one this node issued for this "
            "list). The 200 body carries the list under its documented key plus a `page` "
            f"object. See {CONTRACT_DOCUMENT} section 7."
        )
    if route_response_type(route) != JSON:
        paragraphs.append(
            f"The 200 body is `{route_response_type(route)}`, the Prometheus text "
            "exposition format, not JSON. Refusals on this route still use the JSON error "
            f"envelope. See {CONTRACT_DOCUMENT} section 8."
        )
    elif method == "POST":
        section = (
            "section 8 (section 8.1 for `POST /rpc/v1/replace`)"
            if path.endswith("/replace")
            else "section 8"
        )
        paragraphs.append(
            "The body must be a JSON object sent with `Content-Type: application/json`. "
            "The fields the handler reads and the node's refusal rules are documented, not "
            f"schema-validated here; see {CONTRACT_DOCUMENT} {section}."
        )
    paragraphs.append(
        "The 200 response schema below is **descriptive**, not a schema the node "
        "validates its output against: the real shape and field meanings are in "
        f"{CONTRACT_DOCUMENT}."
    )
    return "\n\n".join(paragraphs)


def success_response(route: dict, method: str, path: str) -> dict:
    """The 200 response for one operation, honest about the response schema's status."""
    media_type = route_response_type(route)
    if media_type == JSON:
        if route["paginated"]:
            list_key = route["list_key"]
            schema = {
                "type": "object",
                "description": (
                    "Descriptive, not validated: the page envelope documented in "
                    f"{CONTRACT_DOCUMENT} section 7. The list is under `{list_key}`; the "
                    "page metadata is under `page`. Entry shapes are documented there and "
                    "are additive over time (the contract allows new fields without a "
                    "version bump), so they are not constrained here."
                ),
                "properties": {
                    list_key: {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "additionalProperties": True,
                            "description": (
                                f"One {list_key[:-1] if list_key.endswith('s') else list_key} "
                                f"entry; shape documented in {CONTRACT_DOCUMENT}, not "
                                "schema-validated."
                            ),
                        },
                    },
                    "page": {"$ref": "#/components/schemas/Page"},
                },
                "x-gram-schema-coverage": "descriptive",
            }
            description = (
                f"`{method} {path}` succeeded: one page of `{list_key}` plus the `page` "
                "object. The schema is descriptive; see docs/RPC.md section 7."
            )
        else:
            section = (
                "section 8 (section 8.3 for `/status`)"
                if path.endswith("/status")
                else "section 8"
            )
            schema = {
                "type": "object",
                "additionalProperties": True,
                "description": (
                    "Descriptive, not validated. The documented shape and field meanings "
                    f"are in {CONTRACT_DOCUMENT} {section}. "
                    "Fields may be added without a version bump; a client must ignore "
                    "fields it does not know."
                ),
                "x-gram-schema-coverage": "descriptive",
            }
            description = (
                f"`{method} {path}` succeeded. The schema is descriptive, not a schema the "
                f"node validates; the documented shape is in {CONTRACT_DOCUMENT} section 8."
            )
        content = {JSON: {"schema": schema}}
    else:
        schema = {
            "type": "string",
            "description": (
                "The Prometheus text exposition format (version 0.0.4). Descriptive: the "
                f"metric set and naming are documented in {CONTRACT_DOCUMENT} section 8 "
                "and docs/O-4-MONITORING.md, not schema-validated by the node."
            ),
            "x-gram-schema-coverage": "descriptive",
        }
        description = (
            f"`{method} {path}` succeeded with Prometheus text, not JSON. Refusals on this "
            f"route still use the JSON error envelope ({CONTRACT_DOCUMENT} section 8)."
        )
        content = {media_type: {"schema": schema}}
    return {"description": description, "headers": _headers(), "content": content}


def request_body(route: dict, method: str, path: str) -> dict | None:
    """The request body for one operation: a JSON object, described rather than constrained."""
    if method != "POST":
        return None
    section = (
        "section 8 (section 8.1 for this route)"
        if path.endswith("/replace")
        else "section 8"
    )
    return {
        "required": False,
        "description": (
            "A JSON object. The node requires `Content-Type: application/json`, rejects a "
            "non-object body with 400 `bad_request`, and validates the fields it reads "
            f"against its own rules (docs/RPC.md {section}). The schema here is "
            "deliberately loose: the field shapes are documented by the frozen contract, "
            "and this generator does not invent constraints the code does not enforce."
        ),
        "content": {
            JSON: {
                "schema": {
                    "type": "object",
                    "additionalProperties": True,
                    "description": (
                        "A JSON object whose fields depend on the route; see "
                        f"{CONTRACT_DOCUMENT} section 8."
                    ),
                    "x-gram-schema-coverage": "descriptive",
                }
            }
        },
    }


def query_parameters(route: dict) -> list:
    """``limit``/``cursor`` for a paginated route; both are validated by the node."""
    if not route["paginated"]:
        return []
    return [
        {
            "name": "limit",
            "in": "query",
            "required": False,
            "description": (
                "Page size (docs/RPC.md section 7). Validated by the node: an integer "
                f"1..{N.RPC_MAX_LIMIT}, default {N.RPC_DEFAULT_LIMIT}. A value outside "
                "that range -- including 0 or a negative number -- is `400 bad_request` "
                "naming the bound; it is never silently clamped. Asking for more than the "
                "maximum is an error, not a smaller page."
            ),
            "schema": {
                "type": "integer",
                "minimum": 1,
                "maximum": N.RPC_MAX_LIMIT,
                "default": N.RPC_DEFAULT_LIMIT,
            },
        },
        {
            "name": "cursor",
            "in": "query",
            "required": False,
            "description": (
                "Opaque continuation token from the previous reply's `page.next_cursor` "
                f"(docs/RPC.md section 7). At most {N.RPC_MAX_CURSOR} bytes; URL-safe "
                "base64. Never parse or construct it. A cursor that was not issued by this "
                "node for this list, or that is stale after a reorg/eviction, is `400 "
                "invalid_cursor`; restart from the first page rather than guessing."
            ),
            "schema": {"type": "string", "maxLength": N.RPC_MAX_CURSOR},
        },
    ]


def build_operation(route: dict, method: str, suffix: str) -> dict:
    """One OpenAPI operation object for one route/method pair."""
    path = public_path(suffix)
    responses = {
        "200": success_response(route, method, path),
        "400": {"$ref": "#/components/responses/BadRequest"},
        "429": {"$ref": "#/components/responses/RateLimited"},
        "500": {"$ref": "#/components/responses/Internal"},
    }
    if route["auth"]:
        responses["401"] = {"$ref": "#/components/responses/Unauthorized"}
        responses["503"] = {
            "$ref": (
                "#/components/responses/WriteUnavailable"
                if method == "POST"
                else "#/components/responses/AuthUnavailable"
            )
        }
    if method == "POST":
        responses["413"] = {"$ref": "#/components/responses/RequestTooLarge"}
        responses["415"] = {"$ref": "#/components/responses/UnsupportedMediaType"}

    operation = {
        "operationId": operation_id(method, suffix),
        "tags": ["rpc-v1"],
        "summary": route["purpose"],
        "description": operation_description(route, method, path),
        "security": [{"bearerAuth": []}] if route["auth"] else [],
        "parameters": query_parameters(route),
        "responses": responses,
        "x-gram-auth": bool(route["auth"]),
        "x-gram-paginated": bool(route["paginated"]),
        "x-gram-purpose": route["purpose"],
    }
    if route.get("spends_from_wallet"):
        operation["x-gram-spends-from-wallet"] = True
    body = request_body(route, method, path)
    if body is not None:
        operation["requestBody"] = body
    return operation


def build_paths() -> dict:
    """Every route in ``RPC_V1_ROUTES``, and nothing else."""
    paths: dict = {}
    seen: dict = {}
    for suffix, route in N.RPC_V1_ROUTES.items():
        path = public_path(suffix)
        item: dict = {}
        for method in route["methods"]:
            if method not in HTTP_METHODS:
                raise SystemExit(
                    f"RPC_V1_ROUTES[{suffix!r}] lists method {method!r}, which "
                    f"{GENERATED_BY} does not know how to describe; update HTTP_METHODS "
                    "or the route table"
                )
            name = operation_id(method, suffix)
            if name in seen:
                raise SystemExit(
                    f"two routes generate the same SDK method name {name!r}: "
                    f"{seen[name]} and {(method, suffix)}; give one a distinct path"
                )
            seen[name] = (method, suffix)
            item[method.lower()] = build_operation(route, method, suffix)
        if not item:
            raise SystemExit(f"RPC_V1_ROUTES[{suffix!r}] lists no methods")
        paths[path] = item
    if not paths:
        raise SystemExit("RPC_V1_ROUTES is empty; refusing to emit an empty contract")
    return paths


def build_components() -> dict:
    """Security schemes, response headers, the shapes and the shared refusals."""
    return {
        "securitySchemes": {
            "bearerAuth": {
                "type": "http",
                "scheme": "bearer",
                "description": (
                    "A shared bearer token: `Authorization: Bearer <token>`. Configured by "
                    "rpc.json token_file (one token per line, re-read on every request so "
                    "rotation needs no restart) or RADIX_RPC_TOKEN for a single ephemeral "
                    "token. One token authorises the whole node, including spending from "
                    "its wallet; there is no read-only token. It is never accepted in a "
                    "query string (400 token_in_url) and never logged. TLS or loopback is "
                    "required for the token's confidentiality. See docs/RPC.md section 3."
                ),
            }
        },
        "headers": build_component_headers(),
        "schemas": build_component_schemas(),
        "responses": build_component_responses(),
    }


def build_info_description() -> str:
    """The top-level description: what this document is, covers and honest about."""
    operation_count = sum(len(route["methods"]) for route in N.RPC_V1_ROUTES.values())
    return "\n\n".join(
        [
            (
                f"{BANNER}. A research harness: no value, no security claim. The bearer "
                "token is a shared credential with full wallet authority, not multi-user "
                "identity, and this is not a production API."
            ),
            (
                "This is the machine-readable form of the frozen `/rpc/v1` contract in "
                f"`{CONTRACT_DOCUMENT}`. It is generated from `{SOURCE_OF_TRUTH}` by "
                f"`{GENERATED_BY}`; do not edit it by hand. The route list is imported "
                "from the node's route table (the same table that drives dispatch and the "
                f"descriptor), so it covers {len(N.RPC_V1_ROUTES)} routes / "
                f"{operation_count} route-method pairs and nothing else."
            ),
            (
                "Scope: `/rpc/v1` only. It is a small REST/JSON HTTP contract, not "
                "JSON-RPC or gRPC: there is no batching, no subscriptions/streaming and no "
                "protocol negotiation beyond the path version and the descriptor. The "
                "unversioned `/api` surface and the deprecated `/rpc/v0` alias of it are "
                "deliberately not described here -- they are the local GUI protocol, not "
                "this contract (docs/RPC.md sections 1-2)."
            ),
            (
                "What is validated and what is descriptive. **Validated by the node** "
                "(and stated precisely in this document): the route/method set, the "
                "bearer-token requirement, the `limit`/`cursor` parameters and their "
                "bounds, the media type of each 200 body, and the shared error responses "
                "(401, 429 with Retry-After, 503 auth_not_configured/auth_unavailable, "
                "400/413/415/500). **Descriptive only**: 200 response bodies and POST "
                "request-body field shapes. The node documents those in docs/RPC.md "
                "sections 7 and 8 and does not validate responses against a JSON Schema, "
                "so their schema objects are marked `x-gram-schema-coverage: descriptive` "
                "rather than presented as enforcement. In particular the `/rpc/v1/metrics` "
                "200 body is Prometheus text, and `/rpc/v1/replace` takes one of two "
                "genuinely different request forms (a built `tx`, or `to`/`amount`/`cancel` "
                "fields the node signs itself), so its body is described loosely on purpose."
            ),
            (
                "Refusals all use the JSON error envelope (components.schemas.ErrorEnvelope) "
                "with the codes listed in docs/RPC.md section 4. The 404 `not_found` and "
                "405 `method_not_allowed` replies are routing errors about the path/method "
                "itself and are therefore not attached per operation. Every /rpc/v1 reply "
                "carries `X-Radix-RPC-Version`, `X-Request-Id` and the `RateLimit-*` budget "
                "headers."
            ),
        ]
    )


def build_spec_extension() -> dict:
    """Machine-readable provenance and honesty notes, so the file states its own status."""
    operation_count = sum(len(route["methods"]) for route in N.RPC_V1_ROUTES.values())
    return {
        "generated_by": GENERATED_BY,
        "sdk_generator": SDK_GENERATOR,
        "source_of_truth": SOURCE_OF_TRUTH,
        "frozen_document": CONTRACT_DOCUMENT,
        "do_not_edit": "Generated file. Regenerate with `python scripts/generate_rpc_spec.py`.",
        "contract": {
            "name": N.RPC_CONTRACT,
            "version": N.RPC_VERSION,
            "path": f"{N.RPC_ROOT}{N.RPC_CURRENT}",
        },
        "route_count": len(N.RPC_V1_ROUTES),
        "operation_count": operation_count,
        "limits": {
            "page_default": N.RPC_DEFAULT_LIMIT,
            "page_max": N.RPC_MAX_LIMIT,
            "cursor_max_bytes": N.RPC_MAX_CURSOR,
            "request_body_max_bytes": N.MAX_REQUEST_BODY,
            "rate": {
                "ip": {"burst": N.RPC_IP_BURST, "per_minute": N.RPC_IP_PER_MINUTE},
                "token": {"burst": N.RPC_TOKEN_BURST, "per_minute": N.RPC_TOKEN_PER_MINUTE},
            },
        },
        "coverage": {
            "validated_by_the_node": [
                "route list, methods, auth requirement and pagination flags come from RPC_V1_ROUTES",
                "Authorization: Bearer <token> on every route whose route-table entry has auth=true; 401 unauthenticated/invalid_token; 503 auth_not_configured/auth_unavailable when the node cannot authenticate",
                f"limit: integer 1..{N.RPC_MAX_LIMIT} (default {N.RPC_DEFAULT_LIMIT}) on paginated routes; out of range is 400, never a clamp",
                f"cursor: at most {N.RPC_MAX_CURSOR} bytes on paginated routes; one not issued by this node for this list is 400 invalid_cursor",
                "the 200 media type: application/json everywhere except /rpc/v1/metrics, which is Prometheus text",
                "429 rate_limited with Retry-After, from the per-IP and per-token budgets",
                "503 storage_degraded on write routes whose state database cannot be written",
            ],
            "descriptive_only": [
                "200 response bodies: documented in docs/RPC.md sections 7-8, not validated against a JSON Schema by the node; marked with x-gram-schema-coverage: descriptive",
                "POST request-body field shapes: documented in docs/RPC.md section 8 (8.1 for /replace), read by the handler, not constrained by a server-side schema",
                "the Prometheus metric set and names (docs/O-4-MONITORING.md)",
            ],
        },
        "regenerate": [
            "python scripts/generate_rpc_spec.py",
            "python scripts/generate_rpc_sdk.py",
        ],
        "check": [
            "python scripts/generate_rpc_spec.py --check",
            "python scripts/generate_rpc_sdk.py --check",
        ],
        "drift_gates": "tests/test_rpc_codegen.py",
    }


def build_document() -> dict:
    """The whole OpenAPI 3.1 document."""
    return {
        "openapi": OPENAPI_VERSION,
        "info": {
            "title": "Gram testnet RPC (/rpc/v1)",
            "summary": f"Versioned, authenticated RPC contract. {BANNER}.",
            "description": build_info_description(),
            "version": str(N.RPC_VERSION),
        },
        "jsonSchemaDialect": "https://json-schema.org/draft/2020-12/schema",
        "servers": [
            {
                "url": "/",
                "description": (
                    "Relative to the node's listener: http://127.0.0.1:8642 for a loopback "
                    "development node, or https://rpc.example.org when the node terminates "
                    "TLS or sits behind a TLS proxy (docs/RPC.md section 5)."
                ),
            }
        ],
        "tags": [
            {
                "name": "rpc-v1",
                "description": (
                    "The frozen /rpc/v1 contract. One route (/rpc/v1, the descriptor) is "
                    "unauthenticated; every other route requires the bearer token."
                ),
            }
        ],
        "paths": build_paths(),
        "components": build_components(),
        "x-gram-spec": build_spec_extension(),
    }


def render(document: dict) -> str:
    """Deterministic text: sorted keys, stable formatting, one trailing newline."""
    return json.dumps(document, indent=2, sort_keys=True, ensure_ascii=False) + "\n"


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
        help="verify the committed OpenAPI document is current instead of writing it",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=None,
        help="write to this path instead of docs/rpc/v1.openapi.json (debugging)",
    )
    args = parser.parse_args(argv)

    document = build_document()
    rendered = render(document)
    target = (
        args.output.resolve()
        if args.output is not None
        else SPEC_PATH
    )

    if not args.check:
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(rendered, encoding="utf-8", newline="\n")
        extension = document["x-gram-spec"]
        print(f"[rpc-spec] wrote {display_path(target)}")
        print(
            f"[rpc-spec] {extension['route_count']} routes, "
            f"{extension['operation_count']} route-method operations, "
            f"OpenAPI {document['openapi']}"
        )
        return 0

    if not target.is_file():
        print(
            f"[rpc-spec] FAIL: missing {display_path(target)}; run "
            "`python scripts/generate_rpc_spec.py`",
            file=sys.stderr,
        )
        return 1
    committed = target.read_text(encoding="utf-8")
    if committed != rendered:
        print(
            f"[rpc-spec] FAIL: {display_path(target)} is stale or was edited by hand; run "
            "`python scripts/generate_rpc_spec.py` and commit the result",
            file=sys.stderr,
        )
        return 1
    print(f"[rpc-spec] OK: {display_path(target)} is current")
    return 0


if __name__ == "__main__":
    sys.exit(main())
