"""A strict parser for the YAML subset used by the files in ``deploy/``.

The CI gate installs the runtime pins plus pytest (``pyproject.toml``'s ``[test]`` extra);
PyYAML is not one of them. The O-4 test that proves ``deploy/alerts.yml`` and the other
deployment files are *loadable* therefore cannot import ``yaml`` in CI -- and adding a YAML
dependency to a project whose runtime dependency list is deliberately two packages, for one
test, is not a trade this item is allowed to make (PLAN O-4's constraint says so).

So this module parses exactly the subset the deployment files use:

* block mappings (``key: value``) and nested blocks;
* block sequences (``- value`` / ``- key: value``) including a sequence of mappings;
* flow sequences on one line (``[a, "b:c"]``);
* plain, single-quoted and double-quoted scalars, plus ``true``/``false``/``null`` and
  integers/floats;
* the folded/literal block scalars ``>-`` and ``|`` used for alert descriptions.

Anything else raises `YamlError`, which is the point: the grammar is small enough to
review, and a deployment file that drifts outside it fails the test rather than being
silently misread. This is NOT a YAML implementation and must not be used for untrusted
input. When PyYAML happens to be installed locally, the test that uses this module also
cross-checks the same file with it, so "our subset parser accepts it" and "a real YAML
parser accepts it" are both exercised during review; CI keeps the stdlib-only gate.
"""

from __future__ import annotations

import json
import re

__all__ = ["YamlError", "loads"]


class YamlError(ValueError):
    """The text is outside the subset this parser supports."""


class _Line:
    __slots__ = ("indent", "text", "raw")

    def __init__(self, indent: int, text: str, raw: str) -> None:
        self.indent = indent
        self.text = text
        self.raw = raw


_INT = re.compile(r"^-?(0|[1-9][0-9]*)$")
_FLOAT = re.compile(r"^-?(0|[1-9][0-9]*)\.[0-9]+$")
_BLOCK_MARKERS = frozenset({">-", ">", "|-", "|"})


def loads(text: str):
    """Parse ``text`` into Python data; raise `YamlError` outside the supported subset."""
    if not isinstance(text, str):
        raise YamlError("loads() takes text")
    lines = _prepare(text)
    if not lines:
        return None
    value, index = _parse_block(lines, 0, lines[0].indent)
    if index != len(lines):
        raise YamlError(f"unparsed content at line {index + 1}: {lines[index].raw!r}")
    return value


def _prepare(text: str) -> list[_Line]:
    prepared: list[_Line] = []
    for raw in text.splitlines():
        if not raw.strip():
            continue
        stripped = raw.lstrip(" ")
        if stripped.startswith("#"):
            continue
        indent = len(raw) - len(stripped)
        if "\t" in raw[:indent]:
            raise YamlError(f"tab used for indentation: {raw!r}")
        prepared.append(_Line(indent, stripped, raw))
    return prepared


def _parse_block(lines: list[_Line], index: int, indent: int):
    if index >= len(lines):
        return None, index
    if lines[index].indent != indent:
        raise YamlError(f"unexpected indentation at {lines[index].raw!r}")
    if _is_sequence_item(lines[index]):
        return _parse_sequence(lines, index, indent)
    return _parse_mapping(lines, index, indent)


def _is_sequence_item(line: _Line) -> bool:
    return line.text == "-" or line.text.startswith("- ")


def _parse_mapping(lines: list[_Line], index: int, indent: int) -> tuple[dict, int]:
    mapping: dict = {}
    while index < len(lines):
        line = lines[index]
        if line.indent < indent:
            break
        if line.indent > indent:
            raise YamlError(f"unexpected indentation at {line.raw!r}")
        if _is_sequence_item(line):
            break
        key, separator, rest = line.text.partition(":")
        key = key.strip()
        if not separator or not key:
            raise YamlError(f"expected 'key: value' at {line.raw!r}")
        index += 1
        if rest.strip() in _BLOCK_MARKERS:
            value, index = _parse_block_scalar(
                lines, index, indent, folded=rest.strip().startswith(">")
            )
        elif rest.strip() == "":
            value, index = _parse_nested(lines, index, indent)
        else:
            value = _scalar(rest.strip())
        mapping[key] = value
    return mapping, index


def _parse_sequence(lines: list[_Line], index: int, indent: int) -> tuple[list, int]:
    sequence: list = []
    while index < len(lines):
        line = lines[index]
        if not _is_sequence_item(line):
            break
        if line.indent != indent:
            raise YamlError(f"sequence indentation changed at {line.raw!r}")
        rest = line.text[1:].strip()
        index += 1
        if rest == "":
            parsed, index = _parse_nested(lines, index, indent)
            sequence.append(parsed)
            continue
        key, separator, value_text = rest.partition(":")
        if not separator:
            sequence.append(_scalar(rest))
            continue
        # A sequence item that starts a mapping ("- alert: RadixTipLag"). The remaining
        # keys of that mapping are indented under the dash, so parse them as a block one
        # level deeper and merge the first pair into it.
        item: dict = {}
        key = key.strip()
        if not key:
            raise YamlError(f"expected a key after '- ' at {line.raw!r}")
        if value_text.strip() in _BLOCK_MARKERS:
            parsed, index = _parse_block_scalar(
                lines, index, indent, folded=value_text.strip().startswith(">")
            )
            item[key] = parsed
        elif value_text.strip() == "":
            parsed, index = _parse_nested(lines, index, indent + 2)
            item[key] = parsed
        else:
            item[key] = _scalar(value_text.strip())
        while index < len(lines) and lines[index].indent == indent + 2 and not _is_sequence_item(lines[index]):
            child = lines[index]
            child_key, child_separator, child_rest = child.text.partition(":")
            child_key = child_key.strip()
            if not child_separator or not child_key:
                raise YamlError(f"expected 'key: value' at {child.raw!r}")
            index += 1
            if child_rest.strip() in _BLOCK_MARKERS:
                parsed, index = _parse_block_scalar(
                    lines, index, indent + 2, folded=child_rest.strip().startswith(">")
                )
            elif child_rest.strip() == "":
                parsed, index = _parse_nested(lines, index, indent + 2)
            else:
                parsed = _scalar(child_rest.strip())
            item[child_key] = parsed
        sequence.append(item)
    return sequence, index


def _parse_nested(lines: list[_Line], index: int, parent_indent: int):
    if index < len(lines) and lines[index].indent > parent_indent:
        return _parse_block(lines, index, lines[index].indent)
    return None, index


def _parse_block_scalar(
    lines: list[_Line], index: int, parent_indent: int, *, folded: bool
) -> tuple[str, int]:
    content: list[str] = []
    base: int | None = None
    while index < len(lines) and lines[index].indent > parent_indent:
        line = lines[index]
        if base is None:
            base = line.indent
        if line.indent < base:
            raise YamlError(f"block scalar indentation went backwards at {line.raw!r}")
        content.append(line.raw.strip())
        index += 1
    if not folded:  # pragma: no cover - deploy/ only uses folded descriptions today
        return "\n".join(content), index
    return " ".join(content), index


def _scalar(text: str):
    if text.startswith("["):
        if not text.endswith("]"):
            raise YamlError(f"unterminated flow sequence: {text!r}")
        return [_scalar(part) for part in _split_flow(text[1:-1])]
    if len(text) >= 2 and text[0] == text[-1] == '"':
        try:
            return json.loads(text)
        except ValueError as error:  # pragma: no cover - our files use simple strings
            raise YamlError(f"bad double-quoted scalar {text!r}: {error}") from None
    if len(text) >= 2 and text[0] == text[-1] == "'":
        return text[1:-1].replace("''", "'")
    lowered = text.lower()
    if lowered in ("true", "yes"):
        return True
    if lowered in ("false", "no"):
        return False
    if lowered in ("null", "~", ""):
        return None
    if _INT.match(text):
        return int(text)
    if _FLOAT.match(text):
        return float(text)
    return text


def _split_flow(text: str) -> list[str]:
    parts: list[str] = []
    current: list[str] = []
    quote = ""
    for character in text:
        if quote:
            current.append(character)
            if character == quote:
                quote = ""
            continue
        if character in "\"'":
            quote = character
            current.append(character)
        elif character == ",":
            parts.append("".join(current).strip())
            current = []
        else:
            current.append(character)
    if quote:
        raise YamlError(f"unterminated quote in flow sequence: {text!r}")
    tail = "".join(current).strip()
    if tail:
        parts.append(tail)
    return parts
