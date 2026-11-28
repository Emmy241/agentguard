"""Tool input-schema validation (threat model T10: malicious tool metadata).

A tool's input schema is untrusted metadata: a registration could try to smuggle remote
references, regex denial of service, huge or deeply nested documents, or fields the adapter
never expected. Rather than accept arbitrary JSON Schema, AgentGuard accepts a small,
closed subset and rejects everything else:

* top level: ``{"type": "object", "properties": {...}, "required": [...],
  "additionalProperties": false}`` plus optional ``title``/``description``;
* ``additionalProperties`` must be ``false``, so a model can never add fields (e.g. a
  ``tenant_id``) that the schema does not declare;
* flat properties only, of type ``string`` (``maxLength`` mandatory) or ``integer``; keywords
  limited to ``type``, ``title``, ``description``, ``enum``, ``minLength``, ``maxLength``,
  ``pattern``, ``minimum`` and ``maximum``;
* property names must be fields the adapter forwards, and the adapter's required fields must
  be required; limits may only be tightened relative to the adapter's;
* ``pattern`` is at most 100 characters, must compile, and may not use constructs prone to
  catastrophic backtracking (nested quantifiers, backreferences, lookaround);
* no ``$ref``/``$schema``/``$id`` or any other keyword anywhere; size and depth are capped.

The result is a normalised schema (keys sorted) with a stable SHA-256 for versioning.
"""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any

from app.adapters.catalog import AdapterSpec, FieldSpec, FieldType

MAX_SCHEMA_BYTES = 32 * 1024
MAX_DEPTH = 8
MAX_PROPERTIES = 20
MAX_TEXT = 500
MAX_PATTERN = 100
MAX_ENUM = 50

_TOP_KEYS = {"type", "properties", "required", "additionalProperties", "title", "description"}
_PROP_KEYS = {
    "type",
    "title",
    "description",
    "enum",
    "minLength",
    "maxLength",
    "pattern",
    "minimum",
    "maximum",
}
_STRING_ONLY = {"minLength", "maxLength", "pattern"}
_INTEGER_ONLY = {"minimum", "maximum"}
_NAME = re.compile(r"^[a-z][a-z0-9_]{0,31}$")
# Catastrophic-backtracking shapes: a quantified group containing a quantifier, e.g. (a+)+,
# (a*)*, (a|aa)+ with inner repetition, plus backreferences and lookaround.
_NESTED_QUANTIFIER = re.compile(r"\((?:[^()\\]|\\.)*[+*}](?:[^()\\]|\\.)*\)\s*[+*{?]")
_BACKREF = re.compile(r"\\[1-9]|\(\?P=")
_LOOKAROUND = re.compile(r"\(\?<?[=!]")


class ToolSchemaError(ValueError):
    def __init__(self, problems: list[str]) -> None:
        super().__init__("; ".join(problems))
        self.problems = problems


def _depth(value: Any, level: int = 0) -> int:
    if isinstance(value, dict):
        return max((_depth(v, level + 1) for v in value.values()), default=level + 1)
    if isinstance(value, list):
        return max((_depth(v, level + 1) for v in value), default=level + 1)
    return level


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _text(value: Any, where: str, problems: list[str]) -> None:
    if not isinstance(value, str) or len(value) > MAX_TEXT:
        problems.append(f"{where} must be a string of at most {MAX_TEXT} characters")


def _check_pattern(pattern: Any, where: str, problems: list[str]) -> None:
    if not isinstance(pattern, str) or not pattern or len(pattern) > MAX_PATTERN:
        problems.append(f"{where}.pattern must be 1-{MAX_PATTERN} characters")
        return
    if (
        _NESTED_QUANTIFIER.search(pattern)
        or _BACKREF.search(pattern)
        or _LOOKAROUND.search(pattern)
    ):
        problems.append(
            f"{where}.pattern uses constructs prone to catastrophic backtracking "
            "(nested quantifiers, backreferences or lookaround)"
        )
        return
    try:
        re.compile(pattern)
    except re.error:
        problems.append(f"{where}.pattern is not a valid regular expression")


def _check_property(
    name: str, prop: Any, adapter_field: FieldSpec, problems: list[str]
) -> dict[str, Any]:
    where = f"properties.{name}"
    if not isinstance(prop, dict):
        problems.append(f"{where} must be an object")
        return {}
    unknown = set(prop) - _PROP_KEYS
    if unknown:
        problems.append(f"{where} uses unsupported keywords: {sorted(unknown)}")
    declared = prop.get("type")
    if declared != adapter_field.type.value:
        problems.append(f"{where}.type must be '{adapter_field.type.value}' for this adapter")
        return {}
    if declared == FieldType.STRING and set(prop) & _INTEGER_ONLY:
        problems.append(f"{where}: minimum/maximum apply to integers only")
    if declared == FieldType.INTEGER and set(prop) & _STRING_ONLY:
        problems.append(f"{where}: minLength/maxLength/pattern apply to strings only")
    for key in ("title", "description"):
        if key in prop:
            _text(prop[key], f"{where}.{key}", problems)

    if "enum" in prop:
        values = prop["enum"]
        if (
            not isinstance(values, list)
            or not 1 <= len(values) <= MAX_ENUM
            or len(set(map(str, values))) != len(values)
            or not all(isinstance(v, str) and len(v) <= 100 for v in values)
        ):
            problems.append(f"{where}.enum must be 1-{MAX_ENUM} distinct short strings")
        elif adapter_field.enum is not None and not set(values) <= set(adapter_field.enum):
            problems.append(f"{where}.enum may only narrow {list(adapter_field.enum)}")
    elif adapter_field.enum is not None:
        problems.append(f"{where}.enum is required for this adapter: {list(adapter_field.enum)}")

    if declared == FieldType.STRING:
        max_length = prop.get("maxLength")
        if "enum" not in prop:
            if not isinstance(max_length, int) or isinstance(max_length, bool) or max_length < 1:
                problems.append(f"{where}.maxLength is required (a positive integer)")
            elif adapter_field.max_length is not None and max_length > adapter_field.max_length:
                problems.append(f"{where}.maxLength may not exceed {adapter_field.max_length}")
        min_length = prop.get("minLength", 0)
        if not isinstance(min_length, int) or isinstance(min_length, bool) or min_length < 0:
            problems.append(f"{where}.minLength must be a non-negative integer")
        elif isinstance(max_length, int) and min_length > max_length:
            problems.append(f"{where}.minLength exceeds maxLength")
        if "pattern" in prop:
            _check_pattern(prop["pattern"], where, problems)
    else:
        bounds: dict[str, int | None] = {}
        for key, adapter_bound in (
            ("minimum", adapter_field.minimum),
            ("maximum", adapter_field.maximum),
        ):
            value = prop.get(key, adapter_bound)
            if value is not None and not _is_int(value):
                problems.append(f"{where}.{key} must be an integer")
                value = None
            bounds[key] = value
        lo, hi = bounds["minimum"], bounds["maximum"]
        if lo is not None and adapter_field.minimum is not None and lo < adapter_field.minimum:
            problems.append(f"{where}.minimum may not be below {adapter_field.minimum}")
        if hi is not None and adapter_field.maximum is not None and hi > adapter_field.maximum:
            problems.append(f"{where}.maximum may not exceed {adapter_field.maximum}")
        if lo is not None and hi is not None and lo > hi:
            problems.append(f"{where}.minimum exceeds maximum")
    return {k: prop[k] for k in sorted(prop)}


def validate_tool_schema(schema: Any, adapter: AdapterSpec) -> dict[str, Any]:
    """Return the normalised schema, or raise ToolSchemaError listing every problem."""
    problems: list[str] = []
    if not isinstance(schema, dict):
        raise ToolSchemaError(["schema must be a JSON object"])
    if len(json.dumps(schema)) > MAX_SCHEMA_BYTES:
        raise ToolSchemaError([f"schema exceeds {MAX_SCHEMA_BYTES} bytes"])
    if _depth(schema) > MAX_DEPTH:
        raise ToolSchemaError([f"schema nesting exceeds depth {MAX_DEPTH}"])
    if "$ref" in json.dumps(schema):
        problems.append("$ref is not allowed (no local or remote references)")

    unknown = set(schema) - _TOP_KEYS
    if unknown:
        problems.append(f"unsupported top-level keywords: {sorted(unknown)}")
    if schema.get("type") != "object":
        problems.append("type must be 'object'")
    if schema.get("additionalProperties") is not False:
        problems.append("additionalProperties must be false")
    for key in ("title", "description"):
        if key in schema:
            _text(schema[key], key, problems)

    properties = schema.get("properties")
    normalised_props: dict[str, Any] = {}
    if not isinstance(properties, dict) or not properties:
        problems.append("properties must be a non-empty object")
    elif len(properties) > MAX_PROPERTIES:
        problems.append(f"at most {MAX_PROPERTIES} properties are allowed")
    else:
        for name, prop in properties.items():
            if not isinstance(name, str) or not _NAME.fullmatch(name):
                problems.append(f"property name {name!r} must match {_NAME.pattern}")
                continue
            if name not in adapter.fields:
                problems.append(
                    f"property '{name}' is not forwarded by adapter '{adapter.key}' "
                    f"(allowed: {sorted(adapter.fields)})"
                )
                continue
            normalised_props[name] = _check_property(name, prop, adapter.fields[name], problems)

    required = schema.get("required", [])
    if not isinstance(required, list) or not all(isinstance(r, str) for r in required):
        problems.append("required must be a list of property names")
        required = []
    elif len(set(required)) != len(required):
        problems.append("required must not repeat names")
    if isinstance(properties, dict):
        stray = [r for r in required if r not in properties]
        if stray:
            problems.append(f"required names undeclared properties: {stray}")
    missing = sorted(adapter.required_fields - set(required))
    if missing:
        problems.append(f"adapter '{adapter.key}' requires these to be required: {missing}")

    if problems:
        raise ToolSchemaError(problems)
    normalised: dict[str, Any] = {
        "additionalProperties": False,
        "properties": normalised_props,
        "required": sorted(required),
        "type": "object",
    }
    for key in ("title", "description"):
        if key in schema:
            normalised[key] = schema[key]
    return normalised


def schema_sha256(schema: dict[str, Any]) -> str:
    canonical = json.dumps(schema, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode()).hexdigest()


def default_schema(adapter: AdapterSpec) -> dict[str, Any]:
    """The widest schema an adapter allows; registrations may narrow it."""
    props: dict[str, Any] = {}
    for name, spec in adapter.fields.items():
        prop: dict[str, Any] = {"type": spec.type.value}
        if spec.enum is not None:
            prop["enum"] = list(spec.enum)
        elif spec.type is FieldType.STRING and spec.max_length is not None:
            prop["maxLength"] = spec.max_length
        if spec.minimum is not None:
            prop["minimum"] = spec.minimum
        if spec.maximum is not None:
            prop["maximum"] = spec.maximum
        props[name] = prop
    return validate_tool_schema(
        {
            "type": "object",
            "properties": props,
            "required": sorted(adapter.required_fields),
            "additionalProperties": False,
        },
        adapter,
    )
