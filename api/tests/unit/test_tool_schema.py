"""Malicious-metadata corpus for tool schemas (threat model T10)."""

from __future__ import annotations

import copy
from typing import Any

import pytest

from app.adapters.catalog import CATALOG, RiskTier
from app.domain.tool_schema import (
    ToolSchemaError,
    default_schema,
    schema_sha256,
    validate_tool_schema,
)

LOOKUP = CATALOG["customer_lookup"]
TICKET = CATALOG["ticket_create"]
SEARCH = CATALOG["document_search"]


def lookup_schema(**prop: Any) -> dict[str, Any]:
    customer_id = {"type": "string", "maxLength": 32, **prop}
    return {
        "type": "object",
        "properties": {"customer_id": customer_id},
        "required": ["customer_id"],
        "additionalProperties": False,
    }


def problems(schema: Any, adapter: Any = LOOKUP) -> str:
    with pytest.raises(ToolSchemaError) as excinfo:
        validate_tool_schema(schema, adapter)
    return str(excinfo.value)


# --- valid shapes ------------------------------------------------------------------------


@pytest.mark.parametrize("key", sorted(CATALOG))
def test_every_adapter_has_a_valid_default_schema(key: str) -> None:
    schema = default_schema(CATALOG[key])
    assert schema["additionalProperties"] is False
    assert set(schema["required"]) == CATALOG[key].required_fields


def test_narrowing_is_allowed_and_normalised() -> None:
    schema = lookup_schema(pattern="^c-[0-9]{4}$", description="Customer ID")
    out = validate_tool_schema(schema, LOOKUP)
    assert out["properties"]["customer_id"]["pattern"] == "^c-[0-9]{4}$"
    assert list(out) == sorted(out)


def test_hash_is_stable_across_key_order() -> None:
    a = validate_tool_schema(lookup_schema(), LOOKUP)
    reordered = dict(reversed(list(lookup_schema().items())))
    b = validate_tool_schema(reordered, LOOKUP)
    assert schema_sha256(a) == schema_sha256(b)
    c = validate_tool_schema(lookup_schema(maxLength=10), LOOKUP)
    assert schema_sha256(a) != schema_sha256(c)


def test_ticket_priority_enum_may_be_narrowed() -> None:
    schema = default_schema(TICKET)
    schema = copy.deepcopy(schema)
    schema["properties"]["priority"]["enum"] = ["low", "normal"]
    assert validate_tool_schema(schema, TICKET)["properties"]["priority"]["enum"] == [
        "low",
        "normal",
    ]


def test_adapters_define_risk_floors() -> None:
    assert CATALOG["email_send"].min_risk is RiskTier.HIGH
    assert CATALOG["customer_lookup"].resource_arg == "customer_id"
    assert CATALOG["document_search"].resource_arg is None


# --- the malicious corpus ----------------------------------------------------------------

CORPUS: list[tuple[str, Any, str]] = [
    ("not an object", ["type", "object"], "JSON object"),
    ("remote $ref", {**lookup_schema(), "$ref": "https://evil.example/schema.json"}, "$ref"),
    (
        "nested local $ref",
        lookup_schema(**{"$ref": "#/definitions/x"}),
        "$ref",
    ),
    ("$schema keyword", {**lookup_schema(), "$schema": "x"}, "unsupported top-level"),
    (
        "additionalProperties missing",
        {k: v for k, v in lookup_schema().items() if k != "additionalProperties"},
        "additionalProperties must be false",
    ),
    (
        "additionalProperties true",
        {**lookup_schema(), "additionalProperties": True},
        "additionalProperties must be false",
    ),
    (
        "patternProperties",
        {**lookup_schema(), "patternProperties": {".*": {}}},
        "unsupported top-level",
    ),
    ("wrong top type", {**lookup_schema(), "type": "array"}, "type must be 'object'"),
    ("empty properties", {**lookup_schema(), "properties": {}}, "non-empty"),
    (
        "field the adapter does not forward (tenant smuggling)",
        {
            **lookup_schema(),
            "properties": {
                "customer_id": {"type": "string", "maxLength": 32},
                "tenant_id": {"type": "string", "maxLength": 32},
            },
        },
        "not forwarded",
    ),
    (
        "adapter-required field not required",
        {**lookup_schema(), "required": []},
        "requires these to be required",
    ),
    (
        "required names an undeclared field",
        {**lookup_schema(), "required": ["customer_id", "x"]},
        "undeclared",
    ),
    (
        "string without maxLength",
        {**lookup_schema(), "properties": {"customer_id": {"type": "string"}}},
        "maxLength is required",
    ),
    ("maxLength above adapter cap", lookup_schema(maxLength=10_000), "may not exceed 64"),
    (
        "wrong type for adapter field",
        {**lookup_schema(), "properties": {"customer_id": {"type": "integer"}}},
        "type must be 'string'",
    ),
    (
        "nested object property",
        {**lookup_schema(), "properties": {"customer_id": {"type": "object", "properties": {}}}},
        "type must be 'string'",
    ),
    ("format keyword", lookup_schema(format="uri"), "unsupported keywords"),
    ("default keyword", lookup_schema(default="c-2001"), "unsupported keywords"),
    ("ReDoS nested quantifier", lookup_schema(pattern="^(a+)+$"), "catastrophic backtracking"),
    ("ReDoS star of star", lookup_schema(pattern="(x*)*y"), "catastrophic backtracking"),
    ("ReDoS counted group", lookup_schema(pattern="(ab+){2,}"), "catastrophic backtracking"),
    ("backreference", lookup_schema(pattern="(a)\\1"), "catastrophic backtracking"),
    ("lookahead", lookup_schema(pattern="(?=a)a"), "catastrophic backtracking"),
    ("pattern too long", lookup_schema(pattern="a" * 101), "1-100 characters"),
    ("invalid regex", lookup_schema(pattern="(unclosed"), "not a valid regular expression"),
    ("huge description", lookup_schema(description="x" * 501), "at most 500"),
    ("non-string description", lookup_schema(description={"nested": True}), "at most 500"),
    (
        "bad property name",
        {**lookup_schema(), "properties": {"Customer-ID": {"type": "string", "maxLength": 5}}},
        "must match",
    ),
    ("minLength above maxLength", lookup_schema(minLength=50, maxLength=10), "exceeds maxLength"),
    ("boolean as maxLength", lookup_schema(maxLength=True), "maxLength is required"),
    (
        "enum widening",
        {
            **default_schema(TICKET),
            "properties": {
                **default_schema(TICKET)["properties"],
                "priority": {"type": "string", "enum": ["low", "urgent"]},
            },
        },
        "may only narrow",
    ),
]


@pytest.mark.parametrize(("name", "schema", "expected"), CORPUS, ids=[c[0] for c in CORPUS])
def test_malicious_metadata_is_rejected(name: str, schema: Any, expected: str) -> None:
    adapter = TICKET if "enum" in name else LOOKUP
    assert expected in problems(schema, adapter)


def test_integer_limits_cannot_be_widened() -> None:
    schema = default_schema(SEARCH)
    schema = copy.deepcopy(schema)
    schema["properties"]["limit"] = {"type": "integer", "minimum": 0, "maximum": 1000}
    message = problems(schema, SEARCH)
    assert "may not be below 1" in message and "may not exceed 20" in message


def test_oversized_and_deep_documents_rejected_before_inspection() -> None:
    big = lookup_schema(description="x" * 400)
    big["title"] = "y" * 40_000
    assert "exceeds" in problems(big)
    deep: dict[str, Any] = {}
    node = deep
    for _ in range(20):
        node["a"] = {}
        node = node["a"]
    assert "depth" in problems({**lookup_schema(), "title": deep})


def test_all_problems_are_reported_together() -> None:
    schema = {"type": "array", "properties": {"x": {}}, "additionalProperties": True}
    message = problems(schema)
    assert "type must be 'object'" in message
    assert "additionalProperties must be false" in message
    assert "not forwarded" in message
