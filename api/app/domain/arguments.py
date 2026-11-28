"""Call-time validation of tool arguments against a tool version's (already vetted) schema.

The schema subset is closed (see tool_schema.py), so validation is a small interpreter rather
than a general JSON Schema engine:

* only declared properties are accepted (``additionalProperties`` is always false), so a
  model cannot add ``tenant_id``, ``approval_id`` or anything else;
* strings must be strings, integers must be integers (booleans are not integers);
* ``pattern`` is evaluated with the ``regex`` module and a hard time limit, as a second line
  of defence behind the registration-time ReDoS check; a timeout is a violation.

Problems are reported by field name and rule only, never with the submitted value.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any

import regex

PATTERN_TIMEOUT_SECONDS = 0.05


class ArgumentError(ValueError):
    def __init__(self, problems: list[str]) -> None:
        super().__init__("; ".join(problems))
        self.problems = problems


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def validate_arguments(arguments: Any, schema: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(arguments, dict):
        raise ArgumentError(["arguments must be an object"])
    properties: dict[str, Any] = schema.get("properties", {})
    problems: list[str] = []
    for name in sorted(set(arguments) - set(properties)):
        problems.append(f"'{name}' is not an argument of this tool")
    for name in schema.get("required", []):
        if name not in arguments:
            problems.append(f"'{name}' is required")
    for name, value in arguments.items():
        prop = properties.get(name)
        if prop is None:
            continue
        if prop["type"] == "string":
            if not isinstance(value, str):
                problems.append(f"'{name}' must be a string")
                continue
            if "\x00" in value:
                problems.append(f"'{name}' must not contain NUL characters")
            if "maxLength" in prop and len(value) > prop["maxLength"]:
                problems.append(f"'{name}' is longer than {prop['maxLength']} characters")
            if len(value) < prop.get("minLength", 0):
                problems.append(f"'{name}' is shorter than {prop['minLength']} characters")
            if "pattern" in prop:
                try:
                    if (
                        regex.search(prop["pattern"], value, timeout=PATTERN_TIMEOUT_SECONDS)
                        is None
                    ):
                        problems.append(f"'{name}' does not match the required pattern")
                except TimeoutError:
                    problems.append(f"'{name}' pattern check timed out")
        elif prop["type"] == "integer":
            if not _is_int(value):
                problems.append(f"'{name}' must be an integer")
                continue
            if "minimum" in prop and value < prop["minimum"]:
                problems.append(f"'{name}' is below {prop['minimum']}")
            if "maximum" in prop and value > prop["maximum"]:
                problems.append(f"'{name}' is above {prop['maximum']}")
        if "enum" in prop and value not in prop["enum"]:
            problems.append(f"'{name}' is not one of the allowed values")
    if problems:
        raise ArgumentError(problems)
    return dict(arguments)


def canonical_json(value: Any) -> str:
    """Sorted keys, no whitespace, UTF-8: JCS-compatible for string/integer arguments."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def params_sha256(arguments: dict[str, Any]) -> str:
    return hashlib.sha256(canonical_json(arguments).encode()).hexdigest()
