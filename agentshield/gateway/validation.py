"""Strict argument validation, normalization, and size limits before server contact (GW-02)."""

from __future__ import annotations

import unicodedata
from dataclasses import dataclass
from typing import Any

from jsonschema import Draft202012Validator
from jsonschema.exceptions import SchemaError
from jsonschema.exceptions import ValidationError as JsonSchemaValidationError

from agentshield.core.hashing import canonical_json, sha256_canonical

DEFAULT_MAX_BYTES = 65_536
DEFAULT_MAX_DEPTH = 12


class ArgumentValidationError(ValueError):
    """Structured error raised when tool arguments violate schema, size, or depth rules."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


@dataclass(frozen=True)
class ValidatedArguments:
    """Normalized, schema-validated argument mapping bound to its SHA-256 hash."""

    arguments: dict[str, Any]
    argument_hash: str
    serialized_size: int


def _normalize_value(value: Any, *, depth: int, max_depth: int) -> Any:
    if depth > max_depth:
        raise ArgumentValidationError(
            "ARGUMENT_DEPTH_EXCEEDED",
            f"Tool arguments exceed maximum nesting depth of {max_depth}",
        )
    if isinstance(value, str):
        return unicodedata.normalize("NFKC", value)
    if isinstance(value, dict):
        return {
            unicodedata.normalize("NFKC", str(k)): _normalize_value(
                v, depth=depth + 1, max_depth=max_depth
            )
            for k, v in value.items()
        }
    if isinstance(value, list):
        return [_normalize_value(item, depth=depth + 1, max_depth=max_depth) for item in value]
    if value is None or isinstance(value, (bool, int, float)):
        return value
    raise ArgumentValidationError(
        "ARGUMENT_UNSUPPORTED_TYPE",
        f"Unsupported argument type: {type(value).__name__}",
    )


def validate_tool_arguments(
    arguments: dict[str, Any],
    input_schema: dict[str, Any],
    *,
    max_bytes: int = DEFAULT_MAX_BYTES,
    max_depth: int = DEFAULT_MAX_DEPTH,
) -> ValidatedArguments:
    """Normalize, bound-check, and JSON-Schema validate tool arguments."""
    if not isinstance(arguments, dict):
        raise ArgumentValidationError("ARGUMENT_NOT_OBJECT", "Tool arguments must be a JSON object")

    normalized = _normalize_value(arguments, depth=0, max_depth=max_depth)
    if not isinstance(normalized, dict):
        raise ArgumentValidationError("ARGUMENT_NOT_OBJECT", "Tool arguments must be a JSON object")

    try:
        serialized = canonical_json(normalized)
    except TypeError as exc:
        raise ArgumentValidationError("ARGUMENT_NOT_SERIALIZABLE", str(exc)) from exc

    byte_size = len(serialized.encode("utf-8"))
    if byte_size > max_bytes:
        raise ArgumentValidationError(
            "ARGUMENT_SIZE_EXCEEDED",
            f"Serialized arguments ({byte_size} bytes) exceed limit of {max_bytes} bytes",
        )

    try:
        validator = Draft202012Validator(input_schema)
        validator.validate(normalized)
    except SchemaError as exc:
        raise ArgumentValidationError(
            "INVALID_TOOL_SCHEMA",
            f"Registered tool schema is invalid: {exc.message}",
        ) from exc
    except JsonSchemaValidationError as exc:
        raise ArgumentValidationError(
            "ARGUMENT_SCHEMA_VIOLATION",
            f"Arguments failed schema validation: {exc.message}",
        ) from exc

    return ValidatedArguments(
        arguments=normalized,
        argument_hash=sha256_canonical(normalized),
        serialized_size=byte_size,
    )
