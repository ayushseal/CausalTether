"""RFC 8785 canonical JSON for the AegisFlow integer-only profile."""

import hashlib
import json
from typing import cast

MAX_JSON_BYTES = 65536
MAX_METADATA_BYTES = 16384
MAX_DEPTH = 32
MAX_SAFE_INTEGER = 2**53 - 1
type Json = None | bool | int | str | list[Json] | dict[str, Json]


def canonical_json(value: object) -> bytes:
    """Encode JSON using UTF-16 property ordering and UTF-8 output."""
    parts: list[str] = []

    def encode(item: object, depth: int) -> None:
        if item is None:
            parts.append("null")
        elif isinstance(item, bool):
            parts.append("true" if item else "false")
        elif isinstance(item, int) and -MAX_SAFE_INTEGER <= item <= MAX_SAFE_INTEGER:
            parts.append(str(int(item)))
        elif isinstance(item, str):
            parts.append(json.dumps(item, ensure_ascii=False))
        elif isinstance(item, (list, dict)) and depth <= MAX_DEPTH:
            if isinstance(item, list):
                parts.append("[")
                for index, element in enumerate(cast(list[object], item)):
                    if index:
                        parts.append(",")
                    encode(element, depth + 1)
                parts.append("]")
            else:
                mapping = cast(dict[object, object], item)
                keys: list[str] = []
                for key in mapping:
                    if not isinstance(key, str):
                        raise ValueError("JSON object key must be a string")  # noqa: TRY004
                    keys.append(key)
                parts.append("{")
                for index, key in enumerate(
                    sorted(keys, key=lambda s: s.encode("utf-16-be"))
                ):
                    if index:
                        parts.append(",")
                    encode(key, depth + 1)
                    parts.append(":")
                    encode(mapping[key], depth + 1)
                parts.append("}")
        else:
            raise ValueError("JSON type, depth or integer outside application profile")

    encode(value, 1)
    return "".join(parts).encode("utf-8")


def json_sha256(value: object) -> str:
    return hashlib.sha256(canonical_json(value)).hexdigest()


def _unique_object(pairs: list[tuple[str, Json]]) -> dict[str, Json]:
    result: dict[str, Json] = {}
    for name, value in pairs:
        if name in result:
            raise ValueError("Duplicate JSON object key")
        result[name] = value
    return result


def _parse_integer(token: str) -> int:
    if len(token.lstrip("-")) > 16:
        raise ValueError("JSON integer outside safe range")
    result = int(token)
    if abs(result) > MAX_SAFE_INTEGER:
        raise ValueError("JSON integer outside safe range")
    return result


def _reject_number(token: str) -> int:
    raise ValueError("Floats and non-finite numbers are excluded")


def parse_json(
    raw: bytes, *, max_bytes: int = MAX_JSON_BYTES, require_canonical: bool = False
) -> Json:
    """Bound raw size and nesting before decoding or reading JSON values."""
    if len(raw) > max_bytes:
        raise ValueError("JSON byte limit exceeded")
    depth = 0
    quoted = escaped = False
    for byte in raw:
        if quoted:
            if escaped:
                escaped = False
            elif byte == 92:
                escaped = True
            elif byte == 34:
                quoted = False
        elif byte == 34:
            quoted = True
        elif byte in (91, 123):
            depth += 1
            if depth > MAX_DEPTH:
                raise ValueError("JSON depth limit exceeded")
        elif byte in (93, 125):
            depth -= 1
            if depth < 0:
                raise ValueError("Unbalanced JSON containers")

    result = cast(
        Json,
        json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_unique_object,
            parse_int=_parse_integer,
            parse_float=_reject_number,
            parse_constant=_reject_number,
        ),
    )
    canonical = canonical_json(result)  # Also rejects unpaired Unicode surrogates.
    if require_canonical and raw != canonical:
        raise ValueError("Non-canonical JSON")
    return result
