"""Bounded outer JSON carrying base64. Descriptor JSON still uses PK-JSON1."""
import json
from phishkeen_contracts.validation import ContractError, require


def load_transport(raw, maximum):
    require(type(raw) is bytes and len(raw) <= maximum, "PARSER_OUTPUT_LIMIT")
    try:
        text = raw.decode("utf-8", "strict")
        depth, quoted, escaped = 0, False, False
        for char in text:
            if quoted:
                if escaped:
                    escaped = False
                elif char == "\\":
                    escaped = True
                elif char == '"':
                    quoted = False
            elif char == '"':
                quoted = True
            elif char in "[{":
                depth += 1
                require(depth <= 8, "JSON_DEPTH")
            elif char in "]}":
                depth -= 1

        def pairs(items):
            result = {}
            for key, value in items:
                require(key not in result, "DUPLICATE_KEY")
                result[key] = value
            return result

        def reject_number(_):
            raise ContractError("NON_INTEGER_NUMBER")

        return json.loads(text, object_pairs_hook=pairs, parse_float=reject_number, parse_constant=reject_number)
    except (UnicodeError, ValueError, RecursionError) as error:
        if isinstance(error, ContractError):
            raise
        raise ContractError("INVALID_JSON") from None
