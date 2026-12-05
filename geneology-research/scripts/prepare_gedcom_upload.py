#!/usr/bin/env python3
"""Build exact MCP upload arguments from an actually accessible GEDCOM attachment.

Reads only the explicit file. Does not contact a service, copy the original, or
apply anything. Pass the result as gedcom_import arguments; do not transcribe GEDCOM.
"""

import argparse
import base64
import hashlib
import json
import sys
from pathlib import Path

MAX_BYTES = 1024 * 1024


def prepare(path, key, previous_increment_id=None):
    source = Path(path)
    if source.suffix.lower() not in {".ged", ".gedcom"}:
        raise ValueError("gedcom_file_extension_invalid")
    try:
        with source.open("rb") as stream:
            raw = stream.read(MAX_BYTES + 1)
    except OSError:
        raise ValueError("gedcom_attachment_unavailable") from None
    if not raw:
        raise ValueError("gedcom_attachment_empty")
    if len(raw) > MAX_BYTES:
        raise ValueError("gedcom_attachment_too_large_max_1048576")
    if not isinstance(key, str) or not 1 <= len(key) <= 128:
        raise ValueError("idempotency_key_required")
    result = {
        "action": "upload",
        "idempotency_key": key,
        "filename": source.name,
        "byte_size": len(raw),
        "sha256": hashlib.sha256(raw).hexdigest(),
        "content_base64": base64.b64encode(raw).decode("ascii"),
    }
    if previous_increment_id:
        result["previous_increment_id"] = previous_increment_id
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("path")
    parser.add_argument("--key", required=True)
    parser.add_argument("--previous-increment-id")
    args = parser.parse_args()
    try:
        result = prepare(args.path, args.key, args.previous_increment_id)
    except ValueError as error:
        print(json.dumps({"error": str(error)}), file=sys.stderr)
        return 1
    print(json.dumps(result, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
