#!/usr/bin/env python3
"""Read saved HTML/MHTML or office XML as inert JSON; never render or resolve URLs."""

import argparse
import hashlib
import io
import json
import lzma
import re
import sys
import zipfile
import zlib
from email import policy
from email.parser import BytesParser
from pathlib import Path

MAX_INPUT_BYTES = 16 * 1024 * 1024
MAX_EXPANDED_BYTES = 32 * 1024 * 1024
MAX_PARTS = 1024
OFFICE_SUFFIXES = {".docx", ".xlsx", ".pptx", ".odt", ".ods", ".odp"}


def inspect_material(path, *, encoding="utf-8"):
    """Return source text and locators without executing markup, XML or formulas.

    XML stays source text: no entity expansion, relationships, linked templates,
    embedded objects, macros or images are opened. No ZIP members are extracted.
    """
    path = Path(path)
    suffix = path.suffix.lower()
    if suffix not in {".html", ".htm", ".mhtml", ".mht"} | OFFICE_SUFFIXES:
        raise ValueError("unsupported format; use a verified inert/offline reader")
    with path.open("rb") as source:
        data = source.read(MAX_INPUT_BYTES + 1)
    if len(data) > MAX_INPUT_BYTES:
        raise ValueError("input exceeds source-reading limit")

    sections = []
    skipped = []
    expanded_size = 0

    def append_text(locator, payload, charset):
        nonlocal expanded_size
        expanded_size += len(payload)
        if expanded_size > MAX_EXPANDED_BYTES:
            raise ValueError("expanded text exceeds source-reading limit")
        sections.append({"locator": locator, "source_text": payload.decode(charset)})

    if suffix in {".html", ".htm"}:
        append_text("file", data, encoding)
    elif suffix in {".mhtml", ".mht"}:
        message = BytesParser(policy=policy.default).parsebytes(data)
        for number, part in enumerate(message.walk(), 1):
            if number > MAX_PARTS:
                raise ValueError("too many MIME parts")
            if part.defects:
                raise ValueError("malformed MIME structure")
            if part.is_multipart():
                continue
            locator = f"mime-part:{number}"
            if part.get_content_type() not in {"text/html", "text/plain"}:
                skipped.append(locator)
                continue
            encodings = part.get_all("Content-Transfer-Encoding", ["7bit"])
            transfer_encoding = str(encodings[0]).strip().lower()
            if len(encodings) != 1 or transfer_encoding not in {
                "7bit",
                "8bit",
                "binary",
                "base64",
                "quoted-printable",
            }:
                raise ValueError("unsupported MIME transfer encoding")
            if transfer_encoding == "quoted-printable" and re.search(
                r"=(?!(?:[0-9A-Fa-f]{2}|\r?\n))", part.get_payload()
            ):
                # The stdlib decoder silently drops an incomplete trailing '='.
                raise ValueError("invalid quoted-printable escape")
            payload = part.get_payload(decode=True)
            # Transfer-decoding defects can appear only after get_payload().
            if payload is None or part.defects:
                raise ValueError("cannot decode MIME text")
            append_text(locator, payload, part.get_content_charset() or encoding)
    else:
        with zipfile.ZipFile(io.BytesIO(data)) as package:
            members = package.infolist()
            if len(members) > MAX_PARTS:
                raise ValueError("too many office package members")
            if sum(member.file_size for member in members) > MAX_EXPANDED_BYTES:
                raise ValueError("expanded package exceeds source-reading limit")
            for number, member in enumerate(members, 1):
                locator = f"zip-member:{number}:{member.filename}"
                if member.is_dir():
                    continue
                if not member.filename.lower().endswith((".xml", ".rels")):
                    skipped.append(locator)
                    continue
                # Bounded read also checks actual decompressed data; never extract paths.
                with package.open(member) as stream:
                    payload = stream.read(MAX_EXPANDED_BYTES + 1)
                append_text(locator, payload, encoding)
    if not sections:
        raise ValueError(
            "no supported text sections; visual reading remains unverified"
        )
    return {
        "mode": "inert_source_only",
        "sha256": hashlib.sha256(data).hexdigest(),
        "byte_size": len(data),
        "sections": sections,
        "skipped_parts": skipped,
        "visual_reading_verified": False,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("file", type=Path)
    parser.add_argument("--encoding", default="utf-8", help="source charset, if known")
    args = parser.parse_args()
    try:
        result = inspect_material(args.file, encoding=args.encoding)
    except (
        OSError,
        ValueError,
        LookupError,
        zipfile.BadZipFile,
        zlib.error,
        lzma.LZMAError,
        RuntimeError,
        EOFError,
    ):
        # Do not echo private content, filenames, URLs or decoder exceptions.
        print(
            "INERT_READ_FAILED: unsupported, unreadable or over-limit input",
            file=sys.stderr,
        )
        return 1
    print(json.dumps(result, ensure_ascii=True, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
