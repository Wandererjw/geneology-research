#!/usr/bin/env python3
"""Verify the local ex-ussr source snapshot without executing it or using the network."""

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

LOCK = Path(__file__).resolve().parents[1] / "references/ex-ussr-upstream.lock.json"


def verify(skill_dir, manifest):
    """Return content/manifest errors; never load Python modules from the target."""
    if not isinstance(manifest, dict) or manifest.get("schema_version") != 1:
        return ["Unsupported manifest schema"]
    if not isinstance(manifest.get("files"), dict):
        return ["Unsupported manifest schema"]
    expected = manifest["files"]
    if not expected or "SKILL.md" not in expected:
        return ["Manifest has no skill entrypoint"]
    root = Path(skill_dir).resolve()
    if not root.is_dir():
        return ["Skill directory is missing"]
    errors = []
    for name, digest in expected.items():
        relative = Path(name)
        if relative.is_absolute() or ".." in relative.parts or relative.as_posix() != name:
            errors.append("Manifest contains an unsafe path")
            continue
        if not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest):
            errors.append("Manifest contains an invalid digest")
            continue
        target = root / relative
        if any(part.is_symlink() for part in [target, *target.parents] if part != root):
            errors.append(f"Symlink is not a source file: {name}")
        elif not target.is_file():
            errors.append(f"Missing source file: {name}")
        elif hashlib.sha256(target.read_bytes()).hexdigest() != digest:
            errors.append(f"Changed source file: {name}")
    actual = set()
    for target in root.rglob("*"):
        relative = target.relative_to(root)
        # Interpreter caches and checkout metadata are not upstream source.
        if any(part in {"__pycache__", ".git"} for part in relative.parts):
            continue
        if target.is_symlink() or target.is_file():
            actual.add(relative.as_posix())
    extra_count = len(actual - set(expected))
    if extra_count:
        # Do not expose names/content of accidentally placed private case files.
        errors.append(f"Unexpected files: {extra_count}")
    return errors


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--skill-dir", required=True, type=Path)
    args = parser.parse_args()
    try:
        manifest = json.loads(LOCK.read_text(encoding="utf-8"))
        errors = verify(args.skill_dir, manifest)
    except (OSError, ValueError, TypeError):
        print("PIN_MISMATCH: cannot read source files or manifest", file=sys.stderr)
        return 1
    if errors:
        print("PIN_MISMATCH: " + "; ".join(errors), file=sys.stderr)
        return 1
    print(
        f"PIN_OK: {manifest['name']} {manifest['version']} "
        f"{manifest['revision']} ({len(manifest['files'])} source files)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
