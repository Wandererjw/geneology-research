"""Check a locally installed set before reading sibling instructions.

The release builder copies this file from geneology-research into each entry.
The local receipt detects drift. Release provenance is checked at installation.
"""

import argparse
import hashlib
import json
import os
import re
from pathlib import Path

SKILLS = (
    "geneology",
    "geneology-research",
    "geneology-archive",
    "geneology-local-history",
    "geneology-interview",
    "geneology-writer",
)
PENDING = ".geneology-install-pending.json"
RECEIPT = ".geneology-research-install.json"


def _raise_error(error):
    raise error


def _verified_version(folder, files):
    if not isinstance(files, dict) or folder.is_symlink() or not folder.is_dir():
        return None
    required = {
        "SKILL.md",
        "agents/openai.yaml",
        "scripts/check_suite.py",
        "LICENSE",
        "THIRD_PARTY_NOTICES.md",
    }
    if not required.issubset(files):
        return None
    seen = set()
    entry = None
    for root, directories, names in os.walk(folder, onerror=_raise_error):
        for name in directories + names:
            if (Path(root) / name).is_symlink() or name == ".git":
                return None
        for name in names:
            path = Path(root) / name
            relative = path.relative_to(folder)
            if not path.is_file():
                return None
            if "__pycache__" in relative.parts[:-1] and name.endswith(".pyc"):
                continue
            key = relative.as_posix()
            data = path.read_bytes()
            if files.get(key) != hashlib.sha256(data).hexdigest():
                return None
            if key == "SKILL.md":
                entry = data
            seen.add(key)
    if entry is None or seen != set(files):
        return None
    header = entry.decode("utf-8").split("---\n", 2)
    if (
        len(header) != 3
        or header[0]
        or re.findall(r"^name: (.+)$", header[1], re.MULTILINE) != [folder.name]
    ):
        return None
    versions = re.findall(
        r'^  version: "([0-9]+\.[0-9]+\.[0-9]+)"$', header[1], re.MULTILINE
    )
    return versions[0] if len(versions) == 1 else None


def _matches(folder, files, version):
    return isinstance(version, str) and _verified_version(folder, files) == version


def suite_status(skills_dir: Path, loaded_version: str) -> str:
    """Only a complete, unchanged release can request an in-chat reload."""
    receipt = skills_dir / RECEIPT
    pending = skills_dir / PENDING
    try:
        if (
            skills_dir.is_symlink()
            or os.path.lexists(pending)
            or receipt.is_symlink()
            or not receipt.is_file()
        ):
            return "SUITE_NOT_VERIFIED"
        before = receipt.read_bytes()
        files = json.loads(before)
        if not isinstance(files, dict):
            return "SUITE_NOT_VERIFIED"
        versions = {
            _verified_version(skills_dir / name, files.get(name)) for name in SKILLS
        }
        if (
            None in versions
            or len(versions) != 1
            or os.path.lexists(pending)
            or receipt.is_symlink()
            or receipt.read_bytes() != before
        ):
            return "SUITE_NOT_VERIFIED"
        return "SUITE_READY" if loaded_version in versions else "SUITE_RELOAD_REQUIRED"
    except (OSError, ValueError, TypeError):
        return "SUITE_NOT_VERIFIED"


def check(skills_dir: Path, loaded_version: str) -> bool:
    return suite_status(skills_dir, loaded_version) == "SUITE_READY"


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--loaded-version", required=True)
    args = parser.parse_args()
    skill = Path(__file__).absolute().parents[1]
    status = (
        suite_status(skill.parent, args.loaded_version)
        if skill.name in SKILLS
        else "SUITE_NOT_VERIFIED"
    )
    print(status)
    raise SystemExit(0 if status == "SUITE_READY" else 1)
