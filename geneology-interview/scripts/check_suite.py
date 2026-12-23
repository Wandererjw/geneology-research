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


def _matches(folder, files, version):
    if not isinstance(files, dict) or folder.is_symlink() or not folder.is_dir():
        return False
    required = {
        "SKILL.md",
        "agents/openai.yaml",
        "scripts/check_suite.py",
        "LICENSE",
        "THIRD_PARTY_NOTICES.md",
    }
    if not required.issubset(files):
        return False
    seen = set()
    for root, directories, names in os.walk(folder, onerror=_raise_error):
        for name in directories + names:
            if (Path(root) / name).is_symlink() or name == ".git":
                return False
        for name in names:
            path = Path(root) / name
            relative = path.relative_to(folder)
            if not path.is_file():
                return False
            if "__pycache__" in relative.parts[:-1] and name.endswith(".pyc"):
                continue
            key = relative.as_posix()
            if files.get(key) != hashlib.sha256(path.read_bytes()).hexdigest():
                return False
            seen.add(key)
    if seen != set(files):
        return False
    header = (folder / "SKILL.md").read_text(encoding="utf-8").split("---\n", 2)
    return (
        len(header) == 3
        and not header[0]
        and re.findall(r"^name: (.+)$", header[1], re.MULTILINE) == [folder.name]
        and re.findall(r'^  version: "([0-9]+\.[0-9]+\.[0-9]+)"$', header[1], re.MULTILINE)
        == [version]
    )


def check(skills_dir: Path, loaded_version: str) -> bool:
    receipt = skills_dir / RECEIPT
    pending = skills_dir / PENDING
    try:
        if (
            skills_dir.is_symlink()
            or os.path.lexists(pending)
            or receipt.is_symlink()
            or not receipt.is_file()
        ):
            return False
        before = receipt.read_bytes()
        files = json.loads(before)
        return (
            isinstance(files, dict)
            and all(
                _matches(skills_dir / name, files.get(name), loaded_version)
                for name in SKILLS
            )
            and not os.path.lexists(pending)
            and not receipt.is_symlink()
            and receipt.read_bytes() == before
        )
    except (OSError, ValueError, TypeError):
        return False


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--loaded-version", required=True)
    args = parser.parse_args()
    skill = Path(__file__).absolute().parents[1]
    ready = skill.name in SKILLS and check(skill.parent, args.loaded_version)
    print("SUITE_READY" if ready else "SUITE_NOT_VERIFIED")
    raise SystemExit(0 if ready else 1)
