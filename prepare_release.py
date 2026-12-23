"""Rebuild/check this standalone repository's explicit release inventory, offline."""

import argparse
import hashlib
import json
import os
import re
import subprocess
from pathlib import Path, PurePosixPath

REPOSITORY = "https://github.com/Wandererjw/geneology-research"
MANIFEST = "release-manifest.json"
SUMS = "SHA256SUMS"
LEGAL = ("LICENSE", "THIRD_PARTY_NOTICES.md")
SKILLS = (
    "geneology",
    "geneology-research",
    "geneology-archive",
    "geneology-local-history",
    "geneology-interview",
    "geneology-writer",
)
CHECKER = "geneology-research/scripts/check_suite.py"
GENERATED = {
    **{f"{skill}/{file}": file for skill in SKILLS for file in LEGAL},
    **{
        f"{skill}/scripts/check_suite.py": CHECKER
        for skill in SKILLS
        if skill != "geneology-research"
    },
}
REQUIRED = {
    "README.md",
    "prepare_release.py",
    *LEGAL,
    CHECKER,
    *GENERATED,
    "geneology-research/references/shared-workflow.md",
    "geneology-research/references/ex-ussr-upstream.lock.json",
    "geneology-research/scripts/installed_package.py",
    "geneology-research/scripts/bundle_install.py",
    *(
        f"{name}/{file}"
        for name in SKILLS
        for file in ("SKILL.md", "agents/openai.yaml")
    ),
}


def git_checkout(root):
    # Do not let inherited Git context make arbitrary metadata look like this checkout.
    environment = {
        key: value for key, value in os.environ.items() if not key.startswith("GIT_")
    }
    result = subprocess.run(
        ["git", "--no-optional-locks", "-C", str(root), "rev-parse", "--show-toplevel"],
        env=environment,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
        check=False,
    )
    return (
        result.returncode == 0 and Path(result.stdout.rstrip("\r\n")).resolve() == root
    )


def inventory(root):
    actual = set()

    def failed_walk(error):
        raise error

    for directory, directories, filenames in os.walk(
        root, followlinks=False, onerror=failed_walk
    ):
        parent = Path(directory)
        for name in [*directories, *filenames]:
            path = parent / name
            if path.is_symlink():
                raise ValueError("release_symlink")
            if name == ".git":
                if (
                    parent != root
                    or not (path.is_dir() or path.is_file())
                    or not git_checkout(root)
                ):
                    raise ValueError("invalid_release_git_metadata")
                if name in directories:
                    directories.remove(name)
                continue
            if name == "__pycache__":
                if not path.is_dir():
                    raise ValueError("invalid_release_cache")
                continue
            if name in filenames:
                if not path.is_file():
                    raise ValueError("invalid_release_file")
                relative = path.relative_to(root)
                if "__pycache__" not in relative.parts:
                    actual.add(relative.as_posix())
    return actual


def build(files):
    """One metadata builder shared by initial export and subsequent public releases."""
    if not REQUIRED.issubset(files):
        raise ValueError("missing_release_file")
    files = {name: data for name, data in files.items() if name not in {MANIFEST, SUMS}}
    upstream_lock = files.get(
        "geneology-research/references/ex-ussr-upstream.lock.json"
    )
    if upstream_lock is not None:
        pin = json.loads(upstream_lock)
        pinned_files = pin.get("files") if isinstance(pin, dict) else None
        expected_license = (
            pinned_files.get("LICENSE") if isinstance(pinned_files, dict) else None
        )
        blocks = re.findall(
            rb"```text\n(.*?)```", files["THIRD_PARTY_NOTICES.md"], re.DOTALL
        )
        if not blocks or hashlib.sha256(blocks[0]).hexdigest() != expected_license:
            raise ValueError("third_party_notice_pin_mismatch")
    for target, source in GENERATED.items():
        files[target] = files[source]
    if {p for p in files if PurePosixPath(p).name == "SKILL.md"} != {
        f"{skill}/SKILL.md" for skill in SKILLS
    }:
        raise ValueError("unexpected_skill")
    versions = set()
    for skill in SKILLS:
        text = files[f"{skill}/SKILL.md"].decode()
        parts = text.split("---\n", 2)
        if (
            len(parts) != 3
            or parts[0]
            or re.findall(r"^name: (.+)$", parts[1], re.MULTILINE) != [skill]
        ):
            raise ValueError("invalid_skill_header")
        version = re.findall(r'^  version: "([0-9]+\.[0-9]+\.[0-9]+)"$', parts[1], re.MULTILINE)
        if len(version) != 1 or f"--loaded-version {version[0]}`" not in parts[2]:
            raise ValueError("invalid_skill_version")
        versions.add(version[0])
    if len(versions) != 1:
        raise ValueError("mixed_skill_versions")
    version = versions.pop()
    manifest = {
        "schema_version": 2,
        "skills": list(SKILLS),
        "name": "geneology-research",
        "version": version,
        "repository": REPOSITORY,
        "tag": "v" + version,
        "publication_status": "prepared-locally",
        "published_revision": None,
        "license": "MIT",
        "third_party_notices": "THIRD_PARTY_NOTICES.md",
        "files": {
            name: hashlib.sha256(data).hexdigest()
            for name, data in sorted(files.items())
        },
    }
    files[MANIFEST] = (
        json.dumps(manifest, ensure_ascii=False, indent=2) + "\n"
    ).encode()
    files[SUMS] = "".join(
        f"{hashlib.sha256(data).hexdigest()}  {name}\n"
        for name, data in sorted(files.items())
    ).encode()
    return files


def load(root):
    if (root / MANIFEST).is_symlink():
        raise ValueError("release_symlink")
    manifest = json.loads((root / MANIFEST).read_text(encoding="utf-8"))
    if (
        not isinstance(manifest, dict)
        or manifest.get("schema_version") != 2
        or manifest.get("skills") != list(SKILLS)
    ):
        raise ValueError("invalid_suite_manifest")
    expected = manifest.get("files")
    if not isinstance(expected, dict) or not REQUIRED.issubset(expected):
        raise ValueError("invalid_release_inventory")
    for name, digest in expected.items():
        path = PurePosixPath(name)
        if (
            path.is_absolute()
            or not path.parts
            or path.as_posix() != name
            or any(part in {"..", ".git", "__pycache__"} for part in path.parts)
            or any(char in name for char in "\\\n\r\t")
            or not isinstance(digest, str)
            or not re.fullmatch(r"[0-9a-f]{64}", digest)
            or name in {MANIFEST, SUMS}
        ):
            raise ValueError("invalid_release_inventory")
    actual = inventory(root)
    if actual != set(expected) | {MANIFEST, SUMS}:
        raise ValueError("unreviewed_or_missing_release_files")
    return {name: (root / name).read_bytes() for name in expected}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument("--check", action="store_true")
    action.add_argument("--write", action="store_true")
    args = parser.parse_args()
    root = Path(__file__).resolve().parent
    try:
        files = build(load(root))
        if args.write:
            for name in [*GENERATED, MANIFEST, SUMS]:
                if (root / name).read_bytes() != files[name]:
                    (root / name).write_bytes(files[name])
        elif any((root / name).read_bytes() != data for name, data in files.items()):
            raise ValueError("release_bytes_changed")
    except (OSError, ValueError, TypeError, UnicodeError):
        # Never echo arbitrary filenames, file contents or exception text.
        print("RELEASE_CHECK_FAILED: inspect inventory, legal files and source changes")
        return 1
    print("RELEASE_PREPARED_LOCALLY" if args.write else "RELEASE_CHECK_OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
