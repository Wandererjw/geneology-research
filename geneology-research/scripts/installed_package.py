"""Inspect the loaded research package or install a verified local pair, offline."""

import argparse
import fcntl
import hashlib
import json
import os
import re
import shutil
import stat
import sys
import tempfile
from contextlib import contextmanager
from pathlib import Path

if __name__ == "__main__":
    sys.modules["installed_package"] = sys.modules[__name__]

from verify_supplement import verify

ROUTES = ("research-workspace", "atlas-contributions")
NAMES = ("geneology-research", "ex-ussr-kinship-research")
RECEIPT = ".geneology-research-install.json"
INSTALL_LOCK = ".geneology-research-install.lock"


class PackageError(ValueError):
    """A safe diagnostic that contains no package contents or private file names."""


@contextmanager
def destination_lock(destination):
    """Serialize cooperating installers using a persistent per-destination inode."""
    destination.mkdir(parents=True, exist_ok=True)
    descriptor = os.open(
        destination / INSTALL_LOCK, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600
    )
    try:
        if not stat.S_ISREG(os.fstat(descriptor).st_mode):
            raise PackageError("Installation lock must be a regular file")
        fcntl.flock(descriptor, fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(descriptor, fcntl.LOCK_UN)
    finally:
        os.close(descriptor)
    # Do not unlink: waiters must continue locking the same inode.


def inventory(root):
    result = {}
    for path in sorted(root.rglob("*")):
        relative = path.relative_to(root)
        if any(part in {"__pycache__", ".git"} for part in relative.parts):
            continue
        if path.is_symlink():
            raise PackageError("Package symlinks are unsupported")
        if path.is_file():
            result[relative.as_posix()] = hashlib.sha256(path.read_bytes()).hexdigest()
    return result


def main_state(root, loaded_version):
    text = (root / "SKILL.md").read_text(encoding="utf-8")
    header = text.split("---", 2)[1] if text.startswith("---\n") else ""
    match = re.search(r'^  version: ["\']?([^"\'\s]+)', header, re.MULTILINE)
    version = match.group(1) if match else None
    routes = {
        route: f"references/{route}.md" in text
        and (root / "references" / f"{route}.md").is_file()
        for route in ROUTES
    }
    state = "outdated_installation"
    if version and all(routes.values()):
        state = "ready" if version == loaded_version else "reload_instructions_required"
    return {
        "disk_version": version,
        "loaded_version": loaded_version,
        "routes": routes,
        "state": state,
    }


def check(root, loaded_version, supplement):
    state = main_state(root, loaded_version)
    if (root / "scripts/check_suite.py").is_file():
        from check_suite import check as check_suite

        # Validate the entire release against the version just inspected.
        # main_state still requires an independent match with the loaded entry.
        if not check_suite(root.parent, state["disk_version"]):
            state["state"] = "outdated_installation"
    elif (
        os.path.lexists(root.parent / ".geneology-install-pending.json")
        or (root.parent / "geneology").exists()
        or "scripts/check_suite.py" in (root / "SKILL.md").read_text(encoding="utf-8")
    ):
        state["state"] = "outdated_installation"
    # This is the single compatibility check. No supplement instructions are loaded.
    try:
        manifest = json.loads(
            (root / "references/ex-ussr-upstream.lock.json").read_text()
        )
        errors = verify(supplement, manifest) if supplement else ["Supplement absent"]
    except (OSError, ValueError, TypeError):
        errors = ["Manifest unavailable"]
    supplement_state = (
        "absent" if supplement is None else "PIN_MISMATCH" if errors else "PIN_OK"
    )
    return {
        "main": state,
        "supplement": supplement_state,
        "supplement_instructions_allowed": not errors and state["state"] == "ready",
        "workflow": "main_references",
        "mcp_readiness": "not_checked",
    }


def install(source, supplement, destination, backups, replace_with_backup=False):
    if any(path.is_symlink() for path in (source, supplement, destination, backups)):
        raise PackageError("Package roots cannot be symlinks")
    source, supplement, destination, backups = (
        path.resolve() for path in (source, supplement, destination, backups)
    )
    if (
        backups == destination
        or destination in backups.parents
        or backups in destination.parents
    ):
        raise PackageError("Backup and discovery roots must be separate")
    for candidate in (source, supplement):
        if (
            candidate == destination
            or destination in candidate.parents
            or candidate in destination.parents
        ):
            raise PackageError("Sources must be outside discovery root")
    for candidate in (source, supplement):
        if (
            candidate == backups
            or backups in candidate.parents
            or candidate in backups.parents
        ):
            raise PackageError("Sources must be outside backup root")
    with destination_lock(destination):
        return install_locked(
            source, supplement, destination, backups, replace_with_backup
        )


def install_locked(source, supplement, destination, backups, replace_with_backup):
    """Observe, stage, publish and roll back only while holding destination_lock."""
    from bundle_install import PENDING, SKILLS

    try:
        receipt = json.loads((destination / RECEIPT).read_text())
    except (OSError, ValueError):
        receipt = {}
    suite_receipt = isinstance(receipt, dict) and any(
        name in receipt for name in SKILLS if name != NAMES[0]
    )
    if (
        suite_receipt
        or (source / "scripts/check_suite.py").exists()
        or (destination / PENDING).exists()
        or any((destination / name).exists() for name in SKILLS if name != NAMES[0])
    ):
        raise PackageError(
            "A six-skill suite requires install-suite; partial update refused"
        )
    expected = {NAMES[0]: inventory(source), NAMES[1]: inventory(supplement)}
    if not expected[NAMES[0]] or not expected[NAMES[1]]:
        raise PackageError("Empty source package")
    receipt_path = destination / RECEIPT
    if receipt_path.is_symlink() or any(
        (destination / name).is_symlink() for name in NAMES
    ):
        raise PackageError("Installed package roots and receipt cannot be symlinks")
    try:
        previous = json.loads(receipt_path.read_text())
    except (OSError, ValueError):
        previous = {}
    if not isinstance(previous, dict):
        previous = {}
    observed = {
        name: inventory(destination / name) if (destination / name).exists() else None
        for name in NAMES
    }
    changed = any(
        (destination / name).exists() and observed[name] != previous.get(name)
        for name in NAMES
    )
    if changed and not replace_with_backup:
        raise PackageError(
            "Unmanaged or locally modified installation; use --replace-with-backup"
        )
    backups.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="pair-stage-", dir=backups) as temporary:
        stage = Path(temporary)
        for name, candidate in ((NAMES[0], source), (NAMES[1], supplement)):
            shutil.copytree(
                candidate,
                stage / name,
                ignore=shutil.ignore_patterns("__pycache__", ".git"),
            )
        staged = stage / NAMES[0]
        version = main_state(staged, "")["disk_version"]
        result = check(staged, version, stage / NAMES[1])
        if not result["supplement_instructions_allowed"]:
            raise PackageError("Source pair is not compatible or lacks current routes")
        if any(inventory(stage / name) != expected[name] for name in NAMES):
            raise PackageError("Source changed during staging")
        if any(
            (inventory(destination / name) if (destination / name).exists() else None)
            != observed[name]
            for name in NAMES
        ):
            raise PackageError(
                "Installation changed during staging; retry after resolving concurrent edits"
            )
        backup = Path(tempfile.mkdtemp(prefix="research-pair-backup-", dir=backups))
        moved, published = [], []
        try:
            for name in NAMES:
                target = destination / name
                if target.exists():
                    target.rename(backup / name)
                    moved.append(name)
                (stage / name).rename(target)
                published.append(name)
            if receipt_path.exists():
                shutil.copy2(receipt_path, backup / RECEIPT)
            receipt_path.write_text(json.dumps(expected, sort_keys=True) + "\n")
        except BaseException:
            for name in reversed(published):
                shutil.rmtree(destination / name)
            for name in reversed(moved):
                (backup / name).rename(destination / name)
            old_receipt = backup / RECEIPT
            if old_receipt.exists():
                shutil.copy2(old_receipt, receipt_path)
            elif receipt_path.exists() and not previous:
                receipt_path.unlink()
            raise
    return {
        "installed": list(NAMES),
        "backup": str(backup),
        "new_chat_required": False,
        "reload_instructions_required": True,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    inspect = commands.add_parser("check")
    inspect.add_argument("--skill-dir", type=Path, required=True)
    inspect.add_argument("--loaded-version", required=True)
    inspect.add_argument("--supplement-dir", type=Path)
    update = commands.add_parser("install")
    update.add_argument("--source", type=Path, required=True)
    update.add_argument("--supplement-source", type=Path, required=True)
    update.add_argument("--skills-dir", type=Path, required=True)
    update.add_argument("--backup-dir", type=Path, required=True)
    update.add_argument("--replace-with-backup", action="store_true")
    suite = commands.add_parser("install-suite")
    suite.add_argument("--source", type=Path, required=True)
    suite.add_argument("--skills-dir", type=Path, required=True)
    suite.add_argument("--backup-dir", type=Path, required=True)
    suite.add_argument("--supplement-source", type=Path)
    suite.add_argument("--replace-with-backup", action="store_true")
    recover = commands.add_parser("recover-suite")
    recover.add_argument("--skills-dir", type=Path, required=True)
    rollback = commands.add_parser("rollback-suite")
    rollback.add_argument("--skills-dir", type=Path, required=True)
    rollback.add_argument("--backup-dir", type=Path, required=True)
    args = parser.parse_args()
    try:
        if args.command == "check":
            result = check(args.skill_dir, args.loaded_version, args.supplement_dir)
        elif args.command == "install-suite":
            from bundle_install import install_suite

            result = install_suite(
                args.source,
                args.skills_dir,
                args.backup_dir,
                args.supplement_source,
                args.replace_with_backup,
            )
        elif args.command == "recover-suite":
            from bundle_install import recover_suite

            result = recover_suite(args.skills_dir)
        elif args.command == "rollback-suite":
            from bundle_install import rollback_suite

            result = rollback_suite(args.skills_dir, args.backup_dir)
        else:
            result = install(
                args.source,
                args.supplement_source,
                args.skills_dir,
                args.backup_dir,
                args.replace_with_backup,
            )
    except PackageError as error:
        parser.exit(1, str(error) + "\n")
    except (OSError, ValueError, TypeError):
        parser.exit(
            1,
            "Package check/update failed; inspect paths, pair pin and local modifications.\n",
        )
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if args.command != "check" or result["main"]["state"] == "ready" else 1


if __name__ == "__main__":
    raise SystemExit(main())
