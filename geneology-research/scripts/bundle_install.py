"""Offline, journalled replacement of a complete local six-skill release."""

import hashlib
import json
import os
import re
import shutil
import tempfile
from pathlib import Path

SKILLS = (
    "geneology",
    "geneology-research",
    "geneology-archive",
    "geneology-local-history",
    "geneology-interview",
    "geneology-writer",
)
SUPPLEMENT = "ex-ussr-kinship-research"
RECEIPT = ".geneology-research-install.json"
PENDING = ".geneology-install-pending.json"
JOURNAL = "transaction.json"


def api():
    # Lazy import: installed_package imports this module only when needed.
    from installed_package import PackageError, destination_lock, inventory

    return PackageError, destination_lock, inventory


def fail(message):
    raise api()[0](message)


def inventory(path):
    if path.is_symlink() or (path.exists() and not path.is_dir()):
        fail("Package root must be a regular directory")
    if path.exists():
        for child in path.rglob("*"):
            if child.is_symlink() or not (child.is_file() or child.is_dir()):
                fail("Package symlinks and special files are unsupported")
    return api()[2](path) if path.exists() else None


def atomic_json(path, value):
    fd, temporary = tempfile.mkstemp(prefix=".install-write-", dir=path.parent)
    try:
        with os.fdopen(fd, "w") as stream:
            json.dump(value, stream, sort_keys=True)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        descriptor = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def read_json(path):
    if path.is_symlink():
        fail("Metadata symlinks are unsupported")
    return json.loads(path.read_text())


def roots(*paths):
    for path in paths:
        if path.is_symlink():
            fail("Package roots cannot be symlinks")
    resolved = [path.resolve() for path in paths]
    for index, left in enumerate(resolved):
        for right in resolved[index + 1 :]:
            if left == right or left in right.parents or right in left.parents:
                fail("Source, discovery and backup roots must be separate")
    return resolved


def validate_source(source):
    manifest = read_json(source / "release-manifest.json")
    if (
        manifest.get("schema_version") != 2
        or not isinstance(manifest.get("skills"), list)
        or len(manifest["skills"]) != 6
        or set(manifest["skills"]) != set(SKILLS)
    ):
        fail("Expected the complete schema-2 six-skill manifest")
    files = manifest.get("files")
    if not isinstance(files, dict) or not files:
        fail("Manifest files are unavailable")
    for relative, digest in files.items():
        path = Path(relative)
        if path.is_absolute() or ".." in path.parts or not path.parts:
            fail("Unsafe manifest path")
        candidate = source / path
        if any(
            part.is_symlink()
            for part in [candidate, *candidate.parents]
            if part == source or source in part.parents
        ):
            fail("Source symlinks are unsupported")
        if (
            not isinstance(digest, str)
            or not re.fullmatch("[0-9a-f]{64}", digest)
            or not candidate.is_file()
            or hashlib.sha256(candidate.read_bytes()).hexdigest() != digest
        ):
            fail("Source does not match its manifest")
    if set(inventory(source)) - {"release-manifest.json", "SHA256SUMS"} != set(files):
        fail("Source contains files outside its manifest")
    expected = {}
    version = manifest.get("version")
    for name in SKILLS:
        prefix = name + "/"
        expected[name] = {
            key[len(prefix) :]: value
            for key, value in files.items()
            if key.startswith(prefix)
        }
        required = {
            "SKILL.md",
            "LICENSE",
            "THIRD_PARTY_NOTICES.md",
            "scripts/check_suite.py",
            "agents/openai.yaml",
        }
        if (
            not required <= expected[name].keys()
            or inventory(source / name) != expected[name]
        ):
            fail("Incomplete or unlisted source skill files")
        text = (source / name / "SKILL.md").read_text()
        if not text.startswith("---\n") or not re.search(
            r"^name: " + re.escape(name) + r"\s*$",
            text.split("---", 2)[1],
            re.MULTILINE,
        ):
            fail("Source skill names differ")
        if not re.search(
            r"^  version: [\"\']?" + re.escape(str(version)) + r"[\"\']?\s*$",
            text,
            re.MULTILINE,
        ):
            fail("Source skill versions differ")
    from check_suite import _matches

    if not all(_matches(source / name, expected[name], version) for name in SKILLS):
        fail("Source does not satisfy the installed suite contract")
    return expected


def snapshot(destination, names):
    return {name: inventory(destination / name) for name in names}


def reject_pending(destination):
    if (destination / PENDING).exists() or (destination / PENDING).is_symlink():
        fail("Interrupted installation; run recover-suite first")


def replace_tree(staged, target, displaced):
    """Separate seam for synthetic failure injection at each publication."""
    if target.exists():
        target.rename(displaced)
    if staged.exists():
        staged.rename(target)


def publish(
    destination,
    backups,
    candidates,
    expected,
    replace_with_backup=False,
    receipt_override=None,
):
    reject_pending(destination)
    names = list(expected)
    observed = snapshot(destination, names)
    receipt_path = destination / RECEIPT
    if receipt_path.is_symlink():
        fail("Receipt symlinks are unsupported")
    previous_receipt = read_json(receipt_path) if receipt_path.exists() else None
    if previous_receipt is not None and not isinstance(previous_receipt, dict):
        fail("Invalid installed receipt")
    previous = previous_receipt or {}
    relevant = set(SKILLS) | set(expected)
    managed = {name: value for name, value in previous.items() if name in relevant}
    if not replace_with_backup and any(
        inventory(destination / name) != value for name, value in managed.items()
    ):
        fail("Mixed or locally modified installation; use --replace-with-backup")
    if (
        any(
            value is not None and value != previous.get(name)
            for name, value in observed.items()
        )
        and not replace_with_backup
    ):
        fail("Unmanaged installation; use --replace-with-backup")
    backups.mkdir(parents=True, exist_ok=True)
    if backups.stat().st_dev != destination.stat().st_dev:
        fail("Backup and discovery roots must use the same filesystem")
    backup = Path(tempfile.mkdtemp(prefix="suite-backup-", dir=backups))
    stage = backup / "stage"
    old = backup / "previous"
    stage.mkdir()
    old.mkdir()
    (backup / "displaced").mkdir()
    for name in names:
        if observed[name] is not None:
            shutil.copytree(destination / name, old / name)
        candidate = candidates.get(name)
        if candidate is not None:
            shutil.copytree(
                candidate,
                stage / name,
                ignore=shutil.ignore_patterns("__pycache__", ".git"),
            )
        if (
            inventory(stage / name) != expected[name]
            or inventory(old / name) != observed[name]
        ):
            fail("Source or previous installation changed during staging")
    if set(SKILLS) <= set(expected) and all(
        expected[name] is not None for name in SKILLS
    ):
        from check_suite import check as check_suite
        from installed_package import main_state

        atomic_json(stage / RECEIPT, expected)
        version = main_state(stage / "geneology-research", "")["disk_version"]
        if not check_suite(stage, version):
            fail("Staging does not satisfy the installed suite contract")
    if snapshot(destination, names) != observed:
        fail("Installation changed during staging")
    current_receipt = read_json(receipt_path) if os.path.lexists(receipt_path) else None
    if current_receipt != previous_receipt:
        fail("Receipt changed during staging")
    new_receipt = dict(previous)
    for name, value in expected.items():
        if value is None:
            new_receipt.pop(name, None)
        else:
            new_receipt[name] = value
    if receipt_override is not None:
        new_receipt = receipt_override
    journal = {
        "destination": str(destination),
        "before": observed,
        "after": expected,
        "receipt_before": previous_receipt,
        "receipt_after": new_receipt,
    }
    atomic_json(backup / JOURNAL, journal)
    atomic_json(destination / PENDING, {"backup": str(backup)})
    # Leave journal and both snapshots intact on every failure, including SIGKILL.
    for name in names:
        replace_tree(stage / name, destination / name, backup / "displaced" / name)
    if snapshot(destination, names) != expected:
        fail("Published installation verification failed; run recover-suite")
    atomic_json(receipt_path, new_receipt)
    (destination / PENDING).unlink()
    return {
        "installed": [name for name in names if expected[name] is not None],
        "backup": str(backup),
        "new_chat_required": False,
        "reload_instructions_required": True,
    }


def install_suite(
    source, destination, backups, supplement=None, replace_with_backup=False
):
    paths = roots(source, destination, backups, *([supplement] if supplement else []))
    source, destination, backups = paths[:3]
    supplement = paths[3] if supplement else None
    expected = validate_source(source)
    candidates = {name: source / name for name in SKILLS}
    if supplement:
        from verify_supplement import verify

        lock = read_json(
            source / "geneology-research/references/ex-ussr-upstream.lock.json"
        )
        if verify(supplement, lock):
            fail("Supplement does not match pinned contents")
        expected[SUPPLEMENT] = inventory(supplement)
        candidates[SUPPLEMENT] = supplement
    with api()[1](destination):
        return publish(destination, backups, candidates, expected, replace_with_backup)


def load_backup(backup, destination):
    backup, destination = roots(backup, destination)
    journal = read_json(backup / JOURNAL)
    if journal.get("destination") != str(destination):
        fail("Backup belongs to another installation")
    names = set(journal.get("before", {}))
    if (
        not names
        or not names <= set(SKILLS) | {SUPPLEMENT}
        or names != set(journal.get("after", {}))
    ):
        fail("Invalid backup journal")
    for name, expected in journal["before"].items():
        if inventory(backup / "previous" / name) != expected:
            fail("Previous backup is incomplete or modified")
    return backup, journal


def recover_suite(destination):
    if destination.is_symlink():
        fail("Discovery root cannot be a symlink")
    destination = destination.resolve()
    with api()[1](destination):
        marker = read_json(destination / PENDING)
        backup, journal = load_backup(Path(marker["backup"]), destination)
        receipt = destination / RECEIPT
        current_receipt = read_json(receipt) if os.path.lexists(receipt) else None
        if current_receipt not in (journal["receipt_before"], journal["receipt_after"]):
            fail(
                "Interrupted installation receipt was edited; recovery requires review"
            )
        # Observe every target before changing any: foreign edits must survive.
        for name, before in journal["before"].items():
            current = inventory(destination / name)
            if current not in (None, before, journal["after"][name]):
                fail("Interrupted installation was edited; recovery requires review")
        for name, before in journal["before"].items():
            target = destination / name
            if inventory(target) == before:
                continue
            temporary = Path(tempfile.mkdtemp(prefix="restore-", dir=backup)) / name
            if before is not None:
                shutil.copytree(backup / "previous" / name, temporary)
            if target.exists():
                # Preserve displaced new bytes; never overwrite previous snapshot.
                quarantined = Path(tempfile.mkdtemp(prefix="recovered-", dir=backup))
                target.rename(quarantined / name)
            if temporary.exists():
                temporary.rename(target)
        if snapshot(destination, journal["before"]) != journal["before"]:
            fail("Recovery verification failed")
        if journal["receipt_before"] is None:
            (destination / RECEIPT).unlink(missing_ok=True)
        else:
            atomic_json(destination / RECEIPT, journal["receipt_before"])
        (destination / PENDING).unlink()
        return {
            "recovered": True,
            "backup": str(backup),
            "new_chat_required": False,
            "reload_instructions_required": True,
        }


def rollback_suite(destination, backup):
    if destination.is_symlink():
        fail("Discovery root cannot be a symlink")
    destination = destination.resolve()
    backup, journal = load_backup(backup, destination)
    with api()[1](destination):
        reject_pending(destination)
        if (
            snapshot(destination, journal["after"]) != journal["after"]
            or read_json(destination / RECEIPT) != journal["receipt_after"]
        ):
            fail("Current installation differs from this backup; rollback refused")
        result = publish(
            destination,
            backup.parent,
            {
                name: backup / "previous" / name
                for name, value in journal["before"].items()
                if value is not None
            },
            journal["before"],
            True,
            receipt_override=journal["receipt_before"] or {},
        )
        if journal["receipt_before"] is None:
            (destination / RECEIPT).unlink()
        return result
