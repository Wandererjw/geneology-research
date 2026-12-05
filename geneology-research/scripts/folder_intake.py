"""Metadata-first folder intake ledger. No network, decoding, or source mutation.

The agent dispatches returned arguments through its currently authorized MCP tools.
Unknown operations must be reconciled, never replaced by a fresh retry key.
"""

from __future__ import annotations

import argparse
import fcntl
import hashlib
import json
import os
import re
import stat
import tempfile
import uuid
from contextlib import contextmanager
from pathlib import Path

from recovery_plan import require_no_acl

RESTRICTED = re.compile(
    r"(?:^|[^a-zа-я])(?:dna|днк|genotype|генотип|snp|23andme|ancestrydna|raw[_ -]?dna)(?:$|[^a-zа-я])",
    re.IGNORECASE,
)
KINDS = {
    "document": {".pdf", ".doc", ".docx", ".odt", ".rtf", ".djvu"},
    "image": {".jpg", ".jpeg", ".png", ".tif", ".tiff", ".heic"},
    "note": {".txt", ".md", ".eml", ".html", ".mhtml"},
    "table": {".csv", ".tsv", ".xls", ".xlsx", ".ods"},
    "tree": {".ged", ".gedcom", ".gedzip"},
    "container": {".zip", ".7z", ".rar"},
}


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def canonical(value):
    return json.dumps(
        value, ensure_ascii=False, sort_keys=True, allow_nan=False
    ).encode()


def restricted(path):
    parts = Path(path).parts
    return bool(RESTRICTED.search(path)) or any(
        part.lower().startswith((".env", ".secrets"))
        or part.lower() in {"credentials.json", "id_rsa", "id_ed25519"}
        for part in parts
    )


@contextmanager
def source_fd(state, relative="", *, directory=False):
    """Open each path component beneath the pinned root without following links."""
    parts = Path(relative).parts
    require(
        not Path(relative).is_absolute() and all(p not in {".", ".."} for p in parts),
        "invalid_relative_path",
    )
    fd = os.open(state["root"], os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        info = os.fstat(fd)
        require([info.st_dev, info.st_ino] == state["root_identity"], "root_changed")
        for index, part in enumerate(parts):
            flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
            if index < len(parts) - 1 or directory:
                flags |= os.O_DIRECTORY
            child = os.open(part, flags, dir_fd=fd)
            os.close(fd)
            fd = child
        yield fd
    finally:
        os.close(fd)


def fingerprint(state, relative, *, with_stamp=False):
    with source_fd(state, relative) as fd:
        before = os.fstat(fd)
        require(stat.S_ISREG(before.st_mode), "not_regular_file")
        sha = hashlib.sha256()
        while chunk := os.read(fd, 1024 * 1024):
            sha.update(chunk)
        after = os.fstat(fd)
        require(
            (before.st_size, before.st_mtime_ns, before.st_ctime_ns)
            == (after.st_size, after.st_mtime_ns, after.st_ctime_ns),
            "file_changed_during_read",
        )
        result = {"sha256": sha.hexdigest(), "byte_size": after.st_size}
        if with_stamp:
            result["metadata_stamp"] = stamp(after)
        return result


def stamp(info):
    return [info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns]


def inventory(state):
    seen = set()

    def visit(relative):
        try:
            with source_fd(state, relative, directory=True) as fd:
                entries = sorted(os.scandir(fd), key=lambda entry: entry.name)
                for entry in entries:
                    path = str(Path(relative) / entry.name)
                    try:
                        info = entry.stat(follow_symlinks=False)
                    except OSError:
                        state["files"].setdefault(path, {})["blocked"] = (
                            "metadata_unreadable"
                        )
                        seen.add(path)
                        continue
                    if stat.S_ISDIR(info.st_mode):
                        visit(path)
                        continue
                    seen.add(path)
                    row = state["files"].setdefault(path, {})
                    row.update(
                        {
                            "relative_path": path,
                            "filename": entry.name,
                            "byte_size": info.st_size,
                            "metadata_stamp": stamp(info),
                            "kind": next(
                                (
                                    kind
                                    for kind, suffixes in KINDS.items()
                                    if Path(entry.name).suffix.lower() in suffixes
                                ),
                                "unknown",
                            ),
                        }
                    )
                    if not stat.S_ISREG(info.st_mode):
                        row["blocked"] = (
                            "symlink_skipped"
                            if stat.S_ISLNK(info.st_mode)
                            else "special_file_skipped"
                        )
                    elif restricted(path):
                        row["blocked"] = "restricted_metadata_do_not_read"
                    else:
                        row.pop("blocked", None)
        except OSError:
            seen.add(relative)
            state["files"].setdefault(relative, {})["blocked"] = "directory_unreadable"

    visit("")
    for path, row in state["files"].items():
        row["present"] = path in seen
    return state


def admit(state, path):
    row = state["files"][path]
    require(row.get("present") and not row.get("blocked"), "file_not_admissible")
    identity = fingerprint(state, path, with_stamp=True)
    admitted_stamp = identity.pop("metadata_stamp")
    if row.get("sha256") and row["sha256"] != identity["sha256"]:
        row.setdefault("previous_versions", []).append({"sha256": row["sha256"]})
        row.pop("deferred", None)
    row.update(identity)
    row["admitted"] = True
    row["admitted_stamp"] = admitted_stamp
    return identity


def operations_for(state, row):
    return [
        op for op in state["operations"].values() if op["sha256"] == row.get("sha256")
    ]


def begin(
    state,
    path,
    stage,
    operation,
    arguments,
    *,
    workspace_id,
    connection_id,
    approved=False,
):
    require(
        workspace_id == state["workspace_id"]
        and connection_id == state["connection_id"],
        "scope_changed_reconcile_first",
    )
    require(state["mode"] != "read_only", "read_only")
    require(state["mode"] != "review" or approved, "review_package_not_approved")
    row = state["files"][path]
    require(
        row.get("present") and row.get("admitted") and not row.get("blocked"),
        "file_not_admitted",
    )
    require(
        fingerprint(state, path)
        == {"sha256": row["sha256"], "byte_size": row["byte_size"]},
        "source_changed_scan_and_admit_again",
    )
    require(
        isinstance(arguments, dict) and "idempotency_key" not in arguments,
        "arguments_without_key_required",
    )
    require(
        re.fullmatch(r"[a-z][a-z0-9_-]{0,79}", stage)
        and re.fullmatch(r"[a-z][a-z0-9_]{0,79}", operation),
        "invalid_stage_or_operation",
    )
    slot = digest(canonical([state["workspace_id"], row["sha256"], stage]))
    prior = state["operations"].get(slot)
    if prior:
        require(
            prior["operation"] == operation
            and prior["arguments_without_key"] == arguments,
            "existing_stage_payload_changed_reconcile_first",
        )
        return prior
    key = "folder-" + digest(
        canonical(
            [
                state["workspace_id"],
                state["connection_id"],
                row["sha256"],
                stage,
                operation,
            ]
        )
    )
    op = {
        "sha256": row["sha256"],
        "stage": stage,
        "operation": operation,
        "arguments_without_key": arguments,
        "arguments": {**arguments, "idempotency_key": key},
        "status": "unknown",
        "result_refs": [],
        "next_step": "dispatch_exact_arguments_or_reconcile_original_key",
    }
    state["operations"][slot] = op
    return op


def finish(state, key, status, refs, reason, next_step):
    require(status in {"verified", "blocked", "unknown"}, "invalid_status")
    op = next(
        op
        for op in state["operations"].values()
        if op["arguments"]["idempotency_key"] == key
    )
    require(
        op["status"] != "verified" or status == "verified",
        "verified_result_must_be_preserved",
    )
    require(
        isinstance(refs, list)
        and all(
            isinstance(ref, dict) and ref.get("id") and ref.get("type") for ref in refs
        ),
        "typed_result_refs_required",
    )
    require(status != "verified" or refs, "readback_refs_required")
    require(
        status == "verified" or (reason and next_step),
        "reason_and_continuation_required",
    )
    op.update(status=status, result_refs=refs, reason=reason, next_step=next_step)
    return op


def defer(state, path, stage, reason, next_step):
    require(reason and next_step and stage, "stage_reason_and_continuation_required")
    row = state["files"][path]
    require(
        not any(
            op["stage"] == stage and op["status"] in {"unknown", "verified"}
            for op in operations_for(state, row)
        ),
        "reconcile_or_preserve_existing_stage",
    )
    row.setdefault("deferred", {})[stage] = {"reason": reason, "next_step": next_step}
    return row["deferred"][stage]


def summary(state):
    result = []
    for path, row in sorted(state["files"].items()):
        aliases = sorted(
            name
            for name, other in state["files"].items()
            if row.get("sha256")
            and other.get("sha256") == row["sha256"]
            and name != path
        )
        stale = row.get("admitted_stamp") != row.get("metadata_stamp")
        previous_hashes = {
            version["sha256"] for version in row.get("previous_versions", [])
        }
        previous = [
            op for op in state["operations"].values() if op["sha256"] in previous_hashes
        ]
        current = operations_for(state, row)
        if stale:
            previous += current
            current = []
        result.append(
            {
                **row,
                "relative_path": path,
                "duplicate_candidates": aliases,
                "needs_admission": stale,
                "previous_outcomes": previous,
                "outcomes": current,
                "next_step": row.get("blocked")
                or (
                    "review_metadata_and_admit"
                    if not row.get("admitted") or stale
                    else "continue_unfinished_original_analysis_and_links"
                ),
            }
        )
    return {
        "root": state["root"],
        "workspace_id": state["workspace_id"],
        "connection_id": state["connection_id"],
        "mode": state["mode"],
        "files": result,
    }


@contextmanager
def ledger(path):
    require(path.is_absolute(), "absolute_private_state_path_required")
    parent = path.parent.resolve(strict=True)
    require(path.parent == parent and not path.is_symlink(), "state_symlink_forbidden")
    require(
        parent.stat().st_uid == os.getuid()
        and stat.S_IMODE(parent.stat().st_mode) & 0o077 == 0,
        "private_state_directory_required",
    )
    require_no_acl(parent)
    lock_fd = os.open(
        str(path) + ".lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600
    )
    try:
        lock_info = os.fstat(lock_fd)
        require(
            stat.S_ISREG(lock_info.st_mode)
            and lock_info.st_uid == os.getuid()
            and lock_info.st_mode & 0o077 == 0,
            "private_lock_file_required",
        )
        require_no_acl(lock_fd)
        fcntl.flock(lock_fd, fcntl.LOCK_EX)
        state = None
        if path.exists():
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
            with os.fdopen(fd) as stream:
                require(
                    os.fstat(stream.fileno()).st_uid == os.getuid()
                    and os.fstat(stream.fileno()).st_mode & 0o077 == 0,
                    "private_state_file_required",
                )
                require_no_acl(stream.fileno())
                state = json.load(stream)
        yield state
    finally:
        os.close(lock_fd)


def save(path, state):
    require_no_acl(path.parent)
    fd, temporary = tempfile.mkstemp(prefix=".folder-intake-", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as stream:
            require_no_acl(stream.fileno())
            stream.write(canonical(state))
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    finally:
        Path(temporary).unlink(missing_ok=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--state", type=Path, required=True)
    commands = parser.add_subparsers(dest="command", required=True)
    scan = commands.add_parser("scan")
    scan.add_argument("--root", type=Path, required=True)
    scan.add_argument("--workspace-id", required=True)
    scan.add_argument("--connection-id", required=True)
    scan.add_argument(
        "--mode", choices=["direct", "review", "read_only"], required=True
    )
    approve = commands.add_parser("admit")
    approve.add_argument("path")
    prepare = commands.add_parser("begin")
    prepare.add_argument("path")
    prepare.add_argument("--stage", required=True)
    prepare.add_argument("--operation", required=True)
    prepare.add_argument("--arguments-file", type=Path, required=True)
    prepare.add_argument("--workspace-id", required=True)
    prepare.add_argument("--connection-id", required=True)
    prepare.add_argument("--approved", action="store_true")
    complete = commands.add_parser("finish")
    complete.add_argument("--key", required=True)
    complete.add_argument(
        "--status", choices=["verified", "blocked", "unknown"], required=True
    )
    complete.add_argument("--refs-file", type=Path, required=True)
    complete.add_argument("--reason", default="")
    complete.add_argument("--next-step", default="")
    postpone = commands.add_parser("defer")
    postpone.add_argument("path")
    postpone.add_argument("--stage", required=True)
    postpone.add_argument("--reason", required=True)
    postpone.add_argument("--next-step", required=True)
    commands.add_parser("report")
    args = parser.parse_args()
    try:
        with ledger(args.state) as state:
            if args.command == "scan":
                root = args.root.absolute()
                require(root.resolve(strict=True) == root, "root_symlink_forbidden")
                require(
                    not args.state.is_relative_to(root), "state_must_be_outside_source"
                )
                ids = [
                    str(uuid.UUID(value))
                    for value in (args.workspace_id, args.connection_id)
                ]
                info = root.stat()
                selection = {
                    "root": str(root),
                    "root_identity": [info.st_dev, info.st_ino],
                    "workspace_id": ids[0],
                    "connection_id": ids[1],
                    "mode": args.mode,
                }
                if state is None:
                    state = {**selection, "version": 1, "files": {}, "operations": {}}
                require(
                    all(state.get(key) == value for key, value in selection.items()),
                    "selection_changed_use_original_ledger_and_reconcile",
                )
                inventory(state)
                result = summary(state)
            else:
                require(state is not None, "scan_required")
                if args.command == "admit":
                    result = admit(state, args.path)
                elif args.command == "begin":
                    result = begin(
                        state,
                        args.path,
                        args.stage,
                        args.operation,
                        json.loads(args.arguments_file.read_text()),
                        workspace_id=args.workspace_id,
                        connection_id=args.connection_id,
                        approved=args.approved,
                    )
                elif args.command == "defer":
                    result = defer(
                        state, args.path, args.stage, args.reason, args.next_step
                    )
                elif args.command == "finish":
                    result = finish(
                        state,
                        args.key,
                        args.status,
                        json.loads(args.refs_file.read_text()),
                        args.reason,
                        args.next_step,
                    )
                else:
                    result = summary(state)
            save(args.state, state)
        print(json.dumps(result, ensure_ascii=False, indent=2))
    except (ValueError, OSError, KeyError, StopIteration) as error:
        print(
            json.dumps(
                {"error": type(error).__name__, "reason": str(error)},
                ensure_ascii=False,
            )
        )
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
