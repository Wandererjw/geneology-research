"""Store private research checkpoints and manage copies captured by this helper."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
import uuid
from collections import Counter
from contextlib import ExitStack, contextmanager
from itertools import islice
from pathlib import Path

from recovery_plan import (
    DIGEST,
    MAX_JSON_BYTES,
    NAME,
    canonical_uuid,
    check_reference,
    file_reference_key,
    local_file_problem,
    no_secrets,
    parse_json,
    plan_operations,
    private_file_info,
    private_file_path,
    private_stream_at,
    read_json_at,
    read_private_bytes,
    read_reference_json,
    require,
    require_no_acl,
    resolution_outcome,
    resolution_supports_state,
    text_list,
    unbound_fresh_context,
    validate_scope,
)
from recovery_plan import (
    file_identity as file_stamp,
)
from source_recovery import guard_source_creates, source_writes

try:
    import fcntl
except ImportError:
    fcntl = None

MANAGED = "geneology-research"
HELD = "Не удалять — материалы ещё не сохранены в Так помнят"
STATE = "research.json"
INTAKE_ORIGINS = "intake_origins"
MAX_CASE_SCAN = 128
MAX_CASE_RESULTS = 25
INTAKE_ID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")
MAX_COPY_BYTES = 1024**3
CLEANUP_DIRECTORY = re.compile(r"\.cleanup-[0-9a-f]{32}\Z")
def check_private_data(value):
    no_secrets(value)


def encoded(value):
    check_private_data(value)
    data = (
        json.dumps(value, ensure_ascii=False, indent=2, allow_nan=False).encode()
        + b"\n"
    )
    require(len(data) <= MAX_JSON_BYTES, "json_too_large")
    return data


def write_file(directory, name, data):
    private_directory(directory)
    # Keep temporary files in the destination directory so rename is atomic.
    handle, temporary = tempfile.mkstemp(dir=directory, prefix=".writing-")
    path = Path(temporary)
    try:
        with os.fdopen(handle, "wb") as stream:
            require_no_acl(stream.fileno())
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(path, directory / name)
    finally:
        path.unlink(missing_ok=True)
    require(read_private_bytes(directory, name, limit=len(data)) == data, "readback_failed")


def outside_git(path):
    existing = next(parent for parent in (path, *path.parents) if parent.exists())
    require(
        not any(os.path.lexists(parent / ".git") for parent in (path, *path.parents)),
        "directory_inside_git",
    )
    env = {
        key: value for key, value in os.environ.items() if not key.startswith("GIT_")
    }
    env["LC_ALL"] = "C"
    result = subprocess.run(
        ["git", "-C", str(existing), "rev-parse", "--absolute-git-dir"],
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        timeout=10,
        check=False,
    )
    require(result.returncode != 0, "directory_inside_git")
    require(b"not a git repository" in result.stderr, "git_boundary_unknown")


def private_directory(path, *, create=False):
    if create:
        path.mkdir(mode=0o700, exist_ok=True)
    info = path.lstat()
    require(
        stat.S_ISDIR(info.st_mode)
        and info.st_uid == os.getuid()
        and stat.S_IMODE(info.st_mode) & 0o077 == 0,
        "private_directory_required",
    )
    require_no_acl(path)
    return path


def settings_dir(*, create):
    configured = os.environ.get("XDG_STATE_HOME")
    base = (
        Path(configured)
        if configured and Path(configured).is_absolute()
        else (Path.home() / ".local" / "state")
    )
    root = base.resolve() / MANAGED
    outside_git(root)
    if create:
        root.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    return private_directory(root, create=create)


def selected_folder(value, *, create):
    path = Path(value).expanduser().resolve()
    require(not any(char in str(path) for char in "\r\n"), "directory_path_invalid")
    # Use an existing ancestor for Git's check, including when the requested path is new.
    outside_git(path)
    if create:
        path.mkdir(mode=0o700, parents=True, exist_ok=True)
    require(
        path.is_dir() and os.access(path, os.W_OK | os.X_OK), "directory_not_writable"
    )
    root = private_directory(path / MANAGED, create=True)
    outside_git(root)
    with tempfile.TemporaryFile(dir=root) as probe:
        probe.write(b"test")
        probe.flush()
    return path


def configured_folder(*, writable=False):
    try:
        with anchored_directory(settings_dir(create=False)) as directory:
            raw, _ = read_private_snapshot(directory, "folder.json")
    except FileNotFoundError:
        raise ValueError("folder_not_selected") from None
    value = parse_json(raw)
    require(
        isinstance(value, dict)
        and set(value) == {"folder"}
        and isinstance(value["folder"], str),
        "directory_path_invalid",
    )
    path = Path(value["folder"])
    require(
        path.is_absolute()
        and ".." not in path.parts
        and not any(char in str(path) for char in "\r\n"),
        "directory_path_invalid",
    )
    if writable:
        return selected_folder(path, create=False)
    outside_git(path / MANAGED)
    with anchored_directory(path / MANAGED):
        return path


def folder(selection=None):
    if selection is None:
        return {"folder": str(configured_folder())}
    root = settings_dir(create=True)
    config = root / "folder.json"
    previous = (
        read_json_at(root, config.name)["folder"]
        if config.exists()
        else None
    )
    path = selected_folder(selection, create=True)
    write_file(root, config.name, encoded({"folder": str(path)}))
    return {"folder": str(path), "previous_folder": previous}


def case_path(identifier, *, create=False, previous=None, writable=False):
    require(
        isinstance(identifier, str) and NAME.fullmatch(identifier), "case_id_invalid"
    )
    if previous is not None:
        given = Path(previous).expanduser()
        require(
            given.is_absolute()
            and given.name == identifier
            and given.parent.name == MANAGED
            and ".." not in given.parts
            and not any(char in str(given) for char in "\r\n"),
            "case_path_invalid",
        )
        # Canonicalize the selected outer folder, retaining both managed components
        # so a link in their place cannot silently select a different case.
        managed = given.parent.parent.resolve(strict=True) / MANAGED
        private_directory(managed)
    else:
        managed = configured_folder(writable=writable) / MANAGED
    path = managed / identifier
    outside_git(path)
    return private_directory(path, create=create)


@contextmanager
def locked(root):
    flags = os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK
    with anchored_directory(root) as directory, os.fdopen(
        os.open(".lock", flags, 0o600, dir_fd=directory), "rb+"
    ) as lock:
        private_file_info(lock.fileno())
        fcntl.flock(lock, fcntl.LOCK_EX)
        yield


def rows(value, fields, *, optional=frozenset()):
    require(isinstance(value, list), "research_rows_invalid")
    mapped = {}
    for row in value:
        require(
            isinstance(row, dict) and fields <= row.keys() <= fields | optional,
            "research_row_invalid",
        )
        identifier = row["id"]
        require(
            isinstance(identifier, str)
            and NAME.fullmatch(identifier)
            and identifier not in mapped,
            "research_id_invalid",
        )
        mapped[identifier] = row
    return mapped


def text_value(value):
    require(isinstance(value, str) and value.strip(), "research_text_required")


def validate_state(state):
    require(
        isinstance(state, dict)
        and set(state) - {INTAKE_ORIGINS}
        == {
            "schema_version",
            "mode",
            "objective",
            "sources",
            "observations",
            "hypotheses",
            "steps",
            "findings",
            "recovery",
        },
        "research_state_invalid",
    )
    require(
        type(state["schema_version"]) is int
        and state["schema_version"] == 1
        and state["mode"] in {"local", "service"},
        "research_version_or_mode_invalid",
    )
    text_value(state["objective"])
    sources = rows(state["sources"], {"id", "title", "locator", "coverage"})
    for row in sources.values():
        for key in ("title", "locator", "coverage"):
            text_value(row[key])
    require(isinstance(state["observations"], list), "observations_invalid")
    for row in state["observations"]:
        require(
            isinstance(row, dict)
            and set(row) == {"source", "text"}
            and row["source"] in sources,
            "observation_source_required",
        )
        text_value(row["text"])
    require(isinstance(state["hypotheses"], list), "hypotheses_invalid")
    for value in state["hypotheses"]:
        text_value(value)
    for row in rows(state["steps"], {"id", "description", "state"}).values():
        text_value(row["description"])
        require(row["state"] in {"done", "next", "waiting"}, "step_state_invalid")
    recovery = state["recovery"]
    if state["mode"] == "local":
        require(recovery is None, "local_mode_has_service_recovery")
    if recovery is not None:
        require(
            isinstance(recovery, dict) and recovery.get("schema_version") == 2,
            "service_recovery_v2_required",
        )
        scope = validate_scope(recovery.get("scope"))
        operations = rows(
            recovery.get("operations"),
            {
                "id",
                "operation",
                "kind",
                "state",
                "idempotency_key",
                "dependencies",
                "payload",
                "response",
                "assets",
                "timing",
                "intake_state",
                "needs_fresh_context",
                "result_reference",
                "verification",
                "capability",
            },
            optional={"scope", "resolution", "not_dispatched"},
        )
        # Normalize only for comparisons and planning. A legacy journal stays
        # as written and its effective scope (and existing binding) is unchanged.
        operations = {
            identifier: {
                **row,
                "scope": validate_scope(row["scope"]) if "scope" in row else scope,
            }
            for identifier, row in operations.items()
        }
    else:
        operations = {}
    findings = rows(
        state["findings"], {"id", "source", "title", "requires_file", "operations"}
    )
    for row in findings.values():
        text_value(row["title"])
        require(
            row["source"] in sources
            and type(row["requires_file"]) is bool
            and isinstance(row["operations"], list)
            and all(identifier in operations for identifier in row["operations"]),
            "finding_references_invalid",
        )
    return findings, operations


def known_prepare_intake(row):
    reference = row["result_reference"]
    if (
        row["kind"] != "intake"
        or row["operation"] != "prepare_research_document"
        or not isinstance(reference, str)
    ):
        return None
    intake_id = reference.removeprefix("document_intake:")
    return intake_id if INTAKE_ID.fullmatch(intake_id) else None


def valid_intake_origin(origin):
    if origin is None:
        return True
    if isinstance(origin, str):
        return DIGEST.fullmatch(origin) is not None
    if not (
        isinstance(origin, dict)
        and set(origin) == {"binding", "receipt"}
        and isinstance(origin["binding"], str)
        and DIGEST.fullmatch(origin["binding"])
    ):
        return False
    file_reference_key(origin["receipt"])
    return True


def intake_origins(state):
    origins = state.get(INTAKE_ORIGINS, {})
    require(
        isinstance(origins, dict)
        and all(
            INTAKE_ID.fullmatch(intake) and valid_intake_origin(origin)
            for intake, origin in origins.items()
        ),
        "intake_origins_invalid",
    )
    return origins


def intake_binding(row):
    request = {
        field: row[field]
        for field in (
            "id",
            "operation",
            "kind",
            "result_reference",
            "idempotency_key",
            "payload",
            "assets",
        )
    }
    canonical = json.dumps(
        {"scope": row["scope"], "request": request}, sort_keys=True, separators=(",", ":")
    )
    return hashlib.sha256(canonical.encode()).hexdigest()


def prepare_payload_identity(root, row, cache):
    payload = row["payload"]
    if payload is None:
        return None
    key = file_reference_key(payload)
    if key not in cache:
        request = read_structured_reference(root, payload)
        semantic = None
        if isinstance(request, dict):
            # A replacement outer key and reformatting do not change the request.
            body = {
                field: value
                for field, value in request.items()
                if field != "idempotency_key"
            }
            semantic = hashlib.sha256(
                json.dumps(body, sort_keys=True, separators=(",", ":")).encode()
            ).hexdigest()
        cache[key] = (key[1:], semantic)
    return cache[key]


def same_prepare_payload(left, right):
    return (
        left is not None
        and right is not None
        and (left[0] == right[0] or (left[1] is not None and left[1] == right[1]))
    )


def unresolved_prepare_without_id(row):
    return (
        row["kind"] == "intake"
        and row["operation"] == "prepare_research_document"
        and row["state"] == "unknown"
        and known_prepare_intake(row) is None
    )


def competing_prepare_origin(root, row, operations, cache):
    # A second connection to the same workspace may see the first intake.
    return any(
        other["id"] != row["id"]
        and other["scope"]["workspace_id"] == row["scope"]["workspace_id"]
        and unresolved_prepare_without_id(other)
        and same_prepare_payload(
            prepare_payload_identity(root, row, cache),
            prepare_payload_identity(root, other, cache),
        )
        for other in operations
    )


def original_prepare_origin(root, old, row, digest):
    if not (
        old is not None
        and old["result_reference"] is None
        and old["intake_state"] != "expired"
        and row["payload"] is not None
        and row["assets"]
        and all(
            old[field] == row[field]
            for field in ("scope", "operation", "kind", "idempotency_key", "payload", "assets")
        )
    ):
        return None
    reference = row["response"]
    if reference is None:
        return None
    problem = local_file_problem(check_reference, root, reference, structured=True)
    if problem is not None:
        # Keep the expected reference without trusting the current file.
        return {"binding": digest, "receipt": reference}
    response = read_reference_json(root, reference)
    check_private_data(response)
    return digest if confirms_original_prepare(response, row) else None


def confirms_original_prepare(response, row):
    if not isinstance(response, dict):
        return False
    upload = response.get("upload")
    # Expiry alone gives an intake ID, but no original key or request.
    return (
        response.get("intake_id") == known_prepare_intake(row)
        and response.get("state") in ("waiting", "ready")
        and response.get("status") != "not_written"
        and response.get("absence_of_write_confirmed") is not True
        and isinstance(upload, dict)
        and upload.get("state") in ("awaiting_bytes", "receiving", "bytes_complete")
        and upload.get("session_expired") is False
    )


def keyed_prepare_status(row, evidence):
    """Unwrap a status read in the original connection by the original prepare key."""
    if not isinstance(evidence, dict) or type(evidence.get("schema_version")) is not int:
        return None
    key = row["idempotency_key"]
    status = evidence.get("outcome")
    if evidence != {
        "schema_version": 1,
        "operation": row["operation"],
        "idempotency_key": key,
        "observed_scope": row["scope"],
        "tool": "document_intake_status",
        "selector": {"idempotency_key": key},
        "outcome": status,
    }:
        return None
    return status


def can_restore_legacy_intake_origin(root, old, row, digest):
    # Pre-fix journals did not index typed references. A bare status read
    # does not connect that older row to its actual scoped prepare request.
    reference = old["result_reference"] if old is not None else None
    if not (
        isinstance(reference, str)
        and reference.startswith("document_intake:")
        and intake_binding(old) == digest
        and pending_expiry(row)
        and row["payload"] is not None
    ):
        return False
    evidence = read_structured_reference(root, row["response"])
    status = keyed_prepare_status(row, evidence)
    if not confirmed_expiry(row, status):
        return False
    request = read_structured_reference(root, row["payload"])
    if (
        not isinstance(request, dict)
        or request.get("operation", row["operation"]) != row["operation"]
    ):
        return False
    payload = request.get("payload", request)
    content = payload.get("content") if isinstance(payload, dict) else None
    if (
        not isinstance(content, dict)
        or not isinstance(content.get("sha256"), str)
        or type(content.get("byte_size")) is not int
        or payload.get("idempotency_key", row["idempotency_key"]) != row["idempotency_key"]
    ):
        return False
    return any(
        isinstance(asset, dict)
        and asset.get("sha256") == content["sha256"]
        and asset.get("byte_size") == content["byte_size"]
        and local_file_problem(check_reference, root, asset) is None
        for asset in row["assets"]
    )


def record_intake_origins(root, state, previous, previous_operations):
    # The prior journal owns the inventory. Ignore metadata in submitted JSON.
    _, operations = validate_state(state)
    state = {key: value for key, value in state.items() if key != INTAKE_ORIGINS}
    origins = dict(intake_origins(previous or {}))
    earlier = tuple(previous_operations.values())
    for old in earlier:
        intake = known_prepare_intake(old)
        if intake is not None:
            # A legacy row cannot prove how its origin was first recorded.
            origins.setdefault(intake, None)

    candidates = tuple(operations.values())
    current_intakes = Counter(filter(None, map(known_prepare_intake, candidates)))
    competing_operations = (*earlier, *candidates)
    payload_identities = {}
    for row in candidates:
        intake = known_prepare_intake(row)
        old = previous_operations.get(row["id"])
        if unresolved_prepare_without_id(row) and not (
            old is not None
            and unresolved_prepare_without_id(old)
            and old["payload"] == row["payload"]
        ):
            require(
                not competing_prepare_origin(
                    root, row, competing_operations, payload_identities
                ),
                "ambiguous_prepare_origin",
            )
        if intake is None or current_intakes[intake] > 1:
            continue
        origin = origins.get(intake)
        if old == row and not isinstance(origin, dict):
            continue
        digest = intake_binding(row)
        if isinstance(origin, dict):
            require(
                origin["binding"] == digest
                and old is not None
                and known_prepare_intake(old) == intake,
                "intake_origin_changed",
            )
            if not verified(old):
                try:
                    restored = read_structured_reference(root, origin["receipt"])
                except (OSError, ValueError):
                    # This reference may no longer be an active response. An
                    # unsafe or malformed retained proof cannot promote it.
                    restored = None
                if confirms_original_prepare(restored, row):
                    origins[intake] = digest
        elif intake in origins:
            require(
                origins[intake] == digest
                or origins[intake] is None
                and old is not None
                and known_prepare_intake(old) == intake,
                "intake_origin_changed",
            )
            if (
                origin is None
                and can_restore_legacy_intake_origin(root, old, row, digest)
                and not competing_prepare_origin(
                    root, row, competing_operations, payload_identities
                )
            ):
                origins[intake] = digest
        elif not pending_expiry(row):
            require(
                not competing_prepare_origin(
                    root, row, competing_operations, payload_identities
                ),
                "ambiguous_prepare_origin",
            )
            origins[intake] = original_prepare_origin(root, old, row, digest)
    if origins:
        state[INTAKE_ORIGINS] = origins
    return state


def pending_expiry(row):
    return (
        row["kind"] == "intake"
        and row["state"] == "pending"
        and row["intake_state"] == "expired"
    )


def has_verified_outcome(row):
    return any(
        row["verification"].get(component) == "verified"
        for component in ("object", "links", "file_version", "content")
    )


def confirmed_expiry(row, evidence):
    intake_id = known_prepare_intake(row)
    if intake_id is None or not isinstance(evidence, dict):
        return False
    if "selector" in evidence:
        evidence = keyed_prepare_status(row, evidence)
        if not isinstance(evidence, dict):
            return False
    upload = evidence.get("upload")
    return (
        row["payload"] is not None
        and bool(row["assets"])
        and row["needs_fresh_context"] is False
        and row["verification"]["dispatch"] != "verified"
        and not has_verified_outcome(row)
        and evidence.get("intake_id") == intake_id
        and evidence.get("state") in ("waiting", "ready")
        and evidence.get("status") != "not_written"
        and evidence.get("absence_of_write_confirmed") is not True
        and isinstance(upload, dict)
        and upload.get("state") == "expired"
        and upload.get("session_expired") is True
        and upload.get("on_expiry")
        == "repeat_identical_prepare_with_same_key_then_resend_chunks"
    )


def read_structured_reference(root, reference, *, interrupted_references=()):
    if reference is None or file_reference_key(reference) in interrupted_references:
        return None
    try:
        evidence = read_reference_json(root, reference)
    except FileNotFoundError:
        return None
    except ValueError as error:
        if str(error) != "file_identity_changed":
            raise
        return None
    check_private_data(evidence)
    return evidence


def confirmed_resolution(root, row, *, interrupted_references=()):
    read_structured_reference(
        root, row.get("resolution"), interrupted_references=interrupted_references
    )
    outcome = resolution_outcome(
        root, row, row["scope"], interrupted_references=interrupted_references
    )
    return resolution_supports_state(row, outcome)


def preserve_operation_origins(root, previous, state):
    _, previous_operations = validate_state(previous)
    _, rows_by_id = validate_state(state)
    for identifier in rows_by_id.keys() & previous_operations.keys():
        if rows_by_id[identifier].get("not_dispatched"):
            require(previous_operations[identifier].get("not_dispatched"), "unknown_origin_changed")
    protected = [
        row
        for row in previous_operations.values()
        if row["state"] == "unknown"
        or known_prepare_intake(row)
        or pending_expiry(row)
        or row.get("resolution") is not None
        or unbound_fresh_context(row)
    ]
    retained_intakes = {known_prepare_intake(row) for row in rows_by_id.values()}
    for old in protected:
        new = rows_by_id.get(old["id"])
        known_intake = known_prepare_intake(old)
        reconciled = verified(old) and old["verification"]["object"] == "verified"
        saved_resolution = old.get("resolution") is not None
        if new is None and saved_resolution:
            require(
                reconciled and confirmed_resolution(root, old),
                "unknown_resolution_required",
            )
            continue
        if (
            new is None
            and known_intake
            and reconciled
            and known_intake not in retained_intakes
        ):
            continue
        require(
            new is not None
            and all(
                new[key] == old[key]
                for key in ("scope", "operation", "kind", "idempotency_key")
            )
            and (
                new["payload"] == old["payload"]
                or old["payload"] is None
                and old["state"] != "unknown"
                and not saved_resolution
                and not unbound_fresh_context(old)
            )
            and all(asset in new["assets"] for asset in old["assets"]),
            "unknown_origin_changed",
        )
        if known_intake or pending_expiry(old):
            require(
                new["payload"] == old["payload"]
                and new["assets"] == old["assets"]
                and (
                    known_intake is None
                    or new["result_reference"] == old["result_reference"]
                ),
                "unknown_origin_changed",
            )
        if saved_resolution:
            # An unchanged legacy or locally damaged proof must not block
            # unrelated work. Replacing it requires another matching receipt.
            if old != new:
                require(
                    new["result_reference"] == old["result_reference"]
                    and confirmed_resolution(root, new),
                    "unknown_resolution_required",
                )
            continue
        if pending_expiry(new):
            # Becoming ready or losing another reply cannot release the original
            # intake identity. The prospective journal independently validates expiry.
            require(
                known_intake is not None
                and not reconciled
                and (old["state"] != "unknown" or not has_verified_outcome(old)),
                "intake_expiry_status_required",
            )
            continue
        if (
            old == new
            or new["state"] == "unknown"
            or (old["state"] != "unknown" and not unbound_fresh_context(old))
        ):
            continue
        require(
            confirmed_resolution(root, new),
            "unknown_resolution_required",
        )

    require(
        all(
            rows_by_id[identifier]["scope"] == previous_operations[identifier]["scope"]
            for identifier in rows_by_id.keys() & previous_operations.keys()
        ),
        "operation_scope_changed",
    )


def copy_base(root, mode):
    return root / ("Копии" if mode == "local" else HELD)


def interrupted_cleanup(path):
    retained_paths = []
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    with anchored_directory(path.parent) as directory:
        for name in sorted(os.listdir(directory)):
            if name == path.name or not CLEANUP_DIRECTORY.fullmatch(name):
                continue
            quarantine = os.open(name, flags, dir_fd=directory)
            try:
                info = os.fstat(quarantine)
                require(
                    info.st_uid == os.getuid()
                    and stat.S_IMODE(info.st_mode) & 0o077 == 0,
                    "private_directory_required",
                )
                try:
                    info = os.stat("copy", dir_fd=quarantine, follow_symlinks=False)
                except FileNotFoundError:
                    continue
                require(
                    stat.S_ISREG(info.st_mode)
                    and info.st_uid == os.getuid()
                    and stat.S_IMODE(info.st_mode) & 0o077 == 0,
                    "file_permissions_invalid",
                )
                retained_paths.append(str(path.parent / name / "copy"))
            finally:
                os.close(quarantine)
    if retained_paths:
        return {
            "path": str(path),
            "error": "cleanup_interrupted",
            "retained_paths": retained_paths,
        }
    return None


def validate_alias_proof(proof, reference):
    require(
        isinstance(proof, dict)
        and set(proof) == {"reference", "identity", "paths"}
        and proof["reference"] == reference
        and isinstance(proof["identity"], list)
        and len(proof["identity"]) == 2
        and all(type(value) is int and value >= 0 for value in proof["identity"])
        and isinstance(proof["paths"], list)
        and 0 < len(proof["paths"]) <= 128 * 16,
        "copy_alias_proof_invalid",
    )
    canonical = file_reference_key(reference)
    aliases = set()
    for path in proof["paths"]:
        alias = file_reference_key({**reference, "path": path})
        require(
            str(alias[0]) == path and alias != canonical and alias not in aliases,
            "copy_alias_proof_invalid",
        )
        aliases.add(alias)


def retained_alias_keys(root, copy, issue):
    proof = copy.get("alias_proof")
    if proof is None:
        return set()
    reference = copy["reference"]
    original = private_file_path(root, reference["path"])
    if os.path.lexists(original):
        return set()

    if issue and issue["error"] == "cleanup_interrupted":
        identity = tuple(proof["identity"])
        for path in issue["retained_paths"]:
            relative = str(Path(path).relative_to(root))
            retained = private_file_path(root, relative)
            if (
                existing_file_identity(retained) == identity
                and local_file_problem(
                    check_reference, root, {**reference, "path": relative}
                )
                is None
            ):
                break
        else:
            return set()
    elif issue or not copy["delete_approved"]:
        return set()

    return {
        file_reference_key({**reference, "path": path})
        for path in proof["paths"]
        if not os.path.lexists(private_file_path(root, path))
    }


def read_copies(root, mode):
    base = copy_base(root, mode)
    if not os.path.lexists(base):
        return {}, {}
    private_directory(base)
    copies, issues = {}, {}
    for directory in sorted(base.iterdir()):
        if directory.name == "README.md" or directory.name.startswith(".copy-"):
            continue
        require(NAME.fullmatch(directory.name), "unknown_copy_directory")
        private_directory(directory)
        row = read_json_at(directory, "copy.json")
        require(
            isinstance(row, dict)
            and set(row) - {"alias_proof"}
            == {"reference", "source", "origin", "delete_approved"}
            and row["origin"] in {"internet", "owner"}
            and type(row["delete_approved"]) is bool,
            "copy_record_invalid",
        )
        reference = row["reference"]
        if "alias_proof" in row:
            require(row["origin"] == "internet", "copy_alias_proof_invalid")
            validate_alias_proof(row["alias_proof"], reference)
        path = root / reference["path"]
        require(
            path.parent == directory and path.name not in {"copy.json", "README.md"},
            "copy_reference_invalid",
        )
        interrupted = interrupted_cleanup(path)
        if interrupted:
            issues[directory.name] = interrupted
        else:
            problem = local_file_problem(check_reference, root, reference)
            if problem and not (problem == "file_missing" and row["delete_approved"]):
                issues[directory.name] = {"path": str(path), "error": problem}
        copies[directory.name] = row
    return copies, issues


def verified(operation):
    checks = operation["verification"]
    return operation["state"] == "completed" and all(
        value in {"verified", "not_required"} for value in checks.values()
    )


def same_copy_reference(root, reference, captured):
    reference_path, digest, byte_size = file_reference_key(reference)
    captured_path, captured_digest, captured_size = file_reference_key(captured)
    if (digest, byte_size) != (captured_digest, captured_size):
        return False
    if reference_path == captured_path:
        return True

    given = private_file_path(root, reference["path"])
    copy = private_file_path(root, captured["path"])
    try:
        info = copy.lstat()
        identity = inode_identity(info)
        if not stat.S_ISREG(info.st_mode) or existing_file_identity(given) != identity:
            return False
        if info.st_nlink == 1:
            return True
        if not given.parent.samefile(copy.parent):
            return False
        # An interrupted rollback can temporarily leave a link in quarantine.
        # Match spelling aliases of the original entry, not separate hardlinks.
        return (
            sum(
                existing_file_identity(entry) == identity
                for entry in copy.parent.iterdir()
            )
            == 1
        )
    except FileNotFoundError:
        return False


def recovery_references(recovery, operations):
    yield from recovery["history"]
    for row in operations.values():
        yield from row["assets"]
        for field in ("payload", "response", "resolution"):
            if row.get(field) is not None:
                yield row[field]


def plan_state(root, state, *, now=None, signals=(), previous_operations=None):
    check_private_data(state)
    findings, operations = validate_state(state)
    copies, copy_issues = read_copies(root, state["mode"])
    require(copies.keys() <= findings.keys(), "retained_findings_required")
    deleted_references = set()
    alias_keys = {}
    for identifier, copy in copies.items():
        require(copy["source"] == findings[identifier]["source"], "copy_source_changed")
        alias_keys[identifier] = retained_alias_keys(
            root, copy, copy_issues.get(identifier)
        )
        path = copy["reference"]["path"]
        if (
            copy["delete_approved"]
            and identifier not in copy_issues
            and not os.path.lexists(root / path)
        ):
            deleted_references.add(file_reference_key(copy["reference"]))
            deleted_references.update(alias_keys[identifier])
    interrupted_aliases = set()
    for identifier, issue in copy_issues.items():
        if issue["error"] == "cleanup_interrupted":
            interrupted_aliases.update(alias_keys[identifier])
    interrupted_copies = [
        copies[identifier]["reference"]
        for identifier, issue in copy_issues.items()
        if issue["error"] == "cleanup_interrupted"
    ]
    recovery = state["recovery"]
    if recovery is None:
        plan = None
    else:
        # A verified operation never needs exact replay bytes. Keep its original
        # references in the journal, and omit copies already explicitly cleared
        # from the planner's local file-integrity checks.
        known_intakes = Counter(
            filter(None, map(known_prepare_intake, operations.values()))
        )
        duplicate_intakes = {
            intake for intake, count in known_intakes.items() if count > 1
        }
        changed = {
            identifier
            for identifier, row in operations.items()
            if previous_operations is not None
            and previous_operations.get(identifier) != row
        }
        require(
            not any(
                known_prepare_intake(operations[identifier]) in duplicate_intakes
                for identifier in changed
            ),
            "duplicate_prepare_intake",
        )
        interrupted_references = (
            {
                file_reference_key(reference)
                for reference in recovery_references(recovery, operations)
                if any(
                    same_copy_reference(root, reference, captured)
                    for captured in interrupted_copies
                )
                or file_reference_key(reference) in interrupted_aliases
            }
            if interrupted_copies
            else set()
        )
        origins = intake_origins(state)
        unconfirmed_expiry = set()
        for row in operations.values():
            read_structured_reference(
                root, row["payload"], interrupted_references=interrupted_references
            )
            response = read_structured_reference(
                root, row["response"], interrupted_references=interrupted_references
            )
            if pending_expiry(row):
                intake = known_prepare_intake(row)
                digest = intake_binding(row)
                earlier = (previous_operations or {}).get(row["id"])
                if (
                    intake in duplicate_intakes
                    or origins.get(intake) != digest
                    or not confirmed_expiry(row, response)
                    or (
                        row["id"] in changed
                        and (
                            earlier is None
                            or intake_binding(earlier) != digest
                        )
                    )
                ):
                    unconfirmed_expiry.add(row["id"])
            if row.get("resolution") is not None:
                confirmed = confirmed_resolution(
                    root, row, interrupted_references=interrupted_references
                )
                require(
                    row["id"] not in changed or confirmed,
                    "unknown_resolution_required",
                )
        require(
            not changed.intersection(unconfirmed_expiry),
            "intake_expiry_status_required",
        )
        projection = {
            **recovery,
            "operations": [
                {
                    **row,
                    "assets": [
                        asset
                        for asset in row["assets"]
                        if file_reference_key(asset) not in deleted_references
                    ],
                }
                if verified(row)
                else row
                for row in operations.values()
            ],
        }
        plan = plan_operations(
            root,
            projection,
            now=now,
            signals=signals,
            allow_local_file_damage=True,
            interrupted_references=interrupted_references,
            scoped_operations=True,
        )
        for action in plan["operations"]:
            if (
                action["id"] in unconfirmed_expiry
                and action["next_action"]
                == "prepare_exact_payload_same_key_then_resend_exact_bytes"
            ):
                action["next_action"] = "lookup_receipt_or_intake_status"
        # Treat lost or unrelated proof as unknown for findings and cleanup as
        # well as for the displayed action. Leave the stored journal intact.
        operations = {
            action["id"]: (
                {**operations[action["id"]], "state": "unknown"}
                if action["state"] == "unknown"
                else operations[action["id"]]
            )
            for action in plan["operations"]
        }
    return findings, operations, copies, copy_issues, plan, alias_keys


def read_state_at(directory):
    raw, stamp = read_private_snapshot(directory, STATE)
    state = parse_json(raw)
    no_secrets(state)
    return state, hashlib.sha256(raw).hexdigest(), stamp


def read_state_snapshot(root):
    with anchored_directory(root) as directory:
        state, revision, _ = read_state_at(directory)
    return state, revision


def resume(root, *, now, signals, expected_revision=None):
    require(
        expected_revision is None or DIGEST.fullmatch(expected_revision),
        "journal_revision_invalid",
    )
    with anchored_directory(root) as directory, read_lock(directory) as case_stamp:
        state, revision, journal_stamp = read_state_at(directory)
        require(
            expected_revision is None or revision == expected_revision,
            "journal_revision_changed",
        )
        report = result(root, state, now=now, signals=signals, revision=revision)
        require_current_case(root, case_stamp, journal_stamp)
    return report


def require_current_case(root, case_stamp, journal_stamp):
    try:
        with anchored_directory(root) as current:
            require(
                case_stamp == file_stamp(os.fstat(current)), "journal_revision_changed"
            )
            require_current_stamp(current, STATE, journal_stamp)
    except OSError:
        raise ValueError("journal_revision_changed") from None


def list_cases(question_id):
    require(question_id is None or canonical_uuid(question_id), "question_id_invalid")
    root = configured_folder() / MANAGED
    cases, observed = [], []
    with anchored_directory(root) as directory:
        root_stamp = file_stamp(os.fstat(directory))
        with os.scandir(directory) as entries:
            names = [entry.name for entry in islice(entries, MAX_CASE_SCAN + 1)]
        complete = len(names) <= MAX_CASE_SCAN
        for identifier in sorted(names[:MAX_CASE_SCAN]):
            if not NAME.fullmatch(identifier):
                continue
            path = root / identifier
            try:
                info = os.stat(identifier, dir_fd=directory, follow_symlinks=False)
                if not stat.S_ISDIR(info.st_mode):
                    continue
                with anchored_directory(path) as candidate:
                    require(
                        inode_identity(info) == inode_identity(os.fstat(candidate)),
                        "journal_revision_changed",
                    )
                    require(not os.path.lexists(path / ".git"), "directory_inside_git")
                    case_stamp = file_stamp(os.fstat(candidate))
                    state, revision, journal_stamp = read_state_at(candidate)
                    check_private_data(state)
                    validate_state(state)
                    recovery = state["recovery"]
                    known_refs = (
                        [] if recovery is None else recovery["checkpoint"]["known_refs"]
                    )
                    text_list(known_refs)
                    observed.append((path, case_stamp, journal_stamp))
                    if (
                        question_id is not None
                        and f"question:{question_id}" not in known_refs
                    ):
                        continue
            except (
                OSError,
                ValueError,
                TypeError,
                KeyError,
                AttributeError,
                RecursionError,
            ):
                complete = False
                continue
            if len(cases) == MAX_CASE_RESULTS:
                complete = False
                break
            cases.append({"id": identifier, "path": str(path), "revision": revision})
        # Recheck nonmatches too. Replacing their journal doesn't change the
        # managed root and might have created an additional match in this scan.
        for path, case_stamp, journal_stamp in observed:
            require_current_case(path, case_stamp, journal_stamp)
        try:
            with anchored_directory(root) as current:
                require(
                    root_stamp == file_stamp(os.fstat(current)),
                    "journal_revision_changed",
                )
        except OSError:
            raise ValueError("journal_revision_changed") from None
    return {"cases": cases, "complete": complete}


def read_state(root):
    return read_state_snapshot(root)[0]


def finding_progress(root, row, operations, copy, aliases=()):
    related = [operations[identifier] for identifier in row["operations"]]
    if any(operation["state"] == "unknown" for operation in related):
        return "unknown"
    if not related:
        return "unsaved"
    if not all(verified(operation) for operation in related):
        return (
            "partial"
            if any(
                operation["state"] in {"partial", "completed"}
                or any(
                    operation["verification"].get(key) == "verified"
                    for key in ("object", "links", "file_version", "content")
                )
                for operation in related
            )
            else "unsaved"
        )
    if any(operation["scope"] != related[0]["scope"] for operation in related):
        return "partial"
    if not any(
        operation["verification"]["object"] == "verified" for operation in related
    ):
        return "partial"
    if (row["requires_file"] or copy is not None) and not any(
        operation["verification"]["file_version"]
        == operation["verification"]["content"]
        == "verified"
        and (
            copy is None
            or any(
                file_reference_key(asset) in aliases
                or same_copy_reference(root, asset, copy["reference"])
                for asset in operation["assets"]
            )
        )
        for operation in related
    ):
        return "partial"
    return "confirmed"


def readme_literal(value):
    # Keep every field on its own line and suppress Markdown, HTML and GFM
    # autolinks, even when the field itself contains backtick delimiters.
    # Show directional controls literally, so they cannot reorder a locator.
    value = re.sub(
        r"[\x00-\x1f\x7f-\x9f\u061c\u200e\u200f\u2028-\u202e\u2066-\u2069]",
        lambda match: match[0].encode("unicode_escape").decode("ascii"),
        value,
    )
    longest_run = max(
        (match.end() - match.start() for match in re.finditer(r"`+", value)), default=0
    )
    delimiter = "`" * (1 + longest_run)
    return f"{delimiter} {value} {delimiter}"


def render_readme(root, state, statuses, findings, copies, copy_issues):
    pending = [
        identifier for identifier, status in statuses.items() if status != "confirmed"
    ]
    sources = {row["id"]: row for row in state["sources"]}
    status_text = {
        "unknown": "исход записи неизвестен. Сначала проверить квитанцию по прежнему ключу "
        "или статус приёма файла",
        "partial": "запись подтверждена частично. Проверить и сохранить оставшиеся части "
        "по прежним идентификаторам",
        "unsaved": "сохранение не подтверждено. Проверить доступ и актуальный контекст перед "
        "разрешённой записью",
    }
    lines = [
        "# Материалы исследования",
        "",
        "Храните эту папку до проверки сохранения перечисленных материалов в «Так помнят».",
        "Для продолжения откройте дело с помощью geneology-research и проверьте журнал research.json.",
        (
            "При неизвестном исходе сначала проверьте квитанцию или статус приёма. "
            "Повторная отправка требует сверки с исходной операцией."
        ),
        "",
    ]
    for identifier in pending:
        row = findings[identifier]
        source = sources[row["source"]]
        lines.extend(
            [
                f"- {readme_literal(row['title'])}",
                f"  - Источник: {readme_literal(source['locator'])}",
                f"  - Статус: {status_text[statuses[identifier]]}.",
            ]
        )
        copy = copies.get(identifier)
        if identifier in copy_issues:
            lines.append(
                "  - Проверенная локальная копия недоступна. Сверьте путь и восстановите исходный файл."
            )
        elif copy and os.path.lexists(root / copy["reference"]["path"]):
            path = f"{identifier}/{Path(copy['reference']['path']).name}"
            lines.append(f"  - Локальная копия: {readme_literal(path)}")
        else:
            lines.append(
                "  - Локальная копия отсутствует. Сведения сохранены в журнале."
            )
    if not pending:
        lines.append("Сохранение всех перечисленных находок в сервисе подтверждено.")
    raw = "\n".join(lines) + "\n"
    no_secrets(raw)
    return raw.encode()


def held_readme_status(root, state, statuses, findings, copies, copy_issues, *, save):
    directory = root / HELD
    pending = any(status != "confirmed" for status in statuses.values())
    report = {"hold_folder": None} if save else {}
    if not pending and not os.path.lexists(directory if save else directory / "README.md"):
        return report
    try:
        expected = render_readme(root, state, statuses, findings, copies, copy_issues)
        if save:
            write_file(private_directory(directory, create=True), "README.md", expected)
        else:
            with anchored_directory(directory) as anchor, private_stream_at(
                anchor, "README.md"
            ) as (stream, _info):
                matches = stream.read(len(expected) + 1) == expected
            if not matches:
                return {"hold_folder_saved": False, "readme_needs_refresh": True}
    except (OSError, ValueError):
        return {"hold_folder_saved": False}
    if pending:
        report["hold_folder"] = str(directory)
    return report


def result(
    root, state, *, save=False, previous=None, now=None, signals=(), revision=None
):
    previous_operations = None
    if save:
        if previous is not None:
            preserve_operation_origins(root, previous, state)
        previous_operations = validate_state(previous)[1] if previous else {}
        state = record_intake_origins(root, state, previous, previous_operations)
    findings, operations, copies, copy_issues, plan, alias_keys = plan_state(
        root, state, now=now, signals=signals, previous_operations=previous_operations
    )
    if save:
        guard_source_creates(root, operations, previous_operations or {})
    statuses = (
        {
            key: finding_progress(
                root, row, operations, copies.get(key), alias_keys.get(key, ())
            )
            for key, row in findings.items()
        }
        if state["mode"] == "service"
        else {}
    )
    data = encoded(state)
    report = {
        "case": str(root),
        "journal": str(root / STATE),
        "revision": revision
        if revision is not None
        else hashlib.sha256(data).hexdigest(),
        "mode": state["mode"],
        "next_step": next(
            (row["id"] for row in state["steps"] if row["state"] == "next"), None
        ),
        "waiting_steps": [
            row["id"] for row in state["steps"] if row["state"] == "waiting"
        ],
        "copies": {
            key: str(root / row["reference"]["path"])
            for key, row in copies.items()
            if key not in copy_issues
            and os.path.lexists(root / row["reference"]["path"])
        },
        "copy_issues": copy_issues,
        "service_findings": statuses,
        "recovery_plan": plan,
        "source_writes": source_writes(root, operations),
    }
    if save:
        write_file(root, STATE, data)
        report["journal_saved"] = True
    if state["mode"] == "service":
        report.update(
            held_readme_status(root, state, statuses, findings, copies, copy_issues, save=save)
        )
    return report


def capture(root, finding, filename, origin, stream):
    state = read_state(root)
    findings, _, copies, _, _, _ = plan_state(root, state)
    require(finding in findings and finding not in copies, "copy_finding_invalid")
    require(
        filename not in {"", ".", "..", ".git", "copy.json", "README.md"}
        and Path(filename).name == filename
        and all(char.isprintable() for char in filename),
        "filename_invalid",
    )
    require(origin in {"internet", "owner"}, "copy_origin_invalid")
    base = private_directory(copy_base(root, state["mode"]), create=True)
    with tempfile.TemporaryDirectory(dir=base, prefix=".copy-") as temporary:
        stage = private_directory(Path(temporary))
        digest = hashlib.sha256()
        size = 0
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
        with os.fdopen(os.open(stage / filename, flags, 0o600), "wb") as output:
            require_no_acl(output.fileno())
            while chunk := stream.read(1024 * 1024):
                size += len(chunk)
                require(size <= MAX_COPY_BYTES, "copy_too_large")
                digest.update(chunk)
                output.write(chunk)
            require(size > 0, "copy_empty")
            output.flush()
            os.fsync(output.fileno())
        reference = {
            "path": str((base / finding / filename).relative_to(root)),
            "sha256": digest.hexdigest(),
            "byte_size": size,
        }
        check_reference(stage, {**reference, "path": filename})
        write_file(
            stage,
            "copy.json",
            encoded(
                {
                    "reference": reference,
                    "origin": origin,
                    "source": findings[finding]["source"],
                    "delete_approved": False,
                }
            ),
        )
        stage.rename(base / finding)
    # Refresh preservation instructions, including the newly captured path.
    report = result(root, state, save=True, previous=state)
    report["captured"] = reference
    return report


def require_supported_filesystem():
    require(
        fcntl is not None
        and hasattr(os, "O_DIRECTORY")
        and hasattr(os, "O_NOFOLLOW")
        and {os.open, os.mkdir, os.rename, os.stat, os.link, os.unlink, os.rmdir}
        <= os.supports_dir_fd
        and {os.stat, os.link} <= os.supports_follow_symlinks
        and {os.listdir, os.scandir} <= os.supports_fd,
        "unsupported_platform",
    )


@contextmanager
def anchored_directory(path):
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    with ExitStack() as stack:
        directory = os.open(path.anchor, flags)
        stack.callback(os.close, directory)
        for component in path.parts[1:]:
            directory = os.open(component, flags, dir_fd=directory)
            stack.callback(os.close, directory)
        info = os.fstat(directory)
        require(
            info.st_uid == os.getuid() and stat.S_IMODE(info.st_mode) & 0o077 == 0,
            "private_directory_required",
        )
        require_no_acl(directory)
        yield directory


def inode_identity(info):
    return info.st_dev, info.st_ino


def require_current_stamp(directory, name, stamp):
    try:
        current = os.stat(name, dir_fd=directory, follow_symlinks=False)
    except FileNotFoundError:
        raise ValueError("journal_revision_changed") from None
    require(stamp == file_stamp(current), "journal_revision_changed")


def read_private_snapshot(directory, name):
    with private_stream_at(directory, name) as (stream, info):
        stamp = file_stamp(info)
        raw = stream.read(MAX_JSON_BYTES + 1)
        require(
            stamp == file_stamp(os.fstat(stream.fileno())), "journal_revision_changed"
        )
        require_current_stamp(directory, name, stamp)
    return raw, stamp


@contextmanager
def read_lock(directory):
    with ExitStack() as stack:
        # A first writer must create the lock. Capture the stamp before the
        # open attempt so a creation during the unlocked read is also detected.
        case_stamp = file_stamp(os.fstat(directory))
        try:
            stream, info = stack.enter_context(private_stream_at(directory, ".lock"))
        except FileNotFoundError:
            pass
        else:
            fcntl.flock(stream, fcntl.LOCK_SH)
            require_current_stamp(directory, ".lock", file_stamp(info))
            case_stamp = file_stamp(os.fstat(directory))
        yield case_stamp


def verify_copy_at(directory, name, reference):
    with private_stream_at(directory, name) as (stream, info):
        require(info.st_size == reference["byte_size"], "file_identity_changed")
        digest = hashlib.sha256()
        while chunk := stream.read(1024 * 1024):
            digest.update(chunk)
        require(digest.hexdigest() == reference["sha256"], "file_identity_changed")
        return inode_identity(info)


def write_copy_record(directory, copy):
    name = f".cleanup-record-{uuid.uuid4().hex}"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
    handle = os.open(name, flags, 0o600, dir_fd=directory)
    try:
        with os.fdopen(handle, "wb") as stream:
            require_no_acl(stream.fileno())
            stream.write(encoded(copy))
            stream.flush()
            os.fsync(stream.fileno())
        os.rename(name, "copy.json", src_dir_fd=directory, dst_dir_fd=directory)
        os.fsync(directory)
    finally:
        try:
            os.unlink(name, dir_fd=directory)
        except FileNotFoundError:
            pass


def write_copy_approval(directory, copy):
    write_copy_record(directory, {**copy, "delete_approved": True})


def existing_file_identity(path):
    try:
        info = path.lstat()
    except FileNotFoundError:
        return None
    return inode_identity(info) if stat.S_ISREG(info.st_mode) else None


def remove_captured_copy(root, copy, *, reviewed_identity, reviewed_aliases):
    reference = copy["reference"]
    path = root / reference["path"]
    with anchored_directory(path.parent) as directory:
        identity = verify_copy_at(directory, path.name, reference)
        require(identity == reviewed_identity, "file_identity_changed")
        require(
            all(
                existing_file_identity(private_file_path(root, alias)) == identity
                for alias in reviewed_aliases
            ),
            "file_identity_changed",
        )
        staged_copy = {**copy, "delete_approved": False}
        staged_copy.pop("alias_proof", None)
        if reviewed_aliases:
            staged_copy["alias_proof"] = {
                "reference": reference,
                "identity": list(identity),
                "paths": reviewed_aliases,
            }
        # Record proven spellings before the original path can disappear.
        if staged_copy != copy:
            write_copy_record(directory, staged_copy)
        quarantine_name = f".cleanup-{uuid.uuid4().hex}"
        os.mkdir(quarantine_name, mode=0o700, dir_fd=directory)
        flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
        quarantine = os.open(quarantine_name, flags, dir_fd=directory)
        try:
            require_no_acl(quarantine)
            os.rename(path.name, "copy", src_dir_fd=directory, dst_dir_fd=quarantine)
            try:
                require(
                    verify_copy_at(quarantine, "copy", reference) == identity,
                    "file_identity_changed",
                )
                write_copy_approval(directory, staged_copy)
                # Re-open the named path without following symlinks. Restore the
                # copy if the reviewed directory moved during the transaction.
                with anchored_directory(path.parent) as named:
                    require(
                        inode_identity(os.fstat(named))
                        == inode_identity(os.fstat(directory)),
                        "copy_directory_changed",
                    )
                require(
                    verify_copy_at(quarantine, "copy", reference) == identity,
                    "file_identity_changed",
                )
            except (OSError, ValueError):
                # Re-link first so an intervening file at the old name is never
                # overwritten. A collision leaves the file in private quarantine.
                os.link(
                    "copy",
                    path.name,
                    src_dir_fd=quarantine,
                    dst_dir_fd=directory,
                    follow_symlinks=False,
                )
                os.unlink("copy", dir_fd=quarantine)
                raise
            os.unlink("copy", dir_fd=quarantine)
        finally:
            os.close(quarantine)
            try:
                os.rmdir(quarantine_name, dir_fd=directory)
            except OSError:
                pass


def provisional_receipt_locations(root, state, operations):
    recovery = state["recovery"]
    if recovery is None:
        return
    origins = intake_origins(state)
    for row in operations.values():
        origin = origins.get(known_prepare_intake(row))
        if (
            verified(row)
            or not isinstance(origin, dict)
            or origin["binding"] != intake_binding(row)
        ):
            continue
        try:
            path = private_file_path(root, origin["receipt"]["path"])
            identity = existing_file_identity(path)
        except (OSError, ValueError):
            # An inaccessible historical reference cannot stop independent cleanup.
            continue
        yield path, identity


def review_cleanup(root, *, approved=None):
    state = read_state(root)
    findings, operations, copies, copy_issues, plan, _ = plan_state(root, state)
    needed_paths = {
        root / reference["path"]
        for operation in operations.values()
        for reference in [operation["payload"], operation["response"], operation.get("resolution")]
        + ([] if verified(operation) else operation["assets"])
        if reference is not None
    }
    if state["recovery"] is not None:
        needed_paths.update(
            root / reference["path"] for reference in state["recovery"]["history"]
        )
    needed_identities = {existing_file_identity(path) for path in needed_paths}
    for path, identity in provisional_receipt_locations(root, state, operations):
        needed_paths.add(path)
        needed_identities.add(identity)
    affected = {
        row["id"]
        for row in (plan or {}).get("operations", [])
        if row.get("local_file_issues")
    }
    verified_assets = [
        asset
        for operation in operations.values()
        if verified(operation)
        for asset in operation["assets"]
    ]
    eligible = {}
    for key, copy in copies.items():
        path = root / copy["reference"]["path"]
        if (
            copy["origin"] == "internet"
            and key not in copy_issues
            and not affected.intersection(findings[key]["operations"])
            and path not in needed_paths
            and finding_progress(root, findings[key], operations, copy) == "confirmed"
        ):
            identity = existing_file_identity(path)
            if identity is not None and identity not in needed_identities:
                original = file_reference_key(copy["reference"])[0]
                aliases = sorted(
                    {
                        str(file_reference_key(asset)[0])
                        for asset in verified_assets
                        if file_reference_key(asset)[0] != original
                        and same_copy_reference(root, asset, copy["reference"])
                    }
                )
                eligible[key] = (copy, identity, aliases)
    review_id = hashlib.sha256(
        encoded({"case": str(root), "state": state, "copies": eligible})
    )
    report = {
        "case": str(root),
        "copy_issues": copy_issues,
        "eligible": [
            str(root / copy["reference"]["path"])
            for copy, _identity, _aliases in eligible.values()
        ],
        "review_id": review_id.hexdigest() if eligible else None,
    }
    if approved is None:
        return report
    require(
        report["review_id"] is not None and approved == report["review_id"],
        "review_changed",
    )
    report.update(deleted=[], failed=[])
    for identifier, (copy, identity, aliases) in eligible.items():
        path = root / copy["reference"]["path"]
        removed = False
        try:
            remove_captured_copy(
                root, copy, reviewed_identity=identity, reviewed_aliases=aliases
            )
            removed = True
        except (OSError, ValueError):
            pass
        try:
            interrupted = interrupted_cleanup(path)
        except (OSError, ValueError):
            removed = False
        else:
            if interrupted:
                copy_issues[identifier] = interrupted
                removed = False
        report["deleted" if removed else "failed"].append(str(path))
    return report


def update_case(root, args):
    if args.command == "save":
        raw = sys.stdin.buffer.read(MAX_JSON_BYTES + 1)
        state = parse_json(raw)
        previous = None
        if os.path.lexists(root / STATE):
            previous, revision = read_state_snapshot(root)
            require(revision == args.expected_revision, "journal_revision_changed")
            require(previous["mode"] == state.get("mode"), "case_mode_changed")
        return result(root, state, save=True, previous=previous)
    if args.command == "capture":
        return capture(root, args.finding, args.filename, args.origin, sys.stdin.buffer)
    return review_cleanup(root, approved=args.delete_reviewed)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("folder").add_argument("--select")
    commands.add_parser("list").add_argument("--question-id")
    for command in ("save", "resume", "capture", "cleanup"):
        sub = commands.add_parser(command)
        sub.add_argument("case")
        sub.add_argument("--from", dest="previous", help="Absolute path to this case")
        if command in {"save", "resume"}:
            sub.add_argument("--expected-revision")
        if command == "resume":
            sub.add_argument("--now")
            sub.add_argument("--signal", action="append", default=[])
        if command == "capture":
            sub.add_argument("finding")
            sub.add_argument("filename")
            sub.add_argument("--origin", choices=("internet", "owner"), required=True)
        if command == "cleanup":
            sub.add_argument("--delete-reviewed")
    args = parser.parse_args()
    try:
        require_supported_filesystem()
        if args.command == "folder":
            value = folder(args.select)
        elif args.command == "list":
            value = list_cases(args.question_id)
        else:
            root = case_path(
                args.case,
                create=args.command == "save",
                previous=args.previous,
                writable=args.command != "resume",
            )
            if args.command == "resume":
                value = resume(
                    root,
                    now=args.now,
                    signals=args.signal,
                    expected_revision=args.expected_revision,
                )
            else:
                with locked(root):
                    value = update_case(root, args)
    except (
        OSError,
        ValueError,
        TypeError,
        KeyError,
        AttributeError,
        RecursionError,
        OverflowError,
        subprocess.SubprocessError,
    ) as exc:
        # Never echo inputs or subprocess diagnostics that may contain private data.
        code = (
            str(exc)
            if type(exc) is ValueError and NAME.fullmatch(str(exc))
            else "local_io_failed"
        )
        print(json.dumps({"error": code, "command": args.command}))
        return 1
    print(json.dumps(value, ensure_ascii=False))
    hold_error = value.get("hold_folder_saved") is False and not value.get(
        "readme_needs_refresh"
    )
    return int(hold_error or bool(value.get("failed")))


if __name__ == "__main__":
    raise SystemExit(main())
