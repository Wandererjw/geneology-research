"""Validate a private recovery package and propose reads; never replay a write."""

from __future__ import annotations

import argparse
import errno
import hashlib
import json
import math
import os
import re
import stat
import subprocess
import sys
import uuid
from contextlib import ExitStack, contextmanager
from datetime import datetime, timedelta, timezone
from functools import lru_cache
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit

MAX_JSON_BYTES = 4 * 1024 * 1024
NAME = re.compile(r"[a-z][a-z0-9_]{0,79}\Z")
DIGEST = re.compile(r"[a-f0-9]{64}\Z")
CHECKS = {"dispatch", "object", "links", "file_version", "content"}
CHECK_STATES = {"verified", "pending", "unavailable", "not_required"}
SECRET_TEXT = re.compile(
    r"\bbearer\s+\S+|\b(?:gh[pousr]_|github_pat_|ga[korc]_)[a-z0-9_-]{10,}"
    r"|\beyJ[a-z0-9_-]{8,}\.",
    re.IGNORECASE,
)
URL = re.compile(r"https?://[^\s<>]+", re.IGNORECASE)
SECRET_KEYS = {
    "authorization",
    "cookie",
    "password",
    "credentials",
    "client_secret",
    "read_proof",
    "api_key",
    "apikey",
    "private_key",
    "secret_key",
    "access_key",
    "authorization_code",
    "session_id",
    "session",
    "session_cookie",
    "set_cookie",
    "signature",
    "sig",
    "x_amz_signature",
    "x_amz_credential",
    "x_goog_signature",
    "x_goog_credential",
    "awsaccesskeyid",
}


def require(condition, code):
    if not condition:
        raise ValueError(code)


@lru_cache(maxsize=1)
def macos_acl_api():
    import ctypes

    library = ctypes.CDLL(None, use_errno=True)
    get_file = library.acl_get_file
    get_file.argtypes = (ctypes.c_char_p, ctypes.c_int)
    get_file.restype = ctypes.c_void_p
    get_fd = library.acl_get_fd_np
    get_fd.argtypes = (ctypes.c_int, ctypes.c_int)
    get_fd.restype = ctypes.c_void_p
    free = library.acl_free
    free.argtypes = (ctypes.c_void_p,)
    free.restype = ctypes.c_int
    return get_file, get_fd, free, ctypes.get_errno, ctypes.set_errno


def require_no_acl(target):
    """Reject extended/inheritable ACLs on managed private files and directories."""
    if sys.platform == "darwin":
        get_file, get_fd, free, get_errno, set_errno = macos_acl_api()
        set_errno(0)
        acl_type_extended = 0x100  # ACL_TYPE_EXTENDED from <sys/acl.h>.
        if isinstance(target, int):
            acl = get_fd(target, acl_type_extended)
        else:
            acl = get_file(os.fsencode(target), acl_type_extended)
        if acl:
            free(acl)
            raise ValueError("extended_acl_forbidden")
        require(get_errno() == errno.ENOENT, "acl_check_failed")
        return
    if sys.platform.startswith("linux"):
        absent = {errno.ENODATA, errno.ENOTSUP}
        for name in ("system.posix_acl_access", "system.posix_acl_default", "system.nfs4_acl"):
            try:
                if isinstance(target, int):
                    os.getxattr(target, name)
                else:
                    os.getxattr(target, name, follow_symlinks=False)
            except OSError as error:
                require(error.errno in absent, "acl_check_failed")
            else:
                raise ValueError("extended_acl_forbidden")
        return
    raise ValueError("unsupported_platform")


def sensitive_key(key):
    normalized = key.casefold().replace("-", "_")
    return normalized in SECRET_KEYS or normalized.endswith(("token", "secret"))


def check_public_url(value):
    try:
        try:
            parsed = urlsplit(value)
        except ValueError:
            # A prose wrapper can add "]"; a valid IPv6 host retains its brackets.
            require(value.endswith("]"), "credential_material_forbidden")
            parsed = urlsplit(value[:-1])
        parameters = [
            key
            for component in (parsed.query, parsed.fragment)
            for key, _ in parse_qsl(component, keep_blank_values=True)
        ]
        names = {key.casefold() for key in parameters}
        callback = "code" in names and (
            "state" in names
            or "oauth" in parsed.path.casefold()
            or parsed.path.casefold().endswith("/callback")
        )
        require(
            parsed.username is None
            and not callback
            and not any(sensitive_key(key) for key in parameters),
            "credential_material_forbidden",
        )
    except ValueError:
        raise ValueError("credential_material_forbidden") from None


def no_secrets(value):
    if isinstance(value, dict):
        for key, child in value.items():
            require(
                isinstance(key, str) and not sensitive_key(key),
                "credential_material_forbidden",
            )
            no_secrets(key)
            no_secrets(child)
    elif isinstance(value, list):
        for child in value:
            no_secrets(child)
    elif isinstance(value, str):
        require(not SECRET_TEXT.search(value), "credential_material_forbidden")
        for match in URL.finditer(value):
            check_public_url(match[0].rstrip(").,"))


def relative_file_path(relative):
    require(
        isinstance(relative, str) and relative and len(relative) <= 500, "file_reference_invalid"
    )
    path = Path(relative)
    require(
        bool(path.parts)
        and not path.is_absolute()
        and all(part not in {"", ".", ".."} for part in path.parts),
        "file_reference_invalid",
    )
    return path


def private_file_path(root, relative):
    current = root
    for part in relative_file_path(relative).parts:
        current /= part
        require(not current.is_symlink(), "symlink_forbidden")
    return current


def file_identity(info):
    return (
        info.st_dev,
        info.st_ino,
        info.st_mode,
        info.st_uid,
        info.st_nlink,
        info.st_size,
        info.st_mtime_ns,
        info.st_ctime_ns,
    )


def require_private_directory(directory):
    info = os.fstat(directory)
    require(
        stat.S_ISDIR(info.st_mode)
        and info.st_uid == os.getuid()
        and stat.S_IMODE(info.st_mode) & 0o077 == 0,
        "directory_permissions_invalid",
    )
    require_no_acl(directory)
    return info


def private_file_info(descriptor):
    info = os.fstat(descriptor)
    require(
        stat.S_ISREG(info.st_mode)
        and info.st_uid == os.getuid()
        and stat.S_IMODE(info.st_mode) & 0o077 == 0
        and info.st_nlink == 1,
        "file_permissions_invalid",
    )
    require_no_acl(descriptor)
    return info


@contextmanager
def private_stream_at(directory, name):
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    with os.fdopen(open_at(directory, name, flags), "rb") as stream:
        yield stream, private_file_info(stream.fileno())


def require_same_entry(parent, name, info):
    current = os.stat(name, dir_fd=parent, follow_symlinks=False)
    if stat.S_ISDIR(info.st_mode):
        require(
            (current.st_dev, current.st_ino, current.st_mode, current.st_uid)
            == (info.st_dev, info.st_ino, info.st_mode, info.st_uid),
            "file_identity_changed",
        )
    else:
        require(file_identity(current) == file_identity(info), "file_identity_changed")


def open_at(parent, name, flags):
    try:
        return os.open(name, flags, dir_fd=parent)
    except OSError as error:
        if error.errno == errno.ELOOP:
            raise ValueError("symlink_forbidden") from None
        raise


@contextmanager
def private_directory_fd(root):
    require(
        hasattr(os, "O_NOFOLLOW")
        and hasattr(os, "O_DIRECTORY")
        and {os.open, os.stat} <= os.supports_dir_fd
        and os.stat in os.supports_follow_symlinks,
        "unsupported_platform",
    )
    with ExitStack() as stack:
        if isinstance(root, int):
            directory = os.dup(root)
            stack.callback(os.close, directory)
        else:
            path = Path(os.path.abspath(root))
            if sys.platform == "darwin" and path.parts[1:2] in (("tmp",), ("var",)):
                alias = path.parts[1]
                require(os.readlink("/" + alias) == "private/" + alias, "unsupported_platform")
                path = Path("/private").joinpath(*path.parts[1:])
            flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
            directory = os.open(path.anchor, flags)
            stack.callback(os.close, directory)
            for component in path.parts[1:]:
                parent = directory
                directory = open_at(parent, component, flags)
                stack.callback(os.close, directory)
                info = os.fstat(directory)
                stack.callback(require_same_entry, parent, component, info)
        require_private_directory(directory)
        yield directory


@contextmanager
def private_stream(root, relative):
    parts = relative_file_path(relative).parts
    with private_directory_fd(root) as directory, ExitStack() as stack:
        flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
        for component in parts[:-1]:
            parent = directory
            directory = open_at(parent, component, flags)
            stack.callback(os.close, directory)
            info = require_private_directory(directory)
            stack.callback(require_same_entry, parent, component, info)
        stream, info = stack.enter_context(private_stream_at(directory, parts[-1]))
        yield stream, info
        require(
            file_identity(os.fstat(stream.fileno())) == file_identity(info), "file_identity_changed"
        )
        require_same_entry(directory, parts[-1], info)


def read_private_bytes(root, relative, limit=MAX_JSON_BYTES):
    with private_stream(root, relative) as (stream, info):
        require(info.st_size <= limit, "json_too_large")
        raw = stream.read(limit + 1)
        require(len(raw) <= limit, "json_too_large")
    return raw


def parse_json(raw):
    require(len(raw) <= MAX_JSON_BYTES, "json_too_large")

    def unique_object(pairs):
        result = {}
        for key, value in pairs:
            require(key not in result, "duplicate_json_key")
            result[key] = value
        return result

    return json.loads(raw, object_pairs_hook=unique_object)


def read_json_at(root, relative):
    value = parse_json(read_private_bytes(root, relative))
    no_secrets(value)
    return value


def validate_file_reference(reference):
    require(
        isinstance(reference, dict) and set(reference) == {"path", "sha256", "byte_size"},
        "file_reference_invalid",
    )
    require(
        isinstance(reference["sha256"], str)
        and DIGEST.fullmatch(reference["sha256"])
        and type(reference["byte_size"]) is int
        and 0 <= reference["byte_size"] <= 1024**3,
        "file_identity_invalid",
    )


def file_reference_key(reference):
    validate_file_reference(reference)
    return relative_file_path(reference["path"]), reference["sha256"], reference["byte_size"]


def check_reference(root, reference, *, structured=False):
    if structured:
        read_reference_json(root, reference)
        return
    validate_file_reference(reference)
    with private_stream(root, reference["path"]) as (stream, info):
        require(info.st_size == reference["byte_size"], "file_identity_changed")
        digest = hashlib.sha256()
        size = 0
        while chunk := stream.read(min(1024 * 1024, reference["byte_size"] - size + 1)):
            size += len(chunk)
            require(size <= reference["byte_size"], "file_identity_changed")
            digest.update(chunk)
        require(
            size == reference["byte_size"] and digest.hexdigest() == reference["sha256"],
            "file_identity_changed",
        )


def read_reference_json(root, reference):
    validate_file_reference(reference)
    raw = read_private_bytes(root, reference["path"])
    require(
        len(raw) == reference["byte_size"]
        and hashlib.sha256(raw).hexdigest() == reference["sha256"],
        "file_identity_changed",
    )
    value = parse_json(raw)
    no_secrets(value)
    return value


def check_history(root, reference):
    """History is bounded UTF-8 text/JSON, not an opaque credential side channel."""
    validate_file_reference(reference)
    require(reference["byte_size"] <= MAX_JSON_BYTES, "history_too_large")
    data = read_private_bytes(root, reference["path"])
    require(
        len(data) == reference["byte_size"]
        and hashlib.sha256(data).hexdigest() == reference["sha256"],
        "file_identity_changed",
    )
    raw = data.decode("utf-8")
    no_secrets(raw)
    try:
        json.loads(raw)
    except ValueError:
        require(Path(reference["path"]).suffix.lower() != ".json", "history_json_invalid")
    else:
        # Also parse JSON disguised as .txt; retain duplicate-key and key-name checks.
        value = parse_json(data)
        no_secrets(value)


def utc(value):
    require(isinstance(value, str) and len(value) <= 50, "timing_invalid")
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    require(parsed.tzinfo is not None and parsed.utcoffset() == timedelta(0), "timing_requires_utc")
    return parsed


def timing(value):
    require(
        isinstance(value, dict)
        and set(value) == {"request_started_at", "response_received_at", "observed_at"},
        "timing_invalid",
    )
    observed = utc(value["observed_at"])
    start = utc(value["request_started_at"]) if value["request_started_at"] is not None else None
    end = utc(value["response_received_at"]) if value["response_received_at"] is not None else None
    require(end is None or start is not None and start <= end <= observed, "timing_invalid")
    require(start is None or start <= observed, "timing_invalid")


def text_list(value):
    require(
        isinstance(value, list)
        and len(value) <= 128
        and all(isinstance(v, str) and 0 < len(v) <= 4096 for v in value),
        "checkpoint_invalid",
    )


def capability_action(row, now, signals):
    """A read-only recommendation for one scoped capability, never a write retry."""
    if row["state"] == "available":
        return {"id": row["id"], "next_action": "available"}
    last = utc(row["last_attempt_at"]) if row["last_attempt_at"] else None
    due = utc(row["resume_at"]) if row["resume_at"] else None
    if last is not None and row["retry_after_seconds"] is not None:
        remaining = math.ceil(
            (last + timedelta(seconds=max(10, row["retry_after_seconds"])) - now).total_seconds()
        )
        if remaining > 0:
            return {
                "id": row["id"],
                "next_action": "wait_retry_interval",
                "wait_seconds": remaining,
            }
    new_signal = bool((set(row["resume_signals"]) & signals) - set(row["consumed_signals"]))
    if new_signal or (due is not None and due <= now and (last is None or last < due)):
        return {"id": row["id"], "next_action": "probe_once_then_record_outcome"}
    if (
        row["kind"] == "read"
        and row["state"] == "transient"
        and row["failures"] <= row["retry_limit"]
    ):
        delay = max(10, row["retry_after_seconds"] or 15)
        remaining = max(0, math.ceil((last + timedelta(seconds=delay) - now).total_seconds()))
        return {
            "id": row["id"],
            "next_action": "wait_retry_interval" if remaining else "retry_read_once",
            "wait_seconds": remaining,
        }
    return {"id": row["id"], "next_action": "wait_for_recorded_condition"}


def checkpoint_state(value, now, signals):
    require(
        isinstance(value, dict)
        and set(value)
        == {
            "objective",
            "conclusions",
            "known_refs",
            "coverage",
            "journal",
            "capabilities",
            "steps",
        },
        "checkpoint_invalid",
    )
    require(
        isinstance(value["objective"], str) and 0 < len(value["objective"]) <= 4096,
        "checkpoint_invalid",
    )
    for name in ("conclusions", "known_refs", "coverage"):
        text_list(value[name])
    journal = value["journal"]
    require(
        isinstance(journal, dict)
        and set(journal)
        == {"mode", "package_approved", "service_available", "local_fallback_authorized"}
        and journal["mode"] in {"unknown", "read_only", "ask", "auto"}
        and all(type(journal[k]) is bool for k in journal if k != "mode"),
        "checkpoint_invalid",
    )
    rows = value["capabilities"]
    require(isinstance(rows, list) and len(rows) <= 128, "capabilities_invalid")
    capabilities = {}
    for row in rows:
        require(
            isinstance(row, dict)
            and set(row)
            == {
                "id",
                "kind",
                "target_reference",
                "reason",
                "state",
                "failures",
                "retry_limit",
                "last_attempt_at",
                "retry_after_seconds",
                "resume_at",
                "resume_signals",
                "consumed_signals",
            },
            "capability_invalid",
        )
        require(
            isinstance(row["id"], str)
            and NAME.fullmatch(row["id"])
            and row["id"] not in capabilities,
            "capability_invalid",
        )
        require(
            isinstance(row["target_reference"], str) and 0 < len(row["target_reference"]) <= 2048,
            "capability_invalid",
        )
        require(
            row["reason"] is None
            or isinstance(row["reason"], str)
            and 0 < len(row["reason"]) <= 2048,
            "capability_invalid",
        )
        require(
            row["kind"] in {"read", "write"}
            and row["state"] in {"available", "transient", "blocked", "waiting"}
            and type(row["failures"]) is int
            and 0 <= row["failures"] <= 129
            and type(row["retry_limit"]) is int
            and 0 <= row["retry_limit"] <= 128,
            "capability_invalid",
        )
        for key in ("last_attempt_at", "resume_at"):
            if row[key] is not None:
                utc(row[key])
        require(
            row["last_attempt_at"] is None or utc(row["last_attempt_at"]) <= now,
            "capability_time_invalid",
        )
        require(
            row["state"] != "transient"
            or row["failures"] > 0
            and row["last_attempt_at"] is not None,
            "capability_invalid",
        )
        require(
            row["retry_after_seconds"] is None
            or type(row["retry_after_seconds"]) is int
            and 0 <= row["retry_after_seconds"] <= 2147483647,
            "capability_invalid",
        )
        for key in ("resume_signals", "consumed_signals"):
            text_list(row[key])
            require(
                all(NAME.fullmatch(v) for v in row[key]) and len(set(row[key])) == len(row[key]),
                "capability_invalid",
            )
        capabilities[row["id"]] = capability_action(row, now, signals)
    steps = value["steps"]
    require(isinstance(steps, list) and len(steps) <= 128, "steps_invalid")
    ids = set()
    for row in steps:
        require(
            isinstance(row, dict)
            and set(row)
            == {
                "id",
                "question",
                "expected_result",
                "channel",
                "state",
                "capabilities",
                "dependencies",
            },
            "step_invalid",
        )
        require(
            isinstance(row["id"], str) and NAME.fullmatch(row["id"]) and row["id"] not in ids,
            "step_invalid",
        )
        ids.add(row["id"])
        for key in ("question", "expected_result"):
            require(isinstance(row[key], str) and 0 < len(row[key]) <= 4096, "step_invalid")
        require(
            row["channel"] in {"archive", "external"}
            and row["state"] in {"ready", "waiting", "done"},
            "step_invalid",
        )
        for key in ("capabilities", "dependencies"):
            text_list(row[key])
            require(len(set(row[key])) == len(row[key]), "step_invalid")
        require(all(v in capabilities for v in row["capabilities"]), "step_invalid")
    return capabilities


def local_file_problem(check, root, reference, **options):
    try:
        check(root, reference, **options)
    except FileNotFoundError:
        return "file_missing"
    except ValueError as error:
        if str(error) != "file_identity_changed":
            raise
        return str(error)
    return None


def validate_scope(scope):
    require(
        isinstance(scope, dict) and set(scope) == {"workspace_id", "connection_id"},
        "scope_required",
    )
    for value in scope.values():
        try:
            canonical = str(uuid.UUID(value)) if isinstance(value, str) else None
        except ValueError:
            canonical = None
        require(canonical is not None and canonical == value, "scope_invalid")
    return scope


RECONCILABLE_OPERATIONS = {"question_record", "attempt_record", "source_record"}
# The video writer and its receipt share the wider native video key contract.
IDEMPOTENCY_KEY_LIMITS = {"video_record": 255, "video_receipt": 255}
RECEIPT_OPERATIONS = {
    "note_receipt": {"note_record", "note_undo"},
    "research_report_receipt": {"research_report_record"},
    "video_receipt": {"video_record"},
    "audio_transcript_context": {"audio_transcript_record"},
    "video_audio_context": {"video_audio_record"},
    "document_delete_context": {"document_delete"},
    "document_local_copy_delete_context": {"document_local_copy_delete"},
    "enrichment_checkpoint_context": {"enrichment_checkpoint_record"},
    "material_batch_context": {"material_batch_record"},
    "document_intake_status": {"prepare_research_document", "prepare_chatgpt_document"},
}
RECEIPT_SUBJECT_TYPES = {
    "question_record": "question",
    "attempt_record": "research_attempt",
    "source_record": "evidence_source",
    "note_record": "quick_note",
    "note_undo": "quick_note",
    "research_report_record": "research_report",
    "video_record": "video",
    "audio_transcript_record": "audio",
    "video_audio_record": "video",
    "document_delete": "document",
    "document_local_copy_delete": "document",
    "enrichment_checkpoint_record": "enrichment_checkpoint",
    "material_batch_record": "material_batch",
    "prepare_research_document": "document_intake",
    "prepare_chatgpt_document": "document_intake",
    "finalize_research_document": "document",
    "finalize_chatgpt_document": "document",
}
INTAKE_PREPARES = RECEIPT_OPERATIONS["document_intake_status"]
NATIVE_RECEIPT_RESULTS = {
    "note_receipt": (None, "note_id"),
    "research_report_receipt": ("completed", "report_id"),
    "video_receipt": ("completed", "video_id"),
    "audio_transcript_context": ("confirmed", "audio_id"),
    "video_audio_context": ("confirmed", "video_id"),
}


def canonical_uuid(value):
    if not isinstance(value, str):
        return False
    try:
        return str(uuid.UUID(value)) == value
    except ValueError:
        return False


def read_resolution_reference(root, reference, interrupted_references=()):
    if reference is None or file_reference_key(reference) in interrupted_references:
        return None
    try:
        return read_reference_json(root, reference)
    except FileNotFoundError:
        return None
    except ValueError as error:
        if str(error) != "file_identity_changed":
            raise
        return None


def resolution_outcome(root, row, scope, *, interrupted_references=()):
    with private_directory_fd(root) as directory:
        return resolution_outcome_at(
            directory, row, scope, interrupted_references=interrupted_references
        )


def resolution_outcome_at(root, row, scope, *, interrupted_references=()):
    """Match a recorded MCP selector and outcome to the original command."""
    value = read_resolution_reference(
        root, row.get("resolution"), interrupted_references
    )
    if (
        row["kind"] not in {"write", "intake"}
        or not isinstance(value, dict)
        or set(value)
        != {
            "schema_version",
            "operation",
            "idempotency_key",
            "observed_scope",
            "tool",
            "selector",
            "outcome",
        }
        or type(value["schema_version"]) is not int
        or value["schema_version"] != 1
        or value["operation"] != row["operation"]
        or value["idempotency_key"] != row["idempotency_key"]
        or not isinstance(value["outcome"], dict)
        or not isinstance(value["tool"], str)
    ):
        return None

    operation = row["operation"]
    tool, selector, outcome = value["tool"], value["selector"], value["outcome"]
    original_key = {"idempotency_key": row["idempotency_key"]}
    observed = value["observed_scope"]
    if tool == "research_write_reconcile":
        if (
            operation not in RECONCILABLE_OPERATIONS
            or not isinstance(observed, dict)
            or set(observed) != {"workspace_id", "connection_id"}
            or observed["workspace_id"] != scope["workspace_id"]
            or observed["connection_id"] == scope["connection_id"]
            or not canonical_uuid(observed["connection_id"])
            or selector
            != {
                **original_key,
                "operation": operation,
                "previous_connection_id": scope["connection_id"],
            }
        ):
            return None
        if (
            set(outcome) == {"status", "absence_of_write_confirmed"}
            and outcome["status"] == "not_written"
            and outcome["absence_of_write_confirmed"] is True
        ):
            return "not_written"
    elif observed != scope:
        return None
    elif tool == operation:
        payload = row["payload"]
        if (
            payload is None
            or selector != {**original_key, "payload_sha256": payload["sha256"]}
            or read_resolution_reference(root, payload, interrupted_references) is None
        ):
            return None
    elif tool == "document_intake_status" and operation in {
        "finalize_research_document",
        "finalize_chatgpt_document",
    }:
        payload = read_resolution_reference(
            root, row["payload"], interrupted_references
        )
        intake_id = payload.get("intake_id") if isinstance(payload, dict) else None
        # This status proves this intake has a document. It does not prove a
        # distinct finalize command ran.
        if (
            not canonical_uuid(intake_id)
            or selector != {"intake_id": intake_id}
            or outcome.get("intake_id") != intake_id
            or outcome.get("intake_state") not in ("uploaded", "reused")
        ):
            return None
    elif tool == "research_receipt" or operation in RECEIPT_OPERATIONS.get(tool, ()):
        expected = (
            {**original_key, "action": "receipt"}
            if tool
            in {
                "enrichment_checkpoint_context",
                "audio_transcript_context",
                "video_audio_context",
            }
            else original_key
        )
        if tool == "audio_transcript_context" and (
            isinstance(selector, dict) and "expected_import_sha256" in selector
            or "import_verified" in outcome
        ):
            request = read_resolution_reference(root, row["payload"], interrupted_references)
            if not isinstance(request, dict) or (
                request.get("idempotency_key", row["idempotency_key"]) != row["idempotency_key"]
            ):
                return None
            payload = request.get("payload", request)
            if (
                not isinstance(payload, dict)
                or payload.get("action") != "import_candidate"
                or outcome.get("action") != "import_candidate"
                or outcome.get("import_verified") is not True
                or payload.get("audio_id") != outcome.get("audio_id")
            ):
                return None
            try:
                raw = json.dumps(
                    payload, sort_keys=True, ensure_ascii=False, allow_nan=False, separators=(",", ":")
                ).encode("utf-8")
            except (ValueError, UnicodeError):
                return None
            expected["expected_import_sha256"] = hashlib.sha256(raw).hexdigest()
        if selector != expected:
            return None
    else:
        return None

    native = NATIVE_RECEIPT_RESULTS.get(tool)
    expected_status = native[0] if native else "completed"
    intake_lookup = tool == "document_intake_status"
    if (
        outcome.get("status") != expected_status
        or (
            ("operation" in outcome or tool == "research_receipt" or native is not None)
            and outcome.get("operation") != operation
        )
        or outcome.get("absence_of_write_confirmed") is True
        or (not intake_lookup and not canonical_uuid(outcome.get("command_id")))
    ):
        return None
    if operation in INTAKE_PREPARES and (
        not canonical_uuid(outcome.get("intake_id"))
        or outcome.get("intake_state") not in ("waiting", "ready", "uploaded", "reused")
        or row["result_reference"]
        not in {outcome["intake_id"], f"document_intake:{outcome['intake_id']}"}
    ):
        return None
    kind = RECEIPT_SUBJECT_TYPES.get(operation)
    result_ref = outcome.get("result_ref")
    if native is not None:
        result_ref = {"subject_type": kind, "subject_id": outcome.get(native[1])}
        if (
            not canonical_uuid(outcome.get(native[1]))
            or outcome.get("result_ref", result_ref) != result_ref
            or tool == "note_receipt"
            and (type(outcome.get("note_revision")) is not int or outcome["note_revision"] < 1)
            or tool == "audio_transcript_context" and not canonical_uuid(outcome.get("revision_id"))
            or tool == "video_audio_context"
            and not confirmed_video_effect(outcome)
            or tool in {"research_report_receipt", "video_receipt"}
            and not confirmed_native_write_effect(
                root, row, outcome, interrupted_references=interrupted_references
            )
        ):
            return None
    if not isinstance(result_ref, dict) or set(result_ref) != {"subject_type", "subject_id"}:
        return None
    if operation == "event_record":
        event_id = result_ref["subject_id"]
        if result_ref["subject_type"] != "event" or not canonical_uuid(event_id):
            return None
        request = read_resolution_reference(root, row["payload"], interrupted_references)
        payload = request.get("payload", request) if isinstance(request, dict) else None
        data = payload.get("data") if isinstance(payload, dict) else None
        if isinstance(data, dict) and "event_id" in data:
            requested_event = data["event_id"]
            if not isinstance(requested_event, str):
                return None
            try:
                if str(uuid.UUID(requested_event)) != event_id:
                    return None
            except ValueError:
                return None
        if "effect_ref" in outcome:
            effect = outcome["effect_ref"]
            if (
                not isinstance(effect, dict)
                or set(effect) != {"subject_type", "subject_id"}
                or effect["subject_type"] != "event_assertion"
                or not canonical_uuid(effect["subject_id"])
                or effect["subject_id"] == event_id
                or isinstance(data, dict) and data.get("action") != "append_alternative"
            ):
                return None
            result_ref = effect
        elif not isinstance(data, dict) or data.get("action") == "append_alternative":
            # A receipt for the parent event cannot confirm a particular added claim.
            return None
    subject_type, subject_id = result_ref["subject_type"], result_ref["subject_id"]
    if (
        isinstance(subject_type, str)
        and NAME.fullmatch(subject_type)
        and canonical_uuid(subject_id)
        and (kind is None or subject_type == kind)
        and row["result_reference"] in {subject_id, f"{subject_type}:{subject_id}"}
    ):
        return "completed"
    return None


def confirmed_video_effect(outcome):
    keys = {
        "link": ("audio_id", "relation_id"),
        "extract": ("run_id", "job_id"),
    }
    action = outcome.get("action")
    return isinstance(action, str) and action in keys and all(
        canonical_uuid(outcome.get(key)) for key in keys[action]
    )


def confirmed_native_write_effect(root, row, outcome, *, interrupted_references=()):
    """Bind a native receipt's version or annotation to the retained request."""
    request = read_resolution_reference(root, row["payload"], interrupted_references)
    if not isinstance(request, dict):
        return False
    if "idempotency_key" in request and request["idempotency_key"] != row["idempotency_key"]:
        return False
    payload = request.get("payload", request)
    if not isinstance(payload, dict):
        return False
    previous = read_resolution_reference(root, row["response"], interrupted_references)
    if row["response"] is not None and not isinstance(previous, dict):
        return False
    previous = previous or {}
    if "command_id" in previous and previous["command_id"] != outcome["command_id"]:
        return False
    if row["operation"] == "research_report_record":
        revision, markdown = payload.get("expected_revision"), payload.get("markdown")
        if type(revision) is not int or revision < 0 or not isinstance(markdown, str):
            return False
        try:
            digest = hashlib.sha256(markdown.encode("utf-8")).hexdigest()
            if (
                "report_id" in payload
                and str(uuid.UUID(payload["report_id"])) != outcome["report_id"]
            ):
                return False
        except (UnicodeError, ValueError, TypeError, AttributeError):
            return False
        if (
            type(outcome.get("version")) is not int
            or outcome["version"] != revision + 1
            or outcome.get("sha256") != digest
        ):
            return False
        report = previous.get("report", previous)
        return isinstance(report, dict) and all(
            key not in report or report[key] == expected
            for key, expected in {
                "id": outcome["report_id"],
                "report_id": outcome["report_id"],
                "version": outcome["version"],
                "sha256": digest,
            }.items()
        )
    try:
        if str(uuid.UUID(payload.get("video_id"))) != outcome["video_id"]:
            return False
    except (ValueError, TypeError, AttributeError):
        return False
    action = payload.get("action")
    if outcome.get("action") != action:
        return False
    if any(key in previous and previous[key] != outcome.get(key) for key in ("video_id", "action")):
        return False
    if action == "metadata_update":
        revision = payload.get("expected_revision")
        return (
            type(revision) is int
            and revision >= 0
            and type(outcome.get("applied_revision")) is int
            and outcome["applied_revision"] == revision + 1
            and previous.get("applied_revision", outcome["applied_revision"])
            == outcome["applied_revision"]
        )
    if action == "annotation_create":
        annotation = previous.get("annotation", {})
        return (
            canonical_uuid(outcome.get("annotation_id"))
            and outcome["annotation_id"] != outcome["video_id"]
            and isinstance(annotation, dict)
            and annotation.get("id", outcome["annotation_id"]) == outcome["annotation_id"]
            and previous.get("annotation_id", outcome["annotation_id"]) == outcome["annotation_id"]
        )
    return False


def resolution_supports_state(row, outcome):
    if outcome == "completed":
        return (
            row["state"] in {"completed", "partial"}
            and row["verification"]["dispatch"] == "verified"
            and row["verification"]["object"] == "verified"
            and row["needs_fresh_context"] is False
            and (
                row["operation"] not in INTAKE_PREPARES
                or all(
                    row["verification"][component] == "not_required"
                    for component in ("links", "file_version", "content")
                )
            )
        )
    return (
        outcome == "not_written"
        and row["state"] == "pending"
        and row["intake_state"] is None
        and row["needs_fresh_context"] is True
        and row["result_reference"] is None
        and "verified" not in row["verification"].values()
    )


def unbound_fresh_context(row):
    # A legacy row alone cannot distinguish an unsent command from an
    # unverified not_written transition, even if its response has been lost.
    return (
        row["state"] == "pending"
        and row["needs_fresh_context"]
        and not row.get("not_dispatched")
        and not row.get("resolution")
    )


def plan_operations(
    root,
    manifest,
    *,
    now=None,
    signals=(),
    allow_local_file_damage=False,
    interrupted_references=(),
    scoped_operations=False,
):
    with private_directory_fd(root) as directory:
        return plan_operations_at(
            directory,
            manifest,
            now=now,
            signals=signals,
            allow_local_file_damage=allow_local_file_damage,
            interrupted_references=interrupted_references,
            scoped_operations=scoped_operations,
        )


def plan_operations_at(
    root, manifest, *, now=None, signals=(), allow_local_file_damage=False,
    interrupted_references=(), scoped_operations=False,
):
    # Standalone helpers must also run with the host's system Python 3.9.
    now = utc(now) if now is not None else datetime.now(timezone.utc)
    require(
        isinstance(signals, (tuple, list, set))
        and len(signals) <= 128
        and all(isinstance(v, str) and NAME.fullmatch(v) for v in signals),
        "signal_invalid",
    )
    signals = set(signals)
    require(isinstance(manifest, dict), "manifest_invalid")
    version = manifest.get("schema_version")
    require(
        type(version) is int
        and version in {1, 2}
        and set(manifest)
        == (
            {"schema_version", "scope", "operations"}
            | ({"checkpoint", "history"} if version == 2 else set())
        ),
        "manifest_invalid",
    )
    scope = validate_scope(manifest["scope"])

    def inspect_references(references, check, **options):
        unavailable = []
        for reference in references:
            if file_reference_key(reference) in interrupted_references:
                unavailable.append(
                    {"path": reference["path"], "error": "cleanup_interrupted"}
                )
            elif allow_local_file_damage:
                problem = local_file_problem(check, root, reference, **options)
                if problem:
                    unavailable.append({"path": reference["path"], "error": problem})
            else:
                check(root, reference, **options)
        return unavailable

    capabilities = {}
    history_issues = []
    if version == 2:
        capabilities = checkpoint_state(manifest["checkpoint"], now, signals)
        require(
            isinstance(manifest["history"], list) and len(manifest["history"]) <= 128,
            "history_invalid",
        )
        history_issues = inspect_references(manifest["history"], check_history)
    operations = manifest["operations"]
    require(
        isinstance(operations, list)
        and (0 if version == 2 else 1) <= len(operations) <= 128,
        "operations_invalid",
    )
    by_id, command_keys, file_issues = {}, set(), {}
    fields = {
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
    }
    if version == 2:
        fields |= {"verification", "capability"}
    optional = ({"resolution", "not_dispatched"} if version == 2 else set()) | (
        {"scope"} if scoped_operations else set()
    )
    unresolved = set()
    for row in operations:
        require(
            isinstance(row, dict) and fields <= row.keys() <= fields | optional,
            "operation_invalid",
        )
        require(
            isinstance(row["id"], str)
            and NAME.fullmatch(row["id"])
            and row["id"] not in by_id,
            "operation_id_invalid",
        )
        require(
            isinstance(row["operation"], str) and NAME.fullmatch(row["operation"]),
            "operation_invalid",
        )
        require(
            row["kind"] in {"intake", "write", "read"}
            and row["state"]
            in {"pending", "unknown", "completed", "blocked", "partial"}
            and (version == 2 or row["state"] != "partial"),
            "operation_state_invalid",
        )
        require(
            isinstance(row["idempotency_key"], str)
            and 0 < len(row["idempotency_key"])
            <= IDEMPOTENCY_KEY_LIMITS.get(row["operation"], 200),
            "idempotency_key_required",
        )
        if "scope" in row:
            validate_scope(row["scope"])
        command_key = (row["operation"], row["idempotency_key"])
        require(command_key not in command_keys, "duplicate_operation_key")
        command_keys.add(command_key)
        require(
            type(row["needs_fresh_context"]) is bool
            and row["intake_state"] in {None, "waiting", "ready", "expired"},
            "operation_invalid",
        )
        require(
            isinstance(row["dependencies"], list)
            and len(row["dependencies"]) <= 128
            and all(
                isinstance(v, str) and NAME.fullmatch(v) for v in row["dependencies"]
            )
            and len(set(row["dependencies"])) == len(row["dependencies"]),
            "dependencies_invalid",
        )
        require(
            isinstance(row["assets"], list) and len(row["assets"]) <= 16,
            "assets_invalid",
        )
        file_issues[row["id"]] = inspect_references(row["assets"], check_reference)
        file_issues[row["id"]] += inspect_references(
            [
                row[key]
                for key in ("payload", "response", "resolution")
                if row.get(key) is not None
            ],
            check_reference,
            structured=True,
        )
        require(
            row["result_reference"] is None
            or isinstance(row["result_reference"], str)
            and 0 < len(row["result_reference"]) <= 2048,
            "result_reference_invalid",
        )
        require(
            row["state"] != "completed" or row["result_reference"] is not None,
            "completed_readback_required",
        )
        if version == 2:
            checks = row["verification"]
            require(
                isinstance(checks, dict)
                and set(checks) == CHECKS
                and all(v in CHECK_STATES for v in checks.values())
                and any(v != "not_required" for v in checks.values()),
                "verification_invalid",
            )
            require(
                not any(checks[k] == "verified" for k in CHECKS - {"dispatch"})
                or row["result_reference"] is not None,
                "verified_reference_required",
            )
            require(
                row["capability"] is None or row["capability"] in capabilities,
                "capability_invalid",
            )
            require(
                row["state"] != "blocked" or row["capability"] is not None,
                "blocked_condition_required",
            )
        require(
            not (row["kind"] == "intake" and row["intake_state"] == "expired")
            or row["payload"] is not None
            and row["assets"],
            "expired_intake_exact_inputs_required",
        )
        timing(row["timing"])
        if "not_dispatched" in row:
            require(
                row["not_dispatched"] is True
                and row["state"] == "pending"
                and row["kind"] in {"write", "intake"}
                and row["timing"]["request_started_at"] is None
                and row["response"] is None
                and row.get("resolution") is None
                and row["intake_state"] is None
                and "verified" not in row["verification"].values(),
                "not_dispatched_conflict",
            )
        if row.get("resolution") is not None:
            confirmed = resolution_outcome(
                root,
                row,
                row.get("scope", scope),
                interrupted_references=interrupted_references,
            )
            if not resolution_supports_state(row, confirmed):
                unresolved.add(row["id"])
        elif unbound_fresh_context(row):
            unresolved.add(row["id"])
        by_id[row["id"]] = row

    ordered, visiting, visited = [], set(), set()

    def visit(identifier):
        require(identifier in by_id and identifier not in visiting, "dependency_cycle_or_missing")
        if identifier in visited:
            return
        visiting.add(identifier)
        for dependency in by_id[identifier]["dependencies"]:
            visit(dependency)
        visiting.remove(identifier)
        visited.add(identifier)
        ordered.append(by_id[identifier])

    for identifier in by_id:
        visit(identifier)

    def finished(row):
        return row["id"] not in unresolved and row["state"] == "completed" and (
            version == 1
            or all(v in {"verified", "not_required"} for v in row["verification"].values())
        )

    result = []
    for row in ordered:
        state = "unknown" if row["id"] in unresolved else row["state"]
        gate = capabilities.get(row.get("capability"), {"next_action": "available"})["next_action"]
        pending_checks = (
            [k for k in sorted(CHECKS) if row["verification"][k] == "pending"]
            if version == 2
            else []
        )
        unavailable = (
            [k for k in sorted(CHECKS) if row["verification"][k] == "unavailable"]
            if version == 2
            else []
        )
        if finished(row):
            action = "skip_verified_do_not_replay"
        elif gate != "available":
            action = "wait_for_capability"
        elif state == "unknown":
            action = "lookup_receipt_or_intake_status"
        elif state == "pending" and row.get("resolution") is not None:
            # Confirmed absence asks for fresh input. Lost old request bytes
            # are still reported, but are not needed for this read.
            action = "read_fresh_context_for_new_intent"
        elif file_issues[row["id"]]:
            action = "restore_local_files"
        elif any(not finished(by_id[v]) for v in row["dependencies"]):
            action = "wait_for_dependencies"
        elif version == 2 and (
            state in {"partial", "completed"} or row["verification"]["dispatch"] == "verified"
        ):
            action = (
                "verify_remaining_components"
                if pending_checks
                else "wait_for_verification_condition"
            )
        elif state == "blocked" or row["intake_state"] == "waiting":
            action = "wait_for_recorded_condition" if version == 1 else "resolve_declared_blocker"
        elif row["needs_fresh_context"]:
            action = "read_fresh_context_for_new_intent"
        elif row["kind"] == "intake" and row["intake_state"] == "expired":
            action = "prepare_exact_payload_same_key_then_resend_exact_bytes"
        else:
            action = "inspect_supported_current_operation"
        output = {"id": row["id"], "state": state, "next_action": action, "automatic_write": False}
        if scoped_operations:
            output["scope"] = row.get("scope", scope)
        if version == 2:
            if state == "completed" and not finished(row):
                output["state"] = "partial"
            output.update(pending_checks=pending_checks, unavailable_checks=unavailable)
        if file_issues[row["id"]]:
            output["local_file_issues"] = file_issues[row["id"]]
        result.append(output)
    output = {
        "schema_version": version,
        "state": "validated_read_only_plan",
        "scope_check_required": True,
        "operations": result,
    }
    if history_issues:
        output["history_file_issues"] = history_issues
    if version == 2:
        checkpoint = manifest["checkpoint"]
        journal = checkpoint["journal"]
        research = []
        for row in checkpoint["steps"]:
            require(all(v in by_id for v in row["dependencies"]), "step_dependency_missing")
            if row["state"] == "done":
                action = "skip_completed_step"
            elif row["state"] == "waiting" or any(
                capabilities[v]["next_action"] != "available" for v in row["capabilities"]
            ):
                action = "wait_for_recorded_condition"
            elif any(not finished(by_id[v]) for v in row["dependencies"]):
                action = "wait_for_dependencies"
            elif row["channel"] == "archive":
                action = "continue_permitted_archive_reading"
            elif journal["mode"] not in {"auto", "ask"} or (
                journal["mode"] == "ask" and not journal["package_approved"]
            ):
                action = "wait_for_research_authorization"
            elif journal["service_available"]:
                action = "continue_with_service_journal"
            elif journal["local_fallback_authorized"]:
                action = "continue_with_local_checkpoint"
            else:
                action = "wait_for_journal_or_local_authorization"
            research.append({"id": row["id"], "next_action": action})
        output.update(
            capabilities=list(capabilities.values()),
            research_steps=research,
            research_action=(
                "continue_useful_research"
                if any(v["next_action"].startswith("continue_") for v in research)
                else "no_available_research_step"
            ),
            partial=any(not finished(row) for row in ordered),
            grants_access=False,
        )
    return output


def validate_package(directory, *, now=None, signals=()):
    root = directory.absolute()
    with private_directory_fd(root) as descriptor:
        return validate_package_at(root, descriptor, now=now, signals=signals)


def validate_package_at(root, descriptor, *, now=None, signals=()):
    repo = subprocess.run(
        ["git", "-C", str(root), "rev-parse", "--show-toplevel"],
        capture_output=True,
        timeout=10,
        check=False,
    )
    if repo.returncode == 0:
        require(
            root.is_relative_to(Path(os.fsdecode(repo.stdout).strip()).resolve()),
            "git_boundary_unknown",
        )
        ignored = subprocess.run(
            ["git", "-C", str(root), "check-ignore", "--quiet", "."],
            capture_output=True,
            timeout=10,
            check=False,
        )
        tracked = subprocess.run(
            ["git", "-C", str(root), "ls-files", "--", "."],
            capture_output=True,
            timeout=10,
            check=False,
        )
        require(
            ignored.returncode == 0 and tracked.returncode == 0 and not tracked.stdout,
            "recovery_package_must_not_be_versioned",
        )
    else:
        require(
            not any((parent / ".git").exists() for parent in (root, *root.parents)),
            "git_boundary_unknown",
        )
    manifest = read_json_at(descriptor, "manifest.json")
    result = plan_operations(descriptor, manifest, now=now, signals=signals)
    referenced = {"manifest.json"}
    if manifest["schema_version"] == 2:
        referenced.update(str(Path(v["path"])) for v in manifest["history"])
    for row in manifest["operations"]:
        references = [row[field] for field in ("payload", "response", "resolution") if row.get(field) is not None]
        references.extend(row["assets"])
        referenced.update(str(Path(reference["path"])) for reference in references)
    check_package_entries(descriptor, referenced)
    return result


def check_package_entries(directory, referenced, prefix=""):
    try:
        names = os.listdir(directory)
    except OSError:
        raise ValueError("package_walk_failed") from None
    for name in names:
        relative = prefix + name
        info = os.stat(name, dir_fd=directory, follow_symlinks=False)
        require(not stat.S_ISLNK(info.st_mode), "symlink_forbidden")
        if stat.S_ISDIR(info.st_mode):
            flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
            child = open_at(directory, name, flags)
            try:
                opened = require_private_directory(child)
                require(os.path.samestat(info, opened), "file_identity_changed")
                check_package_entries(child, referenced, relative + "/")
                require_same_entry(directory, name, opened)
            finally:
                os.close(child)
        else:
            require(relative in referenced, "unreferenced_file_forbidden")
            with private_stream(directory, name) as (_, opened):
                require(os.path.samestat(info, opened), "file_identity_changed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--now", help="Observed UTC time; defaults to current UTC")
    parser.add_argument(
        "--signal", action="append", default=[], help="New observed resume event ID"
    )
    args = parser.parse_args()
    try:
        result = validate_package(args.directory, now=args.now, signals=args.signal)
    except (
        ValueError,
        TypeError,
        KeyError,
        OSError,
        subprocess.SubprocessError,
        RecursionError,
        OverflowError,
    ) as exc:
        known = (
            str(exc)
            if type(exc) is ValueError and re.fullmatch(r"[a-z_]+", str(exc))
            else "package_invalid"
        )
        print(json.dumps({"state": "blocked", "error_code": known}))
        return 1
    print(json.dumps(result))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
