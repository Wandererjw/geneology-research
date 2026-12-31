"""Check public MCP metadata and task-specific access, without network or writes."""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

MAX_INPUT = 256 * 1024
NAME = re.compile(r"[a-z][a-z0-9_]{0,79}\Z")
DIGEST = re.compile(r"[0-9a-f]{64}\Z")
BASE_FIELDS = {
    "schema_version",
    "server_catalog",
    "client_tools",
    "client_inventory_complete",
    "effective_operations",
    "required_tools",
}
PROFILE_FIELDS = {"workspace_documents", "workspace_research", "allow_created_objects"}
PROFILE_REQUIREMENTS = {
    **{
        name: ("workspace_documents",)
        for name in (
            "file_registry_search",
            "file_registry_download",
            "file_registry_visibility",
            "audio_input_pin_context",
            "audio_input_pin_record",
            "material_catalog",
            "material_classification_context",
            "material_classification_record",
            "material_details_context",
            "material_details_record",
            "research_archive_inventory",
            "research_archive_member_context",
            "research_archive_member_image",
            "material_batch_context",
            "video_context",
            "video_record",
            "video_receipt",
            "audio_transcript_context",
            "audio_transcript_record",
            "video_audio_context",
            "video_audio_record",
        )
    },
    **{
        name: ("workspace_documents", "workspace_research")
        for name in ("note_context", "note_record", "note_receipt", "note_undo")
    },
    "person_create": ("allow_created_objects",),
    "project_document_promote": ("workspace_research",),
    "gedcom_import": ("workspace_documents", "workspace_research"),
    "gedcom_increment_preview": ("workspace_documents", "workspace_research"),
}
SOURCE_CONTEXT_TOOLS = {
    "source_context_links",
    "source_context_candidates",
    "source_context_link_record",
}
# A plan check and a follow-up question write to the same journal as the
# standalone operations. The wrapper's own descriptor alone is insufficient.
RESEARCH_WRITERS = {
    "research_investigation_record": (),
    "research_question_participation_record": (),
    "research_hypothesis_record": (),
    "research_action_record": (),
    "research_archive_answer_record": (),
    "research_action_attempt_record": ("attempt_record",),
    "research_evidence_assessment_record": (),
    "research_followup_question_record": ("question_record",),
}
CREATION_ACTION_TOOLS = {
    "source_record", "question_record", "attempt_record", *RESEARCH_WRITERS
}
ACTION_OPERATIONS = {
    **{
        name: dict.fromkeys(
            ("create",) if name in {"research_followup_question_record", "research_archive_answer_record"} else ("existing", "create"),
            RESEARCH_WRITERS.get(name, ()),
        )
        for name in CREATION_ACTION_TOOLS
    },
    **{name: {"visible": (), "workspace_targets": ()} for name in SOURCE_CONTEXT_TOOLS},
    "material_details_context": {
        "source": ("file_registry_search",),
        "receipt": ("file_registry_search",),
    },
    "material_details_record": {
        "existing": ("material_details_context", "file_registry_search"),
        "semantic": ("material_details_context", "file_registry_search", "material_classification_record"),
    },
    "material_classification_context": {
        "inbox": ("file_registry_search",),
        "source": ("file_registry_search",),
        "receipt": ("file_registry_search",),
    },
    "material_classification_record": {
        "existing": ("material_classification_context", "file_registry_search"),
    },
    "list_documents": {
        "title": (),
        "current_text": (),
        "archive": ("source_context",),
        "all": ("source_context",),
        "linked_title": ("research_context",),
        "linked_current_text": ("research_context",),
        "linked_archive": ("research_context", "source_context"),
        "linked_all": ("research_context", "source_context"),
    },
    "research_material_search": {
        "documents": ("context",),
        "workspace_files": ("file_registry_download",),
        "all": ("context", "file_registry_download"),
    },
    "place_question_record": {
        "existing": (),
        "question_create": ("question_record",),
        "attempt_create": ("attempt_record",),
        "question_and_attempt_create": ("question_record", "attempt_record"),
    },
    "place_material_link_record": {"existing": (), "memory": ("memory_record",)},
    "research_report_record": {"standalone": (), "composition": ("research_report_context",)},
    "audio_transcript_record": {
        "timings_apply": ("audio_transcript_context",),
        "segment_edit": (),
        "speaker_bind": ("person_context",),
        "import_candidate_file": ("file_registry_download",),
        "import_candidate_revision": (),
        "undo_import": (),
        **dict.fromkeys(
            ("verify_files", "link_review", "undo_link_review"),
            ("audio_transcript_context", "file_registry_download"),
        ),
    },
}
STDIO_LOCAL_TOOLS = {"document_original", "begin_document_intake", "upload_verified_document"}
REPORT_TOOLS = {
    "research_report_list",
    "research_report_context",
    "research_report_content",
    "research_report_receipt",
    "research_report_record",
}
# Other report subject references are authorized by the report operation itself.
REPORT_DEPENDENCY_TOOLS = {
    **dict.fromkeys(
        (
            "document",
            "question",
            "research_attempt",
            "person",
            "evidence_source",
            "evidence_fragment",
            "place",
            "event",
            "memory",
        ),
        (),
    ),
    "quick_note": ("note_context",),
    "person_pair_hypothesis": ("research_context",),
    "research_report": ("research_report_context",),
}


def names(value):
    if (
        not isinstance(value, list)
        or len(value) > 1024
        or any(not isinstance(item, str) or not NAME.fullmatch(item) for item in value)
        or len(set(value)) != len(value)
    ):
        raise ValueError("invalid_names")
    return set(value)


def check_readiness(data):
    """Input is a minimal public projection, never a raw connection_status response."""
    version = data.get("schema_version") if isinstance(data, dict) else None
    if type(version) is not int or version not in {1, 2}:
        raise ValueError("invalid_version")
    additional = {"connection_profile", "required_actions"} if version == 2 else set()
    if version == 2:
        additional.update({"report_dependencies", "catalog_routes"} & data.keys())
    if set(data) != BASE_FIELDS | additional:
        raise ValueError("invalid_projection")
    if type(data["client_inventory_complete"]) is not bool:
        raise ValueError("invalid_completeness")
    client = names(data["client_tools"])
    required = names(data["required_tools"])
    effective = names(data["effective_operations"])
    if not required:
        raise ValueError("empty_requirements")
    report_requested = bool(required & REPORT_TOOLS)
    dependencies = data.get("report_dependencies")
    report_dependencies_unknown = report_requested
    if dependencies is not None:
        if (
            not report_requested
            or not isinstance(dependencies, dict)
            or set(dependencies) != {"subject_types", "complete"}
            or type(dependencies["complete"]) is not bool
        ):
            raise ValueError("invalid_report_dependencies")
        subject_types = names(dependencies["subject_types"])
        if not subject_types <= REPORT_DEPENDENCY_TOOLS.keys():
            raise ValueError("invalid_report_dependencies")
        required.update(
            tool for kind in subject_types for tool in REPORT_DEPENDENCY_TOOLS[kind]
        )
        report_dependencies_unknown = not dependencies["complete"]
    catalog = data["server_catalog"]
    catalog_fields = {"sha256", "tool_scopes"} | ({"transport"} if version == 2 else set())
    if not isinstance(catalog, dict) or set(catalog) != catalog_fields:
        raise ValueError("invalid_catalog")
    if version == 2 and catalog["transport"] not in ("http", "stdio"):
        raise ValueError("invalid_transport")
    if not isinstance(catalog["sha256"], str) or not DIGEST.fullmatch(catalog["sha256"]):
        raise ValueError("invalid_catalog")
    scopes = catalog["tool_scopes"]
    if scopes is None:
        return {
            "schema_version": version,
            "state": "unknown",
            "reasons": ["server_metadata_incomplete"],
            "next_actions": ["inspect_server_metadata"],
        }
    if not isinstance(scopes, dict) or not scopes or len(scopes) > 1024:
        raise ValueError("invalid_catalog")
    server = names(list(scopes))
    scope_sets = {name: names(value) for name, value in scopes.items()}
    # Optional projection from live operation_catalog detail in the SAME connection.
    # Preserve direct inventory comparison (also used for release acceptance).
    routed = data.get("catalog_routes", {})
    if not isinstance(routed, dict) or not set(routed) <= required:
        raise ValueError("invalid_catalog_routes")
    reachable = set()
    for target, detail in routed.items():
        if (
            target in {"operation_catalog", "read_operation", "write_operation"}
            or not isinstance(detail, dict)
            or set(detail) != {"route", "scopes"}
            or detail["route"] not in ("read_operation", "write_operation")
        ):
            raise ValueError("invalid_catalog_routes")
        target_scopes = names(detail["scopes"])
        if not target_scopes or (target in scope_sets and scope_sets[target] != target_scopes):
            raise ValueError("invalid_catalog_routes")
        if {"operation_catalog", detail["route"]} <= client & server:
            reachable.add(target)
            scope_sets[target] = target_scopes
    available = server | reachable
    missing_server = required - available
    unknown_transport = missing_server & client & STDIO_LOCAL_TOOLS if version == 1 else set()
    missing_server -= unknown_transport
    missing_client = (required & available) - (client | reachable)
    missing_operations = set().union(*(scope_sets[name] for name in required & available))
    profile = data.get("connection_profile")
    requested_actions = data.get("required_actions", {})
    if profile is not None and (
        not isinstance(profile, dict)
        or set(profile) != PROFILE_FIELDS
        or any(type(value) is not bool for value in profile.values())
    ):
        raise ValueError("invalid_profile")
    if not isinstance(requested_actions, dict) or any(
        tool not in required
        or tool not in ACTION_OPERATIONS
        or not isinstance(action, str)
        or action not in ACTION_OPERATIONS[tool]
        for tool, action in requested_actions.items()
    ):
        raise ValueError("invalid_action")
    profile_requirements = set()
    actions_unknown = (required & ACTION_OPERATIONS.keys()) - requested_actions.keys()
    for tool in required & available:
        profile_requirements.update(PROFILE_REQUIREMENTS.get(tool, ()))
        if tool in requested_actions:
            action = requested_actions[tool]
            missing_operations.update(ACTION_OPERATIONS[tool][action])
            if (tool == "place_question_record" and action != "existing") or (
                tool in CREATION_ACTION_TOOLS and action == "create"
            ):
                profile_requirements.add("allow_created_objects")
            if (tool == "research_material_search" and action != "documents") or (
                tool in SOURCE_CONTEXT_TOOLS and action == "workspace_targets"
            ):
                profile_requirements.add("workspace_documents")
    missing_operations -= effective
    missing_profile = sorted(
        field for field in profile_requirements if profile is not None and not profile[field]
    )
    unknown_profile = profile is None and bool(profile_requirements)
    complete = data["client_inventory_complete"]
    reasons, actions = [], []
    can_inspect_routes = (
        version == 2 and "catalog_routes" not in data and "operation_catalog" in client & server
        and bool(client & server & {"read_operation", "write_operation"})
    )
    unchecked = bool(missing_server and can_inspect_routes and catalog.get("transport") == "stdio")
    if unchecked:
        reasons.append("stable_catalog_unverified")
        actions.append("inspect_current_operation_catalog")
    elif missing_server:
        reasons.append("server_capability_missing")
        actions.append("use_supported_alternative_or_report_gap")
    if missing_client:
        reasons.append("client_catalog_gap" if complete else "client_inventory_unverified")
        if can_inspect_routes:
            if "inspect_current_operation_catalog" not in actions:
                actions.append("inspect_current_operation_catalog")
        else:
            actions.append("refresh_metadata_then_new_chat" if complete else "complete_tool_discovery")
    if missing_operations:
        reasons.append("missing_consent")
        # A catalog gap must be resolved before asking for a new scope request.
        actions.append(
            "recheck_access_after_discovery"
            if missing_client
            else "request_missing_and_still_needed_scopes_with_owner_consent"
        )
    if unknown_transport:
        reasons.append("transport_catalog_unverified")
        actions.append("inspect_transport_catalog")
    if actions_unknown:
        reasons.append("required_action_unverified")
        actions.append("identify_requested_action")
    if unknown_profile:
        reasons.append("connection_profile_unverified")
        actions.append("inspect_connection_profile")
    if missing_profile:
        reasons.append("connection_profile_insufficient")
        actions.append("use_permitted_profile_or_report_blocker")
    if report_dependencies_unknown:
        reasons.append("report_dependencies_unverified")
        actions.append("inspect_authorized_report_dependencies")
    blocked = bool(
        (missing_server and not unchecked) or missing_operations or missing_profile or (complete and missing_client)
    )
    uncertain = (
        unchecked
        or missing_client
        or unknown_transport
        or actions_unknown
        or unknown_profile
        or report_dependencies_unknown
    )
    return {
        "schema_version": version,
        "state": "blocked" if blocked else "unknown" if uncertain else "ready",
        "catalog_sha256": catalog["sha256"],
        "client_catalog_matches": client == server if complete else None,
        "missing_required_server_tools": sorted(missing_server),
        "missing_required_client_tools": sorted(missing_client),
        "missing_operations": sorted(missing_operations),
        "missing_profile_requirements": missing_profile,
        "reasons": reasons,
        "next_actions": actions,
    }


def read_projection(path):
    if path == "-":
        raw = sys.stdin.buffer.read(MAX_INPUT + 1)
    else:
        with Path(path).open("rb") as stream:
            raw = stream.read(MAX_INPUT + 1)
    if len(raw) > MAX_INPUT:
        raise ValueError("oversized_input")
    return json.loads(raw, object_pairs_hook=unique_object)


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate_json_key")
        result[key] = value
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", default="-", help="Minimal JSON projection, or stdin")
    args = parser.parse_args()
    try:
        result = check_readiness(read_projection(args.input))
    except (ValueError, TypeError, OSError, RecursionError):
        # Never echo paths, raw JSON, arbitrary exception messages or credentials.
        result = {"schema_version": 1, "state": "unknown", "reasons": ["invalid_input"]}
    print(json.dumps(result, sort_keys=True))
    return 0 if result["state"] == "ready" else 1 if result["state"] == "blocked" else 2


if __name__ == "__main__":
    raise SystemExit(main())
