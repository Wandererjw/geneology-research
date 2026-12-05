"""Evaluate a minimal research decision projection; never authorize tools or write data."""

from __future__ import annotations

import argparse
import json
import sys

FIELDS = {
    "schema_version",
    "intent",
    "session_mode",
    "same_archive",
    "requested_mode",
    "text_state",
    "ocr_authorized",
    "processing_ready",
    "package_approved",
}


def evaluate(value):
    optional = {
        "recognition_method", "service_ai_authorized", "standalone_ocr_approved",
        "requested_write_scope",
    }
    if (
        not isinstance(value, dict)
        or not FIELDS <= set(value)
        or set(value) - FIELDS - optional
    ):
        raise ValueError("invalid_projection")
    if type(value["schema_version"]) is not int or value["schema_version"] != 1:
        raise ValueError("invalid_projection")
    choices = {
        "intent": {"read", "edit", "research"},
        "session_mode": {"unknown", "ask", "auto"},
        "requested_mode": {"none", "read_only", "ask", "auto"},
        "text_state": {"not_needed", "current", "missing", "stale"},
    }
    if any(value[key] not in allowed for key, allowed in choices.items()):
        raise ValueError("invalid_projection")
    for key in (
        "same_archive",
        "ocr_authorized",
        "processing_ready",
        "package_approved",
    ):
        if type(value[key]) is not bool:
            raise ValueError("invalid_projection")
    requested_scope = value.get("requested_write_scope", "standard")
    if requested_scope not in {"standard", "selected_results"} or (
        requested_scope == "selected_results" and value["intent"] != "research"
    ):
        raise ValueError("invalid_projection")
    selected_results = requested_scope == "selected_results"
    method = value.get("recognition_method", "agent_transcription")
    external_authorized = value.get("service_ai_authorized", False)
    standalone_ocr = value.get("standalone_ocr_approved", False)
    if (
        method not in {"agent_transcription", "service_ai"}
        or type(external_authorized) is not bool
        or type(standalone_ocr) is not bool
    ):
        raise ValueError("invalid_projection")
    session = value["session_mode"] if value["same_archive"] else "unknown"
    requested = value["requested_mode"]
    if requested in {"ask", "auto"}:
        session = requested
    readonly = value["intent"] == "read" or requested == "read_only"
    needs_choice = (
        not readonly and value["intent"] == "research" and not selected_results
        and session == "unknown"
    )
    scope = "none"
    if not readonly and not needs_choice:
        if value["intent"] == "edit":
            scope = "requested_edit_only"
        elif selected_results:
            if session != "ask" or value["package_approved"]:
                scope = "selected_research_results"
        elif session == "auto" or (session == "ask" and value["package_approved"]):
            scope = "research_package"
    text_missing = value["text_state"] in {"missing", "stale"}
    ocr = "none"
    ocr_scope = "none"
    research_text = value["intent"] == "research" and not needs_choice and not selected_results
    if not readonly and text_missing and (standalone_ocr or research_text):
        if standalone_ocr:
            ocr_scope = "requested_document_text_only"
        elif value["ocr_authorized"]:
            ocr_scope = scope
        if ocr_scope == "none":
            ocr = "ask_recognize_and_save"
        elif method == "service_ai" and not external_authorized:
            ocr = "ask_external_service_processing"
        elif not value["processing_ready"]:
            ocr = "report_processing_blocker"
        else:
            ocr = "run_and_verify_text_before_findings"
    return {
        "schema_version": 1,
        "session_mode": session,
        "effective_mode": "read_only" if readonly else session,
        "needs_mode_choice": needs_choice,
        "write_scope": scope,
        "ocr_write_scope": ocr_scope,
        "ocr_action": ocr,
        "recognition_method": method,
        "uses_package_approval": (
            scope in {"research_package", "selected_research_results"} and session == "ask"
        ),
        "grants_access": False,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.parse_args()
    try:
        raw = sys.stdin.buffer.read(8193)
        if len(raw) > 8192:
            raise ValueError("oversized_projection")
        result = evaluate(json.loads(raw))
    except (ValueError, TypeError, KeyError, RecursionError):
        result = {
            "schema_version": 1,
            "error": "invalid_projection",
            "grants_access": False,
        }
    print(json.dumps(result, sort_keys=True))
    return 2 if "error" in result else 0


if __name__ == "__main__":
    raise SystemExit(main())
