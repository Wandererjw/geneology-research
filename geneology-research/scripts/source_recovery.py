"""Recognize source write intents across private journal resumes; never replay them."""

from urllib.parse import urlsplit

from recovery_plan import (
    read_resolution_reference,
    require,
    resolution_outcome,
    resolution_supports_state,
)


def source_intent(root, row):
    request = read_resolution_reference(root, row.get("payload"), ())
    payload = request.get("payload", request) if isinstance(request, dict) else None
    data = payload.get("data") if isinstance(payload, dict) else None
    if not isinstance(data, dict):
        return None, set()
    structured = data.get("structured_data")
    structured = structured if isinstance(structured, dict) else {}
    identities, namespaces = set(), set()
    for value in (data.get("locator"), structured.get("url")):
        if not isinstance(value, str) or not value.strip():
            continue
        value = value.strip()
        identities.add(("locator", "", value))
        try:
            parsed = urlsplit(value)
            if parsed.scheme in {"http", "https"} and parsed.hostname:
                namespaces.add(parsed.hostname.lower())
        except ValueError:
            pass
    site = structured.get("site_name")
    if isinstance(site, str) and site.strip():
        namespaces.add(site.strip())
    external = structured.get("external_id")
    if isinstance(external, str) and external.strip():
        identities.update(
            ("external_id", namespace, external.strip()) for namespace in namespaces
        )
    return data.get("source_id"), identities


def source_writes(root, operations):
    result = []
    for row in operations.values():
        if row["operation"] != "source_record" or row["kind"] != "write":
            continue
        source_id, identities = source_intent(root, row)
        outcome = resolution_outcome(root, row, row["scope"])
        if not resolution_supports_state(row, outcome):
            outcome = None
        if outcome == "not_written":
            status, action = "not_written", "read_fresh_context_for_new_intent"
        elif outcome == "completed" or (
            row.get("resolution") is None
            and row["state"] in {"completed", "partial"}
            and row["verification"]["object"] == "verified"
        ):
            status, action = "written", "read_existing_source_then_record_clarification"
        elif row.get("not_dispatched"):
            status, action = "not_dispatched", "inspect_supported_current_operation"
        else:
            status, action = "unknown", "lookup_receipt_or_reconcile_original_command"
        result.append(
            {
                "operation_id": row["id"],
                "scope": row["scope"],
                "identities": [
                    {"kind": kind, "namespace": namespace, "value": value}
                    for kind, namespace, value in sorted(identities)
                ],
                "intent": "clarification" if source_id else "create",
                "source_id": source_id,
                "result_reference": row["result_reference"],
                "status": status,
                "next_action": action,
                "identity_available": bool(identities),
            }
        )
    return result


def identity_tokens(summary):
    return {
        tuple(identity[key] for key in ("kind", "namespace", "value"))
        for identity in summary["identities"]
    }


def guard_source_creates(root, operations, previous):
    """Reject only new/changed create intents; old journals and other work remain usable."""
    summaries = source_writes(root, operations)
    # Keep a just-removed confirmed row visible during this save too.
    prior = source_writes(root, previous)
    all_rows = {row["operation_id"]: row for row in (*prior, *summaries)}
    for candidate in summaries:
        identifier = candidate["operation_id"]
        old = previous.get(identifier)
        same_command = old is not None and all(
            old[key] == operations[identifier][key]
            for key in ("operation", "kind", "scope", "idempotency_key", "payload")
        )
        if candidate["intent"] != "create" or same_command:
            continue
        for other_id, other in all_rows.items():
            if (
                other_id == identifier
                or (
                    other["scope"]["workspace_id"] != candidate["scope"]["workspace_id"]
                )
                or other["status"] == "not_written"
            ):
                continue
            known = candidate["identity_available"] and other["identity_available"]
            matches = bool(identity_tokens(candidate) & identity_tokens(other))
            require(
                known or other["status"] != "unknown",
                "source_write_identity_unavailable",
            )
            if not matches:
                continue
            require(other["status"] != "unknown", "source_write_outcome_unresolved")
            require(
                other["status"] != "written", "source_already_recorded_use_existing"
            )
            require(
                other["status"] != "not_dispatched",
                "source_create_intent_already_exists",
            )
