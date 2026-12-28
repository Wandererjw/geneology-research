"""Plan an explicitly requested name/folder policy over complete MCP metadata reads.

No network, credentials, imports, or changes to the archive. This is one optional
client policy; it is deliberately not a rule of the service's file APIs.
"""

import argparse
import json
import sys

POLICY = "exact_stem_and_folder"
TEXT_MIMES = {
    "text/plain",
    "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    "application/vnd.google-apps.document",
}


class PlanError(ValueError):
    pass


def exact_stem(name):
    if not isinstance(name, str):
        raise PlanError("invalid_name")
    return name.rsplit(".", 1)[0] if "." in name else name


def complete_rows(pages, field, *, physical=False):
    if not isinstance(pages, list) or not pages:
        raise PlanError("pages_required")
    rows, seen, expected_cursor, filters, total = [], set(), None, None, None
    snapshot = None
    for index, page in enumerate(pages):
        request, response = page["request"], page["response"]
        if request.get("cursor") != expected_cursor:
            raise PlanError("cursor_chain_incomplete")
        current_filters = {k: v for k, v in request.items() if k != "cursor"}
        if physical and (
            current_filters.get("view") != "source_files"
            or not current_filters.get("folder_of")
            or current_filters.get("query", "") != ""
            or current_filters.get("kind", "all") != "all"
            or set(current_filters)
            - {"view", "folder_of", "query", "kind", "page_size"}
        ):
            raise PlanError("full_physical_folder_required")
        if filters is None:
            filters = current_filters
        elif filters != current_filters:
            raise PlanError("query_changed")
        if total is None:
            total = response.get("total")
        if type(total) is not int or response.get("total") != total:
            raise PlanError("total_changed")
        if physical and (
            response.get("coverage") != "authorized_committed_index"
            or response.get("status") != "ready"
        ):
            raise PlanError("metadata_incomplete")
        values = response.get(field)
        if not isinstance(values, list):
            raise PlanError("invalid_page")
        for row in values:
            identifier = row.get("source_file_id" if physical else "id")
            if not isinstance(identifier, str) or not identifier or identifier in seen:
                raise PlanError("duplicate_or_missing_source_id")
            seen.add(identifier)
            rows.append(row)
        expected_cursor = response.get("next_cursor")
        last = index == len(pages) - 1
        if last:
            if response.get("complete") is not True or expected_cursor is not None:
                raise PlanError("pages_incomplete")
            snapshot = response.get("selection_snapshot")
        elif response.get("complete") is not False or not expected_cursor:
            raise PlanError("invalid_page_chain")
    if len(rows) != total:
        raise PlanError("row_count_incomplete")
    if physical and (not isinstance(snapshot, str) or not snapshot):
        raise PlanError("selection_snapshot_required")
    return rows, snapshot


def _ready(row):
    return (
        row.get("availability") == "available"
        and row.get("identity_state") == "ready"
        and row.get("index_state") == "active"
        and bool(row.get("folder_ref"))
        and bool(row.get("provider_version"))
        and bool(row.get("expected_source"))
    )


def build_plan(data):
    if data.get("schema_version") != 1 or data.get("matching_rule") != POLICY:
        raise PlanError("explicit_matching_rule_required")
    targets, _ = complete_rows(data.get("audio_pages"), "items")
    folders, folder_errors = {}, {}
    target_folders = {t["id"]: t.get("folder_ref") for t in targets}
    for item in data.get("folder_reads", []):
        declared_ref = item.get("folder_ref")
        request = (
            item.get("pages", [{}])[0].get("request", {}) if item.get("pages") else {}
        )
        anchor_ref = target_folders.get(request.get("folder_of"))
        if declared_ref and anchor_ref and declared_ref != anchor_ref:
            raise PlanError("folder_reference_mismatch")
        declared_ref = declared_ref or anchor_ref
        try:
            rows, snapshot = complete_rows(item["pages"], "source_files", physical=True)
        except PlanError:
            ref = declared_ref
            if not isinstance(ref, str) or not ref:
                raise
            folder_errors[ref] = "folder_metadata_incomplete"
            continue
        if not rows:
            if not declared_ref:
                raise PlanError("physical_folder_unknown")
            folder_errors[declared_ref] = "folder_metadata_empty"
            continue
        refs = {r.get("folder_ref") for r in rows}
        if len(refs) != 1 or None in refs or "" in refs:
            raise PlanError("physical_folder_unknown")
        ref = next(iter(refs))
        if declared_ref and ref != declared_ref:
            raise PlanError("folder_reference_mismatch")
        if request.get("folder_of") not in {r.get("source_file_id") for r in rows}:
            if declared_ref:
                folder_errors[declared_ref] = "folder_anchor_missing"
                continue
            raise PlanError("folder_anchor_missing")
        if ref in folders:
            raise PlanError("duplicate_folder_read")
        folders[ref] = (rows, snapshot)
    pairs, skipped = [], []
    for target in targets:
        aid, name = target["id"], target["name"]

        def skip(reason, audio_id=aid, audio_name=name):
            skipped.append({"audio_id": audio_id, "name": audio_name, "reason": reason})

        revision = target.get("expected_revision")
        if (
            target.get("transcript_state") != "no_active"
            or "expected_revision_id" not in target
            or target["expected_revision_id"] is not None
            or type(revision) is not int
            or revision < 0
        ):
            skip("active_or_unknown_transcript")
            continue
        folder = folders.get(target.get("folder_ref"))
        if folder is None:
            skip(folder_errors.get(target.get("folder_ref"), "folder_metadata_missing"))
            continue
        rows, snapshot = folder
        own = [r for r in rows if r["source_file_id"] == aid]
        if len(own) != 1 or not _ready(own[0]):
            skip("audio_metadata_not_ready")
            continue
        if (
            own[0]["name"] != name
            or own[0]["folder_ref"] != target.get("folder_ref")
            or (
                target.get("expected_source") is not None
                and target["expected_source"] != own[0]["expected_source"]
            )
        ):
            skip("target_metadata_changed")
            continue
        stem = exact_stem(name)
        if not stem:
            skip("empty_stem")
            continue
        matching = [r for r in rows if exact_stem(r["name"]) == stem]
        audios = [
            r
            for r in matching
            if r.get("material_kind") == "audio"
            or str(r.get("mime_type", "")).startswith("audio/")
        ]
        texts = [r for r in matching if r.get("mime_type") in TEXT_MIMES]
        uncertain = [
            r
            for r in matching
            if r in audios
            or r in texts
            or r.get("mime_type") in {None, "", "application/octet-stream"}
        ]
        if any(
            r.get("mime_type") in {None, "", "application/octet-stream"}
            for r in uncertain
        ):
            skip("matching_format_unknown")
        elif any(not _ready(r) for r in uncertain):
            skip("matching_metadata_not_ready")
        elif len(audios) != 1:
            skip("ambiguous_audio")
        elif len(texts) > 1:
            skip("ambiguous_text")
        elif not texts:
            skip("no_exact_text")
        else:
            text = texts[0]
            pairs.append(
                {
                    "audio_id": aid,
                    "audio_name": name,
                    "source_file_id": text["source_file_id"],
                    "source_name": text["name"],
                    "folder_ref": own[0]["folder_ref"],
                    "expected_selection_snapshot": snapshot,
                    "audio_source": own[0]["expected_source"],
                    "text_source": text["expected_source"],
                    "expected_revision": target["expected_revision"],
                    "expected_revision_id": target.get("expected_revision_id"),
                }
            )
    return {
        "schema_version": 1,
        "matching_rule": POLICY,
        "coverage": "authorized_committed_index",
        "total_targets": len(targets),
        "pairs": pairs,
        "skipped": skipped,
        "write_operations_sent": 0,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--input", required=True, help="Metadata JSON file, or - for stdin"
    )
    args = parser.parse_args()
    try:
        if args.input == "-":
            data = json.load(sys.stdin)
        else:
            with open(args.input, encoding="utf-8") as handle:
                data = json.load(handle)
        result = build_plan(data)
    except (PlanError, KeyError, TypeError, ValueError, OSError):
        print(
            json.dumps(
                {"status": "blocked", "error": "invalid_or_incomplete_metadata_plan"}
            )
        )
        return 1
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
