"""Synthetic cases for an optional client policy, not a matching API."""

import copy
import importlib.util
import unittest
from pathlib import Path

SPEC = importlib.util.spec_from_file_location(
    "audio_pair_plan",
    Path(__file__).parents[1] / "scripts" / "plan_audio_transcript_pairs.py",
)
plan = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(plan)


def source(identifier, folder, name, mime="audio/wav"):
    return {
        "source_file_id": identifier,
        "name": name,
        "folder_ref": folder,
        "mime_type": mime,
        "material_kind": "audio" if mime.startswith("audio/") else "document",
        "availability": "available",
        "identity_state": "ready",
        "index_state": "active",
        "provider_version": "1",
        "expected_source": "a" * 64,
    }


def target(row):
    return {
        "id": row["source_file_id"],
        "name": row["name"],
        "folder_ref": row["folder_ref"],
        "transcript_state": "no_active",
        "expected_revision": 0,
        "expected_revision_id": None,
    }


def pages(rows, field, size=2, physical=False):
    out = []
    for start in range(0, len(rows), size):
        cursor = None if start == 0 else f"cursor-{start}"
        complete = start + size >= len(rows)
        response = {
            field: rows[start : start + size],
            "total": len(rows),
            "complete": complete,
            "next_cursor": None if complete else f"cursor-{start + size}",
        }
        if physical:
            response.update(
                status="ready",
                coverage="authorized_committed_index",
                selection_snapshot="snapshot" if complete else None,
            )
        request = {"query": "", "page_size": size}
        if cursor:
            request["cursor"] = cursor
        out.append({"request": request, "response": response})
    return out


def data(audios, folders):
    return {
        "schema_version": 1,
        "matching_rule": plan.POLICY,
        "audio_pages": pages([target(a) for a in audios], "items"),
        "folder_reads": [folder_read(rows) for rows in folders],
    }


def folder_read(rows):
    result = {
        "folder_ref": rows[0]["folder_ref"],
        "pages": pages(rows, "source_files", physical=True),
    }
    for page in result["pages"]:
        page["request"].update(view="source_files", folder_of=rows[0]["source_file_id"])
    return result


class AudioPairPlanTests(unittest.TestCase):
    def test_independent_folders_and_cross_folder_exclusion(self):
        a, b, c = [source(f"audio-{f}", f, "Разговор.01.wav") for f in "ABC"]
        at = source(
            "docx-A",
            "A",
            "Разговор.01.docx",
            next(m for m in plan.TEXT_MIMES if "wordprocessing" in m),
        )
        bt = source("txt-B", "B", "Разговор.01.txt", "text/plain")
        dt = source("txt-D", "D", "Разговор.01.txt", "text/plain")
        result = plan.build_plan(data([a, b, c], [[a, at], [b, bt], [c], [dt]]))
        self.assertEqual(
            [(p["audio_id"], p["source_file_id"]) for p in result["pairs"]],
            [("audio-A", "docx-A"), ("audio-B", "txt-B")],
        )
        self.assertEqual(result["skipped"][0]["reason"], "no_exact_text")
        self.assertEqual(result["write_operations_sent"], 0)

    def test_case_spaces_and_unicode_are_literal(self):
        for audio_name, text_name in [
            ("Беседа.wav", "беседа.txt"),
            ("Беседа  01.wav", "Беседа 01.txt"),
            ("Café.wav", "Cafe\u0301.txt"),
        ]:
            with self.subTest(audio_name=audio_name):
                a, t = (
                    source("a", "A", audio_name),
                    source("t", "A", text_name, "text/plain"),
                )
                self.assertFalse(plan.build_plan(data([a], [[a, t]]))["pairs"])

    def test_both_directions_of_ambiguity(self):
        a, t = source("a", "A", "Talk.wav"), source("t", "A", "Talk.txt", "text/plain")
        for other, reason in [
            (source("a2", "A", "Talk.m4a", "audio/mp4"), "ambiguous_audio"),
            (source("t2", "A", "Talk.docx", min(plan.TEXT_MIMES)), "ambiguous_text"),
        ]:
            result = plan.build_plan(data([a], [[a, t, other]]))
            self.assertEqual(result["skipped"][0]["reason"], reason)

    def test_content_view_is_not_a_physical_folder_or_plan_version(self):
        audio = source("a", "A", "Talk.wav")
        document = source("t", "A", "Talk.txt", "text/plain")
        request = data([audio], [[audio, document]])
        context = {
            "audio_id": "a", "transcript_id": "transcript", "transcript_state": "no_active",
            "expected_revision": 3, "expected_revision_id": None,
            "resolved_inputs": [], "import_origin": [],
        }
        request["audio_pages"][0]["response"]["items"][0].update(context)
        self.assertEqual(plan.build_plan(request)["pairs"][0]["expected_revision"], 3)
        with self.assertRaises(plan.PlanError):
            plan.build_plan({**request, "schema_version": 2})
        request["folder_reads"][0]["pages"][0]["response"] = context
        self.assertFalse(plan.build_plan(request)["pairs"])

    def test_first_import_requires_explicit_no_active_guards(self):
        audio = source("a", "A", "Talk.wav")
        document = source("t", "A", "Talk.txt", "text/plain")
        for field, value in [
            ("transcript_state", "unverified"),
            ("transcript_state", "conflict"),
            ("transcript_state", "unavailable"),
            ("expected_revision_id", "active"),
            ("expected_revision_id", None),
            ("expected_revision", None),
            ("expected_revision", -1),
            ("expected_revision", False),
        ]:
            with self.subTest(field=field, value=value):
                request = data([audio], [[audio, document]])
                row = request["audio_pages"][0]["response"]["items"][0]
                if value is None:
                    del row[field]
                else:
                    row[field] = value
                result = plan.build_plan(request)
                self.assertFalse(result["pairs"])
                self.assertEqual(result["skipped"][0]["reason"], "active_or_unknown_transcript")
        request = data([audio], [[audio, document]])
        request["audio_pages"][0]["response"]["items"][0]["expected_revision"] = 4
        self.assertEqual(plan.build_plan(request)["pairs"][0]["expected_revision"], 4)

    def test_more_than_fifty_physical_sources_are_consumed(self):
        a, t = source("a", "A", "Talk.wav"), source("t", "A", "Talk.txt", "text/plain")
        rows = (
            [a] + [source(f"other-{i}", "A", f"Other-{i}.wav") for i in range(60)] + [t]
        )
        result = plan.build_plan(data([a], [rows]))
        self.assertEqual(result["pairs"][0]["source_file_id"], "t")

    def test_unknown_matching_source_blocks(self):
        a, t = source("a", "A", "Talk.wav"), source("t", "A", "Talk.txt", "text/plain")
        unknown = source("t2", "A", "Talk.docx", min(plan.TEXT_MIMES))
        unknown["identity_state"] = "unknown"
        self.assertEqual(
            plan.build_plan(data([a], [[a, t, unknown]]))["skipped"][0]["reason"],
            "matching_metadata_not_ready",
        )

    def test_independent_folder_survives_other_folder_failure(self):
        a, t = source("a", "A", "Talk.wav"), source("t", "A", "Talk.txt", "text/plain")
        b, bt = (
            source("b", "B", "Talk.wav"),
            source("bt", "B", "Talk.txt", "text/plain"),
        )
        d = data([a, b], [[a, t], [b, bt]])
        d["folder_reads"][1]["folder_ref"] = "B"
        d["folder_reads"][1]["pages"][-1]["response"]["status"] = "incomplete"
        result = plan.build_plan(d)
        self.assertEqual(len(result["pairs"]), 1)
        self.assertEqual(result["skipped"][0]["reason"], "folder_metadata_incomplete")

    def test_target_rename_does_not_select_another_audio_stem(self):
        a, t = source("a", "A", "Talk.wav"), source("t", "A", "Talk.txt", "text/plain")
        d = data([a], [[a, t, source("a2", "A", "Talk.m4a", "audio/mp4")]])
        d["folder_reads"][0]["pages"][0]["response"]["source_files"][0]["name"] = (
            "Renamed.wav"
        )
        result = plan.build_plan(d)
        self.assertFalse(result["pairs"])
        self.assertEqual(result["skipped"][0]["reason"], "target_metadata_changed")

    def test_filtered_folder_cannot_hide_extensionless_google_doc(self):
        a, t = source("a", "A", "Talk.wav"), source("t", "A", "Talk.txt", "text/plain")
        for filters in [{"query": "Talk."}, {"kind": "audio"}]:
            d = data([a], [[a, t]])
            for page in d["folder_reads"][0]["pages"]:
                page["request"].update(filters)
            result = plan.build_plan(d)
            self.assertFalse(result["pairs"])
            self.assertEqual(
                result["skipped"][0]["reason"], "folder_metadata_incomplete"
            )
        doc = source("g", "A", "Talk", "application/vnd.google-apps.document")
        result = plan.build_plan(data([a], [[a, t, doc]]))
        self.assertEqual(result["skipped"][0]["reason"], "ambiguous_text")

    def test_empty_folder_preserves_independent_plan(self):
        a, t = source("a", "A", "Talk.wav"), source("t", "A", "Talk.txt", "text/plain")
        b = source("b", "B", "Other.wav")
        d = data([a, b], [[a, t]])
        d["folder_reads"].append(
            {
                "folder_ref": "B",
                "pages": [
                    {
                        "request": {"view": "source_files", "folder_of": "b"},
                        "response": {
                            "source_files": [],
                            "total": 0,
                            "complete": True,
                            "next_cursor": None,
                            "selection_snapshot": "empty-snapshot",
                            "coverage": "authorized_committed_index",
                            "status": "ready",
                        },
                    }
                ],
            }
        )
        result = plan.build_plan(d)
        self.assertEqual(len(result["pairs"]), 1)
        self.assertEqual(result["skipped"][0]["reason"], "folder_metadata_empty")

    def test_no_default_policy_and_no_incomplete_page_chain(self):
        a, t = source("a", "A", "Talk.wav"), source("t", "A", "Talk.txt", "text/plain")
        original = data([a], [[a, t]])
        for mutation in ["policy", "complete", "cursor", "snapshot"]:
            d = copy.deepcopy(original)
            if mutation == "policy":
                d.pop("matching_rule")
            elif mutation == "complete":
                d["audio_pages"][-1]["response"]["complete"] = False
            elif mutation == "cursor":
                d["audio_pages"][0]["request"]["cursor"] = "wrong"
            else:
                d["folder_reads"][0]["pages"][-1]["response"]["selection_snapshot"] = (
                    None
                )
            with self.subTest(mutation=mutation):
                if mutation == "snapshot":
                    result = plan.build_plan(d)
                    self.assertFalse(result["pairs"])
                    self.assertEqual(result["skipped"][0]["reason"], "folder_metadata_incomplete")
                else:
                    with self.assertRaises(plan.PlanError):
                        plan.build_plan(d)


if __name__ == "__main__":
    unittest.main()
