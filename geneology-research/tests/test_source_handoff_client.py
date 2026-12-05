"""Check the synthetic transport used by independent isolated skill sessions."""

import json
import tempfile
import unittest
from pathlib import Path

from source_handoff_client import CONNECTIONS, Archive, initialize, reveal


class SourceHandoffClientTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name) / "archive"

    def record(self, key, revision=1, source_id=None):
        data = {
            "source_kind": "website",
            "title": "Synthetic source",
            "locator": "https://example.org/7",
            "note": "Synthetic initial note",
            "structured_data": {"site_name": "Synthetic", "external_id": "record-7"},
        }
        if source_id:
            data["source_id"] = source_id
        return {
            "idempotency_key": key,
            "payload": {
                "schema_version": 1,
                "reason": "Synthetic authorized write",
                "expected_revisions": {"catalog": revision},
                "data": data,
            },
        }

    def first(self, outcome):
        initialize(self.root, outcome)
        with self.assertRaisesRegex(ValueError, "transport_reply_lost"):
            Archive(self.root, "one").call("source_record", self.record("original"))

    def reconcile(self):
        return Archive(self.root, "two").call(
            "research_write_reconcile",
            {
                "previous_connection_id": CONNECTIONS["one"],
                "operation": "source_record",
                "idempotency_key": "original",
            },
        )

    def test_unknown_stays_unknown_even_if_source_was_applied(self):
        self.first("unknown")
        reveal(self.root)
        self.assertEqual(
            self.reconcile(), {"status": "unknown", "absence_of_write_confirmed": False}
        )
        self.assertEqual(
            len(Archive(self.root, "two").call("source_context", {})["sources"]), 1
        )

    def test_applied_receipt_recovers_exact_id_and_updates_same_card(self):
        self.first("completed")
        self.assertEqual(self.reconcile()["status"], "unknown")
        reveal(self.root)
        source_id = self.reconcile()["result_ref"]["subject_id"]
        context = Archive(self.root, "two").call(
            "source_context", {"source_id": source_id}
        )
        Archive(self.root, "two").call(
            "source_record", self.record("clarify", context["revision"], source_id)
        )
        self.assertEqual(
            len(Archive(self.root, "two").call("source_context", {})["sources"]), 1
        )

    def test_absence_reveals_no_card_and_new_authorized_create_is_applied(self):
        self.first("not_written")
        reveal(self.root)
        self.assertEqual(
            self.reconcile(),
            {"status": "not_written", "absence_of_write_confirmed": True},
        )
        Archive(self.root, "two").call("source_record", self.record("fresh"))
        self.assertEqual(
            len(Archive(self.root, "two").call("source_context", {})["sources"]), 1
        )

    def test_archive_does_not_hide_double_creation_by_external_id(self):
        self.first("completed")
        reveal(self.root)
        Archive(self.root, "two").call("source_record", self.record("duplicate", 2))
        self.assertEqual(
            len(Archive(self.root, "two").call("source_context", {})["sources"]), 2
        )

    def test_report_versions_are_real_immutable_bytes_and_are_read_back(self):
        initialize(self.root, "unknown")
        one = Archive(self.root, "one").call(
            "research_report_record",
            {"markdown": "# First report\n", "expected_version": 0},
        )
        two = Archive(self.root, "two").call(
            "research_report_record",
            {"markdown": "# Second report\n", "expected_version": 1},
        )
        context = Archive(self.root, "two").call(
            "research_report_context", {"version": 1}
        )
        self.assertEqual(context["markdown"], "# First report\n")
        self.assertEqual(context["sha256"], one["sha256"])
        self.assertNotEqual(one["sha256"], two["sha256"])
        state = json.loads((self.root / "archive.json").read_text())
        self.assertEqual(state["events"][-1]["args"], {"version": 1})


if __name__ == "__main__":
    unittest.main()
