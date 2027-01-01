"""Read scheduling against invented, already admitted projections."""

import runpy
import unittest
from pathlib import Path

SCRIPT = Path(__file__).parents[2] / "geneology-interview/scripts/tree_read_plan.py"
plan = runpy.run_path(str(SCRIPT))["plan"]


def card(child, *parents):
    groups = []
    for adult in parents:
        ends = {"adult_person_id": adult, "child_person_id": child}
        assertion = dict(
            ends,
            relationship_type="parent_child_unspecified",
            status="unknown",
            knowledge_kind="imported",
            working=True,
            verification_status="unreviewed",
        )
        groups.append(dict(ends, assertions=[assertion]))
    return {"id": child, "relationships": groups}


class ReadPlanTest(unittest.TestCase):
    def test_read_only_missing_intermediate_cards(self):
        data = {"narrator_id": "a", "candidate_ids": ["b", "b"]}
        self.assertEqual(plan(data)["read_person_ids"], ["a", "b"])
        data["people"] = [card("a", "x"), card("b", "y")]
        self.assertEqual(plan(data)["read_person_ids"], ["x", "y"])
        data["people"].extend([card("x", "z", "z"), card("y", "r", "z")])
        self.assertEqual(plan(data)["read_person_ids"], ["z"])
        data["people"].append(card("z", "t"))
        self.assertEqual(plan(data)["read_person_ids"], [])

    def test_no_retries_after_denial(self):
        result = plan(
            {
                "narrator_id": "a",
                "candidate_ids": ["b"],
                "people": [card("a", "b")],
                "unavailable_ids": ["b"],
            }
        )
        self.assertTrue(result["incomplete"])
        self.assertFalse(result["read_person_ids"])

    def test_closed_edges_never_schedule_a_read(self):
        for change in (
            {"working": False},
            {"status": "ended"},
            {"hidden": True},
            {"relationship_type": "guardian"},
            {"verification_status": "refuted"},
            {"knowledge_kind": "hypothesis"},
            {"child_person_id": "foreign"},
        ):
            person = card("a", "x")
            person["relationships"][0]["assertions"][0].update(change)
            self.assertFalse(
                plan({"narrator_id": "a", "candidate_ids": [], "people": [person]})[
                    "read_person_ids"
                ]
            )

    def test_limit_and_overlapping_status_are_rejected(self):
        with self.assertRaises(ValueError):
            plan({"narrator_id": "a", "candidate_ids": [str(i) for i in range(200)]})
        with self.assertRaises(ValueError):
            plan(
                {
                    "narrator_id": "a",
                    "candidate_ids": [],
                    "people": [card("a")],
                    "unavailable_ids": ["a"],
                }
            )
