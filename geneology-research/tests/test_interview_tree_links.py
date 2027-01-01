"""Pure synthetic contracts for a bounded, offline, read-only helper."""

import copy
import importlib.util
import json
import pathlib
import subprocess
import sys
import time
import unittest
from unittest import mock

SCRIPT = pathlib.Path(__file__).parents[2] / "geneology-interview/scripts/tree_links.py"
SPEC = importlib.util.spec_from_file_location("tree_links", SCRIPT)
helper = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(helper)


def person(pid, name=None, **fields):
    return dict(
        id=pid,
        display_name=name or "Иван Синтетический",
        revision=3,
        relationships=[],
        **fields,
    )


def mention(name="Иван Синтетический", ordinal=1, **fields):
    return dict(name=name, ordinal=ordinal, **fields)


def payload(people=None, mentions=None):
    return {
        "revision_id": "transcript-r2",
        "narrator_id": "n",
        "people": people
        if people is not None
        else [person("n", "Анна Примерова"), person("t")],
        "mentions": mentions if mentions is not None else [mention()],
    }


def edge(people, adult, child, kind="parent_child_unspecified", **fields):
    aid = "a-" + adult + "-" + child
    assertion = {
        "id": aid,
        "revision": 2,
        "adult_person_id": adult,
        "child_person_id": child,
        "relationship_type": kind,
        "status": "unknown",
        "verification_status": "unreviewed",
        "knowledge_kind": "imported",
        "working": True,
    }
    assertion.update(fields)
    group = {
        "id": "r-" + adult + "-" + child,
        "revision": 4,
        "adult_person_id": adult,
        "child_person_id": child,
        "assertions": [assertion],
    }
    owner = next(p for p in people if p["id"] == child)
    owner["relationships"].append(group)
    return group


def cousins():
    people = [
        person("n", "Анна Примерова"),
        person("t"),
        person("p1"),
        person("p2"),
        person("g1"),
        person("g2"),
    ]
    for adult, child in (
        ("p1", "n"),
        ("p2", "t"),
        ("g1", "p1"),
        ("g1", "p2"),
        ("g2", "p1"),
        ("g2", "p2"),
    ):
        edge(people, adult, child)
    # Distinct synthetic intermediate names prevent accidental name ambiguity.
    for row in people[2:]:
        row["display_name"] = "Неизвестный Родитель" + row["id"]
    return payload(people)


class MatchingTests(unittest.TestCase):
    def test_full_name_any_order_patronymic_and_labels(self):
        data = payload()
        data["people"][1]["display_name"] = (
            "Синтетический Иван Петрович, урожд. Примеров"
        )
        for name in (
            "Иван Синтетический",
            "Синтетический Иван",
            "Иван Петрович Синтетический",
        ):
            with self.subTest(name=name):
                data["mentions"][0]["name"] = name
                result = helper.analyze(data)["mentions"][0]
                self.assertEqual(result["state"], "stable_candidate")
                self.assertEqual(result["candidates"][0]["person_id"], "t")

    def test_partial_or_patronymic_is_open(self):
        data = payload()
        data["people"][1]["display_name"] = "Синтетический Иван Петрович"
        for name in (
            "Иван",
            "Синтетический",
            "Иван Петрович",
            "Примеров Синтетический",
            "",
        ):
            with self.subTest(name=name):
                data["mentions"] = [mention(name)]
                result = helper.analyze(data)
                self.assertEqual(result["mentions"][0]["state"], "incomplete_name")
                self.assertEqual(result["hypotheses"], [])

    def test_homonyms_never_enter_paths(self):
        data = cousins()
        data["people"].append(person("other"))
        result = helper.analyze(data)
        self.assertEqual(result["mentions"][0]["state"], "ambiguous")
        self.assertEqual(result["hypotheses"], [])

    def test_dates_conflict_missing_or_qualified_stay_open(self):
        for date in ("1901", "1900", None, "ABT 1900", "BET 1899 AND 1901"):
            with self.subTest(date=date):
                data = cousins()
                data["mentions"][0]["birth_date"] = "1900-01-02"
                data["people"][1]["birth_date"] = date
                result = helper.analyze(data)
                self.assertEqual(result["mentions"][0]["state"], "open")
                self.assertEqual(result["hypotheses"], [])

    def test_bounded_range_does_not_select_a_day(self):
        data = payload()
        data["people"][1]["death_date"] = "BET 3 FEB 1930 AND 5 FEB 1930"
        for probe, expected in (("1930", "stable_candidate"), ("1930-02-03", "open")):
            data["mentions"][0]["death_date"] = probe
            self.assertEqual(helper.analyze(data)["mentions"][0]["state"], expected)
        for raw in ("BET 3 FEB 1930 AND 2 FEB 1930", "BET 3 FEB 1930 AND 2 FEB 1931"):
            self.assertIsNone(helper._date(raw, gedcom=True))

    def test_exact_gedcom_and_year_are_compatible(self):
        data = payload()
        data["people"][1]["birth_date"] = "2 JAN 1900"
        for date in ("1900", "1900-01-02"):
            data["mentions"][0]["birth_date"] = date
            self.assertEqual(
                helper.analyze(data)["mentions"][0]["state"], "stable_candidate"
            )

    def test_spelling_variant_requires_unique_full_date_and_given_name(self):
        data = payload(
            [
                person("n", "Анна Примерова"),
                person(
                    "t",
                    "Марина Ивановна Волкова, урожд. Зайцова",
                    death_date="20 JAN 1986",
                ),
            ],
            [mention("Марина Волково-Зайцева", death_date="1986-01-20")],
        )
        result = helper.analyze(data)["mentions"][0]
        self.assertEqual(result["state"], "stable_candidate")
        self.assertEqual(
            result["candidates"][0]["match_kind"], "date_supported_spelling_variant"
        )
        for name, death in (("Волково-Зайцева Марина", "1986-01-20"),):
            data["mentions"] = [mention(name, death_date=death)]
            self.assertEqual(
                helper.analyze(data)["mentions"][0]["state"], "stable_candidate"
            )
        for name, death in (
            ("Марина Волково-Зайцева", "1986"),
            ("Марина", "1986-01-20"),
            ("Марино Волково-Зайцева", "1986-01-20"),
            ("Марина Волково-Зайцева", "1986-01-21"),
        ):
            data["mentions"] = [mention(name, death_date=death)]
            self.assertNotEqual(
                helper.analyze(data)["mentions"][0]["state"], "stable_candidate"
            )

    def test_variant_homonyms_and_other_event_conflict_block(self):
        data = payload(
            [
                person("n", "Анна Примерова"),
                person("t", "Марина Волкова", death_date="1986-01-20"),
                person("u", "Марина Волкова", death_date="1986-01-20"),
            ],
            [mention("Марина Волково", death_date="1986-01-20")],
        )
        self.assertEqual(helper.analyze(data)["mentions"][0]["state"], "ambiguous")
        data["people"].pop()
        data["mentions"][0]["birth_date"] = "1900-01-01"
        data["people"][1]["birth_date"] = "1900-01-02"
        self.assertEqual(helper.analyze(data)["mentions"][0]["state"], "open")

    def test_support_ordinals_preserve_locators_without_merging_facts(self):
        data = payload(
            mentions=[
                mention(
                    ordinal=53,
                    ordinals=[54, 55, 54],
                    locator={"private": "never copied"},
                ),
                mention("неизвестный", ordinal=1),
            ]
        )
        data["segment_count"] = 170
        result = helper.analyze(data)
        self.assertEqual(
            result["mentions"][1]["locators"],
            [{"revision_id": "transcript-r2", "ordinal": n} for n in (53, 54, 55)],
        )
        self.assertEqual(result["mentions"][0]["state"], "incomplete_name")
        self.assertNotIn("never copied", json.dumps(result))

    def test_multiple_names_same_turn_and_exact_repeat_deduplication(self):
        data = payload(mentions=[mention(), mention(), mention("Анна Примерова")])
        self.assertEqual(len(helper.analyze(data)["mentions"]), 2)

    def test_conflicting_patronymic_never_variant(self):
        data = payload(
            [
                person("n", "Анна Примерова"),
                person("t", "Иван Сергеевич Сидороф", death_date="1986-01-20"),
            ],
            [mention("Иван Петрович Сидоров", death_date="1986-01-20")],
        )
        self.assertEqual(helper.analyze(data)["mentions"][0]["state"], "unmatched")


class GraphTests(unittest.TestCase):
    def test_cousin_two_routes_one_hypothesis_with_exact_evidence(self):
        result = helper.analyze(cousins())
        self.assertEqual(len(result["hypotheses"]), 1)
        item = result["hypotheses"][0]
        self.assertEqual(item["kind"], "possible_first_cousins")
        self.assertEqual(item["common_parent_ids"], ["g1", "g2"])
        self.assertEqual(len(item["paths"]), 2)
        self.assertNotIn("independent_evidence_count", item)
        self.assertEqual(item["independence"], "not_assessed")
        self.assertEqual(
            item["qualification"], "hypothesis_not_biological_confirmation"
        )
        self.assertEqual(item["paths"][0][0]["relationships"][0]["id"], "r-g1-p1")
        assertion = item["paths"][0][0]["relationships"][0]["assertions"][0]
        self.assertEqual(
            (
                assertion["revision"],
                assertion["relationship_type"],
                assertion["verification_status"],
            ),
            (2, "parent_child_unspecified", "unreviewed"),
        )
        self.assertEqual(
            item["locators"], [{"revision_id": "transcript-r2", "ordinal": 1}]
        )

    def test_direct_both_directions(self):
        for adult, child in (("n", "t"), ("t", "n")):
            data = payload()
            edge(data["people"], adult, child)
            item = helper.analyze(data)["hypotheses"][0]
            self.assertEqual(item["kind"], "direct_parent_child")
            self.assertEqual(
                item["paths"][0][0]["relationships"][0]["adult_person_id"], adult
            )

    def test_shared_two_parents_and_one_parent_observation(self):
        data = payload()
        for pid in ("p", "q"):
            data["people"].append(person(pid, "Родитель Примеров"))
            edge(data["people"], pid, "n")
            edge(data["people"], pid, "t")
            result = helper.analyze(data)
            if pid == "p":
                self.assertEqual(result["hypotheses"], [])
                self.assertEqual(result["observations"][0]["kind"], "one_shared_parent")
            else:
                self.assertEqual(result["hypotheses"][0]["kind"], "shared_parents")

    def test_one_shared_grandparent_is_only_observation(self):
        data = cousins()
        data["people"][3]["relationships"] = [
            g
            for g in data["people"][3]["relationships"]
            if g["adult_person_id"] != "g2"
        ]
        result = helper.analyze(data)
        self.assertEqual(result["hypotheses"], [])
        self.assertEqual(result["observations"][0]["kind"], "parents_one_shared_parent")

    def test_unauthorized_or_hidden_vertex_never_traversed(self):
        for mode in ("absent", "hidden"):
            data = cousins()
            if mode == "absent":
                data["people"] = [p for p in data["people"] if p["id"] != "g2"]
            else:
                data["people"][-1]["visibility"] = "hidden"
            result = helper.analyze(data)
            self.assertEqual(result["hypotheses"], [])
            self.assertTrue(result["warnings"])

    def test_rejected_nonworking_nonparent_and_disputed_block(self):
        for fields in (
            {"verification_status": "rejected"},
            {"working": False},
            {"working": "true"},
            {"relationship_type": "guardian"},
            {"relationship_type": "foster_parent"},
            {"status": "ended"},
            {"status": "disputed"},
            {"hidden": True},
            {"verification_status": "refuted"},
            {"verification_status": "disputed"},
            {"verification_status": "verified"},
            {"knowledge_kind": "hypothesis"},
            {"knowledge_kind": "unknown"},
            {"knowledge_kind": "family_legend"},
            {"knowledge_kind": "fact"},
            {"knowledge_kind": "assertion"},
        ):
            with self.subTest(fields=fields):
                data = payload()
                edge(data["people"], "n", "t", **fields)
                self.assertEqual(helper.analyze(data)["hypotheses"], [])

    def test_parent_types_explicit_and_nonbiological_qualification(self):
        for kind in helper.PARENT_TYPES:
            data = payload()
            edge(data["people"], "n", "t", kind=kind)
            self.assertEqual(len(helper.analyze(data)["hypotheses"]), 1)

    def test_supported_real_enums(self):
        for kind in ("documentary", "testimony", "indirect", "imported"):
            for verification in ("unreviewed", "in_review", "confirmed"):
                data = payload()
                edge(
                    data["people"],
                    "n",
                    "t",
                    knowledge_kind=kind,
                    verification_status=verification,
                )
                self.assertEqual(len(helper.analyze(data)["hypotheses"]), 1)

    def test_mentioned_parent_connections_include_both_local_sources(self):
        data = cousins()
        data["people"][2]["display_name"] = "Павел Примеров"
        data["people"][3]["display_name"] = "Мария Макетова"
        data["mentions"] = [
            mention("Павел Примеров", 10),
            mention("Мария Макетова", 20),
            mention(ordinal=30),
        ]
        result = helper.analyze(data)
        shared = next(h for h in result["hypotheses"] if h["kind"] == "shared_parents")
        self.assertEqual(
            (shared["comparison_person_id"], shared["person_id"]), ("p1", "p2")
        )
        self.assertEqual({loc["ordinal"] for loc in shared["locators"]}, {10, 20})
        direct = next(
            h
            for h in result["hypotheses"]
            if h["kind"] == "direct_parent_child" and h["person_id"] == "t"
        )
        self.assertEqual({loc["ordinal"] for loc in direct["locators"]}, {20, 30})

    def test_unrelated_card_edge_is_not_a_source(self):
        data = payload()
        data["people"].append(person("irrelevant", "Мария Макетова"))
        group = edge(data["people"], "n", "t")
        data["people"][1]["relationships"].clear()
        data["people"][2]["relationships"].append(group)
        result = helper.analyze(data)
        self.assertEqual(result["hypotheses"], [])
        self.assertIn("unrelated_relationship_owner", result["warnings"])

    def test_hidden_refuted_conflict_with_working_assertion_blocks_group(self):
        for values in ({"hidden": True}, {"verification_status": "refuted"}):
            data = payload()
            group = edge(data["people"], "n", "t")
            group["assertions"].append(
                dict(group["assertions"][0], id="conflict", **values)
            )
            self.assertEqual(helper.analyze(data)["hypotheses"], [])

    def test_unspecified_and_explicit_caveats_are_retained(self):
        data = payload()
        group = edge(data["people"], "n", "t")
        group["assertions"].append(
            dict(
                group["assertions"][0],
                id="explicit",
                relationship_type="biological_parent",
            )
        )
        link = helper.analyze(data)["hypotheses"][0]["paths"][0][0]["relationships"][0]
        self.assertEqual(len(link["assertions"]), 2)
        self.assertIn("parent_type_unspecified", link["caveats"])
        self.assertIn("imported_not_independent_confirmation", link["caveats"])

    def test_direction_mismatch_and_incompatible_types_block(self):
        data = payload()
        group = edge(data["people"], "n", "t")
        group["assertions"][0]["adult_person_id"] = "t"
        self.assertEqual(helper.analyze(data)["hypotheses"], [])
        group["assertions"][0]["adult_person_id"] = "n"
        for i, kind in enumerate(("adoptive_parent", "biological_parent")):
            assertion = dict(
                group["assertions"][0], id="type-" + str(i), relationship_type=kind
            )
            group["assertions"].append(assertion)
        self.assertEqual(helper.analyze(data)["hypotheses"], [])

    def test_cycles_and_incompatible_generations_block(self):
        data = payload()
        edge(data["people"], "n", "t")
        edge(data["people"], "t", "n")
        result = helper.analyze(data)
        self.assertEqual(result["hypotheses"], [])
        self.assertIn("lineage_cycle", result["warnings"])
        data = payload()
        edge(data["people"], "n", "t")
        data["people"][0]["birth_date"] = "1950"
        data["people"][1]["birth_date"] = "1900"
        self.assertEqual(helper.analyze(data)["hypotheses"], [])

    def test_three_parents_are_ambiguous(self):
        data = cousins()
        data["people"].append(person("g3", "Третий Родитель"))
        edge(data["people"], "g3", "p1")
        result = helper.analyze(data)
        self.assertEqual(result["hypotheses"], [])
        self.assertIn("ambiguous_parentage", result["warnings"])

    def test_duplicate_copies_and_mentions_do_not_multiply_hypotheses(self):
        data = cousins()
        data["people"][2]["relationships"].append(
            copy.deepcopy(data["people"][0]["relationships"][0])
        )
        data["mentions"].append(mention(ordinal=2))
        result = helper.analyze(data)
        self.assertEqual(len(result["hypotheses"]), 1)
        self.assertEqual(len(result["hypotheses"][0]["paths"]), 2)
        self.assertEqual(len(result["hypotheses"][0]["locators"]), 2)

    def test_duplicate_assertion_is_one_link(self):
        data = payload()
        group = edge(data["people"], "n", "t")
        group["assertions"].append(copy.deepcopy(group["assertions"][0]))
        result = helper.analyze(data)
        self.assertEqual(
            len(
                result["hypotheses"][0]["paths"][0][0]["relationships"][0]["assertions"]
            ),
            1,
        )

    def test_inconsistent_copies_and_assertion_id_reuse_block(self):
        for mode in ("copy", "assertion"):
            data = payload()
            original = edge(data["people"], "n", "t")
            clone = copy.deepcopy(original)
            if mode == "copy":
                clone["revision"] += 1
            else:
                clone["id"] = "other-group"
            data["people"][0]["relationships"].append(clone)
            self.assertEqual(helper.analyze(data)["hypotheses"], [])

    def test_missing_narrator_no_paths(self):
        data = cousins()
        data["narrator_id"] = "not-authorized"
        result = helper.analyze(data)
        self.assertEqual(result["hypotheses"], [])
        self.assertIn("narrator_unavailable", result["warnings"])


class InputAndRuntimeTests(unittest.TestCase):
    def test_deterministic_and_does_not_mutate_input(self):
        data = cousins()
        original = copy.deepcopy(data)
        result = helper.analyze(data)
        self.assertEqual(data, original)
        data["people"].reverse()
        for p in data["people"]:
            p["relationships"].reverse()
        self.assertEqual(helper.analyze(data), result)
        result["hypotheses"][0]["paths"][0][0]["relationships"][0]["revision"] = 999
        self.assertNotEqual(helper.analyze(data), result)

    def test_invalid_schema_dates_ordinals_and_limits(self):
        cases = [
            None,
            {},
            dict(payload(), people="bad"),
            dict(payload(), mentions=[mention(ordinal=True)]),
            dict(payload(), mentions=[mention(birth_date="1900-02-30")]),
            dict(payload(), mentions=[mention(birth_date="20 or 21 JAN 1900")]),
            dict(payload(), mentions=[mention(ordinals=[0])]),
            dict(payload(), segment_count=3, mentions=[mention(ordinals=[4])]),
            dict(payload(), people=[person("t"), person("t")]),
            dict(
                payload(),
                mentions=[
                    mention(ordinal=i + 1) for i in range(helper.MAX_MENTIONS + 1)
                ],
            ),
            dict(
                payload(), people=[person(str(i)) for i in range(helper.MAX_PEOPLE + 1)]
            ),
            dict(payload(), padding="x" * helper.MAX_BYTES),
        ]
        for data in cases:
            with (
                self.subTest(data_type=type(data).__name__),
                self.assertRaises(ValueError),
            ):
                helper.analyze(data)

    def test_output_and_reference_limits_are_explicit(self):
        data = cousins()
        with mock.patch.object(helper, "MAX_FINDINGS", 1):
            result = helper.analyze(data)
            self.assertLessEqual(
                len(result["hypotheses"]) + len(result["observations"]), 1
            )
        with (
            mock.patch.object(helper, "MAX_REFERENCES", 1),
            self.assertRaises(ValueError),
        ):
            helper.analyze(dict(data, mentions=[mention(ordinals=[2])]))
        with (
            mock.patch.object(helper, "MAX_CANDIDATES", 0),
            self.assertRaises(ValueError),
        ):
            helper.analyze(data)

    def test_unknown_narrator_id_not_in_mentioned_pair_output(self):
        data = payload(
            [person("a", "Павел Примеров"), person("b", "Мария Макетова")],
            [mention("Павел Примеров", 1), mention("Мария Макетова", 2)],
        )
        edge(data["people"], "a", "b")
        data["narrator_id"] = "unavailable-private-id"
        result = helper.analyze(data)
        self.assertEqual(len(result["hypotheses"]), 1)
        self.assertNotIn("unavailable-private-id", json.dumps(result))

    def test_no_file_network_or_log_operations(self):
        with (
            mock.patch("builtins.open", side_effect=AssertionError("file access")),
            mock.patch("socket.socket", side_effect=AssertionError("network")),
            mock.patch("builtins.print", side_effect=AssertionError("output")),
        ):
            helper.analyze(cousins())

    def test_cli_single_json_output_no_stderr_or_traceback(self):
        for raw, code in (
            (json.dumps(cousins()), 0),
            ("{", 2),
            ('{"private":"sensitive","private":2}', 2),
        ):
            process = subprocess.run(
                [sys.executable, "-I", "-B", str(SCRIPT)],
                input=raw,
                text=True,
                capture_output=True,
                check=False,
                timeout=5,
            )
            self.assertEqual(process.returncode, code)
            self.assertEqual(process.stderr, "")
            result = json.loads(process.stdout)
            if code:
                self.assertEqual(result, {"error": "invalid_input"})
                self.assertNotIn("sensitive", process.stdout)

    def test_synthetic_170_mentions_30_cards_benchmark(self):
        data = cousins()
        data["people"].extend(
            person("extra-" + str(i), "Синтетический Дополнительный") for i in range(24)
        )
        data["mentions"] = [mention(ordinal=i + 1) for i in range(170)]
        start = time.perf_counter()
        result = helper.analyze(data)
        elapsed = time.perf_counter() - start
        self.assertEqual(len(result["mentions"]), 170)
        self.assertEqual(len(result["hypotheses"]), 1)
        self.assertEqual(len(result["hypotheses"][0]["locators"]), 170)
        # Timing is evidence only, not a platform-dependent gate.
        print(
            f"tree_links benchmark: 170 mentions, 30 cards, {elapsed:.6f}s (target 1s)"
        )


class StructuredNameTests(unittest.TestCase):
    def test_uncommon_given_name_and_two_surnames(self):
        data = cousins()
        card = data["people"][1]
        card["display_name"] = "Лукерья Ивановна Морозова, урожд. Ледова"
        card["death_date"] = "12 MAY 1982"
        components = [
            {
                "component": role,
                "value": value,
                "verification_status": "unreviewed",
                "value_state": "known",
            }
            for role, value in [
                ("given_name", "Лукерья Ивановна"),
                ("surname", "Морозова"),
                ("surname", "Ледова"),
            ]
        ]
        card["names"] = [{"usage_role": "primary", "components": components}]
        for label, stable in [
            ("Ледова Лукерья", True),
            ("Лукерья Морозово-Летова", True),
            ("Морозова Ледова", False),
            ("Лукерья Ивановна", False),
            ("Лукерья Морозово-Зайцева", False),
            ("Лукерья Петровна Морозово", False),
        ]:
            with self.subTest(label=label):
                data["mentions"] = [mention(label, death_date="1982-05-12")]
                result = helper.analyze(data)
                self.assertEqual(bool(result["hypotheses"]), stable)
        data["mentions"] = [mention("Ледова Лукерья")]
        components[0]["verification_status"] = "refuted"
        self.assertFalse(helper.analyze(data)["hypotheses"])
        components[0]["verification_status"] = "unreviewed"
        card["names"].append({"usage_role": "primary", "components": components})
        self.assertFalse(helper.analyze(data)["hypotheses"])


if __name__ == "__main__":
    unittest.main()
