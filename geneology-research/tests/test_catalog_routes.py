"""Check the skill's cached-catalog projection using a synthetic connection only."""

import runpy
import unittest
from pathlib import Path

check = runpy.run_path(
    str(Path(__file__).resolve().parents[1] / "scripts/check_readiness.py")
)["check_readiness"]


class CatalogReadinessTests(unittest.TestCase):
    def test_audio_file_actions_require_reader_and_file_access(self):
        writer = "audio_transcript_record"
        case = {
            "schema_version": 2,
            "client_tools": [writer],
            "client_inventory_complete": True,
            "server_catalog": {
                "transport": "stdio", "sha256": "a" * 64, "tool_scopes": {writer: [writer]},
            },
            "required_tools": [writer],
            "effective_operations": [writer],
            "connection_profile": {
                "workspace_documents": True,
                "workspace_research": False,
                "allow_created_objects": False,
            },
        }
        case["required_actions"] = {writer: "timings_apply"}
        reader = "audio_transcript_context"
        self.assertEqual(check(case)["missing_operations"], [reader])
        self.assertEqual(check({**case, "effective_operations": [writer, reader]})["state"], "ready")
        extra = ["audio_transcript_context", "file_registry_download"]
        for action in (
            "verify_files", "link_review", "undo_link_review"
        ):
            with self.subTest(action=action):
                case["required_actions"] = {writer: action}
                self.assertEqual(check(case)["missing_operations"], extra)
                self.assertEqual(check({**case, "effective_operations": [writer, *extra]})["state"], "ready")

    def test_unsupported_audio_action_does_not_pass_readiness(self):
        writer = "audio_transcript_record"
        case = {
            "schema_version": 2,
            "client_tools": [writer],
            "client_inventory_complete": True,
            "server_catalog": {
                "transport": "stdio", "sha256": "a" * 64,
                "tool_scopes": {writer: [writer]},
            },
            "required_tools": [writer],
            "effective_operations": [writer, "audio_transcript_context", "file_registry_download"],
            "required_actions": {writer: "select_transcript"},
            "connection_profile": {
                "workspace_documents": True,
                "workspace_research": False,
                "allow_created_objects": False,
            },
        }
        with self.assertRaisesRegex(ValueError, "invalid_action"):
            check(case)

    def test_inbox_requires_reader_and_current_write_consent(self):
        reader = "material_classification_context"
        writer = "material_classification_record"
        registry = "file_registry_search"
        case = {
            "schema_version": 2,
            "client_tools": [reader, writer],
            "client_inventory_complete": True,
            "server_catalog": {
                "transport": "stdio", "sha256": "c" * 64,
                "tool_scopes": {reader: [reader], writer: [writer]},
            },
            "required_tools": [reader],
            "required_actions": {reader: "inbox"},
            "effective_operations": [reader],
            "connection_profile": {
                "workspace_documents": True,
                "workspace_research": False,
                "allow_created_objects": False,
            },
        }
        self.assertEqual(check(case)["missing_operations"], [registry])
        case["effective_operations"].append(registry)
        self.assertEqual(check(case)["state"], "ready")
        case.update(required_tools=[writer], required_actions={writer: "existing"})
        self.assertEqual(check(case)["missing_operations"], [writer])
        case["effective_operations"].append(writer)
        self.assertEqual(check(case)["state"], "ready")
        case["connection_profile"]["workspace_documents"] = False
        self.assertEqual(
            check(case)["missing_profile_requirements"], ["workspace_documents"]
        )

    def test_details_requires_reader_and_current_write_consent(self):
        reader = "material_details_context"
        writer = "material_details_record"
        registry = "file_registry_search"
        case = {
            "schema_version": 2,
            "client_tools": [reader, writer],
            "client_inventory_complete": True,
            "server_catalog": {
                "transport": "stdio", "sha256": "c" * 64,
                "tool_scopes": {reader: [reader], writer: [writer]},
            },
            "required_tools": [reader],
            "required_actions": {reader: "source"},
            "effective_operations": [reader],
            "connection_profile": {
                "workspace_documents": True,
                "workspace_research": False,
                "allow_created_objects": False,
            },
        }
        self.assertEqual(check(case)["missing_operations"], [registry])
        case["effective_operations"].append(registry)
        self.assertEqual(check(case)["state"], "ready")
        case.update(required_tools=[writer], required_actions={writer: "existing"})
        self.assertEqual(check(case)["missing_operations"], [writer])
        case["effective_operations"].append(writer)
        self.assertEqual(check(case)["state"], "ready")
        case["required_actions"] = {writer: "semantic"}
        self.assertEqual(check(case)["missing_operations"], ["material_classification_record"])
        case["effective_operations"].append("material_classification_record")
        self.assertEqual(check(case)["state"], "ready")
        case["connection_profile"]["workspace_documents"] = False
        self.assertEqual(
            check(case)["missing_profile_requirements"], ["workspace_documents"]
        )

    def test_cached_write_keeps_current_consent_and_creation_guards(self):
        routes = ["operation_catalog", "write_operation"]
        case = {
            "schema_version": 2,
            "client_tools": routes,
            "client_inventory_complete": True,
            "server_catalog": {
                "transport": "stdio",
                "sha256": "a" * 64,
                "tool_scopes": {name: [] for name in routes},
            },
            "required_tools": ["question_record"],
            "effective_operations": ["question_record"],
            "required_actions": {"question_record": "create"},
            "connection_profile": {
                "workspace_documents": False,
                "workspace_research": False,
                "allow_created_objects": True,
            },
            "catalog_routes": {
                "question_record": {
                    "route": "write_operation",
                    "scopes": ["question_record"],
                }
            },
        }
        unchecked = {k: v for k, v in case.items() if k != "catalog_routes"}
        self.assertIn(
            "inspect_current_operation_catalog", check(unchecked)["next_actions"]
        )
        self.assertNotIn(
            "inspect_current_operation_catalog",
            check({**case, "catalog_routes": {}})["next_actions"],
        )
        self.assertEqual(check(case)["state"], "ready")
        missing = check({**case, "effective_operations": []})
        self.assertEqual(missing["missing_operations"], ["question_record"])
        self.assertIn(
            "request_missing_and_still_needed_scopes_with_owner_consent",
            missing["next_actions"],
        )
        case["connection_profile"]["allow_created_objects"] = False
        self.assertEqual(
            check(case)["missing_profile_requirements"], ["allow_created_objects"]
        )
        self.assertEqual(
            check({**case, "client_tools": ["operation_catalog", "read_operation"]})[
                "state"
            ],
            "blocked",
        )

    def test_research_workflow_checks_the_journal_and_creation_profile(self):
        context = "research_reasoning_context"
        attempt = "research_action_attempt_record"
        followup = "research_followup_question_record"
        existing = ["research_action_record", "research_question_participation_record"]
        create = [
            "research_investigation_record",
            "research_hypothesis_record",
            "research_evidence_assessment_record",
            attempt,
            followup,
        ]
        routes = ["operation_catalog", "read_operation", "write_operation"]
        writers = existing + create
        catalog = {
            name: {"route": "write_operation", "scopes": [name, context]}
            for name in writers
        }
        catalog[context] = {"route": "read_operation", "scopes": [context]}
        profile = {
            "workspace_documents": False,
            "workspace_research": False,
            "allow_created_objects": True,
        }
        case = {
            "schema_version": 2,
            "client_tools": routes,
            "client_inventory_complete": True,
            "server_catalog": {
                "transport": "stdio",
                "sha256": "b" * 64,
                "tool_scopes": {name: [] for name in routes},
            },
            "catalog_routes": catalog,
            "required_tools": list(catalog),
            "effective_operations": list(catalog),
            "required_actions": {
                **dict.fromkeys(existing, "existing"),
                **dict.fromkeys(create, "create"),
            },
            "connection_profile": profile,
        }
        result = check(case)
        self.assertEqual(result["state"], "blocked")
        self.assertEqual(result["missing_operations"], ["attempt_record", "question_record"])
        case["effective_operations"] += ["attempt_record", "question_record"]
        self.assertEqual(check(case)["state"], "ready")
        profile["allow_created_objects"] = False
        self.assertEqual(
            check(case)["missing_profile_requirements"], ["allow_created_objects"]
        )
        # Changing the progress and the current conclusion requires no creation.
        case.update(
            required_tools=existing,
            catalog_routes={name: catalog[name] for name in existing},
            effective_operations=[context, *existing],
            required_actions=dict.fromkeys(existing, "existing"),
        )
        self.assertEqual(check(case)["state"], "ready")
        case["required_actions"] = {}
        self.assertIn("required_action_unverified", check(case)["reasons"])
        case["required_actions"] = {followup: "existing"}
        case["required_tools"] = [followup]
        case["catalog_routes"] = {followup: catalog[followup]}
        with self.assertRaisesRegex(ValueError, "invalid_action"):
            check(case)
