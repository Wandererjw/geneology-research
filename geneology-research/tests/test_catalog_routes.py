"""Check the skill's cached-catalog projection using a synthetic connection only."""

import runpy
import unittest
from pathlib import Path

check = runpy.run_path(
    str(Path(__file__).resolve().parents[1] / "scripts/check_readiness.py")
)["check_readiness"]


class CatalogReadinessTests(unittest.TestCase):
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
