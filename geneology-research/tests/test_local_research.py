"""Exercise the installed skill's local commands with synthetic material only."""

import copy
import errno
import hashlib
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "local_research.py"
with patch.object(sys, "path", [str(SCRIPT.parent), *sys.path]):
    import local_research
    import recovery_plan
HELD = "Не удалять — материалы ещё не сохранены в Так помнят"
SYNTHETIC_BYTES = b"Synthetic fixture scanned page\n"


def research_state(mode="local"):
    return {
        "schema_version": 1,
        "mode": mode,
        "objective": "Find the parish of an imaginary village.",
        "sources": [
            {
                "id": "catalog",
                "title": "Synthetic catalog",
                "locator": "https://example.org/catalog",
                "coverage": "One catalog entry. The original has not been read.",
            }
        ],
        "observations": [{"source": "catalog", "text": "The catalog cites file 7."}],
        "hypotheses": ["The village may have belonged to a different parish."],
        "steps": [
            {"id": "catalog", "description": "Check catalog", "state": "done"},
            {"id": "index", "description": "Read parish index", "state": "next"},
        ],
        "findings": [],
        "recovery": None,
    }


def finding(identifier):
    return {
        "id": identifier,
        "source": "catalog",
        "title": f"Synthetic {identifier}",
        "requires_file": True,
        "operations": [],
    }


def operation(identifier, reference, *, state="completed", content="verified"):
    has_file = reference is not None
    return {
        "id": identifier,
        "operation": "finalize_research_document",
        "kind": "intake",
        "state": state,
        "idempotency_key": f"synthetic-key-{identifier}",
        "dependencies": [],
        "payload": None,
        "response": None,
        "assets": [reference] if has_file else [],
        "timing": {
            "request_started_at": None,
            "response_received_at": None,
            "observed_at": "2026-11-14T17:00:00Z",
        },
        "intake_state": None,
        "needs_fresh_context": False,
        "result_reference": None
        if state == "unknown"
        else f"synthetic-doc:{identifier}",
        "verification": {
            "dispatch": "verified",
            "object": "pending" if state == "unknown" else "verified",
            "links": "not_required",
            "file_version": (
                "verified" if state != "unknown" and has_file else "pending"
            ),
            "content": content,
        },
        "capability": None,
    }


def recovery_manifest(operations):
    return {
        "schema_version": 2,
        "scope": {
            "workspace_id": "00000000-0000-4000-8000-000000000001",
            "connection_id": "00000000-0000-4000-8000-000000000002",
        },
        "checkpoint": {
            "objective": "Verify synthetic findings.",
            "conclusions": [],
            "known_refs": [],
            "coverage": [],
            "journal": {
                "mode": "auto",
                "package_approved": False,
                "service_available": False,
                "local_fallback_authorized": True,
            },
            "capabilities": [],
            "steps": [],
        },
        "operations": operations,
        "history": [],
    }


class LocalResearchTests(unittest.TestCase):
    def test_generated_file_readback_accepts_its_exact_size(self):
        self.choose()
        self.save(research_state())
        data = b"synthetic generated report\n" * (local_research.MAX_JSON_BYTES // 26 + 1)
        self.assertGreater(len(data), local_research.MAX_JSON_BYTES)
        local_research.write_file(self.case, "synthetic-report.md", data)
        self.assertEqual((self.case / "synthetic-report.md").read_bytes(), data)

    def setUp(self):
        directory = tempfile.TemporaryDirectory(prefix="synthetic-geneology-local-")
        self.addCleanup(directory.cleanup)
        self.base = Path(directory.name).resolve()
        self.env = {**os.environ, "XDG_STATE_HOME": str(self.base / "app-state")}
        self.selected = self.base / "chosen folder"
        self.case = self.selected / "geneology-research" / "trial"

    def run_cli(self, *args, data=None, expected=0):
        completed = subprocess.run(
            [sys.executable, str(SCRIPT), *map(str, args)],
            cwd=self.base,
            env=self.env,
            input=data,
            capture_output=True,
            check=False,
        )
        self.assertEqual(
            completed.returncode, expected, completed.stdout + completed.stderr
        )
        self.assertEqual(completed.stderr, b"")
        return json.loads(completed.stdout)

    def save(self, state, *, expected=0):
        previous = self.case / "research.json"
        args = ["save", "trial"]
        if previous.exists():
            args.extend(
                [
                    "--expected-revision",
                    hashlib.sha256(previous.read_bytes()).hexdigest(),
                ]
            )
        return self.run_cli(*args, data=json.dumps(state).encode(), expected=expected)

    def capture(
        self,
        identifier,
        *,
        origin="internet",
        name="synthetic.pdf",
        data=SYNTHETIC_BYTES,
        expected=0,
    ):
        return self.run_cli(
            "capture",
            "trial",
            identifier,
            name,
            "--origin",
            origin,
            data=data,
            expected=expected,
        )

    def choose(self):
        self.run_cli("folder", "--select", self.selected)

    @unittest.skipUnless(sys.platform == "darwin", "macOS native ACL scenario")
    def test_inherited_acl_rejects_folder_before_saving_confidential_data(self):
        self.selected.mkdir(mode=0o700)
        subprocess.run(
            [
                "/bin/chmod",
                "+a",
                "nobody allow read,search,file_inherit,directory_inherit",
                self.selected,
            ],
            check=True,
            capture_output=True,
        )
        refusal = self.run_cli("folder", "--select", self.selected, expected=1)
        self.assertEqual(refusal["error"], "extended_acl_forbidden")
        self.assertEqual(
            self.run_cli(
                "save", "trial", data=json.dumps(research_state()).encode(), expected=1
            )["error"],
            "folder_not_selected",
        )
        self.assertFalse((self.case / "research.json").exists())
        managed = self.selected / "geneology-research"
        self.assertEqual(list(managed.iterdir()), [])

    @unittest.skipUnless(sys.platform == "darwin", "macOS native ACL scenario")
    def test_acl_on_new_temp_file_is_checked_before_content_write(self):
        self.choose()
        self.save(research_state())
        mkstemp = tempfile.mkstemp
        watched = []

        def inherited_acl(*args, **kwargs):
            writer, path = mkstemp(*args, **kwargs)
            subprocess.run(
                ["/bin/chmod", "+a", "nobody allow read", path],
                check=True,
                capture_output=True,
            )
            reader = os.open(path, os.O_RDONLY)
            self.addCleanup(os.close, reader)
            watched.append(reader)
            return writer, path

        create_with_acl = patch.object(
            local_research.tempfile, "mkstemp", side_effect=inherited_acl
        )
        with (
            create_with_acl,
            self.assertRaisesRegex(ValueError, "extended_acl_forbidden"),
        ):
            local_research.write_file(self.case, "private.json", SYNTHETIC_BYTES)
        self.assertEqual(len(watched), 1)
        self.assertEqual(os.read(watched[0], len(SYNTHETIC_BYTES)), b"")
        self.assertFalse((self.case / "private.json").exists())

    def test_linux_acl_inspection_distinguishes_absence_grants_and_errors(self):
        with patch.object(recovery_plan.sys, "platform", "linux"):
            for problem, expected in (
                (OSError(errno.ENODATA, "no ACL"), None),
                (OSError(errno.ENOTSUP, "no ACL support"), None),
                (OSError(errno.EACCES, "inspection denied"), "acl_check_failed"),
                (None, "extended_acl_forbidden"),
            ):
                inspect_acl = patch.object(
                    recovery_plan.os,
                    "getxattr",
                    side_effect=problem,
                    return_value=b"synthetic ACL",
                    create=True,
                )
                with self.subTest(expected=expected, problem=problem), inspect_acl:
                    if expected:
                        with self.assertRaisesRegex(ValueError, expected):
                            recovery_plan.require_no_acl(self.base)
                    else:
                        recovery_plan.require_no_acl(self.base)

    def test_read_only_recovery_rejects_unreadable_nested_directory(self):
        package = self.base / "package"
        package.mkdir(mode=0o700)
        (package / "manifest.json").write_text(json.dumps(recovery_manifest([])))
        (package / "manifest.json").chmod(0o600)
        nested = package / "unreadable"
        nested.mkdir(mode=0o700)
        listdir = os.listdir
        nested_identity = local_research.inode_identity(nested.stat())

        def refuse_nested(directory):
            if local_research.inode_identity(os.fstat(directory)) == nested_identity:
                raise PermissionError(errno.EACCES, "synthetic unreadable directory")
            return listdir(directory)

        inspect_tree = patch.object(
            recovery_plan.os, "listdir", side_effect=refuse_nested
        )
        with inspect_tree, self.assertRaisesRegex(ValueError, "package_walk_failed"):
            recovery_plan.validate_package(package)

    def test_save_rejects_duplicate_json_keys_at_any_depth(self):
        self.choose()
        state = research_state()
        self.save(state)
        journal = self.case / "research.json"
        previous = journal.read_bytes()
        raw = json.dumps(state)
        examples = (
            raw.replace('"mode": "local"', '"mode": "service", "mode": "local"'),
            raw.replace(
                '"source": "catalog"', '"source": "other", "source": "catalog"'
            ),
        )
        for candidate in examples:
            with self.subTest(candidate=candidate):
                self.assertNotEqual(candidate, raw)
                rejected = self.run_cli(
                    "save",
                    "trial",
                    "--expected-revision",
                    hashlib.sha256(previous).hexdigest(),
                    data=candidate.encode(),
                    expected=1,
                )
                self.assertEqual(rejected["error"], "duplicate_json_key")
                self.assertEqual(journal.read_bytes(), previous)

    def test_resume_revision_matches_exact_raw_saved_journal(self):
        self.choose()
        state = research_state()
        original = self.save(state)
        journal = self.case / "research.json"
        raw = json.dumps(state, sort_keys=True, separators=(",", ":")).encode()
        journal.write_bytes(raw)

        resumed = self.run_cli("resume", "trial")
        self.assertEqual(resumed["revision"], hashlib.sha256(raw).hexdigest())
        self.assertNotEqual(resumed["revision"], original["revision"])
        self.assertEqual(journal.read_bytes(), raw)
        state["steps"][1]["description"] = "Continue from this revision"
        self.assertEqual(
            self.run_cli(
                "save",
                "trial",
                "--expected-revision",
                resumed["revision"],
                data=json.dumps(state).encode(),
            )["journal_saved"],
            True,
        )
        self.assertEqual(json.loads(journal.read_text()), state)

    def test_read_only_resume_and_discovery_leave_read_only_tree_untouched(self):
        self.choose()
        saved = self.save(research_state())
        (self.case / ".lock").unlink()
        journal = self.case / "research.json"
        files = list(self.selected.rglob("*"))
        try:
            journal.chmod(0o400)
            for directory in (self.case, self.case.parent, self.selected):
                directory.chmod(0o500)
            self.assertEqual(self.run_cli("folder"), {"folder": str(self.selected)})
            expected = {
                "id": "trial",
                "path": str(self.case),
                "revision": saved["revision"],
            }
            self.assertEqual(
                self.run_cli("list"), {"cases": [expected], "complete": True}
            )
            for args in ((), ("--from", self.case)):
                resumed = self.run_cli("resume", "trial", *args)
                self.assertEqual(resumed["revision"], saved["revision"])
                self.assertEqual(resumed["next_step"], "index")
            self.assertEqual(list(self.selected.rglob("*")), files)
        finally:
            for directory in (self.selected, self.case.parent, self.case):
                directory.chmod(0o700)

    def test_resume_rejects_concurrent_journal_or_first_lock_change(self):
        self.choose()
        self.save(research_state())
        journal = self.case / "research.json"
        plan = local_research.result
        with self.subTest("atomic journal replacement"):

            def replace_journal(*args, **kwargs):
                result = plan(*args, **kwargs)
                updated = research_state()
                updated["objective"] = "Another synthetic objective"
                local_research.write_file(
                    self.case, "research.json", local_research.encoded(updated)
                )
                return result

            with (
                patch.object(local_research, "result", side_effect=replace_journal),
                self.assertRaisesRegex(ValueError, "^journal_revision_changed$"),
            ):
                local_research.resume(self.case, now=None, signals=[])

        with self.subTest("first writer begins after read"):
            lock = self.case / ".lock"
            lock.unlink()

            def create_lock(*args, **kwargs):
                result = plan(*args, **kwargs)
                lock.touch(mode=0o600)
                return result

            with (
                patch.object(local_research, "result", side_effect=create_lock),
                self.assertRaisesRegex(ValueError, "^journal_revision_changed$"),
            ):
                local_research.resume(self.case, now=None, signals=[])
        self.assertEqual(
            self.run_cli("resume", "trial")["revision"],
            hashlib.sha256(journal.read_bytes()).hexdigest(),
        )

    def test_resume_rejects_directory_metadata_changes_and_retains_journal(self):
        self.choose()
        saved = self.save(research_state())
        journal = self.case / "research.json"
        original = journal.read_bytes()
        plan = local_research.result

        def change_directory_metadata(*args, **kwargs):
            report = plan(*args, **kwargs)
            before = self.case.stat()
            os.utime(
                self.case,
                ns=(before.st_atime_ns, before.st_mtime_ns + 1_000_000),
            )
            return report

        with (
            self.subTest(stage="directory metadata changes during resume"),
            patch.object(
                local_research, "result", side_effect=change_directory_metadata
            ),
            self.assertRaisesRegex(ValueError, "^journal_revision_changed$"),
        ):
            local_research.resume(self.case, now=None, signals=[])
        self.assertTrue(journal.read_bytes() == original, "journal_changed_on_refusal")
        with self.subTest(stage="directory metadata has stabilized"):
            resumed = local_research.resume(self.case, now=None, signals=[])
            self.assertTrue(
                resumed["revision"] == saved["revision"], "journal_revision_lost"
            )

    def test_read_only_journal_and_case_symlinks_are_not_followed(self):
        self.choose()
        self.save(research_state())
        journal = self.case / "research.json"
        backup = self.base / "backup.json"
        journal.rename(backup)
        journal.symlink_to(backup)
        self.run_cli("resume", "trial", "--from", self.case, expected=1)
        self.assertEqual(self.run_cli("list"), {"cases": [], "complete": False})

        journal.unlink()
        backup.rename(journal)
        moved = self.base / local_research.MANAGED
        self.case.parent.rename(moved)
        self.case.parent.mkdir(mode=0o700)
        self.case.symlink_to(moved / "trial", target_is_directory=True)
        self.run_cli("resume", "trial", "--from", self.case, expected=1)
        self.assertEqual(self.run_cli("list"), {"cases": [], "complete": True})

    def test_case_discovery_matches_exact_question_from_saved_state(self):
        self.choose()
        question = "00000000-0000-4000-8000-0000000000a1"
        other_question = "00000000-0000-4000-8000-0000000000a2"
        state = research_state("service")
        state["recovery"] = recovery_manifest([])
        known_refs = state["recovery"]["checkpoint"]["known_refs"]
        known_refs[:] = [f"question:{question}"]
        saved = self.save(state)
        current = {"id": "trial", "path": str(self.case), "revision": saved["revision"]}
        known_refs[:] = [f"person:{question}", f"question:{other_question}"]
        self.run_cli("save", "other", data=json.dumps(state).encode())
        self.assertEqual(
            self.run_cli("list", "--question-id", question),
            {
                "cases": [current],
                "complete": True,
            },
        )
        known_refs[:] = [f"question:{question}"]
        also = self.run_cli("save", "also", data=json.dumps(state).encode())
        self.assertEqual(
            self.run_cli("list", "--question-id", question),
            {
                "cases": [
                    {
                        "id": "also",
                        "path": str(self.case.parent / "also"),
                        "revision": also["revision"],
                    },
                    current,
                ],
                "complete": True,
            },
        )
        self.assertEqual(
            self.run_cli("list", "--question-id", question.upper(), expected=1)[
                "error"
            ],
            "question_id_invalid",
        )

    def test_pinned_resume_rejects_reassignment_since_discovery(self):
        self.choose()
        question = "00000000-0000-4000-8000-0000000000a1"
        state = research_state("service")
        state["recovery"] = recovery_manifest([])
        state["recovery"]["checkpoint"]["known_refs"] = [f"question:{question}"]
        self.save(state)
        case = self.run_cli("list", "--question-id", question)["cases"][0]
        args = (
            "resume",
            case["id"],
            "--from",
            case["path"],
            "--expected-revision",
            case["revision"],
        )
        self.assertEqual(self.run_cli(*args)["revision"], case["revision"])

        state["recovery"]["checkpoint"]["known_refs"] = []
        reassigned = self.save(state)
        self.assertEqual(
            self.run_cli(*args, expected=1)["error"], "journal_revision_changed"
        )
        # Explicit independent reading of the latest case still works.
        self.assertEqual(
            self.run_cli("resume", case["id"], "--from", case["path"])["revision"],
            reassigned["revision"],
        )

    def test_case_discovery_rechecks_previously_visited_nonmatches(self):
        self.choose()
        question = "00000000-0000-4000-8000-0000000000a1"
        state = research_state("service")
        state["recovery"] = recovery_manifest([])
        self.run_cli("save", "earlier", data=json.dumps(state).encode())
        state["recovery"]["checkpoint"]["known_refs"] = [f"question:{question}"]
        self.save(state)

        seen = 0
        read = local_research.read_state_at

        def read_while_refreshing_previous_case(directory):
            nonlocal seen
            seen += 1
            if seen == 2:
                local_research.write_file(
                    self.case.parent / "earlier",
                    "research.json",
                    local_research.encoded(state),
                )
            return read(directory)

        with (
            patch.dict(os.environ, {"XDG_STATE_HOME": self.env["XDG_STATE_HOME"]}),
            patch.object(
                local_research,
                "read_state_at",
                side_effect=read_while_refreshing_previous_case,
            ),
            self.assertRaisesRegex(ValueError, "^journal_revision_changed$"),
        ):
            local_research.list_cases(question)

        result = self.run_cli("list", "--question-id", question)
        self.assertTrue(result["complete"])
        self.assertEqual([row["id"] for row in result["cases"]], ["earlier", "trial"])

    def test_discovery_never_searches_previous_root_or_over_scan_limit(self):
        self.choose()
        self.save(research_state())
        new = self.base / "another selected folder"
        self.run_cli("folder", "--select", new)
        self.assertEqual(self.run_cli("list"), {"cases": [], "complete": True})
        self.assertEqual(
            self.run_cli("resume", "trial", "--from", self.case)["next_step"], "index"
        )
        for index in range(local_research.MAX_CASE_SCAN + 1):
            (new / local_research.MANAGED / f"noise-{index}").touch()
        self.assertEqual(self.run_cli("list"), {"cases": [], "complete": False})

    def test_first_selection_reuse_change_and_unavailable_destination(self):
        self.run_cli("folder", expected=1)
        first = self.run_cli("folder", "--select", self.selected)
        self.assertEqual(first, {"folder": str(self.selected), "previous_folder": None})
        self.assertEqual(self.run_cli("folder")["folder"], str(self.selected))
        self.save(research_state())
        new_path = self.base / "new existing"
        new_path.mkdir(mode=0o755)
        changed = self.run_cli("folder", "--select", new_path)
        self.assertEqual(
            changed, {"folder": str(new_path), "previous_folder": str(self.selected)}
        )
        self.assertEqual(stat.S_IMODE(new_path.stat().st_mode), 0o755)
        previous = self.run_cli("resume", "trial", "--from", self.case)
        self.assertEqual(previous["next_step"], "index")
        self.assertTrue((self.case / "research.json").exists())
        unavailable = self.base / "file"
        unavailable.write_bytes(SYNTHETIC_BYTES)
        self.run_cli("folder", "--select", unavailable, expected=1)
        self.assertEqual(self.run_cli("folder")["folder"], str(new_path))

    def test_repository_paths_rejected_even_if_ignored_or_not_created(self):
        repo = self.base / "repo"
        subprocess.run(["git", "init", "-q", repo], capture_output=True, check=True)
        (repo / ".gitignore").write_text("ignored/\n")
        requested = repo / "ignored" / "research"
        result = self.run_cli("folder", "--select", requested, expected=1)
        self.assertEqual(result["error"], "directory_inside_git")
        self.assertFalse(requested.exists())

    def test_local_research_persists_sources_hypotheses_copy_and_next_step(self):
        self.choose()
        state = research_state()
        state["findings"] = [finding("archive_copy")]
        saved = self.save(state)
        self.assertTrue(saved["journal_saved"])
        captured = self.capture("archive_copy")["captured"]
        resume = self.run_cli("resume", "trial")
        self.assertIsNone(resume["recovery_plan"])
        self.assertEqual(resume["next_step"], "index")
        self.assertEqual(json.loads((self.case / "research.json").read_text()), state)
        copy_path = self.case / captured["path"]
        self.assertEqual(copy_path.read_bytes(), SYNTHETIC_BYTES)
        self.assertEqual(stat.S_IMODE(copy_path.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(self.case.stat().st_mode), 0o700)
        self.assertEqual(self.run_cli("cleanup", "trial")["eligible"], [])

    def prepare_mixed(self):
        self.choose()
        state = research_state(mode="service")
        state["findings"] = [
            finding(i) for i in ("complete", "partial", "unknown", "owner")
        ]
        self.save(state)
        refs = {
            row["id"]: self.capture(
                row["id"],
                origin="owner" if row["id"] == "owner" else "internet",
            )["captured"]
            for row in state["findings"]
        }
        for row in state["findings"]:
            row["operations"] = [row["id"]]
        state["recovery"] = recovery_manifest(
            [
                operation("complete", refs["complete"]),
                operation(
                    "partial", refs["partial"], state="partial", content="pending"
                ),
                operation(
                    "unknown", refs["unknown"], state="unknown", content="pending"
                ),
                operation("owner", refs["owner"]),
            ]
        )
        return state, refs

    def test_partial_mcp_resume_uses_original_receipt_and_preserves_work(self):
        state, refs = self.prepare_mixed()
        saved = self.save(state)
        self.assertEqual(saved["hold_folder"], str(self.case / HELD))
        self.assertEqual(
            saved["service_findings"],
            {
                "complete": "confirmed",
                "partial": "partial",
                "unknown": "unknown",
                "owner": "confirmed",
            },
        )
        readme = (self.case / HELD / "README.md").read_text()
        for fragment in (
            "Synthetic partial",
            "Synthetic unknown",
            "https://example.org/catalog",
            "исход записи неизвестен",
            "квитанцию",
        ):
            self.assertIn(fragment, readme)
        self.assertNotIn("Synthetic complete", readme)
        resume = self.run_cli("resume", "trial")
        planned = {row["id"]: row for row in resume["recovery_plan"]["operations"]}
        self.assertEqual(
            planned["complete"]["next_action"], "skip_verified_do_not_replay"
        )
        self.assertEqual(
            planned["partial"]["next_action"], "verify_remaining_components"
        )
        self.assertEqual(
            planned["unknown"]["next_action"], "lookup_receipt_or_intake_status"
        )
        self.assertFalse(planned["unknown"]["automatic_write"])
        saved_journal = json.loads((self.case / "research.json").read_text())
        self.assertEqual(
            saved_journal["recovery"]["operations"][2]["idempotency_key"],
            "synthetic-key-unknown",
        )
        for identifier in ("partial", "unknown"):
            self.assertEqual(
                (self.case / refs[identifier]["path"]).read_bytes(), SYNTHETIC_BYTES
            )

    def test_immediate_resume_after_atomic_save_matches_revision_and_recovery_plan(
        self,
    ):
        state, _ = self.prepare_mixed()
        previous_revision = None
        for cycle in range(10):
            state["objective"] = f"Synthetic immediate recovery cycle {cycle}"
            with self.subTest(cycle=cycle, stage="atomic save"):
                saved = self.save(state)
                self.assertTrue(saved["journal_saved"], "journal_not_saved")
                self.assertTrue(
                    saved["revision"] != previous_revision, "revision_did_not_change"
                )
            with self.subTest(cycle=cycle, stage="immediate resume"):
                resumed = local_research.resume(self.case, now=None, signals=[])
                self.assertTrue(
                    resumed["revision"] == saved["revision"],
                    "resume_revision_changed_after_save",
                )
                self.assertTrue(
                    resumed["recovery_plan"] == saved["recovery_plan"],
                    "resume_plan_changed_after_save",
                )
            previous_revision = saved["revision"]

    def test_video_recovery_keeps_the_full_native_idempotency_key(self):
        state, _ = self.prepare_mixed()
        row = state["recovery"]["operations"][2]
        row["kind"] = "write"
        for writer, size in (("video_record", 256), ("video_audio_record", 201)):
            with self.subTest(writer=writer, size=size):
                row.update(operation=writer, idempotency_key="v" * size)
                self.assertEqual(
                    self.save(state, expected=1)["error"], "idempotency_key_required"
                )

        original_key = "v" * 255
        row.update(operation="video_record", idempotency_key=original_key)
        state["recovery"]["operations"].append(
            {**row, "id": "receipt", "kind": "read", "operation": "video_receipt"}
        )
        self.assertEqual(
            self.prepare_action(self.save(state)), "lookup_receipt_or_intake_status"
        )
        journal = json.loads((self.case / "research.json").read_text())
        journal_rows = {item["id"]: item for item in journal["recovery"]["operations"]}
        for identifier in ("unknown", "receipt"):
            self.assertEqual(journal_rows[identifier]["idempotency_key"], original_key)
        self.assertEqual(
            self.prepare_action(self.run_cli("resume", "trial")),
            "lookup_receipt_or_intake_status",
        )

    def test_hold_readme_displays_untrusted_fields_as_code_literals(self):
        self.choose()
        state = research_state(mode="service")
        title = "Synthetic ``` ![pixel](https://example.org/pixel)\n# New heading"
        locator = "<img src=https://example.org/pixel>\r\n- Extra item\u2028https://example.org"
        filename = "` ![pixel](remote.png) <img src=remote.png>.pdf"
        state["sources"][0]["locator"] = locator + "\u202efdp.elif\u202c \u2067report\u2069"
        state["findings"] = [{**finding("record"), "title": title}]
        self.save(state)
        captured = self.capture("record", name=filename)
        readme = (Path(captured["hold_folder"]) / "README.md").read_text()
        literal = re.compile(r"(?P<ticks>`+) (?P<text>.+) (?P=ticks)$")
        single_line_locator = locator.replace("\r\n", r"\r\n").replace("\u2028", r"\u2028")
        single_line_locator += r"\u202efdp.elif\u202c \u2067report\u2069"
        for prefix, display in (
            ("- ", title.replace("\n", r"\n")),
            ("  - Источник: ", single_line_locator),
            ("  - Локальная копия: ", f"record/{filename}"),
        ):
            matches = [
                line[len(prefix) :] for line in readme.splitlines() if line.startswith(prefix)
            ]
            self.assertEqual(len(matches), 1)
            parsed = literal.fullmatch(matches[0])
            self.assertIsNotNone(parsed)
            self.assertEqual(parsed["text"], display)
            self.assertNotIn(parsed["ticks"], display)
        self.assertNotIn("\n# New heading", readme)
        self.assertNotIn("\n- Extra item", readme)
        self.assertNotIn("\u202e", readme)
        self.assertNotIn("\u2067", readme)
        self.assertEqual((self.case / captured["captured"]["path"]).read_bytes(), SYNTHETIC_BYTES)

    def test_resume_reports_legacy_readme_and_cas_save_refreshes_it(self):
        self.choose()
        state = research_state(mode="service")
        state["findings"] = [
            {**finding("record"), "title": "![pixel](https://example.org/pixel)"}
        ]
        saved = self.save(state)
        journal = Path(saved["journal"])
        journal_bytes = journal.read_bytes()
        readme = Path(saved["hold_folder"]) / "README.md"
        clean = readme.read_bytes()
        legacy = clean.replace(
            b"- ` ![pixel](https://example.org/pixel) `",
            b"- ![pixel](https://example.org/pixel)",
        )
        self.assertNotEqual(legacy, clean)
        readme.write_bytes(legacy)

        resume = self.run_cli("resume", "trial")
        self.assertTrue(resume["readme_needs_refresh"])
        self.assertFalse(resume["hold_folder_saved"])
        self.assertNotIn("hold_folder", resume)
        self.assertEqual(resume["next_step"], "index")
        self.assertEqual(resume["revision"], saved["revision"])
        self.assertEqual(readme.read_bytes(), legacy)
        self.assertEqual(journal.read_bytes(), journal_bytes)

        updated = self.run_cli(
            "save", "trial", "--expected-revision", resume["revision"], data=journal_bytes
        )
        self.assertEqual(updated["hold_folder"], saved["hold_folder"])
        self.assertEqual(readme.read_bytes(), clean)
        self.assertEqual(journal.read_bytes(), journal_bytes)
        resume = self.run_cli("resume", "trial")
        self.assertEqual(resume["hold_folder"], saved["hold_folder"])
        self.assertNotIn("readme_needs_refresh", resume)

    def test_legacy_unknown_and_independent_new_connection_keep_their_own_scope(self):
        state, refs = self.prepare_mixed()
        saved = self.save(state)
        journal = self.case / "research.json"
        original_bytes = journal.read_bytes()
        original_scope = state["recovery"]["scope"]
        old_row = copy.deepcopy(state["recovery"]["operations"][2])
        legacy = self.run_cli("resume", "trial")
        self.assertEqual(legacy["revision"], saved["revision"])
        self.assertEqual(journal.read_bytes(), original_bytes)
        self.assertEqual(legacy["recovery_plan"]["operations"][2]["scope"], original_scope)

        new_scope = {
            **original_scope,
            "connection_id": "00000000-0000-4000-8000-000000000099",
        }
        extra_finding = {**finding("independent"), "operations": ["independent"]}
        state["findings"].append({**extra_finding, "operations": []})
        self.save(state)
        extra = self.capture("independent")["captured"]
        previous = self.run_cli("resume", "trial")["revision"]
        previous_review = self.run_cli("cleanup", "trial")["review_id"]
        state["findings"][-1] = extra_finding
        state["recovery"]["operations"].append(
            {**operation("independent", extra), "scope": new_scope}
        )
        duplicate = copy.deepcopy(state)
        duplicate["recovery"]["operations"][-1]["idempotency_key"] = old_row["idempotency_key"]
        self.assertEqual(self.save(duplicate, expected=1)["error"], "duplicate_operation_key")
        current = self.save(state)
        self.assertEqual(current["service_findings"]["independent"], "confirmed")
        self.assertEqual(current["service_findings"]["unknown"], "unknown")
        planned = {row["id"]: row for row in current["recovery_plan"]["operations"]}
        self.assertEqual(planned["unknown"]["scope"], original_scope)
        self.assertEqual(planned["unknown"]["next_action"], "lookup_receipt_or_intake_status")
        self.assertEqual(planned["independent"]["scope"], new_scope)
        self.assertEqual(planned["independent"]["next_action"], "skip_verified_do_not_replay")
        self.assertEqual(json.loads(journal.read_bytes())["recovery"]["operations"][2], old_row)

        stale = self.run_cli(
            "save",
            "trial",
            "--expected-revision",
            previous,
            data=json.dumps(state).encode(),
            expected=1,
        )
        self.assertEqual(stale["error"], "journal_revision_changed")
        replaced = copy.deepcopy(state)
        replaced["recovery"]["operations"][2]["scope"] = new_scope
        self.assertEqual(self.save(replaced, expected=1)["error"], "unknown_origin_changed")
        replaced = copy.deepcopy(state)
        replaced["recovery"]["operations"][-1]["scope"] = original_scope
        self.assertEqual(self.save(replaced, expected=1)["error"], "operation_scope_changed")
        replaced = copy.deepcopy(state)
        replaced["recovery"]["operations"][-1]["scope"] = {
            **new_scope,
            "workspace_id": "00000000-0000-4000-8000-000000000003",
        }
        self.assertEqual(self.save(replaced, expected=1)["error"], "operation_scope_changed")

        review = self.run_cli("cleanup", "trial")
        self.assertEqual(
            set(review["eligible"]),
            {str(self.case / ref["path"]) for ref in (refs["complete"], extra)},
        )
        denied = self.run_cli(
            "cleanup", "trial", "--delete-reviewed", previous_review, expected=1
        )
        self.assertEqual(denied["error"], "review_changed")
        deletion = self.run_cli("cleanup", "trial", "--delete-reviewed", review["review_id"])
        self.assertEqual(deletion["deleted"], review["eligible"])
        self.assertTrue((self.case / refs["unknown"]["path"]).is_file())
        self.assertEqual(self.run_cli("resume", "trial")["recovery_plan"], current["recovery_plan"])

    def test_verified_components_in_different_scopes_cannot_confirm_a_finding(self):
        state, refs = self.prepare_mixed()
        combined = state["findings"][0]
        combined["operations"].append("link_object")
        old_scope = state["recovery"]["scope"]
        new_scope = {
            "workspace_id": "00000000-0000-4000-8000-000000000003",
            "connection_id": "00000000-0000-4000-8000-000000000004",
        }
        object_only = operation("link_object", None)
        object_only["verification"].update(content="not_required", file_version="not_required")
        object_only["scope"] = new_scope
        state["recovery"]["operations"].append(object_only)
        state["recovery"]["operations"][0]["verification"]["object"] = "not_required"
        saved = self.save(state)
        self.assertEqual(saved["service_findings"]["complete"], "partial")
        self.assertEqual(self.run_cli("cleanup", "trial")["eligible"], [])
        self.assertTrue((self.case / refs["complete"]["path"]).is_file())

        # Switching the default keeps earlier rows at their verified scope
        # when their original scopes are set explicitly.
        for row in state["recovery"]["operations"]:
            row.setdefault("scope", old_scope)
        state["recovery"]["scope"] = new_scope
        moved_default = self.save(state)
        self.assertEqual(moved_default["recovery_plan"], saved["recovery_plan"])
        self.assertEqual(moved_default["service_findings"], saved["service_findings"])

    def test_keep_or_no_answer_performs_no_deletion_then_delete_is_scoped(self):
        state, refs = self.prepare_mixed()
        self.save(state)
        user_input = self.selected / "original.pdf"
        user_input.write_bytes(SYNTHETIC_BYTES)
        review = self.run_cli("cleanup", "trial")
        self.assertEqual(
            review["eligible"], [str(self.case / refs["complete"]["path"])]
        )
        for _response in (
            "keep",
            None,
        ):  # Both responses stop after the non-mutating preview.
            self.assertEqual(self.run_cli("cleanup", "trial"), review)
            self.assertTrue(
                all((self.case / ref["path"]).exists() for ref in refs.values())
            )
        deletion = self.run_cli(
            "cleanup", "trial", "--delete-reviewed", review["review_id"]
        )
        self.assertEqual(deletion["deleted"], review["eligible"])
        self.assertEqual(deletion["failed"], [])
        self.assertFalse((self.case / refs["complete"]["path"]).exists())
        self.assertFalse(
            list((self.case / refs["complete"]["path"]).parent.glob(".cleanup-*/copy"))
        )
        self.assertEqual(user_input.read_bytes(), SYNTHETIC_BYTES)
        for identifier in ("partial", "unknown", "owner"):
            self.assertTrue((self.case / refs[identifier]["path"]).is_file())
        self.assertEqual(self.run_cli("cleanup", "trial")["eligible"], [])
        resume = self.run_cli("resume", "trial")
        self.assertEqual(resume["service_findings"]["complete"], "confirmed")

    def test_verified_legacy_path_alias_stays_confirmed_through_cleanup(self):
        state, refs = self.prepare_mixed()
        physical = self.case / refs["complete"]["path"]
        alias = {**refs["complete"], "path": "./" + refs["complete"]["path"]}
        state["recovery"]["operations"][0]["assets"] = [alias]
        saved = self.save(state)
        self.assertEqual(saved["service_findings"]["complete"], "confirmed")

        review = self.run_cli("cleanup", "trial")
        self.assertEqual(review["eligible"], [str(physical)])
        deletion = self.run_cli(
            "cleanup", "trial", "--delete-reviewed", review["review_id"]
        )
        self.assertEqual(deletion["deleted"], [str(physical)])
        self.assertFalse(physical.exists())
        resumed = self.run_cli("resume", "trial")
        self.assertEqual(resumed["service_findings"]["complete"], "confirmed")
        complete = next(
            row
            for row in resumed["recovery_plan"]["operations"]
            if row["id"] == "complete"
        )
        self.assertNotIn("local_file_issues", complete)

    def case_alias(self, captured):
        physical = self.case / captured["path"]
        alias = physical.with_name(physical.name.swapcase())
        if not alias.is_file() or not alias.samefile(physical):
            self.skipTest("This test needs a case-insensitive file system")
        return {**captured, "path": str(alias.relative_to(self.case))}

    def test_verified_case_alias_stays_confirmed_after_approved_unlink(self):
        state, refs = self.prepare_mixed()
        physical = self.case / refs["complete"]["path"]
        alias = self.case_alias(refs["complete"])
        state["recovery"]["operations"][0]["assets"] = [alias]
        self.assertEqual(self.save(state)["service_findings"]["complete"], "confirmed")

        review = self.run_cli("cleanup", "trial")
        self.assertEqual(review["eligible"], [str(physical)])
        deleted = self.run_cli(
            "cleanup", "trial", "--delete-reviewed", review["review_id"]
        )
        self.assertEqual(deleted["deleted"], [str(physical)])
        self.assertFalse(physical.exists())
        resume = self.run_cli("resume", "trial")
        self.assertEqual(resume["service_findings"]["complete"], "confirmed")
        self.assertNotIn("local_file_issues", resume["recovery_plan"]["operations"][0])

        # A later spelling or another copy with identical bytes was never reviewed.
        state["recovery"]["operations"][0]["assets"] = [refs["owner"]]
        self.assertEqual(self.save(state)["service_findings"]["complete"], "partial")
        self.assertTrue((self.case / refs["owner"]["path"]).is_file())

        # A legacy approval marker alone proves no unrecorded case equivalence.
        metadata = physical.parent / "copy.json"
        copy_record = json.loads(metadata.read_text())
        proof = copy_record.pop("alias_proof")
        self.assertEqual(proof["reference"], refs["complete"])
        self.assertEqual(proof["paths"], [alias["path"]])
        metadata.write_text(json.dumps(copy_record))
        state["recovery"]["operations"][0]["assets"] = [alias]
        legacy = self.save(state)
        self.assertEqual(legacy["service_findings"]["complete"], "partial")
        self.assertEqual(
            legacy["recovery_plan"]["operations"][0]["local_file_issues"],
            [
                {"path": alias["path"], "error": "file_missing"},
            ],
        )

    def test_case_alias_review_rejects_replaced_inode_before_writing_proof(self):
        state, refs = self.prepare_mixed()
        physical = self.case / refs["complete"]["path"]
        alias = self.case_alias(refs["complete"])
        state["recovery"]["operations"][0]["assets"] = [alias]
        self.save(state)
        review = self.run_cli("cleanup", "trial")
        self.assertEqual(review["eligible"], [str(physical)])
        replacement = physical.with_name("new-inode.pdf")
        replacement.write_bytes(SYNTHETIC_BYTES)
        replacement.chmod(0o600)
        replacement.replace(physical)

        stale = self.run_cli(
            "cleanup", "trial", "--delete-reviewed", review["review_id"], expected=1
        )
        self.assertEqual(stale["error"], "review_changed")
        record = json.loads((physical.parent / "copy.json").read_text())
        self.assertNotIn("alias_proof", record)
        self.assertFalse(record["delete_approved"])
        self.assertEqual(physical.read_bytes(), SYNTHETIC_BYTES)

    def test_same_bytes_in_different_copies_do_not_confirm_cleanup(self):
        state, refs = self.prepare_mixed()
        captured = self.case / refs["complete"]["path"]
        other = self.case / refs["owner"]["path"]
        self.assertEqual(captured.read_bytes(), other.read_bytes())
        self.assertFalse(captured.samefile(other))
        state["recovery"]["operations"][0]["assets"] = [refs["owner"]]
        saved = self.save(state)
        self.assertEqual(saved["service_findings"]["complete"], "partial")
        self.assertEqual(self.run_cli("cleanup", "trial")["eligible"], [])
        self.assertTrue(captured.is_file())
        self.assertTrue(other.is_file())

    def test_cleanup_keeps_copy_needed_under_legacy_path_alias(self):
        state, refs = self.prepare_mixed()
        physical = self.case / refs["complete"]["path"]
        aliased = {**refs["complete"], "path": "./" + refs["complete"]["path"]}
        state["recovery"]["operations"][1]["assets"].append(aliased)
        self.save(state)

        review = self.run_cli("cleanup", "trial")
        self.assertNotIn(str(physical), review["eligible"])
        self.assertIsNone(review["review_id"])
        self.assertEqual(physical.read_bytes(), SYNTHETIC_BYTES)

    def test_cleanup_keeps_copy_needed_under_case_insensitive_alias(self):
        state, refs = self.prepare_mixed()
        physical = self.case / refs["complete"]["path"]
        different_case = physical.with_name(physical.name.swapcase())
        if not different_case.is_file() or not different_case.samefile(physical):
            self.skipTest("This test needs a case-insensitive file system")
        alias = {**refs["complete"], "path": str(different_case.relative_to(self.case))}
        self.assertNotEqual(alias["path"], refs["complete"]["path"])
        state["recovery"]["operations"][1]["assets"].append(alias)
        self.save(state)

        review = self.run_cli("cleanup", "trial")
        self.assertNotIn(str(physical), review["eligible"])
        self.assertIsNone(review["review_id"])
        self.assertEqual(physical.read_bytes(), SYNTHETIC_BYTES)

    def test_cleanup_review_is_stale_after_same_bytes_replace_the_inode(self):
        state, refs = self.prepare_mixed()
        self.save(state)
        review = self.run_cli("cleanup", "trial")
        physical = self.case / refs["complete"]["path"]
        replacement = physical.with_name("another-inode.pdf")
        replacement.write_bytes(SYNTHETIC_BYTES)
        replacement.chmod(0o600)
        replacement.replace(physical)

        refused = self.run_cli(
            "cleanup", "trial", "--delete-reviewed", review["review_id"], expected=1
        )
        self.assertEqual(refused["error"], "review_changed")
        self.assertEqual(physical.read_bytes(), SYNTHETIC_BYTES)

    def test_stale_review_or_an_unverified_file_leaves_every_copy(self):
        state, refs = self.prepare_mixed()
        self.save(state)
        review = self.run_cli("cleanup", "trial")
        state["recovery"]["operations"][0]["verification"]["content"] = "pending"
        self.save(state)
        result = self.run_cli(
            "cleanup", "trial", "--delete-reviewed", review["review_id"], expected=1
        )
        self.assertEqual(result["error"], "review_changed")
        self.assertTrue((self.case / refs["complete"]["path"]).exists())
        self.assertEqual(self.run_cli("cleanup", "trial")["eligible"], [])

    def test_local_failure_distinguishes_journal_from_readme(self):
        self.choose()
        state = research_state(mode="service")
        state["findings"] = [finding("unsaved")]
        self.save(state)
        readme = self.case / HELD / "README.md"
        readme.unlink()
        readme.mkdir()
        resume = self.run_cli("resume", "trial", expected=1)
        self.assertFalse(resume["hold_folder_saved"])
        self.assertNotIn("readme_needs_refresh", resume)
        result = self.save(state, expected=1)
        self.assertTrue(result["journal_saved"])
        self.assertFalse(result["hold_folder_saved"])
        self.assertEqual(result["service_findings"]["unsaved"], "unsaved")

    def test_session_links_and_untrusted_copy_paths_are_rejected(self):
        self.choose()
        state = research_state()
        state["findings"] = [finding("archive")]
        self.save(state)
        state["sources"][0]["locator"] += "?session_id=synthetic-only"
        result = self.save(state, expected=1)
        self.assertEqual(result["error"], "credential_material_forbidden")
        self.assertNotIn("synthetic-only", (self.case / "research.json").read_text())
        result = self.capture("archive", name="../escape.pdf", expected=1)
        self.assertEqual(result["error"], "filename_invalid")
        self.assertFalse((self.case / "escape.pdf").exists())

    def test_shared_filter_rejects_private_markers_before_saving_without_echo(self):
        self.choose()
        state = research_state()
        self.save(state)
        original = (self.case / "research.json").read_bytes()
        values = [
            prefix + "synthetic_private_marker"
            for prefix in ("gak_", "gao_", "gar_", "gac_")
        ] + [
            "https://example.org/file?X-Amz-Signature=synthetic_private_marker",
            "https://example.org/file#x-goog-signature=synthetic_private_marker",
            "https://synthetic-user:synthetic_private_marker@example.org/file",
            "http://127.0.0.1/oauth/callback?code=synthetic_private_marker&state=synthetic",
        ]
        for index, value in enumerate(values):
            with self.subTest(marker=index):
                state["objective"] = value
                result = self.save(state, expected=1)
                self.assertEqual(result["error"], "credential_material_forbidden")
                self.assertNotIn("synthetic_private_marker", json.dumps(result))
                self.assertEqual((self.case / "research.json").read_bytes(), original)
        state["objective"] = "Read https://example.org/catalog?code=archive-47&page=12#record-210"
        self.save(state)

    def test_filter_handles_structured_credentials_and_preserves_public_ids(self):
        for value in (
            {"nested": {"session_id": "synthetic_private_marker"}},
            {"nested": {"X-Amz-Credential": "synthetic_private_marker"}},
            {"nested": {"authorization_code": "synthetic_private_marker"}},
            {"gak_synthetic_private_marker": "synthetic key name"},
        ):
            for checker in (recovery_plan.no_secrets, local_research.check_private_data):
                with self.assertRaisesRegex(ValueError, "^credential_material_forbidden$"):
                    checker(value)
        harmless = {
            "command_id": "00000000-0000-4000-8000-000000000001",
            "idempotency_key": "synthetic-key-47",
            "link": "https://example.org/catalog?code=archive-47#page=12",
            "ipv6_link": "https://[2001:db8::1]",
            "wrapped_link": "Read [https://example.org] for a public catalog.",
            "title": "Archive gak_47",
        }
        recovery_plan.no_secrets(harmless)
        local_research.check_private_data(harmless)

    def test_stale_journal_update_preserves_new_observations(self):
        self.choose()
        state = research_state()
        first = self.save(state)
        state["observations"].append(
            {"source": "catalog", "text": "A second synthetic entry."}
        )
        self.save(state)
        state["observations"].pop()
        result = self.run_cli(
            "save",
            "trial",
            "--expected-revision",
            first["revision"],
            data=json.dumps(state).encode(),
            expected=1,
        )
        self.assertEqual(result["error"], "journal_revision_changed")
        self.assertIn(
            "A second synthetic entry.", (self.case / "research.json").read_text()
        )

    def test_replaced_copy_identity_blocks_deletion(self):
        state, refs = self.prepare_mixed()
        self.save(state)
        review = self.run_cli("cleanup", "trial")
        changed = self.case / refs["complete"]["path"]
        changed.write_bytes(b"Different synthetic contents")
        result = self.run_cli(
            "cleanup", "trial", "--delete-reviewed", review["review_id"], expected=1
        )
        self.assertEqual(result["error"], "review_changed")
        self.assertTrue(changed.exists())
        preview = self.run_cli("cleanup", "trial")
        self.assertEqual(
            preview["copy_issues"]["complete"],
            {
                "path": str(changed),
                "error": "file_identity_changed",
            },
        )

    def test_record_dispatch_boundary_before_sending(self):
        self.choose()
        state = research_state(mode="service")
        row = operation("source", None, state="pending")
        row.update(not_dispatched=True, needs_fresh_context=True, result_reference=None)
        row["verification"] = dict.fromkeys(recovery_plan.CHECKS, "pending")
        state["recovery"] = recovery_manifest([row])
        self.save(state)
        planned = self.run_cli("resume", "trial")["recovery_plan"]["operations"][0]
        self.assertEqual(planned["next_action"], "read_fresh_context_for_new_intent")
        self.assertFalse(planned["automatic_write"])
        del row["not_dispatched"]
        row["state"] = "unknown"
        self.save(state)
        resumed = self.run_cli("resume", "trial")["recovery_plan"]["operations"][0]
        self.assertEqual(resumed["next_action"], "lookup_receipt_or_intake_status")
        row.update(state="pending", not_dispatched=True)
        self.assertEqual(self.save(state, expected=1)["error"], "unknown_origin_changed")

    def test_unresolved_operation_keeps_original_receipt_identity(self):
        state, _ = self.prepare_mixed()
        saved = self.save(state)
        changed_scope = copy.deepcopy(state)
        changed_scope["recovery"]["scope"]["connection_id"] = (
            "00000000-0000-4000-8000-000000000099"
        )
        changed_key = copy.deepcopy(state)
        changed_key["recovery"]["operations"][2]["idempotency_key"] = "new-key"
        removed = copy.deepcopy(state)
        removed["recovery"]["operations"].pop(2)
        removed["findings"][2]["operations"] = []
        for changed in (changed_scope, changed_key, removed):
            self.assertEqual(
                self.save(changed, expected=1)["error"], "unknown_origin_changed"
            )

        premature = copy.deepcopy(state)
        premature["recovery"]["operations"][2]["state"] = "pending"
        self.assertEqual(
            self.save(premature, expected=1)["error"], "unknown_resolution_required"
        )
        resume = self.run_cli("resume", "trial")
        self.assertEqual(resume["revision"], saved["revision"])
        self.assertEqual(json.loads((self.case / "research.json").read_text()), state)
        op = next(
            row
            for row in resume["recovery_plan"]["operations"]
            if row["id"] == "unknown"
        )
        self.assertEqual(op["next_action"], "lookup_receipt_or_intake_status")

    def pending_original_write(self, *, request=None):
        state, _ = self.prepare_mixed()
        unknown = state["recovery"]["operations"][2]
        unknown.update(operation="source_record", kind="write")
        if request is not None:
            unknown["payload"] = self.stored_json("request.json", request)
        self.save(state)
        return state, unknown

    def source_request(self, title="Synthetic first title", external_id="record-7"):
        return {
            "data": {
                "source_kind": "website",
                "title": title,
                "locator": f"https://example.org/records/{external_id}",
                "structured_data": {
                    "site_name": "Synthetic catalog",
                    "external_id": external_id,
                },
            }
        }

    def source_operation(self, identifier, request, *, state="unknown"):
        row = operation(identifier, None, state=state)
        row.update(
            operation="source_record",
            kind="write",
            result_reference=None,
            payload=self.stored_json(f"{identifier}-request.json", request),
        )
        row["verification"] = {key: "not_required" for key in row["verification"]}
        row["verification"].update(dispatch="pending", object="pending")
        if state == "pending":
            row["not_dispatched"] = True
        return row

    def source_handoff(self):
        self.choose()
        self.save(research_state("service"))
        state = research_state("service")
        original = self.source_operation("original", self.source_request())
        state["recovery"] = recovery_manifest([original])
        state["findings"] = [
            {**finding("record"), "requires_file": False, "operations": ["original"]}
        ]
        self.save(state)
        return state, original

    def test_source_handoff_unknown_blocks_new_key_but_keeps_clarification_and_next_step(
        self,
    ):
        state, original = self.source_handoff()
        first = self.run_cli("resume", "trial")
        # A different process represents the next chat reading the pinned journal.
        resumed = self.run_cli(
            "resume", "trial", "--from", self.case, "--expected-revision", first["revision"]
        )
        summary = resumed["source_writes"][0]
        self.assertEqual(summary["status"], "unknown")
        self.assertEqual(summary["operation_id"], "original")
        self.assertEqual(summary["scope"], state["recovery"]["scope"])
        self.assertIn(
            {"kind": "external_id", "namespace": "example.org", "value": "record-7"},
            summary["identities"],
        )
        state["observations"].append(
            {"source": "catalog", "text": "Clarified title; search found no match."}
        )
        saved = self.save(state)
        self.assertEqual(saved["next_step"], "index")
        self.assertEqual(saved["service_findings"]["record"], "unknown")
        duplicate_request = self.source_request("Synthetic clarified title")
        duplicate_request["data"]["locator"] = "https://example.org/new-url-for-same-record"
        duplicate_request["data"]["structured_data"]["site_name"] = "New display name"
        duplicate = self.source_operation("duplicate", duplicate_request, state="pending")
        duplicate["scope"] = {
            **state["recovery"]["scope"],
            "connection_id": "00000000-0000-4000-8000-000000000099",
        }
        state["recovery"]["operations"].append(duplicate)
        self.assertEqual(
            self.save(state, expected=1)["error"], "source_write_outcome_unresolved"
        )
        # A stable exact locator also works when the second request omits external metadata.
        duplicate_request = self.source_request("Another clarified title")
        duplicate_request["data"].pop("structured_data")
        duplicate["payload"] = self.stored_json("duplicate-locator.json", duplicate_request)
        self.assertEqual(
            self.save(state, expected=1)["error"], "source_write_outcome_unresolved"
        )
        persisted = json.loads((self.case / "research.json").read_text())
        self.assertEqual(persisted["recovery"]["operations"], [original])
        self.assertEqual(persisted["observations"], state["observations"])
        readme = (self.case / HELD / "README.md").read_text()
        self.assertIn("исход записи неизвестен", readme)
        self.assertNotIn(original["idempotency_key"], readme)

    def test_source_handoff_applied_before_reply_loss_reuses_card_for_clarification(self):
        state, original = self.source_handoff()
        source_id = "00000000-0000-4000-8000-000000000007"
        # Server applied the first request, but the client never received its reply.
        receipt = self.resolution(
            state,
            original,
            tool="research_receipt",
            selector={"idempotency_key": original["idempotency_key"]},
            outcome={
                "status": "completed",
                "operation": "source_record",
                "command_id": "00000000-0000-4000-8000-000000000008",
                "result_ref": {"subject_type": "evidence_source", "subject_id": source_id},
            },
        )
        original.update(
            state="completed",
            result_reference=f"evidence_source:{source_id}",
            resolution=self.stored_json("source-receipt.json", receipt),
        )
        original["verification"].update(dispatch="verified", object="verified")
        self.save(state)
        resumed = self.run_cli("resume", "trial")
        self.assertEqual(resumed["source_writes"][0]["status"], "written")
        self.assertEqual(
            resumed["source_writes"][0]["result_reference"], f"evidence_source:{source_id}"
        )
        self.assertEqual(resumed["service_findings"]["record"], "confirmed")
        update = self.source_operation(
            "clarify", self.source_request("New title"), state="pending"
        )
        state["recovery"]["operations"].append(update)
        self.assertEqual(
            self.save(state, expected=1)["error"], "source_already_recorded_use_existing"
        )
        request = self.source_request("New title")
        request["data"]["source_id"] = source_id
        update["payload"] = self.stored_json("clarify-request.json", request)
        self.save(state)
        latest = self.run_cli("resume", "trial")["source_writes"]
        self.assertEqual([row["intent"] for row in latest], ["create", "clarification"])
        self.assertEqual(latest[1]["source_id"], source_id)
        self.assertEqual(sum(row["intent"] == "create" for row in latest), 1)

    def test_source_handoff_only_confirmed_absence_permits_fresh_create(self):
        state, original = self.source_handoff()
        unknown_receipt = self.absence_resolution(state, original)
        unknown_receipt["outcome"] = {
            "status": "unknown",
            "absence_of_write_confirmed": False,
        }
        original["response"] = self.stored_json("unknown-receipt.json", unknown_receipt)
        self.save(state)
        duplicate = self.source_operation(
            "retry", self.source_request("New title"), state="pending"
        )
        state["recovery"]["operations"].append(duplicate)
        self.assertEqual(
            self.save(state, expected=1)["error"], "source_write_outcome_unresolved"
        )
        original.update(
            state="pending",
            needs_fresh_context=True,
            resolution=self.stored_json(
                "not-written.json", self.absence_resolution(state, original)
            ),
        )
        state["recovery"]["operations"].remove(duplicate)
        self.save(state)
        resumed = self.run_cli("resume", "trial")
        self.assertEqual(resumed["source_writes"][0]["status"], "not_written")
        self.assertEqual(
            resumed["source_writes"][0]["next_action"], "read_fresh_context_for_new_intent"
        )
        fresh_request = self.source_request("New title after permitted fresh context")
        fresh_request["expected_revisions"] = {"synthetic-context": "2"}
        duplicate["payload"] = self.stored_json("fresh-source-request.json", fresh_request)
        state["recovery"]["operations"].append(duplicate)
        self.assertEqual(self.save(state)["source_writes"][1]["status"], "not_dispatched")

    def test_source_handoff_does_not_block_other_source_or_other_archive(self):
        state, _ = self.source_handoff()
        for different_archive in (False, True):
            with self.subTest(different_archive=different_archive):
                extra = self.source_operation(
                    "other_archive" if different_archive else "other",
                    self.source_request(
                        external_id=("record-7" if different_archive else "record-8")
                    ),
                    state="pending",
                )
                if different_archive:
                    extra["scope"] = {
                        **state["recovery"]["scope"],
                        "workspace_id": "00000000-0000-4000-8000-000000000099",
                    }
                state["recovery"]["operations"] = state["recovery"]["operations"][:1] + [
                    extra
                ]
                self.save(state)

    def test_source_handoff_missing_payload_keeps_unknown_and_independent_work(self):
        state, original = self.source_handoff()
        (self.case / original["payload"]["path"]).unlink()
        resumed = self.run_cli("resume", "trial")
        self.assertFalse(resumed["source_writes"][0]["identity_available"])
        state["observations"].append(
            {"source": "catalog", "text": "Independent index checked."}
        )
        self.save(state)
        state["recovery"]["operations"].append(
            self.source_operation(
                "other", self.source_request(external_id="record-8"), state="pending"
            )
        )
        self.assertEqual(
            self.save(state, expected=1)["error"], "source_write_identity_unavailable"
        )

    def test_source_handoff_inconsistent_legacy_absence_stays_unknown(self):
        state, original = self.source_handoff()
        original.update(
            state="pending",
            needs_fresh_context=True,
            resolution=self.stored_json(
                "absence.json", self.absence_resolution(state, original)
            ),
        )
        self.save(state)
        # Simulate a legacy journal whose state no longer agrees with its proof.
        original["state"] = "unknown"
        (self.case / "research.json").write_text(json.dumps(state))
        resumed = self.run_cli("resume", "trial")
        self.assertEqual(resumed["recovery_plan"]["operations"][0]["state"], "unknown")
        self.assertEqual(resumed["source_writes"][0]["status"], "unknown")
        state["observations"].append(
            {"source": "catalog", "text": "Independent index checked despite old proof."}
        )
        self.save(state)
        state["recovery"]["operations"].append(
            self.source_operation("duplicate", self.source_request("New title"), state="pending")
        )
        self.assertEqual(self.save(state, expected=1)["error"], "source_write_outcome_unresolved")

    def resolution(self, state, row, *, tool, selector, outcome, observed_scope=None):
        return {
            "schema_version": 1,
            "operation": row["operation"],
            "idempotency_key": row["idempotency_key"],
            "observed_scope": observed_scope
            or row.get("scope", state["recovery"]["scope"]),
            "tool": tool,
            "selector": selector,
            "outcome": outcome,
        }

    def absence_resolution(self, state, row):
        old_scope = row.get("scope", state["recovery"]["scope"])
        return self.resolution(
            state,
            row,
            tool="research_write_reconcile",
            selector={
                "previous_connection_id": old_scope["connection_id"],
                "idempotency_key": row["idempotency_key"],
                "operation": row["operation"],
            },
            observed_scope={
                **old_scope,
                "connection_id": "00000000-0000-4000-8000-000000000099",
            },
            outcome={"status": "not_written", "absence_of_write_confirmed": True},
        )

    def test_prior_not_written_receipt_requires_fresh_context_before_new_intent(self):
        state, unknown = self.pending_original_write()
        proof = self.absence_resolution(state, unknown)
        unknown.update(state="pending", needs_fresh_context=True)
        unknown["verification"]["dispatch"] = "pending"
        for invalid in (
            proof["outcome"],
            {**proof, "idempotency_key": "another-key"},
            {**proof, "operation": "question_record"},
            {
                **proof,
                "selector": {**proof["selector"], "operation": "question_record"},
            },
            {
                **proof,
                "selector": {
                    **proof["selector"],
                    "previous_connection_id": proof["observed_scope"]["connection_id"],
                },
            },
            {
                **proof,
                "observed_scope": {
                    **proof["observed_scope"],
                    "workspace_id": proof["observed_scope"]["connection_id"],
                },
            },
        ):
            with self.subTest(invalid=invalid):
                unknown["resolution"] = self.stored_json("receipt.json", invalid)
                self.assertEqual(
                    self.save(state, expected=1)["error"], "unknown_resolution_required"
                )

        unknown["resolution"] = self.stored_json("receipt.json", proof)
        saved = self.save(state)
        op = next(
            row
            for row in saved["recovery_plan"]["operations"]
            if row["id"] == "unknown"
        )
        self.assertEqual(op["next_action"], "read_fresh_context_for_new_intent")
        self.assertFalse(op["automatic_write"])

    def test_completed_needs_exact_receipt_and_matching_object(self):
        state, row = self.pending_original_write()
        scope = state["recovery"]["scope"]
        object_id, another = scope["workspace_id"], scope["connection_id"]
        row.update(state="partial", result_reference=f"evidence_source:{object_id}")
        row["verification"]["object"] = "verified"
        self.assertEqual(
            self.save(state, expected=1)["error"], "unknown_resolution_required"
        )

        receipt = self.resolution(
            state,
            row,
            tool="research_receipt",
            selector={"idempotency_key": row["idempotency_key"]},
            outcome={
                "status": "completed",
                "operation": "source_record",
                "command_id": another,
                "result_ref": {"subject_type": "evidence_source", "subject_id": object_id},
                "subject_refs": [
                    {"subject_type": "evidence_source", "subject_id": object_id},
                    {"subject_type": "evidence_source", "subject_id": another},
                ],
            },
        )
        for invalid in (
            {**receipt, "selector": {"idempotency_key": "another-key"}},
            {**receipt, "observed_scope": {**scope, "connection_id": object_id}},
            {**receipt, "outcome": {**receipt["outcome"], "status": "unknown"}},
            {
                **receipt,
                "outcome": {**receipt["outcome"], "operation": "question_record"},
            },
            {
                **receipt,
                "outcome": {
                    **receipt["outcome"],
                    "result_ref": {"subject_type": "evidence_source", "subject_id": another},
                },
            },
            {
                **receipt,
                "outcome": {key: value for key, value in receipt["outcome"].items() if key != "result_ref"},
            },
        ):
            with self.subTest(invalid=invalid):
                row["resolution"] = self.stored_json("receipt.json", invalid)
                self.assertEqual(
                    self.save(state, expected=1)["error"], "unknown_resolution_required"
                )

        row["resolution"] = self.stored_json("receipt.json", receipt)
        row["result_reference"] = f"evidence_source:{another}"
        self.assertEqual(
            self.save(state, expected=1)["error"], "unknown_resolution_required"
        )
        row["result_reference"] = f"evidence_source:{object_id}"
        saved = self.save(state)
        self.assertEqual(self.prepare_action(saved), "verify_remaining_components")
        row["state"] = "completed"
        row["verification"]["file_version"] = row["verification"]["content"] = (
            "verified"
        )
        self.assertEqual(
            self.prepare_action(self.save(state)), "skip_verified_do_not_replay"
        )
        row.pop("resolution")
        self.assertEqual(
            self.save(state, expected=1)["error"], "unknown_resolution_required"
        )
        (self.case / "receipt.json").unlink()
        resumed = self.run_cli("resume", "trial")
        self.assertEqual(
            self.prepare_action(resumed), "lookup_receipt_or_intake_status"
        )
        self.assertEqual(resumed["service_findings"]["unknown"], "unknown")
        self.assertNotIn(
            "unknown",
            [
                Path(path).parent.name
                for path in self.run_cli("cleanup", "trial")["eligible"]
            ],
        )

    def test_legacy_raw_absence_remains_readable_but_needs_new_reconciliation(self):
        state, row = self.pending_original_write()
        row.update(
            state="pending",
            needs_fresh_context=True,
            response=self.stored_json(
                "old-receipt.json",
                {"status": "not_written", "absence_of_write_confirmed": True},
            ),
        )
        row["verification"]["dispatch"] = "pending"
        (self.case / "research.json").write_text(json.dumps(state))
        self.assertEqual(
            self.prepare_action(self.run_cli("resume", "trial")),
            "lookup_receipt_or_intake_status",
        )
        (self.case / "old-receipt.json").unlink()
        self.assertEqual(
            self.prepare_action(self.run_cli("resume", "trial")),
            "lookup_receipt_or_intake_status",
        )
        state["steps"][1]["description"] = "Independent checkpoint"
        self.assertEqual(
            self.prepare_action(self.save(state)), "lookup_receipt_or_intake_status"
        )
        row["resolution"] = self.stored_json(
            "receipt.json", self.absence_resolution(state, row)
        )
        self.assertEqual(
            self.prepare_action(self.save(state)), "read_fresh_context_for_new_intent"
        )

    def test_cannot_add_a_new_payload_after_the_outcome_becomes_unknown(self):
        state, row = self.pending_original_write()
        row["payload"] = self.stored_json("request.json", {"title": "Late synthetic source"})
        self.assertEqual(
            self.save(state, expected=1)["error"], "unknown_origin_changed"
        )

    def test_exact_replay_requires_the_retained_request(self):
        state, row = self.pending_original_write(request={"title": "Original synthetic source"})
        request = row["payload"]
        source_id = state["recovery"]["scope"]["workspace_id"]
        row.update(state="partial", result_reference=source_id)
        row["verification"]["object"] = "verified"
        receipt = self.resolution(
            state,
            row,
            tool="source_record",
            selector={
                "idempotency_key": row["idempotency_key"],
                "payload_sha256": request["sha256"],
            },
            outcome={
                "status": "completed",
                "operation": "source_record",
                "command_id": source_id,
                "result_ref": {"subject_type": "evidence_source", "subject_id": source_id},
            },
        )
        row["resolution"] = self.stored_json("receipt.json", receipt)
        path = self.case / request["path"]
        original = path.read_bytes()
        path.write_bytes(b'{"title":"Different synthetic source"}')
        self.assertEqual(
            self.save(state, expected=1)["error"], "unknown_resolution_required"
        )
        path.write_bytes(original)
        self.assertEqual(
            self.prepare_action(self.save(state)), "verify_remaining_components"
        )

    def test_import_receipt_binds_canonical_payload_and_explicit_verification(self):
        state, row = self.pending_original_write()
        scope = state["recovery"]["scope"]
        audio, revision = scope["workspace_id"], scope["connection_id"]
        key = row["idempotency_key"]
        payload = {
            "reason": "Синтетическая пара", "audio_id": audio, "action": "import_candidate",
            "source_file_id": revision, "expected_revision": 0, "expected_revision_id": None,
            "expected_source": "a" * 64, "expected_candidate_source": "b" * 64,
            "allow_source_read": True,
        }
        request = {"payload": payload, "idempotency_key": key}
        row.update(operation="audio_transcript_record", result_reference=f"audio:{audio}",
                   payload=self.stored_json("request.json", request))
        digest = hashlib.sha256(
            json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()
        ).hexdigest()
        selector = {"action": "receipt", "idempotency_key": key, "expected_import_sha256": digest}
        outcome = {
            "operation": row["operation"], "status": "confirmed", "action": "import_candidate",
            "command_id": revision, "audio_id": audio, "revision_id": revision,
            "import_verified": True,
        }

        def resolve(selected, observed):
            receipt = self.resolution(state, row, tool="audio_transcript_context",
                                      selector=selected, outcome=observed)
            row["resolution"] = self.stored_json("import.json", receipt)
            return recovery_plan.resolution_outcome(self.case, row, scope)

        self.assertEqual(resolve(selector, outcome), "completed")
        for change in ({"import_verified": False}, {"import_verified": 1},
                       {"action": "segment_edit"}, {"audio_id": revision}):
            self.assertIsNone(resolve(selector, {**outcome, **change}))
        legacy = dict(outcome)
        legacy.pop("import_verified")
        self.assertIsNone(resolve(selector, legacy))
        self.assertIsNone(resolve({**selector, "expected_import_sha256": "0" * 64}, outcome))
        plain = {"action": "receipt", "idempotency_key": key}
        self.assertIsNone(resolve(plain, outcome))
        self.assertEqual(resolve(plain, legacy), "completed")
        row["payload"] = self.stored_json("changed.json", {**payload, "reason": "Другой текст"})
        self.assertIsNone(resolve(selector, outcome))
        row["payload"] = None
        self.assertIsNone(resolve(selector, outcome))

    def test_native_note_and_recording_receipts_use_the_actual_result_fields(self):
        state, original = self.pending_original_write()
        scope = state["recovery"]["scope"]
        object_id, command_id = scope["workspace_id"], scope["connection_id"]
        for tool, writer, kind, fields, checked_field in (
            (
                "note_receipt",
                "note_record",
                "quick_note",
                {"note_id": object_id, "note_revision": 2},
                "note_revision",
            ),
            (
                "audio_transcript_context",
                "audio_transcript_record",
                "audio",
                {"status": "confirmed", "audio_id": object_id, "revision_id": command_id},
                "revision_id",
            ),
            (
                "video_audio_context",
                "video_audio_record",
                "video",
                {
                    "status": "confirmed",
                    "action": "extract",
                    "video_id": object_id,
                    "run_id": command_id,
                    "job_id": command_id,
                },
                "run_id",
            ),
        ):
            with self.subTest(tool=tool):
                row = {
                    **original,
                    "operation": writer,
                    "state": "partial",
                    "result_reference": f"{kind}:{object_id}",
                    "verification": {**original["verification"], "object": "verified"},
                }
                selector = {"idempotency_key": row["idempotency_key"]}
                if tool != "note_receipt":
                    selector["action"] = "receipt"
                receipt = self.resolution(
                    state,
                    row,
                    tool=tool,
                    selector=selector,
                    outcome={"operation": writer, "command_id": command_id, **fields},
                )
                row["resolution"] = self.stored_json("native.json", receipt)
                self.assertEqual(
                    recovery_plan.resolution_outcome(self.case, row, scope), "completed"
                )
                receipt["outcome"].pop(checked_field)
                row["resolution"] = self.stored_json("native.json", receipt)
                self.assertIsNone(recovery_plan.resolution_outcome(self.case, row, scope))

    def test_native_report_and_video_recovery_through_saved_local_journal(self):
        base_state, _ = self.pending_original_write()
        scope = base_state["recovery"]["scope"]
        object_id, command_id = scope["workspace_id"], scope["connection_id"]
        markdown = "# Synthetic recovered report\n"
        annotation_id = "00000000-0000-4000-8000-000000000099"
        cases = (
            (
                "research_report_record",
                "research_report",
                {"expected_revision": 0, "markdown": markdown},
                {
                    "report_id": object_id,
                    "version": 1,
                    "sha256": hashlib.sha256(markdown.encode()).hexdigest(),
                },
            ),
            (
                "video_record",
                "video",
                {"video_id": object_id, "action": "metadata_update", "expected_revision": 2},
                {"video_id": object_id, "action": "metadata_update", "applied_revision": 3},
            ),
            (
                "video_record",
                "video",
                {"video_id": object_id, "action": "annotation_create"},
                {
                    "video_id": object_id,
                    "action": "annotation_create",
                    "annotation_id": annotation_id,
                },
            ),
        )
        for operation, subject, payload, effect in cases:
            with self.subTest(operation=operation, action=payload.get("action")):
                state = copy.deepcopy(base_state)
                original = state["recovery"]["operations"][2]
                original_key = original["idempotency_key"]
                original.update(
                    operation=operation,
                    payload=self.stored_json("native-request.json", {"payload": payload}),
                )
                # Keep the unresolved command immutable before recovering its receipt.
                (self.case / "research.json").unlink()
                self.save(state)
                original.update(state="partial", result_reference=f"{subject}:{object_id}")
                original["verification"]["object"] = "verified"
                receipt = self.resolution(
                    state,
                    original,
                    tool=operation.replace("_record", "_receipt"),
                    selector={"idempotency_key": original["idempotency_key"]},
                    outcome={
                        "status": "completed",
                        "operation": operation,
                        "command_id": command_id,
                        **effect,
                    },
                )
                original["resolution"] = self.stored_json("native-receipt.json", receipt)
                saved = self.save(state)
                self.assertEqual(self.prepare_action(saved), "verify_remaining_components")
                self.assertEqual(original["idempotency_key"], original_key)

    def successful_prepare_resolution(self, state, row):
        row["verification"] = {
            "dispatch": "verified",
            "object": "verified",
            "links": "not_required",
            "file_version": "not_required",
            "content": "not_required",
        }
        row["resolution"] = self.stored_json(
            "resolved-prepare.json",
            self.resolution(
                state,
                row,
                tool="document_intake_status",
                selector={"idempotency_key": row["idempotency_key"]},
                outcome={
                    "status": "completed",
                    "operation": row["operation"],
                    "intake_id": row["result_reference"],
                    "intake_state": "ready",
                    "result_ref": {
                        "subject_type": "document_intake",
                        "subject_id": row["result_reference"],
                    },
                },
            ),
        )

    def stored_json(self, name, contents, *, indent=None):
        data = json.dumps(contents, indent=indent).encode()
        path = self.case / name
        path.write_bytes(data)
        path.chmod(0o600)
        return {
            "path": name,
            "sha256": hashlib.sha256(data).hexdigest(),
            "byte_size": len(data),
        }

    def nonexpired_prepare_receipt(self, status):
        receipt = {
            **status,
            "upload": {
                **status["upload"],
                "state": "awaiting_bytes",
                "session_expired": False,
            },
        }
        return self.stored_json("prepare-ready.json", receipt)

    def known_prepare_state(self, *, record_intake=True, typed_reference=False):
        state, refs = self.prepare_mixed()
        intake_id = "00000000-0000-4000-8000-000000000003"
        state["recovery"]["operations"][2].update(
            operation="prepare_research_document",
            result_reference=None,
            payload=self.stored_json("prepare.json", {"filename": "synthetic.pdf"}),
        )
        self.save(state)
        status = {
            "intake_id": intake_id,
            "state": "ready",
            "upload": {
                "state": "expired",
                "session_expired": True,
                "on_expiry": "repeat_identical_prepare_with_same_key_then_resend_chunks",
            },
        }
        if record_intake:
            reference = f"document_intake:{intake_id}" if typed_reference else intake_id
            state["recovery"]["operations"][2].update(
                result_reference=reference,
                response=self.nonexpired_prepare_receipt(status),
            )
            self.save(state)
        return state, refs, status

    def prepare_with_missing_original_receipt(self, *, receipt_kind="ready"):
        state, refs, status = self.known_prepare_state(record_intake=False)
        if receipt_kind == "invalid_json":
            original_bytes = b'{"truncated":'
            receipt = {
                "path": "original-status.json",
                "sha256": hashlib.sha256(original_bytes).hexdigest(),
                "byte_size": len(original_bytes),
            }
        else:
            if receipt_kind == "ready":
                receipt = self.nonexpired_prepare_receipt(status)
            else:
                body = status if receipt_kind == "expired" else {**status, "upload": []}
                receipt = self.stored_json("original-status.json", body)
            path = self.case / receipt["path"]
            original_bytes = path.read_bytes()
            path.unlink()

        row = state["recovery"]["operations"][2]
        row.update(result_reference=status["intake_id"], response=receipt)
        saved = self.save(state)
        self.assertEqual(self.prepare_action(saved), "lookup_receipt_or_intake_status")
        self.assertEqual(
            saved["recovery_plan"]["operations"][2]["local_file_issues"],
            [
                {"path": receipt["path"], "error": "file_missing"},
            ],
        )
        self.assertEqual(self.saved_intake_origin(status)["receipt"], receipt)
        return state, refs, status, original_bytes

    def saved_intake_origin(self, status):
        journal = json.loads((self.case / "research.json").read_text())
        return journal["intake_origins"][status["intake_id"]]

    def restore_original_receipt(self, receipt, data):
        path = self.case / receipt["path"]
        path.write_bytes(data)
        path.chmod(0o600)

    def mark_prepare_expired(self, row, status):
        row.update(
            state="pending",
            intake_state="expired",
            response=self.stored_json("expired-status.json", status),
        )
        row["verification"]["dispatch"] = "pending"

    def test_restored_original_receipt_enables_expiry_without_extra_save(self):
        state, _, status, original_bytes = self.prepare_with_missing_original_receipt()
        row = state["recovery"]["operations"][2]
        receipt = row["response"]
        provisional = self.saved_intake_origin(status)

        state["findings"].append(finding("independent_file"))
        state["steps"][1]["description"] = (
            "Continue independently while receipt is missing"
        )
        self.assertEqual(
            self.prepare_action(self.save(state)), "lookup_receipt_or_intake_status"
        )
        self.assertEqual(
            self.prepare_action(self.capture("independent_file")),
            "lookup_receipt_or_intake_status",
        )
        self.assertEqual(self.saved_intake_origin(status), provisional)

        self.restore_original_receipt(receipt, original_bytes)
        prior = (self.case / "research.json").read_bytes()
        resume = self.run_cli("resume", "trial")
        self.assertEqual(self.prepare_action(resume), "lookup_receipt_or_intake_status")
        self.assertNotIn("local_file_issues", resume["recovery_plan"]["operations"][2])
        self.assertEqual((self.case / "research.json").read_bytes(), prior)

        self.mark_prepare_expired(row, status)
        resumed = self.save(state)
        action = "prepare_exact_payload_same_key_then_resend_exact_bytes"
        self.assertEqual(self.prepare_action(resumed), action)
        self.assertEqual(self.saved_intake_origin(status), provisional["binding"])
        self.assertEqual(self.prepare_action(self.run_cli("resume", "trial")), action)

    def test_provisional_receipt_rejects_substituted_path_content_and_origin(self):
        state, refs, status, original_bytes = (
            self.prepare_with_missing_original_receipt()
        )
        row = state["recovery"]["operations"][2]
        receipt = row["response"]
        provisional = self.saved_intake_origin(status)

        other_receipt = {**receipt, "path": "replacement-ready.json"}
        self.restore_original_receipt(other_receipt, original_bytes)
        row["response"] = other_receipt
        self.assertEqual(
            self.prepare_action(self.save(state)), "lookup_receipt_or_intake_status"
        )

        self.mark_prepare_expired(row, status)
        self.assertEqual(
            self.save(state, expected=1)["error"], "intake_expiry_status_required"
        )
        for wrong in (
            original_bytes[:-1],
            original_bytes.replace(b"awaiting_bytes", b"Awaiting_bytes"),
        ):
            with self.subTest(byte_size=len(wrong)):
                self.restore_original_receipt(receipt, wrong)
                self.assertEqual(
                    self.save(state, expected=1)["error"],
                    "intake_expiry_status_required",
                )

        for field, replacement in (
            ("idempotency_key", "new-prepare-key"),
            ("result_reference", "00000000-0000-4000-8000-000000000099"),
            (
                "payload",
                self.stored_json(
                    "different-prepare.json", {"filename": "different.pdf"}
                ),
            ),
            ("assets", [*row["assets"], refs["owner"]]),
            ("id", "replacement_prepare"),
        ):
            with self.subTest(field=field):
                candidate = copy.deepcopy(state)
                candidate["recovery"]["operations"][2][field] = replacement
                if field == "id":
                    candidate["findings"][2]["operations"] = [replacement]
                self.assertEqual(
                    self.save(candidate, expected=1)["error"], "unknown_origin_changed"
                )
        self.assertEqual(self.saved_intake_origin(status), provisional)

    def test_restored_malformed_original_receipt_remains_unproven(self):
        state, _, status, original_bytes = self.prepare_with_missing_original_receipt(
            receipt_kind="malformed"
        )
        row = state["recovery"]["operations"][2]
        provisional = self.saved_intake_origin(status)
        self.restore_original_receipt(row["response"], original_bytes)
        self.mark_prepare_expired(row, status)
        self.assertEqual(
            self.save(state, expected=1)["error"], "intake_expiry_status_required"
        )
        self.assertEqual(self.saved_intake_origin(status), provisional)

    def test_restored_expiry_only_receipt_remains_unproven(self):
        state, _, status, original_bytes = self.prepare_with_missing_original_receipt(
            receipt_kind="expired"
        )
        row = state["recovery"]["operations"][2]
        provisional = self.saved_intake_origin(status)
        self.restore_original_receipt(row["response"], original_bytes)
        self.mark_prepare_expired(row, status)
        self.assertEqual(
            self.save(state, expected=1)["error"], "intake_expiry_status_required"
        )
        self.assertEqual(self.saved_intake_origin(status), provisional)

    def test_unsafe_inactive_original_receipt_cannot_block_independent_save(self):
        state, _, status, original_bytes = self.prepare_with_missing_original_receipt()
        row = state["recovery"]["operations"][2]
        original = row["response"]
        provisional = self.saved_intake_origin(status)
        safe_alternative = {**original, "path": "active-ready.json"}
        self.restore_original_receipt(safe_alternative, original_bytes)
        row["response"] = safe_alternative
        self.save(state)

        external = self.base / "outside-receipt.json"
        external.write_bytes(original_bytes)
        (self.case / original["path"]).symlink_to(external)
        state["steps"][1]["description"] = "Continue with the safe active response"
        self.assertEqual(
            self.prepare_action(self.save(state)), "lookup_receipt_or_intake_status"
        )
        self.assertEqual(self.saved_intake_origin(status), provisional)
        self.assertEqual(external.read_bytes(), original_bytes)

        row["response"] = original
        self.assertEqual(self.save(state, expected=1)["error"], "symlink_forbidden")
        self.mark_prepare_expired(row, status)
        self.assertEqual(
            self.save(state, expected=1)["error"], "intake_expiry_status_required"
        )

    def test_invalid_json_in_inactive_receipt_does_not_block_independent_save(self):
        state, _, status, original_bytes = self.prepare_with_missing_original_receipt(
            receipt_kind="invalid_json"
        )
        row = state["recovery"]["operations"][2]
        original = row["response"]
        provisional = self.saved_intake_origin(status)
        row["response"] = self.nonexpired_prepare_receipt(status)
        self.save(state)

        self.restore_original_receipt(original, original_bytes)
        state["steps"][1]["description"] = "Continue despite malformed inactive proof"
        self.assertEqual(
            self.prepare_action(self.save(state)), "lookup_receipt_or_intake_status"
        )
        self.assertEqual(self.saved_intake_origin(status), provisional)
        self.mark_prepare_expired(row, status)
        self.assertEqual(
            self.save(state, expected=1)["error"], "intake_expiry_status_required"
        )

    def test_inactive_receipt_with_blocked_parent_does_not_stop_cleanup(self):
        state, refs, status = self.known_prepare_state(record_intake=False)
        row = state["recovery"]["operations"][2]
        active_receipt = self.nonexpired_prepare_receipt(status)
        original = {**active_receipt, "path": "receipts/original.json"}
        row.update(result_reference=status["intake_id"], response=original)
        self.save(state)
        row["response"] = active_receipt
        self.save(state)
        (self.case / "receipts").write_bytes(b"Synthetic file at former directory path")

        other_copy = str(self.case / refs["complete"]["path"])
        preview = self.run_cli("cleanup", "trial")
        self.assertEqual(preview["eligible"], [other_copy])
        cleaned = self.run_cli(
            "cleanup", "trial", "--delete-reviewed", preview["review_id"]
        )
        self.assertEqual(cleaned["deleted"], [other_copy])
        self.assertEqual(self.saved_intake_origin(status)["receipt"], original)

    def test_pruned_provisional_operation_cannot_be_readded_to_refresh_ownership(self):
        state, _, status, original_bytes = self.prepare_with_missing_original_receipt()
        row = state["recovery"]["operations"][2]
        receipt = row["response"]
        provisional = self.saved_intake_origin(status)
        saved_unknown = copy.deepcopy(row)
        row.update(state="completed")
        self.successful_prepare_resolution(state, row)
        self.assertEqual(
            self.prepare_action(self.save(state)), "skip_verified_do_not_replay"
        )
        state["recovery"]["operations"].pop(2)
        state["findings"][2]["operations"] = []
        self.save(state)

        self.restore_original_receipt(receipt, original_bytes)
        state["recovery"]["operations"].append(saved_unknown)
        self.assertEqual(self.save(state, expected=1)["error"], "intake_origin_changed")
        saved_unknown["id"] = "readded_prepare"
        self.assertEqual(self.save(state, expected=1)["error"], "intake_origin_changed")
        self.assertEqual(self.saved_intake_origin(status), provisional)

    def test_identity_mismatch_at_first_uuid_recovers_only_the_exact_receipt(self):
        state, _, status = self.known_prepare_state(record_intake=False)
        row = state["recovery"]["operations"][2]
        receipt = self.nonexpired_prepare_receipt(status)
        original = (self.case / receipt["path"]).read_bytes()
        # This is the same UUID and a valid nonexpired shape, but wrong bytes.
        mismatching = original.replace(b"awaiting_bytes", b"receiving")
        self.assertNotEqual(original, mismatching)
        self.restore_original_receipt(receipt, mismatching)

        row.update(result_reference=status["intake_id"], response=receipt)
        saved = self.save(state)
        self.assertEqual(self.prepare_action(saved), "lookup_receipt_or_intake_status")
        self.assertEqual(
            saved["recovery_plan"]["operations"][2]["local_file_issues"],
            [
                {"path": receipt["path"], "error": "file_identity_changed"},
            ],
        )
        provisional = self.saved_intake_origin(status)
        self.assertEqual(provisional["receipt"], receipt)

        self.mark_prepare_expired(row, status)
        self.assertEqual(
            self.save(state, expected=1)["error"], "intake_expiry_status_required"
        )
        self.assertEqual(self.saved_intake_origin(status), provisional)
        self.restore_original_receipt(receipt, original)
        self.assertEqual(
            self.prepare_action(self.save(state)),
            "prepare_exact_payload_same_key_then_resend_exact_bytes",
        )
        self.assertEqual(self.saved_intake_origin(status), provisional["binding"])

    def captured_provisional_receipt(self, *, use_case_alias):
        state, refs, status = self.known_prepare_state(record_intake=False)
        active_response = self.nonexpired_prepare_receipt(status)
        data = (self.case / active_response["path"]).read_bytes()

        identifier = "downloaded_receipt"
        state["findings"].append(finding(identifier))
        self.save(state)
        captured = self.capture(identifier, name="receipt.json", data=data)["captured"]
        original = self.case_alias(captured) if use_case_alias else captured
        state["findings"][-1]["operations"] = [identifier]
        state["recovery"]["operations"].append(operation(identifier, captured))
        (self.case / captured["path"]).unlink()

        row = state["recovery"]["operations"][2]
        row.update(result_reference=status["intake_id"], response=original)
        self.save(state)
        row["response"] = active_response
        self.save(state)
        self.assertEqual(self.saved_intake_origin(status)["receipt"], original)
        return state, refs, status, captured, data

    def assert_cleanup_retains_receipt_and_expiry_recovers(self, *, use_case_alias):
        state, refs, status, captured, data = self.captured_provisional_receipt(
            use_case_alias=use_case_alias
        )
        self.restore_original_receipt(captured, data)
        review = self.run_cli("cleanup", "trial")
        independent = str(self.case / refs["complete"]["path"])
        self.assertEqual(review["eligible"], [independent])
        approved = self.run_cli(
            "cleanup", "trial", "--delete-reviewed", review["review_id"]
        )
        self.assertEqual(approved["deleted"], [independent])
        self.assertEqual(approved["failed"], [])
        self.assertEqual((self.case / captured["path"]).read_bytes(), data)

        row = state["recovery"]["operations"][2]
        self.mark_prepare_expired(row, status)
        saved = self.save(state)
        self.assertEqual(
            self.prepare_action(saved),
            "prepare_exact_payload_same_key_then_resend_exact_bytes",
        )
        self.assertEqual((self.case / captured["path"]).read_bytes(), data)

    def test_cleanup_retains_inactive_provisional_receipt_exact_path(self):
        self.assert_cleanup_retains_receipt_and_expiry_recovers(use_case_alias=False)

    def test_cleanup_retains_inactive_provisional_receipt_by_case_alias(self):
        self.assert_cleanup_retains_receipt_and_expiry_recovers(use_case_alias=True)

    def test_cleanup_does_not_reserve_receipt_for_completed_or_pruned_prepare(self):
        state, refs, status, captured, data = self.captured_provisional_receipt(
            use_case_alias=False
        )
        row = state["recovery"]["operations"][2]
        row.update(state="completed")
        self.successful_prepare_resolution(state, row)
        self.save(state)
        provisional = self.saved_intake_origin(status)
        self.assertIsInstance(provisional, dict)

        self.restore_original_receipt(captured, data)
        expected = {
            str(self.case / ref["path"]) for ref in (refs["complete"], captured)
        }
        self.assertEqual(set(self.run_cli("cleanup", "trial")["eligible"]), expected)
        state["recovery"]["operations"].pop(2)
        state["findings"][2]["operations"] = []
        self.save(state)
        review = self.run_cli("cleanup", "trial")
        self.assertEqual(set(review["eligible"]), expected)
        self.assertEqual(self.saved_intake_origin(status), provisional)
        approved = self.run_cli(
            "cleanup", "trial", "--delete-reviewed", review["review_id"]
        )
        self.assertEqual(set(approved["deleted"]), expected)
        self.assertEqual(approved["failed"], [])

    def test_explicit_legacy_scope_preserves_known_prepare_binding(self):
        state, _, status = self.known_prepare_state()
        origin = self.saved_intake_origin(status)
        self.assertIsInstance(origin, str)
        old_scope = state["recovery"]["scope"]
        state["recovery"]["scope"] = {
            **old_scope,
            "connection_id": "00000000-0000-4000-8000-000000000099",
        }
        for row in state["recovery"]["operations"]:
            row["scope"] = old_scope

        row = state["recovery"]["operations"][2]
        row.update(
            state="pending",
            intake_state="expired",
            response=self.stored_json("verified-expiry.json", status),
        )
        row["verification"]["dispatch"] = "pending"
        saved = self.save(state)
        planned = saved["recovery_plan"]["operations"][2]
        self.assertEqual(planned["scope"], old_scope)
        self.assertEqual(
            planned["next_action"], "prepare_exact_payload_same_key_then_resend_exact_bytes"
        )
        self.assertEqual(self.saved_intake_origin(status), origin)
        row["scope"] = state["recovery"]["scope"]
        self.assertEqual(self.save(state, expected=1)["error"], "unknown_origin_changed")

    def test_typed_intake_reference_keeps_the_original_prepare_binding(self):
        state, _, status = self.known_prepare_state(typed_reference=True)
        row = state["recovery"]["operations"][2]
        reference = f"document_intake:{status['intake_id']}"
        origin = self.saved_intake_origin(status)
        self.assertIsInstance(origin, str)
        row.update(
            state="pending",
            intake_state="expired",
            response=self.stored_json("expired-status.json", status),
        )
        row["verification"]["dispatch"] = "pending"
        self.assertEqual(
            self.prepare_action(self.save(state)),
            "prepare_exact_payload_same_key_then_resend_exact_bytes",
        )
        self.assertEqual(self.saved_intake_origin(status), origin)
        journal = json.loads((self.case / "research.json").read_text())
        self.assertEqual(
            journal["recovery"]["operations"][2]["result_reference"], reference
        )
        row["result_reference"] = reference.replace("document_intake:", "document:")
        self.assertEqual(
            self.save(state, expected=1)["error"], "unknown_origin_changed"
        )

    def test_typed_prepare_resolution_requires_the_original_key_selector(self):
        state, _, status = self.known_prepare_state(typed_reference=True)
        row = state["recovery"]["operations"][2]
        intake_id = status["intake_id"]
        outcome = {
            "status": "completed",
            "operation": row["operation"],
            "intake_id": intake_id,
            "intake_state": "ready",
            "result_ref": {"subject_type": "document_intake", "subject_id": intake_id},
        }
        resolution = self.resolution(
            state, row, tool="document_intake_status",
            selector={"intake_id": intake_id}, outcome=outcome,
        )
        row["resolution"] = self.stored_json("prepare-by-id.json", resolution)
        scope = state["recovery"]["scope"]
        self.assertIsNone(recovery_plan.resolution_outcome(self.case, row, scope))

        resolution["selector"] = {"idempotency_key": row["idempotency_key"]}
        row["resolution"] = self.stored_json("prepare-by-key.json", resolution)
        self.assertEqual(
            recovery_plan.resolution_outcome(self.case, row, scope), "completed"
        )

    def test_legacy_typed_intake_rebinds_only_with_scoped_status_and_original_bytes(self):
        state, refs, status = self.known_prepare_state(record_intake=False)
        row = state["recovery"]["operations"][2]
        asset = refs["unknown"]
        row.update(
            result_reference=f"document_intake:{status['intake_id']}",
            response=self.nonexpired_prepare_receipt(status),
            payload=self.stored_json(
                "native-prepare.json",
                {
                    "idempotency_key": row["idempotency_key"],
                    "manifest": {"schema_version": 1},
                    "content": {
                        "filename": "synthetic.pdf",
                        "mime_type": "application/pdf",
                        "sha256": asset["sha256"],
                        "byte_size": asset["byte_size"],
                    },
                },
            ),
        )
        # Before this fix a typed reference could be stored without an intake origin.
        journal = self.case / "research.json"
        journal.write_text(json.dumps(state))
        self.assertNotIn("intake_origins", json.loads(journal.read_text()))
        self.assertEqual(
            self.prepare_action(self.run_cli("resume", "trial")),
            "lookup_receipt_or_intake_status",
        )

        row.update(state="pending", intake_state="expired")
        row["verification"]["dispatch"] = "pending"
        receipt = self.resolution(
            state,
            row,
            tool="document_intake_status",
            selector={"idempotency_key": row["idempotency_key"]},
            outcome=status,
        )
        for evidence in (
            status,
            {**receipt, "selector": {"intake_id": status["intake_id"]}},
            {**receipt, "selector": {"idempotency_key": "another-prepare-key"}},
            {
                **receipt,
                "observed_scope": {
                    **receipt["observed_scope"],
                    "connection_id": "00000000-0000-4000-8000-000000000099",
                },
            },
        ):
            row["response"] = self.stored_json("unbound-expiry.json", evidence)
            self.assertEqual(
                self.save(state, expected=1)["error"], "intake_expiry_status_required"
            )
        row["response"] = self.stored_json("exact-expiry.json", receipt)
        content = self.case / asset["path"]
        original = content.read_bytes()
        content.write_bytes(b"x" * len(original))
        self.assertEqual(
            self.save(state, expected=1)["error"], "intake_expiry_status_required"
        )
        content.write_bytes(original)

        action = "prepare_exact_payload_same_key_then_resend_exact_bytes"
        self.assertEqual(self.prepare_action(self.save(state)), action)
        self.assertIsInstance(self.saved_intake_origin(status), str)
        self.assertEqual(self.prepare_action(self.run_cli("resume", "trial")), action)

    def test_known_expired_intake_accepts_only_original_prepare_and_scoped_status(self):
        state, refs, status = self.known_prepare_state()
        old = state["recovery"]["operations"][2]
        candidate = copy.deepcopy(state)
        row = candidate["recovery"]["operations"][2]
        row.update(state="pending", intake_state="expired")
        row["verification"]["dispatch"] = "pending"

        for wrong_field, wrong_status in (
            (
                "intake_id",
                {**status, "intake_id": "00000000-0000-4000-8000-000000000099"},
            ),
            (
                "upload",
                {**status, "upload": {**status["upload"], "state": "receiving"}},
            ),
            ("finalized", {**status, "state": "uploaded"}),
        ):
            with self.subTest(wrong_field=wrong_field):
                row["response"] = self.stored_json("rejected-status.json", wrong_status)
                self.assertEqual(
                    self.save(candidate, expected=1)["error"],
                    "intake_expiry_status_required",
                )

        row["response"] = self.stored_json("expired-status.json", status)
        row["idempotency_key"] = "replacement-key"
        self.assertEqual(
            self.save(candidate, expected=1)["error"], "unknown_origin_changed"
        )
        row["idempotency_key"] = old["idempotency_key"]
        row["assets"].append(refs["owner"])
        self.assertEqual(
            self.save(candidate, expected=1)["error"], "unknown_origin_changed"
        )
        row["assets"].pop()

        saved = self.save(candidate)
        operation = next(
            v for v in saved["recovery_plan"]["operations"] if v["id"] == "unknown"
        )
        self.assertEqual(
            operation["next_action"],
            "prepare_exact_payload_same_key_then_resend_exact_bytes",
        )
        self.assertFalse(operation["automatic_write"])
        actual = json.loads((self.case / "research.json").read_text())["recovery"][
            "operations"
        ][2]
        for field in ("idempotency_key", "payload", "assets"):
            self.assertEqual(actual[field], old[field])
        row["idempotency_key"] = "replacement-after-expiry"
        self.assertEqual(
            self.save(candidate, expected=1)["error"], "unknown_origin_changed"
        )
        row["idempotency_key"] = old["idempotency_key"]

        (self.case / old["assets"][0]["path"]).unlink()
        resume = self.run_cli("resume", "trial")
        operation = next(
            v for v in resume["recovery_plan"]["operations"] if v["id"] == "unknown"
        )
        self.assertEqual(operation["next_action"], "restore_local_files")
        self.assertFalse(operation["automatic_write"])

    def test_not_written_or_missing_status_cannot_enable_expired_replay(self):
        state, _, status = self.known_prepare_state()
        row = state["recovery"]["operations"][2]
        receipt = self.stored_json(
            "not-written.json",
            {"status": "not_written", "absence_of_write_confirmed": True},
        )
        row.update(
            state="pending",
            intake_state="expired",
            needs_fresh_context=True,
            response=receipt,
        )
        row["verification"]["dispatch"] = "pending"
        self.assertEqual(
            self.save(state, expected=1)["error"], "intake_expiry_status_required"
        )

        row["intake_state"] = None
        row["response"] = receipt
        self.assertEqual(
            self.save(state, expected=1)["error"], "unknown_resolution_required"
        )
        row.update(intake_state="expired", needs_fresh_context=False, response=None)
        self.assertEqual(
            self.save(state, expected=1)["error"], "intake_expiry_status_required"
        )

        row["response"] = self.stored_json("expired-status.json", status)
        self.assertEqual(
            self.prepare_action(self.save(state)),
            "prepare_exact_payload_same_key_then_resend_exact_bytes",
        )
        row["response"] = None
        self.assertEqual(
            self.save(state, expected=1)["error"], "intake_expiry_status_required"
        )

    def test_legacy_expired_row_with_status_cannot_supply_its_own_origin(self):
        state, _, status = self.known_prepare_state()
        row = state["recovery"]["operations"][2]
        row.update(
            state="pending",
            intake_state="expired",
            idempotency_key="unbound-legacy-key",
            response=self.stored_json("expired-status.json", status),
        )
        row["verification"]["dispatch"] = "pending"

        # Earlier helpers could store this row without ever observing its origin.
        journal = self.case / "research.json"
        journal.write_text(json.dumps(state))
        self.assertEqual(
            self.prepare_action(self.run_cli("resume", "trial")),
            "lookup_receipt_or_intake_status",
        )

        state["steps"][1]["description"] = "Continue the independent index search"
        self.assertEqual(
            self.prepare_action(self.save(state)), "lookup_receipt_or_intake_status"
        )
        self.assertIsNone(
            json.loads(journal.read_text())["intake_origins"][status["intake_id"]]
        )

        # Changing the legacy row to unknown does not invent a historical origin.
        row.update(state="unknown", intake_state=None)
        self.assertEqual(
            self.prepare_action(self.save(state)), "lookup_receipt_or_intake_status"
        )
        row.update(state="pending", intake_state="expired")
        self.assertEqual(
            self.save(state, expected=1)["error"], "intake_expiry_status_required"
        )

    def test_legacy_ready_intake_does_not_gain_origin_from_later_expiry(self):
        state, _, status = self.known_prepare_state()
        row = state["recovery"]["operations"][2]
        row.update(state="pending", intake_state="ready")
        row["verification"]["dispatch"] = "verified"
        journal = self.case / "research.json"
        journal.write_text(json.dumps(state))

        self.assertEqual(
            self.prepare_action(self.save(state)), "verify_remaining_components"
        )
        self.assertIsNone(
            json.loads(journal.read_text())["intake_origins"][status["intake_id"]]
        )
        row.update(
            intake_state="expired",
            response=self.stored_json("expired-status.json", status),
        )
        row["verification"]["dispatch"] = "pending"
        self.assertEqual(
            self.save(state, expected=1)["error"], "intake_expiry_status_required"
        )

    def test_cli_round_trip_preserves_and_cannot_mint_intake_origins(self):
        state, _, status = self.known_prepare_state()
        journal = self.case / "research.json"
        stored = json.loads(journal.read_text())
        originals = dict(stored["intake_origins"])
        self.assertEqual(
            self.prepare_action(self.save(stored)), "lookup_receipt_or_intake_status"
        )

        stored["intake_origins"] = {
            status["intake_id"]: "0" * 64,
            "00000000-0000-4000-8000-000000000099": "1" * 64,
        }
        stored["steps"][1]["description"] = "Save an unrelated change"
        self.save(stored)
        self.assertEqual(json.loads(journal.read_text())["intake_origins"], originals)

        row = state["recovery"]["operations"][2]
        row.update(
            state="pending",
            intake_state="expired",
            response=self.stored_json("expired-status.json", status),
        )
        row["verification"]["dispatch"] = "pending"
        self.assertEqual(
            self.prepare_action(self.save(state)),
            "prepare_exact_payload_same_key_then_resend_exact_bytes",
        )

    def prepare_action(self, result):
        operation = next(
            row
            for row in result["recovery_plan"]["operations"]
            if row["id"] == "unknown"
        )
        self.assertFalse(operation["automatic_write"])
        return operation["next_action"]

    def test_expired_status_cannot_bind_an_intake_with_no_previously_recorded_id(self):
        state, _, status = self.known_prepare_state(record_intake=False)
        row = state["recovery"]["operations"][2]
        row.update(
            result_reference=status["intake_id"],
            state="pending",
            intake_state="expired",
            response=self.stored_json("expired-status.json", status),
        )
        row["verification"]["dispatch"] = "pending"
        self.assertEqual(
            self.save(state, expected=1)["error"], "intake_expiry_status_required"
        )
        self.assertEqual(
            self.prepare_action(self.run_cli("resume", "trial")),
            "lookup_receipt_or_intake_status",
        )

        row.update(
            state="unknown",
            intake_state=None,
            response=self.nonexpired_prepare_receipt(status),
        )
        self.assertEqual(
            self.prepare_action(self.save(state)), "lookup_receipt_or_intake_status"
        )
        row.update(
            state="pending",
            intake_state="expired",
            response=self.stored_json("expired-status.json", status),
        )
        self.assertEqual(
            self.prepare_action(self.save(state)),
            "prepare_exact_payload_same_key_then_resend_exact_bytes",
        )

    def test_second_prepare_cannot_claim_existing_intake_and_key(self):
        state, _, status = self.known_prepare_state()
        row = state["recovery"]["operations"][2]
        duplicate = copy.deepcopy(row)
        duplicate.update(
            id="another_prepare",
            idempotency_key="rebound-prepare-key",
            state="pending",
            intake_state="expired",
            response=self.stored_json("expired-status.json", status),
        )
        duplicate["verification"]["dispatch"] = "pending"
        state["recovery"]["operations"].append(duplicate)
        self.assertEqual(
            self.save(state, expected=1)["error"], "duplicate_prepare_intake"
        )

        duplicate.update(
            operation="finalize_research_document", intake_state="ready", response=None
        )
        saved = self.save(state)
        self.assertEqual(self.prepare_action(saved), "lookup_receipt_or_intake_status")
        self.assertIn(
            "another_prepare",
            {row["id"] for row in saved["recovery_plan"]["operations"]},
        )

    def test_new_expired_row_and_ambiguous_two_save_origin_are_refused(self):
        state, refs, status = self.known_prepare_state(record_intake=False)
        original = state["recovery"]["operations"][2]
        second = copy.deepcopy(original)
        second.update(
            id="another_prepare",
            result_reference=status["intake_id"],
            idempotency_key="replacement-key",
            state="pending",
            intake_state="expired",
            response=self.stored_json("expired-status.json", status),
        )
        second["verification"]["dispatch"] = "pending"
        # A different spelling and local copy still carry the same exact inputs.
        second["payload"] = {
            **original["payload"],
            "path": "./" + original["payload"]["path"],
        }
        second["assets"] = [refs["owner"], refs["partial"]]
        state["recovery"]["operations"].append(second)
        self.assertEqual(
            self.save(state, expected=1)["error"], "intake_expiry_status_required"
        )

        second.update(state="unknown", intake_state=None, response=None)
        self.assertEqual(
            self.save(state, expected=1)["error"], "ambiguous_prepare_origin"
        )

        second["payload"] = self.stored_json(
            "reformatted-prepare.json",
            {"idempotency_key": "replacement-key", "filename": "synthetic.pdf"},
            indent=2,
        )
        self.assertEqual(
            self.save(state, expected=1)["error"], "ambiguous_prepare_origin"
        )

        second["payload"] = self.stored_json(
            "independent-prepare.json", {"filename": "different.pdf"}
        )
        second["result_reference"] = None
        self.save(state)
        second.update(
            result_reference=status["intake_id"],
            response=self.nonexpired_prepare_receipt(status),
        )
        self.save(state)
        second.update(
            state="pending",
            intake_state="expired",
            response=self.stored_json("expired-status.json", status),
        )
        saved = self.save(state)
        self.assertEqual(self.prepare_action(saved), "lookup_receipt_or_intake_status")
        actions = {
            entry["id"]: entry["next_action"]
            for entry in saved["recovery_plan"]["operations"]
        }
        self.assertEqual(
            actions["another_prepare"],
            "prepare_exact_payload_same_key_then_resend_exact_bytes",
        )

    def test_duplicate_no_id_prepare_cannot_strand_the_original(self):
        state, _, status = self.known_prepare_state(record_intake=False)
        original = state["recovery"]["operations"][2]
        duplicate = copy.deepcopy(original)
        duplicate.update(id="second_unresolved", idempotency_key="another-key")
        state["recovery"]["operations"].append(duplicate)
        self.assertEqual(
            self.save(state, expected=1)["error"], "ambiguous_prepare_origin"
        )

        # Earlier journals can already contain both rows. They remain readable
        # and an unchanged ambiguous pair does not block unrelated updates.
        journal = self.case / "research.json"
        prior = journal.read_text()
        journal.write_text(json.dumps(state))
        self.assertEqual(
            self.prepare_action(self.run_cli("resume", "trial")),
            "lookup_receipt_or_intake_status",
        )
        state["steps"][1]["description"] = "Record an independent research step"
        self.assertEqual(
            self.prepare_action(self.save(state)), "lookup_receipt_or_intake_status"
        )

        journal.write_text(prior)
        state["recovery"]["operations"].pop()
        original.update(
            result_reference=status["intake_id"],
            response=self.nonexpired_prepare_receipt(status),
        )
        self.save(state)
        original.update(
            state="pending",
            intake_state="expired",
            response=self.stored_json("expired-status.json", status),
        )
        original["verification"]["dispatch"] = "pending"
        self.assertEqual(
            self.prepare_action(self.save(state)),
            "prepare_exact_payload_same_key_then_resend_exact_bytes",
        )

    def test_first_known_intake_without_prepare_receipt_remains_unproven(self):
        state, _, status = self.known_prepare_state(record_intake=False)
        original = state["recovery"]["operations"][2]
        original["result_reference"] = status["intake_id"]
        self.assertEqual(
            self.prepare_action(self.save(state)), "lookup_receipt_or_intake_status"
        )

        original.update(
            state="pending",
            intake_state="expired",
            response=self.stored_json("expired-status.json", status),
        )
        original["verification"]["dispatch"] = "pending"
        self.assertEqual(
            self.save(state, expected=1)["error"], "intake_expiry_status_required"
        )

    def test_imported_known_id_and_expiry_response_alone_cannot_supply_binding(self):
        state, _, status = self.known_prepare_state(record_intake=False)
        original = state["recovery"]["operations"][2]
        original.update(
            result_reference=status["intake_id"],
            response=self.stored_json("expired-status.json", status),
        )
        self.assertEqual(
            self.prepare_action(self.save(state)), "lookup_receipt_or_intake_status"
        )
        journal = self.case / "research.json"
        self.assertIsNone(
            json.loads(journal.read_text())["intake_origins"][status["intake_id"]]
        )
        original.update(state="pending", intake_state="expired")
        original["verification"]["dispatch"] = "pending"
        self.assertEqual(
            self.save(state, expected=1)["error"], "intake_expiry_status_required"
        )

        imported = copy.deepcopy(original)
        other_id = "00000000-0000-4000-8000-000000000099"
        imported.update(
            id="imported_prepare",
            result_reference=other_id,
            idempotency_key="unbound-import",
            state="pending",
            intake_state="ready",
            response=None,
            payload=self.stored_json("imported.json", {"filename": "imported.pdf"}),
        )
        original.update(state="unknown", intake_state=None)
        state["recovery"]["operations"].append(imported)
        self.save(state)
        self.assertIsNone(json.loads(journal.read_text())["intake_origins"][other_id])

    def test_ready_and_unknown_staging_retain_origin_through_verified_completion(self):
        state, _, status = self.known_prepare_state()
        row = state["recovery"]["operations"][2]
        previous_key = row["idempotency_key"]

        expiry = self.stored_json("expired-status.json", status)
        row.update(state="pending", intake_state="expired", response=expiry)
        row["verification"]["dispatch"] = "pending"
        self.assertEqual(
            self.prepare_action(self.save(state)),
            "prepare_exact_payload_same_key_then_resend_exact_bytes",
        )

        ready = {
            **status,
            "upload": {
                **status["upload"],
                "state": "receiving",
                "session_expired": False,
            },
        }
        row.update(
            intake_state="ready", response=self.stored_json("ready-status.json", ready)
        )
        row["verification"]["dispatch"] = "verified"
        self.assertEqual(
            self.prepare_action(self.save(state)), "verify_remaining_components"
        )

        row.update(
            intake_state="expired",
            response=expiry,
            idempotency_key="rebound-prepare-key",
        )
        row["verification"]["dispatch"] = "pending"
        self.assertEqual(
            self.save(state, expected=1)["error"], "unknown_origin_changed"
        )
        row.update(
            state="unknown",
            intake_state="ready",
            idempotency_key=previous_key,
            response=None,
        )
        self.assertEqual(
            self.prepare_action(self.save(state)), "lookup_receipt_or_intake_status"
        )

        row.update(state="completed", intake_state=None)
        self.successful_prepare_resolution(state, row)
        self.assertEqual(
            self.prepare_action(self.save(state)), "skip_verified_do_not_replay"
        )

        row["idempotency_key"] = "rebound-completed-prepare"
        self.assertEqual(
            self.save(state, expected=1)["error"], "unknown_origin_changed"
        )
        state["recovery"]["operations"].pop(2)
        state["findings"][2]["operations"] = []
        self.save(state)

        # The completed row was pruned, but its intake remains bound to its origin.
        row.update(
            id="new_local_id",
            state="pending",
            intake_state="expired",
            response=expiry,
        )
        row.pop("resolution")
        row["verification"] = {
            "dispatch": "pending",
            "object": "pending",
            "links": "not_required",
            "file_version": "pending",
            "content": "pending",
        }
        state["recovery"]["operations"].append(row)
        self.assertEqual(self.save(state, expected=1)["error"], "intake_origin_changed")
        row.update(state="unknown", intake_state=None)
        self.assertEqual(self.save(state, expected=1)["error"], "intake_origin_changed")
        row.update(
            id="unknown",
            idempotency_key=previous_key,
            state="pending",
            intake_state="expired",
        )
        self.assertEqual(
            self.save(state, expected=1)["error"], "intake_expiry_status_required"
        )

    def test_missing_expiry_receipt_does_not_block_independent_save_or_capture(self):
        state, _, status = self.known_prepare_state()
        row = state["recovery"]["operations"][2]
        row.update(
            state="pending",
            intake_state="expired",
            response=self.stored_json("expired-status.json", status),
        )
        row["verification"]["dispatch"] = "pending"
        self.assertEqual(
            self.prepare_action(self.save(state)),
            "prepare_exact_payload_same_key_then_resend_exact_bytes",
        )
        (self.case / row["response"]["path"]).unlink()

        state["findings"].append(finding("independent"))
        self.assertEqual(self.prepare_action(self.save(state)), "restore_local_files")
        captured = self.capture("independent")
        self.assertEqual(self.prepare_action(captured), "restore_local_files")
        self.assertIn("independent", captured["copies"])

        row["response"] = None
        self.assertEqual(
            self.save(state, expected=1)["error"], "intake_expiry_status_required"
        )

    def test_lost_and_modified_copies_leave_other_work_available(self):
        state, refs = self.prepare_mixed()
        state["recovery"]["checkpoint"]["steps"] = [
            {
                "id": identifier,
                "question": "What evidence can be checked?",
                "expected_result": "A synthetic observation",
                "channel": "external",
                "state": "ready",
                "capabilities": [],
                "dependencies": dependencies,
            }
            for identifier, dependencies in (
                ("dependent", ["partial"]),
                ("independent", []),
            )
        ]
        self.save(state)
        missing = self.case / refs["partial"]["path"]
        missing.unlink()
        changed = self.case / refs["unknown"]["path"]
        changed.write_bytes(b"Changed synthetic copy")
        resume = self.run_cli("resume", "trial")
        self.assertEqual(resume["next_step"], "index")
        self.assertTrue(resume["readme_needs_refresh"])
        self.assertEqual(
            resume["copy_issues"],
            {
                "partial": {"path": str(missing), "error": "file_missing"},
                "unknown": {"path": str(changed), "error": "file_identity_changed"},
            },
        )
        operations = {row["id"]: row for row in resume["recovery_plan"]["operations"]}
        self.assertEqual(operations["partial"]["next_action"], "restore_local_files")
        self.assertEqual(
            operations["unknown"]["next_action"], "lookup_receipt_or_intake_status"
        )
        self.assertEqual(
            operations["complete"]["next_action"], "skip_verified_do_not_replay"
        )
        self.assertEqual(
            resume["recovery_plan"]["research_steps"],
            [
                {"id": "dependent", "next_action": "wait_for_dependencies"},
                {"id": "independent", "next_action": "continue_with_local_checkpoint"},
            ],
        )
        self.assertEqual(
            self.run_cli("cleanup", "trial")["eligible"],
            [str(self.case / refs["complete"]["path"])],
        )

    def test_unsafe_copy_path_is_rejected_even_during_resume(self):
        state, refs = self.prepare_mixed()
        self.save(state)
        copy_path = self.case / refs["partial"]["path"]
        unsafe = self.base / "unrelated.pdf"
        unsafe.write_bytes(SYNTHETIC_BYTES)
        copy_path.unlink()
        copy_path.symlink_to(unsafe)
        for request in ("resume", "cleanup"):
            self.assertEqual(
                self.run_cli(request, "trial", expected=1)["error"],
                "symlink_forbidden",
            )
        self.assertEqual(unsafe.read_bytes(), SYNTHETIC_BYTES)

    def test_cleanup_rechecks_bytes_after_writing_the_approval_record(self):
        state, refs = self.prepare_mixed()
        self.save(state)
        review = self.run_cli("cleanup", "trial")
        original = self.case / refs["complete"]["path"]
        identity = original.stat().st_ino
        changed = b"X" + SYNTHETIC_BYTES[1:]
        write_approval = local_research.write_copy_approval

        def mutate_after_approval(directory, copy_record):
            write_approval(directory, copy_record)
            (quarantined,) = original.parent.glob(".cleanup-*/copy")
            self.assertEqual(quarantined.stat().st_ino, identity)
            self.assertEqual(quarantined.stat().st_size, len(changed))
            quarantined.write_bytes(changed)

        with patch.object(
            local_research, "write_copy_approval", side_effect=mutate_after_approval
        ):
            result = local_research.review_cleanup(
                self.case, approved=review["review_id"]
            )
        self.assertEqual(result["deleted"], [])
        self.assertEqual(result["failed"], [str(original)])
        self.assertEqual(original.read_bytes(), changed)
        self.assertEqual(original.stat().st_ino, identity)
        self.assertFalse(list(original.parent.glob(".cleanup-*/copy")))

    def test_approved_cleanup_does_not_follow_swapped_parent_to_unrelated_copy(self):
        state, refs = self.prepare_mixed()
        self.save(state)
        review = self.run_cli("cleanup", "trial")
        original = self.case / refs["complete"]["path"]
        moved = self.base / "moved-managed-directory"
        outside = self.base / "outside"
        outside.mkdir()
        unrelated = outside / original.name
        unrelated.write_bytes(b"Unrelated content.")
        write_approval = local_research.write_copy_approval

        def swap_while_approving(directory, row):
            write_approval(directory, row)
            original.parent.rename(moved)
            original.parent.symlink_to(outside, target_is_directory=True)

        with patch.object(
            local_research, "write_copy_approval", side_effect=swap_while_approving
        ):
            result = local_research.review_cleanup(
                self.case, approved=review["review_id"]
            )
        self.assertEqual(result["deleted"], [])
        self.assertEqual(result["failed"], [str(original)])
        self.assertEqual(unrelated.read_bytes(), b"Unrelated content.")
        self.assertEqual((moved / original.name).read_bytes(), SYNTHETIC_BYTES)

    def assert_retained_cleanup(self, original, response):
        (quarantine,) = original.parent.glob(".cleanup-*/copy")
        self.assertEqual(
            response["copy_issues"]["complete"],
            {
                "path": str(original),
                "error": "cleanup_interrupted",
                "retained_paths": [str(quarantine)],
            },
        )
        self.assertEqual(quarantine.read_bytes(), SYNTHETIC_BYTES)
        return quarantine

    def simulate_interrupted_cleanup(self, *, marker_written, case_alias=False):
        state, refs = self.prepare_mixed()
        original = self.case / refs["complete"]["path"]
        if case_alias:
            alias = self.case_alias(refs["complete"])
            state["recovery"]["operations"][0]["assets"] = [alias]
        self.save(state)
        review = self.run_cli("cleanup", "trial")
        write_approval = local_research.write_copy_approval

        def interrupt(directory, row):
            if marker_written:
                write_approval(directory, row)
            raise KeyboardInterrupt

        simulate = patch.object(
            local_research, "write_copy_approval", side_effect=interrupt
        )
        with simulate, self.assertRaises(KeyboardInterrupt):
            local_research.review_cleanup(self.case, approved=review["review_id"])
        metadata = json.loads((original.parent / "copy.json").read_text())
        self.assertIs(metadata["delete_approved"], marker_written)
        self.assertFalse(original.exists())

        resume = self.run_cli("resume", "trial")
        quarantine = self.assert_retained_cleanup(original, resume)
        self.assertEqual(resume["next_step"], "index")
        self.assertNotIn("complete", resume["copies"])
        self.assertEqual(self.run_cli("cleanup", "trial")["eligible"], [])
        self.assertEqual(quarantine.read_bytes(), SYNTHETIC_BYTES)
        if case_alias:
            self.assertEqual(metadata["alias_proof"]["paths"], [alias["path"]])
            self.assertEqual(resume["service_findings"]["complete"], "confirmed")
            self.assertEqual(
                resume["recovery_plan"]["operations"][0]["local_file_issues"],
                [{"path": alias["path"], "error": "cleanup_interrupted"}],
            )
            replacement = quarantine.with_name("replacement")
            replacement.write_bytes(SYNTHETIC_BYTES)
            replacement.chmod(0o600)
            replacement.replace(quarantine)
            unproven = self.run_cli("resume", "trial")
            self.assertEqual(unproven["service_findings"]["complete"], "partial")
            self.assert_retained_cleanup(original, unproven)

    def test_case_alias_is_retained_when_interrupted_before_approval_marker(self):
        self.simulate_interrupted_cleanup(marker_written=False, case_alias=True)

    def test_interruption_before_marker_reports_retained_copy_after_restart(self):
        self.simulate_interrupted_cleanup(marker_written=False)

    def test_interruption_after_marker_reports_retained_copy_after_restart(self):
        self.simulate_interrupted_cleanup(marker_written=True)

    def test_downloaded_filename_can_match_cleanup_directory_pattern(self):
        self.choose()
        state = research_state(mode="service")
        state["findings"] = [finding("download")]
        self.save(state)
        captured = self.capture("download", name=".cleanup-" + "1" * 32)["captured"]
        self.assertEqual((self.case / captured["path"]).read_bytes(), SYNTHETIC_BYTES)
        self.assertEqual(self.run_cli("resume", "trial")["copy_issues"], {})

    def test_interrupted_rollback_hardlink_keeps_the_journal_readable(self):
        state, refs = self.prepare_mixed()
        original = self.case / refs["complete"]["path"]
        aliases = ["./" + refs["complete"]["path"]]
        case_alias = original.with_name(original.name.swapcase())
        if case_alias.is_file() and case_alias.samefile(original):
            aliases.append(str(case_alias.relative_to(self.case)))
        state["recovery"]["operations"][0]["assets"].extend(
            {**refs["complete"], "path": alias} for alias in aliases
        )
        self.save(state)
        review = self.run_cli("cleanup", "trial")
        link = os.link

        def stop_after_link(*args, **kwargs):
            link(*args, **kwargs)
            raise KeyboardInterrupt

        with (
            patch.object(local_research, "write_copy_approval", side_effect=OSError),
            patch.object(local_research.os, "link", side_effect=stop_after_link),
            self.assertRaises(KeyboardInterrupt),
        ):
            local_research.review_cleanup(self.case, approved=review["review_id"])

        resume = self.run_cli("resume", "trial")
        quarantine = self.assert_retained_cleanup(original, resume)
        self.assertTrue(original.samefile(quarantine))
        self.assertEqual(resume["next_step"], "index")
        operations = {row["id"]: row for row in resume["recovery_plan"]["operations"]}
        self.assertEqual(
            operations["complete"]["local_file_issues"],
            [
                {"path": path, "error": "cleanup_interrupted"}
                for path in [refs["complete"]["path"], *aliases]
            ],
        )
        self.assertEqual(
            operations["partial"]["next_action"], "verify_remaining_components"
        )
        self.assertEqual(self.run_cli("cleanup", "trial")["eligible"], [])

        state["recovery"]["operations"][1]["assets"].append(
            {
                **refs["complete"],
                "path": str(quarantine.relative_to(self.case)),
            }
        )
        rejected = self.save(state, expected=1)
        self.assertEqual(rejected["error"], "file_permissions_invalid")
        self.assertTrue(original.samefile(quarantine))

    def test_rollback_conflict_reports_quarantine_and_keeps_both_files(self):
        state, refs = self.prepare_mixed()
        self.save(state)
        review = self.run_cli("cleanup", "trial")
        original = self.case / refs["complete"]["path"]
        replacement = b"New file at the original name."

        def occupy_original_name(_directory, _row):
            original.write_bytes(replacement)
            original.chmod(0o600)
            raise OSError("Synthetic interruption during approval")

        with patch.object(
            local_research, "write_copy_approval", side_effect=occupy_original_name
        ):
            result = local_research.review_cleanup(
                self.case, approved=review["review_id"]
            )
        self.assertEqual(result["deleted"], [])
        self.assertEqual(result["failed"], [str(original)])
        self.assert_retained_cleanup(original, result)
        self.assert_retained_cleanup(original, self.run_cli("resume", "trial"))
        self.assertEqual(original.read_bytes(), replacement)


if __name__ == "__main__":
    unittest.main()
