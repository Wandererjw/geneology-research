"""Synthetic behavioral checks; no live MCP/archive, secrets or family inputs."""

import copy
import hashlib
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "folder_intake.py"
spec = importlib.util.spec_from_file_location("folder_intake", SCRIPT)
intake = importlib.util.module_from_spec(spec)
with patch.object(sys, "path", [str(SCRIPT.parent), *sys.path]):
    spec.loader.exec_module(intake)
WORKSPACE = "00000000-0000-4000-8000-000000000001"
CONNECTION = "00000000-0000-4000-8000-000000000002"


class SyntheticArchive:
    """Small independent idempotent transport with persisted originals and readback."""

    def __init__(self):
        self.receipts = {}
        self.objects = {}
        self.allowed = True

    def call(self, operation, arguments, original=None, lose_reply=False):
        if not self.allowed:
            raise PermissionError("grant_revoked")
        key = arguments["idempotency_key"]
        if key in self.receipts:
            prior = self.receipts[key]
            assert prior["operation"] == operation and prior["arguments"] == arguments
            return prior["ref"]
        object_id = f"synthetic-{len(self.objects) + 1}"
        obj = {
            "id": object_id,
            "type": operation,
            "arguments": copy.deepcopy(arguments),
            "original": original,
        }
        self.objects[object_id] = obj
        ref = {
            "type": operation,
            "id": object_id,
            "url": f"https://synthetic.invalid/{object_id}",
        }
        self.receipts[key] = {
            "operation": operation,
            "arguments": copy.deepcopy(arguments),
            "ref": ref,
        }
        if lose_reply:
            raise TimeoutError("response_lost_after_commit")
        return ref

    def read(self, ref):
        if not self.allowed:
            raise PermissionError("grant_revoked")
        return self.objects[ref["id"]]


class FolderIntakeTests(unittest.TestCase):
    def setUp(self):
        # Respect the caller's TMPDIR on every machine, including symlink fixtures.
        self.temp = tempfile.TemporaryDirectory(prefix="synthetic-1302-")
        self.addCleanup(self.temp.cleanup)
        self.home = Path(self.temp.name).resolve()
        self.root = self.home / "chosen folder"
        self.root.mkdir()
        info = self.root.stat()
        self.state = {
            "version": 1,
            "root": str(self.root),
            "root_identity": [info.st_dev, info.st_ino],
            "workspace_id": WORKSPACE,
            "connection_id": CONNECTION,
            "mode": "direct",
            "files": {},
            "operations": {},
        }

    def file(self, path, data=b"synthetic"):
        target = self.root / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
        return target

    def begin(self, path, stage, operation, args, **kwargs):
        return intake.begin(
            self.state,
            path,
            stage,
            operation,
            args,
            workspace_id=WORKSPACE,
            connection_id=CONNECTION,
            **kwargs,
        )

    def test_mixed_nested_transfer_lost_response_resume_and_alias(self):
        originals = {
            "documents/scan.pdf": b"%PDF-1.4\n% synthetic unreadable scan\n%%EOF",
            "photos/front.png": b"synthetic photo bytes",
            "notes.md": "Учебная заметка: лицо не установлено".encode(),
            "tables/people.csv": b"name,year\nSynthetic,1901\n",
            "trees/tree.ged": b"0 HEAD\n1 SOUR SYNTHETIC\n0 TRLR\n",
            "odd/book.unknown": b"unparsed synthetic original",
        }
        for path, raw in originals.items():
            self.file(path, raw)
        self.file("duplicate/scan-copy.pdf", originals["documents/scan.pdf"])
        intake.inventory(self.state)
        self.assertEqual(len(self.state["files"]), 7)
        for path in self.state["files"]:
            intake.admit(self.state, path)
        archive = SyntheticArchive()
        canonical = "documents/scan.pdf"
        args = {
            "relative_path": canonical,
            "manifest": {"description": "synthetic", "provenance": canonical},
        }
        first = self.begin(canonical, "original", "save_research_document_file", args)
        key = first["arguments"]["idempotency_key"]
        with self.assertRaises(TimeoutError):
            archive.call(
                first["operation"],
                first["arguments"],
                originals[canonical],
                lose_reply=True,
            )
        self.assertEqual(first["status"], "unknown")
        # Simulate process restart from atomically persisted ledger.
        path = self.home / "ledger.json"
        intake.save(path, self.state)
        self.state = json.loads(path.read_text())
        intake.inventory(self.state)
        # Recover the actual receipt, read bytes, only then mark this part verified.
        ref = archive.receipts[key]["ref"]
        saved = archive.read(ref)["original"]
        self.assertEqual(
            hashlib.sha256(saved).hexdigest(), self.state["files"][canonical]["sha256"]
        )
        intake.finish(
            self.state,
            key,
            "verified",
            [{**ref, "sha256": hashlib.sha256(saved).hexdigest()}],
            "",
            "",
        )
        for source_path in (canonical, "duplicate/scan-copy.pdf"):
            repeated = self.begin(
                source_path, "original", "save_research_document_file", args
            )
            archive.call(
                repeated["operation"], repeated["arguments"], originals[canonical]
            )
            self.assertEqual(repeated["arguments"]["idempotency_key"], key)
        self.assertEqual(len(archive.objects), 1)
        # One source with both relative paths, plus one linked uncertain extraction.
        src_args = {
            "payload": {
                "data": {
                    "title": "Synthetic scan",
                    "note": "documents/scan.pdf; duplicate/scan-copy.pdf",
                }
            }
        }
        for stage, operation, payload in (
            ("source", "source_record", src_args),
            (
                "analysis",
                "submit_findings",
                {
                    "document_id": ref["id"],
                    "subject_id": None,
                    "subject_label": "неустановленное лицо",
                    "source_ref": ref["id"],
                },
            ),
        ):
            op = self.begin(canonical, stage, operation, payload)
            result = archive.call(operation, op["arguments"])
            self.assertEqual(archive.read(result)["arguments"], op["arguments"])
            intake.finish(
                self.state,
                op["arguments"]["idempotency_key"],
                "verified",
                [result],
                "",
                "",
            )
        intake.defer(
            self.state,
            canonical,
            "person_link",
            "identity_unresolved",
            "owner identification or independent source",
        )
        for path, original in originals.items():
            if path != canonical:
                # Current bridge accepts photo, unavailable other formats continue.
                if path.endswith(".png"):
                    op = self.begin(
                        path,
                        "original",
                        "save_research_document_file",
                        {"relative_path": path},
                    )
                    result = archive.call(op["operation"], op["arguments"], original)
                    self.assertEqual(archive.read(result)["original"], original)
                    intake.finish(
                        self.state,
                        op["arguments"]["idempotency_key"],
                        "verified",
                        [result],
                        "",
                        "",
                    )
                else:
                    intake.defer(
                        self.state,
                        path,
                        "original",
                        "original_not_saved:unsupported_transport",
                        "use published supported transport",
                    )
                intake.defer(
                    self.state,
                    path,
                    "analysis",
                    "reader_or_gedcom_confirmation_required",
                    "use type-specific reader or #1301 preview/confirm",
                )
        report = intake.summary(self.state)
        self.assertEqual(len(report["files"]), 7)
        for row in report["files"]:
            self.assertTrue(row["outcomes"] or row.get("deferred"))
        duplicate = next(
            row
            for row in report["files"]
            if row["relative_path"] == "duplicate/scan-copy.pdf"
        )
        self.assertEqual(duplicate["duplicate_candidates"], [canonical])
        self.assertEqual(len(duplicate["outcomes"]), 3)
        count = len(archive.objects)
        intake.inventory(self.state)
        for op in self.state["operations"].values():
            archive.call(op["operation"], op["arguments"])
        self.assertEqual(len(archive.objects), count)
        for path, raw in originals.items():
            self.assertEqual((self.root / path).read_bytes(), raw)

    def test_metadata_does_not_read_files_and_restricted_names_are_not_admitted(self):
        for name in (
            "raw_DNA.csv",
            "folder/genotype.txt",
            ".env",
            "credentials.json",
            "notes.md",
            "mystery.bin",
        ):
            self.file(name)
        with patch.object(
            intake.os,
            "read",
            side_effect=AssertionError("content read during inventory"),
        ):
            intake.inventory(self.state)
        for name in ("raw_DNA.csv", "folder/genotype.txt", ".env", "credentials.json"):
            self.assertEqual(
                self.state["files"][name]["blocked"], "restricted_metadata_do_not_read"
            )
            with self.assertRaisesRegex(ValueError, "not_admissible"):
                intake.admit(self.state, name)
        self.assertNotIn("admitted", self.state["files"]["mystery.bin"])

    def test_symlinks_special_files_and_changed_components_cannot_escape(self):
        outside = self.home / "outside"
        outside.mkdir()
        (outside / "private.txt").write_text("do not read")
        (self.root / "outside-link").symlink_to(outside, target_is_directory=True)
        (self.root / "file-link.txt").symlink_to(outside / "private.txt")
        os.mkfifo(self.root / "fifo")
        self.file("nested/safe.txt")
        intake.inventory(self.state)
        self.assertEqual(
            set(self.state["files"]),
            {"outside-link", "file-link.txt", "fifo", "nested/safe.txt"},
        )
        for name in ("outside-link", "file-link.txt", "fifo"):
            with self.assertRaisesRegex(ValueError, "not_admissible"):
                intake.admit(self.state, name)
        (self.root / "nested" / "safe.txt").unlink()
        (self.root / "nested").rmdir()
        (self.root / "nested").symlink_to(outside, target_is_directory=True)
        with self.assertRaises(OSError):
            intake.admit(self.state, "nested/safe.txt")
        for path in ("../outside/private.txt", str(outside / "private.txt")):
            with (
                self.assertRaisesRegex(ValueError, "invalid_relative"),
                intake.source_fd(self.state, path),
            ):
                self.fail("opened outside selected directory")

    def test_scope_modes_unknown_payload_change_and_current_server_rights(self):
        self.file("note.md")
        intake.inventory(self.state)
        intake.admit(self.state, "note.md")
        for mode, message in (("read_only", "read_only"), ("review", "not_approved")):
            self.state["mode"] = mode
            with self.assertRaisesRegex(ValueError, message):
                self.begin("note.md", "source", "source_record", {"payload": {}})
        self.state["mode"] = "review"
        op = self.begin(
            "note.md", "source", "source_record", {"payload": {}}, approved=True
        )
        with self.assertRaisesRegex(ValueError, "scope_changed"):
            intake.begin(
                self.state,
                "note.md",
                "source",
                "source_record",
                {},
                workspace_id=WORKSPACE,
                connection_id="different",
                approved=True,
            )
        with self.assertRaisesRegex(ValueError, "payload_changed"):
            self.begin(
                "note.md",
                "source",
                "source_record",
                {"payload": {"new": True}},
                approved=True,
            )
        with self.assertRaisesRegex(ValueError, "reconcile_or_preserve"):
            intake.defer(self.state, "note.md", "source", "skip", "new key")
        archive = SyntheticArchive()
        archive.allowed = False
        with self.assertRaises(PermissionError):
            archive.call(op["operation"], op["arguments"])
        self.assertFalse(archive.objects)
        self.assertEqual(op["status"], "unknown")
        with self.assertRaisesRegex(ValueError, "readback_refs"):
            intake.finish(
                self.state, op["arguments"]["idempotency_key"], "verified", [], "", ""
            )

    def test_source_change_retains_history_and_blocks_stale_dispatch(self):
        self.file("note.md", b"v1")
        intake.inventory(self.state)
        intake.admit(self.state, "note.md")
        old = self.begin("note.md", "source", "source_record", {})
        self.file("note.md", b"v2")
        with self.assertRaisesRegex(ValueError, "source_changed"):
            self.begin("note.md", "source", "source_record", {})
        intake.inventory(self.state)
        intake.admit(self.state, "note.md")
        new = self.begin("note.md", "source", "source_record", {})
        self.assertNotEqual(
            old["arguments"]["idempotency_key"], new["arguments"]["idempotency_key"]
        )
        self.assertEqual(len(self.state["operations"]), 2)
        self.assertEqual(
            self.state["files"]["note.md"]["previous_versions"],
            [{"sha256": old["sha256"]}],
        )
        (self.root / "note.md").unlink()
        intake.inventory(self.state)
        self.assertFalse(intake.summary(self.state)["files"][0]["present"])

    @unittest.skipUnless(sys.platform == "darwin", "uses macOS inherited ACL semantics")
    def test_private_journal_rejects_inherited_acl_before_writing(self):
        directory = self.home / "acl-journal"
        directory.mkdir(mode=0o700)
        path = directory / "state.json"
        subprocess.run(
            [
                "/bin/chmod",
                "+a",
                "everyone allow read,file_inherit,directory_inherit",
                str(directory),
            ],
            check=True,
        )
        try:
            self.assertEqual(directory.stat().st_mode & 0o777, 0o700)
            with (
                self.assertRaisesRegex(ValueError, "extended_acl_forbidden"),
                intake.ledger(path),
            ):
                self.fail("accepted readable journal directory")
            with self.assertRaisesRegex(ValueError, "extended_acl_forbidden"):
                intake.save(path, {"synthetic_private_payload": "not_written"})
            self.assertEqual(list(directory.iterdir()), [])
        finally:
            subprocess.run(["/bin/chmod", "-N", str(directory)], check=True)

    @unittest.skipUnless(sys.platform == "darwin", "uses macOS extended ACL semantics")
    def test_private_journal_rejects_acl_on_existing_file_and_lock(self):
        path = self.home / "state.json"
        intake.save(path, self.state)
        with intake.ledger(path):
            pass
        for target in (path, Path(str(path) + ".lock")):
            subprocess.run(
                ["/bin/chmod", "+a", "everyone allow read", str(target)], check=True
            )
            try:
                self.assertEqual(target.stat().st_mode & 0o777, 0o600)
                with (
                    self.assertRaisesRegex(ValueError, "extended_acl_forbidden"),
                    intake.ledger(path),
                ):
                    self.fail("accepted readable journal file")
            finally:
                subprocess.run(["/bin/chmod", "-N", str(target)], check=True)

    def test_new_temporary_file_acl_is_checked_before_private_payload_write(self):
        def reject_file_descriptor(target):
            if isinstance(target, int):
                self.assertEqual(os.fstat(target).st_size, 0)
            intake.require(not isinstance(target, int), "extended_acl_forbidden")

        with (
            patch.object(intake, "require_no_acl", side_effect=reject_file_descriptor),
            patch.object(
                intake,
                "canonical",
                side_effect=AssertionError("serialized before ACL validation"),
            ),
            self.assertRaisesRegex(ValueError, "extended_acl_forbidden"),
        ):
            intake.save(self.home / "state.json", self.state)
        self.assertFalse(list(self.home.glob(".folder-intake-*")))
        self.assertFalse((self.home / "state.json").exists())

    def test_cli_private_journal_resume_and_binding(self):
        self.assertIn(" ", self.root.name)
        self.file("nested/note.md")
        path = self.home / "state.json"

        def cli(*args):
            result = subprocess.run(
                [sys.executable, str(SCRIPT), "--state", str(path), *args],
                capture_output=True,
                check=False,
                text=True,
                env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
            )
            return result.returncode, json.loads(result.stdout)

        scan = [
            "scan",
            "--root",
            str(self.root),
            "--workspace-id",
            WORKSPACE,
            "--connection-id",
            CONNECTION,
            "--mode",
            "direct",
        ]
        self.assertEqual(cli(*scan)[0], 0)
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        self.assertEqual(cli("admit", "nested/note.md")[0], 0)
        args_file = self.home / "arguments.json"
        args_file.write_text('{"payload":{}}')
        begin = [
            "begin",
            "nested/note.md",
            "--stage",
            "source",
            "--operation",
            "source_record",
            "--arguments-file",
            str(args_file),
            "--workspace-id",
            WORKSPACE,
            "--connection-id",
            CONNECTION,
        ]
        first = cli(*begin)
        self.assertEqual(first[0], 0)
        self.assertEqual(cli(*scan)[0], 0)
        self.assertEqual(cli(*begin), first)
        changed = list(scan)
        changed[-1] = "review"
        self.assertEqual(cli(*changed)[0], 1)
        with self.assertRaisesRegex(ValueError, "private_state_directory"):
            self.home.chmod(0o755)
            with intake.ledger(path):
                self.fail("accepted public ledger")
        self.home.chmod(0o700)


if __name__ == "__main__":
    unittest.main()
