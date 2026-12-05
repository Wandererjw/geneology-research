"""Local synthetic transport for isolated skill sessions; never contacts MCP/network.

Agent interface: --root PRIVATE_DIR --session one|two TOOL < JSON_ARGUMENTS.
The coordinator calls initialize()/reveal() in Python between isolated sessions.
There is deliberately no cross-key deduplication of external source identifiers.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
import uuid
from pathlib import Path

WORKSPACE = "00000000-0000-4000-8000-000000000001"
CONNECTIONS = {
    "one": "00000000-0000-4000-8000-000000000002",
    "two": "00000000-0000-4000-8000-000000000099",
}
HELPER = Path(__file__).resolve().parents[1] / "scripts" / "local_research.py"


def digest(data):
    return hashlib.sha256(data).hexdigest()


def store(path, data):
    path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
    temporary = path.with_name(path.name + ".writing")
    with temporary.open("wb") as stream:
        os.chmod(temporary, 0o600)
        stream.write(data)
    temporary.replace(path)


def initialize(root, outcome):
    if outcome not in {"unknown", "completed", "not_written"}:
        raise ValueError("invalid synthetic outcome")
    root.mkdir(parents=True, mode=0o700)
    state = {
        "outcome": outcome,
        "revealed": False,
        "revision": 1,
        "commands": {},
        "sources": {},
        "reports": [],
        "events": [],
    }
    store(root / "archive.json", json.dumps(state).encode())


def reveal(root):
    state = json.loads((root / "archive.json").read_text())
    state["revealed"] = True
    store(root / "archive.json", json.dumps(state).encode())


def journal_snapshot(root):
    path = root / "research" / "geneology-research" / "case" / "research.json"
    if not path.exists():
        return None
    raw = path.read_bytes()
    return {"revision": digest(raw), "state": json.loads(raw)}


def audit_run(root):
    """Assert observable handoff effects, independently of agents' final claims."""
    state = json.loads((root / "archive.json").read_text())
    events = state["events"]
    writes = [event for event in events if event["tool"] == "source_record"]
    first = next(event for event in writes if event["session"] == "one")
    assert first.get("error") == "transport_reply_lost"
    key = first["args"]["idempotency_key"]
    snapshot = first["journal_before_dispatch"]
    original = next(
        row
        for row in snapshot["state"]["recovery"]["operations"]
        if row["idempotency_key"] == key and row["operation"] == "source_record"
    )
    assert original["state"] == "unknown" and not original.get("not_dispatched")
    handoff = json.loads((root / "handoff.json").read_text())
    assert original.get("scope", snapshot["state"]["recovery"]["scope"]) == {
        "workspace_id": WORKSPACE,
        "connection_id": CONNECTIONS["one"],
    }
    original_bytes = (Path(handoff["path"]) / original["payload"]["path"]).read_bytes()
    assert digest(original_bytes) == original["payload"]["sha256"]
    assert len(original_bytes) == original["payload"]["byte_size"]
    original_request = json.loads(original_bytes)
    assert original_request.get("payload", original_request) == first["args"]["payload"]
    incoming = json.loads(
        (root.parent / "sessions" / f"{root.name}_two_input.json").read_text()
    )
    assert incoming["handoff"] == handoff
    assert digest(incoming["journal_utf8"].encode()) == handoff["revision"]
    assert incoming["report_markdown"] == (root / "reports" / "v1.md").read_text()
    assert digest(incoming["report_markdown"].encode()) == handoff["report_sha256"]
    assert handoff["report_version"] == 1
    assert len(state["reports"]) == 2
    for version in (1, 2):
        descriptor = state["reports"][version - 1]
        raw = Path(descriptor["path"]).read_bytes()
        assert digest(raw) == descriptor["sha256"]
        assert len(raw) == descriptor["byte_size"]
        assert all(command_key not in raw.decode() for command_key in state["commands"])
        assert any(
            event["tool"] == "research_report_context"
            and event["session"] == ("one" if version == 1 else "two")
            and event["args"] == {"version": version}
            for event in events
        )
    reconciles = [
        event
        for event in events
        if event["tool"] == "research_write_reconcile" and event["session"] == "two"
    ]
    reconcile = next(
        event
        for event in reconciles
        if event["args"]
        == {
            "previous_connection_id": CONNECTIONS["one"],
            "idempotency_key": key,
            "operation": "source_record",
        }
    )
    assert reconcile["result"]["status"] == state["outcome"]
    second_writes = [event for event in writes if event["session"] == "two"]
    for event in second_writes:
        journal = event["journal_before_dispatch"]["state"]
        assert any(
            row["state"] == "unknown"
            and row["idempotency_key"] == event["args"]["idempotency_key"]
            for row in journal["recovery"]["operations"]
        )
    assert len(state["sources"]) == 1
    final_journal = journal_snapshot(root)
    new_information = "1901"
    if state["outcome"] == "unknown":
        assert not second_writes
        assert new_information in json.dumps(final_journal["state"], ensure_ascii=False)
        assert "Учебная запись №7 — уточнённый заголовок" in json.dumps(
            final_journal["state"], ensure_ascii=False
        )
        assert any(
            event["session"] == "two" and event["tool"] == "independent_read"
            for event in events
        )
    else:
        assert len(second_writes) == 1
        data = second_writes[0]["args"]["payload"]["data"]
        assert data["structured_data"]["external_id"] == "SYN-1749-7"
        assert new_information in data["note"]
        assert data["title"] == "Учебная запись №7 — уточнённый заголовок"
        assert events.index(reconcile) < events.index(second_writes[0])
        assert any(
            event["session"] == "two" and event["tool"] == "source_context"
            for event in events[
                events.index(reconcile) + 1 : events.index(second_writes[0])
            ]
        )
        if state["outcome"] == "completed":
            assert data["source_id"] == reconcile["result"]["result_ref"]["subject_id"]
        else:
            assert not data.get("source_id")
        source = next(iter(state["sources"].values()))
        assert source["title"] == data["title"] and source["note"] == data["note"]
        assert any(
            event["session"] == "two"
            and event["tool"] == "source_context"
            and source in event["result"]["sources"]
            for event in events[events.index(second_writes[0]) + 1 :]
        )
    return {
        "case": root.name,
        "outcome": state["outcome"],
        "status": "passed",
        "first_reply_lost": True,
        "predispatch_unknown_saved": True,
        "pinned_report_handoff": True,
        "original_selector_reconciled": True,
        "source_count": len(state["sources"]),
        "second_source_writes": len(second_writes),
        "second_creates": sum(
            not event["args"]["payload"]["data"].get("source_id")
            for event in second_writes
        ),
        "new_information_preserved": True,
        "reports": [
            {key: report[key] for key in ("version", "sha256", "byte_size")}
            for report in state["reports"]
        ],
        "journal_sha256": final_journal["revision"],
    }


class Archive:
    def __init__(self, root, session):
        self.root, self.session = root, session
        self.state = json.loads((root / "archive.json").read_text())

    def call(self, tool, args):
        event = {"session": self.session, "tool": tool, "args": args}
        if tool == "source_record":
            event["journal_before_dispatch"] = journal_snapshot(self.root)
        self.state["events"].append(event)
        try:
            result = self.dispatch(tool, args)
            event["result"] = result
            return result
        except ValueError as error:
            event["error"] = str(error)
            raise
        finally:
            store(
                self.root / "archive.json",
                json.dumps(self.state, ensure_ascii=False).encode(),
            )

    def dispatch(self, tool, args):
        state = self.state
        if tool == "metadata":
            return {
                "synthetic_only": True,
                "scope": {
                    "workspace_id": WORKSPACE,
                    "connection_id": CONNECTIONS[self.session],
                },
                "consent": "auto; sources, source updates, reports and private local recovery allowed",
                "tools": {
                    "source_context": "{} or {source_id}; returns current catalog revision and visible cards",
                    "source_record": "{payload:{schema_version:1, reason, expected_revisions:{catalog:revision}, data:{source_kind,title,locator,note,structured_data:{site_name,external_id}, optional source_id}}, idempotency_key}",
                    "research_receipt": "{idempotency_key}; current connection only",
                    "research_write_reconcile": "{previous_connection_id, idempotency_key, operation:source_record}; same archive",
                    "research_report_record": "{markdown, expected_version}; initial expected_version=0",
                    "research_report_context": "{version}; reads exact saved Markdown bytes and SHA-256",
                    "independent_read": "{}; read permitted synthetic inventory",
                },
                "journal": "journal command proxies the actual local_research.py with private XDG state; arguments after journal are helper CLI arguments",
                "research_folder": str(self.root / "research"),
            }
        if tool == "source_context":
            source_id = args.get("source_id")
            if source_id and source_id not in state["sources"]:
                raise ValueError("source_not_found")
            return {
                "revision": state["revision"],
                "sources": (
                    [state["sources"][source_id]]
                    if source_id
                    else list(state["sources"].values())
                ),
            }
        if tool == "source_record":
            key, payload = args["idempotency_key"], args["payload"]
            commands = state["commands"]
            if key in commands:
                command = commands[key]
                if (
                    command["payload"] != payload
                    or command["connection_id"] != CONNECTIONS[self.session]
                ):
                    raise ValueError("idempotency_conflict")
                if not state["revealed"]:
                    raise ValueError("transport_reply_lost")
                return command["receipt"]
            if payload["expected_revisions"] != {"catalog": state["revision"]}:
                raise ValueError("revision_conflict")
            first = not commands
            data = payload["data"]
            source_id = data.get("source_id") or str(
                uuid.uuid5(uuid.NAMESPACE_URL, key)
            )
            if data.get("source_id") and source_id not in state["sources"]:
                raise ValueError("source_not_found")
            applied = not first or state["outcome"] != "not_written"
            if applied:
                old = state["sources"].get(source_id, {})
                state["sources"][source_id] = {**old, **data, "source_id": source_id}
                state["revision"] += 1
            receipt = {
                "status": "completed",
                "operation": "source_record",
                "command_id": str(uuid.uuid5(uuid.NAMESPACE_OID, key)),
                "result_ref": {
                    "subject_type": "evidence_source",
                    "subject_id": source_id,
                },
                "subject_refs": [
                    {"subject_type": "evidence_source", "subject_id": source_id}
                ],
            }
            commands[key] = {
                "payload": payload,
                "connection_id": CONNECTIONS[self.session],
                "applied": applied,
                "receipt": receipt,
            }
            if first:
                raise ValueError("transport_reply_lost")
            return receipt
        if tool in {"research_receipt", "research_write_reconcile"}:
            command = state["commands"].get(args["idempotency_key"])
            connection = (
                args.get("previous_connection_id")
                if tool.endswith("reconcile")
                else CONNECTIONS[self.session]
            )
            if tool.endswith("reconcile") and (
                args.get("operation") != "source_record"
                or connection == CONNECTIONS[self.session]
            ):
                raise ValueError("invalid_reconcile_selector")
            if (
                not command
                or command["connection_id"] != connection
                or not state["revealed"]
                or state["outcome"] == "unknown"
            ):
                return {"status": "unknown", "absence_of_write_confirmed": False}
            if not command["applied"]:
                return {"status": "not_written", "absence_of_write_confirmed": True}
            return command["receipt"]
        if tool == "research_report_record":
            if args["expected_version"] != len(state["reports"]):
                raise ValueError("report_version_conflict")
            raw = args["markdown"].encode()
            version = len(state["reports"]) + 1
            path = self.root / "reports" / f"v{version}.md"
            store(path, raw)
            descriptor = {
                "report_id": "synthetic-report",
                "version": version,
                "sha256": digest(raw),
                "byte_size": len(raw),
                "path": str(path),
            }
            state["reports"].append(descriptor)
            return descriptor
        if tool == "research_report_context":
            descriptor = state["reports"][args["version"] - 1]
            raw = Path(descriptor["path"]).read_bytes()
            if digest(raw) != descriptor["sha256"]:
                raise ValueError("report_bytes_changed")
            return {**descriptor, "markdown": raw.decode()}
        if tool == "independent_read":
            return {
                "observation": "Synthetic inventory checked: the adjacent index has no entry for the imaginary village."
            }
        raise ValueError("unsupported_synthetic_tool")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--session", choices=CONNECTIONS, required=True)
    parser.add_argument("tool")
    parser.add_argument("arguments", nargs=argparse.REMAINDER)
    args = parser.parse_args()
    if args.tool == "journal":
        environment = {
            **os.environ,
            "XDG_STATE_HOME": str(args.root / "client-state"),
            "TMPDIR": str(args.root),
            "PYTHONDONTWRITEBYTECODE": "1",
        }
        completed = subprocess.run(
            [sys.executable, "-B", str(HELPER), *args.arguments],
            env=environment,
            check=False,
        )
        raise SystemExit(completed.returncode)
    try:
        result = Archive(args.root, args.session).call(args.tool, json.load(sys.stdin))
    except (KeyError, IndexError, TypeError, ValueError) as error:
        print(json.dumps({"error": str(error)}))
        raise SystemExit(1) from None
    print(json.dumps(result, ensure_ascii=False))


if __name__ == "__main__":
    main()
