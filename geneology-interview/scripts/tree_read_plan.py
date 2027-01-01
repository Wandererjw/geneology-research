"""Plan bounded person_context reads. No MCP client, filesystem writes or cache."""

import json
import sys
from collections import Counter


def _ids(items):
    if not isinstance(items, list) or any(
        not isinstance(item, str) or not item or len(item) > 256 for item in items
    ):
        raise ValueError
    return set(items)


def _blocked(row):
    return (
        row.get("hidden") is True
        or row.get("visible") is False
        or row.get("visibility") in ("denied", "hidden", "private")
        or row.get("status") in ("disputed", "rejected", "refuted")
    )


def _parents(person):
    """Follow only explicit, current parent endpoints of this child, never descendants."""
    for group in person.get("relationships", []):
        parent = group.get("adult_person_id")
        if (
            _blocked(group)
            or group.get("child_person_id") != person["id"]
            or parent == person["id"]
        ):
            continue
        if any(
            not _blocked(a)
            and a.get("working") is True
            and a.get("child_person_id") == person["id"]
            and a.get("adult_person_id") == parent
            and a.get("relationship_type")
            in {
                "parent_child_unspecified",
                "birth_parent",
                "biological_parent",
                "adoptive_parent",
            }
            and a.get("status") in {"unknown", "active"}
            and a.get("knowledge_kind")
            in {"imported", "documentary", "testimony", "indirect"}
            and a.get("verification_status") in {"unreviewed", "confirmed", "in_review"}
            for a in group.get("assertions", [])
        ):
            yield parent


def plan(data):
    """Ask for one layer at a time. A plan never constitutes authority to read."""
    narrator = data["narrator_id"]
    roots = _ids([narrator]) | _ids(data["candidate_ids"])
    unavailable = _ids(data.get("unavailable_ids", []))
    people = data.get("people", [])
    cards = {p["id"]: p for p in people}
    if len(cards) != len(people) or not cards.keys().isdisjoint(unavailable):
        raise ValueError
    for pid, person in cards.items():
        if _blocked(person):
            unavailable.add(pid)
    seen = set()
    pending = set()
    blocked = False
    for depth in range(3):
        layer = roots - seen
        if len(seen | layer) > 200:
            raise ValueError
        seen.update(layer)
        blocked |= bool(layer & unavailable)
        pending = layer - cards.keys() - unavailable
        if pending or depth == 2:
            break
        counts = Counter()
        for pid in sorted((layer & cards.keys()) - unavailable):
            parents = _ids(list(_parents(cards[pid])))
            if len(parents) > 2:
                blocked = True
                continue
            counts.update(parents)
        # Second-hop reads can only help when at least two distinct children
        # refer to that parent. Repeated copies of an edge do not count.
        roots = {pid for pid, n in counts.items() if depth == 0 or n > 1}
    return {"read_person_ids": sorted(pending), "depth": depth, "incomplete": blocked}


if __name__ == "__main__":
    try:
        raw = sys.stdin.buffer.read(2_000_001)
        if len(raw) > 2_000_000:
            raise ValueError
        print(json.dumps(plan(json.loads(raw)), separators=(",", ":")))
    except (ValueError, TypeError, AttributeError, KeyError, RecursionError):
        print('{"error":"invalid_input"}')
        sys.exit(2)
