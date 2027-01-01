"""Bounded, read-only interview/tree candidate analysis (stdlib, Python 3.9+).

analyze accepts a minimal authorized person_context projection, never fetches
missing vertices, and returns suggestions, not identity or biological decisions.
Mention locator is (revision_id, ordinal); no opaque text is copied to output.
Optional ordinals are locators of already-extracted supporting utterances, not
instructions to merge mentions or infer missing names/dates. Dates must already
have been extracted: alternatives such as '20 or 21' are not ISO dates.

Only unique full-name candidates with compatible supplied dates enter paths.
The conservative spelling fallback requires a recognized exact given name,
one-edit surname component, and an identical full date for the same event.
Its small given-name vocabulary deliberately leaves unfamiliar names open.
All paths remain hypotheses, including working imported relationships.
"""

import calendar
import datetime
import json
import re
import sys
import unicodedata

MAX_BYTES = 2_000_000
MAX_PEOPLE = 200
MAX_MENTIONS = 1000
MAX_RELATIONSHIPS = 4000
MAX_ASSERTIONS = 8000
MAX_FINDINGS = 200
MAX_REFERENCES = 10000
MAX_CANDIDATES = 10000
PARENT_TYPES = frozenset(("parent_child_unspecified", "birth_parent",
                          "biological_parent", "adoptive_parent"))
GIVEN_NAMES = frozenset([
    "александр", "александра", "алексей", "анатолий", "андрей", "анна", "антонина", "аркадий", "борис",
    "валентина", "валентин", "валерий", "варвара", "василий", "вера", "виктор", "виктория", "виталий",
    "владимир", "владислав", "галина", "геннадий", "георгий", "григорий", "дарья", "дмитрий", "евгений",
    "евгения", "евдокия", "екатерина", "елена", "елизавета", "зинаида", "зоя", "иван", "игорь", "илья",
    "инна", "ирина", "кирилл", "клавдия", "константин", "ксения", "лев", "леонид", "лидия", "любовь",
    "людмила", "максим", "маргарита", "марина", "мария", "михаил", "надежда", "наталья", "николай",
    "нина", "оксана", "ольга", "павел", "петр", "пётр", "полина", "прасковья", "раиса", "роман",
    "светлана", "семен", "семён", "сергей", "софья", "станислав", "степан", "таисия", "тамара",
    "татьяна", "федор", "фёдор", "юлия", "юрий", "яков", "john", "mary", "james", "jane", "peter",
    "anna", "marina"
])
LABELS = frozenset(("урожд", "урожденная", "урождённая", "née", "nee", "born"))
MONTHS = {month.upper(): n for n, month in enumerate(calendar.month_abbr) if month}


def _require(condition, code):
    if not condition:
        raise ValueError(code)


def _identifier(value):
    return isinstance(value, str) and 0 < len(value) <= 256


def _revision(value):
    return type(value) is int and value >= 0


def _tokens(name):
    return set(re.findall(r"[^\W\d_]+", unicodedata.normalize("NFKC", name).casefold())) - LABELS


def _patronymic(token):
    return token.endswith(("ович", "евич", "овна", "евна", "ична", "инична")) or token in {"ильич", "кузьмич"}


def _full_name(tokens):
    given = tokens & GIVEN_NAMES
    return len(given) == 1 and bool(tokens - GIVEN_NAMES - {t for t in tokens if _patronymic(t)})


def _date(value, gedcom=False):
    """Exact calendar components only; qualified GEDCOM is unknown, never exact."""
    if value is None or value == "":
        return None
    _require(isinstance(value, str) and len(value) <= 128, "invalid_date")
    if re.fullmatch(r"\d{4}", value):
        parts = (int(value),)
    elif re.fullmatch(r"\d{4}-\d{2}-\d{2}", value):
        parts = tuple(map(int, value.split("-")))
    elif gedcom:
        match = re.fullmatch(r"(\d{1,2}) ([A-Za-z]{3}) (\d{4})", value.strip())
        if not match or match[2].upper() not in MONTHS:
            return None
        parts = (int(match[3]), MONTHS[match[2].upper()], int(match[1]))
    else:
        raise ValueError("invalid_mention_date")
    try:
        datetime.date(parts[0], *(parts[1:] or (1, 1)))
    except ValueError:
        raise ValueError("invalid_date") from None
    return parts


def _compatible(a, b):
    return a is None or b is None or a[:min(len(a), len(b))] == b[:min(len(a), len(b))]


def _one_edit(a, b):
    if a == b or abs(len(a) - len(b)) > 1:
        return False
    if len(a) == len(b):
        return sum(x != y for x, y in zip(a, b)) == 1
    short, long = sorted((a, b), key=len)
    i = 0
    while i < len(short) and short[i] == long[i]:
        i += 1
    return short[i:] == long[i + 1:]


def _variant(left, right, mention_dates, person_dates):
    left_patronymics = {t for t in left if _patronymic(t)}
    right_patronymics = {t for t in right if _patronymic(t)}
    if left_patronymics and right_patronymics and left_patronymics != right_patronymics:
        return False
    given = left & right & GIVEN_NAMES
    if len(given) != 1:
        return False
    surnames_left = left - GIVEN_NAMES - {t for t in left if _patronymic(t)}
    surnames_right = right - GIVEN_NAMES - {t for t in right if _patronymic(t)}
    near = any(min(len(a), len(b)) >= 4 and _one_edit(a, b)
               for a in surnames_left for b in surnames_right)
    exact_date = any(a is not None and len(a) == 3 and a == b
                     for a, b in zip(mention_dates, person_dates))
    return near and exact_date


def _hidden(row):
    return (row.get("hidden") is True or row.get("visible") is False
            or row.get("visibility") in ("hidden", "private", "denied")
            or row.get("status") in ("rejected", "disputed")
            or row.get("verification_status") in ("rejected", "refuted", "disputed"))


def _canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)


def _graph(people, dates):
    warnings, groups = set(), {}
    assertion_ids = {}
    bad_assertions = set()
    for person in people.values():
        for group in person.get("relationships", []):
            _require(isinstance(group, dict) and _identifier(group.get("id"))
                     and _revision(group.get("revision")), "invalid_relationship")
            gid = group["id"]
            if person["id"] not in (group.get("adult_person_id"), group.get("child_person_id")):
                warnings.add("unrelated_relationship_owner")
                continue
            groups.setdefault(gid, {})[_canonical(group)] = group
            for assertion in group.get("assertions", []):
                _require(isinstance(assertion, dict) and _identifier(assertion.get("id"))
                         and _revision(assertion.get("revision")), "invalid_assertion")
                aid, signature = assertion["id"], _canonical(assertion)
                if aid in assertion_ids and assertion_ids[aid] != (gid, signature):
                    bad_assertions.add(aid)
                assertion_ids[aid] = (gid, signature)
    edges = {}
    for gid, copies in sorted(groups.items()):
        if len(copies) != 1:
            warnings.add("inconsistent_relationship_copies")
            continue
        group = next(iter(copies.values()))
        adult, child = group.get("adult_person_id"), group.get("child_person_id")
        if (not isinstance(adult, str) or not isinstance(child, str)
                or adult not in people or child not in people):
            warnings.add("unavailable_endpoint")
            continue
        if _hidden(group) or _hidden(people[adult]) or _hidden(people[child]):
            warnings.add("excluded_relationship")
            continue
        accepted, incompatible = [], False
        for assertion in group.get("assertions", []):
            if assertion["id"] in bad_assertions or _hidden(assertion):
                incompatible = True
                continue
            if assertion.get("working") is not True:
                continue
            if (assertion.get("adult_person_id"), assertion.get("child_person_id")) != (adult, child):
                incompatible = True
                continue
            kind = assertion.get("relationship_type")
            if (kind not in PARENT_TYPES or assertion.get("status") not in ("unknown", "active")
                    or assertion.get("verification_status") not in ("unreviewed", "in_review", "confirmed")
                    or assertion.get("knowledge_kind") not in ("documentary", "testimony", "indirect", "imported")):
                incompatible = True
                continue
            accepted.append({key: assertion[key] for key in (
                "id", "revision", "relationship_type", "status", "verification_status", "knowledge_kind", "working")})
        types = {a["relationship_type"] for a in accepted} - {"parent_child_unspecified"}
        if incompatible or len(types) > 1:
            warnings.add("incompatible_assertions")
            continue
        if not accepted:
            continue
        accepted = list({a["id"]: a for a in accepted}.values())
        if adult == child or (dates[adult][0] and dates[child][0]
                              and dates[adult][0][0] >= dates[child][0][0]):
            warnings.add("incompatible_generations")
            continue
        link = {"id": gid, "revision": group["revision"], "adult_person_id": adult,
                "child_person_id": child, "assertions": sorted(accepted, key=lambda a: a["id"])}
        link["caveats"] = ["working_relationship_not_biological_confirmation"]
        if any(a["relationship_type"] == "parent_child_unspecified" for a in accepted):
            link["caveats"].append("parent_type_unspecified")
        if any(a["verification_status"] != "confirmed" for a in accepted):
            link["caveats"].append("unconfirmed_assertion")
        if any(a["knowledge_kind"] == "imported" for a in accepted):
            link["caveats"].append("imported_not_independent_confirmation")
        edges.setdefault((adult, child), []).append(link)
    for pair, links in list(edges.items()):
        types = {a["relationship_type"] for link in links for a in link["assertions"]} - {"parent_child_unspecified"}
        if len(types) > 1:
            warnings.add("incompatible_assertions")
            del edges[pair]
    children = {pid: set() for pid in people}
    for adult, child in edges:
        children[adult].add(child)
    cyclic = set()
    for start in sorted(people):
        todo, seen = list(children[start]), set()
        while todo:
            node = todo.pop()
            if node == start:
                cyclic.add(start)
                break
            if node not in seen:
                seen.add(node)
                todo.extend(children[node] - seen)
    if cyclic:
        warnings.add("lineage_cycle")
    parents = {pid: set() for pid in people}
    for adult, child in edges:
        if adult not in cyclic and child not in cyclic:
            parents[child].add(adult)
    # More than two working parents cannot silently choose a lineage model.
    for parent_ids in parents.values():
        if len(parent_ids) > 2:
            warnings.add("ambiguous_parentage")
            parent_ids.clear()
    return parents, edges, sorted(warnings)


def analyze(payload):
    """Return deterministic candidates/hypotheses; raise ValueError on bad input.

    Bounds are rejection limits, never truncation. Output paths list relationship
    groups with assertion IDs/types/revisions. Alternative common-grandparent
    routes form one hypothesis; independence is not assessed.
    """
    _require(isinstance(payload, dict), "invalid_payload")
    try:
        encoded = _canonical(payload)
    except (TypeError, ValueError, RecursionError):
        raise ValueError("invalid_json_value") from None
    _require(len(encoded.encode("utf-8")) <= MAX_BYTES, "input_limit")
    _require(_identifier(payload.get("revision_id")) and _identifier(payload.get("narrator_id")), "invalid_context")
    rows, mentions = payload.get("people"), payload.get("mentions")
    _require(isinstance(rows, list) and len(rows) <= MAX_PEOPLE
             and isinstance(mentions, list) and len(mentions) <= MAX_MENTIONS, "input_limit")
    people, dates, names = {}, {}, {}
    relationship_count = assertion_count = 0
    for person in rows:
        _require(isinstance(person, dict) and _identifier(person.get("id"))
                 and _revision(person.get("revision")) and isinstance(person.get("display_name"), str)
                 and len(person["display_name"]) <= 512, "invalid_person")
        pid = person["id"]
        _require(pid not in people, "duplicate_person_id")
        relationships = person.get("relationships", [])
        _require(isinstance(relationships, list), "invalid_relationships")
        relationship_count += len(relationships)
        for group in relationships:
            _require(isinstance(group, dict) and isinstance(group.get("assertions", []), list), "invalid_relationship")
            assertion_count += len(group.get("assertions", []))
        people[pid] = person
        dates[pid] = tuple(_date(person.get(key), gedcom=True) for key in ("birth_date", "death_date"))
        birth, death = dates[pid]
        _require(not birth or not death or birth[0] <= death[0], "invalid_lifespan")
        names[pid] = _tokens(person["display_name"])
    _require(relationship_count <= MAX_RELATIONSHIPS and assertion_count <= MAX_ASSERTIONS, "input_limit")
    parents, edges, warnings = _graph(people, dates)
    revision_id, narrator = payload["revision_id"], payload["narrator_id"]
    results, resolved = [], {}
    segment_count = payload.get("segment_count")
    _require(segment_count is None or (type(segment_count) is int and segment_count > 0), "invalid_segment_count")

    def valid_ordinal(number):
        return type(number) is int and number > 0 and (segment_count is None or number <= segment_count)

    for mention in mentions:
        _require(isinstance(mention, dict) and valid_ordinal(mention.get("ordinal")), "invalid_ordinal")
    unique_mentions = {}
    reference_count = 0
    for mention in mentions:
        extra = mention.get("ordinals", [])
        _require(isinstance(extra, list) and len(extra) <= MAX_MENTIONS and all(valid_ordinal(n) for n in extra), "invalid_support_ordinals")
        projection = {key: mention.get(key) for key in ("ordinal", "name", "birth_date", "death_date")}
        projection["ordinals"] = sorted(set(extra) - {mention["ordinal"]})
        unique_mentions[_canonical(projection)] = projection
        reference_count += 1 + len(projection["ordinals"])
    _require(reference_count <= MAX_REFERENCES, "input_limit")
    candidate_count = 0
    for mention in sorted(unique_mentions.values(), key=lambda m: (m["ordinal"], _canonical(m))):
        ordinal = mention["ordinal"]
        _require(isinstance(mention.get("name"), str) and len(mention["name"]) <= 512, "invalid_name")
        extra = mention.get("ordinals", [])
        locators = [{"revision_id": revision_id, "ordinal": n} for n in sorted({ordinal, *extra})]
        tokens = _tokens(mention["name"])
        md = tuple(_date(mention.get(key)) for key in ("birth_date", "death_date"))
        candidates, usable = [], []
        complete_name = _full_name(tokens)
        for pid in sorted(people):
            if _hidden(people[pid]):
                continue
            exact = bool(tokens) and tokens <= names[pid]
            variant = complete_name and _variant(tokens, names[pid], md, dates[pid])
            if not exact and not variant:
                continue
            conflict = any(not _compatible(a, b) for a, b in zip(md, dates[pid]))
            missing = any(a is not None and (b is None or len(b) < len(a)) for a, b in zip(md, dates[pid]))
            state = ("incomplete_name" if not complete_name else "date_conflict" if conflict
                     else "incomplete_data" if missing else "eligible")
            candidate = {"person_id": pid, "person_revision": people[pid]["revision"],
                         "match_kind": "exact_name" if exact else "date_supported_spelling_variant", "state": state}
            candidates.append(candidate)
            candidate_count += 1
            _require(candidate_count <= MAX_CANDIDATES, "candidate_limit")
            if state == "eligible":
                usable.append(candidate)
        state = "unmatched"
        if not complete_name:
            state = "incomplete_name"
        elif len(usable) > 1:
            state = "ambiguous"
        elif len(usable) == 1 and not any(c["state"] == "incomplete_data" for c in candidates):
            state = "stable_candidate"
            resolved.setdefault(usable[0]["person_id"], []).extend(locators)
        elif candidates:
            state = "open"
        results.append({"ordinal": ordinal, "locators": locators, "state": state, "candidates": candidates})
    hypotheses, observations = [], []
    narrator_available = narrator in people and not _hidden(people[narrator])
    if not narrator_available:
        warnings = sorted(set(warnings) | {"narrator_unavailable"})
    comparisons = {(narrator, target) for target in resolved if target != narrator} if narrator_available else set()
    mentioned_children = {}
    for child in resolved:
        for adult in parents[child]:
            if adult in resolved and adult != child:
                comparisons.add((min(adult, child), max(adult, child)))
            mentioned_children.setdefault(adult, set()).add(child)
    for children in mentioned_children.values():
        ordered = sorted(children)
        comparisons.update((a, b) for i, a in enumerate(ordered) for b in ordered[i + 1:])
    # Narrator comparisons take precedence over the same unordered mentioned pair.
    comparisons = {(a, b) for a, b in comparisons if a == narrator or b != narrator}
    for left_id, target in sorted(comparisons):
        locators = resolved.get(left_id, []) + resolved.get(target, [])
        locators = sorted({_canonical(loc): loc for loc in locators}.values(), key=_canonical)
        base = {"comparison_person_id": left_id, "person_id": target, "locators": locators,
                "person_revisions": {pid: people[pid]["revision"] for pid in (left_id, target)},
                "qualification": "hypothesis_not_biological_confirmation", "independence": "not_assessed"}
        if narrator_available:
            base["narrator_id"] = narrator

        def path(pairs):
            return [{"adult_person_revision": people[a]["revision"],
                     "child_person_revision": people[c]["revision"],
                     "relationships": edges[(a, c)]} for a, c in pairs]

        for adult, child in ((left_id, target), (target, left_id)):
            if adult in parents[child]:
                hypotheses.append(dict(base, kind="direct_parent_child", paths=[path([(adult, child)])]))
        common = sorted(parents[left_id] & parents[target])
        if common:
            item = dict(base, kind="shared_parents" if len(common) == 2 else "one_shared_parent",
                        common_parent_ids=common,
                        paths=[path([(p, left_id), (p, target)]) for p in common])
            (hypotheses if len(common) == 2 else observations).append(item)
        if left_id != narrator:
            if len(hypotheses) + len(observations) >= MAX_FINDINGS:
                warnings = sorted(set(warnings) | {"output_limit"})
                break
            continue
        cousin_paths, grandparents = [], set()
        for left in sorted(parents[left_id]):
            for right in sorted(parents[target]):
                if left == right or {left, right} & {left_id, target}:
                    continue
                shared = sorted(parents[left] & parents[right])
                if len(shared) == 2 and not set(shared) & {left, right, left_id, target}:
                    grandparents.update(shared)
                    cousin_paths.extend(path([(g, left), (left, left_id), (g, right), (right, target)]) for g in shared)
                elif len(shared) == 1:
                    observations.append(dict(base, kind="parents_one_shared_parent", parent_ids=[left, right],
                                             common_parent_ids=shared,
                                             paths=[path([(shared[0], left), (left, left_id), (shared[0], right), (right, target)])]))
        if cousin_paths:
            hypotheses.append(dict(base, kind="possible_first_cousins", common_parent_ids=sorted(grandparents),
                                   paths=cousin_paths))
        if len(hypotheses) + len(observations) >= MAX_FINDINGS:
            warnings = sorted(set(warnings) | {"output_limit"})
            break
    if len(hypotheses) + len(observations) > MAX_FINDINGS:
        warnings = sorted(set(warnings) | {"output_limit"})
        hypotheses = hypotheses[:MAX_FINDINGS]
        observations = observations[:MAX_FINDINGS - len(hypotheses)]
    result = {"schema_version": 1, "revision_id": revision_id, "mentions": results,
              "hypotheses": hypotheses, "observations": observations, "warnings": warnings}
    _require(len(_canonical(result).encode("utf-8")) <= MAX_BYTES, "output_limit")
    return result


def _unique_keys(pairs):
    result = {}
    for key, value in pairs:
        _require(key not in result, "duplicate_json_key")
        result[key] = value
    return result


def main():
    try:
        raw = sys.stdin.buffer.read(MAX_BYTES + 1)
        _require(len(raw) <= MAX_BYTES, "input_limit")
        result = analyze(json.loads(raw, object_pairs_hook=_unique_keys))
    except (ValueError, TypeError, RecursionError, UnicodeError):
        # Do not echo input, names, parser fragments, paths, or tracebacks.
        print('{"error":"invalid_input"}')
        return 2
    print(_canonical(result))
    return 0


if __name__ == "__main__":
    sys.exit(main())
