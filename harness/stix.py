
"""Serialize a bounded STIX 2.1 subset and project supported bundle observables."""

from datetime import datetime
import json
import re
from uuid import UUID, NAMESPACE_URL, uuid5
from urllib.parse import urlsplit

from .ioc_export import indicators, normalize
from .pivots import pivot_value
from .scope import ip
from .secrets import scrub

SCO_NS = UUID("00abedb4-aa42-466c-9c01-fed23315a9b7")
EPOCH = "1970-01-01T00:00:00.000Z"
MAX_OBJECTS = 5000
TYPES = {"domain-name": "domain", "ipv4-addr": "ip", "ipv6-addr": "ip", "url": "url",
         "x509-certificate": "tls_certificate_sha256", "autonomous-system": "asn"}
PROPERTIES = {"autonomous-system": "number", "x509-certificate": "hashes.'SHA-256'"}
PATTERN = re.compile(r"\[\s*([a-z0-9-]+):(value|number|hashes\.'SHA-256')"
                     r"\s*=\s*(?:'([^'\\]*)'|([0-9]{1,10}))\s*\]")


def compact(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def identifier(type_, key, namespace=NAMESPACE_URL):
    return f"{type_}--{uuid5(namespace, key)}"


def timestamp(value):
    try:
        date = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if value.endswith(("+00:00", "Z")):
            return date.isoformat(timespec="milliseconds").replace("+00:00", "Z")
    except (ValueError, AttributeError):
        pass
    return EPOCH


def clean(kind, value):
    if kind == "url":
        if not isinstance(value, str) or scrub(value) != value or "[redacted]" in value:
            return None
        try:
            url = urlsplit(value)
            host = normalize("host", url.hostname or "")
            if (url.scheme in {"http", "https"} and host and url.port in (None, 80, 443)
                    and url.username is None and url.password is None and not url.query and not url.fragment
                    and re.fullmatch(r"/?[A-Za-z0-9_./-]{0,240}", url.path)):
                authority = f"[{host[1]}]" if ":" in host[1] else host[1]
                if url.port not in (None, {"http": 80, "https": 443}[url.scheme]):
                    authority += f":{url.port}"
                return kind, f"{url.scheme}://{authority}{url.path or '/'}"
        except ValueError:
            return None
        return None
    if kind == "tls_certificate_sha256":
        value = pivot_value(kind, value)
    return normalize(kind, value)


def observable(kind, value):
    if kind == "tls_certificate_sha256":
        return "x509-certificate", {"hashes": {"SHA-256": value}}, value
    if kind == "asn":
        number = int(value[2:])
        return "autonomous-system", {"number": number}, number
    type_ = {"domain": "domain-name", "url": "url"}.get(kind)
    if kind == "ip":
        type_ = f"ipv{ip(value).version}-addr"
    return type_, {"value": value}, value


def bundle(db):
    planner = db.planner
    objects = {}
    by_artifact = {}
    confirmed = {}
    for uid, row in sorted(planner["artifacts"].items()):
        if row.get("confidence") != "confirmed":
            continue
        source = planner["pivots"][row["pivot"]]["source"]
        tos = set()
        for kind, value, _ in indicators(source, row.get("facts")):
            if kind in {"url", "url_reference"}:
                kind = "url"
            if kind in TYPES.values() and (pair := clean(kind, value)):
                tos.add(pair)
        for kind, value in sorted(tos):
            type_, fields, pattern_value = observable(kind, value)
            sco = identifier(type_, compact(fields), SCO_NS)
            objects[sco] = {"type": type_, "spec_version": "2.1", "id": sco, **fields}
            pattern = f"[{type_}:{PROPERTIES.get(type_, 'value')} = {pattern_value!r}]"
            iid = identifier("indicator", pattern)
            date = timestamp(row.get("first_seen", ""))
            old = objects.get(iid)
            if old is None or date < old["created"]:
                objects[iid] = {"type": "indicator", "spec_version": "2.1", "id": iid,
                                "pattern": pattern, "pattern_type": "stix", "pattern_version": "2.1",
                                "created": date, "modified": date, "valid_from": date}
            by_artifact.setdefault(uid, []).append(iid)
            confirmed[kind, value] = iid

    for uid, row in sorted(planner["artifacts"].items()):
        if row.get("confidence") != "inferred" or row.get("related") not in by_artifact:
            continue
        target = by_artifact[row["related"]][0]
        edge = planner["pivots"][row["pivot"]]
        candidate = planner["seeds"][edge["seed"]]
        source = confirmed.get((candidate["kind"], candidate["value"]))
        date = timestamp(row.get("first_seen", ""))
        if not source or source == target:
            source = identifier("note", uid)
            objects[source] = {"type": "note", "spec_version": "2.1", "id": source,
                               "created": date, "modified": date, "object_refs": [target],
                               "content": "Inferred correlation for " + scrub(candidate["value"])[:253]}
            if candidate["kind"] in TYPES.values() and (pair := clean(candidate["kind"], candidate["value"])):
                objects[source]["x_ghostrecon_subject"] = {"kind": pair[0], "value": pair[1]}
        rid = identifier("relationship", uid + target)
        objects[rid] = {"type": "relationship", "spec_version": "2.1", "id": rid,
                        "created": date, "modified": date, "relationship_type": "related-to",
                        "source_ref": source, "target_ref": target, "x_ghostrecon_confidence": "inferred"}
    entries = [objects[uid] for uid in sorted(objects)]
    return {"type": "bundle", "id": identifier("bundle", compact(entries)), "objects": entries}


def valid_id(value, type_):
    if not isinstance(value, str) or not value.startswith(type_ + "--"):
        return False
    try:
        return str(UUID(value.split("--", 1)[1])) == value.split("--", 1)[1]
    except ValueError:
        return False


def parse_object(row):
    type_ = row["type"]
    if row.get("x_ghostrecon_confidence") == "inferred":
        return None
    if type_ == "indicator":
        if row.get("pattern_type") != "stix":
            return None
        pattern = row.get("pattern")
        match = PATTERN.fullmatch(pattern) if isinstance(pattern, str) else None
        if not match:
            return None
        type_, prop, quoted, number = match.groups()
        if type_ not in TYPES or prop != PROPERTIES.get(type_, "value") or ((type_ == "autonomous-system") != bool(number)):
            return None
        value = quoted if number is None else "AS" + number
    elif type_ == "x509-certificate":
        hashes = row.get("hashes", {})
        value = hashes.get("SHA-256") if isinstance(hashes, dict) else None
    elif type_ == "autonomous-system":
        number = row.get("number")
        value = f"AS{number}" if type(number) is int else None
    elif type_ in TYPES:
        value = row.get("value")
    else:
        return None
    pair = clean(TYPES[type_], value)
    if pair and type_ in {"ipv4-addr", "ipv6-addr"} and ip(pair[1]).version != int(type_[3]):
        return None
    return pair


def parse(raw):
    data = json.loads(raw)
    if (not isinstance(data, dict) or data.get("type") != "bundle" or not valid_id(data.get("id"), "bundle")
            or data.get("spec_version", "2.1") != "2.1"
            or not isinstance(data.get("objects"), list) or len(data["objects"]) > MAX_OBJECTS):
        raise ValueError("Expected a bounded STIX 2.1 bundle")
    by_id = {}
    note_subjects = {}
    links = []
    for row in data["objects"]:
        if not isinstance(row, dict) or not isinstance(row.get("type"), str):
            raise ValueError("Invalid STIX object")
        type_ = row["type"]
        uid = row.get("id")
        if row.get("spec_version", "2.1") != "2.1" or not valid_id(uid, type_):
            continue
        if pair := parse_object(row):
            by_id[uid] = pair
        if type_ == "note":
            subject = row.get("x_ghostrecon_subject")
            if isinstance(subject, dict) and subject.get("kind") in TYPES.values():
                if pair := clean(subject["kind"], subject.get("value")):
                    note_subjects[uid] = pair
        if type_ == "relationship" and row.get("relationship_type") == "related-to":
            start, end = row.get("source_ref"), row.get("target_ref")
            if isinstance(start, str) and isinstance(end, str):
                links.append((start, end))
    inferred = set()
    for start, end in links:
        source = note_subjects.get(start) or by_id.get(start)
        target = by_id.get(end)
        if source and target and source != target:
            inferred.add((source, target))
    return sorted(set(by_id.values())), sorted(inferred)
