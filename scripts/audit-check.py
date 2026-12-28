#!/usr/bin/env python3
"""Correlate local PEP enforcement with committed PDP decisions; export counts only."""
import argparse
import collections
import datetime
import hashlib
import ipaddress
import json
import os
import pathlib
import re
import subprocess

ROOT = pathlib.Path(__file__).resolve().parents[1]
BINDING = ("request_id", "caller_id", "action", "resource_namespace", "resource_id", "resource_version")
QUERY = """SELECT json_build_object('decision_id',decision_id,'request_id',request_id,
'caller_id',caller_id,'actor_subject_id',subject_id,'action',action,
'resource_namespace',resource_namespace,'resource_id',resource_id,
'resource_version',resource_version,'outcome',outcome,'owner_subject_id',owner_subject_id)
FROM decision_audit WHERE caller_id='orders-pep'"""


def load_rows(database):
    out = subprocess.check_output(["docker", "compose", "--env-file", ".env.local",
        "-f", "deploy/compose.yaml", "exec", "-T", "postgres", "psql", "-U", "postgres",
        "-d", database, "-At", "-v", "ON_ERROR_STOP=1", "-c", QUERY], cwd=ROOT, text=True)
    return [json.loads(line) for line in out.splitlines()]


def legacy_fixture(row):
    # Historical direct store tests used the demo caller, not an actual PEP.
    # This classification is descriptive ONLY; a fresh run never exempts it.
    owner = row.get("owner_subject_id") or ""
    if owner.startswith("test-") and row["resource_id"] in ("order-test", "order-" + owner[5:]):
        return "legacy_direct_store_fixture_shaped"
    if (row["request_id"] == "grpcurl-test-00000001" and row["resource_id"] == "order-a"
            and row["outcome"] == "unauthenticated"):
        return "legacy_direct_grpcurl_fixture"
    return "unexplained_pdp_without_pep"


def correlate(rows, events, fresh=False):
    if not __debug__:
        raise RuntimeError("audit checker requires assertions enabled")
    decisions = {row["decision_id"]: row for row in rows}
    assert len(decisions) == len(rows), "duplicate PDP decision ID"
    by_request = collections.defaultdict(list)
    for row in rows:
        by_request[row["request_id"]].append(row)
    counts = collections.Counter({key: 0 for key in (
        "pep_events", "correlated", "allow", "denied", "unauthenticated",
        "unavailable_without_decision", "unavailable_with_committed_pdp",
        "unavailable_without_committed_pdp", "legacy_direct_store_fixture_shaped",
        "legacy_direct_grpcurl_fixture", "unexplained_pdp_without_pep")})
    seen, seen_requests = set(), set()
    for event in events:
        counts["pep_events"] += 1
        assert event["stage"] == "pep_enforcement"
        assert event["service"] == "demo-orders-service"
        assert datetime.datetime.fromisoformat(event["occurred_at"]).utcoffset() == datetime.timedelta(0)
        assert event["source_ip_provenance"] == "edge_mtls_x_trusted_client_ip"
        assert ipaddress.ip_address(event["source_ip"]).is_loopback
        assert not {"password", "cookie", "token", "session_token", "password_hash"}.intersection(event)
        assert event["request_id"] not in seen_requests, "duplicate PEP request ID"
        seen_requests.add(event["request_id"])
        identifier = event.get("decision_id")
        if not identifier:
            assert event["outcome"] == "unavailable"
            assert not event.get("actor_subject_id"), "unknown response cannot attest an actor"
            counts["unavailable_without_decision"] += 1
            matched = by_request[event["request_id"]]
            assert len(matched) <= 1, "ambiguous unavailable request correlation"
            if matched:
                row = matched[0]
                assert row["decision_id"] not in seen
                for field in BINDING:
                    assert event[field] == row[field], f"unavailable binding mismatch: {field}"
                seen.add(row["decision_id"])
                counts["unavailable_with_committed_pdp"] += 1
            else:
                counts["unavailable_without_committed_pdp"] += 1
            continue
        assert identifier not in seen
        seen.add(identifier)
        row = decisions.get(identifier)
        assert row is not None, "PEP decision missing from committed PDP audit"
        for field in (*BINDING, "actor_subject_id"):
            assert (event.get(field) or "") == (row.get(field) or ""), f"mismatch: {field}"
        expected = {"allow": "allow", "deny": "denied", "unauthenticated": "unauthenticated"}
        assert event["outcome"] == expected[row["outcome"]] or (
            event["outcome"] == "denied" and event.get("technical_code") == "resource_version_changed" and row["outcome"] == "allow"
        ) or (event["outcome"] == "unavailable" and event.get("technical_code") == "caller_scope_rejected" and row["outcome"] == "deny")
        counts["correlated"] += 1
        counts[event["outcome"]] += 1
    unmatched = set(decisions) - seen
    for identifier in unmatched:
        counts["unexplained_pdp_without_pep" if fresh else legacy_fixture(decisions[identifier])] += 1
    assert all(counts[x] > 0 for x in ("allow", "denied", "unauthenticated")), "missing test outcomes"
    return {"passed": counts["unexplained_pdp_without_pep"] == 0,
            "scope": "fresh run" if fresh else "full local history (legacy fixtures classified)",
            **counts, "pdp_rows_for_orders": len(rows), "pdp_rows_without_matching_pep_event": len(unmatched)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--snapshot", type=pathlib.Path, help="capture pre-test local baseline while quiescent")
    group.add_argument("--baseline", type=pathlib.Path, help="strictly correlate only newly appended events and decisions")
    parser.add_argument("--database", default=os.environ.get("AUTHZ_AUDIT_DATABASE", "authz"),
                        help="local PostgreSQL database name (default: authz)")
    parser.add_argument("--log", type=pathlib.Path, default=ROOT / ".local/pep-audit.jsonl",
                        help="PEP audit JSONL path (must be under .local)")
    parser.add_argument("--output", type=pathlib.Path, default=ROOT / "evidence/audit-correlation.json")
    args = parser.parse_args()
    if not __debug__:
        raise RuntimeError("audit checker requires assertions enabled")
    if not re.fullmatch(r"[a-z0-9_]{1,63}", args.database):
        parser.error("database must be a simple local PostgreSQL database name")
    log_path = args.log if args.log.is_absolute() else ROOT / args.log
    try:
        log_path.resolve().relative_to((ROOT / ".local").resolve())
    except ValueError:
        parser.error("log path must be under the project .local directory")
    rows = load_rows(args.database)
    log = log_path.read_bytes()
    assert not log or log.endswith(b"\n"), "partial audit line"
    if args.snapshot:
        baseline = {"decision_ids": sorted(row["decision_id"] for row in rows),
                    "log_bytes": len(log), "log_sha256": hashlib.sha256(log).hexdigest()}
        fd = os.open(args.snapshot, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump(baseline, f)
        print("PASS: quiescent audit baseline saved (local only)")
        return 0
    if args.baseline:
        baseline = json.loads(args.baseline.read_text())
        old_ids = set(baseline["decision_ids"])
        offset = baseline["log_bytes"]
        assert 0 <= offset <= len(log) and hashlib.sha256(log[:offset]).hexdigest() == baseline["log_sha256"], "baseline log prefix changed"
        assert old_ids <= {row["decision_id"] for row in rows}, "baseline PDP rows disappeared"
        rows = [row for row in rows if row["decision_id"] not in old_ids]
        log = log[offset:]
    report = correlate(rows, [json.loads(line) for line in log.splitlines()], fresh=bool(args.baseline))
    args.output.parent.mkdir(exist_ok=True, parents=True)
    args.output.write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report, indent=2))
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
