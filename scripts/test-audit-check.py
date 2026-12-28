#!/usr/bin/env python3
"""Negative fixtures for the audit acceptance checker; no database required."""
import importlib.util
import pathlib
import unittest

spec = importlib.util.spec_from_file_location("audit_check", pathlib.Path(__file__).with_name("audit-check.py"))
audit = importlib.util.module_from_spec(spec)
spec.loader.exec_module(audit)


class AuditCorrelationTest(unittest.TestCase):
    def setUp(self):
        self.rows, self.events = [], []
        for n, outcome, pep_outcome in [(1, "allow", "allow"), (2, "deny", "denied"), (3, "unauthenticated", "unauthenticated")]:
            row = {"decision_id": f"decision-{n}", "request_id": f"request-{n}", "caller_id": "orders-pep",
                   "actor_subject_id": "subject-a" if n != 3 else None, "action": "read_confirmation",
                   "resource_namespace": "demo.orders", "resource_id": "order-a", "resource_version": 1,
                   "owner_subject_id": "subject-a", "outcome": outcome}
            self.rows.append(row)
            event = {k: row[k] for k in (*audit.BINDING, "decision_id", "actor_subject_id")}
            event.update(stage="pep_enforcement", service="demo-orders-service", outcome=pep_outcome,
                         source_ip="127.0.0.1", source_ip_provenance="edge_mtls_x_trusted_client_ip",
                         occurred_at="2026-01-01T00:00:00+00:00")
            self.events.append(event)

    def test_strict_success(self):
        self.assertTrue(audit.correlate(self.rows, self.events, fresh=True)["passed"])

    def test_orphan_is_failure_even_if_fixture_shaped(self):
        self.rows.append(dict(self.rows[0], decision_id="orphan", request_id="orphan", resource_id="order-test", owner_subject_id="test-demo"))
        report = audit.correlate(self.rows, self.events, fresh=True)
        self.assertFalse(report["passed"])
        self.assertEqual(report["unexplained_pdp_without_pep"], 1)

    def test_missing_pdp_is_failure(self):
        with self.assertRaisesRegex(AssertionError, "missing from committed"):
            audit.correlate(self.rows[1:], self.events, fresh=True)

    def test_binding_mismatch_is_failure(self):
        self.events[0]["resource_id"] = "order-b"
        with self.assertRaisesRegex(AssertionError, "mismatch"):
            audit.correlate(self.rows, self.events, fresh=True)

    def test_duplicate_request_is_failure(self):
        with self.assertRaisesRegex(AssertionError, "duplicate PEP request"):
            audit.correlate(self.rows, self.events + [self.events[0]], fresh=True)

    def test_lost_pdp_response_is_not_an_enforcement_allow(self):
        row = dict(self.rows[0], decision_id="lost-decision", request_id="lost-request")
        event = dict(self.events[0], decision_id=None, request_id="lost-request", actor_subject_id=None,
                     outcome="unavailable", technical_code="pdp_unavailable")
        report = audit.correlate(self.rows + [row], self.events + [event], fresh=True)
        self.assertTrue(report["passed"])
        self.assertEqual(report["unavailable_with_committed_pdp"], 1)
        self.assertEqual(report["allow"], 1)

    def test_no_committed_decision_is_distinguished(self):
        event = dict(self.events[0], decision_id=None, request_id="no-decision", actor_subject_id=None,
                     outcome="unavailable", technical_code="pdp_unavailable")
        report = audit.correlate(self.rows, self.events + [event], fresh=True)
        self.assertTrue(report["passed"])
        self.assertEqual(report["unavailable_without_committed_pdp"], 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
