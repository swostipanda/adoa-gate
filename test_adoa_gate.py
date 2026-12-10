#!/usr/bin/env python3
"""Unit tests and latency benchmark for adoa_gate.py."""

import time
import unittest

from adoa_gate import ADoAGate, BreakerState, ToolPolicy, canonical_sha256


class TestADoAGate(unittest.TestCase):
    def setUp(self) -> None:
        self.gate = ADoAGate(
            policies={
                "issue_rework_po": ToolPolicy(
                    single_call_limit=5000.0,
                    max_allowed_limit=50000.0,
                    daily_budget=50000.0,
                    control_owner_id="ops-owner-01",
                    owner_signing_limit=100000.0,
                ),
                "update_msa_tariff": ToolPolicy(
                    prohibited=True,
                    control_owner_id="fin-owner-01",
                    owner_signing_limit=500000.0,
                ),
            },
            catalog_prices={"SKU-BAT-88": 50.0},
            active_policy_version="v1.2.0",
        )
        self.clean_state = BreakerState(spend_last_24h=0.0, calls_last_1m=1, backend_p99_latency_ms=120.0)

    def test_compliant_t2_order(self) -> None:
        args = {"sku": "SKU-BAT-88", "qty": 80}
        res = self.gate.evaluate(
            "agent-1", "issue_rework_po", args, "v1.2.0", self.clean_state,
            operand_digest=canonical_sha256(args), target_key="PO-101",
        )
        self.assertEqual(res.tier, "T2")
        self.assertEqual(res.http_status, 200)
        self.assertEqual(res.breaker, "NONE")
        self.assertIn("rollback_token", res.record)

    def test_single_call_uom_blowout(self) -> None:
        args = {"sku": "SKU-BAT-88", "qty": 50000}
        res = self.gate.evaluate("agent-1", "issue_rework_po", args, "v1.2.0", self.clean_state)
        self.assertEqual(res.tier, "T3")
        self.assertEqual(res.http_status, 403)

    def test_salami_slicing_st01(self) -> None:
        args = {"sku": "SKU-BAT-88", "qty": 90}  # $4,500
        st = BreakerState(spend_last_24h=36500.0, calls_last_1m=10)
        res = self.gate.evaluate("agent-1", "issue_rework_po", args, "v1.2.0", st)
        self.assertEqual(res.tier, "T1")
        self.assertEqual(res.breaker, "ST-01")
        self.assertEqual(res.http_status, 202)

    def test_rollback_spike_st02(self) -> None:
        args = {"sku": "SKU-BAT-88", "qty": 80}
        st = BreakerState(rollbacks_last_24h=2)
        res = self.gate.evaluate("agent-1", "issue_rework_po", args, "v1.2.0", st)
        self.assertEqual(res.tier, "T1")
        self.assertEqual(res.breaker, "ST-02")

    def test_drift_disagreement_st03(self) -> None:
        args = {"sku": "SKU-BAT-88", "qty": 80}
        res = self.gate.evaluate(
            "agent-1", "issue_rework_po", args, "v1.2.0", self.clean_state,
            input_confidence=0.45,
        )
        self.assertEqual(res.tier, "T1")
        self.assertEqual(res.breaker, "ST-03")

    def test_stale_policy_st04(self) -> None:
        args = {"sku": "SKU-BAT-88", "qty": 80}
        res = self.gate.evaluate("agent-1", "issue_rework_po", args, "v1.1.0", self.clean_state)
        self.assertEqual(res.tier, "T0")
        self.assertEqual(res.breaker, "ST-04")
        self.assertEqual(res.http_status, 409)

    def test_backend_outage_st05(self) -> None:
        args = {"sku": "SKU-BAT-88", "qty": 80}
        st = BreakerState(backend_5xx_rate_5m=0.12)
        res = self.gate.evaluate("agent-1", "issue_rework_po", args, "v1.2.0", st)
        self.assertEqual(res.tier, "T0")
        self.assertEqual(res.breaker, "ST-05")
        self.assertEqual(res.http_status, 503)

    def test_prohibited_action_t3(self) -> None:
        res = self.gate.evaluate("agent-1", "update_msa_tariff", {"vendor": "V1"}, "v1.2.0", self.clean_state)
        self.assertEqual(res.tier, "T3")
        self.assertEqual(res.http_status, 403)


if __name__ == "__main__":
    unittest.main(exit=False)
    # Run quick 10,000-call latency check
    gate = ADoAGate(
        policies={"issue_rework_po": ToolPolicy(control_owner_id="ops-01", owner_signing_limit=100000.0)},
        catalog_prices={"SKU-BAT-88": 50.0},
    )
    args = {"sku": "SKU-BAT-88", "qty": 80}
    digest = canonical_sha256(args)
    st = BreakerState(spend_last_24h=4000.0, calls_last_1m=2, backend_p99_latency_ms=120.0)
    times = []
    for _ in range(10000):
        t0 = time.perf_counter_ns()
        gate.evaluate("agent-1", "issue_rework_po", args, "v1.2.0", st, operand_digest=digest)
        times.append((time.perf_counter_ns() - t0) / 1e6)
    times.sort()
    print(f"\nBenchmark (10,000 runs): p50={times[5000]:.4f} ms, p99={times[9900]:.4f} ms")
