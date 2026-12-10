# `adoa-gate` — Lightweight Python Reference Gate for A-DoA (`FINOS mi-24`)

A zero-dependency Python (`>=3.10`) reference implementation of **Agent Delegation of Authority (A-DoA)** — the runtime execution-boundary guardrail merged into the **Linux Foundation / FINOS AI Governance Framework (`mi-24`, [PR #412](https://github.com/finos/ai-governance-framework/pull/412))**.

* **Open Specification (`v1.2.0` Concept DOI):** [10.5281/zenodo.23275113](https://doi.org/10.5281/zenodo.23275113)
* **Overview & Adopters Register:** [swostipanda.github.io/#adoa](https://swostipanda.github.io/#adoa) · [ADOPTERS.md](https://github.com/swostipanda/swostipanda.github.io/blob/main/ADOPTERS.md)
* **Conformance Suites:** [ScopeBlind `v1.2.0` (68/68)](https://github.com/ScopeBlind/agent-governance-testvectors/pull/46) · [IETF WIMSE `0.41.0` (262 vectors)](https://github.com/finos/ai-governance-framework/pull/464)

## What It Enforces (4 Stages)
1. **Delegate (`T0–T3`):** Prices every tool call from an authoritative read-only catalog (`estimated_cost = qty * catalog_price + penalty`, ignoring LLM-supplied prices) and routes to Read-Only (`T0`), Human Queue (`T1`), Bounded Auto-Execute (`T2`), or Hard Block (`T3`).
2. **Bound (`ST-01..ST-05`):** Evaluates 5 deterministic circuit breakers: daily spend/burst caps (`ST-01`), human rollback spikes (`ST-02`), verifier/telemetry drift (`ST-03`), stale policy/digest mismatch (`ST-04`), and backend `5xx`/latency outages (`ST-05`).
3. **Record:** Pre-computes an HMAC-signed `rollback_token` and emits a signed `v1.2.0` decision record.
4. **Own:** Fails closed unless an active `control_owner_id` with sufficient corporate signing limit is bound.

## 30-Second Quickstart

```python
from adoa_gate import ADoAGate, BreakerState, ToolPolicy, canonical_sha256

gate = ADoAGate(
    policies={
        "issue_rework_po": ToolPolicy(
            single_call_limit=5000.0,
            daily_budget=50000.0,
            control_owner_id="ops-owner-01",
            owner_signing_limit=100000.0,
        )
    },
    catalog_prices={"SKU-BAT-88": 50.0},
)

args = {"sku": "SKU-BAT-88", "qty": 80}  # $4,000 <= $5,000 limit
decision = gate.evaluate(
    agent_id="rework-agent-1",
    tool_name="issue_rework_po",
    tool_args=args,
    policy_version="v1.2.0",
    state=BreakerState(spend_last_24h=4000.0, calls_last_1m=2),
    operand_digest=canonical_sha256(args),
    target_key="PO-101",
)
print(decision.tier, decision.outcome, decision.record["rollback_token"])
```

## Run Tests & Benchmark

```bash
python3 test_adoa_gate.py
```

Using `adoa-gate` or evaluating `A-DoA` in your MCP proxy, agent framework, or risk workflow? Register your project in [`ADOPTERS.md`](https://github.com/swostipanda/swostipanda.github.io/blob/main/ADOPTERS.md)!
