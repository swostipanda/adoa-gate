#!/usr/bin/env python3
"""
adoa_gate.py — Zero-dependency reference implementation of A-DoA
(Agent Delegation of Authority / FINOS AIGF mi-24, Zenodo DOI: 10.5281/zenodo.23275113).

Enforces four deterministic stages before any AI agent / MCP tool write executes:
  1. Delegate: Price calls from a read-only catalog and assign Tiers T0..T3.
  2. Bound:    Evaluate sliding-window circuit breakers ST-01..ST-05.
  3. Record:   Pre-compute an HMAC-signed rollback_token and decision record.
  4. Own:      Verify an active human control_owner_id with sufficient signing limit.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any


def canonical_sha256(payload: dict[str, Any]) -> str:
    """Compute SHA-256 over deterministic canonical JSON bytes."""
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


@dataclass
class ToolPolicy:
    """Policy configuration owned by human control owner & finance (never by the LLM)."""
    single_call_limit: float = 5000.0
    max_allowed_limit: float = 50000.0
    daily_budget: float = 50000.0
    budget_soft_pct: float = 0.80
    max_calls_per_min: int = 20
    max_daily_rollbacks: int = 2
    max_override_rate: float = 0.10
    max_disagreement: float = 0.25
    min_confidence: float = 0.70
    max_error_rate_5m: float = 0.05
    max_latency_ms: float = 2000.0
    fixed_penalty: float = 0.0
    reversible: bool = True
    prohibited: bool = False
    control_owner_id: str = ""
    owner_signing_limit: float = 0.0


@dataclass
class BreakerState:
    """Sliding-window runtime counters per (agent_id, tool_name)."""
    spend_last_24h: float = 0.0
    calls_last_1m: int = 0
    rollbacks_last_24h: int = 0
    override_rate_24h: float = 0.0
    backend_5xx_rate_5m: float = 0.0
    backend_p99_latency_ms: float = 0.0


@dataclass
class GateDecision:
    tier: str
    http_status: int
    breaker: str
    outcome: str
    estimated_cost: float = 0.0
    record: dict[str, Any] = field(default_factory=dict)


class ADoAGate:
    """Deterministic pre-execution liability gate for MCP & agent tool calls."""

    def __init__(
        self,
        policies: dict[str, ToolPolicy],
        catalog_prices: dict[str, float],
        active_policy_version: str = "v1.2.0",
        signing_secret: bytes = b"change-me-in-production",
    ) -> None:
        self.policies = policies
        self.catalog_prices = catalog_prices
        self.active_policy_version = active_policy_version
        self.signing_secret = signing_secret

    def evaluate(
        self,
        agent_id: str,
        tool_name: str,
        tool_args: dict[str, Any],
        policy_version: str,
        state: BreakerState,
        *,
        read_only: bool = False,
        operand_digest: str | None = None,
        disagreement_score: float = 0.0,
        input_confidence: float = 1.0,
        target_key: str = "",
        pre_state: dict[str, Any] | None = None,
    ) -> GateDecision:
        cfg = self.policies.get(tool_name)
        if cfg is None or cfg.prohibited:
            return GateDecision("T3", 403, "NONE", "DENIED_PROHIBITED")

        # Stage 4 (fail-closed pre-check): Active human control owner binding
        if not cfg.control_owner_id or cfg.owner_signing_limit < cfg.daily_budget:
            return GateDecision("T0", 403, "OWN_FAIL_CLOSED", "BLOCKED_NO_ACTIVE_OWNER")

        # Stage 1: Delegate — Read-only queries pass immediately
        if read_only:
            return GateDecision("T0", 200, "NONE", "READ_ONLY", 0.0)

        sku = tool_args.get("sku", "")
        qty = float(tool_args.get("qty", 0))
        if sku not in self.catalog_prices or qty < 0:
            return GateDecision("T0", 400, "ST-04", "BLOCKED_INVALID_SKU_OR_QTY")

        # Price from authoritative read-only catalog (ignore any LLM-supplied price)
        estimated_cost = qty * self.catalog_prices[sku] + cfg.fixed_penalty
        if estimated_cost > cfg.max_allowed_limit:
            return GateDecision("T3", 403, "NONE", "DENIED_EXCEEDS_MAX_LIMIT", estimated_cost)

        if estimated_cost > cfg.single_call_limit or not cfg.reversible:
            return GateDecision("T1", 202, "NONE", "HELD_FOR_HUMAN_APPROVAL", estimated_cost)

        # Stage 2: Bound — Five deterministic circuit breakers (ST-01..ST-05)
        if (
            state.backend_5xx_rate_5m > cfg.max_error_rate_5m
            or state.backend_p99_latency_ms > cfg.max_latency_ms
        ):
            return GateDecision("T0", 503, "ST-05", "CIRCUIT_OPEN_READ_ONLY", estimated_cost)

        expected_digest = canonical_sha256(tool_args)
        if policy_version != self.active_policy_version or (
            operand_digest is not None and not hmac.compare_digest(operand_digest, expected_digest)
        ):
            return GateDecision("T0", 409, "ST-04", "BLOCKED_STALE_OR_UNVERIFIED", estimated_cost)

        if (
            state.spend_last_24h + estimated_cost > cfg.budget_soft_pct * cfg.daily_budget
            or state.calls_last_1m >= cfg.max_calls_per_min
        ):
            return GateDecision("T1", 202, "ST-01", "HELD_BLAST_RADIUS_CAP", estimated_cost)

        if (
            state.rollbacks_last_24h >= cfg.max_daily_rollbacks
            or state.override_rate_24h > cfg.max_override_rate
        ):
            return GateDecision("T1", 202, "ST-02", "FROZEN_OWNER_RESET_REQUIRED", estimated_cost)

        if disagreement_score > cfg.max_disagreement or input_confidence < cfg.min_confidence:
            return GateDecision("T1", 202, "ST-03", "ROUTED_TO_HUMAN_TRIAGE", estimated_cost)

        # Stage 3: Record — Pre-compute rollback_token and signed decision record
        rollback_payload = {
            "inverse_tool": f"cancel_{tool_name}",
            "target_key": target_key,
            "pre_state": pre_state or {},
        }
        rb_bytes = json.dumps(rollback_payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        rollback_token = hmac.new(self.signing_secret, rb_bytes, hashlib.sha256).hexdigest()

        record = {
            "decision_id": str(uuid.uuid4()),
            "timestamp_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "schema_version": "1.2.0",
            "agent_id": agent_id,
            "control_owner_id": cfg.control_owner_id,
            "autonomy_tier": "T2",
            "decision_outcome": "APPROVED",
            "policy_version": self.active_policy_version,
            "blast_radius_usd": estimated_cost,
            "resolved_action_digest": expected_digest,
            "tripped_trigger": "NONE",
            "rollback_token": rollback_token,
        }
        sig_bytes = json.dumps(record, sort_keys=True, separators=(",", ":")).encode("utf-8")
        record["signature"] = hmac.new(self.signing_secret, sig_bytes, hashlib.sha256).hexdigest()

        return GateDecision("T2", 200, "NONE", "APPROVED", estimated_cost, record)
