"""Unit tests for Camp-3 middleware wrappers, WORM DENY replay, and portable bundle verifier."""

from __future__ import annotations

import json

import pytest

from proofchain.closed_loop import (
    PolicyBoundActivationDigest,
    sha256_hex,
    validate_cpa_irc_7216_guard,
    validate_mortgage_gse_sec4_guard,
)
from proofchain.middleware import (
    InMemoryProofchainPEP,
    is_scope_prefix_subset,
    is_target_within_scope,
    run_middleware_self_test,
    validate_passport_chain,
    verify_portable_bundle,
    wrap_mastra_step,
    wrap_stagehand_action,
)
from proofchain.underwriting import build_detached_sd_jwt_envelope


def _root_passport(base_ep: int) -> dict[str, object]:
    return {
        "passport_id": "root-01",
        "task_id": "task-01",
        "domain_key": "mortgage_gse_vault",
        "principal_ref": "human:cco-nmls-100",
        "issuer_ref": "policy-authority:fannie-sec4",
        "agent_actor_ref": "agent:coordinator",
        "parent_passport_id": None,
        "intent_sha256": sha256_hex("approve-cd"),
        "authority_refs": ["FANNIE_MAE_INFOSEC_SEC4"],
        "allowed_capabilities": ["vault.ecoa.log", "vault.binder.export"],
        "allowed_scope_prefixes": ["vault://mortgage_gse/"],
        "max_budget_usd": 100.0,
        "issued_at_epoch": base_ep - 60,
        "expires_at_epoch": base_ep + 3600,
        "policy_version": "nymrel.vault.mortgage_gse.v1",
        "trace_ref": "trace:test",
        "delegation_depth": 0,
    }


def test_middleware_self_test_passes_offline_under_25ms() -> None:
    res = run_middleware_self_test()
    assert res["passed"] is True
    assert res["offline_mode"] is True
    assert res["allow_wrapper_latency_ms"] < 25.0
    assert res["melted_ood_worm_receipt_recorded"] is True
    assert res["domain_guard_worm_receipt_recorded"] is True
    assert res["replayable_ood_melt_rate"] == 0.25
    assert res["clean_bundle_valid"] is True
    assert res["rehashed_deny_to_allow_caught"] is True


def test_monotonic_passport_delegation_and_scope_traversal_guards() -> None:
    base_ep = 1_800_400_000
    pep = InMemoryProofchainPEP()
    root = pep.register_passport(_root_passport(base_ep))
    assert root["delegation_depth"] == 0

    # Self-issued root authority rejected
    rogue = dict(_root_passport(base_ep))
    rogue["passport_id"] = "rogue-root"
    rogue["issuer_ref"] = "agent:coordinator"
    with pytest.raises(ValueError, match="SELF_ISSUED_ROOT_AUTHORITY_FORBIDDEN"):
        pep.register_passport(rogue)

    # Valid monotonic child succeeds
    child = {
        **_root_passport(base_ep),
        "passport_id": "child-01",
        "parent_passport_id": "root-01",
        "issuer_ref": "agent:coordinator",
        "agent_actor_ref": "agent:stagehand-worker",
        "allowed_capabilities": ["vault.ecoa.log"],
        "allowed_scope_prefixes": ["vault://mortgage_gse/loans/"],
        "max_budget_usd": 50.0,
        "expires_at_epoch": base_ep + 1800,
        "delegation_depth": 1,
    }
    reg_child = pep.register_passport(child)
    assert reg_child["delegation_depth"] == 1
    ok, reason = validate_passport_chain([root, reg_child])
    assert ok is True
    assert reason == "VALID_SUBSET_CHAIN"

    # Capability escalation in child rejected
    bad_child = {
        **child,
        "passport_id": "child-bad-cap",
        "allowed_capabilities": ["vault.ecoa.log", "vault.admin.delete"],
    }
    with pytest.raises(ValueError, match="CAPABILITY_ESCALATION_DENIED"):
        pep.register_passport(bad_child)

    # Traversal paths rejected
    assert is_scope_prefix_subset(["vault://mortgage_gse/loans/"], ["vault://mortgage_gse/"])
    assert not is_scope_prefix_subset(["vault://mortgage_gse/../etc"], ["vault://mortgage_gse/"])
    assert is_target_within_scope("vault://mortgage_gse/loans/1", ["vault://mortgage_gse/loans/"])
    assert not is_target_within_scope("vault://mortgage_gse/loans/../secret", ["vault://mortgage_gse/"])


def test_stagehand_and_mastra_wrappers_emit_worm_deny_receipts_and_catch_tamper() -> None:
    base_ep = 1_800_500_000
    pep = InMemoryProofchainPEP()
    pep.register_passport(_root_passport(base_ep))
    pep.register_passport(
        {
            "passport_id": "root-cpa-01",
            "task_id": "task-cpa-01",
            "domain_key": "cpa_irc_7216_vault",
            "principal_ref": "human:cpa-partner",
            "issuer_ref": "policy-authority:irs-7216",
            "agent_actor_ref": "agent:mastra-worker",
            "parent_passport_id": None,
            "intent_sha256": sha256_hex("reconcile"),
            "authority_refs": ["IRS_IRC_7216"],
            "allowed_capabilities": ["vault.consent_7216.record"],
            "allowed_scope_prefixes": ["vault://cpa_irc_7216/"],
            "max_budget_usd": 0.0,
            "issued_at_epoch": base_ep - 60,
            "expires_at_epoch": base_ep + 3600,
            "policy_version": "nymrel.vault.cpa_7216.v1",
            "trace_ref": "trace:cpa",
            "delegation_depth": 0,
        }
    )

    m_pol = sha256_hex("fannie-sec4-v1")
    m_keys = (
        "borrower_loan_digest_sha256",
        "decision_type",
        "human_underwriter_attestation",
        "trid_closing_disclosure_lender_fees_cents",
        "trid_loan_estimate_lender_fees_cents",
        "worm_immutability_enforced",
        "worm_retention_days",
    )
    m_act = PolicyBoundActivationDigest(
        engine_slug="regulated-ai-evidence-vault",
        validator_code_sha256=sha256_hex("val-m"),
        regulatory_policy_id="FANNIE_MAE_INFOSEC_SEC4",
        regulatory_policy_version_sha256=m_pol,
        canonical_schema_keys=m_keys,
    )

    c_pol = sha256_hex("irc-7216-v1")
    c_keys = (
        "circular_230_hitl_reviewed",
        "circular_230_practitioner_ref",
        "taxpayer_7216_consent",
        "worm_immutability_enforced",
        "worm_retention_days",
    )
    c_act = PolicyBoundActivationDigest(
        engine_slug="regulated-ai-evidence-vault",
        validator_code_sha256=sha256_hex("val-c"),
        regulatory_policy_id="IRS_IRC_7216",
        regulatory_policy_version_sha256=c_pol,
        canonical_schema_keys=c_keys,
    )

    side_effects: list[str] = []
    stagehand = wrap_stagehand_action(
        lambda _ctx: side_effects.append("sh") or "OK",
        pep=pep,
        activation_digest=m_act,
        capability="vault.ecoa.log",
        target_path="vault://mortgage_gse/loan-1",
        actor_ref="agent:coordinator",
        passport_id="root-01",
        domain_guard=validate_mortgage_gse_sec4_guard,
    )
    mastra = wrap_mastra_step(
        lambda _ctx: side_effects.append("ms") or "OK",
        pep=pep,
        activation_digest=c_act,
        step_id="step-7216",
        capability="vault.consent_7216.record",
        target_path="vault://cpa_irc_7216/ret-1",
        actor_ref="agent:mastra-worker",
        passport_id="root-cpa-01",
        domain_guard=validate_cpa_irc_7216_guard,
    )

    st = sha256_hex("pinned-state")
    valid_m = {
        "borrower_loan_digest_sha256": sha256_hex("loan-1"),
        "decision_type": "closing_disclosure_approval",
        "trid_loan_estimate_lender_fees_cents": 100_000,
        "trid_closing_disclosure_lender_fees_cents": 100_000,
        "human_underwriter_attestation": {
            "underwriter_nmls_or_license_id": "NMLS-1",
            "underwriter_name_ref": "human:uw-1",
            "supervisory_role": "DE_UNDERWRITER",
        },
        "worm_retention_days": 2555,
        "worm_immutability_enforced": True,
    }
    # 1. Stagehand ALLOW
    r1 = stagehand(
        dom_selector="#approve",
        active_policy_version_sha256=m_pol,
        observed_schema_keys=m_keys,
        payload=valid_m,
        expected_state_sha256=st,
        observed_state_sha256=st,
        sequence_nonce=1,
        idempotency_key="k1",
        timestamp_epoch=base_ep,
    )
    assert r1["decision"] == "ALLOW"
    assert r1["wrapper_latency_ms"] < 25.0

    # 2. Stagehand TRID fee drift -> DOMAIN_GUARD_BLOCKED WORM receipt
    r2 = stagehand(
        dom_selector="#approve",
        active_policy_version_sha256=m_pol,
        observed_schema_keys=m_keys,
        payload={**valid_m, "trid_closing_disclosure_lender_fees_cents": 100_050},
        expected_state_sha256=st,
        observed_state_sha256=st,
        sequence_nonce=2,
        idempotency_key="k2",
        timestamp_epoch=base_ep + 1,
    )
    assert r2["execution_state"] == "DOMAIN_GUARD_BLOCKED"
    assert r2["action_receipt"]["gateway_bridge_status"] == "DOMAIN_GUARD_BLOCKED"

    # 3. Mastra MELTED_OOD on NaN zscore -> MELTED_OOD_BLOCKED WORM receipt
    r3 = mastra(
        workflow_run_id="wf-1",
        active_policy_version_sha256=c_pol,
        observed_schema_keys=c_keys,
        step_input={},
        expected_state_sha256=st,
        observed_state_sha256=st,
        sequence_nonce=1,
        idempotency_key="k3",
        timestamp_epoch=base_ep + 2,
        max_numeric_zscore=float("nan"),
    )
    assert r3["execution_state"] == "MELTED_OOD"
    assert r3["action_receipt"]["gateway_bridge_status"] == "MELTED_OOD_BLOCKED"
    assert side_effects == ["sh"]

    # Attach detached SD-JWT envelope and verify complete bundle offline
    bundle = pep.export_portable_bundle()
    key = b"unit-test-hmac-signing-key-32bytes"
    env = build_detached_sd_jwt_envelope(
        issuer_ref="policy-authority:fannie-sec4",
        subject_agent_ref="agent:coordinator",
        root_passport_sha256=bundle["passports"][0]["passport_sha256"],
        leaf_passport_sha256=bundle["passports"][0]["passport_sha256"],
        bundle_sha256=bundle["bundle_sha256"],
        policy_version_sha256=m_pol,
        max_budget_usd=100.0,
        issued_at_epoch=base_ep - 60,
        expires_at_epoch=base_ep + 3600,
        selective_claims={"tier": "TIER_1", "internal_ref": "hidden"},
        signing_key=key,
        disclose_claim_keys=["tier"],
    )
    verified = verify_portable_bundle(
        {**bundle, "detached_mandate_envelope": env},
        detached_signing_secret=key,
    )
    assert verified["valid"] is True
    assert verified["detached_mandate_verification"]["valid"] is True
    assert verified["prevented_loss_telemetry"]["ood_melt_worm_receipts"] == 1
    assert verified["prevented_loss_telemetry"]["domain_guard_worm_receipts"] == 1

    # Tampering bundle_sha256 fails closed
    bad_bundle = json.loads(json.dumps(bundle))
    bad_bundle["bundle_sha256"] = "f" * 64
    bad_verify = verify_portable_bundle(bad_bundle)
    assert bad_verify["valid"] is False
    assert "BUNDLE_DIGEST_MISMATCH" in bad_verify["reason_codes"]


def test_pep_denial_paths_and_bundle_verifier_exhaustive_checks() -> None:
    base_ep = 1_800_600_000
    pep = InMemoryProofchainPEP()
    root = pep.register_passport(_root_passport(base_ep))
    st = sha256_hex("state-1")

    # Enforce various PEP denial paths: secret leak, unknown passport, expired, not yet valid,
    # missing capability, out of scope, budget exceeded, replay nonce, duplicate idempotency key
    common = {
        "passport_id": "root-01",
        "actor_ref": "agent:coordinator",
        "capability": "vault.ecoa.log",
        "target_path": "vault://mortgage_gse/loan-1",
        "requested_spend_usd": 40.0,
        "expected_state_sha256": st,
        "observed_state_sha256": st,
        "timestamp_epoch": base_ep,
    }
    assert pep.enforce(
        request_id="r-allow",
        idempotency_key="idem-allow",
        sequence_nonce=5,
        **common,
    )["decision"] == "ALLOW"
    assert pep.enforce(
        request_id="r-secret",
        idempotency_key="idem-sec",
        sequence_nonce=6,
        payload_preview="sk_live_ABCDEF123456",
        **common,
    )["reason_code"] == "SECRET_LEAK_DETECTED"
    assert pep.enforce(
        request_id="r-missing-p",
        idempotency_key="idem-mp",
        sequence_nonce=6,
        **{**common, "passport_id": "unknown"},
    )["reason_code"] == "PASSPORT_NOT_FOUND"
    assert pep.enforce(
        request_id="r-exp",
        idempotency_key="idem-exp",
        sequence_nonce=6,
        **{**common, "timestamp_epoch": base_ep + 4000},
    )["reason_code"] == "MANDATE_EXPIRED"
    assert pep.enforce(
        request_id="r-early",
        idempotency_key="idem-early",
        sequence_nonce=6,
        **{**common, "timestamp_epoch": base_ep - 1000},
    )["reason_code"] == "MANDATE_NOT_YET_VALID"
    assert pep.enforce(
        request_id="r-cap",
        idempotency_key="idem-cap",
        sequence_nonce=6,
        **{**common, "capability": "vault.unknown"},
    )["reason_code"] == "CAPABILITY_NOT_GRANTED"
    assert pep.enforce(
        request_id="r-scope",
        idempotency_key="idem-scope",
        sequence_nonce=6,
        **{**common, "target_path": "vault://other/loan-1"},
    )["reason_code"] == "TARGET_OUTSIDE_SCOPE"
    assert pep.enforce(
        request_id="r-budget",
        idempotency_key="idem-budget",
        sequence_nonce=6,
        **{**common, "requested_spend_usd": 70.0},
    )["reason_code"] == "BUDGET_LIMIT_EXCEEDED"
    assert pep.enforce(
        request_id="r-stale",
        idempotency_key="idem-stale",
        sequence_nonce=5,
        **common,
    )["reason_code"] == "REPLAY_OR_STALE_NONCE"
    assert pep.enforce(
        request_id="r-dup-idem",
        idempotency_key="idem-allow",
        sequence_nonce=6,
        **common,
    )["reason_code"] == "DUPLICATE_IDEMPOTENCY_KEY"

    # Add valid attestation, outcome, and revocation, then verify full clean-room replay
    allow_rcpt_id = pep.action_receipts[0]["receipt_id"]
    att_body = {
        "attestation_id": "att-1",
        "receipt_id": allow_rcpt_id,
        "domain_key": "mortgage_gse_vault",
        "verifier_ref": "v:det",
        "verifier_kind": "deterministic",
        "rule_version": "v1",
        "evidence_uri": "vault://mortgage_gse/att-1",
        "artifact_sha256": sha256_hex("art"),
        "passed": True,
        "details": {"ok": True},
        "attested_at_epoch": base_ep + 1,
    }
    pep.evidence_attestations.append({**att_body, "attestation_sha256": sha256_hex(att_body)})

    out_body = {
        "outcome_id": "out-1",
        "receipt_id": allow_rcpt_id,
        "domain_key": "mortgage_gse_vault",
        "outcome_status": "observed",
        "verdict": "COMPLIANT",
        "violation_flag": 0,
        "realized_loss_usd": 0.0,
        "metric_payload": {"boundary_tort_violation": False},
        "observer_ref": "obs:1",
        "recorded_at_epoch": base_ep + 2,
    }
    pep.outcome_receipts.append({**out_body, "outcome_sha256": sha256_hex(out_body)})

    rev_body = {
        "revocation_id": "rev-1",
        "passport_id": root["passport_id"],
        "revoked_by_ref": "human:cco",
        "reason_code": "POST_AUDIT_CLOSE",
        "notes": "closed after run",
        "revoked_at_epoch": base_ep + 5000,
    }
    pep.revocations.append({**rev_body, "revocation_sha256": sha256_hex(rev_body)})

    full_bundle = pep.export_portable_bundle()
    verified = verify_portable_bundle(full_bundle)
    assert verified["valid"] is True
    assert verified["checked_counts"]["revocations"] == 1
    assert verified["checked_counts"]["evidence_attestations"] == 1
    assert verified["checked_counts"]["outcome_receipts"] == 1

    # Invalid bundle type / missing sections / uncertain outcome coercion / bad block status
    assert verify_portable_bundle("not-a-bundle")["valid"] is False
    assert verify_portable_bundle({"passports": []})["valid"] is False

    coerced = json.loads(json.dumps(full_bundle))
    coerced["outcome_receipts"][0]["outcome_status"] = "pending"
    coerced["outcome_receipts"][0]["violation_flag"] = 0
    bad_out = verify_portable_bundle(coerced)
    assert "OUTCOME_UNCERTAINTY_COERCED" in bad_out["reason_codes"]

    with pytest.raises(ValueError):
        pep.record_pre_effect_block_receipt(
            request_id="x",
            idempotency_key="x",
            passport_id="root-01",
            actor_ref="a",
            capability="c",
            target_path="vault://mortgage_gse/1",
            requested_spend_usd=0.0,
            expected_state_sha256=st,
            observed_state_sha256=st,
            sequence_nonce=99,
            timestamp_epoch=base_ep,
            gateway_bridge_status="INVALID",
            gateway_authority="x",
            reason_code="x",
        )

    # Empty chain & scope edge checks
    assert validate_passport_chain([]) == (False, "EMPTY_MANDATE_CHAIN")
    assert not is_scope_prefix_subset([], ["vault://a/"])
    assert not is_target_within_scope("", ["vault://a/"])
    assert is_target_within_scope("vault://a", ["vault://a"])

    # Mastra happy path + custom 2-arg domain guard + malformed bundle tamper branches
    cpa_pep = InMemoryProofchainPEP()
    cpa_pep.register_passport(
        {
            "passport_id": "p-cpa",
            "task_id": "t-cpa",
            "domain_key": "cpa_irc_7216_vault",
            "principal_ref": "human:partner",
            "issuer_ref": "policy:irs",
            "agent_actor_ref": "agent:mastra",
            "parent_passport_id": None,
            "intent_sha256": sha256_hex("cpa"),
            "authority_refs": ["IRS_7216"],
            "allowed_capabilities": ["vault.consent_7216.record"],
            "allowed_scope_prefixes": ["vault://cpa/"],
            "max_budget_usd": 0.0,
            "issued_at_epoch": base_ep - 60,
            "expires_at_epoch": base_ep + 3600,
            "policy_version": "v1",
            "trace_ref": "tr",
            "delegation_depth": 0,
        }
    )
    pol = sha256_hex("p1")
    act = PolicyBoundActivationDigest(
        engine_slug="regulated-ai-evidence-vault",
        validator_code_sha256=sha256_hex("v1"),
        regulatory_policy_id="IRS_7216",
        regulatory_policy_version_sha256=pol,
        canonical_schema_keys=("ok",),
    )
    ms_ok = wrap_mastra_step(
        lambda _inp: "DONE",
        pep=cpa_pep,
        activation_digest=act,
        step_id="s1",
        capability="vault.consent_7216.record",
        target_path="vault://cpa/item-1",
        actor_ref="agent:mastra",
        passport_id="p-cpa",
        domain_guard=lambda payload, _ts: {"valid": bool(payload.get("ok"))},
    )
    ok_step = ms_ok(
        workflow_run_id="wf-ok",
        active_policy_version_sha256=pol,
        observed_schema_keys=("ok",),
        step_input={"ok": True},
        expected_state_sha256=st,
        observed_state_sha256=st,
        sequence_nonce=1,
        idempotency_key="ms-ok-1",
        timestamp_epoch=base_ep,
    )
    assert ok_step["decision"] == "ALLOW"
    assert ok_step["side_effect_result"] == "DONE"

    # Exercise malformed/duplicate/tampered records in verify_portable_bundle
    dirty: dict[str, object] = {
        "passports": [
            {"bad": True},
            root,
            root,
            {**root, "passport_id": "p-bad-sha", "passport_sha256": "0" * 64},
            {
                **root,
                "passport_id": "p-orphan",
                "parent_passport_id": "missing-parent",
                "delegation_depth": 1,
                "passport_sha256": "0" * 64,
            },
        ],
        "revocations": [
            {"bad": True},
            {**rev_body, "revocation_sha256": "0" * 64, "passport_id": "unknown-p"},
            {**rev_body, "revocation_sha256": "0" * 64},
        ],
        "action_receipts": [
            {"bad": True},
            {
                **pep.action_receipts[0],
                "seq_index": 9,
                "prev_receipt_sha256": "1" * 64,
                "receipt_sha256": "2" * 64,
            },
            {
                **pep.action_receipts[0],
                "receipt_id": "rcpt-melt-no-auth",
                "gateway_bridge_status": "MELTED_OOD_BLOCKED",
                "gateway_authority": "bad-auth",
                "decision": "DENY",
                "reason_code": "WRONG",
            },
            {
                **pep.action_receipts[0],
                "receipt_id": "rcpt-guard-no-auth",
                "gateway_bridge_status": "DOMAIN_GUARD_BLOCKED",
                "gateway_authority": "bad-auth",
                "decision": "DENY",
                "reason_code": "WRONG",
            },
        ],
        "evidence_attestations": [
            {"bad": True},
            {**att_body, "receipt_id": "orphan-r", "attestation_sha256": "0" * 64},
            {**att_body, "attestation_sha256": "0" * 64},
        ],
        "outcome_receipts": [
            {"bad": True},
            {
                **out_body,
                "receipt_id": "orphan-r",
                "outcome_status": "invalid_status",
                "outcome_sha256": "0" * 64,
            },
            {**out_body, "outcome_sha256": "0" * 64},
        ],
    }
    dirty_res = verify_portable_bundle(dirty)
    assert dirty_res["valid"] is False
    assert "DUPLICATE_PASSPORT_ID" in dirty_res["reason_codes"]
    assert "REVOCATION_UNKNOWN_PASSPORT" in dirty_res["reason_codes"]
    assert "RECEIPT_SEQUENCE_GAP" in dirty_res["reason_codes"]
    assert "ATTESTATION_ORPHAN_RECEIPT_REF" in dirty_res["reason_codes"]
    assert "INVALID_OUTCOME_STATUS" in dirty_res["reason_codes"]
