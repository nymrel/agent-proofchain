"""Unit tests for PolicyBoundActivationDigest, StructuralExhaustPacketV1, and statutory guards."""

from __future__ import annotations

import ast
import math
import sys
from pathlib import Path

import pytest

from proofchain.closed_loop import (
    ClosedLoopWireViolation,
    PolicyBoundActivationDigest,
    is_agent_self_attestation,
    redact_secrets,
    scan_for_leaked_secrets,
    scan_payload_for_pii_and_secrets,
    sha256_hex,
    validate_cpa_irc_7216_guard,
    validate_mortgage_gse_sec4_guard,
    validate_structural_exhaust_packet,
    validate_ucp_pr1052_guard,
    verify_structural_exhaust_packet,
)


def _valid_packet() -> dict[str, object]:
    return {
        "schema_version": "nymrel.structural_exhaust_packet.v1",
        "node_pubkey_sha256": sha256_hex("node-01"),
        "engine_slug": "regulated-ai-evidence-vault",
        "rail_used": "RAIL_3_OPEN_SOURCE_CORE_MAGNET",
        "domain_enum": "MORTGAGE_GSE_INFOSEC_SEC4",
        "engine_generation": 2,
        "policy_version_sha256": sha256_hex("fannie-mae-sec4-2027-01-18"),
        "activation_digest_sha256": sha256_hex("act-01"),
        "t0_commitment_sha256": sha256_hex("t0-01"),
        "t1_outcome_sha256": sha256_hex("t1-01"),
        "predicted_prob": 0.94,
        "observed_outcome": 1,
        "disposition_enum": "POSITIVE_VERIFIED",
        "mutation_kill_verified": True,
        "pep_enforced": True,
        "latency_bucket": "LTE_25MS",
        "exposure_bucket": "BIN_1000_5000_USD",
        "invariant_flags": {
            "ZERO_PII_WORM_VERIFIED": True,
            "TRID_ZERO_TOLERANCE_OK": True,
        },
        "committed_at_epoch": 1_800_000_000,
        "resolved_at_epoch": 1_800_003_600,
    }


def test_policy_bound_activation_digest_melts_on_statutory_shift_and_non_finite_zscore() -> None:
    ucp_old = sha256_hex("ucp-2026-q4")
    ucp_pr1052 = sha256_hex("ucp-2027-01-07-pr1052")
    digest = PolicyBoundActivationDigest(
        engine_slug="agent-ready-ucp-engine",
        validator_code_sha256=sha256_hex("validator-v1.2"),
        regulatory_policy_id="UCP_PR1052_CREATE_CHECKOUT",
        regulatory_policy_version_sha256=ucp_old,
        canonical_schema_keys=("cart_id", "currency", "mandate_sha256"),
    )
    fast = digest.evaluate_runtime_drift(
        active_policy_version_sha256=ucp_old,
        observed_schema_keys=("cart_id", "currency", "mandate_sha256"),
        max_numeric_zscore=1.1,
    )
    assert fast["execution_state"] == "CRYSTALLIZED_FAST_PATH"
    assert fast["reasons"] == []

    # Policy version shifts while DOM/JSON schema keys stay identical -> MUST MELT!
    shifted = digest.evaluate_runtime_drift(
        active_policy_version_sha256=ucp_pr1052,
        observed_schema_keys=("cart_id", "currency", "mandate_sha256"),
        max_numeric_zscore=0.2,
    )
    assert shifted["execution_state"] == "MELTED_OOD"
    assert "REGULATORY_POLICY_VERSION_DRIFT" in shifted["reasons"]

    # Schema drift + numeric OOD drift
    schema_ood = digest.evaluate_runtime_drift(
        active_policy_version_sha256=ucp_old,
        observed_schema_keys=("cart_id", "unexpected_key"),
        max_numeric_zscore=4.5,
    )
    assert "STRUCTURAL_SCHEMA_KEY_DRIFT" in schema_ood["reasons"]
    assert "NUMERIC_ZSCORE_OOD_DRIFT" in schema_ood["reasons"]

    # IEEE-754 NaN and +/-Inf MUST fail closed to MELTED_OOD
    for bad_z in (float("nan"), float("inf"), float("-inf")):
        non_finite = digest.evaluate_runtime_drift(
            active_policy_version_sha256=ucp_old,
            observed_schema_keys=("cart_id", "currency", "mandate_sha256"),
            max_numeric_zscore=bad_z,
        )
        assert non_finite["execution_state"] == "MELTED_OOD"
        assert "NUMERIC_ZSCORE_NON_FINITE_OOD" in non_finite["reasons"]
        assert non_finite["max_numeric_zscore"] is None

    # Invalid hex digests rejected
    bad_act = PolicyBoundActivationDigest(
        engine_slug="agent-ready-ucp-engine",
        validator_code_sha256="not-hex",
        regulatory_policy_id="ID",
        regulatory_policy_version_sha256=ucp_old,
        canonical_schema_keys=("a",),
    )
    with pytest.raises(ClosedLoopWireViolation):
        bad_act.compute_activation_sha256()


def test_structural_exhaust_packet_allowlist_state_machine_and_idempotent_verify() -> None:
    clean = validate_structural_exhaust_packet(_valid_packet())
    assert "packet_sha256" in clean
    reverified = verify_structural_exhaust_packet(clean)
    assert reverified["packet_sha256"] == clean["packet_sha256"]

    # Tampered packet_sha256 fails closed
    tampered = dict(clean)
    tampered["packet_sha256"] = "0" * 64
    with pytest.raises(ClosedLoopWireViolation):
        verify_structural_exhaust_packet(tampered)

    # Extra property blocked
    extra = _valid_packet()
    extra["client_email"] = "alice@example.com"
    with pytest.raises(ClosedLoopWireViolation):
        validate_structural_exhaust_packet(extra)

    # Free text inside invariant_flags blocked
    bad_flag = _valid_packet()
    bad_flag["invariant_flags"] = {"alice@example.com": True}
    with pytest.raises(ClosedLoopWireViolation):
        validate_structural_exhaust_packet(bad_flag)

    # NaN probability blocked
    bad_prob = _valid_packet()
    bad_prob["predicted_prob"] = math.nan
    with pytest.raises(ClosedLoopWireViolation):
        validate_structural_exhaust_packet(bad_prob)

    # Bi-temporal state machine: PENDING_T1 cannot carry observed_outcome or t1 digest
    pending_bad = _valid_packet()
    pending_bad["disposition_enum"] = "PENDING_T1"
    with pytest.raises(ClosedLoopWireViolation):
        validate_structural_exhaust_packet(pending_bad)

    pending_ok = _valid_packet()
    pending_ok["disposition_enum"] = "PENDING_T1"
    pending_ok["observed_outcome"] = None
    pending_ok["t1_outcome_sha256"] = None
    pending_ok["resolved_at_epoch"] = None
    assert validate_structural_exhaust_packet(pending_ok)["disposition_enum"] == "PENDING_T1"

    # NEGATIVE_BOUNDARY_MISS must have observed_outcome=0
    neg_bad = _valid_packet()
    neg_bad["disposition_enum"] = "NEGATIVE_BOUNDARY_MISS"
    with pytest.raises(ClosedLoopWireViolation):
        validate_structural_exhaust_packet(neg_bad)

    # Strict causality: resolved_at_epoch <= committed_at_epoch rejected
    causal_bad = _valid_packet()
    causal_bad["resolved_at_epoch"] = causal_bad["committed_at_epoch"]
    with pytest.raises(ClosedLoopWireViolation):
        validate_structural_exhaust_packet(causal_bad)


def test_statutory_guards_enforce_mortgage_cpa_circular230_and_ucp_invariants() -> None:
    now = 1_800_300_000

    # Mortgage Fannie Mae Sec. 4 + TRID 0%
    valid_m = {
        "borrower_loan_digest_sha256": sha256_hex("loan-01"),
        "decision_type": "closing_disclosure_approval",
        "trid_loan_estimate_lender_fees_cents": 120_000,
        "trid_closing_disclosure_lender_fees_cents": 120_000,
        "human_underwriter_attestation": {
            "underwriter_nmls_or_license_id": "NMLS-448912",
            "underwriter_name_ref": "human:de-underwriter-01",
            "supervisory_role": "DE_UNDERWRITER",
        },
        "worm_retention_days": 2555,
        "worm_immutability_enforced": True,
    }
    assert validate_mortgage_gse_sec4_guard(valid_m, now)["valid"] is True

    bad_m = dict(valid_m)
    bad_m["trid_closing_disclosure_lender_fees_cents"] = 120_001
    bad_m["worm_retention_days"] = 7
    bad_m["borrower_ssn"] = "123-45-6789"
    res_m = validate_mortgage_gse_sec4_guard(bad_m, now)
    assert res_m["valid"] is False
    assert "TRID_ZERO_TOLERANCE_LENDER_FEE_DRIFT" in res_m["reason_codes"]
    assert "INSUFFICIENT_WORM_RETENTION_LT_7YR" in res_m["reason_codes"]
    assert "MORTGAGE_RAW_PII_EXFILTRATION_BLOCKED" in res_m["reason_codes"]

    # CPA IRS IRC 7216 + Circular 230 Anti-Agent-Self-Attestation Parity
    valid_c = {
        "taxpayer_7216_consent": {
            "consent_sha256": sha256_hex("consent-01"),
            "signed_at_epoch": now - 3600,
            "expires_at_epoch": now + 86_400,
            "consent_scope_type": "SPECIFIC_DISCLOSURE_OR_USE",
            "named_recipient_ref": "vendor:vault-processor",
            "specific_purpose_code": "WORKPAPER_RECONCILIATION",
            "signed_prior_to_disclosure": True,
            "revocable_by_taxpayer": True,
        },
        "circular_230_hitl_reviewed": True,
        "circular_230_practitioner_ref": "cpa-ptin-digest:7b21f09a",
        "worm_retention_days": 2555,
        "worm_immutability_enforced": True,
    }
    assert (
        validate_cpa_irc_7216_guard(
            valid_c, now, executing_agent_actor_ref="agent:mastra-tax-worker"
        )["valid"]
        is True
    )

    for self_ref in ("agent:mastra-tax-worker", "bot:tax-auto-signer"):
        bad_c = {**valid_c, "circular_230_practitioner_ref": self_ref}
        res_c = validate_cpa_irc_7216_guard(
            bad_c, now, executing_agent_actor_ref="agent:mastra-tax-worker"
        )
        assert res_c["valid"] is False
        assert "OPR_2026_19_SELF_ATTESTED_AGENT_FORBIDDEN" in res_c["reason_codes"]

    # UCP PR #1052 Checkout Guard
    valid_ucp = {
        "quoted_total_cents": 4999,
        "checkout_total_cents": 4999,
        "mandate_max_cents": 5000,
        "mandate_sha256": sha256_hex("mandate-01"),
        "ucp_pr1052_strict_ref_validated": True,
    }
    assert validate_ucp_pr1052_guard(valid_ucp, now)["valid"] is True

    bad_ucp = {**valid_ucp, "checkout_total_cents": 5500, "ucp_pr1052_strict_ref_validated": False}
    res_ucp = validate_ucp_pr1052_guard(bad_ucp, now)
    assert res_ucp["valid"] is False
    assert "UCP_ZERO_TOLERANCE_QUOTE_DRIFT" in res_ucp["reason_codes"]
    assert "UCP_MANDATE_CAP_EXCEEDED" in res_ucp["reason_codes"]
    assert "UCP_PR1052_STRICT_REF_UNVERIFIED" in res_ucp["reason_codes"]


def test_secret_and_pii_scanners_and_zero_proprietary_purity() -> None:
    sample = "token=sk_live_ABCDEF123456 ssn=123-45-6789 ein=12-3456789"
    hits = scan_for_leaked_secrets(sample)
    assert "stripe_live_secret_key" in hits
    assert "raw_us_ssn" in hits
    assert "raw_irs_ein" in hits
    redacted = redact_secrets(sample)
    assert "123-45-6789" not in redacted
    assert "sk_live_ABCDEF123456" not in redacted
    assert scan_payload_for_pii_and_secrets({"raw_form_1040_lines": {"agi": 100}})
    assert is_agent_self_attestation("agent:worker") is True
    assert is_agent_self_attestation("human:cpa-1", "agent:worker") is False

    # Verify zero proprietary leaks and 100% Python stdlib imports across all src/proofchain/ files
    repo_root = Path(__file__).resolve().parents[1]
    src_dir = repo_root / "src" / "proofchain"
    stdlib_names = set(sys.stdlib_module_names)
    forbidden_markers = (
        "portfolio-control",
        "tools.agentic_os",
        "collective_intelligence.db",
        "causal_reality_memory.db",
        "trust_surety_plane.db",
        "agentic_capital.db",
        ".studio-secrets",
    )
    for py_file in src_dir.glob("*.py"):
        text = py_file.read_text(encoding="utf-8")
        for marker in forbidden_markers:
            assert marker not in text, f"Forbidden marker {marker!r} found in {py_file.name}"
        tree = ast.parse(text)
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert alias.name.split(".")[0] in stdlib_names
            elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                top = node.module.split(".")[0]
                assert top in stdlib_names or top == "proofchain"

    license_text = (repo_root / "LICENSE").read_text(encoding="utf-8")
    assert "MIT License" in license_text


def test_closed_loop_edge_cases_and_guard_branches() -> None:
    # Non-mapping, missing keys, invalid schema_version, invalid hex, invalid enums/types
    with pytest.raises(ClosedLoopWireViolation):
        validate_structural_exhaust_packet("not-a-dict")
    with pytest.raises(ClosedLoopWireViolation):
        verify_structural_exhaust_packet(["not-a-dict"])
    with pytest.raises(ClosedLoopWireViolation):
        validate_structural_exhaust_packet(
            {"schema_version": "nymrel.structural_exhaust_packet.v1"}
        )

    for key, bad_val in (
        ("schema_version", "wrong"),
        ("node_pubkey_sha256", "short"),
        ("t1_outcome_sha256", "short"),
        ("engine_slug", "unknown-engine"),
        ("rail_used", "UNKNOWN_RAIL"),
        ("domain_enum", "UNKNOWN_DOMAIN"),
        ("disposition_enum", "UNKNOWN_DISP"),
        ("engine_generation", 0),
        ("observed_outcome", True),
        ("pep_enforced", "yes"),
        ("latency_bucket", "bad-bucket"),
        ("invariant_flags", {"OK": "not-bool"}),
        ("committed_at_epoch", 0),
    ):
        pkt = _valid_packet()
        pkt[key] = bad_val
        with pytest.raises(ClosedLoopWireViolation):
            validate_structural_exhaust_packet(pkt)

    # POSITIVE_VERIFIED missing t1_outcome_sha256 rejected
    pos_bad = _valid_packet()
    pos_bad["t1_outcome_sha256"] = None
    with pytest.raises(ClosedLoopWireViolation):
        validate_structural_exhaust_packet(pos_bad)

    # Invalid regulatory_policy_version_sha256
    bad_pol_act = PolicyBoundActivationDigest(
        engine_slug="agent-ready-ucp-engine",
        validator_code_sha256=sha256_hex("ok"),
        regulatory_policy_id="ID",
        regulatory_policy_version_sha256="bad",
        canonical_schema_keys=("a",),
    )
    with pytest.raises(ClosedLoopWireViolation):
        bad_pol_act.compute_activation_sha256()

    # Empty secret scan, bytes sha256, non-json payload scan, blank self-attestation
    assert scan_for_leaked_secrets("") == []
    assert len(sha256_hex(b"raw-bytes")) == 64
    assert scan_payload_for_pii_and_secrets({"items": [1, {"x": "ok"}]}) == []
    assert is_agent_self_attestation("") is True
    assert is_agent_self_attestation("autonomous_reviewer") is True

    # Mortgage guard branches: missing attestation, self-attested underwriter, invalid role,
    # invalid TRID fees, worm_immutability_enforced=False
    now = 1_800_300_000
    m_missing = {
        "decision_type": "adverse_action",
        "trid_loan_estimate_lender_fees_cents": -1,
        "trid_closing_disclosure_lender_fees_cents": 0,
        "worm_retention_days": 2555,
        "worm_immutability_enforced": False,
    }
    res_mm = validate_mortgage_gse_sec4_guard(m_missing, now)
    assert "FANNIE_SEC4_MISSING_HUMAN_UNDERWRITER_ATTESTATION" in res_mm["reason_codes"]
    assert "TRID_LENDER_FEE_FIELDS_INVALID" in res_mm["reason_codes"]
    assert "WORM_IMMUTABILITY_NOT_ENFORCED" in res_mm["reason_codes"]

    m_self = {
        "decision_type": "credit_decision",
        "human_underwriter_attestation": {
            "underwriter_nmls_or_license_id": "agent:bot",
            "underwriter_name_ref": "human:ok",
            "supervisory_role": "DE_UNDERWRITER",
        },
        "trid_loan_estimate_lender_fees_cents": 100,
        "trid_closing_disclosure_lender_fees_cents": 100,
        "worm_retention_days": 2555,
        "worm_immutability_enforced": True,
    }
    assert "FANNIE_SEC4_SELF_ATTESTED_AGENT_FORBIDDEN" in validate_mortgage_gse_sec4_guard(
        m_self, now
    )["reason_codes"]

    m_role = {
        **m_self,
        "human_underwriter_attestation": {
            "underwriter_nmls_or_license_id": "NMLS-1",
            "underwriter_name_ref": "human:ok",
            "supervisory_role": "INTERN",
        },
    }
    assert "FANNIE_SEC4_INVALID_UNDERWRITER_ROLE" in validate_mortgage_gse_sec4_guard(
        m_role, now
    )["reason_codes"]

    # CPA guard branches: missing consent, expired/retroactive/blanket/non-revocable/bad timestamps
    assert "IRC_7216_MISSING_WRITTEN_CONSENT" in validate_cpa_irc_7216_guard(
        {"worm_retention_days": 7, "worm_immutability_enforced": False}, now
    )["reason_codes"]

    bad_consent = {
        "taxpayer_7216_consent": {
            "consent_sha256": "short",
            "signed_at_epoch": now + 100,
            "expires_at_epoch": now + 50,
            "consent_scope_type": "BLANKET",
            "named_recipient_ref": "*",
            "specific_purpose_code": "ANY",
            "signed_prior_to_disclosure": False,
            "revocable_by_taxpayer": False,
        },
        "taxpayer_ssn": "123-45-6789",
        "circular_230_hitl_reviewed": False,
        "worm_retention_days": 1095,
        "worm_immutability_enforced": True,
    }
    res_bc = validate_cpa_irc_7216_guard(bad_consent, now)
    assert "IRC_7216_RETROACTIVE_CONSENT_FORBIDDEN" in res_bc["reason_codes"]
    assert "IRC_7216_INVALID_CONSENT_TIMESTAMPS" in res_bc["reason_codes"]
    assert "IRC_7216_BLANKET_CONSENT_FORBIDDEN" in res_bc["reason_codes"]
    assert "IRC_7216_NON_REVOCABLE_CONSENT_FORBIDDEN" in res_bc["reason_codes"]
    assert "OPR_2026_19_CIRCULAR_230_HITL_REQUIRED" in res_bc["reason_codes"]

    expired_consent = {
        "taxpayer_7216_consent": {
            "consent_sha256": sha256_hex("c"),
            "signed_at_epoch": now - 1000,
            "expires_at_epoch": now - 10,
            "consent_scope_type": "SPECIFIC_DISCLOSURE_OR_USE",
            "named_recipient_ref": "vendor:ok",
            "specific_purpose_code": "WORKPAPER_RECONCILIATION",
            "signed_prior_to_disclosure": True,
            "revocable_by_taxpayer": True,
        },
        "circular_230_hitl_reviewed": True,
        "circular_230_practitioner_ref": "cpa:ptin-1",
        "worm_retention_days": 1095,
        "worm_immutability_enforced": True,
    }
    assert "IRC_7216_EXPIRED_CONSENT" in validate_cpa_irc_7216_guard(expired_consent, now)[
        "reason_codes"
    ]

    # UCP guard branches: PII, bad cents, missing mandate digest
    res_ucp_bad = validate_ucp_pr1052_guard(
        {
            "quoted_total_cents": -1,
            "checkout_total_cents": "bad",
            "mandate_max_cents": True,
            "mandate_sha256": "short",
            "note": "sk_live_ABCDEF123456",
        },
        now,
    )
    assert "UCP_RAW_SECRET_OR_PII_BLOCKED" in res_ucp_bad["reason_codes"]
    assert "UCP_INVALID_MONETARY_CENTS" in res_ucp_bad["reason_codes"]
    assert "UCP_MISSING_MANDATE_DIGEST" in res_ucp_bad["reason_codes"]
