"""Unit tests for SD-JWT detached mandate envelopes, underwriting slip verifier, and new CLI."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from proofchain.cli import main
from proofchain.closed_loop import sha256_hex, validate_structural_exhaust_packet
from proofchain.middleware import InMemoryProofchainPEP
from proofchain.underwriting import (
    build_detached_sd_jwt_envelope,
    quote_beta_binomial_reserve,
    verify_detached_sd_jwt_envelope,
    verify_scheduled_agent_underwriting_slip,
)


def _sample_slip(signing_key: bytes) -> dict[str, Any]:
    bundle_sha = sha256_hex("sample-worm-bundle")
    pol_sha = sha256_hex("fannie-mae-sec4-2027-01-18")
    quote = quote_beta_binomial_reserve(total_enforced_runs=260, observed_violations=0)
    envelope = build_detached_sd_jwt_envelope(
        issuer_ref="policy-authority:fannie-sec4",
        subject_agent_ref="agent:stagehand-mortgage-cd",
        root_passport_sha256=sha256_hex("root"),
        leaf_passport_sha256=sha256_hex("leaf"),
        bundle_sha256=bundle_sha,
        policy_version_sha256=pol_sha,
        max_budget_usd=0.0,
        issued_at_epoch=1_800_000_000,
        expires_at_epoch=1_800_100_000,
        selective_claims={
            "underwriting_tier": quote["underwriting_tier"],
            "mutation_kill_score": 1.0,
            "withheld_cost_center": "cc-99",
        },
        signing_key=signing_key,
        disclose_claim_keys=["underwriting_tier", "mutation_kill_score"],
    )
    pkt = validate_structural_exhaust_packet(
        {
            "schema_version": "nymrel.structural_exhaust_packet.v1",
            "node_pubkey_sha256": sha256_hex("node-01"),
            "engine_slug": "regulated-ai-evidence-vault",
            "rail_used": "RAIL_3_OPEN_SOURCE_CORE_MAGNET",
            "domain_enum": "MORTGAGE_GSE_INFOSEC_SEC4",
            "engine_generation": 2,
            "policy_version_sha256": pol_sha,
            "activation_digest_sha256": sha256_hex("act-01"),
            "t0_commitment_sha256": sha256_hex("t0-01"),
            "t1_outcome_sha256": sha256_hex("t1-01"),
            "predicted_prob": 0.96,
            "observed_outcome": 1,
            "disposition_enum": "POSITIVE_VERIFIED",
            "mutation_kill_verified": True,
            "pep_enforced": True,
            "latency_bucket": "LTE_25MS",
            "exposure_bucket": "BIN_1000_5000_USD",
            "invariant_flags": {"ZERO_PII_WORM_VERIFIED": True},
            "committed_at_epoch": 1_800_000_000,
            "resolved_at_epoch": 1_800_003_600,
        }
    )
    return {
        "schema_version": "nymrel.pincer_b.insurer_scheduled_agent_slip.v1",
        "scheduled_agent_manifest": {
            "scheduled_agents": [
                {
                    "agent_actor_ref": "agent:stagehand-mortgage-cd",
                    "domain_key": "mortgage_gse_vault",
                    "enforced_allow_executions": 260,
                    "observed_violations": 0,
                    "upper_99_credible_violation_rate": quote["upper_credible_violation_rate"],
                    "underwriting_tier": quote["underwriting_tier"],
                }
            ]
        },
        "dual_peril_telemetry_summary": {
            "third_party_boundary_tort": {"boundary_tort_violation_count": 0},
            "first_party_contractual_sla": {"mean_contractual_sla_shortfall_bps": 0},
        },
        "underwriting_dossier": {
            "privacy_and_worm_attestation": {"bundle_sha256": bundle_sha},
        },
        "detached_mandate_envelope": envelope,
        "structural_exhaust_packets_v1": [pkt],
    }


def test_beta_binomial_ucb99_and_tier_thresholds() -> None:
    q0 = quote_beta_binomial_reserve(total_enforced_runs=0, observed_violations=0)
    assert q0["underwriting_tier"] == "TIER_3_PRE_THRESHOLD_EVIDENCE_ACCUMULATION"

    q50 = quote_beta_binomial_reserve(total_enforced_runs=50, observed_violations=0)
    assert q50["underwriting_tier"] == "TIER_2_BOUNDED_DEDUCTIBLE_PILOT"

    q260 = quote_beta_binomial_reserve(total_enforced_runs=260, observed_violations=0)
    assert q260["upper_credible_violation_rate"] <= 0.0178
    assert q260["underwriting_tier"] == "TIER_1_RETAIL_SURETY_UNLOCKED"

    with pytest.raises(ValueError):
        quote_beta_binomial_reserve(total_enforced_runs=10, observed_violations=11)


def test_sd_jwt_envelope_and_underwriting_slip_verifier_catch_tampering() -> None:
    key = b"insurer-test-signing-key-32bytes"
    slip = _sample_slip(key)
    ok = verify_scheduled_agent_underwriting_slip(slip, signing_secret=key)
    assert ok["valid"] is True
    assert ok["checked_scheduled_agents"] == 1
    assert ok["checked_structural_packets"] == 1
    assert ok["detached_mandate_verification"]["valid"] is True
    assert ok["detached_mandate_verification"]["disclosed_claims"] == {
        "mutation_kill_score": 1.0,
        "underwriting_tier": "TIER_1_RETAIL_SURETY_UNLOCKED",
    }

    # Wrapped container also supported
    wrapped_ok = verify_scheduled_agent_underwriting_slip(
        {"insurer_scheduled_agent_slip": slip}, signing_secret=key
    )
    assert wrapped_ok["valid"] is True

    # Fabricated UCB99 caught
    bad_ucb = json.loads(json.dumps(slip))
    bad_ucb["scheduled_agent_manifest"]["scheduled_agents"][0][
        "upper_99_credible_violation_rate"
    ] = 0.0001
    res_ucb = verify_scheduled_agent_underwriting_slip(bad_ucb, signing_secret=key)
    assert res_ucb["valid"] is False
    assert "ACTUARIAL_UCB99_MISMATCH" in res_ucb["reason_codes"]

    # Wrong signing key on detached SD-JWT caught
    res_sig = verify_detached_sd_jwt_envelope(
        slip["detached_mandate_envelope"],
        expected_bundle_sha256=slip["underwriting_dossier"]["privacy_and_worm_attestation"][
            "bundle_sha256"
        ],
        signing_secret=b"wrong-key",
    )
    assert res_sig["valid"] is False
    assert res_sig["reason"] == "SD_JWT_HMAC_SIGNATURE_INVALID"

    # PII inside slip caught
    bad_pii = json.loads(json.dumps(slip))
    bad_pii["note"] = "borrower ssn 123-45-6789"
    res_pii = verify_scheduled_agent_underwriting_slip(bad_pii)
    assert res_pii["valid"] is False
    assert "SLIP_CONTAINS_RAW_PII_OR_SECRET" in res_pii["reason_codes"]


def test_new_offline_cli_subcommands_round_trip(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    # 1. middleware-selftest
    assert main(["--offline", "middleware-selftest"]) == 0
    st_out = json.loads(capsys.readouterr().out)
    assert st_out["passed"] is True

    # 2. verify-bundle
    pep = InMemoryProofchainPEP()
    bundle_path = tmp_path / "bundle.json"
    bundle_path.write_text(json.dumps(pep.export_portable_bundle()), encoding="utf-8")
    assert main(["verify-bundle", "--bundle", str(bundle_path)]) == 0
    assert json.loads(capsys.readouterr().out)["valid"] is True

    # 3. verify-slip
    slip = _sample_slip(b"cli-test-key-32bytes")
    slip_path = tmp_path / "slip.json"
    slip_path.write_text(json.dumps(slip), encoding="utf-8")
    assert main(["verify-slip", "--slip", str(slip_path)]) == 0
    assert json.loads(capsys.readouterr().out)["valid"] is True

    # 4. verify-packet (valid + invalid)
    pkt_path = tmp_path / "packet.json"
    pkt_path.write_text(json.dumps(slip["structural_exhaust_packets_v1"][0]), encoding="utf-8")
    assert main(["verify-packet", "--packet", str(pkt_path)]) == 0
    assert json.loads(capsys.readouterr().out)["valid"] is True

    bad_pkt_path = tmp_path / "bad_packet.json"
    bad_pkt_path.write_text(json.dumps({"free_text": "forbidden"}), encoding="utf-8")
    assert main(["verify-packet", "--packet", str(bad_pkt_path)]) == 1
    assert json.loads(capsys.readouterr().out)["valid"] is False


def test_underwriting_error_and_edge_branches() -> None:
    from proofchain.underwriting import beta_quantile, regularized_incomplete_beta

    assert regularized_incomplete_beta(1.0, 2.0, 0.0) == 0.0
    assert regularized_incomplete_beta(1.0, 2.0, 1.0) == 1.0
    assert 0.0 < regularized_incomplete_beta(2.0, 2.0, 0.7) < 1.0
    with pytest.raises(ValueError):
        regularized_incomplete_beta(0.0, 1.0, 0.5)
    with pytest.raises(ValueError):
        beta_quantile(1.5, 1.0, 1.0)
    with pytest.raises(ValueError):
        beta_quantile(0.5, 0.0, 1.0)
    with pytest.raises(ValueError):
        quote_beta_binomial_reserve(
            total_enforced_runs=10,
            observed_violations=0,
            exposure_usd=-5.0,
        )
    with pytest.raises(ValueError):
        build_detached_sd_jwt_envelope(
            issuer_ref="i",
            subject_agent_ref="s",
            root_passport_sha256=sha256_hex("r"),
            leaf_passport_sha256=sha256_hex("l"),
            bundle_sha256=sha256_hex("b"),
            policy_version_sha256=sha256_hex("p"),
            max_budget_usd=0.0,
            issued_at_epoch=1,
            expires_at_epoch=2,
            selective_claims={},
            signing_key=b"",
        )

    assert (
        verify_detached_sd_jwt_envelope({"sd_jwt_compact": ""})["reason"]
        == "EMPTY_SD_JWT_COMPACT"
    )
    assert (
        verify_detached_sd_jwt_envelope({"sd_jwt_compact": "a.b"})["reason"]
        == "MALFORMED_SD_JWT_SEGMENTS"
    )
    assert (
        verify_detached_sd_jwt_envelope({"sd_jwt_compact": "!!!.!!!.sig"})["reason"]
        == "SD_JWT_BASE64_OR_JSON_DECODE_FAILED"
    )
    assert verify_scheduled_agent_underwriting_slip("not-a-slip")["valid"] is False

    bad_slip = {
        "scheduled_agent_manifest": {"scheduled_agents": []},
        "dual_peril_telemetry_summary": {},
        "detached_mandate_envelope": {"sd_jwt_compact": ""},
        "structural_exhaust_packets_v1": [{"bad": "packet"}],
    }
    res = verify_scheduled_agent_underwriting_slip(bad_slip)
    assert res["valid"] is False
    assert "EMPTY_SCHEDULED_AGENTS" in res["reason_codes"]
    assert "MISSING_DUAL_PERIL_TELEMETRY" in res["reason_codes"]
    assert "EMPTY_SD_JWT_COMPACT" in res["reason_codes"]
    assert "STRUCTURAL_EXHAUST_PACKET_INVALID" in res["reason_codes"]
