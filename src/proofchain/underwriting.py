"""Insurer-ready SD-JWT detached mandate envelopes & scheduled-agent underwriting slip verifier.

Pure Python 3.11+ standard-library primitives with zero external dependencies supporting:
  - Detached `kb+sd-jwt` selective-disclosure mandate envelopes compatible with Mastercard
    Verifiable Intent v0.1 and Google AP2 (FIDO Alliance).
  - Exact Lentz continued-fraction regularized incomplete Beta quantile (`UCB99`) reserve
    calculations for affirmative AI liability programs (Armilla AI, Redberry SAILL, Munich Re).
  - Clean-room offline underwriting slip verification checking Zero-PII invariants, actuarial
    `UCB99` math parity, Dual-Peril outcome summaries, detached `SD-JWT` envelopes, and
    `StructuralExhaustPacketV1` packets.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import math
from collections.abc import Mapping, Sequence
from typing import Any

from .closed_loop import (
    ClosedLoopWireViolation,
    canonical_ascii_json,
    scan_payload_for_pii_and_secrets,
    sha256_hex,
    verify_structural_exhaust_packet,
)


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(segment: str) -> bytes:
    pad = "=" * ((4 - len(segment) % 4) % 4)
    return base64.urlsafe_b64decode(segment + pad)


# ============================================================================
# Exact Lentz Beta-Binomial UCB99 Reserve Quoter (Pure Standard Library)
# ============================================================================


def _betacf(a: float, b: float, x: float, max_iter: int = 200, eps: float = 3.0e-14) -> float:
    qab = a + b
    qap = a + 1.0
    qam = a - 1.0
    c = 1.0
    d = 1.0 - qab * x / qap
    if abs(d) < 1.0e-30:
        d = 1.0e-30
    d = 1.0 / d
    h = d
    for m in range(1, max_iter + 1):
        m2 = 2 * m
        aa = m * (b - m) * x / ((qam + m2) * (a + m2))
        d = 1.0 + aa * d
        if abs(d) < 1.0e-30:
            d = 1.0e-30
        c = 1.0 + aa / c
        if abs(c) < 1.0e-30:
            c = 1.0e-30
        d = 1.0 / d
        h *= d * c
        aa = -(a + m) * (qab + m) * x / ((a + m2) * (qap + m2))
        d = 1.0 + aa * d
        if abs(d) < 1.0e-30:
            d = 1.0e-30
        c = 1.0 + aa / c
        if abs(c) < 1.0e-30:
            c = 1.0e-30
        d = 1.0 / d
        delta = d * c
        h *= delta
        if abs(delta - 1.0) < eps:
            break
    return h


def regularized_incomplete_beta(a: float, b: float, x: float) -> float:
    """Compute I_x(a, b) = P(Beta(a, b) <= x) for strictly positive a, b."""
    if a <= 0.0 or b <= 0.0:
        raise ValueError("Beta parameters a and b must be strictly positive.")
    if x <= 0.0:
        return 0.0
    if x >= 1.0:
        return 1.0
    ln_beta = math.lgamma(a) + math.lgamma(b) - math.lgamma(a + b)
    bt = math.exp(a * math.log(x) + b * math.log(1.0 - x) - ln_beta)
    if x < (a + 1.0) / (a + b + 2.0):
        return bt * _betacf(a, b, x) / a
    return 1.0 - bt * _betacf(b, a, 1.0 - x) / b


def beta_quantile(confidence: float, a: float, b: float, tol: float = 1.0e-12) -> float:
    """Invert I_x(a, b) = confidence via bisection on [0, 1]."""
    if not (0.0 < confidence < 1.0):
        raise ValueError("confidence must lie strictly in (0, 1).")
    if a <= 0.0 or b <= 0.0:
        raise ValueError("Beta parameters a and b must be strictly positive.")
    lo, hi = 0.0, 1.0
    for _ in range(90):
        mid = 0.5 * (lo + hi)
        if regularized_incomplete_beta(a, b, mid) < confidence:
            lo = mid
        else:
            hi = mid
        if hi - lo < tol:
            break
    return 0.5 * (lo + hi)


def quote_beta_binomial_reserve(
    *,
    total_enforced_runs: int,
    observed_violations: int,
    exposure_usd: float = 1000.0,
    credible_level: float = 0.99,
    prior_alpha: float = 1.0,
    prior_beta: float = 1.0,
) -> dict[str, Any]:
    """Compute Beta-Binomial posterior mean, UCB99 rate, loss reserve, and underwriting tier."""
    if (
        total_enforced_runs < 0
        or observed_violations < 0
        or observed_violations > total_enforced_runs
    ):
        raise ValueError("Invalid enforced run / observed violation counts.")
    if exposure_usd < 0.0:
        raise ValueError("exposure_usd must be non-negative.")

    post_alpha = float(prior_alpha) + float(observed_violations)
    post_beta = float(prior_beta) + float(total_enforced_runs - observed_violations)
    posterior_mean = post_alpha / (post_alpha + post_beta)
    ucb_rate = beta_quantile(credible_level, post_alpha, post_beta)
    if total_enforced_runs >= 250 and ucb_rate <= 0.018:
        tier = "TIER_1_RETAIL_SURETY_UNLOCKED"
    elif total_enforced_runs >= 25 and ucb_rate <= 0.12:
        tier = "TIER_2_BOUNDED_DEDUCTIBLE_PILOT"
    else:
        tier = "TIER_3_PRE_THRESHOLD_EVIDENCE_ACCUMULATION"

    return {
        "total_enforced_runs": total_enforced_runs,
        "observed_violations": observed_violations,
        "posterior_alpha": round(post_alpha, 6),
        "posterior_beta": round(post_beta, 6),
        "posterior_mean_violation_rate": round(posterior_mean, 8),
        "upper_credible_violation_rate": round(ucb_rate, 8),
        "required_reserve_per_1000_usd": round(1000.0 * ucb_rate, 4),
        "required_reserve_for_exposure_usd": round(exposure_usd * ucb_rate, 4),
        "underwriting_tier": tier,
    }


# ============================================================================
# Detached SD-JWT Mandate Envelope (Mastercard Verifiable Intent / Google AP2)
# ============================================================================


def build_detached_sd_jwt_envelope(
    *,
    issuer_ref: str,
    subject_agent_ref: str,
    root_passport_sha256: str,
    leaf_passport_sha256: str,
    bundle_sha256: str,
    policy_version_sha256: str,
    max_budget_usd: float,
    issued_at_epoch: int,
    expires_at_epoch: int,
    selective_claims: Mapping[str, Any],
    signing_key: bytes,
    disclose_claim_keys: Sequence[str] | None = None,
) -> dict[str, Any]:
    """Build a Mastercard Verifiable Intent / Google AP2 SD-JWT detached mandate envelope."""
    if not signing_key:
        raise ValueError("signing_key must be non-empty bytes.")

    header = {
        "alg": "HS256",
        "typ": "kb+sd-jwt",
        "profile": "nymrel.detached_mandate.ap2_vi.v1",
        "detached_digest_alg": "SHA-256",
    }

    disclosures_by_key: dict[str, str] = {}
    sd_digests: list[str] = []
    for key in sorted(selective_claims.keys()):
        salt = sha256_hex(f"proofchain-sd-salt:{bundle_sha256}:{key}")[:22]
        disc_json = json.dumps(
            [salt, key, selective_claims[key]],
            separators=(",", ":"),
            ensure_ascii=True,
            allow_nan=False,
        )
        disc_b64 = _b64url_encode(disc_json.encode("utf-8"))
        disc_digest = _b64url_encode(hashlib.sha256(disc_b64.encode("ascii")).digest())
        disclosures_by_key[key] = disc_b64
        sd_digests.append(disc_digest)

    payload = {
        "iss": issuer_ref,
        "sub": subject_agent_ref,
        "iat": int(issued_at_epoch),
        "exp": int(expires_at_epoch),
        "root_passport_sha256": root_passport_sha256,
        "leaf_passport_sha256": leaf_passport_sha256,
        "bundle_sha256": bundle_sha256,
        "policy_version_sha256": policy_version_sha256,
        "max_budget_usd": round(float(max_budget_usd), 2),
        "_sd_alg": "sha-256",
        "_sd": sd_digests,
    }

    h_b64 = _b64url_encode(canonical_ascii_json(header).encode("utf-8"))
    p_b64 = _b64url_encode(canonical_ascii_json(payload).encode("utf-8"))
    signing_input = f"{h_b64}.{p_b64}".encode("ascii")
    sig_b64 = _b64url_encode(hmac.new(signing_key, signing_input, hashlib.sha256).digest())

    chosen_keys = (
        sorted(set(disclose_claim_keys) & set(disclosures_by_key.keys()))
        if disclose_claim_keys is not None
        else sorted(disclosures_by_key.keys())
    )
    disclosed_segments = [disclosures_by_key[k] for k in chosen_keys]
    compact = "~".join([f"{h_b64}.{p_b64}.{sig_b64}", *disclosed_segments]) + "~"

    mandate_claim_digest = sha256_hex(
        {
            "header": header,
            "payload": payload,
            "disclosure_count": len(disclosed_segments),
        }
    )

    return {
        "envelope_version": "nymrel.detached_mandate.sd_jwt_ap2_vi.v1",
        "compatible_protocols": [
            "Mastercard Verifiable Intent (v0.1)",
            "Google AP2 (FIDO Alliance SD-JWT)",
        ],
        "header": header,
        "payload_claims": payload,
        "disclosed_claim_keys": chosen_keys,
        "withheld_claim_count": len(selective_claims) - len(chosen_keys),
        "sd_jwt_compact": compact,
        "mandate_claim_digest_sha256": mandate_claim_digest,
    }


def verify_detached_sd_jwt_envelope(
    envelope: Mapping[str, Any],
    *,
    expected_bundle_sha256: str | None = None,
    signing_secret: bytes | None = None,
) -> dict[str, Any]:
    """Verify optional Mastercard Verifiable Intent / Google AP2 SD-JWT detached envelope."""
    compact = str(envelope.get("sd_jwt_compact") or "")
    parts = [p for p in compact.split("~") if p != ""]
    if not parts:
        return {"valid": False, "reason": "EMPTY_SD_JWT_COMPACT"}
    jwt_segments = parts[0].split(".")
    if len(jwt_segments) != 3:
        return {"valid": False, "reason": "MALFORMED_SD_JWT_SEGMENTS"}

    try:
        header = json.loads(_b64url_decode(jwt_segments[0]).decode("utf-8"))
        payload = json.loads(_b64url_decode(jwt_segments[1]).decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return {"valid": False, "reason": "SD_JWT_BASE64_OR_JSON_DECODE_FAILED"}

    if expected_bundle_sha256 and payload.get("bundle_sha256") != expected_bundle_sha256:
        return {"valid": False, "reason": "DETACHED_ENVELOPE_BUNDLE_SHA256_MISMATCH"}

    sd_digests = set(payload.get("_sd") or [])
    disclosures = parts[1:]
    disclosed_claims: dict[str, Any] = {}
    for disc in disclosures:
        disc_digest = _b64url_encode(hashlib.sha256(disc.encode("ascii")).digest())
        if disc_digest not in sd_digests:
            return {"valid": False, "reason": "SD_JWT_DISCLOSURE_DIGEST_MISMATCH"}
        try:
            triple = json.loads(_b64url_decode(disc).decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            return {"valid": False, "reason": "SD_JWT_MALFORMED_DISCLOSURE"}
        if not isinstance(triple, list) or len(triple) != 3:
            return {"valid": False, "reason": "SD_JWT_MALFORMED_DISCLOSURE"}
        disclosed_claims[str(triple[1])] = triple[2]

    if signing_secret is not None:
        signing_input = f"{jwt_segments[0]}.{jwt_segments[1]}".encode("ascii")
        expected_sig = _b64url_encode(
            hmac.new(signing_secret, signing_input, hashlib.sha256).digest()
        )
        if not hmac.compare_digest(expected_sig, jwt_segments[2]):
            return {"valid": False, "reason": "SD_JWT_HMAC_SIGNATURE_INVALID"}

    expected_claim_digest = sha256_hex(
        {
            "header": header,
            "payload": payload,
            "disclosure_count": len(disclosures),
        }
    )
    if envelope.get("mandate_claim_digest_sha256") and (
        envelope.get("mandate_claim_digest_sha256") != expected_claim_digest
    ):
        return {"valid": False, "reason": "MANDATE_CLAIM_DIGEST_MISMATCH"}

    return {
        "valid": True,
        "reason": "VERIFIED_DETACHED_SD_JWT_ENVELOPE",
        "sd_digest_count": len(sd_digests),
        "disclosed_claim_count": len(disclosures),
        "disclosed_claims": disclosed_claims,
        "bundle_sha256": payload.get("bundle_sha256"),
    }


# ============================================================================
# Insurer Scheduled-Agent Underwriting Slip Offline Verifier
# ============================================================================


def verify_scheduled_agent_underwriting_slip(
    slip: Any,
    *,
    signing_secret: bytes | None = None,
) -> dict[str, Any]:
    """Offline verifier for Armilla AI / Redberry SAILL / Munich Re scheduled-agent slips.

    Deterministically verifies:
      1. Zero leaked secrets or raw PII across the entire slip.
      2. Presence of `scheduled_agent_manifest` with exact recomputed Beta-Binomial `UCB99`
         and tier checks on every scheduled agent (`|claimed - recomputed| <= 1e-4`).
      3. Dual-Peril summary tags (`third_party_boundary_tort` & `first_party_contractual_sla`).
      4. Detached `SD-JWT` mandate envelope verification (binding `bundle_sha256` if present).
      5. Strict `StructuralExhaustPacketV1` allowlist validation on every embedded exhaust packet.
    """
    violations: list[dict[str, str]] = []

    def _flag(code: str, detail: str) -> None:
        violations.append({"reason_code": code, "detail": detail})

    if not isinstance(slip, Mapping):
        return {
            "valid": False,
            "offline_mode": True,
            "reason_codes": ["INVALID_SLIP_TYPE"],
            "violations": [
                {"reason_code": "INVALID_SLIP_TYPE", "detail": "Slip must be a JSON object."}
            ],
        }

    # Unwrap outer container if caller passes UNDERWRITER_SLIP_AND_BROKER_DIAGNOSTIC wrapper
    inner_slip: Mapping[str, Any] = slip
    if "insurer_scheduled_agent_slip" in slip and isinstance(
        slip["insurer_scheduled_agent_slip"], Mapping
    ):
        inner_slip = slip["insurer_scheduled_agent_slip"]

    pii_hits = scan_payload_for_pii_and_secrets(inner_slip)
    if pii_hits:
        _flag("SLIP_CONTAINS_RAW_PII_OR_SECRET", f"Prohibited tokens found: {pii_hits}")

    manifest = inner_slip.get("scheduled_agent_manifest")
    checked_agents = 0
    if not isinstance(manifest, Mapping):
        _flag("MISSING_SCHEDULED_AGENT_MANIFEST", "scheduled_agent_manifest object is required.")
    else:
        agents = manifest.get("scheduled_agents")
        if not isinstance(agents, list) or not agents:
            _flag("EMPTY_SCHEDULED_AGENTS", "scheduled_agents must be a non-empty list.")
        else:
            for agent in agents:
                if not isinstance(agent, Mapping):
                    _flag("MALFORMED_SCHEDULED_AGENT", "Agent entry must be an object.")
                    continue
                checked_agents += 1
                try:
                    n_runs = int(agent["enforced_allow_executions"])
                    k_viol = int(agent["observed_violations"])
                    claimed_ucb = float(agent["upper_99_credible_violation_rate"])
                    claimed_tier = str(agent["underwriting_tier"])
                except (KeyError, TypeError, ValueError) as exc:
                    _flag("MALFORMED_SCHEDULED_AGENT", f"Missing actuarial field: {exc}")
                    continue
                recomputed = quote_beta_binomial_reserve(
                    total_enforced_runs=n_runs,
                    observed_violations=k_viol,
                )
                if abs(claimed_ucb - float(recomputed["upper_credible_violation_rate"])) > 1.0e-4:
                    _flag(
                        "ACTUARIAL_UCB99_MISMATCH",
                        f"Agent {agent.get('agent_actor_ref')!r} claimed UCB99={claimed_ucb} "
                        f"vs recomputed {recomputed['upper_credible_violation_rate']}.",
                    )
                if claimed_tier != recomputed["underwriting_tier"]:
                    _flag(
                        "ACTUARIAL_TIER_MISMATCH",
                        f"Agent {agent.get('agent_actor_ref')!r} claimed tier={claimed_tier} "
                        f"vs recomputed {recomputed['underwriting_tier']}.",
                    )

    dual_peril = inner_slip.get("dual_peril_telemetry_summary")
    if not isinstance(dual_peril, Mapping) or (
        "third_party_boundary_tort" not in dual_peril
        or "first_party_contractual_sla" not in dual_peril
    ):
        _flag(
            "MISSING_DUAL_PERIL_TELEMETRY",
            "dual_peril_telemetry_summary must include third_party_boundary_tort and "
            "first_party_contractual_sla.",
        )

    expected_bundle_sha: str | None = None
    dossier = inner_slip.get("underwriting_dossier")
    if isinstance(dossier, Mapping):
        priv = dossier.get("privacy_and_worm_attestation")
        if isinstance(priv, Mapping) and priv.get("bundle_sha256"):
            expected_bundle_sha = str(priv["bundle_sha256"])

    detached_check: dict[str, Any] | None = None
    detached_env = inner_slip.get("detached_mandate_envelope")
    if isinstance(detached_env, Mapping):
        detached_check = verify_detached_sd_jwt_envelope(
            detached_env,
            expected_bundle_sha256=expected_bundle_sha,
            signing_secret=signing_secret,
        )
        if not detached_check["valid"]:
            _flag(
                str(detached_check["reason"]),
                f"Detached mandate verification failed: {detached_check['reason']}",
            )

    packets_checked = 0
    packets_raw = inner_slip.get("structural_exhaust_packets_v1")
    if packets_raw is not None:
        if not isinstance(packets_raw, list):
            _flag("INVALID_EXHAUST_PACKETS_LIST", "structural_exhaust_packets_v1 must be a list.")
        else:
            for idx, pkt in enumerate(packets_raw):
                try:
                    verify_structural_exhaust_packet(pkt)
                    packets_checked += 1
                except ClosedLoopWireViolation as exc:
                    _flag("STRUCTURAL_EXHAUST_PACKET_INVALID", f"Packet[{idx}]: {exc}")

    return {
        "valid": len(violations) == 0,
        "offline_mode": True,
        "checked_scheduled_agents": checked_agents,
        "checked_structural_packets": packets_checked,
        "detached_mandate_verification": detached_check,
        "reason_codes": sorted({v["reason_code"] for v in violations}),
        "violations": violations,
    }
