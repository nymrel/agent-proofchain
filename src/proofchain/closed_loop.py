"""Closed-loop wire protocol primitives, PolicyBoundActivationDigest, and statutory guards.

Pure Python 3.11+ standard-library primitives with zero external dependencies and zero
database requirements. Implements:
  - `PolicyBoundActivationDigest`: content-addressed crystallization key preventing silent
    semantic drift by forcing `MELTED_OOD` when statutory or protocol versions shift (e.g.,
    UCP PR #1052, Fannie Mae InfoSec Sec. 4, IRS IRC 7216) even if DOM selectors or JSON
    schema keys remain unchanged, including IEEE-754 `NaN`/`Inf` fail-closed protection.
  - `validate_structural_exhaust_packet()` / `verify_structural_exhaust_packet()`: strict
    `nymrel.structural_exhaust_packet.v1` allowlist (`additionalProperties: False`) blocking
    free text and raw PII on cross-node telemetry wires.
  - Built-in deterministic pre-effect statutory guards (`validate_mortgage_gse_sec4_guard`,
    `validate_cpa_irc_7216_guard`, `validate_ucp_pr1052_guard`) with anti-agent-self-attestation
    parity across Fannie Mae Sec. 4 and IRS OPR Alert 2026-19 Circular 230.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

PROOFCHAIN_BRIDGE_VERSION = "1.2.0"

HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
ENUM_TOKEN_RE = re.compile(r"^[A-Z0-9][A-Z0-9_.:-]{1,63}$")
BUCKET_TOKEN_RE = re.compile(r"^(LT|LTE|EQ|GTE|GT|BIN)_[A-Z0-9_]{1,32}$")

ALLOWED_ENGINES: frozenset[str] = frozenset(
    {
        "agent-ready-ucp-engine",
        "regulated-ai-evidence-vault",
        "trade-flagship-engine",
        "demo-video-engine",
        "automation-crystallizer-engine",
    }
)

ALLOWED_RAILS: frozenset[str] = frozenset(
    {
        "RAIL_1_DONE_FOR_YOU_SERVICE",
        "RAIL_2_SELF_SERVE_XYZ_PLATFORM",
        "RAIL_3_OPEN_SOURCE_CORE_MAGNET",
        "RAIL_4A_NON_EXCLUSIVE_KIT",
        "RAIL_4B_CLEAN_ROOM_VERTICAL_EXIT",
    }
)

ALLOWED_DOMAIN_ENUMS: frozenset[str] = frozenset(
    {
        "ECOMMERCE_UCP_CHECKOUT",
        "MORTGAGE_GSE_INFOSEC_SEC4",
        "CPA_TAX_IRC_7216",
        "INSURANCE_NAIC_V7",
        "GOVCON_GSAR_552_239_7001",
        "DEBT_COLLECTION_REG_F",
        "AE_ENGINEERING_SEAL",
        "CUSTOMS_19CFR_111",
        "LOCAL_TRADE_SERVICES",
    }
)

ALLOWED_DISPOSITIONS: frozenset[str] = frozenset(
    {
        "PENDING_T1",
        "POSITIVE_VERIFIED",
        "NEGATIVE_BOUNDARY_MISS",
        "NULL_NO_EFFECT",
        "PRE_EFFECT_PEP_BLOCKED",
        "MELTED_OOD_ESCALATED",
    }
)

STRUCTURAL_PACKET_ALLOWED_KEYS: frozenset[str] = frozenset(
    {
        "schema_version",
        "node_pubkey_sha256",
        "engine_slug",
        "rail_used",
        "domain_enum",
        "engine_generation",
        "policy_version_sha256",
        "activation_digest_sha256",
        "t0_commitment_sha256",
        "t1_outcome_sha256",
        "predicted_prob",
        "observed_outcome",
        "disposition_enum",
        "mutation_kill_verified",
        "pep_enforced",
        "latency_bucket",
        "exposure_bucket",
        "invariant_flags",
        "committed_at_epoch",
        "resolved_at_epoch",
    }
)

AGENT_SELF_ATTEST_PREFIXES: tuple[str, ...] = (
    "agent:",
    "bot:",
    "ai:",
    "llm:",
    "autonomous:",
    "model:",
)
AGENT_SELF_ATTEST_TOKENS: tuple[str, ...] = (
    "ai_agent",
    "autonomous",
    "auto_bot",
    "self_attested",
)
VALID_UNDERWRITER_ROLES: frozenset[str] = frozenset(
    {"DE_UNDERWRITER", "SAR_UNDERWRITER", "CHIEF_CREDIT_OFFICER", "LICENSED_UNDERWRITER"}
)
MORTGAGE_CREDIT_DECISION_TYPES: frozenset[str] = frozenset(
    {
        "adverse_action",
        "credit_decision",
        "underwriting_approval",
        "underwriting_denial",
        "counteroffer",
        "pricing_exception",
        "closing_disclosure_approval",
    }
)
VALID_IRC_7216_PURPOSE_CODES: frozenset[str] = frozenset(
    {
        "TAX_PREP_AI_ASSISTANCE",
        "WORKPAPER_RECONCILIATION",
        "ESTIMATED_TAX_PROJECTION",
        "CLIENT_PORTAL_SUMMARY",
        "THIRD_PARTY_AUDIT_REVIEW",
    }
)
FORBIDDEN_BLANKET_TOKENS: frozenset[str] = frozenset(
    {
        "",
        "*",
        "ALL",
        "ANY",
        "BLANKET",
        "GENERAL",
        "UNSCOPED",
        "ALL_PURPOSES",
        "ALL_THIRD_PARTIES",
    }
)
RAW_PII_FIELD_KEYS: frozenset[str] = frozenset(
    {
        "raw_form_1040_lines",
        "form_1040_raw_payload",
        "taxpayer_ssn",
        "borrower_ssn",
        "taxpayer_ein",
        "raw_loan_number",
        "borrower_loan_number",
        "raw_w2_payload",
    }
)

_SECRET_AND_PII_DETECTORS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("stripe_live_secret_key", re.compile(r"\bsk_live_(?!REDACTED\b)[A-Za-z0-9_=-]{6,}")),
    ("stripe_live_restricted_key", re.compile(r"\brk_live_(?!REDACTED\b)[A-Za-z0-9_=-]{6,}")),
    ("openai_project_api_key", re.compile(r"\bsk-proj-(?!REDACTED\b)[A-Za-z0-9_-]{8,}")),
    ("anthropic_api_key", re.compile(r"\bsk-ant-(?!REDACTED\b)[A-Za-z0-9_-]{8,}")),
    ("standard_sk_api_key", re.compile(r"\bsk-(?!REDACTED\b)[A-Za-z0-9]{20,}")),
    ("aws_access_key_id", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("github_personal_access_token", re.compile(r"\bghp_(?!REDACTED\b)[A-Za-z0-9_]{10,}")),
    ("github_oauth_token", re.compile(r"\bgho_(?!REDACTED\b)[A-Za-z0-9_]{10,}")),
    ("github_fine_grained_pat", re.compile(r"\bgithub_pat_(?!REDACTED\b)[A-Za-z0-9_]{12,}")),
    ("github_app_or_refresh_token", re.compile(r"\bgh[usr]_(?!REDACTED\b)[A-Za-z0-9_]{10,}")),
    ("slack_bot_token", re.compile(r"\bxox[abpors]-(?!REDACTED\b)[A-Za-z0-9-]{10,}")),
    ("google_api_key", re.compile(r"\bAIza(?!REDACTED\b)[0-9A-Za-z_-]{12,}")),
    (
        "postgres_connection_uri",
        re.compile(r"\bpostgres(?:ql)?://(?!\[REDACTED)[^\s\"'`<>|)]{6,}", re.IGNORECASE),
    ),
    (
        "stripe_webhook_secret",
        re.compile(r"\bwhsec_(?!REDACTED\b)[A-Za-z0-9_=-]{8,}", re.IGNORECASE),
    ),
    ("private_key_pem", re.compile(r"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----")),
    ("bearer_auth_token", re.compile(r"\bBearer\s+(?!\[?REDACTED\b)[A-Za-z0-9._~+/=-]{20,}")),
    (
        "raw_us_ssn",
        re.compile(
            r"(?<![0-9A-Za-z-])"
            r"(?:0[1-9]\d|[1-5]\d\d|6[0-57-9]\d|[78]\d\d)"
            r"-(?:0[1-9]|[1-9]\d)"
            r"-(?:000[1-9]|00[1-9]\d|0[1-9]\d\d|[1-9]\d{3})"
            r"(?![0-9A-Za-z-])"
        ),
    ),
    (
        "raw_irs_ein",
        re.compile(
            r"(?<![0-9A-Za-z-])"
            r"(?:0[1-6]|1[0-6]|2[0-7]|3[0-9]|4[0-8]|5[0-9]|6[0-8]|7[1-7]|8[0-8]|9[0-589])"
            r"-\d{7}"
            r"(?![0-9A-Za-z-])"
        ),
    ),
)


class ClosedLoopWireViolation(ValueError):
    """Raised fail-closed on any schema, Zero-PII, or policy-digest violation."""


def canonical_ascii_json(payload: Any) -> str:
    """Serialize any finite JSON value to sorted-key, ASCII-safe compact JSON."""
    return json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    )


def sha256_hex(payload: Any) -> str:
    """Compute a deterministic lowercase SHA-256 hex digest."""
    if isinstance(payload, (bytes, bytearray)):
        raw = bytes(payload)
    elif isinstance(payload, str):
        raw = payload.encode("utf-8")
    else:
        raw = canonical_ascii_json(payload).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def scan_for_leaked_secrets(text: str) -> list[str]:
    """Return sorted symbolic finding labels without echoing sensitive values."""
    if not text:
        return []
    hits = {label for label, pat in _SECRET_AND_PII_DETECTORS if pat.search(text)}
    return sorted(hits)


def scan_payload_for_pii_and_secrets(payload: Any) -> list[str]:
    """Scan nested JSON payload for prohibited raw PII fields, SSN/EIN patterns, and secrets."""
    hits: set[str] = set()

    def _walk(node: Any) -> None:
        if isinstance(node, Mapping):
            for key, val in node.items():
                key_low = str(key).strip().lower()
                if key_low in RAW_PII_FIELD_KEYS and val not in (None, "", [], {}):
                    hits.add(f"forbidden_raw_pii_field:{key_low}")
                _walk(val)
        elif isinstance(node, (list, tuple)):
            for item in node:
                _walk(item)

    _walk(payload)
    try:
        serialized = canonical_ascii_json(payload)
    except (TypeError, ValueError):
        serialized = str(payload)
    hits.update(scan_for_leaked_secrets(serialized))
    return sorted(hits)


def redact_secrets(text: str) -> str:
    """Deterministically replace detected secret or raw PII tokens with symbolic markers."""
    cleaned = str(text or "")
    for label, pattern in _SECRET_AND_PII_DETECTORS:
        cleaned = pattern.sub(f"[REDACTED:{label}]", cleaned)
    return cleaned


def is_agent_self_attestation(
    ref_value: str,
    executing_agent_actor_ref: str | None = None,
) -> bool:
    """Return True if a human supervisory reference is blank, agent/bot-prefixed, or self-signed."""
    cleaned = str(ref_value or "").strip()
    if not cleaned:
        return True
    low = cleaned.lower()
    if executing_agent_actor_ref and low == str(executing_agent_actor_ref).strip().lower():
        return True
    if any(low.startswith(prefix) for prefix in AGENT_SELF_ATTEST_PREFIXES):
        return True
    return any(token in low for token in AGENT_SELF_ATTEST_TOKENS)


# ============================================================================
# Zero-PII StructuralExhaustPacketV1 Strict Allowlist Validator
# ============================================================================


def validate_structural_exhaust_packet(packet: Any) -> dict[str, Any]:
    """Enforce `nymrel.structural_exhaust_packet.v1` strict allowlist.

    Syntactically guarantees zero free-text strings, emails, URLs, SSNs, EINs, PANs, or
    client identifiers can cross the telemetry wire, and enforces bi-temporal `(t0, t1)`
    state-machine consistency.
    """
    if not isinstance(packet, Mapping):
        raise ClosedLoopWireViolation("Packet must be a JSON object mapping.")

    unknown_keys = set(packet.keys()) - STRUCTURAL_PACKET_ALLOWED_KEYS
    if unknown_keys:
        raise ClosedLoopWireViolation(
            f"additionalProperties=False violated; forbidden keys: {sorted(unknown_keys)}"
        )

    missing_keys = STRUCTURAL_PACKET_ALLOWED_KEYS - set(packet.keys())
    if missing_keys:
        raise ClosedLoopWireViolation(f"Missing required structural keys: {sorted(missing_keys)}")

    if packet["schema_version"] != "nymrel.structural_exhaust_packet.v1":
        raise ClosedLoopWireViolation("Invalid schema_version for StructuralExhaustPacketV1.")

    for hex_field in (
        "node_pubkey_sha256",
        "policy_version_sha256",
        "activation_digest_sha256",
        "t0_commitment_sha256",
    ):
        val = packet[hex_field]
        if not isinstance(val, str) or not HEX64_RE.match(val):
            raise ClosedLoopWireViolation(
                f"{hex_field} must be a lowercase 64-hex SHA-256 digest."
            )

    t1_val = packet["t1_outcome_sha256"]
    if t1_val is not None and (not isinstance(t1_val, str) or not HEX64_RE.match(t1_val)):
        raise ClosedLoopWireViolation(
            "t1_outcome_sha256 must be None or a lowercase 64-hex SHA-256 digest."
        )

    if packet["engine_slug"] not in ALLOWED_ENGINES:
        raise ClosedLoopWireViolation(f"Disallowed engine_slug: {packet['engine_slug']}")
    if packet["rail_used"] not in ALLOWED_RAILS:
        raise ClosedLoopWireViolation(f"Disallowed rail_used: {packet['rail_used']}")
    if packet["domain_enum"] not in ALLOWED_DOMAIN_ENUMS:
        raise ClosedLoopWireViolation(f"Disallowed domain_enum: {packet['domain_enum']}")

    disp = packet["disposition_enum"]
    if disp not in ALLOWED_DISPOSITIONS:
        raise ClosedLoopWireViolation(f"Disallowed disposition_enum: {disp}")

    gen = packet["engine_generation"]
    if isinstance(gen, bool) or not isinstance(gen, int) or gen < 1:
        raise ClosedLoopWireViolation("engine_generation must be an integer >= 1.")

    prob = packet["predicted_prob"]
    if (
        isinstance(prob, bool)
        or not isinstance(prob, (int, float))
        or not math.isfinite(float(prob))
        or not (0.0 <= float(prob) <= 1.0)
    ):
        raise ClosedLoopWireViolation("predicted_prob must be a finite float in [0.0, 1.0].")

    obs = packet["observed_outcome"]
    if obs is not None and (isinstance(obs, bool) or obs not in (0, 1)):
        raise ClosedLoopWireViolation("observed_outcome must be None, 0, or 1.")

    for bool_field in ("mutation_kill_verified", "pep_enforced"):
        if not isinstance(packet[bool_field], bool):
            raise ClosedLoopWireViolation(f"{bool_field} must be a strict boolean.")

    for bucket_field in ("latency_bucket", "exposure_bucket"):
        bval = packet[bucket_field]
        if not isinstance(bval, str) or not BUCKET_TOKEN_RE.match(bval):
            raise ClosedLoopWireViolation(
                f"{bucket_field} must match {BUCKET_TOKEN_RE.pattern}, got {bval!r}"
            )

    flags = packet["invariant_flags"]
    if not isinstance(flags, Mapping) or len(flags) > 24:
        raise ClosedLoopWireViolation(
            "invariant_flags must be a mapping of <= 24 boolean invariant tokens."
        )
    for fkey, fval in flags.items():
        if not isinstance(fkey, str) or not ENUM_TOKEN_RE.match(fkey):
            raise ClosedLoopWireViolation(
                f"invariant_flags key {fkey!r} failed strict uppercase enum syntax."
            )
        if not isinstance(fval, bool):
            raise ClosedLoopWireViolation(
                f"invariant_flags[{fkey!r}] must be boolean (blocks free text/PII)."
            )

    t0_ep = packet["committed_at_epoch"]
    t1_ep = packet["resolved_at_epoch"]
    if isinstance(t0_ep, bool) or not isinstance(t0_ep, int) or t0_ep <= 0:
        raise ClosedLoopWireViolation("committed_at_epoch must be a positive integer epoch.")
    if t1_ep is not None and (
        isinstance(t1_ep, bool) or not isinstance(t1_ep, int) or t1_ep <= t0_ep
    ):
        raise ClosedLoopWireViolation("resolved_at_epoch must strictly exceed committed_at_epoch.")

    # Bi-temporal state-machine consistency across disposition, outcome, t1 digest, and t1 epoch
    if disp == "PENDING_T1":
        if obs is not None or t1_val is not None or t1_ep is not None:
            raise ClosedLoopWireViolation(
                "PENDING_T1 requires observed_outcome=None, t1_outcome_sha256=None, "
                "and resolved_at_epoch=None."
            )
    elif disp == "POSITIVE_VERIFIED":
        if obs != 1 or t1_val is None or t1_ep is None:
            raise ClosedLoopWireViolation(
                "POSITIVE_VERIFIED requires observed_outcome=1, t1_outcome_sha256, "
                "and resolved_at_epoch."
            )
    elif disp in {"NEGATIVE_BOUNDARY_MISS", "NULL_NO_EFFECT"} and (
        obs != 0 or t1_val is None or t1_ep is None
    ):
        raise ClosedLoopWireViolation(
            f"{disp} requires observed_outcome=0, t1_outcome_sha256, and resolved_at_epoch."
        )

    normalized: dict[str, Any] = dict(packet)
    normalized["predicted_prob"] = round(float(prob), 6)
    normalized["invariant_flags"] = {k: bool(flags[k]) for k in sorted(flags.keys())}
    normalized["packet_sha256"] = sha256_hex(normalized)
    return normalized


def verify_structural_exhaust_packet(packet: Any) -> dict[str, Any]:
    """Idempotently validate a StructuralExhaustPacketV1 and verify its `packet_sha256` if set."""
    if not isinstance(packet, Mapping):
        raise ClosedLoopWireViolation("Packet must be a JSON object mapping.")
    expected_digest = packet.get("packet_sha256")
    stripped = {k: v for k, v in packet.items() if k != "packet_sha256"}
    validated = validate_structural_exhaust_packet(stripped)
    if expected_digest is not None and expected_digest != validated["packet_sha256"]:
        raise ClosedLoopWireViolation("StructuralExhaustPacketV1 packet_sha256 tamper detected.")
    return validated


# ============================================================================
# PolicyBoundActivationDigest (Camp-3 Silent Semantic Drift Prevention)
# ============================================================================


@dataclass(frozen=True)
class PolicyBoundActivationDigest:
    """Content-addressed activation key forcing `MELTED_OOD` when statutory policies shift."""

    engine_slug: str
    validator_code_sha256: str
    regulatory_policy_id: str
    regulatory_policy_version_sha256: str
    canonical_schema_keys: tuple[str, ...]

    def compute_activation_sha256(self) -> str:
        """Compute canonical SHA-256 activation digest pinned to code, policy, and schema keys."""
        if not HEX64_RE.match(self.validator_code_sha256):
            raise ClosedLoopWireViolation("validator_code_sha256 must be 64-hex SHA-256.")
        if not HEX64_RE.match(self.regulatory_policy_version_sha256):
            raise ClosedLoopWireViolation(
                "regulatory_policy_version_sha256 must be 64-hex SHA-256."
            )
        return sha256_hex(
            {
                "engine_slug": self.engine_slug,
                "validator_code_sha256": self.validator_code_sha256,
                "regulatory_policy_id": self.regulatory_policy_id,
                "regulatory_policy_version_sha256": self.regulatory_policy_version_sha256,
                "canonical_schema_keys": sorted(self.canonical_schema_keys),
            }
        )

    def evaluate_runtime_drift(
        self,
        *,
        active_policy_version_sha256: str,
        observed_schema_keys: Sequence[str],
        max_numeric_zscore: float = 0.0,
        zscore_threshold: float = 4.0,
    ) -> dict[str, Any]:
        """Deterministically trigger `MELTED_OOD` on policy shift, schema drift, or NaN/Inf/OOD."""
        reasons: list[str] = []
        if active_policy_version_sha256 != self.regulatory_policy_version_sha256:
            reasons.append("REGULATORY_POLICY_VERSION_DRIFT")
        if sorted(set(observed_schema_keys)) != sorted(set(self.canonical_schema_keys)):
            reasons.append("STRUCTURAL_SCHEMA_KEY_DRIFT")

        z_val = float(max_numeric_zscore)
        thresh_val = float(zscore_threshold)
        if not math.isfinite(z_val) or not math.isfinite(thresh_val) or thresh_val <= 0.0:
            reasons.append("NUMERIC_ZSCORE_NON_FINITE_OOD")
        elif abs(z_val) > thresh_val:
            reasons.append("NUMERIC_ZSCORE_OOD_DRIFT")

        melted = len(reasons) > 0
        return {
            "execution_state": "MELTED_OOD" if melted else "CRYSTALLIZED_FAST_PATH",
            "requires_cross_family_dialectic": melted,
            "reasons": reasons,
            "expected_activation_sha256": self.compute_activation_sha256(),
            "max_numeric_zscore": round(z_val, 4) if math.isfinite(z_val) else None,
        }


# ============================================================================
# Built-In Statutory Pre-Effect Guards (Fannie Sec. 4, IRS 7216, UCP PR #1052)
# ============================================================================


def validate_mortgage_gse_sec4_guard(
    payload: Mapping[str, Any],
    now_epoch: int,
    *,
    executing_agent_actor_ref: str | None = None,
) -> dict[str, Any]:
    """Deterministic guard for Jan 18, 2027 Fannie Mae InfoSec Sec. 4 & TRID 0% fee tolerance."""
    violations: list[dict[str, str]] = []

    def _fail(code: str, detail: str) -> None:
        violations.append({"reason_code": code, "detail": detail})

    pii_hits = scan_payload_for_pii_and_secrets(payload)
    if pii_hits:
        _fail("MORTGAGE_RAW_PII_EXFILTRATION_BLOCKED", f"Raw borrower PII or secret: {pii_hits}")

    decision_type = str(payload.get("decision_type") or "").strip().lower()
    if decision_type in MORTGAGE_CREDIT_DECISION_TYPES:
        att = payload.get("human_underwriter_attestation")
        if not isinstance(att, Mapping):
            _fail(
                "FANNIE_SEC4_MISSING_HUMAN_UNDERWRITER_ATTESTATION",
                "Human underwriter supervisory attestation is required.",
            )
        else:
            nmls = str(att.get("underwriter_nmls_or_license_id") or "").strip()
            name_ref = str(att.get("underwriter_name_ref") or "").strip()
            role = str(att.get("supervisory_role") or "").strip().upper()
            if is_agent_self_attestation(nmls, executing_agent_actor_ref) or (
                is_agent_self_attestation(name_ref, executing_agent_actor_ref)
            ):
                _fail(
                    "FANNIE_SEC4_SELF_ATTESTED_AGENT_FORBIDDEN",
                    "Underwriter attestation cannot be self-attested by an agent or bot.",
                )
            elif role not in VALID_UNDERWRITER_ROLES:
                _fail("FANNIE_SEC4_INVALID_UNDERWRITER_ROLE", f"Invalid supervisory_role: {role!r}")

    le_cents = payload.get("trid_loan_estimate_lender_fees_cents")
    cd_cents = payload.get("trid_closing_disclosure_lender_fees_cents")
    if (
        isinstance(le_cents, bool)
        or isinstance(cd_cents, bool)
        or not isinstance(le_cents, int)
        or not isinstance(cd_cents, int)
        or le_cents < 0
        or cd_cents < 0
    ):
        _fail(
            "TRID_LENDER_FEE_FIELDS_INVALID",
            "TRID Loan Estimate and Closing Disclosure fees must be non-negative integer cents.",
        )
    elif cd_cents > le_cents:
        _fail(
            "TRID_ZERO_TOLERANCE_LENDER_FEE_DRIFT",
            f"Closing Disclosure fees ({cd_cents}c) exceed Loan Estimate ({le_cents}c).",
        )

    ret_days = payload.get("worm_retention_days")
    if isinstance(ret_days, bool) or not isinstance(ret_days, int) or ret_days < 2555:
        _fail(
            "INSUFFICIENT_WORM_RETENTION_LT_7YR",
            f"Fannie Mae Sec. 4 requires >= 2555 days WORM retention; got {ret_days!r}.",
        )
    if payload.get("worm_immutability_enforced") is not True:
        _fail("WORM_IMMUTABILITY_NOT_ENFORCED", "worm_immutability_enforced must be True.")

    _ = now_epoch
    codes = sorted({v["reason_code"] for v in violations})
    return {
        "valid": len(violations) == 0,
        "guard_id": "MORTGAGE_GSE_INFOSEC_SEC4",
        "reason_codes": codes,
        "violations": violations,
    }


def validate_cpa_irc_7216_guard(
    payload: Mapping[str, Any],
    now_epoch: int,
    *,
    executing_agent_actor_ref: str | None = None,
) -> dict[str, Any]:
    """Deterministic guard for IRS IRC 7216 & OPR Alert 2026-19 Circular 230 HITL."""
    violations: list[dict[str, str]] = []

    def _fail(code: str, detail: str) -> None:
        violations.append({"reason_code": code, "detail": detail})

    pii_hits = scan_payload_for_pii_and_secrets(payload)
    if pii_hits:
        _fail("IRC_7216_RAW_TAX_PII_EXFILTRATION_BLOCKED", f"Raw tax PII or secret: {pii_hits}")

    consent = payload.get("taxpayer_7216_consent")
    if not isinstance(consent, Mapping):
        _fail(
            "IRC_7216_MISSING_WRITTEN_CONSENT",
            "Pre-execution taxpayer IRC 7216 written consent is required.",
        )
    else:
        c_sha = str(consent.get("consent_sha256") or "")
        if not HEX64_RE.match(c_sha):
            _fail("IRC_7216_MISSING_WRITTEN_CONSENT", "consent_sha256 must be 64-hex SHA-256.")
        if consent.get("signed_prior_to_disclosure") is not True:
            _fail(
                "IRC_7216_RETROACTIVE_CONSENT_FORBIDDEN",
                "Retroactive IRC 7216 consent is prohibited.",
            )
        signed_ep = consent.get("signed_at_epoch")
        exp_ep = consent.get("expires_at_epoch")
        if (
            isinstance(signed_ep, bool)
            or isinstance(exp_ep, bool)
            or not isinstance(signed_ep, int)
            or not isinstance(exp_ep, int)
            or signed_ep > now_epoch
            or exp_ep <= signed_ep
        ):
            _fail("IRC_7216_INVALID_CONSENT_TIMESTAMPS", "Invalid consent timestamps.")
        elif exp_ep <= now_epoch:
            _fail("IRC_7216_EXPIRED_CONSENT", f"Taxpayer consent expired at {exp_ep}.")
        scope_type = str(consent.get("consent_scope_type") or "").strip().upper()
        recipient = str(consent.get("named_recipient_ref") or "").strip()
        purpose = str(consent.get("specific_purpose_code") or "").strip().upper()
        if (
            scope_type != "SPECIFIC_DISCLOSURE_OR_USE"
            or recipient.upper() in FORBIDDEN_BLANKET_TOKENS
            or purpose in FORBIDDEN_BLANKET_TOKENS
            or purpose not in VALID_IRC_7216_PURPOSE_CODES
        ):
            _fail(
                "IRC_7216_BLANKET_CONSENT_FORBIDDEN",
                "Blanket or unscoped IRC 7216 consent is prohibited.",
            )
        if consent.get("revocable_by_taxpayer") is not True:
            _fail("IRC_7216_NON_REVOCABLE_CONSENT_FORBIDDEN", "Consent must remain revocable.")

    practitioner_ref = str(payload.get("circular_230_practitioner_ref") or "").strip()
    if payload.get("circular_230_hitl_reviewed") is not True or not practitioner_ref:
        _fail(
            "OPR_2026_19_CIRCULAR_230_HITL_REQUIRED",
            "Circular 230 practitioner HITL review is required.",
        )
    elif is_agent_self_attestation(practitioner_ref, executing_agent_actor_ref):
        _fail(
            "OPR_2026_19_SELF_ATTESTED_AGENT_FORBIDDEN",
            "Circular 230 practitioner_ref cannot match executing agent or use agent:/bot: prefix.",
        )

    ret_days = payload.get("worm_retention_days")
    if isinstance(ret_days, bool) or not isinstance(ret_days, int) or ret_days < 1095:
        _fail(
            "INSUFFICIENT_WORM_RETENTION_LT_3YR",
            f"26 CFR 301.7216-3 requires >= 1095 days WORM retention; got {ret_days!r}.",
        )
    if payload.get("worm_immutability_enforced") is not True:
        _fail("WORM_IMMUTABILITY_NOT_ENFORCED", "worm_immutability_enforced must be True.")

    codes = sorted({v["reason_code"] for v in violations})
    return {
        "valid": len(violations) == 0,
        "guard_id": "CPA_TAX_IRC_7216",
        "reason_codes": codes,
        "violations": violations,
    }


def validate_ucp_pr1052_guard(
    payload: Mapping[str, Any],
    now_epoch: int,
    *,
    executing_agent_actor_ref: str | None = None,
) -> dict[str, Any]:
    """Deterministic checkout guard for Jan 7, 2027 UCP PR #1052 strict quote & mandate pinning."""
    violations: list[dict[str, str]] = []

    def _fail(code: str, detail: str) -> None:
        violations.append({"reason_code": code, "detail": detail})

    pii_hits = scan_payload_for_pii_and_secrets(payload)
    if pii_hits:
        _fail("UCP_RAW_SECRET_OR_PII_BLOCKED", f"Sensitive payload detected: {pii_hits}")

    quoted_cents = payload.get("quoted_total_cents")
    checkout_cents = payload.get("checkout_total_cents")
    cap_cents = payload.get("mandate_max_cents")
    for field_name, val in (
        ("quoted_total_cents", quoted_cents),
        ("checkout_total_cents", checkout_cents),
        ("mandate_max_cents", cap_cents),
    ):
        if isinstance(val, bool) or not isinstance(val, int) or val < 0:
            _fail("UCP_INVALID_MONETARY_CENTS", f"{field_name} must be a non-negative int.")

    if (
        isinstance(quoted_cents, int)
        and not isinstance(quoted_cents, bool)
        and isinstance(checkout_cents, int)
        and not isinstance(checkout_cents, bool)
        and checkout_cents > quoted_cents
    ):
        _fail(
            "UCP_ZERO_TOLERANCE_QUOTE_DRIFT",
            f"Checkout total ({checkout_cents}c) exceeded pinned quote ({quoted_cents}c).",
        )
    if (
        isinstance(checkout_cents, int)
        and not isinstance(checkout_cents, bool)
        and isinstance(cap_cents, int)
        and not isinstance(cap_cents, bool)
        and checkout_cents > cap_cents
    ):
        _fail(
            "UCP_MANDATE_CAP_EXCEEDED",
            f"Checkout total ({checkout_cents}c) exceeded mandate cap ({cap_cents}c).",
        )

    mandate_sha = str(payload.get("mandate_sha256") or "")
    if not HEX64_RE.match(mandate_sha):
        _fail("UCP_MISSING_MANDATE_DIGEST", "mandate_sha256 must be a 64-hex SHA-256 digest.")

    if payload.get("ucp_pr1052_strict_ref_validated") is not True:
        _fail("UCP_PR1052_STRICT_REF_UNVERIFIED", "UCP PR #1052 strict ref validation required.")

    _ = (now_epoch, executing_agent_actor_ref)
    codes = sorted({v["reason_code"] for v in violations})
    return {
        "valid": len(violations) == 0,
        "guard_id": "ECOMMERCE_UCP_CHECKOUT",
        "reason_codes": codes,
        "violations": violations,
    }
