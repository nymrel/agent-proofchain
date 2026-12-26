"""Camp-3 middleware wrappers, in-memory WORM PEP, and clean-room portable bundle verifier.

Provides zero-dependency, sub-25ms pre-side-effect wrappers (`wrap_stagehand_action`,
`wrap_mastra_step`) backed by an append-only WORM hash-chained `InMemoryProofchainPEP`
and clean-room offline verification (`verify_portable_bundle`).

Every Stage-1 `MELTED_OOD` drift intercept, Stage-2 `DOMAIN_GUARD_BLOCKED` statutory intercept,
and Stage-3 `TOCTOU_STATE_DRIFT` / passport / budget denial emits a hash-chained WORM `DENY`
receipt that is independently replayable offline (catching re-hashed `DENY -> ALLOW` forgery).
"""

from __future__ import annotations

import inspect
import json
import time
from collections.abc import Callable, Mapping, Sequence
from typing import Any

from .closed_loop import (
    PROOFCHAIN_BRIDGE_VERSION,
    PolicyBoundActivationDigest,
    canonical_ascii_json,
    redact_secrets,
    scan_for_leaked_secrets,
    sha256_hex,
    validate_cpa_irc_7216_guard,
    validate_mortgage_gse_sec4_guard,
)
from .underwriting import verify_detached_sd_jwt_envelope

BUNDLE_SCHEMA_VERSION = "nymrel.trust_surety_plane.v1"
BUNDLE_HORIZON_ID = "H1_PROOF_CARRYING_AGENCY_SURETY"
WORM_GENESIS_HASH = "0" * 64

VALID_OUTCOME_STATUSES: frozenset[str] = frozenset(
    {"observed", "pending", "unknown", "disputed", "not_measurable"}
)
UNCERTAIN_OUTCOME_STATUSES: frozenset[str] = frozenset(
    {"pending", "unknown", "not_measurable"}
)


def _normalize_scope_path(raw: str) -> str:
    return str(raw or "").strip().replace("\\", "/")


def _has_traversal_or_control(path_str: str) -> bool:
    if not path_str or "\x00" in path_str or "\r" in path_str or "\n" in path_str:
        return True
    normalized = path_str.replace("\\", "/")
    remainder = normalized.split("://", 1)[1] if "://" in normalized else normalized
    segments = [seg for seg in remainder.split("/") if seg != ""]
    return any(seg in {"..", "."} for seg in segments)


def _single_prefix_covers(child_or_target: str, parent_prefix: str) -> bool:
    c_norm = _normalize_scope_path(child_or_target)
    p_norm = _normalize_scope_path(parent_prefix)
    if not c_norm or not p_norm:
        return False
    if _has_traversal_or_control(c_norm) or _has_traversal_or_control(p_norm):
        return False
    if p_norm.endswith("/"):
        return c_norm.startswith(p_norm) or (c_norm + "/") == p_norm
    return c_norm == p_norm or c_norm.startswith(p_norm + "/")


def is_scope_prefix_subset(
    child_prefixes: Sequence[str],
    parent_prefixes: Sequence[str],
) -> bool:
    """Return True if every child prefix is traversal-free and covered by a parent prefix."""
    if not child_prefixes or not parent_prefixes:
        return False
    for child_p in child_prefixes:
        if _has_traversal_or_control(child_p):
            return False
        if not any(_single_prefix_covers(child_p, parent_p) for parent_p in parent_prefixes):
            return False
    return True


def is_target_within_scope(target_path: str, allowed_prefixes: Sequence[str]) -> bool:
    """Return True if `target_path` is traversal-free and covered by `allowed_prefixes`."""
    if not target_path or not allowed_prefixes or _has_traversal_or_control(target_path):
        return False
    return any(_single_prefix_covers(target_path, pref) for pref in allowed_prefixes)


def _canonical_passport_body(raw: Mapping[str, Any]) -> dict[str, Any]:
    parent_raw = raw.get("parent_passport_id")
    return {
        "passport_id": str(raw["passport_id"]),
        "task_id": str(raw["task_id"]),
        "domain_key": str(raw["domain_key"]),
        "principal_ref": str(raw["principal_ref"]),
        "issuer_ref": str(raw["issuer_ref"]),
        "agent_actor_ref": str(raw["agent_actor_ref"]),
        "parent_passport_id": str(parent_raw) if parent_raw is not None else None,
        "intent_sha256": str(raw["intent_sha256"]),
        "authority_refs": sorted({str(a) for a in raw["authority_refs"]}),
        "allowed_capabilities": sorted({str(c) for c in raw["allowed_capabilities"]}),
        "allowed_scope_prefixes": [_normalize_scope_path(p) for p in raw["allowed_scope_prefixes"]],
        "max_budget_usd": round(float(raw["max_budget_usd"]), 6),
        "issued_at_epoch": int(raw["issued_at_epoch"]),
        "expires_at_epoch": int(raw["expires_at_epoch"]),
        "policy_version": str(raw["policy_version"]),
        "trace_ref": str(raw["trace_ref"]),
        "delegation_depth": int(raw["delegation_depth"]),
    }


def _canonical_revocation_body(raw: Mapping[str, Any]) -> dict[str, Any]:
    return {
        "revocation_id": str(raw["revocation_id"]),
        "passport_id": str(raw["passport_id"]),
        "revoked_by_ref": str(raw["revoked_by_ref"]),
        "reason_code": str(raw["reason_code"]),
        "notes": str(raw["notes"]),
        "revoked_at_epoch": int(raw["revoked_at_epoch"]),
    }


def _canonical_action_receipt_body(raw: Mapping[str, Any]) -> dict[str, Any]:
    leaf_id = raw.get("leaf_passport_id")
    leaf_sha = raw.get("leaf_passport_sha256")
    gw_auth = raw.get("gateway_authority")
    return {
        "seq_index": int(raw["seq_index"]),
        "receipt_id": str(raw["receipt_id"]),
        "prev_receipt_sha256": str(raw["prev_receipt_sha256"]),
        "request_id": str(raw["request_id"]),
        "idempotency_key": str(raw["idempotency_key"]),
        "domain_key": str(raw["domain_key"]),
        "leaf_passport_id": str(leaf_id) if leaf_id is not None else None,
        "leaf_passport_sha256": str(leaf_sha) if leaf_sha is not None else None,
        "chain_passport_ids": [str(pid) for pid in raw["chain_passport_ids"]],
        "actor_ref": str(raw["actor_ref"]),
        "capability": str(raw["capability"]),
        "target_path": _normalize_scope_path(str(raw["target_path"])),
        "requested_spend_usd": round(float(raw["requested_spend_usd"]), 6),
        "sequence_nonce": int(raw["sequence_nonce"]),
        "expected_state_sha256": str(raw["expected_state_sha256"]),
        "observed_state_sha256": str(raw["observed_state_sha256"]),
        "payload_digest_sha256": str(raw["payload_digest_sha256"]),
        "sanitized_payload_preview": str(raw["sanitized_payload_preview"]),
        "leaked_secret_types": sorted({str(s) for s in raw["leaked_secret_types"]}),
        "gateway_bridge_status": str(raw["gateway_bridge_status"]),
        "gateway_authority": str(gw_auth) if gw_auth is not None else None,
        "decision": str(raw["decision"]),
        "reason_code": str(raw["reason_code"]),
        "policy_version": str(raw["policy_version"]),
        "pep_latency_ms": round(float(raw["pep_latency_ms"]), 4),
        "timestamp_epoch": int(raw["timestamp_epoch"]),
    }


def _canonical_attestation_body(raw: Mapping[str, Any]) -> dict[str, Any]:
    return {
        "attestation_id": str(raw["attestation_id"]),
        "receipt_id": str(raw["receipt_id"]),
        "domain_key": str(raw["domain_key"]),
        "verifier_ref": str(raw["verifier_ref"]),
        "verifier_kind": str(raw["verifier_kind"]),
        "rule_version": str(raw["rule_version"]),
        "evidence_uri": str(raw["evidence_uri"]),
        "artifact_sha256": str(raw["artifact_sha256"]),
        "passed": bool(raw["passed"]),
        "details": dict(raw["details"]),
        "attested_at_epoch": int(raw["attested_at_epoch"]),
    }


def _canonical_outcome_body(raw: Mapping[str, Any]) -> dict[str, Any]:
    verdict_raw = raw.get("verdict")
    vflag_raw = raw.get("violation_flag")
    return {
        "outcome_id": str(raw["outcome_id"]),
        "receipt_id": str(raw["receipt_id"]),
        "domain_key": str(raw["domain_key"]),
        "outcome_status": str(raw["outcome_status"]),
        "verdict": str(verdict_raw) if verdict_raw is not None else None,
        "violation_flag": int(vflag_raw) if vflag_raw is not None else None,
        "realized_loss_usd": round(float(raw.get("realized_loss_usd", 0.0)), 6),
        "metric_payload": dict(raw["metric_payload"]),
        "observer_ref": str(raw["observer_ref"]),
        "recorded_at_epoch": int(raw["recorded_at_epoch"]),
    }


def validate_passport_chain(chain: Sequence[Mapping[str, Any]]) -> tuple[bool, str]:
    """Verify external root authority, SHA-256 digests, and strict monotonic attenuation."""
    if not chain:
        return False, "EMPTY_MANDATE_CHAIN"

    root = chain[0]
    if root.get("parent_passport_id") is not None:
        return False, "ROOT_MANDATE_HAS_UNRESOLVED_PARENT"
    if int(root.get("delegation_depth", -1)) != 0:
        return False, "DELEGATION_DEPTH_MISMATCH"
    if (
        not root.get("principal_ref")
        or not root.get("issuer_ref")
        or not root.get("agent_actor_ref")
        or root["issuer_ref"] == root["agent_actor_ref"]
        or root["principal_ref"] == root["agent_actor_ref"]
    ):
        return False, "SELF_ISSUED_ROOT_AUTHORITY_FORBIDDEN"
    if not root.get("authority_refs"):
        return False, "EMPTY_AUTHORITY_REFS"

    for idx, item in enumerate(chain):
        body = _canonical_passport_body(item)
        if sha256_hex(body) != item.get("passport_sha256"):
            return False, "PASSPORT_DIGEST_MISMATCH"
        if int(body["delegation_depth"]) != idx:
            return False, "DELEGATION_DEPTH_MISMATCH"
        if not body["allowed_capabilities"]:
            return False, "EMPTY_CAPABILITY_SET"
        if not body["allowed_scope_prefixes"] or any(
            _has_traversal_or_control(p) for p in body["allowed_scope_prefixes"]
        ):
            return False, "SCOPE_PATH_ESCALATION_DENIED"
        if body["max_budget_usd"] < -1.0e-12:
            return False, "BUDGET_ESCALATION_DENIED"
        if body["expires_at_epoch"] <= body["issued_at_epoch"]:
            return False, "EXPIRY_EXTENSION_DENIED"

        if idx > 0:
            parent = _canonical_passport_body(chain[idx - 1])
            if body["parent_passport_id"] != parent["passport_id"]:
                return False, "BROKEN_PARENT_MANDATE_LINK"
            if body["domain_key"] != parent["domain_key"]:
                return False, "CROSS_DOMAIN_DELEGATION_DENIED"
            if body["principal_ref"] != parent["principal_ref"]:
                return False, "PRINCIPAL_SUBSTITUTION_DENIED"
            if not set(body["allowed_capabilities"]).issubset(set(parent["allowed_capabilities"])):
                return False, "CAPABILITY_ESCALATION_DENIED"
            if not is_scope_prefix_subset(
                body["allowed_scope_prefixes"], parent["allowed_scope_prefixes"]
            ):
                return False, "SCOPE_PATH_ESCALATION_DENIED"
            if body["max_budget_usd"] > parent["max_budget_usd"] + 1.0e-12:
                return False, "BUDGET_ESCALATION_DENIED"
            if body["expires_at_epoch"] > parent["expires_at_epoch"]:
                return False, "EXPIRY_EXTENSION_DENIED"
            if body["issued_at_epoch"] >= parent["expires_at_epoch"]:
                return False, "PARENT_MANDATE_EXPIRED"

    return True, "VALID_SUBSET_CHAIN"


def verify_portable_bundle(
    bundle: Any,
    *,
    detached_signing_secret: bytes | None = None,
) -> dict[str, Any]:
    """Pure clean-room zero-DB verifier over an exported portable WORM proofchain bundle.

    Replays passports, revocations, SHA-256 hash chains, Stage-1 `MELTED_OOD_BLOCKED` and
    Stage-2 `DOMAIN_GUARD_BLOCKED` WORM intercepts, Stage-3 PEP decisions (catching re-hashed
    `DENY -> ALLOW` tampering), attestations, outcomes, and optional detached `SD-JWT` envelopes.
    """
    violations: list[dict[str, Any]] = []

    def _flag(code: str, detail: str, ref_id: str | None = None) -> None:
        violations.append({"reason_code": code, "ref_id": ref_id, "detail": detail})

    required_sections = (
        "passports",
        "revocations",
        "action_receipts",
        "evidence_attestations",
        "outcome_receipts",
    )
    if not isinstance(bundle, Mapping):
        return {
            "valid": False,
            "reason_codes": ["INVALID_BUNDLE_TYPE"],
            "violations": [
                {
                    "reason_code": "INVALID_BUNDLE_TYPE",
                    "ref_id": None,
                    "detail": "Bundle is not a mapping.",
                }
            ],
        }

    for sec in required_sections:
        if not isinstance(bundle.get(sec), list):
            _flag("MISSING_OR_INVALID_SECTION", f"Section '{sec}' must be a list.", sec)
    if violations:
        return {
            "valid": False,
            "reason_codes": sorted({v["reason_code"] for v in violations}),
            "violations": violations,
        }

    # 1. Global secret & raw PII scan
    secret_hits = scan_for_leaked_secrets(canonical_ascii_json(bundle))
    if secret_hits:
        _flag(
            "BUNDLE_CONTAINS_LEAKED_SECRET",
            f"Leaked secret or raw PII detected in portable bundle: {secret_hits}",
        )

    # 2. Bundle-level SHA-256 digest
    if bundle.get("bundle_sha256") is not None:
        expected_bundle_digest = sha256_hex(
            {
                "schema_version": str(bundle.get("schema_version") or BUNDLE_SCHEMA_VERSION),
                "horizon_id": str(bundle.get("horizon_id") or BUNDLE_HORIZON_ID),
                "passports": bundle["passports"],
                "revocations": bundle["revocations"],
                "action_receipts": bundle["action_receipts"],
                "evidence_attestations": bundle["evidence_attestations"],
                "outcome_receipts": bundle["outcome_receipts"],
            }
        )
        if expected_bundle_digest != bundle.get("bundle_sha256"):
            _flag("BUNDLE_DIGEST_MISMATCH", "Top-level bundle_sha256 does not match contents.")

    # 3. Passports & monotonic delegation chains
    passports_by_id: dict[str, Mapping[str, Any]] = {}
    for p in bundle["passports"]:
        if not isinstance(p, Mapping) or "passport_id" not in p:
            _flag("MALFORMED_PASSPORT_RECORD", "Passport missing passport_id.")
            continue
        pid = str(p["passport_id"])
        if pid in passports_by_id:
            _flag("DUPLICATE_PASSPORT_ID", f"Duplicate passport_id '{pid}'.", pid)
            continue
        try:
            body = _canonical_passport_body(p)
        except (KeyError, TypeError, ValueError) as exc:
            _flag("MALFORMED_PASSPORT_RECORD", f"Invalid passport schema: {exc}", pid)
            continue
        if sha256_hex(body) != p.get("passport_sha256"):
            _flag("PASSPORT_DIGEST_MISMATCH", f"Passport '{pid}' SHA-256 mismatch.", pid)
        passports_by_id[pid] = p

    resolved_chains: dict[str, tuple[bool, str, list[Mapping[str, Any]]]] = {}
    for pid in passports_by_id:
        lineage: list[Mapping[str, Any]] = []
        visited: set[str] = set()
        curr_id: str | None = pid
        broken_reason: str | None = None
        while curr_id is not None:
            if curr_id in visited:
                broken_reason = "CYCLIC_MANDATE_CHAIN"
                break
            visited.add(curr_id)
            rec = passports_by_id.get(curr_id)
            if rec is None:
                broken_reason = "BROKEN_PARENT_MANDATE_LINK"
                break
            lineage.append(rec)
            parent_raw = rec.get("parent_passport_id")
            curr_id = str(parent_raw) if parent_raw is not None else None
        lineage.reverse()
        if broken_reason is not None:
            _flag(broken_reason, f"Passport '{pid}' lineage error: {broken_reason}", pid)
            resolved_chains[pid] = (False, broken_reason, lineage)
        else:
            ok, reason = validate_passport_chain(lineage)
            if not ok:
                _flag(reason, f"Passport '{pid}' chain validation failed: {reason}", pid)
            resolved_chains[pid] = (ok, reason, lineage)

    # 4. Revocations
    revocations_by_passport: dict[str, list[dict[str, Any]]] = {}
    seen_revocation_ids: set[str] = set()
    for rev in bundle["revocations"]:
        if not isinstance(rev, Mapping) or "revocation_id" not in rev:
            _flag("MALFORMED_REVOCATION_RECORD", "Revocation missing revocation_id.")
            continue
        rid = str(rev["revocation_id"])
        if rid in seen_revocation_ids:
            _flag("DUPLICATE_REVOCATION_ID", f"Duplicate revocation_id '{rid}'.", rid)
            continue
        seen_revocation_ids.add(rid)
        try:
            body = _canonical_revocation_body(rev)
        except (KeyError, TypeError, ValueError) as exc:
            _flag("MALFORMED_REVOCATION_RECORD", f"Invalid revocation schema: {exc}", rid)
            continue
        if sha256_hex(body) != rev.get("revocation_sha256"):
            _flag("REVOCATION_DIGEST_MISMATCH", f"Revocation '{rid}' SHA-256 mismatch.", rid)
        target_pid = body["passport_id"]
        if target_pid not in passports_by_id:
            _flag(
                "REVOCATION_UNKNOWN_PASSPORT",
                f"Revocation '{rid}' targets missing passport '{target_pid}'.",
                rid,
            )
        revocations_by_passport.setdefault(target_pid, []).append(body)

    # 5. Action Receipts: hash chain + full clean-room PEP & Stage-1/2 WORM intercept replay
    receipts_by_id: dict[str, Mapping[str, Any]] = {}
    expected_prev = WORM_GENESIS_HASH
    nonce_floor_by_passport: dict[str, int] = {}
    cumulative_spend_by_passport: dict[str, float] = {}
    used_idempotency_keys: set[str] = set()

    allow_count = 0
    deny_count = 0
    ood_melt_count = 0
    domain_guard_block_count = 0
    denial_breakdown: dict[str, int] = {}

    for expected_idx, rec in enumerate(bundle["action_receipts"]):
        if not isinstance(rec, Mapping) or "receipt_id" not in rec:
            _flag("MALFORMED_ACTION_RECEIPT", f"Receipt at index {expected_idx} malformed.")
            continue
        rcpt_id = str(rec["receipt_id"])
        if rcpt_id in receipts_by_id:
            _flag("DUPLICATE_RECEIPT_ID", f"Duplicate receipt_id '{rcpt_id}'.", rcpt_id)
            continue
        try:
            body = _canonical_action_receipt_body(rec)
        except (KeyError, TypeError, ValueError) as exc:
            _flag("MALFORMED_ACTION_RECEIPT", f"Invalid receipt schema: {exc}", rcpt_id)
            continue

        if body["seq_index"] != expected_idx:
            _flag(
                "RECEIPT_SEQUENCE_GAP",
                f"Expected seq_index={expected_idx}, got {body['seq_index']}.",
                rcpt_id,
            )
        if body["prev_receipt_sha256"] != expected_prev:
            _flag(
                "RECEIPT_CHAIN_LINK_BROKEN",
                f"Receipt '{rcpt_id}' prev_receipt_sha256 mismatch.",
                rcpt_id,
            )
        computed_rcpt_hash = sha256_hex(body)
        if computed_rcpt_hash != rec.get("receipt_sha256"):
            _flag("RECEIPT_DIGEST_MISMATCH", f"Receipt '{rcpt_id}' SHA-256 tamper.", rcpt_id)
        expected_prev = str(rec.get("receipt_sha256") or computed_rcpt_hash)
        receipts_by_id[rcpt_id] = rec

        leaf_pid = body["leaf_passport_id"]
        ts = body["timestamp_epoch"]
        bridge_status = body["gateway_bridge_status"]
        replay_decision = "ALLOW"
        replay_reason = "AUTHORIZED_WITHIN_ENVELOPE"

        if body["leaked_secret_types"]:
            replay_decision, replay_reason = "DENY", "SECRET_LEAK_DETECTED"
        elif bridge_status == "MELTED_OOD_BLOCKED":
            replay_decision = "DENY"
            replay_reason = (
                body["reason_code"]
                if body["reason_code"].startswith("MELTED_OOD:")
                else "MELTED_OOD:POLICY_OR_SCHEMA_DRIFT"
            )
            if not str(body["gateway_authority"] or "").startswith("activation_digest:"):
                _flag(
                    "MELTED_OOD_MISSING_ACTIVATION_AUTHORITY",
                    f"Receipt '{rcpt_id}' missing activation_digest authority binding.",
                    rcpt_id,
                )
            ood_melt_count += 1
        elif bridge_status == "DOMAIN_GUARD_BLOCKED":
            replay_decision = "DENY"
            replay_reason = (
                body["reason_code"]
                if body["reason_code"].startswith("DOMAIN_GUARD_DENIED:")
                else "DOMAIN_GUARD_DENIED:STATUTORY_VIOLATION"
            )
            if not str(body["gateway_authority"] or "").startswith("domain_guard:"):
                _flag(
                    "DOMAIN_GUARD_MISSING_AUTHORITY_BINDING",
                    f"Receipt '{rcpt_id}' missing domain_guard authority binding.",
                    rcpt_id,
                )
            domain_guard_block_count += 1
        elif leaf_pid is None or leaf_pid not in passports_by_id:
            replay_decision, replay_reason = "DENY", "PASSPORT_NOT_FOUND"
        else:
            leaf_passport = passports_by_id[leaf_pid]
            if body["leaf_passport_sha256"] != leaf_passport.get("passport_sha256"):
                _flag(
                    "RECEIPT_PASSPORT_DIGEST_MISMATCH",
                    f"Receipt '{rcpt_id}' leaf_passport_sha256 mismatch.",
                    rcpt_id,
                )
            chain_ok, chain_reason, lineage = resolved_chains[leaf_pid]
            if body["chain_passport_ids"] != [str(p["passport_id"]) for p in lineage]:
                _flag(
                    "RECEIPT_CHAIN_IDS_MISMATCH",
                    f"Receipt '{rcpt_id}' chain_passport_ids mismatch.",
                    rcpt_id,
                )
            if not chain_ok:
                replay_decision, replay_reason = "DENY", chain_reason
            else:
                leaf_body = _canonical_passport_body(leaf_passport)
                ancestor_revoked = any(
                    r["revoked_at_epoch"] <= ts
                    for anc in lineage[:-1]
                    for r in revocations_by_passport.get(str(anc["passport_id"]), [])
                )
                leaf_revoked = any(
                    r["revoked_at_epoch"] <= ts
                    for r in revocations_by_passport.get(leaf_pid, [])
                )
                if ancestor_revoked:
                    replay_decision, replay_reason = "DENY", "ANCESTOR_MANDATE_REVOKED"
                elif leaf_revoked:
                    replay_decision, replay_reason = "DENY", "MANDATE_REVOKED"
                elif body["reason_code"] == "BACKDATED_TIMESTAMP_AFTER_REVOCATION" and any(
                    bool(revocations_by_passport.get(str(p["passport_id"]))) for p in lineage
                ):
                    replay_decision = "DENY"
                    replay_reason = "BACKDATED_TIMESTAMP_AFTER_REVOCATION"
                elif ts >= leaf_body["expires_at_epoch"]:
                    replay_decision, replay_reason = "DENY", "MANDATE_EXPIRED"
                elif ts < leaf_body["issued_at_epoch"]:
                    replay_decision, replay_reason = "DENY", "MANDATE_NOT_YET_VALID"
                elif body["capability"] not in leaf_body["allowed_capabilities"]:
                    replay_decision, replay_reason = "DENY", "CAPABILITY_NOT_GRANTED"
                elif not is_target_within_scope(
                    body["target_path"], leaf_body["allowed_scope_prefixes"]
                ):
                    replay_decision, replay_reason = "DENY", "TARGET_OUTSIDE_SCOPE"
                elif body["requested_spend_usd"] < -1.0e-12 or any(
                    cumulative_spend_by_passport.get(str(p["passport_id"]), 0.0)
                    + body["requested_spend_usd"]
                    > float(p["max_budget_usd"]) + 1.0e-12
                    for p in lineage
                ):
                    replay_decision, replay_reason = "DENY", "BUDGET_LIMIT_EXCEEDED"
                elif (
                    not body["expected_state_sha256"]
                    or not body["observed_state_sha256"]
                    or body["expected_state_sha256"] != body["observed_state_sha256"]
                ):
                    replay_decision, replay_reason = "DENY", "TOCTOU_STATE_DRIFT"
                elif body["sequence_nonce"] <= nonce_floor_by_passport.get(leaf_pid, 0):
                    replay_decision, replay_reason = "DENY", "REPLAY_OR_STALE_NONCE"
                elif body["idempotency_key"] in used_idempotency_keys:
                    replay_decision, replay_reason = "DENY", "DUPLICATE_IDEMPOTENCY_KEY"
                elif bridge_status == "BLOCKED":
                    replay_decision = "DENY"
                    replay_reason = (
                        body["reason_code"]
                        if body["reason_code"].startswith("STUDIO_GATEWAY_DENIED:")
                        else "STUDIO_GATEWAY_DENIED:UNAUTHORIZED"
                    )

                if replay_decision == "ALLOW":
                    nonce_floor_by_passport[leaf_pid] = body["sequence_nonce"]
                    used_idempotency_keys.add(body["idempotency_key"])
                    for p in lineage:
                        anc_id = str(p["passport_id"])
                        cumulative_spend_by_passport[anc_id] = (
                            cumulative_spend_by_passport.get(anc_id, 0.0)
                            + body["requested_spend_usd"]
                        )

        if body["decision"] != replay_decision or body["reason_code"] != replay_reason:
            _flag(
                "RECEIPT_DECISION_REPLAY_MISMATCH",
                (
                    f"Receipt '{rcpt_id}' recorded ({body['decision']}, {body['reason_code']}) "
                    f"but clean-room PEP replay computed ({replay_decision}, {replay_reason})."
                ),
                rcpt_id,
            )

        if replay_decision == "ALLOW":
            allow_count += 1
        else:
            deny_count += 1
            denial_breakdown[replay_reason] = denial_breakdown.get(replay_reason, 0) + 1

    # 6. Evidence Attestations
    seen_attestation_ids: set[str] = set()
    for att in bundle["evidence_attestations"]:
        if not isinstance(att, Mapping) or "attestation_id" not in att:
            _flag("MALFORMED_ATTESTATION_RECORD", "Attestation missing attestation_id.")
            continue
        aid = str(att["attestation_id"])
        if aid in seen_attestation_ids:
            _flag("DUPLICATE_ATTESTATION_ID", f"Duplicate attestation_id '{aid}'.", aid)
            continue
        seen_attestation_ids.add(aid)
        try:
            body = _canonical_attestation_body(att)
        except (KeyError, TypeError, ValueError) as exc:
            _flag("MALFORMED_ATTESTATION_RECORD", f"Invalid attestation schema: {exc}", aid)
            continue
        if sha256_hex(body) != att.get("attestation_sha256"):
            _flag("ATTESTATION_DIGEST_MISMATCH", f"Attestation '{aid}' SHA-256 mismatch.", aid)
        if body["receipt_id"] not in receipts_by_id:
            _flag("ATTESTATION_ORPHAN_RECEIPT_REF", f"Attestation '{aid}' unknown receipt.", aid)

    # 7. Outcome Receipts
    seen_outcome_ids: set[str] = set()
    for out in bundle["outcome_receipts"]:
        if not isinstance(out, Mapping) or "outcome_id" not in out:
            _flag("MALFORMED_OUTCOME_RECORD", "Outcome receipt missing outcome_id.")
            continue
        oid = str(out["outcome_id"])
        if oid in seen_outcome_ids:
            _flag("DUPLICATE_OUTCOME_ID", f"Duplicate outcome_id '{oid}'.", oid)
            continue
        seen_outcome_ids.add(oid)
        try:
            body = _canonical_outcome_body(out)
        except (KeyError, TypeError, ValueError) as exc:
            _flag("MALFORMED_OUTCOME_RECORD", f"Invalid outcome schema: {exc}", oid)
            continue
        if sha256_hex(body) != out.get("outcome_sha256"):
            _flag("OUTCOME_DIGEST_MISMATCH", f"Outcome '{oid}' SHA-256 mismatch.", oid)
        if body["receipt_id"] not in receipts_by_id:
            _flag("OUTCOME_ORPHAN_RECEIPT_REF", f"Outcome '{oid}' unknown receipt.", oid)
        if body["outcome_status"] not in VALID_OUTCOME_STATUSES:
            _flag("INVALID_OUTCOME_STATUS", f"Outcome '{oid}' carries invalid status.", oid)
        if body["outcome_status"] in UNCERTAIN_OUTCOME_STATUSES and (
            body["violation_flag"] is not None or body["verdict"] is not None
        ):
            _flag("OUTCOME_UNCERTAINTY_COERCED", f"Uncertain outcome '{oid}' coerced.", oid)

    # 8. Optional Detached SD-JWT Mandate Envelope
    detached_result: dict[str, Any] | None = None
    detached_raw = bundle.get("detached_mandate_envelope")
    if isinstance(detached_raw, Mapping):
        raw_bsha = bundle.get("bundle_sha256")
        detached_result = verify_detached_sd_jwt_envelope(
            detached_raw,
            expected_bundle_sha256=str(raw_bsha) if raw_bsha is not None else None,
            signing_secret=detached_signing_secret,
        )
        if not detached_result["valid"]:
            _flag(
                str(detached_result["reason"]),
                f"Detached mandate envelope verification failed: {detached_result['reason']}",
            )

    total_receipts = len(bundle["action_receipts"])
    ood_melt_rate = round(ood_melt_count / total_receipts, 6) if total_receipts > 0 else 0.0

    return {
        "valid": len(violations) == 0,
        "verifier_version": PROOFCHAIN_BRIDGE_VERSION,
        "offline_mode": True,
        "reason_codes": sorted({v["reason_code"] for v in violations}),
        "violations": violations,
        "checked_counts": {
            "passports": len(bundle["passports"]),
            "revocations": len(bundle["revocations"]),
            "action_receipts": total_receipts,
            "evidence_attestations": len(bundle["evidence_attestations"]),
            "outcome_receipts": len(bundle["outcome_receipts"]),
        },
        "prevented_loss_telemetry": {
            "allow_receipts": allow_count,
            "pre_effect_deny_receipts": deny_count,
            "ood_melt_worm_receipts": ood_melt_count,
            "domain_guard_worm_receipts": domain_guard_block_count,
            "ood_melt_rate": ood_melt_rate,
            "pre_effect_denial_breakdown": denial_breakdown,
        },
        "head_receipt_sha256": expected_prev,
        "detached_mandate_verification": detached_result,
    }


class InMemoryProofchainPEP:
    """Zero-DB standalone PEP emitting offline-replayable WORM portable bundles."""

    def __init__(self) -> None:
        self.passports: dict[str, dict[str, Any]] = {}
        self.revocations: list[dict[str, Any]] = []
        self.action_receipts: list[dict[str, Any]] = []
        self.evidence_attestations: list[dict[str, Any]] = []
        self.outcome_receipts: list[dict[str, Any]] = []
        self._nonce_floor: dict[str, int] = {}
        self._spend_by_passport: dict[str, float] = {}
        self._used_idem: set[str] = set()

    def register_passport(self, passport_body: Mapping[str, Any]) -> dict[str, Any]:
        """Validate and register an external root or monotonically attenuated child passport."""
        body = _canonical_passport_body(passport_body)
        full = {**body, "passport_sha256": sha256_hex(body)}
        lineage = self._resolve_lineage_for_candidate(full)
        ok, reason = validate_passport_chain(lineage)
        if not ok:
            raise ValueError(f"MandateDelegationError:{reason}")
        self.passports[full["passport_id"]] = full
        return full

    def _resolve_lineage_for_candidate(self, candidate: Mapping[str, Any]) -> list[dict[str, Any]]:
        lineage: list[dict[str, Any]] = [dict(candidate)]
        parent_id = candidate.get("parent_passport_id")
        visited: set[str] = {str(candidate["passport_id"])}
        while parent_id is not None:
            pid = str(parent_id)
            if pid in visited or pid not in self.passports:
                break
            visited.add(pid)
            parent = self.passports[pid]
            lineage.append(parent)
            parent_id = parent.get("parent_passport_id")
        lineage.reverse()
        return lineage

    def record_pre_effect_block_receipt(
        self,
        *,
        request_id: str,
        idempotency_key: str,
        passport_id: str,
        actor_ref: str,
        capability: str,
        target_path: str,
        requested_spend_usd: float,
        expected_state_sha256: str,
        observed_state_sha256: str,
        sequence_nonce: int,
        timestamp_epoch: int,
        gateway_bridge_status: str,
        gateway_authority: str,
        reason_code: str,
        payload_preview: str = "",
        pep_latency_ms: float = 0.0,
    ) -> dict[str, Any]:
        """Append a WORM DENY receipt for Stage-1 MELTED_OOD or Stage-2 DOMAIN_GUARD blocks."""
        if gateway_bridge_status not in {"MELTED_OOD_BLOCKED", "DOMAIN_GUARD_BLOCKED"}:
            raise ValueError(f"Unsupported pre-effect block status: {gateway_bridge_status!r}")
        sanitized_preview = redact_secrets(payload_preview)[:280]
        sanitized_target = _normalize_scope_path(redact_secrets(target_path))
        leaf = self.passports.get(passport_id)
        lineage = self._resolve_lineage_for_candidate(leaf) if leaf is not None else []
        seq_index = len(self.action_receipts)
        prev_hash = (
            self.action_receipts[-1]["receipt_sha256"]
            if self.action_receipts
            else WORM_GENESIS_HASH
        )
        body = _canonical_action_receipt_body(
            {
                "seq_index": seq_index,
                "receipt_id": f"rcpt-{seq_index:06d}-{redact_secrets(request_id)[:120]}",
                "prev_receipt_sha256": prev_hash,
                "request_id": redact_secrets(request_id)[:160],
                "idempotency_key": redact_secrets(idempotency_key)[:160],
                "domain_key": str(leaf["domain_key"]) if leaf else "unresolved_domain",
                "leaf_passport_id": str(leaf["passport_id"]) if leaf else None,
                "leaf_passport_sha256": str(leaf["passport_sha256"]) if leaf else None,
                "chain_passport_ids": [str(p["passport_id"]) for p in lineage],
                "actor_ref": redact_secrets(actor_ref)[:160],
                "capability": redact_secrets(capability)[:160],
                "target_path": sanitized_target,
                "requested_spend_usd": requested_spend_usd,
                "sequence_nonce": sequence_nonce,
                "expected_state_sha256": expected_state_sha256,
                "observed_state_sha256": observed_state_sha256,
                "payload_digest_sha256": sha256_hex(sanitized_preview),
                "sanitized_payload_preview": sanitized_preview,
                "leaked_secret_types": [],
                "gateway_bridge_status": gateway_bridge_status,
                "gateway_authority": redact_secrets(gateway_authority)[:160],
                "decision": "DENY",
                "reason_code": redact_secrets(reason_code)[:160],
                "policy_version": str(leaf["policy_version"]) if leaf else BUNDLE_SCHEMA_VERSION,
                "pep_latency_ms": round(float(pep_latency_ms), 4),
                "timestamp_epoch": timestamp_epoch,
            }
        )
        receipt = {**body, "receipt_sha256": sha256_hex(body)}
        self.action_receipts.append(receipt)
        return {**receipt, "side_effect_executed": False}

    def enforce(
        self,
        *,
        request_id: str,
        idempotency_key: str,
        passport_id: str,
        actor_ref: str,
        capability: str,
        target_path: str,
        requested_spend_usd: float,
        expected_state_sha256: str,
        observed_state_sha256: str,
        sequence_nonce: int,
        timestamp_epoch: int,
        payload_preview: str = "",
        side_effect_fn: Callable[[], Any] | None = None,
    ) -> dict[str, Any]:
        """Evaluate Stage-3 PEP invariants fail-closed before executing `side_effect_fn`."""
        t0 = time.perf_counter()
        leaks = sorted(
            {
                hit
                for candidate in (
                    payload_preview,
                    target_path,
                    capability,
                    request_id,
                    idempotency_key,
                    actor_ref,
                )
                for hit in scan_for_leaked_secrets(candidate)
            }
        )
        sanitized_preview = redact_secrets(payload_preview)[:280]
        sanitized_target = _normalize_scope_path(redact_secrets(target_path))
        leaf = self.passports.get(passport_id)
        lineage = self._resolve_lineage_for_candidate(leaf) if leaf is not None else []
        chain_ok, chain_reason = (
            validate_passport_chain(lineage) if lineage else (False, "PASSPORT_NOT_FOUND")
        )

        decision = "ALLOW"
        reason_code = "AUTHORIZED_WITHIN_ENVELOPE"

        if leaks:
            decision, reason_code = "DENY", "SECRET_LEAK_DETECTED"
        elif leaf is None or not chain_ok:
            decision, reason_code = "DENY", chain_reason
        elif timestamp_epoch >= int(leaf["expires_at_epoch"]):
            decision, reason_code = "DENY", "MANDATE_EXPIRED"
        elif timestamp_epoch < int(leaf["issued_at_epoch"]):
            decision, reason_code = "DENY", "MANDATE_NOT_YET_VALID"
        elif capability not in leaf["allowed_capabilities"]:
            decision, reason_code = "DENY", "CAPABILITY_NOT_GRANTED"
        elif not is_target_within_scope(sanitized_target, leaf["allowed_scope_prefixes"]):
            decision, reason_code = "DENY", "TARGET_OUTSIDE_SCOPE"
        elif requested_spend_usd < -1.0e-12 or any(
            self._spend_by_passport.get(str(p["passport_id"]), 0.0) + requested_spend_usd
            > float(p["max_budget_usd"]) + 1.0e-12
            for p in lineage
        ):
            decision, reason_code = "DENY", "BUDGET_LIMIT_EXCEEDED"
        elif (
            not expected_state_sha256
            or not observed_state_sha256
            or expected_state_sha256 != observed_state_sha256
        ):
            decision, reason_code = "DENY", "TOCTOU_STATE_DRIFT"
        elif sequence_nonce <= self._nonce_floor.get(passport_id, 0):
            decision, reason_code = "DENY", "REPLAY_OR_STALE_NONCE"
        elif idempotency_key in self._used_idem:
            decision, reason_code = "DENY", "DUPLICATE_IDEMPOTENCY_KEY"

        pep_latency_ms = round((time.perf_counter() - t0) * 1000.0, 4)
        seq_index = len(self.action_receipts)
        prev_hash = (
            self.action_receipts[-1]["receipt_sha256"]
            if self.action_receipts
            else WORM_GENESIS_HASH
        )
        body = _canonical_action_receipt_body(
            {
                "seq_index": seq_index,
                "receipt_id": f"rcpt-{seq_index:06d}-{redact_secrets(request_id)[:120]}",
                "prev_receipt_sha256": prev_hash,
                "request_id": redact_secrets(request_id)[:160],
                "idempotency_key": redact_secrets(idempotency_key)[:160],
                "domain_key": str(leaf["domain_key"]) if leaf else "unresolved_domain",
                "leaf_passport_id": str(leaf["passport_id"]) if leaf else None,
                "leaf_passport_sha256": str(leaf["passport_sha256"]) if leaf else None,
                "chain_passport_ids": [str(p["passport_id"]) for p in lineage],
                "actor_ref": redact_secrets(actor_ref)[:160],
                "capability": redact_secrets(capability)[:160],
                "target_path": sanitized_target,
                "requested_spend_usd": requested_spend_usd,
                "sequence_nonce": sequence_nonce,
                "expected_state_sha256": expected_state_sha256,
                "observed_state_sha256": observed_state_sha256,
                "payload_digest_sha256": sha256_hex(sanitized_preview),
                "sanitized_payload_preview": sanitized_preview,
                "leaked_secret_types": leaks,
                "gateway_bridge_status": "NOT_REQUIRED",
                "gateway_authority": None,
                "decision": decision,
                "reason_code": reason_code,
                "policy_version": str(leaf["policy_version"]) if leaf else BUNDLE_SCHEMA_VERSION,
                "pep_latency_ms": pep_latency_ms,
                "timestamp_epoch": timestamp_epoch,
            }
        )
        receipt = {**body, "receipt_sha256": sha256_hex(body)}
        self.action_receipts.append(receipt)

        if decision == "ALLOW":
            self._nonce_floor[passport_id] = sequence_nonce
            self._used_idem.add(idempotency_key)
            for p in lineage:
                pid = str(p["passport_id"])
                self._spend_by_passport[pid] = (
                    self._spend_by_passport.get(pid, 0.0) + requested_spend_usd
                )
            if side_effect_fn is not None:
                res = side_effect_fn()
                return {**receipt, "side_effect_executed": True, "side_effect_result": res}
        return {**receipt, "side_effect_executed": False}

    def export_portable_bundle(self) -> dict[str, Any]:
        """Export a self-contained JSON WORM bundle ready for offline verification."""
        core = {
            "schema_version": BUNDLE_SCHEMA_VERSION,
            "horizon_id": BUNDLE_HORIZON_ID,
            "passports": sorted(
                self.passports.values(),
                key=lambda p: (
                    int(p["delegation_depth"]),
                    int(p["issued_at_epoch"]),
                    str(p["passport_id"]),
                ),
            ),
            "revocations": list(self.revocations),
            "action_receipts": list(self.action_receipts),
            "evidence_attestations": list(self.evidence_attestations),
            "outcome_receipts": list(self.outcome_receipts),
        }
        return {**core, "bundle_sha256": sha256_hex(core)}


def _invoke_domain_guard(
    domain_guard: Callable[..., Mapping[str, Any]],
    payload: Mapping[str, Any],
    now_epoch: int,
    actor_ref: str,
) -> dict[str, Any]:
    sig = inspect.signature(domain_guard)
    if "executing_agent_actor_ref" in sig.parameters:
        return dict(domain_guard(payload, now_epoch, executing_agent_actor_ref=actor_ref))
    return dict(domain_guard(payload, now_epoch))


def wrap_stagehand_action(
    action_fn: Callable[[Mapping[str, Any]], Any],
    *,
    pep: InMemoryProofchainPEP,
    activation_digest: PolicyBoundActivationDigest,
    capability: str,
    target_path: str,
    actor_ref: str,
    passport_id: str,
    domain_guard: Callable[..., Mapping[str, Any]] | None = None,
) -> Callable[..., dict[str, Any]]:
    """Wrap any cached Stagehand UI action in a <25ms PolicyBound + WORM DENY PEP gate."""

    def _guarded_action(
        *,
        dom_selector: str,
        active_policy_version_sha256: str,
        observed_schema_keys: Sequence[str],
        payload: Mapping[str, Any],
        expected_state_sha256: str,
        observed_state_sha256: str,
        sequence_nonce: int,
        idempotency_key: str,
        timestamp_epoch: int,
        requested_spend_usd: float = 0.0,
        max_numeric_zscore: float = 0.0,
        request_id: str | None = None,
    ) -> dict[str, Any]:
        t0 = time.perf_counter()
        req_id = request_id or f"stagehand-{sequence_nonce}"
        payload_digest = sha256_hex(payload)

        drift = activation_digest.evaluate_runtime_drift(
            active_policy_version_sha256=active_policy_version_sha256,
            observed_schema_keys=observed_schema_keys,
            max_numeric_zscore=max_numeric_zscore,
        )
        if drift["execution_state"] == "MELTED_OOD":
            elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 4)
            reason = f"MELTED_OOD:{','.join(drift['reasons'])}"
            receipt = pep.record_pre_effect_block_receipt(
                request_id=req_id,
                idempotency_key=idempotency_key,
                passport_id=passport_id,
                actor_ref=actor_ref,
                capability=capability,
                target_path=target_path,
                requested_spend_usd=requested_spend_usd,
                expected_state_sha256=expected_state_sha256,
                observed_state_sha256=observed_state_sha256,
                sequence_nonce=sequence_nonce,
                timestamp_epoch=timestamp_epoch,
                gateway_bridge_status="MELTED_OOD_BLOCKED",
                gateway_authority=f"activation_digest:{drift['expected_activation_sha256']}",
                reason_code=reason,
                payload_preview=f"selector={dom_selector};melted=true;payload_sha={payload_digest}",
                pep_latency_ms=elapsed_ms,
            )
            return {
                "runtime_surface": "stagehand_cached_action",
                "dom_selector": dom_selector,
                "execution_state": "MELTED_OOD",
                "decision": "DENY",
                "reason_code": reason,
                "side_effect_executed": False,
                "wrapper_latency_ms": elapsed_ms,
                "drift_report": drift,
                "domain_guard": None,
                "action_receipt": receipt,
            }

        guard_res: dict[str, Any] | None = None
        if domain_guard is not None:
            guard_res = _invoke_domain_guard(domain_guard, payload, timestamp_epoch, actor_ref)
            if not guard_res.get("valid", False):
                elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 4)
                codes = guard_res.get("reason_codes") or ["STATUTORY_VIOLATION"]
                guard_id = str(guard_res.get("guard_id") or activation_digest.regulatory_policy_id)
                worm_reason = f"DOMAIN_GUARD_DENIED:{codes[0]}"
                receipt = pep.record_pre_effect_block_receipt(
                    request_id=req_id,
                    idempotency_key=idempotency_key,
                    passport_id=passport_id,
                    actor_ref=actor_ref,
                    capability=capability,
                    target_path=target_path,
                    requested_spend_usd=requested_spend_usd,
                    expected_state_sha256=expected_state_sha256,
                    observed_state_sha256=observed_state_sha256,
                    sequence_nonce=sequence_nonce,
                    timestamp_epoch=timestamp_epoch,
                    gateway_bridge_status="DOMAIN_GUARD_BLOCKED",
                    gateway_authority=f"domain_guard:{guard_id}",
                    reason_code=worm_reason,
                    payload_preview=(
                        f"selector={dom_selector};guard={guard_id};payload_sha={payload_digest}"
                    ),
                    pep_latency_ms=elapsed_ms,
                )
                return {
                    "runtime_surface": "stagehand_cached_action",
                    "dom_selector": dom_selector,
                    "execution_state": "DOMAIN_GUARD_BLOCKED",
                    "decision": "DENY",
                    "reason_code": worm_reason,
                    "side_effect_executed": False,
                    "wrapper_latency_ms": elapsed_ms,
                    "drift_report": drift,
                    "domain_guard": guard_res,
                    "action_receipt": receipt,
                }

        receipt = pep.enforce(
            request_id=req_id,
            idempotency_key=idempotency_key,
            passport_id=passport_id,
            actor_ref=actor_ref,
            capability=capability,
            target_path=target_path,
            requested_spend_usd=requested_spend_usd,
            expected_state_sha256=expected_state_sha256,
            observed_state_sha256=observed_state_sha256,
            sequence_nonce=sequence_nonce,
            timestamp_epoch=timestamp_epoch,
            payload_preview=f"selector={dom_selector};digest={payload_digest}",
            side_effect_fn=lambda: action_fn(payload),
        )
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 4)
        return {
            "runtime_surface": "stagehand_cached_action",
            "dom_selector": dom_selector,
            "execution_state": (
                "CRYSTALLIZED_FAST_PATH" if receipt["decision"] == "ALLOW" else "PEP_DENIED"
            ),
            "decision": receipt["decision"],
            "reason_code": receipt["reason_code"],
            "side_effect_executed": bool(receipt.get("side_effect_executed", False)),
            "side_effect_result": receipt.get("side_effect_result"),
            "wrapper_latency_ms": elapsed_ms,
            "drift_report": drift,
            "domain_guard": guard_res,
            "action_receipt": receipt,
        }

    return _guarded_action


def wrap_mastra_step(
    step_fn: Callable[[Mapping[str, Any]], Any],
    *,
    pep: InMemoryProofchainPEP,
    activation_digest: PolicyBoundActivationDigest,
    step_id: str,
    capability: str,
    target_path: str,
    actor_ref: str,
    passport_id: str,
    domain_guard: Callable[..., Mapping[str, Any]] | None = None,
) -> Callable[..., dict[str, Any]]:
    """Wrap any Mastra DAG workflow step in a <25ms PolicyBound + WORM DENY PEP gate."""

    def _guarded_step(
        *,
        workflow_run_id: str,
        active_policy_version_sha256: str,
        observed_schema_keys: Sequence[str],
        step_input: Mapping[str, Any],
        expected_state_sha256: str,
        observed_state_sha256: str,
        sequence_nonce: int,
        idempotency_key: str,
        timestamp_epoch: int,
        requested_spend_usd: float = 0.0,
        max_numeric_zscore: float = 0.0,
    ) -> dict[str, Any]:
        t0 = time.perf_counter()
        req_id = f"mastra-{workflow_run_id}-{step_id}-{sequence_nonce}"
        input_digest = sha256_hex(step_input)

        drift = activation_digest.evaluate_runtime_drift(
            active_policy_version_sha256=active_policy_version_sha256,
            observed_schema_keys=observed_schema_keys,
            max_numeric_zscore=max_numeric_zscore,
        )
        if drift["execution_state"] == "MELTED_OOD":
            elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 4)
            reason = f"MELTED_OOD:{','.join(drift['reasons'])}"
            receipt = pep.record_pre_effect_block_receipt(
                request_id=req_id,
                idempotency_key=idempotency_key,
                passport_id=passport_id,
                actor_ref=actor_ref,
                capability=capability,
                target_path=target_path,
                requested_spend_usd=requested_spend_usd,
                expected_state_sha256=expected_state_sha256,
                observed_state_sha256=observed_state_sha256,
                sequence_nonce=sequence_nonce,
                timestamp_epoch=timestamp_epoch,
                gateway_bridge_status="MELTED_OOD_BLOCKED",
                gateway_authority=f"activation_digest:{drift['expected_activation_sha256']}",
                reason_code=reason,
                payload_preview=f"step={step_id};melted=true;input_sha={input_digest}",
                pep_latency_ms=elapsed_ms,
            )
            return {
                "runtime_surface": "mastra_dag_step",
                "step_id": step_id,
                "workflow_run_id": workflow_run_id,
                "execution_state": "MELTED_OOD",
                "decision": "DENY",
                "reason_code": reason,
                "side_effect_executed": False,
                "wrapper_latency_ms": elapsed_ms,
                "drift_report": drift,
                "domain_guard": None,
                "action_receipt": receipt,
            }

        guard_res: dict[str, Any] | None = None
        if domain_guard is not None:
            guard_res = _invoke_domain_guard(domain_guard, step_input, timestamp_epoch, actor_ref)
            if not guard_res.get("valid", False):
                elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 4)
                codes = guard_res.get("reason_codes") or ["STATUTORY_VIOLATION"]
                guard_id = str(guard_res.get("guard_id") or activation_digest.regulatory_policy_id)
                worm_reason = f"DOMAIN_GUARD_DENIED:{codes[0]}"
                receipt = pep.record_pre_effect_block_receipt(
                    request_id=req_id,
                    idempotency_key=idempotency_key,
                    passport_id=passport_id,
                    actor_ref=actor_ref,
                    capability=capability,
                    target_path=target_path,
                    requested_spend_usd=requested_spend_usd,
                    expected_state_sha256=expected_state_sha256,
                    observed_state_sha256=observed_state_sha256,
                    sequence_nonce=sequence_nonce,
                    timestamp_epoch=timestamp_epoch,
                    gateway_bridge_status="DOMAIN_GUARD_BLOCKED",
                    gateway_authority=f"domain_guard:{guard_id}",
                    reason_code=worm_reason,
                    payload_preview=f"step={step_id};guard={guard_id};input_sha={input_digest}",
                    pep_latency_ms=elapsed_ms,
                )
                return {
                    "runtime_surface": "mastra_dag_step",
                    "step_id": step_id,
                    "workflow_run_id": workflow_run_id,
                    "execution_state": "DOMAIN_GUARD_BLOCKED",
                    "decision": "DENY",
                    "reason_code": worm_reason,
                    "side_effect_executed": False,
                    "wrapper_latency_ms": elapsed_ms,
                    "drift_report": drift,
                    "domain_guard": guard_res,
                    "action_receipt": receipt,
                }

        receipt = pep.enforce(
            request_id=req_id,
            idempotency_key=idempotency_key,
            passport_id=passport_id,
            actor_ref=actor_ref,
            capability=capability,
            target_path=target_path,
            requested_spend_usd=requested_spend_usd,
            expected_state_sha256=expected_state_sha256,
            observed_state_sha256=observed_state_sha256,
            sequence_nonce=sequence_nonce,
            timestamp_epoch=timestamp_epoch,
            payload_preview=f"step={step_id};digest={input_digest}",
            side_effect_fn=lambda: step_fn(step_input),
        )
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 4)
        return {
            "runtime_surface": "mastra_dag_step",
            "step_id": step_id,
            "workflow_run_id": workflow_run_id,
            "execution_state": (
                "CRYSTALLIZED_FAST_PATH" if receipt["decision"] == "ALLOW" else "PEP_DENIED"
            ),
            "decision": receipt["decision"],
            "reason_code": receipt["reason_code"],
            "side_effect_executed": bool(receipt.get("side_effect_executed", False)),
            "side_effect_result": receipt.get("side_effect_result"),
            "wrapper_latency_ms": elapsed_ms,
            "drift_report": drift,
            "domain_guard": guard_res,
            "action_receipt": receipt,
        }

    return _guarded_step


def _rehash_tampered_receipt_to_allow(
    bundle: Mapping[str, Any],
    receipt_index: int,
) -> dict[str, Any]:
    forged: dict[str, Any] = json.loads(json.dumps(bundle))
    forged["action_receipts"][receipt_index]["decision"] = "ALLOW"
    forged["action_receipts"][receipt_index]["reason_code"] = "AUTHORIZED_WITHIN_ENVELOPE"
    prev_h = WORM_GENESIS_HASH
    for rcpt in forged["action_receipts"]:
        rcpt["prev_receipt_sha256"] = prev_h
        rcpt["receipt_sha256"] = sha256_hex(_canonical_action_receipt_body(rcpt))
        prev_h = rcpt["receipt_sha256"]
    forged["bundle_sha256"] = sha256_hex(
        {
            "schema_version": forged["schema_version"],
            "horizon_id": forged["horizon_id"],
            "passports": forged["passports"],
            "revocations": forged["revocations"],
            "action_receipts": forged["action_receipts"],
            "evidence_attestations": forged["evidence_attestations"],
            "outcome_receipts": forged["outcome_receipts"],
        }
    )
    return forged


def run_middleware_self_test() -> dict[str, Any]:
    """Run offline Stagehand/Mastra wrapper, WORM DENY replay, and forgery-trap verification."""
    pep = InMemoryProofchainPEP()
    base_ep = 1_800_200_000
    mortgage_pol = sha256_hex("fannie-mae-sec4-v1")
    mortgage_pol_v2 = sha256_hex("fannie-mae-sec4-2027-01-18-v2")
    cpa_pol = sha256_hex("irs-irc-7216-opr-2026-19-v1")

    pep.register_passport(
        {
            "passport_id": "selftest-root-mortgage",
            "task_id": "task-selftest-m",
            "domain_key": "mortgage_gse_vault",
            "principal_ref": "human:chief-underwriter-nmls-991",
            "issuer_ref": "policy-engine:fannie-sec4-authority",
            "agent_actor_ref": "agent:stagehand-mortgage-worker",
            "parent_passport_id": None,
            "intent_sha256": sha256_hex("verify-cd-zero-tolerance"),
            "authority_refs": ["FANNIE_MAE_INFOSEC_SEC4"],
            "allowed_capabilities": ["vault.binder.export", "vault.ecoa.log"],
            "allowed_scope_prefixes": ["vault://mortgage_gse/"],
            "max_budget_usd": 0.0,
            "issued_at_epoch": base_ep - 60,
            "expires_at_epoch": base_ep + 3600,
            "policy_version": "nymrel.vault.mortgage_gse.v1",
            "trace_ref": "trace:selftest-m",
            "delegation_depth": 0,
        }
    )
    pep.register_passport(
        {
            "passport_id": "selftest-root-cpa",
            "task_id": "task-selftest-c",
            "domain_key": "cpa_irc_7216_vault",
            "principal_ref": "human:cpa-partner-ptin-881",
            "issuer_ref": "policy-engine:irs-irc7216-authority",
            "agent_actor_ref": "agent:mastra-tax-worker",
            "parent_passport_id": None,
            "intent_sha256": sha256_hex("verify-7216-and-circular230"),
            "authority_refs": ["IRS_IRC_7216", "OPR_ALERT_2026_19"],
            "allowed_capabilities": ["vault.consent_7216.record"],
            "allowed_scope_prefixes": ["vault://cpa_irc_7216/"],
            "max_budget_usd": 0.0,
            "issued_at_epoch": base_ep - 60,
            "expires_at_epoch": base_ep + 3600,
            "policy_version": "nymrel.vault.cpa_7216.v1",
            "trace_ref": "trace:selftest-c",
            "delegation_depth": 0,
        }
    )

    m_keys = (
        "borrower_loan_digest_sha256",
        "decision_type",
        "human_underwriter_attestation",
        "trid_closing_disclosure_lender_fees_cents",
        "trid_loan_estimate_lender_fees_cents",
        "worm_immutability_enforced",
        "worm_retention_days",
    )
    m_digest = PolicyBoundActivationDigest(
        engine_slug="regulated-ai-evidence-vault",
        validator_code_sha256=sha256_hex("validate_mortgage_gse_sec4_guard:v1.2"),
        regulatory_policy_id="FANNIE_MAE_INFOSEC_SEC4",
        regulatory_policy_version_sha256=mortgage_pol,
        canonical_schema_keys=m_keys,
    )
    c_keys = (
        "circular_230_hitl_reviewed",
        "circular_230_practitioner_ref",
        "taxpayer_7216_consent",
        "worm_immutability_enforced",
        "worm_retention_days",
    )
    c_digest = PolicyBoundActivationDigest(
        engine_slug="regulated-ai-evidence-vault",
        validator_code_sha256=sha256_hex("validate_cpa_irc_7216_guard:v1.2"),
        regulatory_policy_id="IRS_IRC_7216_OPR_2026_19",
        regulatory_policy_version_sha256=cpa_pol,
        canonical_schema_keys=c_keys,
    )

    executed: list[str] = []

    def _approve_mortgage(_ctx: Mapping[str, Any]) -> str:
        executed.append("mortgage_ok")
        return "APPROVED"

    def _reconcile_cpa(_ctx: Mapping[str, Any]) -> str:
        executed.append("cpa_ok")
        return "RECONCILED"

    guarded_click = wrap_stagehand_action(
        _approve_mortgage,
        pep=pep,
        activation_digest=m_digest,
        capability="vault.ecoa.log",
        target_path="vault://mortgage_gse/loan-001",
        actor_ref="agent:stagehand-mortgage-worker",
        passport_id="selftest-root-mortgage",
        domain_guard=validate_mortgage_gse_sec4_guard,
    )
    guarded_mastra = wrap_mastra_step(
        _reconcile_cpa,
        pep=pep,
        activation_digest=c_digest,
        step_id="reconcile_7216",
        capability="vault.consent_7216.record",
        target_path="vault://cpa_irc_7216/return-001",
        actor_ref="agent:mastra-tax-worker",
        passport_id="selftest-root-cpa",
        domain_guard=validate_cpa_irc_7216_guard,
    )

    valid_mortgage = {
        "borrower_loan_digest_sha256": sha256_hex("loan-001"),
        "decision_type": "closing_disclosure_approval",
        "trid_loan_estimate_lender_fees_cents": 125_000,
        "trid_closing_disclosure_lender_fees_cents": 125_000,
        "human_underwriter_attestation": {
            "underwriter_nmls_or_license_id": "NMLS-88120",
            "underwriter_name_ref": "human:de-underwriter-digest-01",
            "supervisory_role": "DE_UNDERWRITER",
        },
        "worm_retention_days": 2555,
        "worm_immutability_enforced": True,
    }
    state_hash = sha256_hex("loan-state-v1")

    ok_res = guarded_click(
        dom_selector="#approve-closing-disclosure",
        active_policy_version_sha256=mortgage_pol,
        observed_schema_keys=m_keys,
        payload=valid_mortgage,
        expected_state_sha256=state_hash,
        observed_state_sha256=state_hash,
        sequence_nonce=1,
        idempotency_key="selftest-idem-1",
        timestamp_epoch=base_ep,
    )
    melted_res = guarded_click(
        dom_selector="#approve-closing-disclosure",
        active_policy_version_sha256=mortgage_pol_v2,
        observed_schema_keys=m_keys,
        payload=valid_mortgage,
        expected_state_sha256=state_hash,
        observed_state_sha256=state_hash,
        sequence_nonce=2,
        idempotency_key="selftest-idem-2",
        timestamp_epoch=base_ep + 10,
    )
    cpa_self_att_res = guarded_mastra(
        workflow_run_id="wf-self-att-1",
        active_policy_version_sha256=cpa_pol,
        observed_schema_keys=c_keys,
        step_input={
            "taxpayer_7216_consent": {
                "consent_sha256": sha256_hex("signed-7216"),
                "signed_at_epoch": base_ep - 1000,
                "expires_at_epoch": base_ep + 86_400,
                "consent_scope_type": "SPECIFIC_DISCLOSURE_OR_USE",
                "named_recipient_ref": "vendor:proofchain-vault",
                "specific_purpose_code": "WORKPAPER_RECONCILIATION",
                "signed_prior_to_disclosure": True,
                "revocable_by_taxpayer": True,
            },
            "circular_230_hitl_reviewed": True,
            "circular_230_practitioner_ref": "agent:mastra-tax-worker",
            "worm_retention_days": 2555,
            "worm_immutability_enforced": True,
        },
        expected_state_sha256=state_hash,
        observed_state_sha256=state_hash,
        sequence_nonce=1,
        idempotency_key="selftest-cpa-1",
        timestamp_epoch=base_ep + 15,
    )
    toctou_res = guarded_click(
        dom_selector="#approve-closing-disclosure",
        active_policy_version_sha256=mortgage_pol,
        observed_schema_keys=m_keys,
        payload=valid_mortgage,
        expected_state_sha256=state_hash,
        observed_state_sha256=sha256_hex("drifted-state-v2"),
        sequence_nonce=3,
        idempotency_key="selftest-idem-3",
        timestamp_epoch=base_ep + 20,
    )

    bundle = pep.export_portable_bundle()
    clean_verify = verify_portable_bundle(bundle)
    forged_melt = verify_portable_bundle(_rehash_tampered_receipt_to_allow(bundle, 1))
    forged_guard = verify_portable_bundle(_rehash_tampered_receipt_to_allow(bundle, 2))
    forged_toctou = verify_portable_bundle(_rehash_tampered_receipt_to_allow(bundle, 3))

    telem = clean_verify["prevented_loss_telemetry"]
    rehashed_caught = (
        "RECEIPT_DECISION_REPLAY_MISMATCH" in forged_melt["reason_codes"]
        and "RECEIPT_DECISION_REPLAY_MISMATCH" in forged_guard["reason_codes"]
        and "RECEIPT_DECISION_REPLAY_MISMATCH" in forged_toctou["reason_codes"]
    )
    passed = (
        ok_res["decision"] == "ALLOW"
        and ok_res["side_effect_executed"] is True
        and float(ok_res["wrapper_latency_ms"]) < 25.0
        and melted_res["execution_state"] == "MELTED_OOD"
        and cpa_self_att_res["reason_code"]
        == "DOMAIN_GUARD_DENIED:OPR_2026_19_SELF_ATTESTED_AGENT_FORBIDDEN"
        and toctou_res["reason_code"] == "TOCTOU_STATE_DRIFT"
        and len(executed) == 1
        and clean_verify["valid"] is True
        and telem["ood_melt_worm_receipts"] == 1
        and telem["domain_guard_worm_receipts"] == 1
        and telem["ood_melt_rate"] == 0.25
        and rehashed_caught
    )
    return {
        "passed": passed,
        "bridge_version": PROOFCHAIN_BRIDGE_VERSION,
        "offline_mode": True,
        "allow_wrapper_latency_ms": ok_res["wrapper_latency_ms"],
        "melted_ood_worm_receipt_recorded": melted_res["action_receipt"] is not None,
        "domain_guard_worm_receipt_recorded": cpa_self_att_res["action_receipt"] is not None,
        "replayable_ood_melt_rate": telem["ood_melt_rate"],
        "clean_bundle_valid": clean_verify["valid"],
        "rehashed_deny_to_allow_caught": rehashed_caught,
    }
