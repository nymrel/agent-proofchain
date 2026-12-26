# Changelog

## 0.1.0 — unreleased

- Added provider-neutral admission requests and decisions.
- Added default-deny capability policy.
- Added prompt-injection indicator evaluation.
- Added tamper-evident SQLite receipt ledger and verifier.
- Added synthetic tests, examples, and project governance documents.
- Added a 20-task synthetic admission evaluation pilot and machine-readable runner.
- Replaced plaintext caller metadata in receipt schema v2 with SHA-256 correlation digests.
- Added a 40-case v0.2 adversarial and benign evaluation corpus with category and reason-code
  contracts.
- Added allow and deny precision/recall, false-allow and false-deny rates, local latency,
  category summaries, fixture digests, and Markdown report rendering.
- Added deterministic ledger-tamper reports that explicitly document the undetectable
  final-row truncation case without an external checkpoint.
- Added provider-neutral OpenAI, Anthropic, Google, and local-runtime adapter contracts bound
  to host-authenticated identity and attribution context.
- Added cross-platform CI evidence-artifact generation for the v0.2 evaluation pilot.
- Added a network-free `proofchain demo` covering admission, receipts, verification, evaluation,
  and tamper limits.
- Added architecture, vision, adoption, support, citation, and logs-versus-receipts documentation.
- Added structured bug, feature, and independent-fixture contribution forms.
- Added pull-request guidance, Dependabot configuration, typed-package metadata, and pinned
  OpenSSF Scorecard analysis.

- Added draft portable receipt-v2 schemas, canonical cross-language hash-chain conformance vectors, and Python/JavaScript verification commands.
- Added `v1.2.0` closed-loop proofchain & Camp-3/Camp-4 bridge modules (zero external dependencies, `--offline` default):
  - Drop-in Camp-3 pre-side-effect middleware wrappers (`wrap_stagehand_action`, `wrap_mastra_step`) enforcing `<25 ms` Policy Enforcement Point checks via `InMemoryProofchainPEP`.
  - `PolicyBoundActivationDigest` preventing silent semantic drift by forcing `MELTED_OOD` when statutory/protocol version digests shift (`UCP PR #1052`, `Fannie Mae InfoSec Sec. 4`, `IRS IRC §7216`) even when DOM/JSON keys stay unchanged, including IEEE-754 `NaN`/`Inf` fail-closed protection.
  - Offline-replayable WORM `DENY` receipts across `MELTED_OOD_BLOCKED`, `DOMAIN_GUARD_BLOCKED`, and `TOCTOU_STATE_DRIFT` verified by `verify_portable_bundle()` (catching re-hashed `DENY -> ALLOW` tampering via clean-room replay), plus built-in statutory guards with Circular 230 and Fannie Mae Sec. 4 anti-agent-self-attestation parity.
  - Insurer-ready `SD-JWT` detached mandate envelope (`Mastercard Verifiable Intent v0.1` / `Google AP2` compatible), Lentz Beta-Binomial `UCB99` reserve quoter, scheduled-agent underwriting slip offline verifier (`Armilla AI` / `Redberry SAILL` / `Munich Re aiSure` compatible), and Zero-PII `nymrel.structural_exhaust_packet.v1` strict allowlist validator.
  - Added offline CLI subcommands: `proofchain verify-bundle`, `proofchain verify-slip`, `proofchain verify-packet`, and `proofchain middleware-selftest`.
