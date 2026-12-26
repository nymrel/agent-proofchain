# Agent ProofChain

[![CI](https://github.com/nymrel/agent-proofchain/actions/workflows/ci.yml/badge.svg)](https://github.com/nymrel/agent-proofchain/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-3776AB.svg)](pyproject.toml)
[![Status: alpha](https://img.shields.io/badge/status-alpha-orange.svg)](ROADMAP.md)

**Provider-neutral admission decisions and tamper-evident action receipts for AI agents.**

Agent ProofChain evaluates an agent's authenticated runtime identity and requested capability
before work begins, detects configured instruction-injection combinations, and writes a
privacy-safe receipt for every allow or deny decision.

It is deliberately small. It does not execute agents, manage credentials, or pretend that prompt
scanning is authentication. Use it beside real process isolation, short-lived credentials, scoped
worktrees, target authorization, and human-controlled enrollment.

## Run the complete local demo

If you are reviewing an agent's work without writing code, start with the
expected demo results below. **ALLOW** means the configured admission policy
accepted the request; **VERIFY** means the retained chain passed its integrity
check. Neither means the task was completed or independently observed.

Developers can run the demo and then follow the
[authenticated gateway adapter](examples/gateway_adapter.py). Agents and
automation should start with `proofchain demo --json` and the
[runtime adapter contract](docs/ADAPTER_CONTRACT.md), rather than parsing the
human report. The host supplies authenticated identity; request text cannot
authorize its own runtime.

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install -e ".[dev]"
proofchain demo
```

On Windows PowerShell, activate with `.\.venv\Scripts\Activate.ps1` instead.

Expected shape:

```text
Agent ProofChain demo
=====================
ALLOW  safe read request: true
DENY   unauthorized + injection-shaped mutation: true
VERIFY receipt chain: true (2 receipts)
EVAL   synthetic decisions: 4/4 matched, 0 false allows, 0 false denies
TAMPER expected outcomes: 5/5 matched
```

The demo is network-free, creates only temporary local evidence, and emits no raw request content
or caller-controlled identity. Use `proofchain demo --json` for machine-readable output.

For an existing ledger, `proofchain verify --ledger PATH` returns JSON and exits
`0` on a valid chain or `1` on failed verification. `evaluate` exits `0` when
allowed and `2` when denied; malformed input also exits `2` with a diagnostic on
stderr. Preserve both the structured receipt and exit status. A denial goes back
to the policy owner for review; a broken chain requires investigation, not a new
empty ledger. See [Support](SUPPORT.md) for the existing help path.

## Why this exists

Multi-agent teams need answers to ordinary but consequential questions:

1. Who requested the action?
2. Which authenticated runtime and model attribution were used?
3. Was that actor allowed to use the requested capability?
4. Which policy checks allowed or denied the request?
5. Can the resulting record be verified later?

Application logs are useful, but they usually do not provide a portable, versioned admission
contract. Agent ProofChain makes those decisions and receipts testable across OpenAI, Anthropic,
Google, local, and other model runtimes.

Read [Why not just use logs?](docs/WHY_NOT_JUST_LOGS.md).

## Architecture

```mermaid
flowchart LR
    A[Agent or worker] --> B[Authenticated host or gateway]
    B --> C[Runtime adapter contract]
    C --> D[Admission policy]
    D -->|allow or deny| E[Privacy-safe receipt]
    E --> F[Hash-chained ledger]
    F --> G[Independent verification]
    F -. future .-> H[External signed checkpoint]
    D -->|allow| I[Host-owned isolated execution]
```

The host authenticates identity and owns execution. Agent ProofChain evaluates the admission
request and records the decision. See [Architecture](docs/ARCHITECTURE.md) and
[Runtime adapter contract](docs/ADAPTER_CONTRACT.md).

## Core guarantees

- Default-deny capability policy.
- Claimed actor family must match the authenticated runtime family supplied by the host.
- Model, runtime, actor, capability, action, source, and content are recorded as SHA-256 digests
  alongside the decision and safe reason codes.
- Caller-controlled request fields are not written to the ledger in plaintext.
- Receipt rows form a SHA-256 hash chain that can be verified independently.
- Synthetic evaluation fixtures cover spoofing, unauthorized mutation, injection-shaped content,
  missing model attribution, reason-code contracts, threshold boundaries, and ledger tampering.

## What it does not prove

- It does not authenticate a network caller or provider transport.
- It does not issue or store credentials.
- It does not sandbox a process, filesystem, browser, or container.
- It does not guarantee prompt-injection detection.
- An allow decision does not prove that the requested action is correct or safe.
- A local hash chain cannot detect deletion of the final receipt without an external checkpoint.
- Synthetic benchmark accuracy is not a security certification.

Read [Threat model](docs/THREAT_MODEL.md) and [Limitations](docs/LIMITATIONS.md) before production
integration.

## Common use cases

Agent ProofChain is designed to sit in front of consequential tool boundaries such as:

- repository mutation and pull-request creation;
- cloud deployment or infrastructure changes;
- outbound email, messaging, and publishing;
- payment or financial-action requests;
- access to private data;
- remote-worker task acceptance;
- handoffs between local and cloud agents.

The host remains responsible for the real tool permission, transaction approval, and rollback.

## Quick start with files

```bash
proofchain evaluate \
  --policy examples/policy.json \
  --request examples/safe-request.json \
  --ledger proofchain.db

proofchain verify --ledger proofchain.db
```

An injection-shaped example should be denied:

```bash
proofchain evaluate \
  --policy examples/policy.json \
  --request examples/injection-request.json \
  --ledger proofchain.db
```

See `examples/gateway_adapter.py` for a minimal authenticated-host integration pattern.

## Closed-loop middleware, drift pinning & insurer slip verification (`v1.2.0` bridge)

Agent ProofChain also ships pure standard-library, `--offline`-default primitives (`proofchain.closed_loop`, `proofchain.middleware`, `proofchain.underwriting`) for pre-side-effect enforcement and clean-room offline verification without a database or external server:

- **Camp-3 Middleware Wrappers (`wrap_stagehand_action`, `wrap_mastra_step`):** Guard cached browser UI actions and workflow DAG steps in `<25 ms` before side effects execute, backed by monotonic `TaskPassport` delegation and `TOCTOU` state-digest pinning (`InMemoryProofchainPEP`).
- **Silent Semantic Drift Prevention (`PolicyBoundActivationDigest`):** Binds execution digests to `regulatory_policy_version_sha256` (such as Jan 7, 2027 `UCP PR #1052`, Jan 18, 2027 `Fannie Mae InfoSec Sec. 4`, or 2027 `IRS IRC §7216`) so statutory shifts or IEEE-754 `NaN`/`Inf` telemetry deterministically trigger `MELTED_OOD` even when DOM selectors or JSON keys stay unchanged.
- **Offline-Replayable WORM `DENY` Receipts (`verify_portable_bundle`):** Every `MELTED_OOD_BLOCKED`, `DOMAIN_GUARD_BLOCKED` (including Circular 230 and Fannie Mae Sec. 4 anti-agent-self-attestation parity), and `TOCTOU_STATE_DRIFT` denial appends a hash-chained WORM receipt whose clean-room replay detects re-hashed `DENY -> ALLOW` tampering (`RECEIPT_DECISION_REPLAY_MISMATCH`) and reports verified `ood_melt_rate`.
- **Insurer Underwriting Slip, Detached `SD-JWT` Mandate & Zero-PII Exhaust Verification:** Verifies `Mastercard Verifiable Intent v0.1` / `Google AP2` `kb+sd-jwt` detached mandate envelopes, recomputes exact Lentz Beta-Binomial `UCB99` reserves (`n = 260, k = 0 -> UCB99 <= 1.78%`, `$17.49` reserve per `$1,000` exposure) for `Redberry SAILL` / `Armilla AI` / `Munich Re aiSure` schedules, and enforces the strict `nymrel.structural_exhaust_packet.v1` (`additionalProperties: False`) Zero-PII allowlist.

```bash
# Run offline Stagehand/Mastra middleware & WORM DENY replay self-test (zero DB, zero network)
proofchain --offline middleware-selftest

# Verify a portable WORM proofchain bundle offline
proofchain --offline verify-bundle --bundle path/to/portable_bundle.json

# Verify a scheduled-agent insurer underwriting slip & detached SD-JWT envelope offline
proofchain --offline verify-slip --slip path/to/underwriting_slip.json

# Validate a Zero-PII nymrel.structural_exhaust_packet.v1 telemetry packet offline
proofchain --offline verify-packet --packet path/to/exhaust_packet.json
```

## Portable evaluation

The v0.2 pilot includes:

- a 40-case synthetic corpus grouped by identity, authorization, attribution, injection,
  threshold-boundary, benign-security-language, and compound-policy categories;
- allow and deny precision/recall, false-allow and false-deny rates, category summaries,
  reason-code assertions, and local process latency measurements;
- JSON and Markdown reports with a stable fixture digest;
- deterministic ledger mutation tests;
- provider-neutral adapter contracts for OpenAI, Anthropic, Google, and local runtimes;
- cross-platform CI on Ubuntu and Windows under Python 3.11 and 3.13.

```bash
proofchain eval \
  --policy examples/policy.json \
  --fixtures evals/synthetic-v0.2.json \
  --output artifacts/eval-v0.2.json \
  --markdown-output artifacts/eval-v0.2.md

proofchain tamper-eval \
  --output artifacts/tamper-v0.2.json \
  --markdown-output artifacts/tamper-v0.2.md
```

Read [Evaluation methodology](docs/EVALUATION_V0_2.md).

## Project direction

The long-term goal is an inspectable, provider-neutral admission and receipt protocol that can be
implemented and verified outside the original Python package.

Near-term gates include:

- independently authored or externally reviewed fixtures;
- clean-install receipts from outside the maintainer environment;
- provider SDK examples that preserve authenticated host context;
- benchmark methodology versioning;
- signed external checkpoints;
- cross-language receipt verification.

Read [Vision](VISION.md), [Roadmap](ROADMAP.md), and
[Adoption roadmap](docs/ADOPTION_ROADMAP.md).

## Contributing

Useful contributions include:

- independently authored synthetic fixtures;
- benign-language cases that expose false positives;
- cross-platform fixes;
- conformance and compatibility tests;
- privacy-preserving report improvements;
- provider integration examples with explicit trust boundaries;
- documentation corrections and clearer examples.

Read [Contributing](CONTRIBUTING.md), [Code of conduct](CODE_OF_CONDUCT.md), and
[Support](SUPPORT.md). Security vulnerabilities must be reported privately according to
[Security policy](SECURITY.md).

## Open-source portfolio

The wider [studio open-source portfolio](docs/OPEN_SOURCE_PORTFOLIO.md) and
[program stack](docs/PROGRAM_STACK.md) explain how related tools can grow around the
provider-neutral core without exposing private studio infrastructure.

## Status

`v0.1.0` is an alpha foundation. APIs and receipt schemas may change before a stable release.
The v0.2 evaluation work remains a pre-release pilot until independent fixtures and external
review exist.
