"""Command-line interface for portable admission decisions and ledger verification."""

from __future__ import annotations

import argparse
import json
import sqlite3
import sys
from collections.abc import Sequence
from pathlib import Path

from . import __version__
from .admission import AdmissionRequest, evaluate
from .closed_loop import ClosedLoopWireViolation, verify_structural_exhaust_packet
from .conformance import load_vector, verify_receipt_chain_vector
from .demo import render_demo, run_demo
from .evals import load_fixtures, render_evaluation_markdown, run_evaluation
from .ledger import ReceiptLedger
from .middleware import run_middleware_self_test, verify_portable_bundle
from .policy import AdmissionPolicy
from .tamper import render_tamper_markdown, run_tamper_evaluation, write_report
from .underwriting import verify_scheduled_agent_underwriting_slip


def _write_text(path: str, content: str) -> None:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content, encoding="utf-8")


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="proofchain")
    parser.add_argument("--version", action="version", version=f"proofchain {__version__}")
    parser.add_argument(
        "--offline",
        action="store_true",
        default=True,
        help="Offline clean-room verification mode (default: enabled; zero network calls).",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    demo_parser = sub.add_parser("demo", help="run a network-free end-to-end demonstration")
    demo_parser.add_argument("--json", action="store_true", dest="as_json")

    conformance_parser = sub.add_parser(
        "conformance", help="verify a portable receipt-chain conformance vector"
    )
    conformance_parser.add_argument("--vector", required=True)
    conformance_parser.add_argument("--output")

    evaluate_parser = sub.add_parser("evaluate")
    evaluate_parser.add_argument("--policy", required=True)
    evaluate_parser.add_argument("--request", required=True)
    evaluate_parser.add_argument("--ledger", required=True)

    verify_parser = sub.add_parser("verify")
    verify_parser.add_argument("--ledger", required=True)

    verify_bundle_parser = sub.add_parser(
        "verify-bundle",
        help="verify a portable WORM proofchain bundle offline (zero DB)",
    )
    verify_bundle_parser.add_argument("--bundle", required=True)

    verify_slip_parser = sub.add_parser(
        "verify-slip",
        help="verify a scheduled-agent insurer underwriting slip offline",
    )
    verify_slip_parser.add_argument("--slip", required=True)

    verify_packet_parser = sub.add_parser(
        "verify-packet",
        help="validate a Zero-PII nymrel.structural_exhaust_packet.v1 JSON file offline",
    )
    verify_packet_parser.add_argument("--packet", required=True)

    sub.add_parser(
        "middleware-selftest",
        help="run offline Stagehand/Mastra middleware & WORM DENY replay self-test",
    )

    eval_parser = sub.add_parser("eval")
    eval_parser.add_argument("--policy", required=True)
    eval_parser.add_argument("--fixtures", required=True)
    eval_parser.add_argument("--output")
    eval_parser.add_argument("--markdown-output")

    tamper_parser = sub.add_parser("tamper-eval")
    tamper_parser.add_argument("--output")
    tamper_parser.add_argument("--markdown-output")
    return parser


def _execute(args: argparse.Namespace) -> int:
    if args.command == "demo":
        result = run_demo()
        print(json.dumps(result, indent=2, sort_keys=True) if args.as_json else render_demo(result))
        return 0

    if args.command == "conformance":
        result = verify_receipt_chain_vector(load_vector(args.vector))
        rendered = json.dumps(result, indent=2, sort_keys=True)
        if args.output:
            _write_text(args.output, rendered + "\n")
        print(rendered)
        return 0 if result["valid"] else 1

    if args.command == "verify":
        result = ReceiptLedger(args.ledger).verify()
        print(json.dumps(result, indent=2, sort_keys=True))
        return 0 if result["valid"] else 1

    if args.command == "verify-bundle":
        bundle_data = json.loads(Path(args.bundle).read_text(encoding="utf-8"))
        result = verify_portable_bundle(bundle_data)
        print(json.dumps(result, indent=2, sort_keys=True))
        return 0 if result["valid"] else 1

    if args.command == "verify-slip":
        slip_data = json.loads(Path(args.slip).read_text(encoding="utf-8"))
        result = verify_scheduled_agent_underwriting_slip(slip_data)
        print(json.dumps(result, indent=2, sort_keys=True))
        return 0 if result["valid"] else 1

    if args.command == "verify-packet":
        pkt_data = json.loads(Path(args.packet).read_text(encoding="utf-8"))
        try:
            validated = verify_structural_exhaust_packet(pkt_data)
        except ClosedLoopWireViolation as exc:
            print(json.dumps({"valid": False, "error": str(exc)}, indent=2, sort_keys=True))
            return 1
        print(
            json.dumps(
                {"valid": True, "packet_sha256": validated["packet_sha256"]},
                indent=2,
                sort_keys=True,
            )
        )
        return 0

    if args.command == "middleware-selftest":
        result = run_middleware_self_test()
        print(json.dumps(result, indent=2, sort_keys=True))
        return 0 if result["passed"] else 1

    if args.command == "eval":
        policy = AdmissionPolicy.from_json(args.policy)
        result = run_evaluation(policy, load_fixtures(args.fixtures))
        rendered = json.dumps(result, indent=2, sort_keys=True)
        if args.output:
            _write_text(args.output, rendered + "\n")
        if args.markdown_output:
            _write_text(args.markdown_output, render_evaluation_markdown(result))
        print(rendered)
        return 0 if result["correct"] == result["total"] else 1

    if args.command == "tamper-eval":
        result = run_tamper_evaluation()
        if args.output:
            write_report(args.output, result)
        if args.markdown_output:
            _write_text(args.markdown_output, render_tamper_markdown(result))
        print(json.dumps(result, indent=2, sort_keys=True))
        return 0 if result["all_expected_outcomes_matched"] else 1

    policy = AdmissionPolicy.from_json(args.policy)
    request = AdmissionRequest.from_dict(json.loads(Path(args.request).read_text(encoding="utf-8")))
    decision = evaluate(request, policy)
    receipt = ReceiptLedger(args.ledger).append(decision)
    print(json.dumps(receipt, indent=2, sort_keys=True))
    return 0 if decision.allowed else 2


def main(argv: Sequence[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        return _execute(args)
    except (json.JSONDecodeError, OSError, sqlite3.Error, TypeError, ValueError):
        print(
            "proofchain: invalid input or unreadable ledger; no action was admitted",
            file=sys.stderr,
        )
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
