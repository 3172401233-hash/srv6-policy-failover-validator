"""Command-line interface for the SRv6 generation validator."""

from __future__ import annotations

import argparse
import json
import sys
from typing import Optional, Sequence

from .acceptance import run_acceptance
from .engine import run_simulation
from .report import render_campaign, render_demo, render_report
from .scenario import canonical_scenario
from .verifier import legacy_pathologies_detected


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m srv6_generation_validator",
        description=(
            "Deterministic SRv6 generation-coherence validator: partition, SID reuse, "
            "binding replay, loop/blackhole and bounded-memory acceptance."
        ),
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    run_parser = subparsers.add_parser("run", help="Run one canonical simulation")
    run_parser.add_argument("--seed", type=int, default=7)
    run_parser.add_argument(
        "--mode", choices=("safe", "legacy", "both"), default="safe"
    )
    run_parser.add_argument("--json", action="store_true", help="Print JSON report")
    run_parser.add_argument("--output", help="Write JSON report to this path")

    validate_parser = subparsers.add_parser(
        "validate", help="Run safe gates plus the negative baseline"
    )
    validate_parser.add_argument("--seed", type=int, default=7)
    validate_parser.add_argument("--json", action="store_true")
    validate_parser.add_argument("--strict", action="store_true", help="Fail if gates fail")

    acceptance_parser = subparsers.add_parser(
        "acceptance", help="Run the seeded campaign and write artifacts"
    )
    acceptance_parser.add_argument(
        "--seeds", default="7,42,101", help="Comma-separated deterministic seeds"
    )
    acceptance_parser.add_argument("--output-dir", default="artifacts")
    acceptance_parser.add_argument("--no-write-report", action="store_true")
    acceptance_parser.add_argument("--json", action="store_true")
    acceptance_parser.add_argument(
        "--fail-on-failure", action="store_true", help="Exit non-zero when campaign fails"
    )

    subparsers.add_parser("demo", help="Print the canonical safe and legacy demonstration")

    return parser


def _write_json(path: str, payload: object) -> None:
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(payload, handle, ensure_ascii=False, indent=2)
        handle.write("\n")


def _print_json(payload: object) -> None:
    print(json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=False))


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "run":
        scenario = canonical_scenario(seed=args.seed)
        if args.mode == "both":
            safe = run_simulation(scenario, mode="safe")
            legacy = run_simulation(canonical_scenario(seed=args.seed), mode="legacy")
            payload = {
                "safe": safe.to_dict(),
                "legacy": legacy.to_dict(),
                "legacy_evidence": legacy_pathologies_detected(legacy),
            }
            if args.output:
                _write_json(args.output, payload)
            if args.json:
                _print_json(payload)
            else:
                print(render_demo(safe, legacy))
            return 0 if safe.ok else 2

        report = run_simulation(scenario, mode=args.mode)
        if args.output:
            _write_json(args.output, report.to_dict())
        if args.json:
            _print_json(report.to_dict())
        else:
            print(render_report(report))
        if args.mode == "safe":
            return 0 if report.ok else 2
        return 0

    if args.command == "validate":
        safe = run_simulation(canonical_scenario(seed=args.seed), mode="safe")
        legacy = run_simulation(canonical_scenario(seed=args.seed), mode="legacy")
        evidence = legacy_pathologies_detected(legacy)
        if args.json:
            _print_json(
                {
                    "safe": safe.to_dict(),
                    "legacy": legacy.to_dict(),
                    "legacy_evidence": evidence,
                    "valid": bool(safe.ok and evidence["all_detected"]),
                }
            )
        else:
            print(render_demo(safe, legacy))
        valid = bool(safe.ok and evidence["all_detected"])
        return 0 if valid or not args.strict else 2

    if args.command == "acceptance":
        seeds = [int(item.strip()) for item in args.seeds.split(",") if item.strip()]
        campaign = run_acceptance(
            seeds=seeds,
            output_dir=args.output_dir,
            write_report=not args.no_write_report,
        )
        if args.json:
            _print_json(campaign)
        else:
            print(render_campaign(campaign))
            if not args.no_write_report:
                print(
                    "Reports: "
                    f"{args.output_dir}/srv6-generation-acceptance.json, "
                    f"{args.output_dir}/srv6-policy-report.json"
                )
        return 0 if campaign["pass"] else 1

    if args.command == "demo":
        safe = run_simulation(canonical_scenario(seed=7), mode="safe")
        legacy = run_simulation(canonical_scenario(seed=7), mode="legacy")
        print(render_demo(safe, legacy))
        return 0 if safe.ok else 2

    parser.error(f"Unknown command {args.command!r}")
    return 2


if __name__ == "__main__":
    sys.exit(main())
