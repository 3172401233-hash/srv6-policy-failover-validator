"""Campaign runner and machine-readable acceptance report."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from .engine import run_simulation
from .model import RunReport
from .scenario import canonical_scenario
from .verifier import legacy_pathologies_detected


def _seed_list(seeds: Optional[Sequence[int]]) -> List[int]:
    if seeds is None:
        return [7, 42, 101]
    result = [int(seed) for seed in seeds]
    if not result:
        raise ValueError("at least one seed is required")
    return result


def run_campaign(seeds: Optional[Sequence[int]] = None) -> Dict[str, Any]:
    seed_values = _seed_list(seeds)
    safe_reports: List[RunReport] = []
    legacy_reports: Dict[int, RunReport] = {}
    legacy_evidence: Dict[int, Dict[str, Any]] = {}
    replay_digests: Dict[int, Dict[str, str]] = {}
    deterministic = True
    all_safe_pass = True
    all_legacy_detected = True

    for seed in seed_values:
        scenario = canonical_scenario(seed=seed)
        safe_report = run_simulation(scenario, mode="safe")
        replay_report = run_simulation(canonical_scenario(seed=seed), mode="safe")
        deterministic = deterministic and safe_report.report_digest == replay_report.report_digest
        replay_digests[str(seed)] = {
            "first": safe_report.report_digest,
            "replay": replay_report.report_digest,
            "stable": safe_report.report_digest == replay_report.report_digest,
        }
        all_safe_pass = all_safe_pass and safe_report.ok
        safe_reports.append(safe_report)

        legacy_report = run_simulation(canonical_scenario(seed=seed), mode="legacy")
        legacy_reports[seed] = legacy_report
        evidence = legacy_pathologies_detected(legacy_report)
        legacy_evidence[str(seed)] = evidence
        all_legacy_detected = all_legacy_detected and bool(evidence["all_detected"])

    canonical_seed = seed_values[0]
    canonical_safe = safe_reports[0]
    canonical_legacy = legacy_reports[canonical_seed]
    overall = bool(all_safe_pass and all_legacy_detected and deterministic)

    return {
        "tool": "srv6-policy-failover-validator",
        "scenario": canonical_safe.scenario,
        "generatedAt": datetime.now(timezone.utc).isoformat(),
        "seeds": seed_values,
        "pass": overall,
        "gates": {
            "allSafeSeedsPass": all_safe_pass,
            "legacyPathologiesDetected": all_legacy_detected,
            "deterministicReplay": deterministic,
            "overall": overall,
        },
        "slo": {
            "lossRatioStrictLimit": 0.0005,
            "convergenceLimitMs": 5000,
            "throughputRatioLimit": 0.75,
            "unaffectedPrefixStable": True,
        },
        "resourceLimits": canonical_safe.resources.categories
        and {
            name: {
                "max_items": usage["max_items"],
                "max_bytes": usage["max_bytes"],
            }
            for name, usage in canonical_safe.resources.categories.items()
        },
        "replayDigests": replay_digests,
        "safeReports": [report.to_dict() for report in safe_reports],
        "legacyBaseline": {
            "seed": canonical_seed,
            "report": canonical_legacy.to_dict(),
            "evidence": legacy_evidence[str(canonical_seed)],
        },
        "legacyEvidenceBySeed": legacy_evidence,
    }


def write_campaign_report(
    campaign: Dict[str, Any],
    output_dir: "str | Path" = "artifacts",
) -> Tuple[Path, Path]:
    directory = Path(output_dir)
    directory.mkdir(parents=True, exist_ok=True)
    acceptance_path = directory / "srv6-generation-acceptance.json"
    summary_path = directory / "srv6-policy-report.json"

    acceptance_path.write_text(
        json.dumps(campaign, ensure_ascii=False, indent=2, sort_keys=False) + "\n",
        encoding="utf-8",
    )

    safe = campaign["safeReports"][0]
    legacy = campaign["legacyBaseline"]
    summary = {
        "tool": campaign["tool"],
        "scenario": campaign["scenario"],
        "generatedAt": campaign["generatedAt"],
        "seed": campaign["seeds"][0],
        "pass": campaign["pass"],
        "gates": campaign["gates"],
        "slo": campaign["slo"],
        "limits": {
            "convergenceMs": campaign["slo"]["convergenceLimitMs"],
            "lossRatio": campaign["slo"]["lossRatioStrictLimit"],
            "throughputRatio": campaign["slo"]["throughputRatioLimit"],
            "resourceCaps": campaign["resourceLimits"],
        },
        "safe": {
            "ok": safe["ok"],
            "traffic": safe["traffic"],
            "convergence": safe["convergence"],
            "resources": safe["resources"],
            "checks": safe["checks"],
            "controllerStats": safe["controller_stats"],
            "findings": safe["findings"],
        },
        "legacyBaseline": {
            "ok": legacy["report"]["ok"],
            "evidence": legacy["evidence"],
            "traffic": legacy["report"]["traffic"],
            "convergence": legacy["report"]["convergence"],
            "checks": legacy["report"]["checks"],
            "findings": legacy["report"]["findings"],
        },
    }
    summary_path.write_text(
        json.dumps(summary, ensure_ascii=False, indent=2, sort_keys=False) + "\n",
        encoding="utf-8",
    )
    return acceptance_path, summary_path


def run_acceptance(
    seeds: Optional[Sequence[int]] = None,
    output_dir: str | Path = "artifacts",
    write_report: bool = True,
) -> Dict[str, Any]:
    campaign = run_campaign(seeds)
    if write_report:
        write_campaign_report(campaign, output_dir)
    return campaign

