"""Human-readable Chinese reports for deterministic runs."""

from __future__ import annotations

from typing import Any, Dict

from .model import RunReport
from .verifier import legacy_pathologies_detected


def _fmt_percent(value: float, digits: int = 4) -> str:
    return f"{value * 100:.{digits}f}%"


def render_report(report: RunReport) -> str:
    traffic = report.traffic
    convergence = report.convergence
    lines = [
        "=" * 78,
        f"SRv6 代次一致性验证 | mode={report.mode} | seed={report.seed} | "
        f"gate={'PASS' if report.ok else 'FAIL'}",
        f"场景: {report.scenario}",
        "-" * 78,
        "流量核算（确定性整数包计数）",
        f"  全周期 offered={traffic.offered} delivered={traffic.delivered} "
        f"lost={traffic.lost} loss={_fmt_percent(traffic.loss_ratio, 6)}",
        f"  5 秒切换窗口 offered={traffic.switch_offered} "
        f"lost={traffic.switch_lost} loss={_fmt_percent(traffic.switch_loss_ratio)} "
        "(门禁 < 0.0500%)",
        f"  基线速率={traffic.baseline_rate_pps:.0f} pps；收敛后正常流速率="
        f"{traffic.post_convergence_rate_pps:.0f} pps；吞吐比="
        f"{_fmt_percent(traffic.throughput_ratio, 2)}（门禁 >= 75.00%）",
        f"  结局计数: {traffic.by_outcome}",
        "收敛",
        f"  首次扰动={convergence.disruption_at_ms}ms；分区恢复="
        f"{convergence.partition_healed_at_ms}ms；最终收敛="
        f"{convergence.converged_at_ms}ms；延迟="
        f"{convergence.convergence_latency_ms}ms（门禁 <= 5000ms）",
        f"  最终唯一代次: {convergence.final_generations}",
        "未受影响前缀",
        f"  {traffic.unaffected.get('flow_id')}: stable={traffic.unaffected.get('stable')} "
        f"loss={_fmt_percent(traffic.unaffected.get('loss_ratio', 0.0), 6)} "
        f"throughput={_fmt_percent(traffic.unaffected.get('throughput_ratio', 1.0), 2)}",
        "资源上限峰值",
    ]
    for name, usage in report.resources.categories.items():
        lines.append(
            f"  {name}: items {usage['peak_items']}/{usage['max_items']} "
            f"bytes {usage['peak_bytes']}/{usage['max_bytes']} "
            f"rejected={usage['rejected']} evicted={usage['evicted']}"
        )
    lines.append("门禁检查")
    for check in report.checks:
        mark = "PASS" if check.pass_ else "FAIL"
        lines.append(f"  [{mark}] {check.id} {check.name}")
    if report.findings:
        lines.append("关键发现（最多 12 条）")
        for finding in report.findings[:12]:
            lines.append(
                f"  - {finding.at_ms}ms {finding.severity.value} "
                f"{finding.code.value} scope={finding.scope}: {finding.message}"
            )
    lines.append("=" * 78)
    return "\n".join(lines)


def render_campaign(campaign: Dict[str, Any]) -> str:
    lines = [
        "=" * 78,
        "SRv6 policy failover acceptance campaign",
        f"seeds={campaign['seeds']} overall={'PASS' if campaign['pass'] else 'FAIL'}",
        f"gates={campaign['gates']}",
    ]
    for digest in campaign.get("replayDigests", {}).values():
        lines.append(
            f"  deterministic replay stable={digest['stable']} "
            f"digest={digest['first'][:16]}"
        )
    safe = campaign["safeReports"][0]
    lines.append(
        f"safe canonical: ok={safe['ok']} switch_loss="
        f"{safe['traffic']['switch_loss_ratio']:.8f} "
        f"convergence={safe['convergence']['convergence_latency_ms']}ms "
        f"throughput={safe['traffic']['throughput_ratio']:.4f}"
    )
    evidence = campaign["legacyBaseline"]["evidence"]
    lines.append(f"legacy pathology evidence: {evidence}")
    lines.append("=" * 78)
    return "\n".join(lines)


def render_demo(safe_report: RunReport, legacy_report: RunReport) -> str:
    evidence = legacy_pathologies_detected(legacy_report)
    parts = [render_report(safe_report), "", render_report(legacy_report)]
    parts.append("朴素故障平面检出证据：")
    parts.append(
        "  " + "\n  ".join(
            f"{key}={value}" for key, value in evidence.items() if key != "finding_codes"
        )
    )
    return "\n".join(parts)
