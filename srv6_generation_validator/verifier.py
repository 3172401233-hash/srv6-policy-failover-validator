"""Independent invariant and SLA gates for an SRv6 simulation run."""

from __future__ import annotations

from collections import Counter
from typing import Any, Dict, List, Tuple

from .model import (
    CONVERGENCE_LIMIT_MS,
    LOSS_RATIO_LIMIT,
    THROUGHPUT_RATIO_LIMIT,
    CheckResult,
    RunReport,
    Scenario,
    TrafficSummary,
    WindowTraffic,
)


def _check(check_id: str, name: str, passed: bool, details: Dict[str, Any]) -> CheckResult:
    return CheckResult(id=check_id, name=name, pass_=bool(passed), details=details)


def build_checks(
    scenario: Scenario,
    controller: Any,
    traffic: TrafficSummary,
    windows: List[WindowTraffic],
    latest_routes: Dict[str, Tuple[Any, Any]],
    signature_sets: Dict[str, set],
    counters: Dict[str, int],
) -> List[CheckResult]:
    checks: List[CheckResult] = []

    final_by_scope: Dict[str, List[Dict[str, Any]]] = {}
    for flow in scenario.flows:
        latest = latest_routes.get(flow.flow_id)
        if latest is None:
            continue
        route, evaluation = latest
        final_by_scope.setdefault(flow.scope, []).append(
            {
                "flow_id": flow.flow_id,
                "route_generation": route.generation_id,
                "component_generations": dict(route.component_generations),
                "mixed": bool(route.mixed),
                "outcome": evaluation.outcome.value,
                "path_signature": route.path_signature,
            }
        )

    scope_generations = {
        scope: sorted({item["route_generation"] for item in items})
        for scope, items in final_by_scope.items()
    }
    multiple = {
        scope: generations
        for scope, generations in scope_generations.items()
        if len(generations) > 1
    }
    checks.append(
        _check(
            "SRV6-01",
            "Each destination/business has exactly one final SRv6 generation",
            not multiple,
            {
                "scope_generations": scope_generations,
                "multiple_active_scopes": multiple,
                "controller_active": {
                    scope: bundle.generation_id
                    for scope, bundle in controller.active.items()
                },
            },
        )
    )

    cross_windows = int(counters.get("cross_generation_route_windows", 0))
    final_mixed = [
        item
        for items in final_by_scope.values()
        for item in items
        if item["mixed"]
        or len(set(item["component_generations"].values())) > 1
        or any(
            value != item["route_generation"]
            for key, value in item["component_generations"].items()
            if key != "locator_binding" or value != "missing-not-propagated"
        )
    ]
    checks.append(
        _check(
            "SRV6-02",
            "Segment list, TE policy, binding and intent are not stitched across generations",
            cross_windows == 0 and not final_mixed,
            {
                "cross_generation_route_windows": cross_windows,
                "final_mixed_routes": final_mixed,
            },
        )
    )

    revoked_windows = int(counters.get("meaning_mismatch_windows", 0))
    stale_replays_rejected = int(controller.stats.get("stale_replays_rejected", 0))
    stale_replays_replayed = int(controller.stats.get("stale_bindings_replayed", 0))
    tombstoned = [
        incarnation.meaning_id
        for entries in controller.registry._history.values()  # noqa: SLF001
        for incarnation in entries
        if incarnation.status.value == "tombstone"
    ]
    checks.append(
        _check(
            "SRV6-03",
            "Revoked SID meanings never re-enter the forwarding plane",
            revoked_windows == 0
            and stale_replays_replayed == 0
            and (stale_replays_rejected >= 1 or controller.mode == "legacy"),
            {
                "meaning_mismatch_route_windows": revoked_windows,
                "stale_replays_rejected": stale_replays_rejected,
                "stale_bindings_replayed": stale_replays_replayed,
                "tombstoned_meanings": sorted(set(tombstoned)),
            },
        )
    )

    reuse_misuse_packets = int(
        traffic.by_outcome.get("cross_tenant_misdelivery", 0)
        + traffic.by_outcome.get("forwarding_loop", 0)
    )
    old_policy_reuse_routes = []
    for flow in scenario.flows:
        latest = latest_routes.get(flow.flow_id)
        if latest is None:
            continue
        route, _ = latest
        for ref in route.segments:
            incarnation = controller.registry.find_meaning(ref.meaning_id)
            current = controller.registry.current(ref.value)
            if (
                incarnation is not None
                and incarnation.status.value == "tombstone"
                and current is not None
                and current.meaning_id != ref.meaning_id
            ):
                old_policy_reuse_routes.append(
                    {
                        "flow_id": flow.flow_id,
                        "route_generation": route.generation_id,
                        "sid": ref.value,
                        "old_meaning": ref.meaning_id,
                        "new_meaning": current.meaning_id,
                        "new_tenant": current.tenant_id,
                    }
                )
    checks.append(
        _check(
            "SRV6-04",
            "A reused SID cannot be selected by an old policy generation",
            not old_policy_reuse_routes and reuse_misuse_packets == 0,
            {
                "old_policy_reuse_routes": old_policy_reuse_routes,
                "reuse_misuse_packets": reuse_misuse_packets,
            },
        )
    )

    loop_packets = int(traffic.by_outcome.get("forwarding_loop", 0))
    loop_final = [
        item for items in final_by_scope.values() for item in items if item["outcome"] == "forwarding_loop"
    ]
    checks.append(
        _check(
            "SRV6-05",
            "All evaluated paths are loop-free",
            loop_packets == 0 and not loop_final,
            {"loop_packets": loop_packets, "final_loop_routes": loop_final},
        )
    )

    blackhole_packets = int(traffic.by_outcome.get("blackhole", 0))
    blackhole_final = [
        item
        for items in final_by_scope.values()
        for item in items
        if item["outcome"] in ("blackhole", "unreachable")
    ]
    checks.append(
        _check(
            "SRV6-06",
            "No active path ends in a blackhole or unreachable SID",
            blackhole_packets == 0 and not blackhole_final,
            {
                "blackhole_packets": blackhole_packets,
                "final_blackhole_routes": blackhole_final,
            },
        )
    )

    cross_tenant_packets = int(traffic.by_outcome.get("cross_tenant_misdelivery", 0))
    cross_tenant_final = [
        item
        for items in final_by_scope.values()
        for item in items
        if item["outcome"] == "cross_tenant_misdelivery"
    ]
    checks.append(
        _check(
            "SRV6-07",
            "Cross-tenant SID/binding/path state remains isolated",
            cross_tenant_packets == 0 and not cross_tenant_final,
            {
                "cross_tenant_packets": cross_tenant_packets,
                "final_cross_tenant_routes": cross_tenant_final,
                "duplicate_sid_bindings": {
                    sid: len(bindings)
                    for sid, bindings in controller.dataplane.duplicate_bindings.items()
                },
            },
        )
    )

    converged_at = controller.converged_at_ms
    latency = None if converged_at is None else converged_at - scenario.fault_start_ms
    unique_final = not multiple and bool(converged_at is not None)
    checks.append(
        _check(
            "SRV6-08",
            f"Control-domain recovery converges within {CONVERGENCE_LIMIT_MS} ms",
            unique_final and latency is not None and latency <= CONVERGENCE_LIMIT_MS,
            {
                "disruption_at_ms": scenario.fault_start_ms,
                "partition_healed_at_ms": scenario.partition_healed_ms,
                "converged_at_ms": converged_at,
                "convergence_latency_ms": latency,
                "limit_ms": CONVERGENCE_LIMIT_MS,
                "partition_branches_quarantined": int(
                    controller.stats.get("branches_quarantined", 0)
                ),
            },
        )
    )

    checks.append(
        _check(
            "SRV6-09",
            f"Switch-window loss ratio is below {LOSS_RATIO_LIMIT:.4%}",
            traffic.switch_loss_ratio < LOSS_RATIO_LIMIT,
            {
                "switch_offered": traffic.switch_offered,
                "switch_lost": traffic.switch_lost,
                "switch_loss_ratio": traffic.switch_loss_ratio,
                "limit_ratio": LOSS_RATIO_LIMIT,
                "strict_comparison": "<",
            },
        )
    )

    checks.append(
        _check(
            "SRV6-10",
            f"Normal-flow throughput remains at least {THROUGHPUT_RATIO_LIMIT:.0%} baseline",
            traffic.throughput_ratio >= THROUGHPUT_RATIO_LIMIT,
            {
                "baseline_rate_pps": traffic.baseline_rate_pps,
                "post_convergence_rate_pps": traffic.post_convergence_rate_pps,
                "throughput_ratio": traffic.throughput_ratio,
                "limit_ratio": THROUGHPUT_RATIO_LIMIT,
            },
        )
    )

    unaffected = traffic.unaffected
    checks.append(
        _check(
            "SRV6-11",
            "Unaffected prefixes keep a stable path and delivery",
            bool(unaffected.get("stable"))
            and float(unaffected.get("loss_ratio", 1.0)) == 0.0
            and float(unaffected.get("throughput_ratio", 0.0)) >= THROUGHPUT_RATIO_LIMIT,
            unaffected,
        )
    )

    resource_categories = controller.resources.snapshot()
    resource_violations = 0
    bound_details: Dict[str, Any] = {}
    for name, usage in resource_categories.items():
        item_ok = usage["peak_items"] <= usage["max_items"]
        byte_ok = usage["peak_bytes"] <= usage["max_bytes"]
        if not item_ok or not byte_ok or usage["rejected"] > 0:
            resource_violations += 1
        bound_details[name] = usage
    checks.append(
        _check(
            "SRV6-12",
            "Control messages, path cache, pending bindings and policy state have real caps",
            resource_violations == 0,
            {"categories": bound_details, "category_violations": resource_violations},
        )
    )

    return checks


def legacy_pathologies_detected(report: RunReport) -> Dict[str, Any]:
    """Summarize the unsafe baseline evidence used by the acceptance campaign."""

    codes = Counter(finding.code.value for finding in report.findings)
    outcome_counts = report.traffic.by_outcome
    expected = {
        "multiple_generations": any(
            check.id == "SRV6-01" and not check.pass_ for check in report.checks
        ),
        "cross_generation_stitch": any(
            check.id == "SRV6-02" and not check.pass_ for check in report.checks
        ),
        "revoked_or_reused_sid": any(
            check.id in ("SRV6-03", "SRV6-04") and not check.pass_
            for check in report.checks
        ),
        "loops_or_blackholes": int(outcome_counts.get("forwarding_loop", 0)) > 0
        or int(outcome_counts.get("blackhole", 0)) > 0,
        "cross_tenant_mix": int(outcome_counts.get("cross_tenant_misdelivery", 0)) > 0
        or codes.get("cross_tenant_path_state_mix", 0) > 0
        or codes.get("reused_sid_selected_by_old_policy", 0) > 0,
        "sla_breach": any(
            check.id in ("SRV6-08", "SRV6-09", "SRV6-10") and not check.pass_
            for check in report.checks
        ),
    }
    expected["all_detected"] = all(expected.values())
    expected["finding_codes"] = dict(codes)
    expected["outcome_counts"] = outcome_counts
    return expected
