"""Deterministic discrete-time simulation and report assembly."""

from __future__ import annotations

from collections import Counter
from typing import Dict, List, Tuple

from .controller import LegacyController, SafeController
from .hashing import digest
from .model import (
    CONVERGENCE_LIMIT_MS,
    ConvergenceInfo,
    ResourceReport,
    RunReport,
    Scenario,
    TrafficSummary,
    WindowTraffic,
)
from .verifier import build_checks


def _packets_for_rate(rate_pps: int, dt_ms: int) -> int:
    return int(round(rate_pps * dt_ms / 1000.0))


def run_simulation(scenario: Scenario, mode: str = "safe") -> RunReport:
    if mode not in ("safe", "legacy"):
        raise ValueError("mode must be 'safe' or 'legacy'")

    if mode == "safe":
        controller = SafeController(scenario)
    else:
        controller = LegacyController(scenario)

    events = sorted(scenario.events, key=lambda event: event.at_ms)
    event_index = 0
    windows: List[WindowTraffic] = []
    latest_routes: Dict[str, Tuple[object, object]] = {}
    signature_sets: Dict[str, set] = {flow.flow_id: set() for flow in scenario.flows}
    counters: Counter[str] = Counter()
    outcome_totals: Counter[str] = Counter()

    for at_ms in range(0, scenario.duration_ms, scenario.dt_ms):
        while event_index < len(events) and events[event_index].at_ms <= at_ms:
            controller.apply_event(events[event_index])
            event_index += 1

        for flow in scenario.flows:
            if flow.start_ms > at_ms:
                continue
            if flow.end_ms is not None and at_ms >= flow.end_ms:
                continue

            offered = _packets_for_rate(flow.rate_pps, scenario.dt_ms)
            route = controller.route_for(flow, at_ms)
            evaluation = controller.simulator.evaluate(
                route,
                flow,
                controller.registry,
                controller.dataplane,
                at_ms,
            )
            outcome_key = evaluation.outcome.value
            delivered = offered if evaluation.delivered else 0
            lost = offered - delivered

            windows.append(
                WindowTraffic(
                    at_ms=at_ms,
                    flow_id=flow.flow_id,
                    offered=offered,
                    delivered=delivered,
                    lost=lost,
                    outcomes={outcome_key: offered},
                    route_generation=route.generation_id,
                    path_signature=route.path_signature,
                )
            )
            outcome_totals[outcome_key] += offered
            latest_routes[flow.flow_id] = (route, evaluation)
            signature_sets[flow.flow_id].add(route.path_signature)

            if route.mixed or len(set(route.component_generations.values())) > 1:
                counters["cross_generation_route_windows"] += 1
            if evaluation.meaning_mismatch:
                counters["meaning_mismatch_windows"] += 1
            if not evaluation.delivered:
                counters["failed_windows"] += 1

    while event_index < len(events):
        controller.apply_event(events[event_index])
        event_index += 1

    total_offered = sum(window.offered for window in windows)
    total_delivered = sum(window.delivered for window in windows)
    total_lost = total_offered - total_delivered
    total_loss_ratio = total_lost / total_offered if total_offered else 0.0

    switch_end_ms = min(
        scenario.duration_ms,
        scenario.fault_start_ms + CONVERGENCE_LIMIT_MS,
    )
    switch_windows = [
        window
        for window in windows
        if scenario.fault_start_ms <= window.at_ms < switch_end_ms
    ]
    switch_offered = sum(window.offered for window in switch_windows)
    switch_delivered = sum(window.delivered for window in switch_windows)
    switch_lost = switch_offered - switch_delivered
    switch_loss_ratio = switch_lost / switch_offered if switch_offered else 0.0

    baseline_flow_ids = {flow.flow_id for flow in scenario.flows if flow.start_ms == 0}
    baseline_windows = [
        window
        for window in windows
        if window.at_ms < scenario.fault_start_ms
        and window.flow_id in baseline_flow_ids
    ]
    baseline_delivered = sum(window.delivered for window in baseline_windows)
    baseline_rate_pps = (
        baseline_delivered * 1000.0 / scenario.fault_start_ms
        if scenario.fault_start_ms > 0
        else float(total_offered)
    )

    post_start_ms = (
        controller.converged_at_ms
        if controller.converged_at_ms is not None
        else scenario.partition_healed_ms
    )
    post_windows = [
        window
        for window in windows
        if window.at_ms >= post_start_ms
        and window.flow_id in baseline_flow_ids
    ]
    post_duration_ms = max(1, scenario.duration_ms - post_start_ms)
    post_delivered = sum(window.delivered for window in post_windows)
    post_rate_pps = post_delivered * 1000.0 / post_duration_ms
    throughput_ratio = (
        post_rate_pps / baseline_rate_pps if baseline_rate_pps > 0 else 1.0
    )

    unaffected_id = scenario.expected_unaffected_flow
    unaffected_windows = [window for window in windows if window.flow_id == unaffected_id]
    unaffected_offered = sum(window.offered for window in unaffected_windows)
    unaffected_delivered = sum(window.delivered for window in unaffected_windows)
    unaffected_lost = unaffected_offered - unaffected_delivered
    unaffected_signatures = sorted(
        {window.path_signature for window in unaffected_windows}
    )
    unaffected_baseline = sum(
        window.delivered
        for window in unaffected_windows
        if window.at_ms < scenario.fault_start_ms
    )
    unaffected_post = sum(
        window.delivered
        for window in unaffected_windows
        if window.at_ms >= post_start_ms
    )
    unaffected_baseline_rate = (
        unaffected_baseline * 1000.0 / scenario.fault_start_ms
        if scenario.fault_start_ms > 0
        else 1.0
    )
    unaffected_post_rate = unaffected_post * 1000.0 / max(
        1, scenario.duration_ms - post_start_ms
    )
    unaffected = {
        "flow_id": unaffected_id,
        "offered": unaffected_offered,
        "delivered": unaffected_delivered,
        "lost": unaffected_lost,
        "loss_ratio": unaffected_lost / unaffected_offered if unaffected_offered else 0.0,
        "path_signatures": unaffected_signatures,
        "stable": len(unaffected_signatures) == 1,
        "baseline_rate_pps": unaffected_baseline_rate,
        "post_rate_pps": unaffected_post_rate,
        "throughput_ratio": (
            unaffected_post_rate / unaffected_baseline_rate
            if unaffected_baseline_rate > 0
            else 1.0
        ),
    }

    traffic = TrafficSummary(
        offered=total_offered,
        delivered=total_delivered,
        lost=total_lost,
        loss_ratio=total_loss_ratio,
        switch_offered=switch_offered,
        switch_delivered=switch_delivered,
        switch_lost=switch_lost,
        switch_loss_ratio=switch_loss_ratio,
        baseline_rate_pps=baseline_rate_pps,
        post_convergence_rate_pps=post_rate_pps,
        throughput_ratio=throughput_ratio,
        by_outcome=dict(outcome_totals),
        unaffected=unaffected,
    )

    scope_final_generations: Dict[str, set] = {}
    for flow in scenario.flows:
        latest = latest_routes.get(flow.flow_id)
        if latest is None:
            continue
        route = latest[0]
        scope_final_generations.setdefault(flow.scope, set()).add(route.generation_id)
    final_generations = {
        scope: (
            next(iter(generations))
            if len(generations) == 1
            else "mixed:" + ",".join(sorted(generations))
        )
        for scope, generations in scope_final_generations.items()
    }
    latency = (
        None
        if controller.converged_at_ms is None
        else controller.converged_at_ms - scenario.fault_start_ms
    )
    convergence = ConvergenceInfo(
        disruption_at_ms=scenario.fault_start_ms,
        partition_healed_at_ms=scenario.partition_healed_ms,
        converged_at_ms=controller.converged_at_ms,
        convergence_latency_ms=latency,
        limit_ms=CONVERGENCE_LIMIT_MS,
        unique_scopes=sorted(scope_final_generations.keys()),
        final_generations=final_generations,
    )

    resource_categories = controller.resources.snapshot()
    resource_violations = sum(
        1
        for usage in resource_categories.values()
        if usage["peak_items"] > usage["max_items"]
        or usage["peak_bytes"] > usage["max_bytes"]
        or usage["rejected"] > 0
    )
    resources = ResourceReport(
        categories=resource_categories,
        cap_violations=resource_violations,
    )

    checks = build_checks(
        scenario,
        controller,
        traffic,
        windows,
        latest_routes,
        signature_sets,
        dict(counters),
    )

    final_routes = []
    for flow in scenario.flows:
        latest = latest_routes.get(flow.flow_id)
        if latest is None:
            continue
        route, evaluation = latest
        final_routes.append(
            {
                "flow_id": flow.flow_id,
                "scope": flow.scope,
                "route": route.to_dict(),
                "evaluation": evaluation.to_dict(),
            }
        )

    report = RunReport(
        tool="srv6-policy-failover-validator",
        scenario=scenario.name,
        mode=mode,
        seed=scenario.seed,
        ok=all(check.pass_ for check in checks),
        traffic=traffic,
        convergence=convergence,
        resources=resources,
        checks=checks,
        findings=controller.findings,
        windows=windows,
        controller_stats=dict(controller.stats),
        final_state={
            "routes": final_routes,
            "active_bundles": {
                scope: bundle.generation_id
                for scope, bundle in controller.active.items()
            },
            "registry_current": {
                sid: incarnation.meaning_id
                for sid, entries in controller.registry._history.items()  # noqa: SLF001
                for incarnation in entries
                if incarnation.status.value == "active"
            },
            "duplicate_sid_bindings": {
                sid: len(bindings)
                for sid, bindings in controller.dataplane.duplicate_bindings.items()
            },
            "partitioned_at_end": controller.partitioned,
        },
    )
    report.report_digest = digest(report.to_dict())
    return report


def run_canonical(mode: str = "safe", seed: int = 7) -> RunReport:
    from .scenario import canonical_scenario

    return run_simulation(canonical_scenario(seed=seed), mode=mode)
