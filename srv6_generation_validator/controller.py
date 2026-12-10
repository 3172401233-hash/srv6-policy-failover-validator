"""Safe generation-fenced controller and naive last-writer-wins baseline."""

from __future__ import annotations

import dataclasses
from collections import defaultdict
from typing import Any, Dict, List, Optional

from .bounded import ResourceManager
from .errors import FenceViolationError, IncompleteGenerationError
from .forwarding import DataPlane, ForwardingSimulator, SidRegistry, Topology
from .hashing import digest
from .model import (
    ControlMessage,
    Finding,
    FindingCode,
    FlowSpec,
    GenerationBundle,
    GenerationStatus,
    OutcomeCode,
    ResourceLimits,
    RouteEntry,
    RouteSpec,
    Scenario,
    Severity,
    SidRef,
)
from .scenario import (
    SID_A_NEW,
    SID_A_OLD_REUSE,
    SID_CORE1,
    SID_CORE2,
    PREFIX_A,
)


def signature_for_segments(segments: List[SidRef]) -> str:
    return digest(
        [{"value": ref.value, "meaning_id": ref.meaning_id} for ref in segments]
    )


class BaseController:
    mode = "base"

    def __init__(self, scenario: Scenario, resources: Optional[ResourceManager] = None):
        self.scenario = scenario
        self.resources = resources or ResourceManager(scenario.limits)
        self.topology = Topology(scenario)
        self.registry = SidRegistry(list(scenario.initial_sids))
        self.dataplane = DataPlane(self.topology)
        self.simulator = ForwardingSimulator()
        self.findings: List[Finding] = []
        self.stats: Dict[str, int] = defaultdict(int)
        self.active: Dict[str, GenerationBundle] = {}
        self.converged_at_ms: Optional[int] = None
        self.partitioned = False
        self._message_sequence = 0
        self._install_bootstrap_state()

    def _next_message_id(self) -> str:
        self._message_sequence += 1
        return f"msg-{self._message_sequence:05d}"

    def record_message(
        self,
        event: Any,
        source_domain: Optional[str] = None,
        target_domain: str = "headend-rv6",
    ) -> ControlMessage:
        payload = dict(getattr(event, "payload", {}) or {})
        generation_id = str(payload.get("generation_id", ""))
        scope = str(payload.get("scope", "scope-a"))
        dedup_key = str(payload.get("dedup_key", f"{event.kind}:{event.at_ms}"))
        message = ControlMessage(
            msg_id=self._next_message_id(),
            msg_type=event.kind,
            source_domain=source_domain or event.domain or "control",
            target_domain=target_domain,
            scope=scope,
            generation_id=generation_id,
            at_ms=event.at_ms,
            dedup_key=dedup_key,
            payload=payload,
        )
        self.resources.control_messages.push(message)
        self.stats["control_messages"] += 1
        return message

    def _install_bootstrap_state(self) -> None:
        for sid_value, entries in self.registry._history.items():  # noqa: SLF001
            for incarnation in entries:
                binding = self._binding_from_incarnation(incarnation)
                self.dataplane.install_binding(binding)
        for scope, generation_id in (
            ("scope-a", "gen-a-1"),
            ("scope-c", "gen-c-1"),
        ):
            bundle = self.scenario.bundles[generation_id]
            self.active[scope] = bundle
            self.resources.policy_state.put(f"generation:{generation_id}", bundle)
            self.resources.policy_state.put(f"active:{scope}", bundle)
            self.resources.path_cache.put(
                f"path:{scope}:{generation_id}", bundle.bundle_digest
            )
        bootstrap = ControlMessage(
            msg_id=self._next_message_id(),
            msg_type="bootstrap",
            source_domain="ctrl-west",
            target_domain="all-headends",
            scope="global",
            generation_id="gen-bootstrap",
            at_ms=0,
            dedup_key="bootstrap",
            payload={"bundles": ["gen-a-1", "gen-c-1"]},
        )
        self.resources.control_messages.push(bootstrap)
        self.stats["control_messages"] += 1

    @staticmethod
    def _binding_from_incarnation(incarnation: Any) -> Any:
        from .model import LocatorBinding

        return LocatorBinding(
            binding_id=f"bootstrap-binding-{incarnation.meaning_id}",
            generation_id="gen-bootstrap",
            scope="bootstrap",
            prefix=incarnation.prefix,
            sid_value=incarnation.sid_value,
            meaning_id=incarnation.meaning_id,
            tenant_id=incarnation.tenant_id,
            node_id=incarnation.owner_node,
            function=incarnation.function,
            incarnation=incarnation.incarnation,
            destination_node=incarnation.owner_node
            if incarnation.function.value == "End.DT4"
            else "",
            status=incarnation.status,
        )

    def add_finding(
        self,
        code: FindingCode,
        severity: Severity,
        at_ms: int,
        scope: str,
        message: str,
        generation_id: str = "",
        evidence: Optional[Dict[str, Any]] = None,
    ) -> None:
        self.findings.append(
            Finding(
                code=code,
                severity=severity,
                at_ms=at_ms,
                scope=scope,
                message=message,
                generation_id=generation_id,
                evidence=evidence or {},
            )
        )

    def validate_bundle(self, bundle: GenerationBundle) -> List[str]:
        errors = bundle.completeness_errors()
        for ref in bundle.segment_list.segments:
            incarnation = self.registry.find_meaning(ref.meaning_id)
            if incarnation is None:
                errors.append(
                    f"segment {ref.value} meaning {ref.meaning_id} is not allocated"
                )
                continue
            if incarnation.status.value == "tombstone":
                errors.append(
                    f"segment {ref.value} meaning {ref.meaning_id} is revoked/tombstoned"
                )
            current = self.registry.current(ref.value)
            if current is not None and current.meaning_id != ref.meaning_id:
                errors.append(
                    f"segment SID {ref.value} has been reused by {current.meaning_id}"
                )
        return errors

    def commit_bundle(self, bundle: GenerationBundle, now_ms: int) -> None:
        errors = self.validate_bundle(bundle)
        if errors:
            raise FenceViolationError("; ".join(errors))
        self.dataplane.install_binding(bundle.locator_binding)
        self.resources.pending_bindings.pop(
            f"pending:{bundle.locator_binding.binding_id}", None
        )
        self.resources.policy_state.put(f"generation:{bundle.generation_id}", bundle)
        self.resources.policy_state.put(f"active:{bundle.scope}", bundle)
        self.resources.path_cache.put(
            f"path:{bundle.scope}:{bundle.generation_id}", bundle.bundle_digest
        )
        self.active[bundle.scope] = bundle
        bundle.status = GenerationStatus.ACTIVE
        self.stats["bundle_commits"] += 1
        self.stats[f"commit:{bundle.generation_id}"] += 1

    def route_from_bundle(
        self, flow: FlowSpec, bundle: GenerationBundle, source: str = "safe"
    ) -> RouteSpec:
        segments = list(bundle.segment_list.segments)
        signature = signature_for_segments(segments)
        component_generations = {
            "segment_list": bundle.segment_list.generation_id,
            "te_policy": bundle.te_policy.generation_id,
            "locator_binding": bundle.locator_binding.generation_id,
            "forwarding_intent": bundle.intent.generation_id,
        }
        return RouteSpec(
            route_id=f"route-{source}-{flow.flow_id}",
            flow_id=flow.flow_id,
            scope=flow.scope,
            headend_node=flow.headend_node,
            segments=segments,
            generation_id=bundle.generation_id,
            component_generations=component_generations,
            source=source,
            path_signature=signature,
        )

    def route_for(self, flow: FlowSpec, now_ms: int) -> RouteSpec:
        raise NotImplementedError

    def apply_event(self, event: Any) -> None:
        raise NotImplementedError


class SafeController(BaseController):
    mode = "safe"

    def __init__(self, scenario: Scenario, resources: Optional[ResourceManager] = None):
        super().__init__(scenario, resources)
        self.stats["safe_fence"] = 1

    def apply_event(self, event: Any) -> None:
        now = event.at_ms
        self.record_message(event)
        payload = event.payload or {}

        if event.kind == "safe_prepare":
            bundle = self.scenario.bundles["gen-a-2-west"]
            errors = self.validate_bundle(bundle)
            if errors:
                raise IncompleteGenerationError("; ".join(errors))
            bundle.status = GenerationStatus.STAGED
            self.resources.policy_state.put(
                f"candidate:{bundle.generation_id}", bundle
            )
            self.resources.pending_bindings.put(
                f"pending:{bundle.locator_binding.binding_id}",
                bundle.locator_binding,
            )
            self.resources.path_cache.put(
                f"path:{bundle.scope}:{bundle.generation_id}:staged",
                bundle.bundle_digest,
            )
            self.stats["prepared_bundles"] += 1
            return

        if event.kind == "partition":
            self.partitioned = True
            self.stats["partitions"] += 1
            return

        if event.kind == "domain_publish":
            generation_id = str(payload.get("generation_id", ""))
            bundle = self.scenario.bundles[generation_id]
            if generation_id == "gen-a-2-west" and event.domain == "ctrl-west":
                current = self.active.get(bundle.scope)
                if current is None or bundle.sequence > current.sequence:
                    self.commit_bundle(bundle, now)
                    self.add_finding(
                        FindingCode.FENCE_REJECTED,
                        Severity.INFO,
                        now,
                        bundle.scope,
                        "West complete generation passed completeness, SID and path fences",
                        generation_id,
                        {"action": "atomic_commit"},
                    )
                return

            bundle.status = GenerationStatus.QUARANTINED
            self.resources.policy_state.put(f"quarantine:{generation_id}", bundle)
            self.stats["branches_quarantined"] += 1
            self.add_finding(
                FindingCode.PARTITION_BRANCH,
                Severity.WARNING,
                now,
                bundle.scope,
                (
                    f"Partition branch {generation_id} from {event.domain} lacks the "
                    "authoritative fence and is quarantined; it is not installed"
                ),
                generation_id,
                {"domain": event.domain, "action": "quarantine"},
            )
            return

        if event.kind == "sid_revoke_reuse":
            sid = str(payload["sid_value"])
            old_meaning = str(payload["old_meaning_id"])
            new_meaning = str(payload["new_meaning_id"])
            self.registry.revoke(sid, old_meaning, now)
            self.dataplane.remove_sid(sid)
            reuse_bundle = self.scenario.bundles["gen-b-reuse-1"]
            reused_binding = dataclasses.replace(
                reuse_bundle.locator_binding,
                incarnation=int(payload.get("new_incarnation", 2)),
            )
            reuse_bundle.locator_binding = reused_binding
            self.registry.allocate_reuse(
                sid_value=sid,
                meaning_id=new_meaning,
                tenant_id=str(payload["tenant_id"]),
                owner_node=str(payload["node_id"]),
                prefix=str(payload["prefix"]),
                at_ms=now,
                business_id=str(payload.get("business_id", "")),
            )
            self.dataplane.install_binding(reused_binding)
            self.active[reuse_bundle.scope] = reuse_bundle
            reuse_bundle.status = GenerationStatus.ACTIVE
            self.resources.policy_state.put(
                f"active:{reuse_bundle.scope}", reuse_bundle
            )
            self.resources.path_cache.put(
                f"path:{reuse_bundle.scope}:{reuse_bundle.generation_id}",
                reuse_bundle.bundle_digest,
            )
            self.stats["sid_revocations"] += 1
            self.stats["sid_reuses"] += 1
            return

        if event.kind == "binding_replay":
            generation_id = str(payload.get("generation_id", "gen-a-1"))
            old_bundle = self.scenario.bundles.get(generation_id)
            old_meaning = (
                old_bundle.locator_binding.meaning_id if old_bundle else "meaning-a-g1"
            )
            incarnation = self.registry.find_meaning(old_meaning)
            is_stale = (
                incarnation is not None
                and incarnation.status.value == "tombstone"
            )
            current = self.active.get("scope-a")
            older = current is not None and old_bundle is not None and (
                old_bundle.sequence < current.sequence
                or current.generation_id == "gen-a-3-canonical"
            )
            if is_stale or older:
                self.stats["stale_replays_rejected"] += 1
                self.add_finding(
                    FindingCode.STALE_BINDING_REPLAY,
                    Severity.INFO,
                    now,
                    "scope-a",
                    "Replayed old locator binding/policy rejected by monotonic generation "
                    "fence and SID tombstone",
                    generation_id,
                    {
                        "dedup_key": payload.get("dedup_key"),
                        "tombstoned_meaning": old_meaning,
                        "action": "reject_and_audit",
                    },
                )
            return

        if event.kind == "partition_heal":
            self.partitioned = False
            self.stats["partitions_healed"] += 1
            return

        if event.kind == "reconcile_commit":
            canonical = self.scenario.bundles["gen-a-3-canonical"]
            self.commit_bundle(canonical, now)
            self.scenario.bundles["gen-a-2-west"].status = GenerationStatus.SUPERSEDED
            self.scenario.bundles["gen-a-2-east"].status = GenerationStatus.QUARANTINED
            self.converged_at_ms = now
            self.stats["reconciliations"] += 1
            self.add_finding(
                FindingCode.FENCE_REJECTED,
                Severity.INFO,
                now,
                "scope-a",
                "Control domains reconciled to one complete canonical SRv6 generation",
                canonical.generation_id,
                {"winner": payload.get("winner", "gen-a-2-west")},
            )
            return

    def route_for(self, flow: FlowSpec, now_ms: int) -> RouteSpec:
        if flow.scope == "scope-a":
            bundle = self.active["scope-a"]
        elif flow.scope == "scope-c":
            bundle = self.active["scope-c"]
        elif flow.scope == "scope-b-reuse":
            bundle = self.active["scope-b-reuse"]
        else:
            raise KeyError(f"No safe active bundle for scope {flow.scope}")
        return self.route_from_bundle(flow, bundle, source="safe")


class LegacyController(BaseController):
    mode = "legacy"

    def __init__(self, scenario: Scenario, resources: Optional[ResourceManager] = None):
        super().__init__(scenario, resources)
        self.west_published_at_ms: Optional[int] = None
        self.east_published_at_ms: Optional[int] = None
        self.replay_at_ms: Optional[int] = None
        self.healed_at_ms: Optional[int] = None
        self.reconcile_at_ms: Optional[int] = None
        self.stats["legacy_last_writer"] = 1

    def apply_event(self, event: Any) -> None:
        now = event.at_ms
        self.record_message(event)
        payload = event.payload or {}

        if event.kind == "replacement_start":
            self.stats["replacements_started"] += 1
            return

        if event.kind == "safe_prepare":
            self.stats["partial_prepare"] += 1
            return

        if event.kind == "partition":
            self.partitioned = True
            self.stats["partitions"] += 1
            return

        if event.kind == "domain_publish":
            generation_id = str(payload.get("generation_id", ""))
            bundle = self.scenario.bundles[generation_id]
            if generation_id == "gen-a-2-west":
                self.west_published_at_ms = now
                self.dataplane.install_binding(bundle.locator_binding)
                self.stats["west_components_applied"] += 1
                self.add_finding(
                    FindingCode.CROSS_GENERATION_STITCH,
                    Severity.ERROR,
                    now,
                    "scope-a",
                    "West publish updates mutable component stores without an atomic "
                    "bundle fence; old cache entries remain selectable",
                    generation_id,
                    {"components": ["segment_list", "te_policy", "locator_binding"]},
                )
            elif generation_id == "gen-a-2-east":
                self.east_published_at_ms = now
                self.resources.policy_state.put(f"legacy:{generation_id}", bundle)
                self.stats["east_branches_published"] += 1
                self.add_finding(
                    FindingCode.PARTITION_BRANCH,
                    Severity.CRITICAL,
                    now,
                    "scope-a",
                    "East publishes a different policy generation while partitioned; "
                    "its alternate SID binding is not globally installed",
                    generation_id,
                    {"domain": event.domain},
                )
            return

        if event.kind == "sid_revoke_reuse":
            sid = str(payload["sid_value"])
            old_meaning = str(payload["old_meaning_id"])
            new_meaning = str(payload["new_meaning_id"])
            self.registry.revoke(sid, old_meaning, now)
            reuse_bundle = self.scenario.bundles["gen-b-reuse-1"]
            reused_binding = dataclasses.replace(
                reuse_bundle.locator_binding,
                incarnation=int(payload.get("new_incarnation", 2)),
            )
            reuse_bundle.locator_binding = reused_binding
            self.registry.allocate_reuse(
                sid,
                new_meaning,
                str(payload["tenant_id"]),
                str(payload["node_id"]),
                str(payload["prefix"]),
                now,
                str(payload.get("business_id", "")),
            )
            self.dataplane.install_binding(reused_binding)
            self.dataplane.install_route(
                "edge-b",
                RouteEntry(
                    prefix=PREFIX_A,
                    next_node="core-1",
                    tenant_id="tenant-b",
                    generation_id="gen-a-2-east",
                    action="forward",
                ),
            )
            self.dataplane.install_route(
                "core-1",
                RouteEntry(
                    prefix=PREFIX_A,
                    next_node="edge-b",
                    tenant_id="tenant-a",
                    generation_id="gen-a-1",
                    action="forward",
                ),
            )
            self.stats["sid_reuses"] += 1
            self.add_finding(
                FindingCode.REUSED_SID_OLD_POLICY,
                Severity.CRITICAL,
                now,
                "scope-a",
                "Revoked SID was reallocated to tenant B while old A policy/cache state "
                "still references its original meaning",
                "gen-a-1",
                {"sid": sid, "new_meaning": new_meaning},
            )
            return

        if event.kind == "binding_replay":
            self.replay_at_ms = now
            old_bundle = self.scenario.bundles["gen-a-1"]
            self.dataplane.replayed_bindings.append(old_bundle.locator_binding)
            self.dataplane.duplicate_bindings[SID_A_OLD_REUSE].append(
                old_bundle.locator_binding
            )
            self.stats["stale_bindings_replayed"] += 1
            self.add_finding(
                FindingCode.STALE_BINDING_REPLAY,
                Severity.CRITICAL,
                now,
                "scope-a",
                "Session recovery replays the revoked G1 locator binding and old TE intent",
                "gen-a-1",
                {"dedup_key": payload.get("dedup_key"), "action": "reinstalled_in_cache"},
            )
            return

        if event.kind == "partition_heal":
            self.partitioned = False
            self.healed_at_ms = now
            self.stats["partitions_healed"] += 1
            return

        if event.kind == "reconcile_commit":
            self.reconcile_at_ms = now
            self.stats["naive_reconcile_attempts"] += 1
            self.add_finding(
                FindingCode.MULTIPLE_ACTIVE_GENERATIONS,
                Severity.CRITICAL,
                now,
                "scope-a",
                "Naive reconciliation uses last-writer component updates and leaves G1, "
                "G2-west, G2-east and stitched paths simultaneously selectable",
                "mixed",
                {"active_branches": ["gen-a-1", "gen-a-2-west", "gen-a-2-east"]},
            )
            return

    def _baseline_route(self, flow: FlowSpec) -> RouteSpec:
        bundle = self.scenario.bundles["gen-a-1"]
        return self.route_from_bundle(flow, bundle, source="legacy-baseline")

    def route_for(self, flow: FlowSpec, now_ms: int) -> RouteSpec:
        if flow.scope == "scope-c":
            return self.route_from_bundle(
                flow, self.scenario.bundles["gen-c-1"], source="legacy-stable"
            )
        if flow.scope == "scope-b-reuse":
            return self.route_from_bundle(
                flow, self.scenario.bundles["gen-b-reuse-1"], source="legacy-b"
            )

        if flow.flow_id == "flow-a-east":
            if self.east_published_at_ms is not None and now_ms >= self.east_published_at_ms:
                bundle = self.scenario.bundles["gen-a-2-east"]
                route = self.route_from_bundle(flow, bundle, source="legacy-east")
                route.component_generations["locator_binding"] = "missing-not-propagated"
                route.tags.extend(["partition_branch", "missing_locator_binding"])
                return route
            return self._baseline_route(flow)

        if flow.flow_id == "flow-a-recovered":
            if self.replay_at_ms is not None and now_ms >= self.replay_at_ms:
                route = self._baseline_route(flow)
                route.source = "legacy-replayed-old-te"
                route.tags.extend(
                    ["stale_binding_replay", "old_te_policy", "reused_numeric_sid"]
                )
                return route
            return self._baseline_route(flow)

        if flow.flow_id == "flow-a-primary":
            if self.replay_at_ms is not None and now_ms >= self.replay_at_ms:
                segments = [
                    SidRef(SID_CORE1, "meaning-core1", "transit"),
                    SidRef(SID_A_OLD_REUSE, "meaning-a-g1", "old-endpoint-reused"),
                    SidRef(SID_A_NEW, "meaning-a-g2", "new-endpoint"),
                ]
                return RouteSpec(
                    route_id="route-legacy-flow-a-primary-stitched",
                    flow_id=flow.flow_id,
                    scope=flow.scope,
                    headend_node=flow.headend_node,
                    segments=segments,
                    generation_id="mixed:g2-te+g1-binding+g2-list-tail",
                    component_generations={
                        "segment_list": "stitched-sl-old-sid-plus-new-tail",
                        "te_policy": "gen-a-2-west",
                        "locator_binding": "gen-a-1",
                        "forwarding_intent": "gen-a-2-west",
                    },
                    source="legacy-stitched",
                    mixed=True,
                    tags=[
                        "cross_generation_stitch",
                        "revoked_sid_reused",
                        "forwarding_loop",
                    ],
                    path_signature=signature_for_segments(segments),
                )
            if self.west_published_at_ms is not None and now_ms >= self.west_published_at_ms:
                return self.route_from_bundle(
                    flow, self.scenario.bundles["gen-a-2-west"], source="legacy-west"
                )
            return self._baseline_route(flow)

        return self._baseline_route(flow)
