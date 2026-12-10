"""Deterministic SRv6 forwarding and defect evaluation."""

from __future__ import annotations

import ipaddress
from collections import defaultdict, deque
from typing import Dict, List, Optional, Set, Tuple

from .model import (
    BindingStatus,
    FlowSpec,
    Hop,
    LocatorBinding,
    OutcomeCode,
    RouteEvaluation,
    RouteSpec,
    RouteEntry,
    Scenario,
    SidIncarnation,
    SidFunction,
)


class SidRegistry:
    """Numeric SID allocations with immutable meaning incarnations."""

    def __init__(self, incarnations: List[SidIncarnation]):
        self._history: Dict[str, List[SidIncarnation]] = defaultdict(list)
        for incarnation in incarnations:
            self._history[incarnation.sid_value].append(incarnation)

    def history(self, sid_value: str) -> List[SidIncarnation]:
        return list(self._history.get(sid_value, []))

    def find_meaning(self, meaning_id: str) -> Optional[SidIncarnation]:
        for entries in self._history.values():
            for incarnation in entries:
                if incarnation.meaning_id == meaning_id:
                    return incarnation
        return None

    def current(self, sid_value: str) -> Optional[SidIncarnation]:
        entries = self._history.get(sid_value, [])
        for incarnation in reversed(entries):
            if incarnation.status == BindingStatus.ACTIVE:
                return incarnation
        return None

    def revoke(self, sid_value: str, meaning_id: str, at_ms: int) -> SidIncarnation:
        incarnation = self.find_meaning(meaning_id)
        if incarnation is None:
            raise KeyError(f"Unknown SID meaning {meaning_id}")
        if incarnation.sid_value != sid_value:
            raise ValueError("SID value and meaning do not match")
        incarnation.status = BindingStatus.TOMBSTONE
        incarnation.revoked_at_ms = at_ms
        return incarnation

    def allocate_reuse(
        self,
        sid_value: str,
        meaning_id: str,
        tenant_id: str,
        owner_node: str,
        prefix: str,
        at_ms: int,
        business_id: str = "",
    ) -> SidIncarnation:
        previous = self.current(sid_value)
        incarnation_number = 1
        if self._history.get(sid_value):
            incarnation_number = max(item.incarnation for item in self._history[sid_value]) + 1
        new_incarnation = SidIncarnation(
            sid_value=sid_value,
            meaning_id=meaning_id,
            tenant_id=tenant_id,
            owner_node=owner_node,
            prefix=prefix,
            function=previous.function if previous is not None else None,  # type: ignore[arg-type]
            incarnation=incarnation_number,
            allocated_at_ms=at_ms,
            status=BindingStatus.ACTIVE,
            business_id=business_id,
        )
        self._history[sid_value].append(new_incarnation)
        return new_incarnation


class Topology:
    def __init__(self, scenario: Scenario):
        self.nodes = dict(scenario.nodes)
        self.adjacency: Dict[str, Set[str]] = defaultdict(set)
        for left, right in scenario.links:
            self.adjacency[left].add(right)
            self.adjacency[right].add(left)

    def shortest_path(self, source: str, destination: str) -> Optional[List[str]]:
        if source not in self.nodes or destination not in self.nodes:
            return None
        if source == destination:
            return [source]
        queue = deque([source])
        parent: Dict[str, Optional[str]] = {source: None}
        while queue:
            current = queue.popleft()
            if current == destination:
                break
            for neighbor in sorted(self.adjacency.get(current, set())):
                if neighbor not in parent:
                    parent[neighbor] = current
                    queue.append(neighbor)
        if destination not in parent:
            return None
        path = [destination]
        while parent[path[-1]] is not None:
            path.append(parent[path[-1]])  # type: ignore[index]
        path.reverse()
        return path


class DataPlane:
    """Mutable forwarding state used by both safe and legacy planes."""

    def __init__(self, topology: Topology):
        self.topology = topology
        self.sid_bindings: Dict[str, LocatorBinding] = {}
        self.route_tables: Dict[str, Dict[str, RouteEntry]] = defaultdict(dict)
        self.replayed_bindings: List[LocatorBinding] = []
        self.duplicate_bindings: Dict[str, List[LocatorBinding]] = defaultdict(list)

    def install_binding(self, binding: LocatorBinding) -> None:
        old = self.sid_bindings.get(binding.sid_value)
        if old is not None and old.meaning_id != binding.meaning_id:
            self.duplicate_bindings[binding.sid_value].append(old)
            self.duplicate_bindings[binding.sid_value].append(binding)
        self.sid_bindings[binding.sid_value] = binding

    def remove_sid(self, sid_value: str) -> None:
        self.sid_bindings.pop(sid_value, None)

    def install_route(self, node: str, route: RouteEntry) -> None:
        self.route_tables[node][route.prefix] = route

    def longest_route(self, node: str, prefix: str) -> Optional[RouteEntry]:
        table = self.route_tables.get(node, {})
        try:
            target = ipaddress.ip_network(prefix, strict=False)
        except ValueError:
            return table.get(prefix)
        best: Optional[Tuple[int, RouteEntry]] = None
        for route_prefix, entry in table.items():
            try:
                network = ipaddress.ip_network(route_prefix, strict=False)
            except ValueError:
                if route_prefix == prefix:
                    return entry
                continue
            if target.version == network.version and target.subnet_of(network):
                candidate = (network.prefixlen, entry)
                if best is None or candidate[0] > best[0]:
                    best = candidate
        return best[1] if best is not None else None


def same_prefix(left: str, right: str) -> bool:
    try:
        return ipaddress.ip_network(left, strict=False) == ipaddress.ip_network(
            right, strict=False
        )
    except ValueError:
        return left == right


class ForwardingSimulator:
    def evaluate(
        self,
        route: RouteSpec,
        flow: FlowSpec,
        registry: SidRegistry,
        dataplane: DataPlane,
        now_ms: int,
    ) -> RouteEvaluation:
        hops: List[Hop] = []
        current_node = route.headend_node
        seen_sid_states: Set[Tuple[str, str, str]] = set()
        meaning_mismatch = False

        if current_node not in dataplane.topology.nodes:
            return RouteEvaluation(
                route_id=route.route_id,
                flow_id=flow.flow_id,
                scope=route.scope,
                outcome=OutcomeCode.UNREACHABLE,
                delivered=False,
                reason=f"Unknown headend node {current_node}",
                path_signature=route.path_signature,
                hops=hops,
            )

        for index, ref in enumerate(route.segments):
            binding = dataplane.sid_bindings.get(ref.value)
            if binding is None:
                hops.append(
                    Hop(
                        node=current_node,
                        action="lookup-failed",
                        sid_value=ref.value,
                        meaning_id=ref.meaning_id,
                        detail="No active SID/locator binding",
                    )
                )
                return RouteEvaluation(
                    route_id=route.route_id,
                    flow_id=flow.flow_id,
                    scope=route.scope,
                    outcome=OutcomeCode.BLACKHOLE,
                    delivered=False,
                    reason=f"SID {ref.value} has no installed binding",
                    path_signature=route.path_signature,
                    hops=hops,
                    evidence={"sid": ref.value, "meaning_id": ref.meaning_id, "at_ms": now_ms},
                )

            historical = registry.find_meaning(ref.meaning_id)
            if historical is not None and historical.status == BindingStatus.TOMBSTONE:
                meaning_mismatch = True
            if binding.meaning_id != ref.meaning_id:
                meaning_mismatch = True

            target_node = binding.node_id
            path = dataplane.topology.shortest_path(current_node, target_node)
            if path is None:
                return RouteEvaluation(
                    route_id=route.route_id,
                    flow_id=flow.flow_id,
                    scope=route.scope,
                    outcome=OutcomeCode.UNREACHABLE,
                    delivered=False,
                    reason=f"No underlay path to SID node {target_node}",
                    path_signature=route.path_signature,
                    hops=hops,
                )

            for node in path[1:]:
                hops.append(Hop(node=node, action="underlay-forward"))

            state = (target_node, ref.value, ref.meaning_id)
            if state in seen_sid_states:
                hops.append(
                    Hop(target_node, "loop-detected", ref.value, ref.meaning_id)
                )
                return RouteEvaluation(
                    route_id=route.route_id,
                    flow_id=flow.flow_id,
                    scope=route.scope,
                    outcome=OutcomeCode.LOOP,
                    delivered=False,
                    reason="Repeated SID processing state forms a forwarding loop",
                    path_signature=route.path_signature,
                    hops=hops,
                    meaning_mismatch=meaning_mismatch,
                )
            seen_sid_states.add(state)
            hops.append(
                Hop(
                    node=target_node,
                    action=f"process-{binding.function.value}",
                    sid_value=ref.value,
                    meaning_id=ref.meaning_id,
                    detail=f"binding={binding.binding_id} generation={binding.generation_id}",
                )
            )
            current_node = target_node
            is_last_segment = index == len(route.segments) - 1

            if binding.function in (
                SidFunction.END_DT4,
                SidFunction.END_DT6,
                SidFunction.END_DX4,
            ):
                if not is_last_segment:
                    outcome, reason, inner_hops = self._evaluate_misplaced_decaps(
                        flow, binding, dataplane
                    )
                    hops.extend(inner_hops)
                    return RouteEvaluation(
                        route_id=route.route_id,
                        flow_id=flow.flow_id,
                        scope=route.scope,
                        outcome=outcome,
                        delivered=False,
                        reason=reason,
                        path_signature=route.path_signature,
                        hops=hops,
                        meaning_mismatch=True,
                        evidence={
                            "mixed_generation": route.mixed,
                            "component_generations": route.component_generations,
                            "at_ms": now_ms,
                        },
                    )

                if binding.tenant_id != flow.tenant_id or not same_prefix(
                    binding.prefix, flow.prefix
                ):
                    hops.append(
                        Hop(
                            node=binding.destination_node or target_node,
                            action="wrong-tenant-decap",
                            sid_value=ref.value,
                            meaning_id=binding.meaning_id,
                        )
                    )
                    return RouteEvaluation(
                        route_id=route.route_id,
                        flow_id=flow.flow_id,
                        scope=route.scope,
                        outcome=OutcomeCode.CROSS_TENANT,
                        delivered=False,
                        reason=(
                            f"Old policy selected reused SID {ref.value}: current meaning "
                            f"{binding.meaning_id} belongs to {binding.tenant_id}/"
                            f"{binding.prefix}, expected {flow.tenant_id}/{flow.prefix}"
                        ),
                        path_signature=route.path_signature,
                        hops=hops,
                        meaning_mismatch=True,
                        evidence={
                            "expected_meaning": ref.meaning_id,
                            "active_meaning": binding.meaning_id,
                            "active_tenant": binding.tenant_id,
                            "active_prefix": binding.prefix,
                            "at_ms": now_ms,
                        },
                    )

                destination = binding.destination_node or flow.destination_node
                hops.append(Hop(node=destination, action="decapsulate-deliver"))
                return RouteEvaluation(
                    route_id=route.route_id,
                    flow_id=flow.flow_id,
                    scope=route.scope,
                    outcome=OutcomeCode.DELIVERED,
                    delivered=True,
                    reason="Complete same-generation SRv6 path delivered",
                    path_signature=route.path_signature,
                    hops=hops,
                    meaning_mismatch=meaning_mismatch,
                    evidence={"binding_id": binding.binding_id, "at_ms": now_ms},
                )

        return RouteEvaluation(
            route_id=route.route_id,
            flow_id=flow.flow_id,
            scope=route.scope,
            outcome=OutcomeCode.BLACKHOLE,
            delivered=False,
            reason="Segment list ended without a decapsulating terminator",
            path_signature=route.path_signature,
            hops=hops,
            meaning_mismatch=meaning_mismatch,
        )

    def _evaluate_misplaced_decaps(
        self,
        flow: FlowSpec,
        binding: LocatorBinding,
        dataplane: DataPlane,
    ) -> Tuple[OutcomeCode, str, List[Hop]]:
        hops: List[Hop] = []
        node = binding.node_id
        used_edges: Set[Tuple[str, str, str]] = set()
        visited_nodes: List[str] = []

        for _ in range(16):
            route_entry = dataplane.longest_route(node, flow.prefix)
            if route_entry is None:
                return (
                    OutcomeCode.BLACKHOLE,
                    "Mixed-generation list reached a DT SID before its final segment; "
                    "no inner route exists for the original prefix",
                    hops,
                )
            edge = (node, route_entry.next_node, flow.prefix)
            hops.append(
                Hop(
                    node=route_entry.next_node,
                    action="inner-route",
                    detail=f"{route_entry.generation_id}:{route_entry.tenant_id}",
                )
            )
            if edge in used_edges or node in visited_nodes:
                return (
                    OutcomeCode.LOOP,
                    "Cross-generation inner route state forms a forwarding loop",
                    hops,
                )
            used_edges.add(edge)
            visited_nodes.append(node)
            node = route_entry.next_node
            if route_entry.action == "deliver":
                hops.append(Hop(node, "inner-deliver"))
                return OutcomeCode.DELIVERED, "Misplaced DT path delivered", hops

        return OutcomeCode.LOOP, "Inner forwarding exceeded hop limit", hops
