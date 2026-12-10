"""Domain models and acceptance limits for SRv6 generation validation."""

from __future__ import annotations

import dataclasses
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Tuple

from .hashing import digest


LOSS_RATIO_LIMIT = 0.0005
CONVERGENCE_LIMIT_MS = 5000
THROUGHPUT_RATIO_LIMIT = 0.75
UNAVAILABLE = -1


class Severity(str, Enum):
    CRITICAL = "critical"
    ERROR = "error"
    WARNING = "warning"
    INFO = "info"


class ComponentKind(str, Enum):
    SEGMENT_LIST = "segment_list"
    TE_POLICY = "te_policy"
    LOCATOR_BINDING = "locator_binding"
    FORWARDING_INTENT = "forwarding_intent"


class GenerationStatus(str, Enum):
    CANDIDATE = "candidate"
    STAGED = "staged"
    ACTIVE = "active"
    SUPERSEDED = "superseded"
    QUARANTINED = "quarantined"
    REJECTED = "rejected"


class BindingStatus(str, Enum):
    ACTIVE = "active"
    PENDING = "pending"
    WITHDRAWN = "withdrawn"
    TOMBSTONE = "tombstone"


class SidFunction(str, Enum):
    END = "End"
    END_X = "End.X"
    END_DT4 = "End.DT4"
    END_DT6 = "End.DT6"
    END_DX4 = "End.DX4"


class OutcomeCode(str, Enum):
    DELIVERED = "delivered"
    LOOP = "forwarding_loop"
    BLACKHOLE = "blackhole"
    CROSS_TENANT = "cross_tenant_misdelivery"
    MIXED_GENERATION = "mixed_generation"
    FENCE_REJECTED = "generation_fence_rejected"
    UNKNOWN_SID = "unknown_sid"
    WITHDRAWN_SID = "withdrawn_sid"
    UNREACHABLE = "unreachable"


class FindingCode(str, Enum):
    INCOMPLETE_BUNDLE = "incomplete_generation_bundle"
    CROSS_GENERATION_STITCH = "cross_generation_stitch"
    MULTIPLE_ACTIVE_GENERATIONS = "multiple_active_generations"
    REVOKED_MEANING_REACTIVATED = "revoked_sid_meaning_reactivated"
    REUSED_SID_OLD_POLICY = "reused_sid_selected_by_old_policy"
    FORWARDING_LOOP = "forwarding_loop"
    BLACKHOLE = "blackhole"
    CROSS_TENANT_MIX = "cross_tenant_path_state_mix"
    STALE_BINDING_REPLAY = "stale_binding_replay"
    PARTITION_BRANCH = "partition_policy_branch"
    CONVERGENCE_TIMEOUT = "convergence_timeout"
    LOSS_SLA_BREACH = "loss_sla_breach"
    THROUGHPUT_BREACH = "throughput_sla_breach"
    UNAFFECTED_PREFIX_CHANGED = "unaffected_prefix_path_changed"
    RESOURCE_CAP_EXCEEDED = "resource_cap_exceeded"
    FENCE_REJECTED = "generation_fence_rejected"


@dataclass(frozen=True)
class ResourceLimits:
    """Hard caps for the four bounded control-plane memory classes."""

    control_message_items: int = 1024
    control_message_bytes: int = 262_144
    path_cache_items: int = 512
    path_cache_bytes: int = 262_144
    pending_binding_items: int = 128
    pending_binding_bytes: int = 65_536
    policy_state_items: int = 256
    policy_state_bytes: int = 262_144

    def validate(self) -> None:
        for name, value in dataclasses.asdict(self).items():
            if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
                raise ValueError(f"{name} must be a positive integer")


class Serializable:
    def to_dict(self) -> Dict[str, Any]:
        result: Dict[str, Any] = {}
        for field in dataclasses.fields(self):  # type: ignore[arg-type]
            value = getattr(self, field.name)
            result[field.name] = _serialize(value)
        return result


def _serialize(value: Any) -> Any:
    if isinstance(value, Enum):
        return value.value
    if isinstance(value, Serializable):
        return value.to_dict()
    if dataclasses.is_dataclass(value):
        return {
            field.name: _serialize(getattr(value, field.name))
            for field in dataclasses.fields(value)
        }
    if isinstance(value, dict):
        return {str(key): _serialize(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_serialize(item) for item in value]
    if isinstance(value, set):
        return [_serialize(item) for item in sorted(value, key=str)]
    return value


@dataclass(frozen=True)
class SidRef(Serializable):
    value: str
    meaning_id: str
    role: str = "transit"


@dataclass(frozen=True)
class SegmentList(Serializable):
    list_id: str
    generation_id: str
    scope: str
    segments: Tuple[SidRef, ...]
    description: str = ""

    def fingerprint(self) -> str:
        return digest(
            {
                "list_id": self.list_id,
                "generation_id": self.generation_id,
                "scope": self.scope,
                "segments": [
                    {"value": ref.value, "meaning_id": ref.meaning_id}
                    for ref in self.segments
                ],
            }
        )


@dataclass(frozen=True)
class TePolicy(Serializable):
    policy_id: str
    generation_id: str
    scope: str
    segment_list_id: str
    tenant_id: str
    priority: int = 100


@dataclass(frozen=True)
class LocatorBinding(Serializable):
    binding_id: str
    generation_id: str
    scope: str
    prefix: str
    sid_value: str
    meaning_id: str
    tenant_id: str
    node_id: str
    function: SidFunction = SidFunction.END_DT4
    incarnation: int = 1
    destination_node: str = ""
    status: BindingStatus = BindingStatus.ACTIVE

    def fingerprint(self) -> str:
        return digest(
            {
                "binding_id": self.binding_id,
                "generation_id": self.generation_id,
                "prefix": self.prefix,
                "sid_value": self.sid_value,
                "meaning_id": self.meaning_id,
                "tenant_id": self.tenant_id,
                "node_id": self.node_id,
                "incarnation": self.incarnation,
            }
        )


@dataclass(frozen=True)
class ForwardingIntent(Serializable):
    intent_id: str
    generation_id: str
    scope: str
    headend_node: str
    policy_id: str
    segment_list_id: str
    binding_id: str
    tenant_id: str
    status: GenerationStatus = GenerationStatus.ACTIVE


@dataclass
class GenerationBundle(Serializable):
    generation_id: str
    scope: str
    tenant_id: str
    domain_id: str
    sequence: int
    created_at_ms: int
    segment_list: SegmentList
    te_policy: TePolicy
    locator_binding: LocatorBinding
    intent: ForwardingIntent
    parent_generation_id: Optional[str] = None
    branch_id: Optional[str] = None
    status: GenerationStatus = GenerationStatus.CANDIDATE
    note: str = ""

    @property
    def bundle_digest(self) -> str:
        return digest(
            {
                "generation_id": self.generation_id,
                "scope": self.scope,
                "tenant_id": self.tenant_id,
                "domain_id": self.domain_id,
                "sequence": self.sequence,
                "parent_generation_id": self.parent_generation_id,
                "branch_id": self.branch_id,
                "segment_list": self.segment_list.fingerprint(),
                "te_policy": self.te_policy.to_dict(),
                "locator_binding": self.locator_binding.fingerprint(),
                "intent": self.intent.to_dict(),
            }
        )

    def completeness_errors(self) -> List[str]:
        errors: List[str] = []
        components = {
            ComponentKind.SEGMENT_LIST.value: self.segment_list.generation_id,
            ComponentKind.TE_POLICY.value: self.te_policy.generation_id,
            ComponentKind.LOCATOR_BINDING.value: self.locator_binding.generation_id,
            ComponentKind.FORWARDING_INTENT.value: self.intent.generation_id,
        }
        for kind, generation_id in components.items():
            if generation_id != self.generation_id:
                errors.append(
                    f"{kind} generation {generation_id!r} != bundle {self.generation_id!r}"
                )
        if self.te_policy.segment_list_id != self.segment_list.list_id:
            errors.append("TE policy does not reference the bundle segment list")
        if self.intent.policy_id != self.te_policy.policy_id:
            errors.append("intent does not reference the bundle TE policy")
        if self.intent.segment_list_id != self.segment_list.list_id:
            errors.append("intent does not reference the bundle segment list")
        if self.intent.binding_id != self.locator_binding.binding_id:
            errors.append("intent does not reference the bundle locator binding")
        if self.segment_list.scope != self.scope or self.te_policy.scope != self.scope:
            errors.append("segment list/policy scope mismatch")
        if self.locator_binding.scope != self.scope or self.intent.scope != self.scope:
            errors.append("binding/intent scope mismatch")
        if not self.segment_list.segments:
            errors.append("segment list is empty")
        if self.locator_binding.status != BindingStatus.ACTIVE:
            errors.append("locator binding is not active")
        return errors


@dataclass
class SidIncarnation(Serializable):
    sid_value: str
    meaning_id: str
    tenant_id: str
    owner_node: str
    prefix: str
    function: SidFunction
    incarnation: int
    allocated_at_ms: int
    revoked_at_ms: Optional[int] = None
    status: BindingStatus = BindingStatus.ACTIVE
    business_id: str = ""


@dataclass
class RouteEntry(Serializable):
    prefix: str
    next_node: str
    tenant_id: str
    generation_id: str
    action: str = "forward"
    destination_node: str = ""


@dataclass(frozen=True)
class ControlMessage(Serializable):
    msg_id: str
    msg_type: str
    source_domain: str
    target_domain: str
    scope: str
    generation_id: str
    at_ms: int
    dedup_key: str
    payload: Dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class FlowSpec(Serializable):
    flow_id: str
    scope: str
    tenant_id: str
    prefix: str
    rate_pps: int
    headend_node: str
    destination_node: str
    start_ms: int = 0
    end_ms: Optional[int] = None
    label: str = ""


@dataclass(frozen=True)
class TimelineEvent(Serializable):
    at_ms: int
    kind: str
    domain: str = ""
    payload: Dict[str, Any] = field(default_factory=dict)


@dataclass
class TopologyNode(Serializable):
    node_id: str
    kind: str
    label: str = ""


@dataclass
class Scenario(Serializable):
    name: str
    seed: int
    dt_ms: int
    duration_ms: int
    fault_start_ms: int
    partition_healed_ms: int
    limits: ResourceLimits
    nodes: Dict[str, TopologyNode]
    links: List[Tuple[str, str]]
    flows: List[FlowSpec]
    events: List[TimelineEvent]
    bundles: Dict[str, GenerationBundle]
    initial_sids: List[SidIncarnation]
    route_tables: Dict[str, List[RouteEntry]] = field(default_factory=dict)
    expected_unaffected_flow: str = "flow-c-stable"
    description: str = ""


@dataclass
class Hop(Serializable):
    node: str
    action: str
    sid_value: str = ""
    meaning_id: str = ""
    detail: str = ""


@dataclass
class RouteSpec(Serializable):
    route_id: str
    flow_id: str
    scope: str
    headend_node: str
    segments: List[SidRef]
    generation_id: str
    component_generations: Dict[str, str]
    source: str = "safe"
    mixed: bool = False
    tags: List[str] = field(default_factory=list)
    path_signature: str = ""


@dataclass
class RouteEvaluation(Serializable):
    route_id: str
    flow_id: str
    scope: str
    outcome: OutcomeCode
    delivered: bool
    reason: str
    path_signature: str
    hops: List[Hop] = field(default_factory=list)
    meaning_mismatch: bool = False
    evidence: Dict[str, Any] = field(default_factory=dict)


@dataclass
class WindowTraffic(Serializable):
    at_ms: int
    flow_id: str
    offered: int
    delivered: int
    lost: int
    outcomes: Dict[str, int] = field(default_factory=dict)
    route_generation: str = ""
    path_signature: str = ""


@dataclass
class Finding(Serializable):
    code: FindingCode
    severity: Severity
    at_ms: int
    scope: str
    message: str
    generation_id: str = ""
    evidence: Dict[str, Any] = field(default_factory=dict)


@dataclass
class CheckResult(Serializable):
    id: str
    name: str
    pass_: bool
    details: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "pass": self.pass_,
            "details": _serialize(self.details),
        }


@dataclass
class TrafficSummary(Serializable):
    offered: int = 0
    delivered: int = 0
    lost: int = 0
    loss_ratio: float = 0.0
    switch_offered: int = 0
    switch_delivered: int = 0
    switch_lost: int = 0
    switch_loss_ratio: float = 0.0
    baseline_rate_pps: float = 0.0
    post_convergence_rate_pps: float = 0.0
    throughput_ratio: float = 1.0
    by_outcome: Dict[str, int] = field(default_factory=dict)
    unaffected: Dict[str, Any] = field(default_factory=dict)


@dataclass
class ConvergenceInfo(Serializable):
    disruption_at_ms: int
    partition_healed_at_ms: int
    converged_at_ms: Optional[int] = None
    convergence_latency_ms: Optional[int] = None
    limit_ms: int = CONVERGENCE_LIMIT_MS
    unique_scopes: List[str] = field(default_factory=list)
    final_generations: Dict[str, str] = field(default_factory=dict)


@dataclass
class ResourceReport(Serializable):
    categories: Dict[str, Dict[str, int]] = field(default_factory=dict)
    cap_violations: int = 0


@dataclass
class RunReport(Serializable):
    tool: str
    scenario: str
    mode: str
    seed: int
    ok: bool
    traffic: TrafficSummary
    convergence: ConvergenceInfo
    resources: ResourceReport
    checks: List[CheckResult] = field(default_factory=list)
    findings: List[Finding] = field(default_factory=list)
    windows: List[WindowTraffic] = field(default_factory=list)
    controller_stats: Dict[str, Any] = field(default_factory=dict)
    final_state: Dict[str, Any] = field(default_factory=dict)
    report_digest: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return super().to_dict()
