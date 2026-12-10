"""Canonical deterministic SRv6 partition/reuse/replay incident."""

from __future__ import annotations

from typing import Dict, List, Tuple

from .model import (
    BindingStatus,
    FlowSpec,
    GenerationBundle,
    GenerationStatus,
    LocatorBinding,
    ResourceLimits,
    Scenario,
    SegmentList,
    SidFunction,
    SidIncarnation,
    SidRef,
    TePolicy,
    TimelineEvent,
    TopologyNode,
    ForwardingIntent,
)

SID_CORE1 = "2001:db8:1::1"
SID_CORE2 = "2001:db8:2::2"
SID_A_OLD_REUSE = "2001:db8:77::1"
SID_A_NEW = "2001:db8:a1::1"
SID_A_EAST_ALT = "2001:db8:a2::2"
SID_C = "2001:db8:99::9"
SID_B_STABLE = "2001:db8:88::1"

PREFIX_A = "10.0.1.0/24"
PREFIX_B_STABLE = "10.0.2.0/24"
PREFIX_C = "10.0.3.0/24"
PREFIX_B_REUSE = "10.0.4.0/24"


def _nodes() -> Dict[str, TopologyNode]:
    raw = [
        ("headend-rv6", "headend", "Primary Rv6/SRv6 headend"),
        ("headend-east", "headend", "East control-domain headend"),
        ("headend-session", "headend", "Session-recovered headend"),
        ("headend-b", "headend", "Tenant B headend"),
        ("headend-c", "headend", "Unaffected tenant C headend"),
        ("core-1", "srv6-transit", "Core SRv6 node 1"),
        ("core-2", "srv6-transit", "Core SRv6 node 2"),
        ("edge-a", "srv6-locator", "Tenant A original locator"),
        ("edge-a-new", "srv6-locator", "Tenant A west G2 locator"),
        ("edge-a-alt", "srv6-locator", "Tenant A east alternate locator"),
        ("edge-b", "srv6-locator", "Tenant B locator reusing SID_A_OLD_REUSE"),
        ("edge-b-stable", "srv6-locator", "Tenant B stable locator"),
        ("edge-c", "srv6-locator", "Unaffected tenant C locator"),
        ("dst-a", "destination", "Tenant A business destination"),
        ("dst-b", "destination", "Tenant B stable destination"),
        ("dst-reuse-b", "destination", "Tenant B reused-SID business"),
        ("dst-c", "destination", "Unaffected prefix destination"),
    ]
    return {node_id: TopologyNode(node_id, kind, label) for node_id, kind, label in raw}


def _links() -> List[Tuple[str, str]]:
    return [
        ("headend-rv6", "core-1"),
        ("headend-rv6", "core-2"),
        ("headend-east", "core-2"),
        ("headend-session", "core-1"),
        ("headend-b", "core-2"),
        ("headend-c", "core-1"),
        ("core-1", "core-2"),
        ("core-1", "edge-a"),
        ("core-1", "edge-a-new"),
        ("core-1", "edge-b"),
        ("core-1", "edge-b-stable"),
        ("core-1", "edge-c"),
        ("core-2", "edge-a-new"),
        ("core-2", "edge-a-alt"),
        ("core-2", "edge-b"),
        ("core-2", "edge-b-stable"),
        ("core-2", "edge-c"),
        ("edge-a", "dst-a"),
        ("edge-a-new", "dst-a"),
        ("edge-a-alt", "dst-a"),
        ("edge-b", "dst-reuse-b"),
        ("edge-b-stable", "dst-b"),
        ("edge-c", "dst-c"),
    ]


def _bundle(
    generation_id: str,
    scope: str,
    tenant_id: str,
    domain_id: str,
    sequence: int,
    created_at_ms: int,
    list_id: str,
    policy_id: str,
    binding_id: str,
    intent_id: str,
    segments: Tuple[SidRef, ...],
    prefix: str,
    sid_value: str,
    meaning_id: str,
    node_id: str,
    destination_node: str,
    headend_node: str,
    parent: str | None = None,
    branch: str | None = None,
    status: GenerationStatus = GenerationStatus.CANDIDATE,
    note: str = "",
) -> GenerationBundle:
    segment_list = SegmentList(list_id, generation_id, scope, segments, note)
    policy = TePolicy(policy_id, generation_id, scope, list_id, tenant_id)
    binding = LocatorBinding(
        binding_id=binding_id,
        generation_id=generation_id,
        scope=scope,
        prefix=prefix,
        sid_value=sid_value,
        meaning_id=meaning_id,
        tenant_id=tenant_id,
        node_id=node_id,
        function=SidFunction.END_DT4,
        incarnation=1,
        destination_node=destination_node,
        status=BindingStatus.ACTIVE,
    )
    intent = ForwardingIntent(
        intent_id=intent_id,
        generation_id=generation_id,
        scope=scope,
        headend_node=headend_node,
        policy_id=policy_id,
        segment_list_id=list_id,
        binding_id=binding_id,
        tenant_id=tenant_id,
        status=GenerationStatus.ACTIVE,
    )
    return GenerationBundle(
        generation_id=generation_id,
        scope=scope,
        tenant_id=tenant_id,
        domain_id=domain_id,
        sequence=sequence,
        created_at_ms=created_at_ms,
        segment_list=segment_list,
        te_policy=policy,
        locator_binding=binding,
        intent=intent,
        parent_generation_id=parent,
        branch_id=branch,
        status=status,
        note=note,
    )


def canonical_times(seed: int) -> Dict[str, int]:
    variant = seed % 3
    partition = 1300 + variant * 100
    west = partition + 200
    east = partition + 400
    reuse = west + 500
    replay = reuse + 200
    heal_offset = (1200, 1800, 2400)[variant]
    heal = partition + heal_offset
    reconcile = heal + 300
    return {
        "fault_start": 1000,
        "prepare": 1100,
        "partition": partition,
        "west_publish": west,
        "east_publish": east,
        "sid_reuse": reuse,
        "binding_replay": replay,
        "partition_heal": heal,
        "reconcile": reconcile,
        "duration": max(7200, reconcile + 3000),
    }


def canonical_scenario(seed: int = 7, limits: ResourceLimits | None = None) -> Scenario:
    """Build the incident described in the task prompt.

    Seed changes deterministic partition/reconciliation timing.  The slowest
    campaign seed still converges 3.2 s after the first replacement event.
    """

    if not isinstance(seed, int) or isinstance(seed, bool):
        raise ValueError("seed must be an integer")
    limits = limits or ResourceLimits()
    limits.validate()
    times = canonical_times(seed)

    core1_ref = SidRef(SID_CORE1, "meaning-core1", "transit")
    core2_ref = SidRef(SID_CORE2, "meaning-core2", "transit")
    old_a_ref = SidRef(SID_A_OLD_REUSE, "meaning-a-g1", "endpoint")
    new_a_ref = SidRef(SID_A_NEW, "meaning-a-g2", "endpoint")
    east_a_ref = SidRef(SID_A_EAST_ALT, "meaning-a-g2-east", "endpoint")
    reuse_b_ref = SidRef(SID_A_OLD_REUSE, "meaning-b-reuse", "endpoint")
    c_ref = SidRef(SID_C, "meaning-c", "endpoint")

    g1_a = _bundle(
        "gen-a-1",
        "scope-a",
        "tenant-a",
        "ctrl-west",
        1,
        0,
        "sl-a-g1",
        "te-a-g1",
        "lb-a-g1",
        "intent-a-g1",
        (core1_ref, old_a_ref),
        PREFIX_A,
        SID_A_OLD_REUSE,
        "meaning-a-g1",
        "edge-a",
        "dst-a",
        "headend-rv6",
        status=GenerationStatus.ACTIVE,
        note="Baseline complete A generation",
    )
    g2_west = _bundle(
        "gen-a-2-west",
        "scope-a",
        "tenant-a",
        "ctrl-west",
        2,
        times["fault_start"],
        "sl-a-g2-west",
        "te-a-g2-west",
        "lb-a-g2-west",
        "intent-a-g2-west",
        (core1_ref, new_a_ref),
        PREFIX_A,
        SID_A_NEW,
        "meaning-a-g2",
        "edge-a-new",
        "dst-a",
        "headend-rv6",
        parent="gen-a-1",
        branch="west",
        note="West simultaneous SL/TE/binding replacement",
    )
    g2_east = _bundle(
        "gen-a-2-east",
        "scope-a",
        "tenant-a",
        "ctrl-east",
        2,
        times["partition"],
        "sl-a-g2-east",
        "te-a-g2-east",
        "lb-a-g2-east",
        "intent-a-g2-east",
        (core2_ref, east_a_ref),
        PREFIX_A,
        SID_A_EAST_ALT,
        "meaning-a-g2-east",
        "edge-a-alt",
        "dst-a",
        "headend-east",
        parent="gen-a-1",
        branch="east",
        note="East partition branch; its alternate SID is not globally installed",
    )
    g3_canonical = _bundle(
        "gen-a-3-canonical",
        "scope-a",
        "tenant-a",
        "ctrl-reconciler",
        3,
        times["reconcile"],
        "sl-a-g3",
        "te-a-g3",
        "lb-a-g3",
        "intent-a-g3",
        (core1_ref, new_a_ref),
        PREFIX_A,
        SID_A_NEW,
        "meaning-a-g2",
        "edge-a-new",
        "dst-a",
        "headend-rv6",
        parent="gen-a-2-west",
        branch="canonical-merge",
        note="Unique reconciled A generation after partition heal",
    )
    g_c = _bundle(
        "gen-c-1",
        "scope-c",
        "tenant-c",
        "ctrl-west",
        1,
        0,
        "sl-c-1",
        "te-c-1",
        "lb-c-1",
        "intent-c-1",
        (core1_ref, c_ref),
        PREFIX_C,
        SID_C,
        "meaning-c",
        "edge-c",
        "dst-c",
        "headend-c",
        status=GenerationStatus.ACTIVE,
        note="Unaffected prefix must remain stable",
    )
    g_b_reuse = _bundle(
        "gen-b-reuse-1",
        "scope-b-reuse",
        "tenant-b",
        "ctrl-west",
        1,
        times["sid_reuse"],
        "sl-b-reuse-1",
        "te-b-reuse-1",
        "lb-b-reuse-1",
        "intent-b-reuse-1",
        (core2_ref, reuse_b_ref),
        PREFIX_B_REUSE,
        SID_A_OLD_REUSE,
        "meaning-b-reuse",
        "edge-b",
        "dst-reuse-b",
        "headend-b",
        status=GenerationStatus.ACTIVE,
        note="Reused numeric SID with a new tenant meaning/incarnation",
    )

    initial_sids = [
        SidIncarnation(
            SID_CORE1, "meaning-core1", "core", "core-1", "", SidFunction.END, 1, 0
        ),
        SidIncarnation(
            SID_CORE2, "meaning-core2", "core", "core-2", "", SidFunction.END, 1, 0
        ),
        SidIncarnation(
            SID_A_OLD_REUSE,
            "meaning-a-g1",
            "tenant-a",
            "edge-a",
            PREFIX_A,
            SidFunction.END_DT4,
            1,
            0,
            business_id="order-a",
        ),
        SidIncarnation(
            SID_A_NEW,
            "meaning-a-g2",
            "tenant-a",
            "edge-a-new",
            PREFIX_A,
            SidFunction.END_DT4,
            1,
            times["prepare"],
            business_id="order-a",
        ),
        SidIncarnation(
            SID_B_STABLE,
            "meaning-b-stable",
            "tenant-b",
            "edge-b-stable",
            PREFIX_B_STABLE,
            SidFunction.END_DT4,
            1,
            0,
            business_id="billing-b",
        ),
        SidIncarnation(
            SID_C,
            "meaning-c",
            "tenant-c",
            "edge-c",
            PREFIX_C,
            SidFunction.END_DT4,
            1,
            0,
            business_id="reference-c",
        ),
    ]

    flows = [
        FlowSpec(
            "flow-a-primary",
            "scope-a",
            "tenant-a",
            PREFIX_A,
            20_000,
            "headend-rv6",
            "dst-a",
            label="Primary Rv6 headend cohort",
        ),
        FlowSpec(
            "flow-a-east",
            "scope-a",
            "tenant-a",
            PREFIX_A,
            10_000,
            "headend-east",
            "dst-a",
            label="East partition cohort",
        ),
        FlowSpec(
            "flow-a-recovered",
            "scope-a",
            "tenant-a",
            PREFIX_A,
            10_000,
            "headend-session",
            "dst-a",
            label="Session-recovery replay cohort",
        ),
        FlowSpec(
            "flow-b-reuse",
            "scope-b-reuse",
            "tenant-b",
            PREFIX_B_REUSE,
            8_000,
            "headend-b",
            "dst-reuse-b",
            start_ms=times["sid_reuse"],
            label="New business using reused SID",
        ),
        FlowSpec(
            "flow-c-stable",
            "scope-c",
            "tenant-c",
            PREFIX_C,
            10_000,
            "headend-c",
            "dst-c",
            label="Unaffected prefix control flow",
        ),
    ]

    events = [
        TimelineEvent(0, "bootstrap", payload={"message": "Baseline generations installed"}),
        TimelineEvent(
            times["fault_start"],
            "replacement_start",
            "ctrl-west",
            {"scope": "scope-a", "generation_id": "gen-a-2-west"},
        ),
        TimelineEvent(
            times["prepare"],
            "safe_prepare",
            "ctrl-west",
            {"generation_id": "gen-a-2-west"},
        ),
        TimelineEvent(
            times["partition"],
            "partition",
            payload={"domains": ["ctrl-west", "ctrl-east"]},
        ),
        TimelineEvent(
            times["west_publish"],
            "domain_publish",
            "ctrl-west",
            {"generation_id": "gen-a-2-west", "authoritative": True},
        ),
        TimelineEvent(
            times["east_publish"],
            "domain_publish",
            "ctrl-east",
            {"generation_id": "gen-a-2-east", "authoritative": True},
        ),
        TimelineEvent(
            times["sid_reuse"],
            "sid_revoke_reuse",
            "sid-registry",
            {
                "sid_value": SID_A_OLD_REUSE,
                "old_meaning_id": "meaning-a-g1",
                "new_meaning_id": "meaning-b-reuse",
                "new_incarnation": 2,
                "tenant_id": "tenant-b",
                "node_id": "edge-b",
                "prefix": PREFIX_B_REUSE,
                "business_id": "billing-reuse",
            },
        ),
        TimelineEvent(
            times["binding_replay"],
            "binding_replay",
            "headend-session",
            {
                "generation_id": "gen-a-1",
                "binding_id": "lb-a-g1",
                "segment_list_id": "sl-a-g1",
                "policy_id": "te-a-g1",
                "dedup_key": "replay:lb-a-g1:gen-a-1",
            },
        ),
        TimelineEvent(
            times["partition_heal"],
            "partition_heal",
            payload={"domains": ["ctrl-west", "ctrl-east"]},
        ),
        TimelineEvent(
            times["reconcile"],
            "reconcile_commit",
            "ctrl-reconciler",
            {"generation_id": "gen-a-3-canonical", "winner": "gen-a-2-west"},
        ),
    ]

    return Scenario(
        name="srv6-partition-generation-reuse-replay",
        seed=seed,
        dt_ms=50,
        duration_ms=times["duration"],
        fault_start_ms=times["fault_start"],
        partition_healed_ms=times["partition_heal"],
        limits=limits,
        nodes=_nodes(),
        links=_links(),
        flows=flows,
        events=events,
        bundles={
            "gen-a-1": g1_a,
            "gen-a-2-west": g2_west,
            "gen-a-2-east": g2_east,
            "gen-a-3-canonical": g3_canonical,
            "gen-c-1": g_c,
            "gen-b-reuse-1": g_b_reuse,
        },
        initial_sids=initial_sids,
        route_tables=[],
        expected_unaffected_flow="flow-c-stable",
        description=(
            "Simultaneous SRv6 segment-list/TE-policy/locator-binding replacement "
            "across a control partition, conflicting branches, SID reuse and stale "
            "binding replay."
        ),
    )
