import dataclasses
import unittest

from srv6_generation_validator.controller import LegacyController, SafeController
from srv6_generation_validator.engine import run_simulation
from srv6_generation_validator.forwarding import SidRegistry
from srv6_generation_validator.model import BindingStatus
from srv6_generation_validator.scenario import (
    SID_A_NEW,
    SID_A_OLD_REUSE,
    canonical_scenario,
)


class SidRegistryLifecycleTests(unittest.TestCase):
    def test_revoked_meaning_becomes_tombstone_and_numeric_sid_can_reincarnate(self):
        scenario = canonical_scenario(seed=7)
        registry = SidRegistry(list(scenario.initial_sids))

        old = registry.find_meaning("meaning-a-g1")
        self.assertIsNotNone(old)
        self.assertEqual(registry.current(SID_A_OLD_REUSE).meaning_id, "meaning-a-g1")

        registry.revoke(SID_A_OLD_REUSE, "meaning-a-g1", 2100)
        self.assertEqual(old.status, BindingStatus.TOMBSTONE)
        self.assertIsNone(registry.current(SID_A_OLD_REUSE))

        new = registry.allocate_reuse(
            SID_A_OLD_REUSE,
            "meaning-b-reuse",
            "tenant-b",
            "edge-b",
            "10.0.4.0/24",
            2100,
            "billing-reuse",
        )
        self.assertEqual(new.incarnation, 2)
        self.assertEqual(registry.current(SID_A_OLD_REUSE).meaning_id, "meaning-b-reuse")
        self.assertEqual(registry.find_meaning("meaning-a-g1").status, BindingStatus.TOMBSTONE)


class SafeControllerFenceTests(unittest.TestCase):
    def run_controller(self, mode="safe", seed=7):
        scenario = canonical_scenario(seed=seed)
        controller = (
            SafeController(scenario) if mode == "safe" else LegacyController(scenario)
        )
        for event in sorted(scenario.events, key=lambda event: event.at_ms):
            controller.apply_event(event)
        return scenario, controller

    def test_safe_reconciles_to_one_generation_and_never_reinstalls_replay(self):
        scenario, controller = self.run_controller("safe")
        self.assertEqual(controller.converged_at_ms, 3500)
        self.assertEqual(controller.active["scope-a"].generation_id, "gen-a-3-canonical")
        self.assertEqual(controller.stats["branches_quarantined"], 1)
        self.assertEqual(controller.stats["stale_replays_rejected"], 1)
        self.assertEqual(controller.dataplane.sid_bindings[SID_A_OLD_REUSE].meaning_id,
                         "meaning-b-reuse")
        self.assertEqual(
            controller.dataplane.sid_bindings[SID_A_NEW].generation_id,
            "gen-a-3-canonical",
        )
        self.assertEqual(controller.dataplane.replayed_bindings, [])
        self.assertIn("quarantine:gen-a-2-east", controller.resources.policy_state.keys())

    def test_legacy_replays_binding_and_never_converges(self):
        _, controller = self.run_controller("legacy")
        self.assertIsNone(controller.converged_at_ms)
        self.assertEqual(controller.stats["stale_bindings_replayed"], 1)
        self.assertEqual(len(controller.dataplane.replayed_bindings), 1)
        self.assertIn(SID_A_OLD_REUSE, controller.dataplane.duplicate_bindings)

    def test_bundle_completeness_rejects_cross_generation_components(self):
        scenario = canonical_scenario(seed=7)
        bundle = scenario.bundles["gen-a-3-canonical"]
        self.assertEqual(bundle.completeness_errors(), [])
        bad_policy = dataclasses.replace(bundle.te_policy, generation_id="gen-a-2-west")
        bundle.te_policy = bad_policy
        errors = bundle.completeness_errors()
        self.assertTrue(any("te_policy generation" in error for error in errors))

    def test_safe_run_report_has_no_resource_violation(self):
        report = run_simulation(canonical_scenario(seed=42), mode="safe")
        self.assertTrue(report.ok)
        self.assertEqual(report.resources.cap_violations, 0)
        self.assertEqual(report.convergence.convergence_latency_ms, 1800)


if __name__ == "__main__":
    unittest.main()
