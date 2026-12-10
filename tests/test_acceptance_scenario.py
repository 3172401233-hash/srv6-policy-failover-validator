import unittest

from srv6_generation_validator.engine import run_simulation
from srv6_generation_validator.scenario import canonical_scenario, canonical_times
from srv6_generation_validator.verifier import legacy_pathologies_detected


class SafeCanonicalScenarioTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.scenario = canonical_scenario(seed=7)
        cls.report = run_simulation(cls.scenario, mode="safe")
        cls.replay = run_simulation(canonical_scenario(seed=7), mode="safe")

    def test_all_gates_pass(self):
        failed = [check.id for check in self.report.checks if not check.pass_]
        self.assertEqual(failed, [])
        self.assertTrue(self.report.ok)

    def test_sla_metrics_meet_strict_requirements(self):
        traffic = self.report.traffic
        self.assertEqual(traffic.switch_lost, 0)
        self.assertLess(traffic.switch_loss_ratio, 0.0005)
        self.assertGreaterEqual(traffic.throughput_ratio, 0.75)
        self.assertEqual(traffic.throughput_ratio, 1.0)

        convergence = self.report.convergence
        self.assertIsNotNone(convergence.converged_at_ms)
        self.assertLessEqual(convergence.convergence_latency_ms, 5000)
        self.assertEqual(convergence.convergence_latency_ms, 2500)
        self.assertEqual(
            convergence.final_generations["scope-a"], "gen-a-3-canonical"
        )
        self.assertEqual(
            convergence.final_generations["scope-c"], "gen-c-1"
        )
        self.assertEqual(
            convergence.final_generations["scope-b-reuse"], "gen-b-reuse-1"
        )

    def test_traffic_counts_are_deterministic_and_complete(self):
        traffic = self.report.traffic
        self.assertEqual(traffic.offered, 400_800)
        self.assertEqual(traffic.delivered, 400_800)
        self.assertEqual(traffic.lost, 0)
        self.assertEqual(traffic.by_outcome, {"delivered": 400_800})
        self.assertEqual(self.report.report_digest, self.replay.report_digest)

    def test_unaffected_prefix_is_stable(self):
        unaffected = self.report.traffic.unaffected
        self.assertTrue(unaffected["stable"])
        self.assertEqual(unaffected["loss_ratio"], 0.0)
        self.assertEqual(len(unaffected["path_signatures"]), 1)
        self.assertGreaterEqual(unaffected["throughput_ratio"], 0.75)

    def test_resource_peaks_stay_under_hard_caps(self):
        self.assertEqual(self.report.resources.cap_violations, 0)
        for name, usage in self.report.resources.categories.items():
            with self.subTest(category=name):
                self.assertLessEqual(usage["peak_items"], usage["max_items"])
                self.assertLessEqual(usage["peak_bytes"], usage["max_bytes"])
                self.assertEqual(usage["rejected"], 0)

    def test_safe_plane_rejects_partition_branch_and_replay(self):
        stats = self.report.controller_stats
        self.assertEqual(stats["branches_quarantined"], 1)
        self.assertEqual(stats["stale_replays_rejected"], 1)
        self.assertEqual(stats["sid_reuses"], 1)
        finding_codes = {finding.code.value for finding in self.report.findings}
        self.assertIn("partition_policy_branch", finding_codes)
        self.assertIn("stale_binding_replay", finding_codes)

    def test_final_routes_use_one_generation_per_scope(self):
        routes = self.report.final_state["routes"]
        by_flow = {item["flow_id"]: item for item in routes}
        for flow_id in (
            "flow-a-primary",
            "flow-a-east",
            "flow-a-recovered",
        ):
            item = by_flow[flow_id]
            self.assertEqual(item["route"]["generation_id"], "gen-a-3-canonical")
            self.assertEqual(item["evaluation"]["outcome"], "delivered")
            self.assertFalse(item["route"]["mixed"])

        self.assertEqual(
            by_flow["flow-b-reuse"]["evaluation"]["outcome"], "delivered"
        )
        self.assertEqual(by_flow["flow-c-stable"]["evaluation"]["outcome"], "delivered")


class LegacyBaselineTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = run_simulation(canonical_scenario(seed=7), mode="legacy")
        cls.evidence = legacy_pathologies_detected(cls.report)

    def test_legacy_plane_reproduces_all_required_pathologies(self):
        self.assertFalse(self.report.ok)
        self.assertTrue(self.evidence["all_detected"])
        self.assertTrue(self.evidence["multiple_generations"])
        self.assertTrue(self.evidence["cross_generation_stitch"])
        self.assertTrue(self.evidence["revoked_or_reused_sid"])
        self.assertTrue(self.evidence["loops_or_blackholes"])
        self.assertTrue(self.evidence["cross_tenant_mix"])
        self.assertTrue(self.evidence["sla_breach"])

    def test_legacy_traffic_has_loop_blackhole_and_cross_tenant_counts(self):
        outcomes = self.report.traffic.by_outcome
        self.assertEqual(outcomes["forwarding_loop"], 98_000)
        self.assertEqual(outcomes["blackhole"], 54_000)
        self.assertEqual(outcomes["cross_tenant_misdelivery"], 51_000)
        self.assertEqual(outcomes["delivered"], 197_800)
        self.assertGreater(self.report.traffic.switch_loss_ratio, 0.0005)
        self.assertLess(self.report.traffic.throughput_ratio, 0.75)
        self.assertIsNone(self.report.convergence.converged_at_ms)

    def test_legacy_final_route_outcomes_match_incident_cohorts(self):
        by_flow = {
            item["flow_id"]: item for item in self.report.final_state["routes"]
        }
        self.assertEqual(
            by_flow["flow-a-primary"]["evaluation"]["outcome"], "forwarding_loop"
        )
        self.assertTrue(by_flow["flow-a-primary"]["route"]["mixed"])
        self.assertEqual(
            by_flow["flow-a-east"]["evaluation"]["outcome"], "blackhole"
        )
        self.assertEqual(
            by_flow["flow-a-recovered"]["evaluation"]["outcome"],
            "cross_tenant_misdelivery",
        )
        self.assertEqual(
            by_flow["flow-c-stable"]["evaluation"]["outcome"], "delivered"
        )

    def test_unaffected_prefix_remains_isolated_in_legacy_run(self):
        unaffected = self.report.traffic.unaffected
        self.assertTrue(unaffected["stable"])
        self.assertEqual(unaffected["lost"], 0)


class SeedTimingMatrixTests(unittest.TestCase):
    def test_all_campaign_seeds_converge_within_five_seconds(self):
        for seed in (0, 1, 2, 7, 42, 101):
            with self.subTest(seed=seed):
                scenario = canonical_scenario(seed=seed)
                report = run_simulation(scenario, mode="safe")
                self.assertTrue(report.ok, msg=f"seed {seed} failed: {[c.id for c in report.checks if not c.pass_]}")
                latency = report.convergence.convergence_latency_ms
                self.assertIsNotNone(latency)
                self.assertLessEqual(latency, 5000)
                self.assertLessEqual(canonical_times(seed)["reconcile"] - 1000, 5000)


if __name__ == "__main__":
    unittest.main()
