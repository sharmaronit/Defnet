"""Tests for the patch optimizer, attack-path analyzer and transition engines."""

import unittest
from pathlib import Path

import torch  # noqa: F401  (import before sklearn-using modules on Windows)

from src.graph.topology_loader import load_topology
from src.graph.cve_tagger import load_cve_database, tag_graph
from src.analysis.patch_optimizer import run_attack_episodes, compute_patch_impact
from src.analysis.attack_path_analyzer import analyze_attack_paths
from src.simulator.transition_model import gnn_checkpoint_available, get_transition_model

ROOT = Path(__file__).resolve().parents[1]
CVE_PATH = str(ROOT / "data" / "cve" / "cve_dataset.json")
SMALL = str(ROOT / "data" / "topologies" / "small_office_10n.json")
ENTERPRISE = str(ROOT / "data" / "topologies" / "enterprise_20n.json")


def tagged(path):
    g = load_topology(path)
    tag_graph(g, load_cve_database(CVE_PATH))
    return g


class PatchOptimizerTests(unittest.TestCase):
    def test_episodes_are_reproducible(self):
        g = tagged(SMALL)
        self.assertEqual(run_attack_episodes(g, 60, seed=9), run_attack_episodes(g, 60, seed=9))

    def test_patch_is_not_undone(self):
        """Regression: re-tagging inside the evaluator used to restore removed CVEs."""
        g = tagged(SMALL)
        base = run_attack_episodes(g, 200, seed=3)
        self.assertGreater(sum(base), 0)
        patched = g.deep_copy()
        for nid in patched.critical_assets:
            patched.get_node(nid).vulnerabilities = []
        self.assertEqual(sum(run_attack_episodes(patched, 200, seed=3)), 0)

    def test_compute_patch_impact_rows(self):
        rows = compute_patch_impact(SMALL, CVE_PATH, agent_path=None, n_baseline=60,
                                    n_eval_per_patch=40, seed=1, verbose=False)
        self.assertTrue(rows)
        self.assertEqual([r["simulation_rank"] for r in rows], list(range(1, len(rows) + 1)))
        self.assertEqual(sorted(r["cvss_rank"] for r in rows), list(range(1, len(rows) + 1)))
        impacts = [r["simulation_impact"] for r in rows]
        self.assertEqual(impacts, sorted(impacts, reverse=True))
        for r in rows:
            self.assertEqual(r["policy_engine"], "random_attacker")
            self.assertEqual(r["transition_engine"], "rule_based")
            self.assertAlmostEqual(r["simulation_impact"],
                                   r["baseline_success_rate"] - r["patched_success_rate"], places=3)

    def test_analyzer_reports_engines_and_is_reproducible(self):
        a = analyze_attack_paths(SMALL, CVE_PATH, agent_path=None, n_episodes=150, seed=5)
        b = analyze_attack_paths(SMALL, CVE_PATH, agent_path=None, n_episodes=150, seed=5)
        self.assertEqual(a["transition_engine"], "rule_based")
        self.assertEqual(a["success_rate"], b["success_rate"])
        self.assertEqual(a["top_paths"], b["top_paths"])
        self.assertIn("detection_rate", a)


@unittest.skipUnless(gnn_checkpoint_available(), "GNN checkpoint not present")
class GNNEngineTests(unittest.TestCase):
    def test_gnn_probabilities_are_valid(self):
        model = get_transition_model("gnn")
        g = tagged(ENTERPRISE)
        entry = g.entry_points[0]
        g.get_node(entry).is_compromised = True
        targets = g.reachable_from([entry])
        self.assertTrue(targets)
        for nid in targets:
            p = model.target_success_probability(g, nid)
            self.assertGreaterEqual(p, 0.0)
            self.assertLessEqual(p, 1.0)
        g.get_node(targets[0]).is_patched = True
        self.assertEqual(model.target_success_probability(g, targets[0]), 0.0)

    def test_analyzer_runs_with_gnn(self):
        r = analyze_attack_paths(SMALL, CVE_PATH, agent_path=None, n_episodes=80, seed=2,
                                 transition_engine="gnn")
        self.assertEqual(r["transition_engine"], "gnn")
        self.assertGreaterEqual(r["success_rate"], 0.0)


if __name__ == "__main__":
    unittest.main()
