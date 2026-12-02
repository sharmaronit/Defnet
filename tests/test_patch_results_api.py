"""API tests for patch results (ranks, per-topology cache) and the benchmark summary."""

import unittest

import torch  # noqa: F401  (must be imported before sklearn on Windows)
from fastapi.testclient import TestClient

from web.backend import server
from web.backend.server import app


class PatchResultsApiTests(unittest.TestCase):
    def setUp(self):
        server.cache["patch_results_by_mode"] = {}
        self.client = TestClient(app)

    def _get(self, topology):
        response = self.client.get(
            "/api/patch-results",
            params={"topology": topology, "n_baseline": 50, "n_eval_per_patch": 10},
        )
        self.assertEqual(response.status_code, 200, response.text)
        return response.json()

    def test_rows_carry_simulation_and_cvss_ranks(self):
        body = self._get("small_office_10n")
        rows = body["results"]
        self.assertTrue(rows)
        self.assertEqual(body["topology"], "small_office_10n")
        self.assertEqual(body["transition_engine"], "rule_based")
        n = len(rows)
        self.assertEqual(sorted(r["simulation_rank"] for r in rows), list(range(1, n + 1)))
        self.assertEqual(sorted(r["cvss_rank"] for r in rows), list(range(1, n + 1)))
        top_cvss = next(r for r in rows if r["cvss_rank"] == 1)
        self.assertEqual(top_cvss["cvss_score"], max(r["cvss_score"] for r in rows))
        top_sim = next(r for r in rows if r["simulation_rank"] == 1)
        self.assertEqual(top_sim["simulation_impact"], max(r["simulation_impact"] for r in rows))

    def test_cache_is_per_topology(self):
        small = {r["node_id"] for r in self._get("small_office_10n")["results"]}
        enterprise_body = self._get("enterprise_20n")
        enterprise = {r["node_id"] for r in enterprise_body["results"]}
        self.assertEqual(enterprise_body["topology"], "enterprise_20n")
        self.assertNotEqual(small, enterprise)
        # Asking again for the first topology must not return the second one's rows.
        again = {r["node_id"] for r in self._get("small_office_10n")["results"]}
        self.assertEqual(again, small)

    def test_whatif_curves_share_baseline_and_never_increase(self):
        server.cache["patch_whatif"] = {}
        response = self.client.get("/api/patch-whatif", params={"topology": "small_office_10n", "n_episodes": 60})
        self.assertEqual(response.status_code, 200, response.text)
        body = response.json()
        sim = body["curves"]["simulation"]
        cvss = body["curves"]["cvss"]
        self.assertEqual(sim[0]["k"], 0)
        self.assertEqual(sim[0]["success_rate"], cvss[0]["success_rate"])
        for curve in (sim, cvss):
            ks = [p["k"] for p in curve]
            self.assertEqual(ks, sorted(ks))
            # Removing CVEs changes the attacker's choices, so the curve is not
            # strictly monotone, but patching never beats the unpatched baseline.
            rates = [p["success_rate"] for p in curve]
            self.assertTrue(all(r <= rates[0] + 1e-9 for r in rates), rates)

    def test_benchmark_summary(self):
        response = self.client.get("/api/benchmark")
        if response.status_code == 404:
            self.skipTest("benchmark report not generated")
        body = response.json()
        self.assertIn("meta", body)
        self.assertNotIn("rows", body)
        methods = {row["method"] for row in body["summary"]}
        self.assertTrue({"cvss", "rule_based"} <= methods)


if __name__ == "__main__":
    unittest.main()
