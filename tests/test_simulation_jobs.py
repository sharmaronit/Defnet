import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

import torch  # noqa: F401  (import before anything that imports sklearn)
from fastapi.testclient import TestClient

from src.analysis.attack_path_analyzer import analyze_attack_paths
from web.backend import database
from web.backend import server as server_module
from web.backend.server import app

ROOT = Path(__file__).resolve().parents[1]
TOPOLOGY = str(ROOT / "data/topologies/enterprise_20n.json")
CVES = str(ROOT / server_module.CVE_PATH)


class LiveProgressTests(unittest.TestCase):
    def test_progress_hook_only_observes(self):
        seen = []
        plain = analyze_attack_paths(TOPOLOGY, CVES, n_episodes=60, seed=7)
        watched = analyze_attack_paths(TOPOLOGY, CVES, n_episodes=60, seed=7, progress=seen.append)
        self.assertEqual(plain, watched)
        self.assertEqual([e["episode"] for e in seen], list(range(1, 61)))
        self.assertEqual(sum(e["reached"] for e in seen), watched["successful_runs"])
        self.assertEqual(sum(e["detected"] for e in seen), watched["detected_runs"])
        for event in seen:
            for src, dst in event["hops"]:
                # every hop follows a real link, from a node already taken, to a node on the path
                self.assertIn(src, event["path"])
                self.assertIn(dst, event["path"])
                self.assertLess(event["path"].index(src), event["path"].index(dst))


class SimulationJobApiTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.patches = [
            patch.object(database, "DB_PATH", Path(self.temp_dir.name) / "jobs.db"),
            patch.object(server_module, "AGENT_PATH", "checkpoints/__no_agent_for_tests__.zip"),
        ]
        for p in self.patches:
            p.start()
        database.init_db()
        self.client = TestClient(app)

    def tearDown(self):
        for p in reversed(self.patches):
            p.stop()
        self.temp_dir.cleanup()

    def wait(self, job_id, timeout=120):
        deadline = time.time() + timeout
        while time.time() < deadline:
            snap = self.client.get(f"/api/simulate/jobs/{job_id}").json()
            if snap["status"] != "running":
                return snap
            time.sleep(0.2)
        self.fail("simulation job did not finish")

    def test_job_reports_progress_and_saves_the_same_run(self):
        body = {"topology": "enterprise_20n", "n_episodes": 100, "seed": 11}
        started = self.client.post("/api/simulate/jobs", json=body)
        self.assertEqual(started.status_code, 200, started.text)
        job_id = started.json()["job_id"]


        snap = self.wait(job_id)
        self.assertEqual(snap["status"], "done", snap.get("error"))
        self.assertEqual(snap["done"], 100)
        self.assertLessEqual(len(snap["recent"]), server_module.SimulationJob.RECENT)
        self.assertEqual(snap["recent"][-1]["episode"], 100)
        self.assertIsNone(self.client.get("/api/simulate/jobs/current").json()["job"])

        saved = self.client.get(f"/api/simulations/saved/{snap['simulation_id']}").json()
        direct = self.client.post("/api/simulate", json=body).json()
        self.assertEqual(saved["result"]["successful_runs"], snap["reached"])
        self.assertEqual(direct["successful_runs"], snap["reached"])
        self.assertEqual(direct["detected_runs"], snap["detected"])

    def test_job_can_be_stopped(self):
        long = {"topology": "enterprise_20n", "n_episodes": 5000}
        job_id = self.client.post("/api/simulate/jobs", json=long).json()["job_id"]
        self.assertEqual(self.client.get("/api/simulate/jobs/current").json()["job"]["job_id"], job_id)
        self.assertEqual(self.client.post("/api/simulate/jobs", json=long).status_code, 409)  # one at a time
        self.assertEqual(self.client.post(f"/api/simulate/jobs/{job_id}/cancel").status_code, 200)
        snap = self.wait(job_id)
        self.assertEqual(snap["status"], "cancelled")
        self.assertLess(snap["done"], 5000)
        self.assertIsNone(snap["simulation_id"])
        self.assertEqual(self.client.get("/api/simulate/jobs/NOPE").status_code, 404)


if __name__ == "__main__":
    unittest.main()
