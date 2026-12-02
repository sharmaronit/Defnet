"""Tests for the Red (attacker) environment's action mask and episode end."""

import unittest
from pathlib import Path

import numpy as np

from src.envs.attacker_env import AttackerEnv

ROOT = Path(__file__).resolve().parents[1]
CVE_PATH = str(ROOT / "data" / "cve" / "cve_dataset.json")
TOPOLOGIES = [
    str(ROOT / "data" / "topologies" / name)
    for name in ("small_office_10n.json", "enterprise_20n.json", "cloud_hybrid_30n.json")
]


class AttackerEnvTests(unittest.TestCase):
    def test_exhausted_targets_are_masked(self):
        env = AttackerEnv(TOPOLOGIES[1], CVE_PATH, seed=3)
        rng = np.random.default_rng(3)
        for ep in range(20):
            _, info = env.reset(seed=ep)
            done = False
            while not done:
                mask = info["action_mask"]
                for nid in env._sim.exhausted_targets:
                    self.assertFalse(mask[env._node_order.index(nid)], nid)
                action = int(rng.choice(np.flatnonzero(mask)))
                _, _, terminated, truncated, info = env.step(action)
                done = terminated or truncated

    def test_episode_ends_when_no_attack_is_left(self):
        rng = np.random.default_rng(0)
        for topo in TOPOLOGIES:
            env = AttackerEnv(topo, CVE_PATH, seed=1)
            for ep in range(10):
                _, info = env.reset(seed=ep)
                done = False
                while not done:
                    mask = info["action_mask"]
                    # A non-terminal state always offers at least one action.
                    self.assertTrue(mask.any())
                    action = int(rng.choice(np.flatnonzero(mask)))
                    _, _, terminated, truncated, info = env.step(action)
                    done = terminated or truncated
                if not info["is_success"] and not info["detected"]:
                    self.assertTrue(truncated)

    def test_success_flag_matches_critical_capture(self):
        env = AttackerEnv(TOPOLOGIES[0], CVE_PATH, seed=5)
        rng = np.random.default_rng(5)
        for ep in range(30):
            _, info = env.reset(seed=ep)
            done = False
            while not done:
                action = int(rng.choice(np.flatnonzero(info["action_mask"])))
                _, _, terminated, truncated, info = env.step(action)
                done = terminated or truncated
            captured = any(ca in env._compromised for ca in env._graph.critical_assets)
            self.assertEqual(info["is_success"], captured)
            self.assertEqual(terminated, captured or info["detected"])


    def test_detection_ends_episode_and_uses_its_own_stream(self):
        from src.graph.topology_loader import load_topology
        from src.graph.cve_tagger import load_cve_database, tag_graph
        from src.simulator.rule_based import AttackSimulator

        g = load_topology(TOPOLOGIES[1])
        tag_graph(g, load_cve_database(CVE_PATH))

        def rolls(detection_prob):
            sim = AttackSimulator(g.deep_copy(), seed=7, detection_prob=detection_prob)
            sim.reset()
            return [sim._rng.random() for _ in range(5)]

        # Detection must not consume success rolls (keeps patch evaluation paired).
        self.assertEqual(rolls(0.0), rolls(0.9))

        detected = 0
        for seed in range(50):
            sim = AttackSimulator(g.deep_copy(), seed=seed, detection_prob=1.0)
            sim.reset()
            while not sim.done and sim.attackable_targets:
                before = len(sim.compromised)
                sim.step(sim.attackable_targets[0])
                if len(sim.compromised) == before:
                    self.assertTrue(sim.detected and sim.done)
                    break
            detected += sim.detected
        self.assertGreater(detected, 0)

    def test_frozen_defender_acts_after_each_red_move(self):
        from src.envs.defender_env import ISOLATE_OFFSET, NOOP_ACTION

        class IsolateFirst:
            calls = 0

            def predict(self, obs, action_masks=None, deterministic=False):
                IsolateFirst.calls += 1
                iso = np.flatnonzero(action_masks[ISOLATE_OFFSET:ISOLATE_OFFSET + 50])
                return (ISOLATE_OFFSET + int(iso[0])) if len(iso) else NOOP_ACTION, None

        env = AttackerEnv(TOPOLOGIES[1], CVE_PATH, seed=2, defender_policy=IsolateFirst())
        _, info = env.reset(seed=0)
        _, _, terminated, truncated, info = env.step(int(np.flatnonzero(info["action_mask"])[0]))
        if not (terminated or truncated):
            self.assertEqual(IsolateFirst.calls, 1)
            self.assertTrue(any(env._graph.get_node(n).is_isolated for n in env._node_order))
            for nid in env._node_order:
                if env._graph.get_node(nid).is_isolated:
                    self.assertFalse(info["action_mask"][env._node_order.index(nid)])

    def test_defender_env_accepts_frozen_attacker(self):
        from src.envs.defender_env import DefenderEnv, NOOP_ACTION
        from src.training.train_marl import RandomRed

        env = DefenderEnv(TOPOLOGIES[1], CVE_PATH, seed=4, attacker_policy=RandomRed(4))
        _, info = env.reset(seed=0)
        done = False
        while not done:
            _, _, terminated, truncated, info = env.step(NOOP_ACTION)
            done = terminated or truncated


if __name__ == "__main__":
    unittest.main()
