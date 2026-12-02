"""
Regression tests for the Blue (defender) action layout.

Bug fixed: the action mask placed "isolate node i" at MAX_NODES + i while the
decoder expected n_real + i. On topologies smaller than MAX_NODES every
isolate action the mask allowed was silently a no-op.
"""

import unittest
from pathlib import Path

import numpy as np

from src.envs.attacker_env import MAX_NODES
from src.envs.attacker_env import AttackerEnv
from src.envs.defender_env import (
    DEFENDER_ACTION_DIM,
    ISOLATE_OFFSET,
    NOOP_ACTION,
    DefenderEnv,
    PatchQueue,
    apply_defender_action,
    defender_action_mask,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
CVE_PATH = str(REPO_ROOT / "data" / "cve" / "cve_dataset.json")
TOPOLOGIES = [
    str(REPO_ROOT / "data" / "topologies" / name)
    for name in ("small_office_10n.json", "enterprise_20n.json", "cloud_hybrid_30n.json")
]


class DefenderActionLayoutTests(unittest.TestCase):
    def test_every_masked_isolate_action_isolates_the_right_node(self):
        for topo in TOPOLOGIES:
            with self.subTest(topology=Path(topo).name):
                env = DefenderEnv(topo, CVE_PATH, seed=0)
                env.reset(seed=0)
                mask = env.action_masks()
                self.assertEqual(mask.shape, (DEFENDER_ACTION_DIM,))
                isolate_ids = np.where(mask[ISOLATE_OFFSET:ISOLATE_OFFSET + MAX_NODES])[0]
                self.assertGreater(len(isolate_ids), 0)
                for i in isolate_ids:
                    env.reset(seed=0)
                    nid = env._node_order[i]
                    kind, applied = apply_defender_action(env._graph, env._node_order, ISOLATE_OFFSET + int(i))
                    self.assertEqual(kind, "isolate")
                    self.assertEqual(applied, nid)
                    self.assertTrue(env._graph.get_node(nid).is_isolated)

    def test_every_masked_patch_action_patches_the_right_node(self):
        topo = TOPOLOGIES[1]
        env = DefenderEnv(topo, CVE_PATH, seed=0)
        env.reset(seed=0)
        mask = env.action_masks()
        for i in np.where(mask[:MAX_NODES])[0]:
            env.reset(seed=0)
            nid = env._node_order[i]
            kind, applied = apply_defender_action(env._graph, env._node_order, int(i))
            self.assertEqual((kind, applied), ("patch", nid))
            node = env._graph.get_node(nid)
            self.assertTrue(node.is_patched)
            self.assertEqual(node.num_vulns, 0)

    def test_no_mask_entries_beyond_real_nodes(self):
        env = DefenderEnv(TOPOLOGIES[0], CVE_PATH, seed=0)
        env.reset(seed=0)
        mask = env.action_masks()
        n = env._n_real
        self.assertFalse(mask[n:MAX_NODES].any())
        self.assertFalse(mask[ISOLATE_OFFSET + n:ISOLATE_OFFSET + MAX_NODES].any())
        self.assertTrue(mask[NOOP_ACTION])

    def test_critical_assets_cannot_be_isolated(self):
        env = DefenderEnv(TOPOLOGIES[1], CVE_PATH, seed=0)
        env.reset(seed=0)
        mask = defender_action_mask(env._graph, env._node_order)
        for i, nid in enumerate(env._node_order):
            if env._graph.get_node(nid).is_critical_asset:
                self.assertFalse(mask[ISOLATE_OFFSET + i])

    def test_entry_points_cannot_be_isolated(self):
        for topo in TOPOLOGIES:
            env = DefenderEnv(topo, CVE_PATH, seed=0)
            env.reset(seed=0)
            mask = defender_action_mask(env._graph, env._node_order)
            for i, nid in enumerate(env._node_order):
                if env._graph.get_node(nid).is_entry_point:
                    self.assertFalse(mask[ISOLATE_OFFSET + i])
                    kind, _ = apply_defender_action(env._graph, env._node_order, ISOLATE_OFFSET + i)
                    self.assertEqual(kind, "noop")

    def test_isolating_a_neighbour_removes_it_from_reach(self):
        env = DefenderEnv(TOPOLOGIES[1], CVE_PATH, seed=0)
        env.reset(seed=0)
        targets = sorted(env._sim.reachable_targets)
        mask = defender_action_mask(env._graph, env._node_order)
        isolatable = [t for t in targets if mask[ISOLATE_OFFSET + env._node_order.index(t)]]
        self.assertTrue(isolatable)
        victim = isolatable[0]
        apply_defender_action(env._graph, env._node_order, ISOLATE_OFFSET + env._node_order.index(victim))
        self.assertNotIn(victim, env._sim.attackable_targets)

    def test_mask_never_empty_during_random_episodes(self):
        rng = np.random.default_rng(0)
        for topo in TOPOLOGIES:
            env = DefenderEnv(topo, CVE_PATH, seed=1)
            for ep in range(5):
                _, info = env.reset(seed=ep)
                done = False
                while not done:
                    mask = info["action_mask"]
                    self.assertTrue(mask.any())
                    action = int(rng.choice(np.where(mask)[0]))
                    _, _, term, trunc, info = env.step(action)
                    done = term or trunc


def _first_patchable_index(env) -> int:
    mask = env.action_masks()
    return int(np.where(mask[:MAX_NODES])[0][0])


class PatchRulesTests(unittest.TestCase):
    """Optional patch delay/cost rules (off by default)."""

    def test_default_rules_patch_instantly(self):
        env = DefenderEnv(TOPOLOGIES[1], CVE_PATH, seed=0)
        env.reset(seed=0)
        i = _first_patchable_index(env)
        env._apply_defender_action(i)
        self.assertTrue(env._graph.get_node(env._node_order[i]).is_patched)

    def test_delayed_patch_applies_after_delay_attacker_moves(self):
        env = DefenderEnv(TOPOLOGIES[1], CVE_PATH, seed=0)
        env.reset(seed=0)
        queue = PatchQueue(delay=2)
        i = _first_patchable_index(env)
        nid = env._node_order[i]

        kind, applied = apply_defender_action(env._graph, env._node_order, i, queue)
        self.assertEqual((kind, applied), ("patch", nid))
        self.assertFalse(env._graph.get_node(nid).is_patched)
        # In progress: cannot be started again and is masked out.
        self.assertFalse(defender_action_mask(env._graph, env._node_order, queue)[i])
        self.assertEqual(apply_defender_action(env._graph, env._node_order, i, queue)[0], "noop")

        self.assertEqual(queue.tick(env._graph), [])          # after 1st attacker move
        self.assertFalse(env._graph.get_node(nid).is_patched)
        self.assertEqual(queue.tick(env._graph), [nid])       # after 2nd attacker move
        node = env._graph.get_node(nid)
        self.assertTrue(node.is_patched)
        self.assertEqual(node.num_vulns, 0)
        self.assertEqual(queue.pending, {})

    def test_patch_cost_is_charged_once_per_patch(self):
        cost = 0.7
        for seed in range(20):
            paid = DefenderEnv(TOPOLOGIES[1], CVE_PATH, seed=seed, patch_delay=5, patch_cost=cost)
            free = DefenderEnv(TOPOLOGIES[1], CVE_PATH, seed=seed, patch_delay=5, patch_cost=cost)
            paid.reset(seed=seed)
            free.reset(seed=seed)
            i = _first_patchable_index(paid)
            _, r_patch, term, _, _ = paid.step(i)
            _, r_noop, term2, _, _ = free.step(NOOP_ACTION)
            if term or term2:
                continue  # Blue never moved; try another seed
            self.assertAlmostEqual(r_noop - r_patch, cost, places=6)
            return
        self.fail("no seed where the first step did not end the episode")

    def test_episode_reset_clears_patches_in_progress(self):
        env = DefenderEnv(TOPOLOGIES[1], CVE_PATH, seed=0, patch_delay=3)
        env.reset(seed=0)
        env._apply_defender_action(_first_patchable_index(env))
        self.assertTrue(env.patch_queue.pending)
        env.reset(seed=1)
        self.assertEqual(env.patch_queue.pending, {})

    def test_attacker_env_applies_frozen_blue_patches_with_delay(self):
        class AlwaysPatchFirst:
            def predict(self, obs, action_masks=None, deterministic=False):
                patch_ids = np.where(action_masks[:MAX_NODES])[0]
                return (int(patch_ids[0]) if len(patch_ids) else NOOP_ACTION), None

        env = AttackerEnv(TOPOLOGIES[1], CVE_PATH, seed=0, defender_policy=AlwaysPatchFirst(), patch_delay=2)
        _, info = env.reset(seed=0)
        first_target = None
        for _ in range(3):
            mask = info["action_mask"]
            if not mask.any():
                break
            _, _, term, trunc, info = env.step(int(np.where(mask)[0][0]))
            if first_target is None and env.patch_queue.pending:
                first_target = next(iter(env.patch_queue.pending))
            if term or trunc:
                break
        self.assertIsNotNone(first_target)
        # Started on Blue's first turn, finished two attacker moves later.
        if not (term or trunc):
            self.assertTrue(env._graph.get_node(first_target).is_patched)


if __name__ == "__main__":
    unittest.main()
