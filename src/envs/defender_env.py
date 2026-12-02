"""
defender_env.py — Single-agent Gymnasium environment for the Blue (defender) agent.

Action space: Discrete(DEFENDER_ACTION_DIM) = Discrete(2 * MAX_NODES + 1)
  Actions 0..MAX_NODES-1:            patch node i   (remove all CVEs from node i)
  Actions MAX_NODES..2*MAX_NODES-1:  isolate node i (cut node i off the network)
  Action  2*MAX_NODES:               monitor / no-op (always valid)

  The layout uses the *padded* MAX_NODES offset everywhere so the action
  mask and the action decoder always agree, regardless of how many real
  nodes the topology has. Use ``defender_action_mask`` and
  ``apply_defender_action`` from this module rather than re-implementing
  the layout elsewhere.

Observation: same padded flat vector (MAX_NODES * 11,) as AttackerEnv —
  the defender observes the same graph state, including which nodes the
  attacker has compromised.

Reward:
  -1.0  per node the attacker compromises on its turn
  -10.0 if a critical asset is compromised
  +10.0 if episode ends without critical asset compromised
  -0.05 per step (encourages decisive actions)
  -0.5  one-off cost when isolating a node (business disruption)
  -0.02 per isolated node per step (ongoing availability cost)

Critical assets cannot be isolated: taking the crown jewels offline is not
an acceptable "defence" and would let the agent trivially win.
"""

from __future__ import annotations
import random
import numpy as np
import gymnasium as gym
from gymnasium import spaces
from typing import Optional, Tuple, Dict, List

from src.graph.network_graph import NetworkGraph
from src.graph.topology_loader import load_topology
from src.graph.cve_tagger import load_cve_database, tag_graph
from src.simulator.rule_based import AttackSimulator
from src.envs.attacker_env import (
    MAX_NODES, NODE_FEAT_DIM,
    _build_obs, _build_action_mask
)

# ---------------------------------------------------------------------------
# Shared defender action layout (single source of truth)
# ---------------------------------------------------------------------------

PATCH_OFFSET = 0
ISOLATE_OFFSET = MAX_NODES
NOOP_ACTION = 2 * MAX_NODES
DEFENDER_ACTION_DIM = 2 * MAX_NODES + 1

ISOLATION_COST = 0.5
ISOLATION_UPKEEP = 0.05
CRITICAL_LOSS_PENALTY = 10.0
PROTECTED_BONUS = 10.0


class PatchQueue:
    """
    Optional, more realistic patching rules (off by default).

    delay : number of attacker moves before a started patch takes effect.
            0 keeps the original game, where a patch applies instantly.
    cost  : reward cost charged to Blue for each patch it starts (change
            window / engineering effort). Only DefenderEnv charges it.

    Without these rules a patch is free and instant, so Blue can wait until
    the attacker is one hop from the critical asset and patch it then; that is
    why the original self-play was one-sided.
    """

    def __init__(self, delay: int = 0, cost: float = 0.0):
        if delay < 0 or cost < 0:
            raise ValueError("patch delay and cost must be >= 0")
        self.delay = int(delay)
        self.cost = float(cost)
        self.pending: Dict[str, int] = {}   # node_id -> attacker moves left

    @property
    def active(self) -> bool:
        return self.delay > 0

    def reset(self) -> None:
        self.pending.clear()

    def schedule(self, node_id: str) -> None:
        self.pending[node_id] = self.delay

    def tick(self, graph: NetworkGraph) -> List[str]:
        """Call once after every attacker move. Applies patches that are due."""
        applied = []
        for nid in list(self.pending):
            self.pending[nid] -= 1
            if self.pending[nid] <= 0:
                del self.pending[nid]
                node = graph.get_node(nid)
                node.vulnerabilities = []
                node.is_patched = True
                applied.append(nid)
        return applied


def can_isolate(node) -> bool:
    """Isolation is allowed except on critical assets and internet-facing
    entry points: cutting those off is a business outage, not a defence
    (and isolating the attacker's foothold on turn one made the game trivial)."""
    return not (node.is_isolated or node.is_critical_asset or node.is_entry_point)


def defender_action_mask(
    graph: NetworkGraph, node_order: List[str], patch_queue: Optional[PatchQueue] = None
) -> np.ndarray:
    """Boolean mask of shape (DEFENDER_ACTION_DIM,) for the Blue agent."""
    mask = np.zeros(DEFENDER_ACTION_DIM, dtype=bool)
    pending = patch_queue.pending if patch_queue is not None else {}
    for i, nid in enumerate(node_order):
        node = graph.get_node(nid)
        if node.num_vulns > 0 and not node.is_patched and nid not in pending:
            mask[PATCH_OFFSET + i] = True
        if can_isolate(node):
            mask[ISOLATE_OFFSET + i] = True
    mask[NOOP_ACTION] = True
    return mask


def decode_defender_action(action: int, node_order: List[str]) -> Tuple[str, Optional[str]]:
    """Return (kind, node_id) where kind is 'patch', 'isolate' or 'noop'."""
    action = int(action)
    n = len(node_order)
    if PATCH_OFFSET <= action < PATCH_OFFSET + n:
        return "patch", node_order[action - PATCH_OFFSET]
    if ISOLATE_OFFSET <= action < ISOLATE_OFFSET + n:
        return "isolate", node_order[action - ISOLATE_OFFSET]
    return "noop", None


def apply_defender_action(
    graph: NetworkGraph,
    node_order: List[str],
    action: int,
    patch_queue: Optional[PatchQueue] = None,
) -> Tuple[str, Optional[str]]:
    """
    Apply a Blue action to ``graph`` in place.

    Returns (kind, node_id) describing what actually changed. Invalid or
    already-applied actions are reported as 'noop'. With an active
    ``patch_queue`` a patch is only started here and takes effect later
    (see PatchQueue.tick); the return value is still 'patch'.
    """
    kind, nid = decode_defender_action(action, node_order)
    if kind == "patch":
        node = graph.get_node(nid)
        if node.is_patched or node.num_vulns == 0:
            return "noop", None
        if patch_queue is not None and patch_queue.active:
            if nid in patch_queue.pending:
                return "noop", None
            patch_queue.schedule(nid)
            return kind, nid
        node.vulnerabilities = []
        node.is_patched = True
    elif kind == "isolate":
        node = graph.get_node(nid)
        if not can_isolate(node):
            return "noop", None
        node.is_isolated = True
    return kind, nid


class DefenderEnv(gym.Env):
    """
    Gymnasium environment for the single-agent Blue (defender) agent.
    The attacker is a fixed rule-based simulator (replaced by trained
    Red agent in train_marl.py).

    Parameters
    ----------
    topology_path : str
    cve_path : str
    max_steps : int
        Total episode steps (each step = 1 attacker move + 1 defender move).
    seed : int or None
    """

    metadata = {"render_modes": ["ansi"]}

    def __init__(
        self,
        topology_path: str,
        cve_path: str,
        max_steps: int = 50,
        seed: Optional[int] = None,
        attacker_policy=None,
        patch_delay: int = 0,
        patch_cost: float = 0.0,
    ):
        """
        attacker_policy : optional frozen Red policy (MaskablePPO-like). When
            None the attacker picks a random target it can still attack.
        patch_delay, patch_cost : optional realistic patching rules (see
            PatchQueue). Defaults keep the original instant, free patch.
        """
        super().__init__()
        self.attacker_policy = attacker_policy
        self.patch_queue = PatchQueue(delay=patch_delay, cost=patch_cost)
        self.topology_path = topology_path
        self.cve_path = cve_path
        self.max_steps = max_steps
        self._rng = random.Random(seed)

        self._base_graph = load_topology(topology_path)
        self._cve_db = load_cve_database(cve_path)
        tag_graph(self._base_graph, self._cve_db)

        self._node_order = sorted(self._base_graph.node_ids)
        self._n_real = len(self._node_order)
        assert self._n_real <= MAX_NODES

        self.observation_space = spaces.Box(
            low=0.0, high=1.0,
            shape=(MAX_NODES * NODE_FEAT_DIM,),
            dtype=np.float32,
        )
        # [0, MAX_NODES): patch, [MAX_NODES, 2*MAX_NODES): isolate, last: no-op
        self.action_space = spaces.Discrete(DEFENDER_ACTION_DIM)

        self._graph = None
        self._sim = None
        self._compromised = set()
        self._step_count = 0

    # ------------------------------------------------------------------
    # Gymnasium interface
    # ------------------------------------------------------------------

    def reset(
        self,
        seed: Optional[int] = None,
        options: Optional[Dict] = None,
    ) -> Tuple[np.ndarray, Dict]:
        if seed is not None:
            self._rng = random.Random(seed)

        self._graph = self._base_graph.deep_copy()
        tag_graph(self._graph, self._cve_db)
        self._sim = AttackSimulator(self._graph, max_steps=self.max_steps, seed=self._rng.randint(0, 10**6))
        self._sim.reset()
        self._compromised = set(self._sim.compromised)
        self._step_count = 0
        self.patch_queue.reset()

        obs = _build_obs(self._graph, self._node_order)
        info = {
            "action_mask": self._defender_action_mask(),
            "n_real_nodes": self._n_real,
        }
        return obs, info

    def step(self, action: int) -> Tuple[np.ndarray, float, bool, bool, Dict]:
        self._step_count += 1
        terminated = False
        truncated = False
        reward = -0.05  # step penalty

        # --- Attacker move ---
        atk_node = self._choose_attacker_target()
        if atk_node is not None:
            compromised_before = set(self._sim.compromised)
            self._sim.step(atk_node)
            self._compromised = set(self._sim.compromised)
            newly_compromised = self._compromised - compromised_before
            reward += -1.0 * len(newly_compromised)

            # Check if critical asset taken
            if any(ca in self._compromised for ca in self._graph.critical_assets):
                terminated = True
                reward -= CRITICAL_LOSS_PENALTY

        # Attacker detected (a failed exploit was noticed): intrusion contained.
        attacker_evicted = (not terminated) and self._sim.detected

        # Patches started earlier finish after this attacker move.
        self.patch_queue.tick(self._graph)

        # --- Defender move ---
        if not terminated:
            kind, _ = apply_defender_action(self._graph, self._node_order, action, self.patch_queue)
            if kind == "isolate":
                reward -= ISOLATION_COST
            elif kind == "patch":
                reward -= self.patch_queue.cost

        # Ongoing availability cost of keeping nodes isolated
        n_isolated = sum(1 for nid in self._node_order if self._graph.get_node(nid).is_isolated)
        reward -= ISOLATION_UPKEEP * n_isolated

        truncated = (not terminated) and (attacker_evicted or self._step_count >= self.max_steps)

        if truncated:
            # Bonus if critical assets protected for the whole episode
            reward += PROTECTED_BONUS

        obs = _build_obs(self._graph, self._node_order)
        info = {
            "action_mask": self._defender_action_mask(),
            "compromised": list(self._compromised),
            "n_real_nodes": self._n_real,
            "attacker_detected": self._sim.detected,
            "critical_lost": terminated,
        }
        return obs, float(reward), terminated, truncated, info

    # ------------------------------------------------------------------
    # Defender action helpers
    # ------------------------------------------------------------------

    def _apply_defender_action(self, action: int):
        """Apply a Blue action using the shared padded layout."""
        return apply_defender_action(self._graph, self._node_order, action, self.patch_queue)

    def _choose_attacker_target(self) -> Optional[str]:
        """Pick the attacker's next target (frozen Red policy, else random)."""
        if self.attacker_policy is not None:
            mask = _build_action_mask(self._graph, self._node_order, self._compromised, self._sim.exhausted_targets)
            if not mask.any():
                return None
            action, _ = self.attacker_policy.predict(
                _build_obs(self._graph, self._node_order), action_masks=mask, deterministic=False
            )
            action = int(action)
            return self._node_order[action] if action < self._n_real else None
        candidates = self._sim.attackable_targets
        if not candidates:
            return None
        return self._rng.choice(sorted(candidates))

    def set_attacker_policy(self, policy) -> None:
        """Swap the frozen Red opponent (used between self-play rounds)."""
        self.attacker_policy = policy

    def _defender_action_mask(self) -> np.ndarray:
        """
        Valid defender actions:
         - Patch: node has vulnerabilities, is not patched and no patch is in progress
         - Isolate: node is not already isolated and is not a critical asset
         - No-op: always valid
        """
        return defender_action_mask(self._graph, self._node_order, self.patch_queue)

    def action_masks(self) -> np.ndarray:
        return self._defender_action_mask()

    def render(self) -> str:
        lines = ["=== DefenderEnv State ==="]
        for nid in self._node_order:
            node = self._graph.get_node(nid)
            tags = []
            if node.is_compromised:
                tags.append("COMPROMISED")
            if node.is_patched:
                tags.append("PATCHED")
            if node.is_isolated:
                tags.append("ISOLATED")
            lines.append(f"  {nid:25s}  {' '.join(tags) or 'ok'}")
        return "\n".join(lines)
