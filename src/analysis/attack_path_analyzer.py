"""
attack_path_analyzer.py — Extracts and ranks attack paths from episode logs.
Computes edge frequency heatmap and top-N most common paths to critical assets.
"""

from __future__ import annotations
import json
import random
from collections import Counter, defaultdict
from pathlib import Path
from typing import Callable, List, Optional

import numpy as np

from src.graph.network_graph import NetworkGraph
from src.graph.topology_loader import load_topology
from src.graph.cve_tagger import load_cve_database, tag_graph


def analyze_attack_paths(
    topology_path: str,
    cve_path: str,
    agent_path: Optional[str] = None,
    n_episodes: int = 1000,
    top_k_paths: int = 20,
    seed: int = 42,
    transition_engine: str = "rule_based",
    agent=None,
    progress: Optional[Callable[[dict], None]] = None,
) -> dict:
    """
    Run n_episodes and compute:
      - edge frequency: how often each edge is traversed
      - node visit frequency: how often each node is compromised
      - top-K complete attack paths to critical assets

    Parameters
    ----------
    agent_path : str or None
        If provided, uses trained Red agent. Otherwise, rule-based random.
    transition_engine : "rule_based" | "gnn"
        Which world model supplies exploit success probabilities.
    agent : optional pre-loaded MaskablePPO (skips loading ``agent_path``).
    progress : optional callback, called after every episode with a dict
        (episode, total, path, hops, reached, detected, steps). It only
        observes: results are identical with or without it. It may raise to
        stop the run early.

    Returns
    -------
    dict with keys:
        edge_frequency    : {(src, dst): float} normalised [0,1]
        node_frequency    : {node_id: float}
        top_paths         : list of {path, count, success_rate}
        total_unique_paths: int
        success_rate      : float
        n_episodes        : int
        policy_engine, transition_engine, detection_rate
    """
    from src.simulator.rule_based import (
        AttackSimulator, recommended_episode_limit, DEFAULT_MAX_ATTEMPTS, DEFAULT_DETECTION_PROB,
    )
    from src.simulator.transition_model import get_transition_model, normalize_engine

    transition_engine = normalize_engine(transition_engine)
    transition_model = get_transition_model(transition_engine)

    graph = load_topology(topology_path)
    cve_db = load_cve_database(cve_path)
    tag_graph(graph, cve_db)

    # Load agent if provided
    if agent is None and agent_path and Path(agent_path).exists():
        try:
            from sb3_contrib import MaskablePPO
            agent = MaskablePPO.load(agent_path, device="cpu")
        except Exception as e:
            print(f"[WARNING] Could not load agent: {e}. Using random policy.")
            agent = None

    _build_obs = _build_action_mask = None
    if agent is not None:
        try:
            # Only needed for the trained policy; keeps the backend usable
            # without gymnasium when no Red checkpoint is present.
            from src.envs.attacker_env import _build_obs, _build_action_mask
        except Exception as e:
            print(f"[WARNING] Could not import attacker env helpers: {e}. Using random policy.")
            agent = None

    node_order = sorted(graph.node_ids)
    policy_engine = "trained_red_agent" if agent is not None else "rule_based"
    max_steps = recommended_episode_limit(graph)
    max_attempts_per_target = DEFAULT_MAX_ATTEMPTS
    edge_counter: Counter = Counter()
    node_counter: Counter = Counter()
    path_counter: Counter = Counter()
    critical_paths: set = set()
    master = random.Random(seed)
    episode_seeds = [master.randint(0, 10**9) for _ in range(n_episodes)]
    successes = 0
    detections = 0

    for ep_index, ep_seed in enumerate(episode_seeds):
        g = graph.deep_copy()
        hops: List[tuple] = []
        reached = False
        sim = AttackSimulator(
            g,
            max_steps=max_steps,
            max_attempts_per_target=max_attempts_per_target,
            seed=ep_seed,
            transition_model=transition_model,
        )
        sim.reset()
        policy_rng = random.Random(ep_seed ^ 0x5F3759DF)
        if agent is not None:
            import torch
            torch.manual_seed(ep_seed)
        compromised = set(sim.compromised)
        path = sorted(compromised)
        done = False
        step = 0

        while not done and step < max_steps:
            candidates = sim.attackable_targets  # sorted -> reproducible
            if not candidates:
                break

            if agent is not None:
                mask = _build_action_mask(g, node_order, compromised, sim.exhausted_targets)
                action, _ = agent.predict(_build_obs(g, node_order), action_masks=mask, deterministic=False)
                action_nid = node_order[int(action)] if int(action) < len(node_order) else policy_rng.choice(candidates)
            else:
                action_nid = policy_rng.choice(candidates)

            before = set(sim.compromised)
            _, done = sim.step(action_nid)
            compromised = set(sim.compromised)
            newly = compromised - before

            for new_node in newly:
                # Record which previously-compromised nodes could have led here
                for prev_node in sorted(before):
                    if g.G.has_edge(prev_node, new_node):
                        edge_counter[(prev_node, new_node)] += 1
                if progress is not None:
                    # For the live view: the most recently taken node that links here.
                    src = next((p for p in reversed(path) if g.G.has_edge(p, new_node)), None)
                    if src is not None:
                        hops.append((src, new_node))
                node_counter[new_node] += 1
                path.append(new_node)

            if any(g.get_node(n).is_critical_asset for n in newly):
                successes += 1
                reached = True
                done = True
            step += 1

        detections += int(sim.detected)
        if progress is not None:
            progress({
                "episode": ep_index + 1,
                "total": n_episodes,
                "path": list(path),
                "hops": hops,
                "reached": reached,
                "detected": bool(sim.detected),
                "steps": step,
            })
        path_key = " → ".join(path)
        path_counter[path_key] += 1
        if any(g.get_node(n).is_critical_asset for n in path):
            critical_paths.add(path_key)

    # Normalise
    total = n_episodes
    edge_freq = {k: v / total for k, v in edge_counter.items()}
    node_freq = {k: v / total for k, v in node_counter.items()}

    requested_top_k = max(1, int(top_k_paths))
    total_unique_paths = len(path_counter)

    # Paths that reach a critical asset come first (most frequent first), then
    # the failed attempts. Otherwise the "top path" is usually just the entry
    # node of an attack that was detected or ran out of moves.
    ranked = sorted(
        path_counter.items(),
        key=lambda kv: (kv[0] not in critical_paths, -kv[1], kv[0]),
    )
    top_paths = [
        {
            "path": path_str,
            "count": count,
            "frequency": count / total,
            "reaches_critical_asset": path_str in critical_paths,
        }
        for path_str, count in ranked[:requested_top_k]
    ]

    return {
        "edge_frequency": {f"{s}||{t}": v for (s, t), v in
                           sorted(edge_freq.items(), key=lambda x: -x[1])},
        "node_frequency": dict(sorted(node_freq.items(), key=lambda x: -x[1])),
        "top_paths": top_paths,
        "top_paths_returned": len(top_paths),
        "total_unique_paths": total_unique_paths,
        "critical_unique_paths": len(critical_paths),
        "success_rate": successes / n_episodes,
        "successful_runs": successes,
        "failed_runs": max(0, n_episodes - successes),
        "evaluation_runs": n_episodes,
        "n_episodes": n_episodes,
        "max_steps_per_episode": max_steps,
        "max_attempts_per_target": max_attempts_per_target,
        "policy_engine": policy_engine,
        "transition_engine": transition_engine,
        "detection_prob": DEFAULT_DETECTION_PROB,
        "detected_runs": detections,
        "detection_rate": detections / max(1, n_episodes),
    }


def save_analysis(results: dict, output_path: str):
    Path(output_path).parent.mkdir(parents=True, exist_ok=True)
    with open(output_path, "w") as f:
        json.dump(results, f, indent=2)
