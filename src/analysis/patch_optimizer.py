"""
patch_optimizer.py — THE USP: computes which single patch blocks the most attacks.

For each CVE on each node:
  1. Temporarily remove that CVE from the graph
  2. Run the trained Red agent on the patched graph (n_eval episodes)
  3. Compute success_rate_delta = baseline_rate - patched_rate
  4. Rank by simulation impact vs CVSS score

Output shows:
  - CVSS rank vs Simulation rank (the divergence = the USP claim)
  - "Patching node X blocks Y% of attacks — 6× more effective than CVSS priority"

Usage:
    python -m src.analysis.patch_optimizer \
        --topology data/topologies/enterprise_20n.json \
        --cve_path data/cve/cve_dataset.json \
        --agent checkpoints/red_agent.zip \
        --output reports/patch_analysis.json
"""

from __future__ import annotations
import argparse
import copy
import json
from pathlib import Path
from typing import List, Dict, Optional
from tqdm import tqdm

import numpy as np

from src.graph.network_graph import NetworkGraph
from src.graph.topology_loader import load_topology
from src.graph.cve_tagger import load_cve_database, tag_graph


# ---------------------------------------------------------------------------
# Agent evaluation helper
# ---------------------------------------------------------------------------

def run_attack_episodes(
    graph: NetworkGraph,
    n_episodes: int,
    seed: int = 42,
    agent=None,
    transition_model=None,
    max_steps: Optional[int] = None,
) -> List[bool]:
    """
    Run ``n_episodes`` attacks on an already-tagged ``graph``.

    Returns one bool per episode (True = a critical asset was reached).

    * The graph is deep-copied per episode but **never re-tagged**, so any
      CVEs removed by the caller (a simulated patch) stay removed.
    * Episode ``i`` always uses the same random seeds for a given ``seed``,
      so evaluating a baseline and a patched graph with the same ``seed``
      gives paired episodes (common random numbers): the difference between
      them reflects the patch, not sampling noise.
    * ``agent`` is a MaskablePPO Red policy, or None for the random
      rule-based attacker. ``transition_model`` swaps the success model.
    """
    import random
    from src.simulator.rule_based import AttackSimulator, recommended_episode_limit, DEFAULT_MAX_ATTEMPTS

    build_obs = build_mask = None
    if agent is not None:
        from src.envs.attacker_env import _build_obs as build_obs, _build_action_mask as build_mask
        import torch

    node_order = sorted(graph.node_ids)
    n_real = len(node_order)
    max_steps = max_steps or recommended_episode_limit(graph)
    master = random.Random(seed)
    episode_seeds = [master.randint(0, 10**9) for _ in range(n_episodes)]

    outcomes: List[bool] = []
    for ep_seed in episode_seeds:
        g = graph.deep_copy()
        sim = AttackSimulator(
            g,
            max_steps=max_steps,
            max_attempts_per_target=DEFAULT_MAX_ATTEMPTS,
            seed=ep_seed,
            transition_model=transition_model,
        )
        sim.reset()
        policy_rng = random.Random(ep_seed ^ 0x5F3759DF)
        if agent is not None:
            torch.manual_seed(ep_seed)
        compromised = set(sim.compromised)
        success = False

        for _ in range(max_steps):
            if agent is not None:
                mask = build_mask(g, node_order, compromised, sim.exhausted_targets)
                if not mask.any():
                    break
                action, _ = agent.predict(build_obs(g, node_order), action_masks=mask, deterministic=False)
                action_nid = node_order[int(action)] if int(action) < n_real else node_order[0]
            else:
                candidates = sim.attackable_targets
                if not candidates:
                    break
                action_nid = policy_rng.choice(candidates)
            _, done = sim.step(action_nid)
            compromised = set(sim.compromised)
            if any(g.get_node(n).is_critical_asset for n in compromised):
                success = True
                break
            if done:
                break
        outcomes.append(success)
    return outcomes


def evaluate_agent_success_rate(
    agent,
    graph: NetworkGraph,
    cve_db: list = None,
    n_episodes: int = 100,
    seed: int = 42,
    transition_model=None,
) -> float:
    """Backwards-compatible wrapper: fraction of episodes reaching a critical asset.

    ``cve_db`` is accepted for compatibility but no longer used: re-tagging
    here used to silently undo the patch being evaluated.
    """
    outcomes = run_attack_episodes(graph, n_episodes, seed=seed, agent=agent, transition_model=transition_model)
    return sum(outcomes) / max(1, len(outcomes))


def evaluate_patch_orders(
    topology_path: str,
    cve_path: str,
    orders: Dict[str, List[tuple]],
    ks: List[int],
    n_episodes: int = 150,
    seed: int = 42,
    agent_path: Optional[str] = None,
    transition_engine: str = "rule_based",
) -> Dict:
    """
    What-if curves: for each named patch order, apply its first k patches
    *together* and measure attack success on the same paired episodes.

    Unlike the per-patch ``simulation_impact``, this accounts for overlap
    between patches. ``orders`` maps a name to a list of (node_id, cve_id);
    k = 0 is the unpatched baseline.
    """
    from src.simulator.transition_model import get_transition_model, normalize_engine

    transition_model = get_transition_model(normalize_engine(transition_engine))
    graph = load_topology(topology_path)
    tag_graph(graph, load_cve_database(cve_path))
    agent = _load_agent(agent_path)

    def rate(patches: List[tuple]) -> float:
        g = graph.deep_copy()
        for node_id, cve_id in patches:
            node = g.get_node(node_id)
            node.vulnerabilities = [v for v in node.vulnerabilities if v.cve_id != cve_id]
        out = run_attack_episodes(g, n_episodes, seed=seed, agent=agent, transition_model=transition_model)
        return sum(out) / max(1, len(out))

    baseline = rate([])
    curves: Dict[str, List[Dict]] = {}
    for name, order in orders.items():
        points = [{"k": 0, "success_rate": round(baseline, 4)}]
        for k in sorted(set(k for k in ks if 0 < k <= len(order))):
            points.append({"k": k, "success_rate": round(rate(order[:k]), 4)})
        curves[name] = points
    return {"curves": curves, "n_episodes": n_episodes, "policy_engine": "trained_red_agent" if agent is not None else "random_attacker"}


def _load_agent(agent_path: Optional[str]):
    if not agent_path or not Path(agent_path).exists():
        return None
    try:
        from sb3_contrib import MaskablePPO
        return MaskablePPO.load(agent_path, device="cpu")
    except Exception as exc:  # incompatible / corrupt checkpoint
        print(f"[WARNING] Could not load Red agent {agent_path}: {exc}. Using random attacker.")
        return None


# ---------------------------------------------------------------------------
# Core optimizer
# ---------------------------------------------------------------------------

def compute_patch_impact(
    topology_path: str,
    cve_path: str,
    agent_path: Optional[str] = None,
    n_baseline: int = 500,
    n_eval_per_patch: int = 100,
    seed: int = 42,
    verbose: bool = True,
    transition_engine: str = "rule_based",
    agent=None,
) -> List[Dict]:
    """
    Main patch optimizer.

    For each (node, CVE) the CVE is removed and the same ``n_eval_per_patch``
    paired episodes are replayed. ``simulation_impact`` is the paired drop in
    attack success; ``impact_std_error`` is its standard error.

    Returns
    -------
    list of dict, sorted by simulation_impact descending:
        node_id, cve_id, cvss_score, cvss_rank,
        baseline_success_rate, patched_success_rate,
        simulation_impact, impact_std_error, simulation_rank,
        policy_engine, transition_engine
    """
    from src.simulator.transition_model import get_transition_model, normalize_engine

    transition_engine = normalize_engine(transition_engine)
    transition_model = get_transition_model(transition_engine)

    graph = load_topology(topology_path)
    cve_db = load_cve_database(cve_path)
    tag_graph(graph, cve_db)

    if agent is None:
        agent = _load_agent(agent_path)
    policy_engine = "trained_red_agent" if agent is not None else "random_attacker"

    if verbose:
        print(f"Policy: {policy_engine}   Transition engine: {transition_engine}")
        print(f"Computing baseline ({n_baseline} episodes)...")

    n_pair = max(1, int(n_eval_per_patch))
    headline_rate = evaluate_agent_success_rate(
        agent, graph, n_episodes=n_baseline, seed=seed, transition_model=transition_model
    )
    paired_baseline = run_attack_episodes(graph, n_pair, seed=seed, agent=agent, transition_model=transition_model)
    baseline_rate = sum(paired_baseline) / n_pair

    if verbose:
        print(f"Baseline attack success rate: {headline_rate*100:.1f}% ({n_baseline} episodes)")
        print("Computing per-patch impact...")

    results = []
    all_cves = []

    for node in graph.nodes:
        for cve in node.vulnerabilities:
            all_cves.append((node.node_id, cve))

    if verbose:
        iterator = tqdm(all_cves, desc="Evaluating patches")
    else:
        iterator = all_cves

    for node_id, cve in iterator:
        # Create patched copy: remove this CVE from this node
        patched_graph = graph.deep_copy()
        pnode = patched_graph.get_node(node_id)
        pnode.vulnerabilities = [v for v in pnode.vulnerabilities if v.cve_id != cve.cve_id]

        patched = run_attack_episodes(
            patched_graph, n_pair, seed=seed, agent=agent, transition_model=transition_model
        )
        patched_rate = sum(patched) / n_pair
        diffs = np.array(paired_baseline, dtype=float) - np.array(patched, dtype=float)
        impact = float(diffs.mean())
        impact_se = float(diffs.std(ddof=1) / np.sqrt(n_pair)) if n_pair > 1 else 0.0

        results.append({
            "node_id": node_id,
            "cve_id": cve.cve_id,
            "node_type": patched_graph.get_node(node_id).node_type,
            "is_critical_asset": patched_graph.get_node(node_id).is_critical_asset,
            "cvss_score": cve.cvss_score,
            "cvss_severity": cve.severity_label,
            "attack_vector": cve.attack_vector,
            "baseline_success_rate": round(baseline_rate, 4),
            "patched_success_rate": round(patched_rate, 4),
            "simulation_impact": round(impact, 4),
            "impact_std_error": round(impact_se, 4),
            "simulation_rank": None,    # filled below
            "cvss_rank": None,          # filled below
            "description": (cve.description or "")[:120],
            "headline_baseline_success_rate": round(headline_rate, 4),
            "paired_episodes": n_pair,
            "policy_engine": policy_engine,
            "transition_engine": transition_engine,
        })

    # ---- Assign simulation ranks (ties broken by CVSS, then id, for stability) ----
    results.sort(key=lambda x: (-x["simulation_impact"], -x["cvss_score"], x["node_id"], x["cve_id"]))
    for i, r in enumerate(results):
        r["simulation_rank"] = i + 1

    # ---- Assign CVSS ranks ----
    results_by_cvss = sorted(results, key=lambda x: -x["cvss_score"])
    for i, r in enumerate(results_by_cvss):
        r["cvss_rank"] = i + 1

    # ---- Re-sort by simulation rank ----
    results.sort(key=lambda x: x["simulation_rank"])

    if verbose:
        print(f"\n{'='*70}")
        print("TOP 5 PATCH RECOMMENDATIONS (by Simulation Impact):")
        print(f"{'='*70}")
        print(f"{'Rank':>4}  {'Node':25s}  {'CVE':18s}  {'CVSS Rank':>9}  {'Impact':>8}")
        print("-" * 70)
        for r in results[:5]:
            print(f"{r['simulation_rank']:>4}  {r['node_id']:25s}  {r['cve_id']:18s}  "
                  f"{r['cvss_rank']:>9}  {r['simulation_impact']*100:>7.1f}%")
        print(f"\nBaseline: {baseline_rate*100:.1f}% attack success")
        print(f"Top fix: Patching '{results[0]['node_id']}' drops success to "
              f"{results[0]['patched_success_rate']*100:.1f}% "
              f"({results[0]['simulation_impact']*100:.1f}pp reduction)")

    return results


def save_results(results: list, output_path: str):
    Path(output_path).parent.mkdir(parents=True, exist_ok=True)
    with open(output_path, "w") as f:
        json.dump(results, f, indent=2)
    print(f"Patch analysis saved to {output_path}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--topology",   default="data/topologies/enterprise_20n.json")
    parser.add_argument("--cve_path",   default="data/cve/cve_dataset.json")
    parser.add_argument("--agent",      default="checkpoints/red_agent.zip")
    parser.add_argument("--output",     default="reports/patch_analysis.json")
    parser.add_argument("--baseline",   default=500, type=int)
    parser.add_argument("--eval",       default=100, type=int)
    parser.add_argument("--engine",     default="rule_based", choices=["rule_based", "gnn"])
    args = parser.parse_args()

    results = compute_patch_impact(
        topology_path=args.topology,
        cve_path=args.cve_path,
        agent_path=args.agent,
        n_baseline=args.baseline,
        n_eval_per_patch=args.eval,
        verbose=True,
        transition_engine=args.engine,
    )
    save_results(results, args.output)
