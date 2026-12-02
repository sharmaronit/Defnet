"""
benchmark_patch_ranking.py — Does simulation-ranked patching beat CVSS?

For every topology and ranking seed:
  1. Rank all (node, CVE) patches five ways:
       cvss        — highest CVSS first (the industry default)
       cvss_critical_first — CVEs on critical assets first, then by CVSS
                     (what a sensible admin does without a simulator)
       rule_based  — patch optimizer with the rule-based world model
       gnn         — patch optimizer with the learned GNN world model
       random      — random order (sanity floor)
  2. Apply each ranking's top-k patches (k = 1, 3, 5).
  3. Measure attack success on HELD-OUT episodes (different seed) under the
     rule-based game, with the random attacker.

Two scenarios:
  all_patchable          — every CVE may be patched.
  critical_unpatchable   — CVEs on critical assets cannot be patched (legacy
                           system, no vendor fix). Tests whether the ranking
                           finds the bottleneck patches on the attack paths.

Caveat (reported in the output): the ground-truth game is the rule-based
simulator, so the rule-based ranking is evaluated on its own model. The GNN
ranking only sees the game through what it learned, so it measures how well
the learned world model transfers into patch decisions.

Usage:
    python -m src.analysis.benchmark_patch_ranking --seeds 11 42 73 --episodes 2000
"""

from __future__ import annotations

import argparse
import json
import random
import statistics
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Tuple

import torch  # noqa: F401  (must be imported before sklearn on Windows)

from src.analysis.patch_optimizer import compute_patch_impact, run_attack_episodes
from src.graph.cve_tagger import load_cve_database, tag_graph
from src.graph.topology_loader import load_topology
from src.simulator.rule_based import DEFAULT_DETECTION_PROB, DEFAULT_MAX_ATTEMPTS
from src.simulator.transition_model import gnn_checkpoint_available

TOPOLOGIES = ("small_office_10n", "enterprise_20n", "cloud_hybrid_30n")
KS = (1, 3, 5)
SCENARIOS = ("all_patchable", "critical_unpatchable")
METHODS = ("cvss", "cvss_critical_first", "rule_based", "gnn", "random")


def _tagged(topology_path: str, cve_path: str):
    g = load_topology(topology_path)
    tag_graph(g, load_cve_database(cve_path))
    return g


def _apply(graph, patches: List[Tuple[str, str]]):
    g = graph.deep_copy()
    for nid, cve_id in patches:
        node = g.get_node(nid)
        node.vulnerabilities = [v for v in node.vulnerabilities if v.cve_id != cve_id]
    return g


def _rate(graph, n: int, seed: int) -> float:
    out = run_attack_episodes(graph, n, seed=seed)
    return sum(out) / len(out)


def run_benchmark(seeds: List[int], n_eval_episodes: int, n_eval_per_patch: int,
                  cve_path: str, topo_dir: str, engines: List[str]) -> Dict:
    rows = []
    for topo in TOPOLOGIES:
        topo_path = str(Path(topo_dir) / f"{topo}.json")
        graph = _tagged(topo_path, cve_path)
        all_patches = [(n.node_id, v.cve_id, float(v.cvss_score)) for n in graph.nodes for v in n.vulnerabilities]
        critical = set(graph.critical_assets)
        for seed in seeds:
            eval_seed = seed + 100_003          # held-out episodes
            baseline = _rate(graph, n_eval_episodes, eval_seed)
            rankings: Dict[str, List[Tuple[str, str]]] = {
                "cvss": [(n, c) for n, c, _ in sorted(all_patches, key=lambda x: (-x[2], x[0], x[1]))],
                "cvss_critical_first": [(n, c) for n, c, _ in sorted(
                    all_patches, key=lambda x: (x[0] not in critical, -x[2], x[0], x[1]))],
            }
            rnd = random.Random(seed)
            shuffled = [(n, c) for n, c, _ in all_patches]
            rnd.shuffle(shuffled)
            rankings["random"] = shuffled
            timings = {}
            for engine in engines:
                t0 = time.time()
                ranked = compute_patch_impact(
                    topo_path, cve_path, agent_path=None, n_baseline=50,
                    n_eval_per_patch=n_eval_per_patch, seed=seed, verbose=False,
                    transition_engine=engine,
                )
                timings[engine] = round(time.time() - t0, 1)
                rankings[engine] = [(r["node_id"], r["cve_id"]) for r in ranked]

            for scenario in SCENARIOS:
              for method, full_ranking in rankings.items():
                # Single-patch impacts are measured independently, so dropping
                # unpatchable items keeps the remaining order valid.
                ranking = full_ranking if scenario == "all_patchable" else [
                    (n, c) for n, c in full_ranking if n not in critical]
                for k in KS:
                    rate = _rate(_apply(graph, ranking[:k]), n_eval_episodes, eval_seed)
                    rows.append({
                        "scenario": scenario,
                        "topology": topo, "seed": seed, "method": method, "k": k,
                        "baseline_success": baseline, "patched_success": rate,
                        "reduction_pp": round((baseline - rate) * 100, 2),
                        "relative_reduction": round((baseline - rate) / baseline, 4) if baseline else 0.0,
                        "patches": ranking[:k],
                        "ranking_seconds": timings.get(method),
                    })
            print(f"[{topo} seed={seed}] baseline={baseline:.3f} "
                  + " ".join(f"{m}@3={next(r['patched_success'] for r in rows if r['topology']==topo and r['seed']==seed and r['method']==m and r['k']==3 and r['scenario']=='critical_unpatchable'):.3f}" for m in rankings),
                  flush=True)
    return {"rows": rows, "summary": summarize(rows)}


def summarize(rows: List[Dict]) -> List[Dict]:
    out = []
    keys = sorted({(r["scenario"], r["topology"], r["method"], r["k"]) for r in rows})
    for scenario, topo, method, k in keys:
        sel = [r for r in rows if r["scenario"] == scenario and r["topology"] == topo
               and r["method"] == method and r["k"] == k]
        red = [r["reduction_pp"] for r in sel]
        out.append({
            "scenario": scenario, "topology": topo, "method": method, "k": k, "n_seeds": len(sel),
            "baseline_success_mean": round(statistics.mean(r["baseline_success"] for r in sel), 4),
            "patched_success_mean": round(statistics.mean(r["patched_success"] for r in sel), 4),
            "reduction_pp_mean": round(statistics.mean(red), 2),
            "reduction_pp_std": round(statistics.stdev(red), 2) if len(red) > 1 else 0.0,
        })
    return out


def to_markdown(result: Dict) -> str:
    meta = result["meta"]
    lines = [
        "# Patch-ranking benchmark: CVSS vs simulation (rule-based / GNN)",
        "",
        f"Generated {meta['generated_at']}. Seeds {meta['seeds']}, {meta['n_eval_episodes']} held-out "
        f"episodes per measurement, {meta['n_eval_per_patch']} paired episodes per candidate patch. "
        f"Random attacker; detection probability {meta['detection_prob']}, {meta['max_attempts']} attempts per target.",
        "",
        "Numbers are attack-success reduction in percentage points (mean ± std across seeds) after "
        "applying each method's top-k patches. Higher is better.",
        "",
        "> Ground truth is the rule-based simulator, so the rule-based ranking is scored on its own model. "
        "The GNN column shows how well the learned world model's rankings transfer.",
        "",
    ]
    methods = [m for m in METHODS if any(x["method"] == m for x in result["summary"])]
    titles = {
        "all_patchable": "Scenario A: every CVE can be patched",
        "critical_unpatchable": "Scenario B: critical assets cannot be patched (find the bottleneck)",
    }
    for scenario in SCENARIOS:
        lines += [f"## {titles[scenario]}", ""]
        for topo in TOPOLOGIES:
            sel = [x for x in result["summary"] if x["topology"] == topo and x["scenario"] == scenario]
            if not sel:
                continue
            base = sel[0]["baseline_success_mean"]
            lines += [f"### {topo} (baseline attack success {base*100:.1f}%)", "",
                      "| k | " + " | ".join(methods) + " |", "|---|" + "---|" * len(methods)]
            for k in KS:
                cells = []
                for m in methods:
                    x = next(y for y in sel if y["method"] == m and y["k"] == k)
                    cells.append(f"{x['reduction_pp_mean']:.1f} ± {x['reduction_pp_std']:.1f}")
                lines.append(f"| {k} | " + " | ".join(cells) + " |")
            lines.append("")
    return "\n".join(lines)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--seeds", type=int, nargs="+", default=[11, 42, 73])
    ap.add_argument("--episodes", type=int, default=2000, help="held-out episodes per measurement")
    ap.add_argument("--eval_per_patch", type=int, default=150)
    ap.add_argument("--cve_path", default="data/cve/cve_dataset.json")
    ap.add_argument("--topo_dir", default="data/topologies")
    ap.add_argument("--output", default="reports/benchmark_patch_ranking.json")
    args = ap.parse_args()

    engines = ["rule_based"] + (["gnn"] if gnn_checkpoint_available() else [])
    result = run_benchmark(args.seeds, args.episodes, args.eval_per_patch, args.cve_path, args.topo_dir, engines)
    result["meta"] = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "seeds": args.seeds, "n_eval_episodes": args.episodes, "n_eval_per_patch": args.eval_per_patch,
        "engines": engines, "policy": "random_attacker",
        "detection_prob": DEFAULT_DETECTION_PROB, "max_attempts": DEFAULT_MAX_ATTEMPTS,
    }
    out = Path(args.output)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, indent=2), encoding="utf-8")
    md = to_markdown(result)
    out.with_suffix(".md").write_text(md, encoding="utf-8")
    print(md)


if __name__ == "__main__":
    main()
