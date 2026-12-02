"""
train_gnn.py — Train the GraphSAGE world model against the *current* simulator.

What the model learns
---------------------
P(attacked node becomes compromised | graph state, attacked node) for a first
attempt — exactly the quantity ``AttackSimulator`` needs from a transition
engine (see ``src/simulator/transition_model.py``).

Why this script was rewritten (Dec 2026)
----------------------------------------
* The March checkpoint was trained on an older simulator and predicted ~80%
  success where the current simulator gives ~35% (badly miscalibrated).
* Its loss/AUC covered *all* nodes, most of which just keep their current
  state — that inflated AUC without measuring attack prediction.
* It never saw patched / isolated nodes or removed CVEs, which is exactly
  what the patch optimizer and the Blue agent produce.

Pipeline
--------
1. Build many variants of each topology (firewall flips, permission changes,
   removed CVEs, patched and isolated nodes).
2. Roll out random attackers; record every *first* attempt as one sample:
   features via ``to_pyg`` (identical to inference) + success label.
3. Hold out one topology (default: cloud_hybrid_30n) to measure
   generalisation: AUC, Brier score and calibration of the attacked-node
   probability, compared with the rule-based probability (the best possible
   reference, since it generated the labels).
4. Retrain on all topologies and save ``checkpoints/gnn_world_model.pt``
   plus a model card ``checkpoints/gnn_world_model.json`` with the metrics.

Usage:
    python -m src.training.train_gnn --epochs 25
"""

from __future__ import annotations

# torch must be imported before scikit-learn on Windows (DLL init order).
import torch  # noqa: E402  isort: skip

import argparse
import json
import random
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Tuple

import numpy as np
import torch.nn.functional as F

from src.graph.cve_tagger import load_cve_database, tag_graph
from src.graph.network_graph import NetworkGraph
from src.graph.pyg_converter import to_pyg
from src.graph.topology_loader import load_topology
from src.models.gnn_world_model import build_world_model, model_feature_set
from src.simulator.rule_based import AttackSimulator

PROJECT_ROOT = Path(__file__).resolve().parents[2]
PERMISSIONS = ["read", "write", "admin"]


# ---------------------------------------------------------------------------
# Data generation
# ---------------------------------------------------------------------------

class Variant:
    """A topology variant: structural edits + defender state applied after reset."""

    def __init__(self, graph: NetworkGraph, patched: List[str], isolated: List[str], name: str):
        self.graph = graph
        self.patched = patched
        self.isolated = isolated
        self.name = name

    def apply_defender_state(self):
        for nid in self.patched:
            node = self.graph.get_node(nid)
            node.vulnerabilities = []
            node.is_patched = True
        for nid in self.isolated:
            self.graph.get_node(nid).is_isolated = True


def make_variants(base: NetworkGraph, cve_db, n_variants: int, rng: random.Random, name: str) -> List[Variant]:
    variants = []
    for k in range(n_variants):
        g = base.deep_copy()
        tag_graph(g, cve_db)
        if k == 0:
            variants.append(Variant(g, [], [], f"{name}#base"))
            continue
        edges = g.edges
        for e in edges:
            if rng.random() < 0.12:
                e.has_firewall = not e.has_firewall
            if rng.random() < 0.08:
                e.permission_level = rng.choice(PERMISSIONS)
        # Remove individual CVEs (what the patch optimizer does)
        for node in g.nodes:
            if node.vulnerabilities and rng.random() < 0.2:
                drop = rng.choice(node.vulnerabilities)
                node.vulnerabilities = [v for v in node.vulnerabilities if v.cve_id != drop.cve_id]
        protected = set(g.entry_points) | set(g.critical_assets)
        candidates = [n.node_id for n in g.nodes if n.node_id not in protected]
        patched = rng.sample(candidates, k=min(len(candidates), rng.choice([0, 0, 1, 2, 3])))
        iso_pool = [c for c in candidates if c not in patched]
        isolated = rng.sample(iso_pool, k=min(len(iso_pool), rng.choice([0, 0, 0, 1, 2])))
        variants.append(Variant(g, patched, isolated, f"{name}#v{k}"))
    return variants


def collect_samples(variant: Variant, n_episodes: int, rng: random.Random, feature_set: str = "v2", max_steps: int = 40):
    """Return list of (x, edge_index, edge_attr, target_idx, label, rule_p)."""
    g = variant.graph
    samples = []
    for _ in range(n_episodes):
        sim = AttackSimulator(g, max_steps=max_steps, max_attempts_per_target=1, seed=rng.randint(0, 10**9), detection_prob=0.0)
        sim.reset()
        variant.apply_defender_state()
        for _step in range(max_steps):
            fresh = [
                nid for nid in sim.reachable_targets
                if nid not in sim._attempts_by_target and not g.get_node(nid).is_patched
            ]
            if not fresh:
                break
            target = rng.choice(sorted(fresh))
            data = to_pyg(g, attacked_node_id=target, feature_set=feature_set)
            rule_p = sim._best_compromise_probability(target, 0)
            _, done = sim.step(target)
            label = 1.0 if target in sim.compromised else 0.0
            samples.append((
                data.x.numpy().astype(np.float32),
                data.edge_index.numpy().astype(np.int64),
                data.edge_attr.numpy().astype(np.float32),
                data.node_ids.index(target),
                label,
                rule_p,
            ))
            if done:
                break
    return samples


def build_dataset(topology_names: List[str], cve_db, n_variants: int, episodes_per_variant: int, seed: int, feature_set: str):
    rng = random.Random(seed)
    out: Dict[str, list] = {}
    for name in topology_names:
        base = load_topology(str(PROJECT_ROOT / "data" / "topologies" / f"{name}.json"))
        samples = []
        for variant in make_variants(base, cve_db, n_variants, rng, name):
            samples.extend(collect_samples(variant, episodes_per_variant, rng, feature_set))
        out[name] = samples
        print(f"  {name}: {len(samples):,} first-attempt samples "
              f"(success rate {np.mean([s[4] for s in samples]):.3f})")
    return out


# ---------------------------------------------------------------------------
# Batching / training
# ---------------------------------------------------------------------------

def make_batch(samples, idxs, device):
    xs, eis, eas, tgt, ys = [], [], [], [], []
    offset = 0
    for i in idxs:
        x, ei, ea, t, y, _ = samples[i]
        xs.append(torch.from_numpy(x))
        eis.append(torch.from_numpy(ei) + offset)
        eas.append(torch.from_numpy(ea))
        tgt.append(offset + t)
        ys.append(y)
        offset += x.shape[0]
    return (
        torch.cat(xs).to(device),
        torch.cat(eis, dim=1).to(device),
        torch.cat(eas).to(device),
        torch.tensor(tgt, dtype=torch.long, device=device),
        torch.tensor(ys, dtype=torch.float, device=device),
    )


def forward(model, x, ei, ea):
    if getattr(model, "uses_edge_attr", False):
        return model(x, ei, ea)
    return model(x, ei)


def predict(model, samples, device, batch_size=512) -> np.ndarray:
    model.eval()
    preds = []
    with torch.no_grad():
        for start in range(0, len(samples), batch_size):
            idxs = range(start, min(start + batch_size, len(samples)))
            x, ei, ea, tgt, _ = make_batch(samples, idxs, device)
            preds.append(forward(model, x, ei, ea).squeeze(-1)[tgt].cpu().numpy())
    return np.concatenate(preds) if preds else np.zeros(0)


def metrics(samples, preds) -> dict:
    from sklearn.metrics import brier_score_loss, roc_auc_score

    y = np.array([s[4] for s in samples])
    rule = np.array([s[5] for s in samples])
    out = {
        "n_samples": int(len(y)),
        "actual_success_rate": round(float(y.mean()), 4),
        "gnn_mean_prediction": round(float(preds.mean()), 4),
        "rule_mean_prediction": round(float(rule.mean()), 4),
        "gnn_auc": round(float(roc_auc_score(y, preds)), 4),
        "rule_auc": round(float(roc_auc_score(y, rule)), 4),
        "gnn_brier": round(float(brier_score_loss(y, preds)), 4),
        "rule_brier": round(float(brier_score_loss(y, rule)), 4),
        "gnn_vs_rule_mae": round(float(np.abs(preds - rule).mean()), 4),
    }
    # Expected calibration error (10 bins)
    bins = np.linspace(0, 1, 11)
    ece = 0.0
    for lo, hi in zip(bins[:-1], bins[1:]):
        sel = (preds >= lo) & (preds < hi if hi < 1 else preds <= hi)
        if sel.any():
            ece += sel.mean() * abs(preds[sel].mean() - y[sel].mean())
    out["gnn_ece"] = round(float(ece), 4)
    return out


def train_model(arch, train_samples, val_samples, epochs, batch_size, lr, hidden_dim, device, seed):
    torch.manual_seed(seed)
    model = build_world_model(arch, hidden_channels=hidden_dim).to(device)
    opt = torch.optim.Adam(model.parameters(), lr=lr, weight_decay=1e-5)
    sched = torch.optim.lr_scheduler.CosineAnnealingLR(opt, T_max=epochs)
    rng = np.random.default_rng(seed)
    best_state, best_brier = None, float("inf")

    for epoch in range(1, epochs + 1):
        model.train()
        order = rng.permutation(len(train_samples))
        total, n = 0.0, 0
        for start in range(0, len(order), batch_size):
            idxs = order[start:start + batch_size]
            if len(idxs) < 2:
                continue
            x, ei, ea, tgt, y = make_batch(train_samples, idxs, device)
            p = forward(model, x, ei, ea).squeeze(-1)[tgt].clamp(1e-6, 1 - 1e-6)
            loss = F.binary_cross_entropy(p, y)
            opt.zero_grad()
            loss.backward()
            opt.step()
            total += loss.item()
            n += 1
        sched.step()
        if val_samples:
            m = metrics(val_samples, predict(model, val_samples, device))
            flag = ""
            if m["gnn_brier"] < best_brier:
                best_brier = m["gnn_brier"]
                best_state = {k: v.detach().clone() for k, v in model.state_dict().items()}
                flag = " *"
            print(f"  epoch {epoch:3d} loss={total / max(n, 1):.4f} val_auc={m['gnn_auc']:.4f} "
                  f"val_brier={m['gnn_brier']:.4f} (rule {m['rule_brier']:.4f}){flag}")
        else:
            print(f"  epoch {epoch:3d} loss={total / max(n, 1):.4f}")
    if best_state is not None:
        model.load_state_dict(best_state)
    return model


def split(samples, frac, seed):
    idx = np.random.default_rng(seed).permutation(len(samples))
    cut = int(len(samples) * frac)
    return [samples[i] for i in idx[cut:]], [samples[i] for i in idx[:cut]]


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main(args):
    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    torch.set_num_threads(args.threads)
    print(f"Device: {device}")
    cve_db = load_cve_database(str(PROJECT_ROOT / args.cve_path))
    topologies = [t.strip() for t in args.topologies.split(",") if t.strip()]

    t0 = time.time()
    print("Generating first-attempt samples from the current simulator...")
    feature_set = model_feature_set(args.arch)
    print(f"Architecture: {args.arch}  feature set: {feature_set}")
    data = build_dataset(topologies, cve_db, args.variants, args.episodes_per_variant, args.seed, feature_set)
    print(f"Data generation took {time.time() - t0:.0f}s")

    card = {
        "created_at": datetime.now(timezone.utc).isoformat(),
        "arch": args.arch,
        "feature_set": feature_set,
        "hidden_dim": args.hidden_dim,
        "target": "P(attacked node compromised on first attempt)",
        "topologies": topologies,
        "variants_per_topology": args.variants,
        "episodes_per_variant": args.episodes_per_variant,
        "epochs": args.epochs,
        "seed": args.seed,
    }

    # ---- 1) Generalisation check on a held-out topology ----
    if args.holdout and args.holdout in data and len(topologies) > 1:
        print(f"\n[1/2] Held-out evaluation: train without {args.holdout}")
        train_pool = [s for name in topologies if name != args.holdout for s in data[name]]
        tr, va = split(train_pool, 0.1, args.seed)
        model = train_model(args.arch, tr, va, args.epochs, args.batch_size, args.lr, args.hidden_dim, device, args.seed)
        held = metrics(data[args.holdout], predict(model, data[args.holdout], device))
        print(f"  Held-out {args.holdout}: {json.dumps(held)}")
        card["holdout_topology"] = args.holdout
        card["holdout_metrics"] = held

    # ---- 2) Final model on all topologies ----
    print("\n[2/2] Final model on all topologies")
    all_samples = [s for name in topologies for s in data[name]]
    tr, te = split(all_samples, 0.1, args.seed + 1)
    model = train_model(args.arch, tr, te, args.epochs, args.batch_size, args.lr, args.hidden_dim, device, args.seed)
    test = metrics(te, predict(model, te, device))
    per_topo = {}
    te_ids = {id(s) for s in te}
    for name in topologies:
        subset = [s for s in data[name] if id(s) in te_ids]
        if len(subset) > 20:
            per_topo[name] = metrics(subset, predict(model, subset, device))
    print(f"  Test (in-distribution): {json.dumps(test)}")
    card["test_metrics"] = test
    card["test_metrics_by_topology"] = per_topo

    out = PROJECT_ROOT / args.output
    out.parent.mkdir(parents=True, exist_ok=True)
    torch.save({k: v.cpu() for k, v in model.state_dict().items()}, out)
    out.with_suffix(".json").write_text(json.dumps(card, indent=2), encoding="utf-8")
    print(f"\nSaved model to {out}")
    print(f"Saved model card to {out.with_suffix('.json')}")
    print(f"Total time {time.time() - t0:.0f}s")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Train the GNN world model (attacked-node success probability)")
    parser.add_argument("--topologies", default="small_office_10n,enterprise_20n,cloud_hybrid_30n")
    parser.add_argument("--holdout", default="cloud_hybrid_30n")
    parser.add_argument("--cve_path", default="data/cve/cve_dataset.json")
    parser.add_argument("--output", default="checkpoints/gnn_world_model.pt")
    parser.add_argument("--arch", default="edge", choices=["edge", "sage", "gat", "gcn"])
    parser.add_argument("--variants", default=12, type=int)
    parser.add_argument("--episodes_per_variant", default=300, type=int)
    parser.add_argument("--epochs", default=25, type=int)
    parser.add_argument("--batch_size", default=256, type=int)
    parser.add_argument("--hidden_dim", default=64, type=int)
    parser.add_argument("--lr", default=2e-3, type=float)
    parser.add_argument("--threads", default=4, type=int)
    parser.add_argument("--seed", default=42, type=int)
    main(parser.parse_args())
