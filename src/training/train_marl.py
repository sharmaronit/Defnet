"""
train_marl.py — Alternating self-play: Red vs Blue against FROZEN opponents.

Each round:
  - Snapshot Blue; train Red for N steps with that frozen Blue defending
    after every Red move (AttackerEnv(defender_policy=...)).
  - Snapshot Red; train Blue for N steps against that frozen Red
    (DefenderEnv(attacker_policy=...)).
  - Evaluate on fixed seeds: trained Red vs trained Blue, plus each agent
    against a scripted opponent (no defender / random attacker) so the
    arms race can be separated from plain improvement.

Usage:
    python -m src.training.train_marl \
        --topology data/topologies/enterprise_20n.json \
        --cve_path data/cve/cve_dataset.json \
        --red_start checkpoints/red_agent.zip \
        --blue_start checkpoints/blue_agent.zip \
        --output_dir checkpoints/marl
"""

from __future__ import annotations
import argparse
import json
import random
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

# Fix sys.path for absolute imports (Windows-compatible)
project_root = Path(__file__).parent.parent.parent
if str(project_root) not in sys.path:
    sys.path.insert(0, str(project_root))

import torch  # noqa: F401  (import before sklearn-using modules on Windows)
import numpy as np
from stable_baselines3.common.monitor import Monitor
from stable_baselines3.common.vec_env import DummyVecEnv

try:
    from sb3_contrib import MaskablePPO
    HAS_SB3_CONTRIB = True
except ImportError:
    HAS_SB3_CONTRIB = False

from src.envs.attacker_env import AttackerEnv
from src.envs.defender_env import DefenderEnv, defender_action_mask, apply_defender_action, NOOP_ACTION


class RandomRed:
    """Uniform over valid Red actions (scripted baseline opponent)."""

    def __init__(self, seed: int = 0):
        self._rng = np.random.default_rng(seed)

    def predict(self, obs, action_masks=None, deterministic=False):
        return int(self._rng.choice(np.flatnonzero(action_masks))), None


class NoopBlue:
    """Defender that never acts (scripted baseline opponent)."""

    def predict(self, obs, action_masks=None, deterministic=False):
        return NOOP_ACTION, None


def frozen_copy(model, scratch_dir: Path, name: str):
    """Independent CPU copy of a policy: later training does not change it."""
    path = scratch_dir / f"{name}.zip"
    model.save(str(path))
    return MaskablePPO.load(str(path), device="cpu")


# ---------------------------------------------------------------------------
# Evaluation helpers
# ---------------------------------------------------------------------------

def evaluate_red_vs_rule_based(red_model, topology_path: str, cve_path: str, n_episodes: int = 200) -> float:
    """Red success rate with no active defender (seeded)."""
    from src.training.train_red import evaluate_red
    return evaluate_red(red_model, topology_path, cve_path, n_episodes=n_episodes, deterministic=False)


def evaluate_red_vs_blue(
    red_model,
    blue_model,
    topology_path: str,
    cve_path: str,
    n_episodes: int = 200,
    seed: int = 42,
    patch_delay: int = 0,
) -> dict:
    """Red moves, then Blue responds, until Red takes a critical asset (Red
    wins), is detected, or runs out of attacks (Blue wins). Seeded, so
    different agent pairs face the same entry points and dice rolls.
    ``patch_delay`` applies the same patching rule as the training envs."""
    from src.graph.topology_loader import load_topology
    from src.graph.cve_tagger import load_cve_database, tag_graph
    from src.simulator.rule_based import AttackSimulator
    from src.envs.attacker_env import _build_obs, _build_action_mask, MAX_NODES
    from src.envs.defender_env import PatchQueue

    graph = load_topology(topology_path)
    cve_db = load_cve_database(cve_path)

    red_wins = 0
    blue_wins = 0
    detected = 0
    rng = random.Random(seed)
    torch.manual_seed(seed)

    for ep_idx in range(n_episodes):
        g = graph.deep_copy()
        tag_graph(g, cve_db)
        node_order = sorted(g.node_ids)
        sim = AttackSimulator(g, max_steps=50, seed=rng.randint(0, 10**6))
        sim.reset()
        compromised = set(sim.compromised)
        patch_queue = PatchQueue(delay=patch_delay)

        done = False
        step = 0
        episode_result = "blue_win"

        while not done and step < 100:
            # Attacker turn
            obs = _build_obs(g, node_order)
            mask = _build_action_mask(g, node_order, compromised, sim.exhausted_targets)
            if not mask.any():
                break
            action, _ = red_model.predict(obs, action_masks=mask, deterministic=False)
            before = set(sim.compromised)
            sim.step(node_order[int(action)] if int(action) < len(node_order) else node_order[0])
            compromised = set(sim.compromised)
            newly = compromised - before
            if any(g.get_node(n).is_critical_asset for n in newly):
                episode_result = "red_win"
                done = True
                break
            if sim.detected:
                detected += 1
                break  # attacker caught: Blue wins
            patch_queue.tick(g)   # patches started earlier finish after this move

            # Defender turn
            obs_def = _build_obs(g, node_order)
            def_mask = defender_action_mask(g, node_order, patch_queue)
            def_action, _ = blue_model.predict(obs_def, action_masks=def_mask, deterministic=False)
            apply_defender_action(g, node_order, int(def_action), patch_queue)

            step += 2

        if episode_result == "red_win":
            red_wins += 1
        else:
            blue_wins += 1

    return {
        "red_win_rate": red_wins / n_episodes,
        "blue_win_rate": blue_wins / n_episodes,
        "detection_rate": detected / n_episodes,
        "n_episodes": n_episodes,
    }


# ---------------------------------------------------------------------------
# Main alternating training loop
# ---------------------------------------------------------------------------

def _evaluate_round(red, blue, args) -> dict:
    n = args.eval_episodes
    kw = dict(n_episodes=n, patch_delay=args.patch_delay)
    return {
        "red_vs_blue": evaluate_red_vs_blue(red, blue, args.topology, args.cve_path, **kw),
        "red_vs_no_defender": evaluate_red_vs_blue(red, NoopBlue(), args.topology, args.cve_path, **kw),
        "random_red_vs_blue": evaluate_red_vs_blue(RandomRed(1), blue, args.topology, args.cve_path, **kw),
        "random_red_vs_no_defender": evaluate_red_vs_blue(RandomRed(1), NoopBlue(), args.topology, args.cve_path, **kw),
    }


def main(args):
    if not HAS_SB3_CONTRIB:
        raise ImportError("sb3-contrib not installed.")

    output_dir = Path(args.output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    scratch = Path(tempfile.mkdtemp(prefix="marl_frozen_"))   # TEMP is on D:

    def make_red_env(seed=0):
        def _init():
            return Monitor(AttackerEnv(args.topology, args.cve_path, max_steps=50, seed=seed,
                                       patch_delay=args.patch_delay))
        return _init

    def make_blue_env(seed=0):
        def _init():
            return Monitor(DefenderEnv(args.topology, args.cve_path, max_steps=50, seed=seed,
                                       patch_delay=args.patch_delay, patch_cost=args.patch_cost))
        return _init

    ppo_kwargs = dict(n_steps=2048, batch_size=64, n_epochs=10, learning_rate=3e-4,
                      ent_coef=0.01, verbose=0, seed=42, device="cpu")

    red_env = DummyVecEnv([make_red_env(100 + i) for i in range(4)])
    if args.red_start and Path(args.red_start).exists():
        print(f"Loading red agent from {args.red_start}")
        red_model = MaskablePPO.load(args.red_start, env=red_env, device="cpu")
    else:
        print("Creating new red agent")
        red_model = MaskablePPO("MlpPolicy", red_env, **ppo_kwargs)

    blue_env = DummyVecEnv([make_blue_env(200 + i) for i in range(4)])
    if args.blue_start and Path(args.blue_start).exists():
        print(f"Loading blue agent from {args.blue_start}")
        blue_model = MaskablePPO.load(args.blue_start, env=blue_env, device="cpu")
    else:
        print("Creating new blue agent")
        blue_model = MaskablePPO("MlpPolicy", blue_env, **ppo_kwargs)

    round_results = []
    r0 = _evaluate_round(red_model, blue_model, args)
    r0["round"] = 0
    round_results.append(r0)
    print(f"Round 0 (starting agents): Red vs Blue {r0['red_vs_blue']['red_win_rate']*100:.1f}% Red wins")

    for round_num in range(1, args.n_rounds + 1):
        print(f"\n{'='*60}\n  MARL ROUND {round_num}/{args.n_rounds}\n{'='*60}")

        # --- Train Red against a frozen snapshot of the current Blue ---
        frozen_blue = frozen_copy(blue_model, scratch, f"blue_r{round_num}")
        red_env.env_method("set_defender_policy", frozen_blue)
        red_model.set_env(red_env)
        red_model.learn(total_timesteps=args.steps_per_round, reset_num_timesteps=False)
        red_model.save(str(output_dir / f"red_round_{round_num}.zip"))

        # --- Train Blue against a frozen snapshot of the new Red ---
        frozen_red = frozen_copy(red_model, scratch, f"red_r{round_num}")
        blue_env.env_method("set_attacker_policy", frozen_red)
        blue_model.set_env(blue_env)
        blue_model.learn(total_timesteps=args.steps_per_round, reset_num_timesteps=False)
        blue_model.save(str(output_dir / f"blue_round_{round_num}.zip"))

        res = _evaluate_round(red_model, blue_model, args)
        res["round"] = round_num
        round_results.append(res)
        print(f"  Red vs Blue:          Red wins {res['red_vs_blue']['red_win_rate']*100:.1f}%")
        print(f"  Red vs no defender:   {res['red_vs_no_defender']['red_win_rate']*100:.1f}%")
        print(f"  Random Red vs Blue:   {res['random_red_vs_blue']['red_win_rate']*100:.1f}%")
        print(f"  Random Red vs none:   {res['random_red_vs_no_defender']['red_win_rate']*100:.1f}%")

        # Flat fields kept for older consumers of marl_results.json
        res["red_win_rate"] = res["red_vs_blue"]["red_win_rate"]
        res["blue_win_rate"] = res["red_vs_blue"]["blue_win_rate"]

        with open(output_dir / "marl_results.json", "w") as f:
            json.dump({"generated_at": datetime.now(timezone.utc).isoformat(),
                       "topology": args.topology, "steps_per_round": args.steps_per_round,
                       "eval_episodes": args.eval_episodes,
                       "patch_rules": {"delay": args.patch_delay, "cost": args.patch_cost},
                       "results": round_results}, f, indent=2)

    r0["red_win_rate"] = r0["red_vs_blue"]["red_win_rate"]
    r0["blue_win_rate"] = r0["red_vs_blue"]["blue_win_rate"]
    red_model.save(str(output_dir / "red_final.zip"))
    blue_model.save(str(output_dir / "blue_final.zip"))
    with open(output_dir / "marl_results.json", "w") as f:
        json.dump({"generated_at": datetime.now(timezone.utc).isoformat(),
                   "topology": args.topology, "steps_per_round": args.steps_per_round,
                   "eval_episodes": args.eval_episodes,
                       "patch_rules": {"delay": args.patch_delay, "cost": args.patch_cost},
                       "results": round_results}, f, indent=2)

    print("\nMARL training complete. Arms-race summary (Red win rate):")
    print("  round  RedvsBlue  Red-vs-none  RandRed-vs-Blue  RandRed-vs-none")
    for r in round_results:
        print(f"  {r['round']:>5}  {r['red_vs_blue']['red_win_rate']*100:8.1f}%  "
              f"{r['red_vs_no_defender']['red_win_rate']*100:10.1f}%  "
              f"{r['random_red_vs_blue']['red_win_rate']*100:14.1f}%  "
              f"{r['random_red_vs_no_defender']['red_win_rate']*100:14.1f}%")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--topology",      default="data/topologies/enterprise_20n.json")
    parser.add_argument("--cve_path",      default="data/cve/cve_dataset.json")
    parser.add_argument("--red_start",     default="checkpoints/red_agent.zip")
    parser.add_argument("--blue_start",    default="checkpoints/blue_agent.zip")
    parser.add_argument("--output_dir",    default="checkpoints/marl")
    parser.add_argument("--n_rounds",      default=4, type=int)
    parser.add_argument("--steps_per_round", default=150_000, type=int)
    parser.add_argument("--eval_episodes", default=1000, type=int)
    parser.add_argument("--patch_delay",   default=0, type=int,
                        help="attacker moves before a Blue patch takes effect (0 = instant)")
    parser.add_argument("--patch_cost",    default=0.0, type=float,
                        help="reward cost to Blue per patch started (0 = free)")
    args = parser.parse_args()
    main(args)
