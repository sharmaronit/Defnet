"""
transition_model.py — Pluggable transition ("world model") engines.

Two engines answer the same question for the attack simulator:

    "If the attacker now attacks node X from the current state,
     what is the probability that X becomes compromised?"

* ``RuleBasedTransition`` — the hand-written probability from
  ``AttackSimulator._best_compromise_probability``.
* ``GNNTransition`` — the trained GraphSAGE world model
  (``checkpoints/gnn_world_model.pt``).

``AttackSimulator(transition_model=...)`` keeps all validity rules
(reachability, patched / isolated nodes, attempt limits) and only swaps the
success probability, so results from both engines are directly comparable.

Use ``get_transition_model(engine)`` to obtain a shared, cached instance.
"""

from __future__ import annotations
import json
import random
import threading
from abc import ABC, abstractmethod
from collections import OrderedDict
from pathlib import Path
from typing import Dict, Optional

PROJECT_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_GNN_CHECKPOINT = PROJECT_ROOT / "checkpoints" / "gnn_world_model.pt"

TRANSITION_ENGINES = ("rule_based", "gnn")


class TransitionModel(ABC):
    """Abstract transition model."""

    engine_name = "abstract"

    @abstractmethod
    def predict_next_state(
        self,
        graph,
        action_node_id: str,
        rng: Optional[random.Random] = None,
    ) -> Dict[str, float]:
        """Return {node_id: P(compromised after the action)}."""

    def target_success_probability(self, graph, action_node_id: str) -> float:
        """P(first attempt on ``action_node_id`` succeeds) from the current state."""
        return float(self.predict_next_state(graph, action_node_id).get(action_node_id, 0.0))


class RuleBasedTransition(TransitionModel):
    """Hand-written rule-based transition (same maths as AttackSimulator)."""

    engine_name = "rule_based"

    def target_success_probability(self, graph, action_node_id: str) -> float:
        from src.simulator.rule_based import AttackSimulator

        target = graph.get_node(action_node_id)
        if target.is_patched or target.is_isolated or target.is_compromised:
            return 0.0
        compromised = [n.node_id for n in graph.nodes if n.is_compromised]
        if action_node_id not in graph.reachable_from(compromised):
            return 0.0
        sim = AttackSimulator(graph)
        sim._compromised = set(compromised)
        return sim._best_compromise_probability(action_node_id, 0)

    def predict_next_state(self, graph, action_node_id: str, rng: Optional[random.Random] = None) -> Dict[str, float]:
        result = {n.node_id: (1.0 if n.is_compromised else 0.0) for n in graph.nodes}
        if not graph.get_node(action_node_id).is_compromised:
            result[action_node_id] = self.target_success_probability(graph, action_node_id)
        return result


class GNNTransition(TransitionModel):
    """
    Transition using the trained GNN world model. Loaded lazily.

    Predictions are cached per (graph state, target) because attack episodes
    revisit the same states very often; this keeps the learned engine fast
    enough for interactive API calls on CPU.
    """

    engine_name = "gnn"

    def __init__(self, model_path: str = str(DEFAULT_GNN_CHECKPOINT), device: str = "cpu", cache_size: int = 200_000):
        self._model_path = str(model_path)
        self._device = device
        self._model = None
        self._feature_set = "v1"
        self._cache: "OrderedDict[tuple, float]" = OrderedDict()
        self._cache_size = cache_size
        self._lock = threading.Lock()

    @property
    def model_path(self) -> str:
        return self._model_path

    def _load_model(self):
        import torch
        from src.models.gnn_world_model import build_world_model, model_feature_set

        card = gnn_model_card(Path(self._model_path)) or {}
        arch = card.get("arch", "sage")          # March-2026 checkpoints have no card
        self._feature_set = card.get("feature_set", model_feature_set(arch))
        model = build_world_model(arch, hidden_channels=int(card.get("hidden_dim", 64)))
        state_dict = torch.load(self._model_path, map_location=self._device, weights_only=True)
        model.load_state_dict(state_dict)
        model.to(self._device)
        model.eval()
        self._model = model

    @staticmethod
    def _state_key(graph, action_node_id: str) -> tuple:
        sig = tuple(
            (n.node_id, n.is_compromised, n.is_patched, n.is_isolated, tuple(v.cve_id for v in n.vulnerabilities))
            for n in graph.nodes
        )
        edge_sig = tuple((e.source, e.target, e.has_firewall, e.permission_level, e.connection_type) for e in graph.edges)
        return (hash(sig), hash(edge_sig), action_node_id)

    def predict_next_state(self, graph, action_node_id: str, rng: Optional[random.Random] = None) -> Dict[str, float]:
        import torch
        from src.graph.pyg_converter import to_pyg

        with self._lock:
            if self._model is None:
                self._load_model()

        from src.models.gnn_world_model import run_world_model

        data = to_pyg(graph, attacked_node_id=action_node_id, feature_set=self._feature_set).to(self._device)
        with torch.no_grad():
            probs = run_world_model(self._model, data).squeeze(-1).cpu()
        return {nid: float(p) for nid, p in zip(data.node_ids, probs)}

    def target_success_probability(self, graph, action_node_id: str) -> float:
        target = graph.get_node(action_node_id)
        if target.is_patched or target.is_isolated or target.is_compromised or not target.vulnerabilities:
            return 0.0
        key = self._state_key(graph, action_node_id)
        with self._lock:
            cached = self._cache.get(key)
            if cached is not None:
                self._cache.move_to_end(key)
                return cached
        p = float(self.predict_next_state(graph, action_node_id)[action_node_id])
        with self._lock:
            self._cache[key] = p
            if len(self._cache) > self._cache_size:
                self._cache.popitem(last=False)
        return p


# ---------------------------------------------------------------------------
# Shared factory
# ---------------------------------------------------------------------------

_INSTANCES: Dict[str, TransitionModel] = {}
_INSTANCES_LOCK = threading.Lock()


def normalize_engine(engine: Optional[str]) -> str:
    value = (engine or "rule_based").strip().lower().replace("-", "_")
    if value in ("rule", "rules", "rulebased"):
        value = "rule_based"
    if value in ("learned", "world_model", "graphsage"):
        value = "gnn"
    if value not in TRANSITION_ENGINES:
        raise ValueError(f"Unknown transition engine {engine!r}; expected one of {TRANSITION_ENGINES}")
    return value


def gnn_checkpoint_available(path: Path = DEFAULT_GNN_CHECKPOINT) -> bool:
    return Path(path).exists()


def gnn_model_card(path: Path = DEFAULT_GNN_CHECKPOINT) -> Optional[dict]:
    """Training/calibration metadata written by train_gnn.py next to the checkpoint."""
    card = Path(path).with_suffix(".json")
    if not card.exists():
        return None
    try:
        return json.loads(card.read_text(encoding="utf-8"))
    except Exception:
        return None


def get_transition_model(engine: Optional[str]) -> Optional[TransitionModel]:
    """
    Return the shared transition model for ``engine``.

    ``rule_based`` returns None (AttackSimulator's built-in rules are used).
    ``gnn`` returns a cached ``GNNTransition``; raises FileNotFoundError if
    the checkpoint is missing.
    """
    engine = normalize_engine(engine)
    if engine == "rule_based":
        return None
    with _INSTANCES_LOCK:
        model = _INSTANCES.get(engine)
        if model is None:
            if not gnn_checkpoint_available():
                raise FileNotFoundError(f"GNN checkpoint not found at {DEFAULT_GNN_CHECKPOINT}")
            try:
                import torch
                torch.set_num_threads(max(1, min(4, torch.get_num_threads())))
            except Exception:
                pass
            model = GNNTransition(str(DEFAULT_GNN_CHECKPOINT), device="cpu")
            _INSTANCES[engine] = model
    return model
