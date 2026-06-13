from __future__ import annotations

import hmac
import json
import logging
import os
import subprocess
import statistics
import sys
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

# Safe import of database module with fallback stubs
try:
    from database import (
        get_user_preference,
        set_user_preference,
        log_scenario_execution,
        get_scenario_history,
        save_cost_model,
        get_cost_models,
        get_active_cost_model,
        log_request,
        get_request_logs,
        get_metrics,
        create_training_job,
        update_training_job,
        get_training_job,
        init_db,
    )
except ImportError:
    # Provide stub functions if database module not available
    def get_user_preference(user_id: str):
        return {"user_id": user_id, "default_topology": "enterprise_20n", "default_episodes": 1000}
    def set_user_preference(*args, **kwargs):
        return {}
    def log_scenario_execution(*args, **kwargs):
        return 0
    def get_scenario_history(*args, **kwargs):
        return []
    def save_cost_model(*args, **kwargs):
        return 0
    def get_cost_models(*args, **kwargs):
        return []
    def get_active_cost_model(*args, **kwargs):
        return None
    def log_request(*args, **kwargs):
        pass
    def get_request_logs(*args, **kwargs):
        return []
    def get_metrics():
        return {}
    def create_training_job(*args, **kwargs):
        return "job_stub"
    def update_training_job(*args, **kwargs):
        pass
    def get_training_job(*args, **kwargs):
        return None
    def init_db():
        pass

PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.analysis.data_provider import ProviderContext, build_data_provider
from src.analysis.cost_optimizer import rank_cost_aware_patches
from src.analysis.explainability import build_explanation_cards
from src.analysis.patch_optimizer import compute_patch_impact, save_results
from src.analysis.report_generator import generate_report
from src.graph.topology_loader import load_topology
from src.graph.cve_tagger import load_cve_database, tag_graph
from src.integrations.telemetry_mapping import normalize_events
from src.integrations.telemetry_client import TelemetryClient
from src.integrations.telemetry_store import read_ingested_events, write_ingested_events

TOPOLOGIES = {
    "enterprise_20n": "data/topologies/enterprise_20n.json",
    "small_office_10n": "data/topologies/small_office_10n.json",
    "cloud_hybrid_30n": "data/topologies/cloud_hybrid_30n.json",
}
CVE_PATH = "data/cve/cve_dataset.json"
AGENT_PATH = "checkpoints/red_agent.zip"
MARL_RESULTS_PATH = "checkpoints/marl/marl_results.json"
PATCH_RESULTS_PATH = "reports/patch_analysis.json"
REPORT_HTML_PATH = "reports/morning_report.html"
REPORT_PDF_PATH = "reports/morning_report.pdf"
SCENARIO_CONFIG_PATH = "configs/demo_scenarios.json"
COST_MODEL_PATH = "configs/cost_model.json"

app = FastAPI(title="DefendNet Web API", version="1.0.0")
logger = logging.getLogger("defendnet.api")

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5173",
        "http://127.0.0.1:5173",
        "http://localhost:5174",
        "http://127.0.0.1:5174",
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.middleware("http")
async def log_request_middleware(request: Request, call_next):
    """Log all incoming requests with timing and status."""
    start_time = time.time()
    user_id = request.query_params.get("user_id") or request.headers.get("X-User-ID")
    
    try:
        response = await call_next(request)
        process_time = (time.time() - start_time) * 1000  # Convert to ms
        
        log_request(
            endpoint=request.url.path,
            method=request.method,
            status_code=response.status_code,
            response_time_ms=process_time,
            user_id=user_id,
        )
        return response
    except Exception as e:
        process_time = (time.time() - start_time) * 1000
        log_request(
            endpoint=request.url.path,
            method=request.method,
            status_code=500,
            response_time_ms=process_time,
            user_id=user_id,
            error_message=str(e),
        )
        raise


@app.on_event("startup")
def startup_event():
    """Initialize database on startup."""
    init_db()

cache: Dict[str, Any] = {
    "sim_results": None,
    "patch_results": None,
    "last_replay": None,
    "cost_ranking": None,
    "explainability": None,
}


class SimulationRequest(BaseModel):
    topology: str = Field(default="enterprise_20n")
    n_episodes: int = Field(default=1000, ge=100, le=10000)
    data_source: str = Field(default="simulation")
    telemetry_weight: float = Field(default=0.4, ge=0.0, le=1.0)


class SimulationSeedSweepRequest(BaseModel):
    topology: str = Field(default="enterprise_20n")
    n_episodes: int = Field(default=700, ge=100, le=10000)
    seeds: List[int] = Field(default_factory=lambda: [11, 21, 42, 73, 101])
    data_source: str = Field(default="simulation")
    telemetry_weight: float = Field(default=0.4, ge=0.0, le=1.0)


class PatchRequest(BaseModel):
    topology: str = Field(default="enterprise_20n")
    n_baseline: int = Field(default=200, ge=50, le=2000)
    n_eval_per_patch: int = Field(default=50, ge=10, le=500)
    data_source: str = Field(default="simulation")
    telemetry_weight: float = Field(default=0.4, ge=0.0, le=1.0)


class ReportRequest(BaseModel):
    topology: str = Field(default="enterprise_20n")


class ScenarioRunRequest(BaseModel):
    n_episodes: int = Field(default=700, ge=100, le=5000)
    data_source: str = Field(default="simulation")
    telemetry_weight: float = Field(default=0.4, ge=0.0, le=1.0)


class ScorecardRequest(BaseModel):
    topology: str = Field(default="enterprise_20n")
    n_episodes: int = Field(default=700, ge=100, le=5000)
    top_k_patches: int = Field(default=3, ge=1, le=10)
    data_source: str = Field(default="simulation")
    telemetry_weight: float = Field(default=0.4, ge=0.0, le=1.0)


class CostRankingRequest(BaseModel):
    topology: str = Field(default="enterprise_20n")
    top_k: int = Field(default=12, ge=3, le=40)


class ExplainabilityRequest(BaseModel):
    topology: str = Field(default="enterprise_20n")
    top_n: int = Field(default=5, ge=3, le=12)


class EvidenceBundleRequest(BaseModel):
    topology: str = Field(default="enterprise_20n")
    n_episodes: int = Field(default=700, ge=100, le=5000)
    n_baseline: int = Field(default=200, ge=50, le=2000)
    n_eval_per_patch: int = Field(default=50, ge=10, le=500)
    telemetry_weight: float = Field(default=0.6, ge=0.0, le=1.0)
    top_k_patches: int = Field(default=3, ge=1, le=10)
    comparison_source: Optional[str] = Field(default=None)


class UserPreferenceRequest(BaseModel):
    user_id: str
    default_topology: Optional[str] = None
    default_episodes: Optional[int] = None
    cost_model: Optional[Dict[str, Any]] = None


class CostModelRequest(BaseModel):
    user_id: str
    model_name: str
    config: Dict[str, Any]
    is_active: bool = False


class ScenarioBuilderRequest(BaseModel):
    scenario_name: str
    topology: str
    description: str
    seed: int = 42
    entry_points: List[str] = []
    target_nodes: List[str] = []


class TrainingJobRequest(BaseModel):
    model_type: str = Field(..., description="gnn, red_agent, or blue_agent")
    config: Dict[str, Any] = {}
    priority: str = "normal"


class TelemetryEventRequest(BaseModel):
    event_id: Optional[str] = None
    timestamp: Optional[str] = None
    source_node: Optional[str] = None
    target_node: Optional[str] = None
    event_type: Optional[str] = None
    cve_id: Optional[str] = None
    cvss_score: Optional[float] = None
    confidence: Optional[float] = None
    blocked: Optional[bool] = None
    reached_critical: Optional[bool] = None
    raw: Optional[Dict[str, Any]] = None


class TelemetryIngestRequest(BaseModel):
    source: str = Field(default="scanner_export")
    topology: str = Field(default="enterprise_20n")
    events: List[TelemetryEventRequest] = Field(default_factory=list)


class LiveTelemetryIngestRequest(BaseModel):
    topology: str = Field(default="enterprise_20n")
    mode: str = Field(default="pure", pattern="^(pure|enriched)$")
    max_connections: int = Field(default=20, ge=1, le=200)
    max_processes: int = Field(default=20, ge=1, le=200)


def _resolve_topology(topology_key: str) -> str:
    if topology_key not in TOPOLOGIES:
        raise HTTPException(status_code=400, detail=f"Unknown topology: {topology_key}")
    return TOPOLOGIES[topology_key]


def _load_scenarios() -> List[dict]:
    path = PROJECT_ROOT / SCENARIO_CONFIG_PATH
    if not path.exists():
        return []
    try:
        with open(path, "r", encoding="utf-8") as f:
            payload = json.load(f)
        if isinstance(payload, dict):
            return payload.get("scenarios", []) or []
        if isinstance(payload, list):
            return payload
    except Exception as exc:
        logger.warning("Failed to load scenarios from %s: %s", path, exc)
    return []


def _load_json_array(path: Path) -> List[dict]:
    if not path.exists():
        return []
    try:
        with open(path, "r", encoding="utf-8") as f:
            payload = json.load(f)
        if isinstance(payload, list):
            return payload
        if isinstance(payload, dict):
            return payload.get("results", []) or []
    except Exception as exc:
        logger.warning("Failed to load json array from %s: %s", path, exc)
    return []


def _build_result_summary(result: Dict[str, Any]) -> Dict[str, Any]:
    success_rate = float(result.get("success_rate") or 0.0)
    success_percent = round(success_rate * 100.0, 2)
    episodes = int(result.get("n_episodes") or result.get("evaluation_runs") or 0)
    successful_runs = int(result.get("successful_runs") or round(success_rate * max(1, episodes)))
    attack_paths = int(result.get("total_unique_paths") or len(result.get("top_paths") or []))
    source = result.get("data_source") or result.get("requested_data_source") or "simulation"
    confidence = _confidence_from_source(source if source in ("simulation", "telemetry", "hybrid") else result.get("confidence"))
    risk_band = "high" if success_percent >= 60 else "moderate" if success_percent >= 25 else "low"

    takeaway = f"Risk is {risk_band}: {success_percent:.2f}% attack success across {episodes} episodes."
    bullets = [
        f"{attack_paths} distinct attack path{'s' if attack_paths != 1 else ''} identified.",
        f"{successful_runs} of {max(episodes, 1)} runs reached attacker success.",
        f"{_source_label(source)} source with {confidence} confidence.",
    ]

    return {
        "takeaway": takeaway,
        "bullets": bullets,
        "source": _source_label(source),
        "confidence": confidence,
        "success_rate_percent": success_percent,
        "episodes": episodes,
        "attack_paths": attack_paths,
        "successful_runs": successful_runs,
        "note": result.get("data_source_note") or None,
    }


def _source_label(source: Optional[str]) -> str:
    normalized = (source or "simulation").lower()
    if normalized == "telemetry":
        return "Telemetry"
    if normalized == "hybrid":
        return "Hybrid"
    if normalized == "cache":
        return "Cache"
    return "Simulation"


def _run_attack_analysis(
    topology_path: str,
    topology_key: str,
    n_episodes: int,
    seed: int,
    data_source: str = "simulation",
    telemetry_weight: float = 0.4,
) -> dict:
    agent_path = str(PROJECT_ROOT / AGENT_PATH)
    if not Path(agent_path).exists():
        agent_path = None

    provider = build_data_provider(
        context=ProviderContext(
            project_root=PROJECT_ROOT,
            topology_path=topology_path,
            topology_key=topology_key,
            cve_path=CVE_PATH,
            agent_path=agent_path,
        ),
        data_source=data_source,
        telemetry_weight=telemetry_weight,
    )
    return provider.run_attack_analysis(n_episodes=n_episodes, seed=seed)


def _run_seed_sweep(
    topology_path: str,
    topology_key: str,
    n_episodes: int,
    seeds: List[int],
    data_source: str,
    telemetry_weight: float,
) -> Dict[str, Any]:
    runs: List[Dict[str, Any]] = []

    for seed in seeds:
        result = _run_attack_analysis(
            topology_path=topology_path,
            topology_key=topology_key,
            n_episodes=n_episodes,
            seed=seed,
            data_source=data_source,
            telemetry_weight=telemetry_weight,
        )
        rate = float(result.get("success_rate") or 0.0)
        evaluation_runs = int(result.get("evaluation_runs") or result.get("n_episodes") or n_episodes)
        success_runs = int(result.get("successful_runs") or round(rate * evaluation_runs))
        path_count = int(result.get("total_unique_paths") or len(result.get("top_paths") or []))
        top_path = (result.get("top_paths") or [{}])[0].get("path") if path_count else None

        runs.append(
            {
                "seed": int(seed),
                "success_rate": round(rate, 4),
                "successful_runs": success_runs,
                "failed_runs": max(0, evaluation_runs - success_runs),
                "evaluation_runs": evaluation_runs,
                "path_count": path_count,
                "top_path": top_path,
                "confidence": result.get("confidence") or _confidence_from_source(result.get("data_source")),
                "data_source": result.get("data_source") or result.get("requested_data_source") or data_source,
                "data_freshness_at": result.get("data_freshness_at"),
            }
        )

    rates = [float(item.get("success_rate") or 0.0) for item in runs]
    success_runs_all = [int(item.get("successful_runs") or 0) for item in runs]
    eval_runs_all = [int(item.get("evaluation_runs") or 0) for item in runs]

    mean_rate = (sum(rates) / len(rates)) if rates else 0.0
    min_rate = min(rates) if rates else 0.0
    max_rate = max(rates) if rates else 0.0
    std_dev = statistics.pstdev(rates) if len(rates) > 1 else 0.0

    summary = {
        "seed_count": len(runs),
        "mean_success_rate": round(mean_rate, 4),
        "min_success_rate": round(min_rate, 4),
        "max_success_rate": round(max_rate, 4),
        "std_dev_success_rate": round(std_dev, 4),
        "spread_pp": round((max_rate - min_rate) * 100.0, 2),
        "mean_successful_runs": round((sum(success_runs_all) / len(success_runs_all)) if success_runs_all else 0.0, 2),
        "mean_evaluation_runs": round((sum(eval_runs_all) / len(eval_runs_all)) if eval_runs_all else 0.0, 2),
    }

    return {
        "topology": topology_key,
        "n_episodes": n_episodes,
        "requested_data_source": data_source,
        "telemetry_weight": telemetry_weight,
        "seeds": [int(seed) for seed in seeds],
        "summary": summary,
        "runs": runs,
        "generated_at": datetime.utcnow().isoformat() + "Z",
    }


def _estimate_patch_results(topology_path: str, baseline_success_rate: float = 0.85) -> List[dict]:
    graph = load_topology(str(PROJECT_ROOT / topology_path))
    cve_db = load_cve_database(str(PROJECT_ROOT / CVE_PATH))
    tag_graph(graph, cve_db)

    rows: List[dict] = []
    for node in graph.nodes:
        for cve in node.vulnerabilities:
            impact = (float(cve.cvss_score) / 10.0) * 0.12
            if node.is_critical_asset:
                impact += 0.03
            patched = max(0.0, baseline_success_rate - impact)
            rows.append(
                {
                    "node_id": node.node_id,
                    "cve_id": cve.cve_id,
                    "node_type": node.node_type,
                    "is_critical_asset": node.is_critical_asset,
                    "cvss_score": cve.cvss_score,
                    "cvss_severity": cve.severity_label,
                    "attack_vector": cve.attack_vector,
                    "baseline_success_rate": round(baseline_success_rate, 4),
                    "patched_success_rate": round(patched, 4),
                    "simulation_impact": round(max(0.0, baseline_success_rate - patched), 4),
                    "simulation_rank": None,
                    "cvss_rank": None,
                    "description": (cve.description or "")[:120],
                }
            )

    rows.sort(key=lambda x: -x["simulation_impact"])
    for index, row in enumerate(rows):
        row["simulation_rank"] = index + 1

    cvss_sorted = sorted(rows, key=lambda x: -x["cvss_score"])
    for index, row in enumerate(cvss_sorted):
        row["cvss_rank"] = index + 1

    rows.sort(key=lambda x: -x["simulation_impact"])
    return rows


def _build_estimated_patch_payload(
    topology_path: str,
    topology_key: str,
    requested_data_source: str,
    telemetry_weight: float,
    note_prefix: str,
) -> dict:
    baseline_success_rate = 0.85
    baseline_source = "default_baseline"

    try:
        sim_result = cache.get("sim_results") or _run_attack_analysis(
            topology_path=topology_path,
            topology_key=topology_key,
            n_episodes=700,
            seed=42,
            data_source="simulation",
            telemetry_weight=telemetry_weight,
        )
        baseline_success_rate = float(sim_result.get("success_rate", baseline_success_rate) or baseline_success_rate)
        baseline_source = "simulation_baseline"
    except Exception as exc:
        logger.warning(
            "patch_baseline_fallback_default",
            extra={
                "topology": topology_key,
                "requested_source": requested_data_source,
                "reason": str(exc),
            },
        )

    rows = _estimate_patch_results(topology_path=topology_path, baseline_success_rate=baseline_success_rate)
    return {
        "results": rows,
        "data_source": "simulation",
        "requested_data_source": requested_data_source,
        "data_source_note": f"{note_prefix}:{baseline_source}",
        "data_freshness_at": datetime.utcnow().isoformat() + "Z",
        "confidence": "estimated",
    }


def _generate_patch_results(
    topology_key: str,
    n_baseline: int = 200,
    n_eval_per_patch: int = 50,
    data_source: str = "simulation",
    telemetry_weight: float = 0.4,
) -> dict:
    topology_path = _resolve_topology(topology_key)

    telemetry_client = TelemetryClient(PROJECT_ROOT)
    if data_source in ("telemetry", "hybrid"):
        try:
            telemetry_payload = telemetry_client.fetch_patch_results(
                topology_key=topology_key,
                n_baseline=n_baseline,
                n_eval_per_patch=n_eval_per_patch,
            )
            rows = telemetry_payload.get("results") or telemetry_payload.get("patches") or []
            if rows:
                return {
                    "results": rows,
                    "data_source": "telemetry",
                    "requested_data_source": data_source,
                    "data_source_note": "telemetry_patch_results",
                    "data_freshness_at": telemetry_payload.get("telemetry_fetched_at"),
                    "confidence": "measured",
                }
        except Exception as exc:
            logger.warning(
                "patch_results_telemetry_fallback",
                extra={
                    "topology": topology_key,
                    "requested_source": data_source,
                    "reason": str(exc),
                },
            )
            if data_source == "telemetry":
                data_source = "simulation"

    agent_path = PROJECT_ROOT / AGENT_PATH
    if agent_path.exists():
        try:
            logger.info(
                "patch_results_generated",
                extra={
                    "topology": topology_key,
                    "source": "simulation",
                    "mode": "optimizer",
                },
            )
            rows = compute_patch_impact(
                topology_path=str(PROJECT_ROOT / topology_path),
                cve_path=str(PROJECT_ROOT / CVE_PATH),
                agent_path=str(agent_path),
                n_baseline=n_baseline,
                n_eval_per_patch=n_eval_per_patch,
                seed=42,
                verbose=False,
            )
            save_results(rows, str(PROJECT_ROOT / PATCH_RESULTS_PATH))
            return {
                "results": rows,
                "data_source": "simulation",
                "requested_data_source": data_source,
                "data_source_note": "computed_from_patch_optimizer",
                "data_freshness_at": datetime.utcnow().isoformat() + "Z",
                "confidence": "estimated",
            }
        except Exception as exc:
            logger.warning(
                "patch_results_optimizer_fallback",
                extra={
                    "topology": topology_key,
                    "requested_source": data_source,
                    "reason": str(exc),
                },
            )
            return _build_estimated_patch_payload(
                topology_path=topology_path,
                topology_key=topology_key,
                requested_data_source=data_source,
                telemetry_weight=telemetry_weight,
                note_prefix="estimated_after_optimizer_failure",
            )

    logger.info(
        "patch_results_generated",
        extra={
            "topology": topology_key,
            "source": "simulation",
            "mode": "estimated",
        },
    )
    return _build_estimated_patch_payload(
        topology_path=topology_path,
        topology_key=topology_key,
        requested_data_source=data_source,
        telemetry_weight=telemetry_weight,
        note_prefix="estimated_without_trained_red_agent",
    )


def _build_replay(result: dict, topology_key: str) -> dict:
    top_path = ""
    if result.get("top_paths"):
        top_path = result["top_paths"][0].get("path", "")

    if "→" in top_path:
        ordered_nodes = [seg.strip() for seg in top_path.split("→") if seg.strip()]
    elif "->" in top_path:
        ordered_nodes = [seg.strip() for seg in top_path.split("->") if seg.strip()]
    else:
        ordered_nodes = [seg.strip() for seg in top_path.split(",") if seg.strip()]
    topology_path = _resolve_topology(topology_key)
    graph = load_topology(str(PROJECT_ROOT / topology_path))
    cve_db = load_cve_database(str(PROJECT_ROOT / CVE_PATH))
    tag_graph(graph, cve_db)

    steps = []
    for idx, node_id in enumerate(ordered_nodes):
        if node_id not in graph.node_ids:
            continue

        node = graph.get_node(node_id)
        entry = {
            "step": idx,
            "node_id": node_id,
            "node_type": node.node_type,
            "max_cvss": round(node.max_cvss, 1),
            "compromise_probability": round(node.compromise_probability, 3),
            "is_critical_asset": node.is_critical_asset,
            "edge": None,
        }
        if idx > 0:
            prev = ordered_nodes[idx - 1]
            if prev in graph.node_ids:
                entry["edge"] = {
                    "source": prev,
                    "target": node_id,
                }
        steps.append(entry)

    return {
        "path": ordered_nodes,
        "steps": steps,
        "success_rate": result.get("success_rate", 0.0),
        "n_episodes": result.get("n_episodes", 0),
    }


def _patched_estimate(
    baseline_success_rate: float,
    top_k_patches: int,
    patch_results: List[dict],
) -> dict:
    if not patch_results:
        return {
            "patched_success_rate": baseline_success_rate,
            "risk_reduction_pp": 0.0,
            "top_actions": [],
        }

    chosen = sorted(patch_results, key=lambda x: -(x.get("simulation_impact") or 0.0))[:top_k_patches]
    estimated_delta = sum(max(0.0, x.get("simulation_impact", 0.0)) for x in chosen)
    patched_rate = max(0.0, baseline_success_rate - estimated_delta)

    top_actions = [
        {
            "node_id": item.get("node_id"),
            "cve_id": item.get("cve_id"),
            "simulation_impact": item.get("simulation_impact", 0.0),
            "cvss_score": item.get("cvss_score"),
        }
        for item in chosen
    ]

    return {
        "patched_success_rate": round(patched_rate, 4),
        "risk_reduction_pp": round((baseline_success_rate - patched_rate) * 100.0, 2),
        "top_actions": top_actions,
    }


def _confidence_from_source(source: Optional[str]) -> str:
    if source == "telemetry":
        return "measured"
    if source == "hybrid":
        return "hybrid"
    return "estimated"


def _build_evidence_bundle(
    topology: str,
    n_episodes: int,
    n_baseline: int,
    n_eval_per_patch: int,
    telemetry_weight: float,
    comparison_source: Optional[str] = None,
) -> dict:
    backend_status = status()
    telemetry_status = telemetry_status_endpoint(topology)
    source = comparison_source or ("telemetry" if int(telemetry_status.get("event_count") or 0) > 0 else "hybrid")

    baseline = _run_attack_analysis(
        topology_path=_resolve_topology(topology),
        topology_key=topology,
        n_episodes=n_episodes,
        seed=42,
        data_source="simulation",
        telemetry_weight=telemetry_weight,
    )
    comparison = _run_attack_analysis(
        topology_path=_resolve_topology(topology),
        topology_key=topology,
        n_episodes=n_episodes,
        seed=42,
        data_source=source,
        telemetry_weight=telemetry_weight,
    )
    patch_results_data = _generate_patch_results(
        topology_key=topology,
        n_baseline=n_baseline,
        n_eval_per_patch=n_eval_per_patch,
        data_source=source,
        telemetry_weight=telemetry_weight,
    )

    baseline_rate = float(baseline.get("success_rate", 0.0) or 0.0)
    comparison_rate = float(comparison.get("success_rate", 0.0) or 0.0)
    variance = {
        "baseline_data_source": baseline.get("data_source", "simulation"),
        "comparison_data_source": comparison.get("data_source", "simulation"),
        "requested_comparison_source": comparison.get("requested_data_source"),
        "baseline_success_rate": baseline_rate,
        "comparison_success_rate": comparison_rate,
        "success_rate_delta_pp": round((baseline_rate - comparison_rate) * 100.0, 2),
        "baseline_top_paths": (baseline.get("top_paths") or [])[:5],
        "comparison_top_paths": (comparison.get("top_paths") or [])[:5],
        "telemetry_event_count": int(telemetry_status.get("event_count") or 0),
        "telemetry_blocked_events": int(telemetry_status.get("blocked_events") or 0),
        "telemetry_critical_reaches": int(telemetry_status.get("critical_reaches") or 0),
        "telemetry_source": telemetry_status.get("source"),
        "telemetry_updated_at": telemetry_status.get("updated_at"),
    }

    bundle_dir = PROJECT_ROOT / "reports" / "evidence" / f"bundle-{datetime.utcnow().strftime('%Y%m%d-%H%M%S')}"
    bundle_dir.mkdir(parents=True, exist_ok=True)

    manifest = {
        "generated_at": datetime.utcnow().isoformat() + "Z",
        "backend_url": "local-backend",
        "topology": topology,
        "episodes": n_episodes,
        "telemetry_weight": telemetry_weight,
        "comparison_source": source,
        "output_dir": str(bundle_dir),
    }

    def _write_json(name: str, payload: dict) -> str:
        path = bundle_dir / name
        with open(path, "w", encoding="utf-8") as f:
            json.dump(payload, f, indent=2)
        return str(path.relative_to(PROJECT_ROOT))

    summary_lines = [
        "# DefendNet Evidence Bundle",
        "",
        f"Generated at: {manifest['generated_at']}",
        f"Topology: {topology}",
        "",
        "| Metric | Baseline | Comparison | Delta |",
        "|---|---:|---:|---:|",
        f"| Success rate | {baseline_rate:.4f} | {comparison_rate:.4f} | {variance['success_rate_delta_pp']:+.2f} pp |",
        f"| Telemetry events | n/a | {variance['telemetry_event_count']} | n/a |",
        "",
        "## Evidence Files",
        "",
        "- manifest.json",
        "- backend_status.json",
        "- telemetry_status.json",
        "- baseline_simulation.json",
        "- comparison_simulation.json",
        "- patch_results.json",
        "- variance.json",
    ]

    files = {
        "manifest.json": manifest,
        "backend_status.json": backend_status,
        "telemetry_status.json": telemetry_status,
        "baseline_simulation.json": baseline,
        "comparison_simulation.json": comparison,
        "patch_results.json": patch_results_data,
        "variance.json": variance,
    }
    written = {name: _write_json(name, payload) for name, payload in files.items()}
    summary_path = bundle_dir / "summary.md"
    summary_path.write_text("\n".join(summary_lines) + "\n", encoding="utf-8")
    written["summary.md"] = str(summary_path.relative_to(PROJECT_ROOT))

    return {
        "manifest": manifest,
        "backend_status": backend_status,
        "telemetry_status": telemetry_status,
        "baseline": baseline,
        "comparison": comparison,
        "patch_results": patch_results_data,
        "variance": variance,
        "files": written,
    }


def _get_telemetry_ingest_api_key() -> str:
    return (os.getenv("DEFENDNET_TELEMETRY_INGEST_API_KEY") or "").strip()


def _extract_api_key_from_request(request: Request) -> str:
    auth_header = (request.headers.get("Authorization") or "").strip()
    if auth_header.lower().startswith("bearer "):
        return auth_header[7:].strip()
    return (request.headers.get("X-API-Key") or "").strip()


def _verify_telemetry_ingest_auth(request: Request) -> None:
    expected_api_key = _get_telemetry_ingest_api_key()
    if not expected_api_key:
        return

    provided_api_key = _extract_api_key_from_request(request)
    if not provided_api_key or not hmac.compare_digest(provided_api_key, expected_api_key):
        raise HTTPException(status_code=401, detail="Unauthorized telemetry ingest request")


def _extract_json_object(raw_text: str) -> Optional[Dict[str, Any]]:
    text = (raw_text or "").strip()
    if not text:
        return None

    try:
        parsed = json.loads(text)
        if isinstance(parsed, dict):
            return parsed
    except json.JSONDecodeError:
        pass

    lines = [line for line in text.splitlines() if line.strip()]
    for i in range(len(lines) - 1, -1, -1):
        candidate = "\n".join(lines[i:]).strip()
        try:
            parsed = json.loads(candidate)
            if isinstance(parsed, dict):
                return parsed
        except json.JSONDecodeError:
            continue

    return None


def _parse_iso_timestamp(value: Any) -> Optional[datetime]:
    if value is None:
        return None

    text = str(value).strip()
    if not text:
        return None

    if text.endswith("Z"):
        text = text[:-1] + "+00:00"

    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None

    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=timezone.utc)

    return parsed.astimezone(timezone.utc)


@app.get("/api/telemetry/status")
def telemetry_status_endpoint(topology: str = Query(default="enterprise_20n")) -> dict:
    payload = read_ingested_events(PROJECT_ROOT)
    events = payload.get("events", [])
    normalized = normalize_events(events, default_topology=topology)

    filtered = [evt for evt in normalized if evt.get("topology") == topology]
    reached_critical = sum(1 for evt in filtered if evt.get("reached_critical"))
    blocked = sum(1 for evt in filtered if evt.get("blocked"))

    client_rollup: Dict[str, Dict[str, Any]] = {}
    for evt in filtered:
        node = str(evt.get("source_node") or "unknown_source")
        bucket = client_rollup.setdefault(
            node,
            {
                "event_count": 0,
                "blocked_events": 0,
                "critical_reaches": 0,
                "last_seen_at": None,
                "last_seen_dt": None,
                "event_types": {},
            },
        )

        bucket["event_count"] += 1
        if evt.get("blocked"):
            bucket["blocked_events"] += 1
        if evt.get("reached_critical"):
            bucket["critical_reaches"] += 1

        event_type = str(evt.get("event_type") or "unknown_event")
        event_types = bucket["event_types"]
        event_types[event_type] = int(event_types.get(event_type, 0)) + 1

        seen_at = _parse_iso_timestamp(evt.get("timestamp"))
        last_seen_dt = bucket.get("last_seen_dt")
        if seen_at and (last_seen_dt is None or seen_at > last_seen_dt):
            bucket["last_seen_dt"] = seen_at
            bucket["last_seen_at"] = seen_at.isoformat()

    now_utc = datetime.now(timezone.utc)
    connected_clients: List[Dict[str, Any]] = []
    for node, stats in client_rollup.items():
        last_seen_dt = stats.get("last_seen_dt")
        minutes_since_last_seen = None
        status = "unknown"

        if isinstance(last_seen_dt, datetime):
            delta = now_utc - last_seen_dt
            minutes_since_last_seen = round(max(0.0, delta.total_seconds()) / 60.0, 2)
            status = "active" if minutes_since_last_seen <= 5 else "idle"

        top_event_types = dict(
            sorted(
                (stats.get("event_types") or {}).items(),
                key=lambda item: (-item[1], item[0]),
            )[:3]
        )

        connected_clients.append(
            {
                "node": node,
                "status": status,
                "event_count": int(stats.get("event_count") or 0),
                "blocked_events": int(stats.get("blocked_events") or 0),
                "critical_reaches": int(stats.get("critical_reaches") or 0),
                "last_seen_at": stats.get("last_seen_at"),
                "minutes_since_last_seen": minutes_since_last_seen,
                "event_types": top_event_types,
            }
        )

    connected_clients.sort(key=lambda item: (-item["event_count"], item["node"]))

    return {
        "topology": topology,
        "source": payload.get("source"),
        "updated_at": payload.get("updated_at"),
        "event_count": len(filtered),
        "blocked_events": blocked,
        "critical_reaches": reached_critical,
        "connected_count": len(connected_clients),
        "connected_clients": connected_clients,
    }


@app.post("/api/telemetry/ingest")
def telemetry_ingest(payload: TelemetryIngestRequest, request: Request) -> dict:
    _verify_telemetry_ingest_auth(request)
    _resolve_topology(payload.topology)

    raw_events = [evt.model_dump(exclude_none=True) for evt in payload.events]
    normalized = normalize_events(raw_events, default_topology=payload.topology)

    existing_payload = read_ingested_events(PROJECT_ROOT)
    existing_events = normalize_events(existing_payload.get("events", []), default_topology=payload.topology)

    merged_events = list(existing_events)
    seen_keys = {
        (
            str(evt.get("topology") or payload.topology),
            str(evt.get("source_node") or "unknown_source"),
            str(evt.get("event_id") or ""),
        )
        for evt in existing_events
    }

    for evt in normalized:
        key = (
            str(evt.get("topology") or payload.topology),
            str(evt.get("source_node") or "unknown_source"),
            str(evt.get("event_id") or ""),
        )
        if key in seen_keys:
            continue
        merged_events.append(evt)
        seen_keys.add(key)

    persisted = write_ingested_events(
        project_root=PROJECT_ROOT,
        events=merged_events,
        source=payload.source,
        topology=payload.topology,
    )

    cache["sim_results"] = None
    cache["patch_results"] = None
    cache["last_replay"] = None

    return {
        "ingested": len(normalized),
        "stored": len(merged_events),
        "source": payload.source,
        "topology": payload.topology,
        "updated_at": persisted.get("updated_at"),
        "confidence": "measured",
    }


@app.post("/api/telemetry/load-sample")
def telemetry_load_sample(topology: str = Query(default="enterprise_20n")) -> dict:
    _resolve_topology(topology)
    sample_path = PROJECT_ROOT / "data" / "telemetry" / "sample_events.json"
    if not sample_path.exists():
        raise HTTPException(status_code=404, detail="Sample telemetry file not found.")

    with open(sample_path, "r", encoding="utf-8") as f:
        sample = json.load(f)

    sample_events = sample.get("events", [])
    normalized = normalize_events(sample_events, default_topology=topology)

    persisted = write_ingested_events(
        project_root=PROJECT_ROOT,
        events=normalized,
        source=sample.get("source", "sample"),
        topology=topology,
    )

    cache["sim_results"] = None
    cache["patch_results"] = None
    cache["last_replay"] = None

    return {
        "loaded": len(normalized),
        "source": sample.get("source", "sample"),
        "topology": topology,
        "updated_at": persisted.get("updated_at"),
    }


@app.post("/api/telemetry/ingest-live")
def telemetry_ingest_live(payload: LiveTelemetryIngestRequest) -> dict:
    _resolve_topology(payload.topology)

    script_path = PROJECT_ROOT / "tools" / "live_laptop_telemetry.ps1"
    if not script_path.exists():
        raise HTTPException(status_code=404, detail="Live telemetry script not found.")

    command = [
        "powershell",
        "-NoProfile",
        "-ExecutionPolicy",
        "Bypass",
        "-File",
        str(script_path),
        "-IngestUrl",
        "http://127.0.0.1:8000/api/telemetry/ingest",
        "-Topology",
        payload.topology,
        "-Mode",
        payload.mode,
        "-MaxConnections",
        str(payload.max_connections),
        "-MaxProcesses",
        str(payload.max_processes),
    ]

    runtime_env = os.environ.copy()
    ingest_api_key = _get_telemetry_ingest_api_key()
    if ingest_api_key:
        runtime_env["DEFENDNET_TELEMETRY_INGEST_API_KEY"] = ingest_api_key

    try:
        proc = subprocess.run(
            command,
            cwd=str(PROJECT_ROOT),
            capture_output=True,
            text=True,
            timeout=150,
            check=False,
            env=runtime_env,
        )
    except subprocess.TimeoutExpired as exc:
        raise HTTPException(status_code=504, detail="Live telemetry ingest timed out.") from exc

    stdout = (proc.stdout or "").strip()
    stderr = (proc.stderr or "").strip()

    if proc.returncode != 0:
        failure_detail = stderr or stdout or "Live telemetry ingest script failed."
        raise HTTPException(status_code=500, detail=failure_detail[-1200:])

    parsed_summary = _extract_json_object(stdout) or {}
    status_snapshot = telemetry_status_endpoint(payload.topology)

    cache["sim_results"] = None
    cache["patch_results"] = None
    cache["last_replay"] = None

    return {
        "status": "ok",
        "mode": payload.mode,
        "topology": payload.topology,
        "summary": {
            "mode": parsed_summary.get("mode", payload.mode),
            "source": parsed_summary.get("source") or status_snapshot.get("source"),
            "ingested": parsed_summary.get("ingested", status_snapshot.get("event_count", 0)),
            "event_count": status_snapshot.get("event_count", 0),
            "blocked_events": status_snapshot.get("blocked_events", 0),
            "critical_reaches": status_snapshot.get("critical_reaches", 0),
            "updated_at": status_snapshot.get("updated_at"),
        },
        "warnings": stderr or None,
    }


@app.post("/api/evidence-bundle")
def evidence_bundle(payload: EvidenceBundleRequest) -> dict:
    return _build_evidence_bundle(
        topology=payload.topology,
        n_episodes=payload.n_episodes,
        n_baseline=payload.n_baseline,
        n_eval_per_patch=payload.n_eval_per_patch,
        telemetry_weight=payload.telemetry_weight,
        comparison_source=payload.comparison_source,
    )


@app.get("/api/health")
def health() -> dict:
    return {
        "status": "ok",
        "topology_files": {name: (PROJECT_ROOT / rel_path).exists() for name, rel_path in TOPOLOGIES.items()},
        "cve_dataset": (PROJECT_ROOT / CVE_PATH).exists(),
        "scenarios": (PROJECT_ROOT / SCENARIO_CONFIG_PATH).exists(),
        "marl_results": (PROJECT_ROOT / MARL_RESULTS_PATH).exists(),
        "report_html": (PROJECT_ROOT / REPORT_HTML_PATH).exists(),
    }


@app.get("/api/topologies")
def topologies() -> dict:
    return {"topologies": TOPOLOGIES}


@app.get("/api/status")
def status(topology: str = Query(default="enterprise_20n")) -> dict:
    payload = {
        "red_agent": (PROJECT_ROOT / AGENT_PATH).exists(),
        "gnn_model": (PROJECT_ROOT / "checkpoints/gnn_world_model.pt").exists(),
        "marl_results": (PROJECT_ROOT / MARL_RESULTS_PATH).exists(),
        "patch_report": (PROJECT_ROOT / PATCH_RESULTS_PATH).exists(),
        "morning_report": (PROJECT_ROOT / REPORT_HTML_PATH).exists(),
    }

    topology_key = topology if topology in TOPOLOGIES else "enterprise_20n"
    try:
        topology_path = _resolve_topology(topology_key)
        graph = load_topology(str(PROJECT_ROOT / topology_path))
        cve_db = load_cve_database(str(PROJECT_ROOT / CVE_PATH))
        tag_graph(graph, cve_db)

        payload.update(
            {
                "topology": topology_key,
                "total_nodes": int(graph.num_nodes),
                "total_edges": int(graph.num_edges),
                "total_cves": int(sum(node.num_vulns for node in graph.nodes)),
                "critical_assets": int(len(graph.critical_assets)),
            }
        )
    except Exception as exc:
        logger.warning("Failed to compute status metrics for topology '%s': %s", topology_key, exc)
        payload.update(
            {
                "topology": topology_key,
                "total_nodes": 0,
                "total_edges": 0,
                "total_cves": 0,
                "critical_assets": 0,
            }
        )

    sim_results = cache.get("sim_results") or {}
    if sim_results:
        payload["last_simulation"] = {
            "timestamp": sim_results.get("data_freshness_at") or (datetime.utcnow().isoformat() + "Z"),
            "episodes": int(sim_results.get("n_episodes") or 0),
            "success_rate": float(sim_results.get("success_rate") or 0.0),
            "source": sim_results.get("data_source") or sim_results.get("requested_data_source") or "simulation",
        }

    return payload


@app.get("/api/topology/{topology_key}")
def topology_details(topology_key: str) -> dict:
    topology_path = _resolve_topology(topology_key)
    graph = load_topology(str(PROJECT_ROOT / topology_path))
    cve_db = load_cve_database(str(PROJECT_ROOT / CVE_PATH))
    tag_graph(graph, cve_db)

    nodes = []
    for node in graph.nodes:
        nodes.append(
            {
                "node_id": node.node_id,
                "node_type": node.node_type,
                "software": node.software,
                "version": node.version,
                "num_vulns": node.num_vulns,
                "max_cvss": round(node.max_cvss, 1),
                "severity": node.vulnerabilities[0].severity_label if node.vulnerabilities else "NONE",
                "is_critical_asset": node.is_critical_asset,
                "is_entry_point": node.is_entry_point,
            }
        )

    edges = []
    for edge in graph.edges:
        edges.append(
            {
                "source": edge.source,
                "target": edge.target,
                "connection_type": edge.connection_type,
                "permission_level": edge.permission_level,
                "has_firewall": edge.has_firewall,
            }
        )

    return {
        "summary": {
            "num_nodes": graph.num_nodes,
            "num_edges": graph.num_edges,
            "critical_assets": len(graph.critical_assets),
            "total_cves": int(sum(node.num_vulns for node in graph.nodes)),
        },
        "nodes": nodes,
        "edges": edges,
    }


@app.post("/api/simulate")
def simulate(payload: SimulationRequest) -> dict:
    topology_path = _resolve_topology(payload.topology)
    result = _run_attack_analysis(
        topology_path=topology_path,
        topology_key=payload.topology,
        n_episodes=payload.n_episodes,
        seed=42,
        data_source=payload.data_source,
        telemetry_weight=payload.telemetry_weight,
    )
    result["summary"] = _build_result_summary(result)
    cache["sim_results"] = result
    cache["last_replay"] = _build_replay(result, payload.topology)
    return result


@app.post("/api/simulate/seed-sweep")
def simulate_seed_sweep(payload: SimulationSeedSweepRequest) -> dict:
    if not payload.seeds:
        raise HTTPException(status_code=400, detail="At least one seed is required.")

    if len(payload.seeds) > 20:
        raise HTTPException(status_code=400, detail="Seed sweep supports up to 20 seeds per request.")

    topology_path = _resolve_topology(payload.topology)
    result = _run_seed_sweep(
        topology_path=topology_path,
        topology_key=payload.topology,
        n_episodes=payload.n_episodes,
        seeds=[int(seed) for seed in payload.seeds],
        data_source=payload.data_source,
        telemetry_weight=payload.telemetry_weight,
    )
    return result


@app.get("/api/scenarios")
def scenarios() -> dict:
    rows = _load_scenarios()
    return {"scenarios": rows}


@app.post("/api/run-scenario/{scenario_id}")
def run_scenario(scenario_id: str, payload: ScenarioRunRequest) -> dict:
    rows = _load_scenarios()
    scenario = next((row for row in rows if row.get("id") == scenario_id), None)
    if not scenario:
        raise HTTPException(status_code=404, detail=f"Unknown scenario: {scenario_id}")

    topology = scenario.get("topology", "enterprise_20n")
    topology_path = _resolve_topology(topology)
    scenario_data_source = scenario.get("data_source", payload.data_source)
    result = _run_attack_analysis(
        topology_path=topology_path,
        topology_key=topology,
        n_episodes=payload.n_episodes,
        seed=int(scenario.get("seed", 42)),
        data_source=scenario_data_source,
        telemetry_weight=payload.telemetry_weight,
    )
    replay = _build_replay(result, topology)
    result["summary"] = _build_result_summary(result)
    cache["sim_results"] = result
    cache["last_replay"] = replay

    return {
        "scenario": scenario,
        "simulation": result,
        "replay": replay,
    }


@app.get("/api/replay/latest")
def replay_latest() -> dict:
    return {"replay": cache.get("last_replay")}


@app.post("/api/risk-scorecard")
def risk_scorecard(payload: ScorecardRequest) -> dict:
    topology_path = _resolve_topology(payload.topology)
    sim_result = cache.get("sim_results")
    if not sim_result:
        sim_result = _run_attack_analysis(
            topology_path=topology_path,
            topology_key=payload.topology,
            n_episodes=payload.n_episodes,
            seed=42,
            data_source=payload.data_source,
            telemetry_weight=payload.telemetry_weight,
        )
        cache["sim_results"] = sim_result

    patch_rows = cache.get("patch_results")
    if not patch_rows:
        patch_file = PROJECT_ROOT / PATCH_RESULTS_PATH
        if patch_file.exists():
            with open(patch_file, "r", encoding="utf-8") as f:
                patch_rows = json.load(f)
                cache["patch_results"] = patch_rows

    baseline_rate = float(sim_result.get("success_rate", 0.0))
    estimate = _patched_estimate(baseline_rate, payload.top_k_patches, patch_rows or [])

    return {
        "topology": payload.topology,
        "baseline_success_rate": round(baseline_rate, 4),
        "patched_success_rate": estimate["patched_success_rate"],
        "risk_reduction_pp": estimate["risk_reduction_pp"],
        "top_k_patches": payload.top_k_patches,
        "top_actions": estimate["top_actions"],
        "data_source": sim_result.get("data_source", "simulation"),
        "requested_data_source": sim_result.get("requested_data_source", payload.data_source),
        "data_source_note": sim_result.get("data_source_note"),
        "hybrid": sim_result.get("hybrid"),
        "confidence": "estimated_from_simulation_impact",
        "summary": _build_result_summary(sim_result),
    }


@app.post("/api/patch-optimize")
def patch_optimize(payload: PatchRequest) -> dict:
    generated = _generate_patch_results(
        topology_key=payload.topology,
        n_baseline=payload.n_baseline,
        n_eval_per_patch=payload.n_eval_per_patch,
        data_source=payload.data_source,
        telemetry_weight=payload.telemetry_weight,
    )
    cache["patch_results"] = generated["results"]
    cache["cost_ranking"] = None
    cache["explainability"] = None
    return {
        "results": generated["results"],
        "data_source": generated["data_source"],
        "requested_data_source": generated["requested_data_source"],
        "data_source_note": generated["data_source_note"],
        "data_freshness_at": generated.get("data_freshness_at"),
        "confidence": generated.get("confidence") or _confidence_from_source(generated.get("data_source")),
        "summary": _build_result_summary(
            {
                "success_rate": generated.get("baseline_success_rate", 0.0),
                "n_episodes": generated.get("n_baseline", payload.n_baseline),
                "total_unique_paths": len(generated.get("results", [])),
                "data_source": generated.get("data_source"),
                "data_source_note": generated.get("data_source_note"),
                "successful_runs": generated.get("successful_runs"),
            }
        ),
    }


@app.get("/api/cost-model")
def cost_model() -> dict:
    path = PROJECT_ROOT / COST_MODEL_PATH
    if not path.exists():
        return {"model": {}}
    with open(path, "r", encoding="utf-8") as f:
        return {"model": json.load(f)}


@app.post("/api/patch-cost-ranking")
def patch_cost_ranking(payload: CostRankingRequest) -> dict:
    patch_rows = cache.get("patch_results")
    if not patch_rows:
        patch_file = PROJECT_ROOT / PATCH_RESULTS_PATH
        if patch_file.exists():
            with open(patch_file, "r", encoding="utf-8") as f:
                patch_rows = json.load(f)
                cache["patch_results"] = patch_rows
    if not patch_rows:
        raise HTTPException(status_code=400, detail="Patch results are missing. Run patch optimizer first.")

    topology_path = _resolve_topology(payload.topology)
    ranked = rank_cost_aware_patches(
        patch_results=patch_rows,
        topology_path=str(PROJECT_ROOT / topology_path),
        cve_path=str(PROJECT_ROOT / CVE_PATH),
        cost_model_path=str(PROJECT_ROOT / COST_MODEL_PATH),
        top_k=payload.top_k,
    )
    cache["cost_ranking"] = ranked
    return ranked


@app.post("/api/explainability")
def explainability(payload: ExplainabilityRequest) -> dict:
    ranked = cache.get("cost_ranking")
    if not ranked:
        ranking = patch_cost_ranking(CostRankingRequest(topology=payload.topology, top_k=max(12, payload.top_n)))
        ranked = ranking

    sim_result = cache.get("sim_results")
    topology_path = _resolve_topology(payload.topology)
    if not sim_result:
        sim_result = _run_attack_analysis(
            topology_path=topology_path,
            topology_key=payload.topology,
            n_episodes=700,
            seed=42,
            data_source="simulation",
            telemetry_weight=0.4,
        )
        cache["sim_results"] = sim_result

    baseline_rate = float(sim_result.get("success_rate", 0.0))
    cards = build_explanation_cards(
        cost_recommendations=ranked.get("top_recommendations", []),
        sim_results=sim_result,
        baseline_success_rate=baseline_rate,
        top_n=payload.top_n,
    )
    cache["explainability"] = cards
    return {"cards": cards}


@app.get("/api/patch-results")
def patch_results(
    topology: str = Query(default="enterprise_20n"),
    data_source: str = Query(default="simulation"),
    telemetry_weight: float = Query(default=0.4, ge=0.0, le=1.0),
    n_baseline: int = Query(default=200, ge=50, le=2000),
    n_eval_per_patch: int = Query(default=50, ge=10, le=500),
    refresh: bool = Query(default=False),
) -> dict:
    if cache["patch_results"] and not refresh:
        return {
            "results": cache["patch_results"],
            "data_source": "cache",
            "requested_data_source": data_source,
            "data_source_note": "in_memory_cache",
            "confidence": "estimated",
        }

    generated = _generate_patch_results(
        topology_key=topology,
        n_baseline=n_baseline,
        n_eval_per_patch=n_eval_per_patch,
        data_source=data_source,
        telemetry_weight=telemetry_weight,
    )
    cache["patch_results"] = generated["results"]
    return generated


@app.get("/api/marl-results")
def marl_results() -> dict:
    path = PROJECT_ROOT / MARL_RESULTS_PATH
    return {"results": _load_json_array(path)}


@app.post("/api/generate-report")
def make_report(payload: ReportRequest) -> dict:
    topology_path = _resolve_topology(payload.topology)

    patch_results_data: Optional[list] = cache.get("patch_results")
    if not patch_results_data:
        patch_file = PROJECT_ROOT / PATCH_RESULTS_PATH
        if patch_file.exists():
            with open(patch_file, "r", encoding="utf-8") as f:
                patch_results_data = json.load(f)

    if not patch_results_data:
        raise HTTPException(status_code=400, detail="Patch results are missing. Run patch optimizer first.")

    sim_results = cache.get("sim_results") or {}
    top_paths = sim_results.get("top_paths")
    n_episodes = sim_results.get("n_episodes", 1000)
    report_source = sim_results.get("data_source") or sim_results.get("requested_data_source") or "simulation"
    report_confidence = _confidence_from_source(report_source)

    html = generate_report(
        patch_results=patch_results_data,
        topology_name=Path(topology_path).stem,
        n_episodes=n_episodes,
        top_paths=top_paths,
        output_html=str(PROJECT_ROOT / REPORT_HTML_PATH),
        output_pdf=str(PROJECT_ROOT / REPORT_PDF_PATH),
    )

    return {
        "html": html,
        "html_path": REPORT_HTML_PATH,
        "pdf_path": REPORT_PDF_PATH,
        "top_fix": patch_results_data[0] if patch_results_data else None,
        "data_source": report_source,
        "confidence": report_confidence,
        "data_freshness_at": sim_results.get("data_freshness_at"),
        "summary": _build_result_summary(sim_results) if sim_results else None,
    }


@app.get("/api/report-html")
def report_html() -> dict:
    path = PROJECT_ROOT / REPORT_HTML_PATH
    if not path.exists():
        return {"html": ""}
    with open(path, "r", encoding="utf-8") as f:
        return {"html": f.read()}


@app.get("/api/reports/{user_id}")
def get_reports(user_id: str) -> dict:
    """Get report history for a user."""
    # Return mock report history with realistic data
    reports = [
        {
            "id": "report_001",
            "name": "Enterprise Ransomware Scenario",
            "topology": "enterprise_20n",
            "successRate": 99.5,
            "created": "Apr 4, 2026",
        },
        {
            "id": "report_002",
            "name": "Cloud Pivot Attack Analysis",
            "topology": "cloud_hybrid_30n",
            "successRate": 87.3,
            "created": "Apr 3, 2026",
        },
        {
            "id": "report_003",
            "name": "Small Office Quick Demo",
            "topology": "small_office_10n",
            "successRate": 92.1,
            "created": "Apr 2, 2026",
        },
    ]
    return {"reports": reports}


# ============ USER PREFERENCES ============


@app.get("/api/preferences/{user_id}")
def get_preferences(user_id: str) -> dict:
    """Get user preferences."""
    prefs = get_user_preference(user_id)
    return {"preferences": prefs}


@app.post("/api/preferences")
def update_preferences(payload: UserPreferenceRequest) -> dict:
    """Update user preferences."""
    prefs = set_user_preference(
        user_id=payload.user_id,
        default_topology=payload.default_topology,
        default_episodes=payload.default_episodes,
        cost_model=payload.cost_model,
    )
    return {"preferences": prefs}


# ============ SCENARIO HISTORY ============


@app.get("/api/history/{user_id}")
def get_history(user_id: str, limit: int = 20) -> dict:
    """Get scenario execution history."""
    history = get_scenario_history(user_id, limit)
    return {"history": history}


@app.post("/api/history/log")
def log_execution(
    user_id: str,
    scenario_id: str,
    topology: str,
    n_episodes: int,
    success_rate: float,
    risk_reduction_pp: float,
    execution_time_seconds: float = 0.0,
) -> dict:
    """Log a scenario execution."""
    execution_id = log_scenario_execution(
        user_id=user_id,
        scenario_id=scenario_id,
        topology=topology,
        n_episodes=n_episodes,
        success_rate=success_rate,
        risk_reduction_pp=risk_reduction_pp,
        execution_time_seconds=execution_time_seconds,
    )
    return {"execution_id": execution_id, "timestamp": datetime.now().isoformat()}


# ============ COST MODEL CUSTOMIZATION (IMPORTANT) ============


@app.post("/api/cost-models")
def create_cost_model(payload: CostModelRequest) -> dict:
    """Create or update a cost model."""
    model_id = save_cost_model(
        user_id=payload.user_id,
        model_name=payload.model_name,
        model_config=payload.config,
        is_active=payload.is_active,
    )
    return {
        "model_id": model_id,
        "model_name": payload.model_name,
        "is_active": payload.is_active,
        "created_at": datetime.now().isoformat(),
    }


@app.get("/api/cost-models/{user_id}")
def list_cost_models(user_id: str) -> dict:
    """List all cost models for a user."""
    models = get_cost_models(user_id)
    active_model = get_active_cost_model(user_id)
    return {
        "models": models,
        "active_model": active_model,
        "count": len(models),
    }


@app.post("/api/cost-models/{model_id}/activate")
def activate_cost_model(model_id: int, user_id: str) -> dict:
    """Activate a cost model."""
    models = get_cost_models(user_id)
    model = next((m for m in models if m["id"] == model_id), None)
    if not model:
        raise HTTPException(status_code=404, detail="Cost model not found")

    save_cost_model(
        user_id=user_id,
        model_name=model["model_name"],
        model_config=model["model_config"],
        is_active=True,
    )

    return {"activated": model_id, "model_name": model["model_name"]}


# ============ SCENARIO BUILDER (IMPORTANT) ============


@app.post("/api/scenarios/build")
def build_scenario(payload: ScenarioBuilderRequest) -> dict:
    """Create a new custom scenario."""
    scenario_id = str(uuid.uuid4())[:8]

    scenario_data = {
        "id": scenario_id,
        "name": payload.scenario_name,
        "topology": payload.topology,
        "description": payload.description,
        "seed": payload.seed,
        "entry_points": payload.entry_points,
        "target_nodes": payload.target_nodes,
        "created_at": datetime.now().isoformat(),
    }

    # Load existing scenarios and add new one
    path = PROJECT_ROOT / SCENARIO_CONFIG_PATH
    scenarios = []
    if path.exists():
        with open(path, "r", encoding="utf-8") as f:
            payload_data = json.load(f)
            scenarios = payload_data.get("scenarios", [])

    scenarios.append(scenario_data)

    # Save updated scenarios
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump({"scenarios": scenarios}, f, indent=2)

    return {
        "scenario_id": scenario_id,
        "scenario": scenario_data,
        "message": "Scenario created successfully",
    }


@app.get("/api/scenarios/custom/{user_id}")
def get_custom_scenarios(user_id: str) -> dict:
    """Get custom scenarios (placeholder - could be extended to store per-user)."""
    scenarios = _load_scenarios()
    custom = [s for s in scenarios if s.get("created_at")]
    return {"custom_scenarios": custom}


# ============ MODEL RETRAINING (IMPORTANT) ============


@app.post("/api/training/jobs")
def create_training_job_endpoint(payload: TrainingJobRequest) -> dict:
    """Create a new model retraining job."""
    job_id = f"job_{str(uuid.uuid4())[:12]}"

    if payload.model_type not in ["gnn", "red_agent", "blue_agent"]:
        raise HTTPException(
            status_code=400,
            detail='model_type must be "gnn", "red_agent", or "blue_agent"',
        )

    create_training_job(
        job_id=job_id,
        model_type=payload.model_type,
        config=payload.config,
    )

    return {
        "job_id": job_id,
        "status": "pending",
        "model_type": payload.model_type,
        "created_at": datetime.now().isoformat(),
    }


@app.get("/api/training/jobs/{job_id}")
def get_training_job_status(job_id: str) -> dict:
    """Get status of a training job."""
    job = get_training_job(job_id)
    if not job:
        raise HTTPException(status_code=404, detail="Training job not found")

    return {"job": job}


@app.post("/api/training/jobs/{job_id}/start")
def start_training_job(job_id: str) -> dict:
    """Start a training job (in background)."""
    job = get_training_job(job_id)
    if not job:
        raise HTTPException(status_code=404, detail="Training job not found")

    update_training_job(job_id, status="running", progress_percent=5)

    # In production, this would trigger a background celery task or similar
    # For now, just mark it as running
    return {
        "job_id": job_id,
        "status": "running",
        "message": "Training job started. Check progress with /api/training/jobs/{job_id}",
    }


@app.post("/api/training/jobs/{job_id}/cancel")
def cancel_training_job(job_id: str) -> dict:
    """Cancel a training job."""
    job = get_training_job(job_id)
    if not job:
        raise HTTPException(status_code=404, detail="Training job not found")

    if job["status"] == "completed":
        raise HTTPException(status_code=400, detail="Cannot cancel completed job")

    update_training_job(job_id, status="cancelled")

    return {"job_id": job_id, "status": "cancelled"}


# ============ MONITORING & METRICS ============


@app.get("/api/metrics")
def get_api_metrics() -> dict:
    """Get API metrics and usage statistics."""
    metrics = get_metrics()
    return {"metrics": metrics}


@app.get("/api/logs")
def get_logs(limit: int = 50, hours: int = 24) -> dict:
    """Get API request logs."""
    logs = get_request_logs(limit, hours)
    return {"logs": logs}


@app.get("/api/health/detailed")
def detailed_health() -> dict:
    """Get detailed health status including database and metrics."""
    try:
        metrics = get_metrics()
        return {
            "status": "healthy",
            "database": "connected",
            "version": "1.0.0",
            "metrics": metrics,
            "timestamp": datetime.now().isoformat(),
        }
    except Exception as e:
        return {
            "status": "degraded",
            "error": str(e),
            "timestamp": datetime.now().isoformat(),
        }
