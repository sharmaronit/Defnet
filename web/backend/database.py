"""SQLite persistence layer for DefendNet Web API."""

import json
import sqlite3
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional

DB_PATH = Path(__file__).parent / "defendnet.db"


def init_db() -> None:
    """Initialize database schema."""
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()

    # User preferences
    c.execute(
        """CREATE TABLE IF NOT EXISTS user_preferences (
        id INTEGER PRIMARY KEY,
        user_id TEXT UNIQUE NOT NULL,
        default_topology TEXT DEFAULT 'enterprise_20n',
        default_episodes INTEGER DEFAULT 1000,
        cost_model_customization TEXT,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    )"""
    )

    # Scenario history
    c.execute(
        """CREATE TABLE IF NOT EXISTS scenario_history (
        id INTEGER PRIMARY KEY,
        user_id TEXT NOT NULL,
        scenario_id TEXT NOT NULL,
        topology TEXT NOT NULL,
        n_episodes INTEGER,
        success_rate REAL,
        risk_reduction_pp REAL,
        top_patch_node TEXT,
        top_patch_cve TEXT,
        execution_time_seconds REAL,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    )"""
    )

    # Analysis results cache
    c.execute(
        """CREATE TABLE IF NOT EXISTS analysis_results (
        id INTEGER PRIMARY KEY,
        analysis_id TEXT UNIQUE NOT NULL,
        topology TEXT NOT NULL,
        analysis_type TEXT NOT NULL,
        result TEXT NOT NULL,
        execution_time_seconds REAL,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    )"""
    )

    # Cost model versions
    c.execute(
        """CREATE TABLE IF NOT EXISTS cost_models (
        id INTEGER PRIMARY KEY,
        user_id TEXT NOT NULL,
        model_name TEXT NOT NULL,
        model_config TEXT NOT NULL,
        is_active INTEGER DEFAULT 0,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        UNIQUE(user_id, model_name)
    )"""
    )

    # API request logs
    c.execute(
        """CREATE TABLE IF NOT EXISTS request_logs (
        id INTEGER PRIMARY KEY,
        endpoint TEXT NOT NULL,
        method TEXT NOT NULL,
        status_code INTEGER,
        response_time_ms REAL,
        user_id TEXT,
        error_message TEXT,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    )"""
    )

    # Model training jobs
    c.execute(
        """CREATE TABLE IF NOT EXISTS training_jobs (
        id INTEGER PRIMARY KEY,
        job_id TEXT UNIQUE NOT NULL,
        model_type TEXT NOT NULL,
        status TEXT DEFAULT 'pending',
        progress_percent INTEGER DEFAULT 0,
        config TEXT,
        result TEXT,
        error_message TEXT,
        started_at TIMESTAMP,
        completed_at TIMESTAMP,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    )"""
    )

    conn.commit()
    conn.close()


# ============ User Preferences ============


def set_user_preference(
    user_id: str,
    default_topology: Optional[str] = None,
    default_episodes: Optional[int] = None,
    cost_model: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Set user preferences."""
    init_db()
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()

    # Check if user exists
    c.execute("SELECT id FROM user_preferences WHERE user_id = ?", (user_id,))
    exists = c.fetchone()

    cost_model_json = json.dumps(cost_model) if cost_model else None

    if exists:
        c.execute(
            """UPDATE user_preferences 
            SET default_topology = COALESCE(?, default_topology),
                default_episodes = COALESCE(?, default_episodes),
                cost_model_customization = COALESCE(?, cost_model_customization),
                updated_at = CURRENT_TIMESTAMP
            WHERE user_id = ?""",
            (default_topology, default_episodes, cost_model_json, user_id),
        )
    else:
        c.execute(
            """INSERT INTO user_preferences 
            (user_id, default_topology, default_episodes, cost_model_customization)
            VALUES (?, ?, ?, ?)""",
            (user_id, default_topology or "enterprise_20n", default_episodes or 1000, cost_model_json),
        )

    conn.commit()
    conn.close()
    return get_user_preference(user_id)


def get_user_preference(user_id: str) -> Dict[str, Any]:
    """Get user preferences."""
    init_db()
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()

    c.execute("SELECT * FROM user_preferences WHERE user_id = ?", (user_id,))
    row = c.fetchone()
    conn.close()

    if not row:
        return {
            "user_id": user_id,
            "default_topology": "enterprise_20n",
            "default_episodes": 1000,
            "cost_model_customization": None,
        }

    return {
        "user_id": row[1],
        "default_topology": row[2],
        "default_episodes": row[3],
        "cost_model_customization": json.loads(row[4]) if row[4] else None,
        "created_at": row[5],
        "updated_at": row[6],
    }


# ============ Scenario History ============


def log_scenario_execution(
    user_id: str,
    scenario_id: str,
    topology: str,
    n_episodes: int,
    success_rate: float,
    risk_reduction_pp: float,
    top_patch: Optional[Dict[str, str]] = None,
    execution_time_seconds: float = 0.0,
) -> int:
    """Log a scenario execution."""
    init_db()
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()

    top_patch_node = top_patch.get("node_id") if top_patch else None
    top_patch_cve = top_patch.get("cve_id") if top_patch else None

    c.execute(
        """INSERT INTO scenario_history 
        (user_id, scenario_id, topology, n_episodes, success_rate, risk_reduction_pp, 
         top_patch_node, top_patch_cve, execution_time_seconds)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        (
            user_id,
            scenario_id,
            topology,
            n_episodes,
            success_rate,
            risk_reduction_pp,
            top_patch_node,
            top_patch_cve,
            execution_time_seconds,
        ),
    )

    conn.commit()
    record_id = c.lastrowid
    conn.close()
    return record_id


def get_scenario_history(user_id: str, limit: int = 20) -> List[Dict[str, Any]]:
    """Get scenario execution history for user."""
    init_db()
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()

    c.execute(
        """SELECT * FROM scenario_history 
        WHERE user_id = ? 
        ORDER BY created_at DESC 
        LIMIT ?""",
        (user_id, limit),
    )
    rows = c.fetchall()
    conn.close()

    return [
        {
            "id": row[0],
            "scenario_id": row[2],
            "topology": row[3],
            "n_episodes": row[4],
            "success_rate": row[5],
            "risk_reduction_pp": row[6],
            "top_patch_node": row[7],
            "top_patch_cve": row[8],
            "execution_time_seconds": row[9],
            "created_at": row[10],
        }
        for row in rows
    ]


# ============ Cost Models ============


def save_cost_model(
    user_id: str, model_name: str, model_config: Dict[str, Any], is_active: bool = False
) -> int:
    """Save a cost model configuration."""
    init_db()
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()

    model_json = json.dumps(model_config)

    try:
        c.execute(
            """INSERT INTO cost_models (user_id, model_name, model_config, is_active)
            VALUES (?, ?, ?, ?)""",
            (user_id, model_name, model_json, 1 if is_active else 0),
        )
    except sqlite3.IntegrityError:
        # Update existing
        c.execute(
            """UPDATE cost_models SET model_config = ?, is_active = ? 
            WHERE user_id = ? AND model_name = ?""",
            (model_json, 1 if is_active else 0, user_id, model_name),
        )

    conn.commit()
    record_id = c.lastrowid
    conn.close()
    return record_id


def get_cost_models(user_id: str) -> List[Dict[str, Any]]:
    """Get all cost models for a user."""
    init_db()
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()

    c.execute("SELECT id, model_name, model_config, is_active, created_at FROM cost_models WHERE user_id = ?", (user_id,))
    rows = c.fetchall()
    conn.close()

    return [
        {
            "id": row[0],
            "model_name": row[1],
            "model_config": json.loads(row[2]),
            "is_active": bool(row[3]),
            "created_at": row[4],
        }
        for row in rows
    ]


def get_active_cost_model(user_id: str) -> Optional[Dict[str, Any]]:
    """Get the active cost model for a user."""
    models = get_cost_models(user_id)
    active = next((m for m in models if m["is_active"]), None)
    return active


# ============ Request Logging ============


def log_request(
    endpoint: str,
    method: str,
    status_code: int,
    response_time_ms: float,
    user_id: Optional[str] = None,
    error_message: Optional[str] = None,
) -> None:
    """Log an API request."""
    init_db()
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()

    c.execute(
        """INSERT INTO request_logs 
        (endpoint, method, status_code, response_time_ms, user_id, error_message)
        VALUES (?, ?, ?, ?, ?, ?)""",
        (endpoint, method, status_code, response_time_ms, user_id, error_message),
    )

    conn.commit()
    conn.close()


def get_request_logs(limit: int = 100, hours: int = 24) -> List[Dict[str, Any]]:
    """Get recent request logs."""
    init_db()
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()

    c.execute(
        f"""SELECT * FROM request_logs 
        WHERE created_at > datetime('now', '-{hours} hours')
        ORDER BY created_at DESC 
        LIMIT ?""",
        (limit,),
    )
    rows = c.fetchall()
    conn.close()

    return [
        {
            "id": row[0],
            "endpoint": row[1],
            "method": row[2],
            "status_code": row[3],
            "response_time_ms": row[4],
            "user_id": row[5],
            "error_message": row[6],
            "created_at": row[7],
        }
        for row in rows
    ]


def get_metrics() -> Dict[str, Any]:
    """Get API metrics."""
    init_db()
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()

    c.execute('SELECT COUNT(*) FROM request_logs WHERE created_at > datetime("now", "-1 hour")')
    requests_1h = c.fetchone()[0]

    c.execute('SELECT AVG(response_time_ms) FROM request_logs WHERE created_at > datetime("now", "-1 hour")')
    avg_response_time = c.fetchone()[0] or 0.0

    c.execute('SELECT COUNT(*) FROM request_logs WHERE status_code >= 400')
    total_errors = c.fetchone()[0]

    c.execute('SELECT COUNT(DISTINCT user_id) FROM scenario_history')
    unique_users = c.fetchone()[0]

    c.execute('SELECT COUNT(*) FROM scenario_history')
    total_scenarios_run = c.fetchone()[0]

    conn.close()

    return {
        "requests_last_1h": requests_1h,
        "avg_response_time_ms": round(avg_response_time, 2),
        "total_errors": total_errors,
        "unique_users": unique_users,
        "total_scenarios_run": total_scenarios_run,
    }


# ============ Training Jobs ============


def create_training_job(job_id: str, model_type: str, config: Dict[str, Any]) -> str:
    """Create a new training job."""
    init_db()
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()

    config_json = json.dumps(config)

    c.execute(
        """INSERT INTO training_jobs (job_id, model_type, status, config)
        VALUES (?, ?, ?, ?)""",
        (job_id, model_type, "pending", config_json),
    )

    conn.commit()
    conn.close()
    return job_id


def update_training_job(
    job_id: str,
    status: Optional[str] = None,
    progress_percent: Optional[int] = None,
    result: Optional[Dict[str, Any]] = None,
    error_message: Optional[str] = None,
) -> None:
    """Update training job status."""
    init_db()
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()

    updates = []
    params = []

    if status:
        updates.append("status = ?")
        params.append(status)
    if progress_percent is not None:
        updates.append("progress_percent = ?")
        params.append(progress_percent)
    if result:
        updates.append("result = ?")
        params.append(json.dumps(result))
    if error_message:
        updates.append("error_message = ?")
        params.append(error_message)

    if status == "completed":
        updates.append("completed_at = CURRENT_TIMESTAMP")
    if status == "running" and not any("started_at" in u for u in updates):
        updates.append("started_at = CURRENT_TIMESTAMP")

    params.append(job_id)

    query = f"UPDATE training_jobs SET {', '.join(updates)} WHERE job_id = ?"
    c.execute(query, params)

    conn.commit()
    conn.close()


def get_training_job(job_id: str) -> Optional[Dict[str, Any]]:
    """Get training job details."""
    init_db()
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()

    c.execute("SELECT * FROM training_jobs WHERE job_id = ?", (job_id,))
    row = c.fetchone()
    conn.close()

    if not row:
        return None

    return {
        "id": row[0],
        "job_id": row[1],
        "model_type": row[2],
        "status": row[3],
        "progress_percent": row[4],
        "config": json.loads(row[5]) if row[5] else None,
        "result": json.loads(row[6]) if row[6] else None,
        "error_message": row[7],
        "started_at": row[8],
        "completed_at": row[9],
        "created_at": row[10],
    }
