export const API_BASE = "/api";

export type DataSource = "simulation" | "telemetry" | "hybrid";
export type AppMode = "reality" | "demo";

export type ReplayStep = {
  step: number;
  node_id: string;
  node_type: string;
  software: string;
  version: string;
  num_vulns: number;
  max_cvss: number;
  compromise_probability: number;
  is_critical_asset: boolean;
  is_entry_point: boolean;
  edge: null | {
    source: string;
    target: string;
    connection_type: string;
    permission_level: string;
    has_firewall: boolean;
  };
};

export type SimulationReplay = {
  simulation_id?: string;
  topology: string;
  path: string[];
  steps: ReplayStep[];
  success_rate: number;
  n_episodes: number;
  successful_runs: number;
  failed_runs: number;
  total_unique_paths: number;
  selected_path_count: number;
  selected_path_frequency: number;
  reaches_critical_asset: boolean;
  data_source: DataSource;
  requested_data_source: DataSource;
  data_source_note?: string | null;
  confidence: string;
  analysis_engine: "trained_red_agent" | "rule_based" | "telemetry_events";
  generated_at: string;
  evidence?: {
    kind: "world_model_simulation";
    safety: string;
    topology: {
      key: string;
      snapshot_sha256: string;
      nodes: number;
      edges: number;
      critical_assets: number;
      tagged_cves: number;
    };
    model: {
      engine: string;
      policy_engine?: string;
      transition_engine?: TransitionEngine;
      detection_prob?: number | null;
      detection_rate?: number | null;
      checkpoint_present: boolean;
      seed: number;
    };
    execution: {
      requested_episodes: number;
      completed_episodes: number;
      successful_runs: number;
      failed_runs: number;
      unique_paths: number;
    };
    reproduce: string;
  };
};

export type SimulationResponse = {
  replay: SimulationReplay;
  summary?: {
    takeaway?: string;
    bullets?: string[];
  };
};

export type SavedSimulationRun = {
  simulation_id: string;
  mode: AppMode;
  topology: string;
  seed: number;
  requested_episodes: number;
  completed_episodes: number;
  success_rate: number;
  successful_runs: number;
  failed_runs: number;
  unique_paths: number;
  created_at: string;
};

export type SavedRunResult = {
  n_episodes?: number;
  successful_runs?: number;
  detected_runs?: number;
  detection_rate?: number;
  /** share of attacks that passed through each asset */
  node_frequency?: Record<string, number>;
  /** share of attacks that used each link, keyed "source||target" */
  edge_frequency?: Record<string, number>;
  transition_engine?: string;
  policy_engine?: string;
};

export type SavedSimulationDetail = SavedSimulationRun & {
  replay: SimulationReplay;
  paths: { rank: number; path: string | string[]; count: number; frequency: number }[];
  result?: SavedRunResult;
};

export type RealityReadiness = {
  ready: boolean;
  missing: string[];
  assets: number;
  relationships: number;
  findings: number;
  patchable_findings: number;
  critical_findings: number;
};
export type RealityExposure = {
  ready: boolean;
  readiness: RealityReadiness;
  findings: any[];
  assets: any[];
  paths: any[];
  provenance?: string;
};
export type RealityPatchRoi = {
  ready: boolean;
  readiness: RealityReadiness;
  results: any[];
  provenance?: string;
};

export type ResponseCommand = {
  command_id: string;
  endpoint_id: string;
  action: "quarantine" | "restore";
  status: "pending" | "delivered" | "succeeded" | "failed";
  reason: string;
  requested_by: string;
  error_message?: string | null;
  requested_at: string;
  delivered_at?: string | null;
  completed_at?: string | null;
};

export type EndpointAgent = {
  endpoint_id: string;
  hostname: string;
  ip_address?: string | null;
  topology: string;
  agent_version: string;
  platform?: string | null;
  quarantined: boolean;
  last_error?: string | null;
  metadata: Record<string, unknown>;
  first_seen_at: string;
  last_seen_at: string;
  status: "active" | "offline";
  seconds_since_last_seen?: number | null;
  event_count: number;
  threat_count: number;
  latest_command?: ResponseCommand | null;
  security_state?: "healthy" | "warning" | "compromised" | "critical" | "quarantined" | "affected";
  open_incident_count?: number;
  latest_incident?: EndpointIncident | null;
  server_link_disconnected?: boolean;
  /** own: enrolled with its own key; revoked: IT revoked that key; shared: older shared key. */
  key_state?: "own" | "revoked" | "shared";
  key_created_at?: string | null;
  key_revoked_at?: string | null;
};

export type EnrollmentCode = {
  code_id: string;
  label: string;
  created_by: string;
  created_at: string;
  expires_at: string;
  used_at?: string | null;
  used_by_endpoint?: string | null;
  cancelled_at?: string | null;
  state: "active" | "used" | "cancelled" | "expired";
};

export type EndpointIncident = {
  incident_id: string;
  endpoint_id: string;
  source: "microsoft_defender" | "simulated" | string;
  severity: string;
  summary: string;
  status: "open" | "resolved";
  created_at: string;
  resolved_at?: string | null;
};

export type AppNotification = {
  notification_id: string;
  endpoint_id?: string | null;
  incident_id?: string | null;
  kind: string;
  severity: "critical" | "warning" | "info";
  title: string;
  message: string;
  read_at?: string | null;
  created_at: string;
};

export type TelemetryEvent = {
  event_id: string;
  timestamp: string;
  source_node: string;
  target_node: string;
  event_type: string;
  blocked: boolean;
  raw?: Record<string, unknown>;
};

async function errorMessage(res: Response, fallback: string) {
  try {
    const body = await res.json();
    return typeof body?.detail === "string" ? body.detail : fallback;
  } catch {
    return fallback;
  }
}

export async function fetchStatus(topology: string = "enterprise_20n", mode: AppMode = "reality") {
  const res = await fetch(`${API_BASE}/status?topology=${topology}&mode=${mode}`);
  if (!res.ok) throw new Error("Failed to fetch status");
  return res.json();
}

export type RealityOverview = {
  enrolled_assets: number;
  active_assets: number;
  affected_assets: number;
  open_incidents: number;
  telemetry_events: number;
  last_telemetry_at?: string | null;
  coverage_percent: number;
  relationships: number;
  readiness: Record<string, boolean>;
  analytics_ready: boolean;
};
export async function fetchRealityOverview(topology = "enterprise_20n"): Promise<RealityOverview> {
  const res = await fetch(`${API_BASE}/reality/overview?topology=${topology}`);
  if (!res.ok) throw new Error("Failed to fetch live posture");
  return res.json();
}
export async function fetchRealityTopology(topology = "enterprise_20n") {
  const res = await fetch(`${API_BASE}/reality/topology?topology=${topology}`);
  if (!res.ok) throw new Error("Failed to fetch live topology");
  return res.json();
}

export async function fetchTopologies(): Promise<{ topologies: Record<string, string> }> {
  const res = await fetch(`${API_BASE}/topologies`);
  if (!res.ok) throw new Error(await errorMessage(res, "Failed to fetch topologies"));
  return res.json();
}

export async function fetchTopology(
  topology: string = "enterprise_20n",
  mode: AppMode = "reality",
) {
  const res = await fetch(`${API_BASE}/topology/${topology}?mode=${mode}`);
  if (!res.ok) throw new Error("Failed to fetch topology");
  return res.json();
}

export async function fetchTelemetryStatus(
  topology: string = "enterprise_20n",
  mode: AppMode = "reality",
) {
  const res = await fetch(`${API_BASE}/telemetry/status?topology=${topology}&mode=${mode}`);
  if (!res.ok) throw new Error("Failed to fetch telemetry status");
  return res.json();
}

export async function fetchEndpoints(
  topology: string = "enterprise_20n",
  mode: AppMode = "reality",
): Promise<{ endpoints: EndpointAgent[]; count: number; server_time: string }> {
  const params = new URLSearchParams({ topology, mode });
  const res = await fetch(`${API_BASE}/endpoints?${params}`);
  if (!res.ok) throw new Error(await errorMessage(res, "Failed to fetch endpoints"));
  return res.json();
}

export async function fetchTelemetryEvents(
  topology: string = "enterprise_20n",
  limit: number = 200,
  mode: AppMode = "reality",
): Promise<{ events: TelemetryEvent[] }> {
  const params = new URLSearchParams({ topology, limit: String(limit), mode });
  const res = await fetch(`${API_BASE}/telemetry/events?${params}`);
  if (!res.ok) throw new Error(await errorMessage(res, "Failed to fetch telemetry events"));
  return res.json();
}

export async function sendEndpointCommand(
  endpointId: string,
  action: "quarantine" | "restore",
  reason: string,
  requestedBy: string,
  responseKey: string,
  mode: AppMode = "reality",
): Promise<{ command: ResponseCommand }> {
  const res = await fetch(
    `${API_BASE}/endpoints/${encodeURIComponent(endpointId)}/commands?mode=${mode}`,
    {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-API-Key": responseKey },
      body: JSON.stringify({ action, reason, requested_by: requestedBy }),
    },
  );
  if (!res.ok) throw new Error(await errorMessage(res, "Endpoint response command failed"));
  return res.json();
}

/** Forget a laptop and everything it sent. The server refuses while it is quarantined. */
export async function removeEndpoint(
  endpointId: string,
  reason: string,
  requestedBy: string,
  responseKey: string,
): Promise<{ endpoint_id: string; removed: Record<string, number> }> {
  const query = new URLSearchParams({ reason, requested_by: requestedBy });
  const res = await fetch(`${API_BASE}/endpoints/${encodeURIComponent(endpointId)}?${query}`, {
    method: "DELETE",
    headers: { "X-API-Key": responseKey },
  });
  if (!res.ok) throw new Error(await errorMessage(res, "Unable to remove the laptop"));
  return res.json();
}

/** Create a one-time code a new laptop's setup swaps for its own key. The code is returned only here. */
export async function createEnrollmentCode(
  label: string,
  requestedBy: string,
  expiresHours: number,
  responseKey: string,
): Promise<{ code: string; enrollment: EnrollmentCode }> {
  const res = await fetch(`${API_BASE}/enrollment-codes`, {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-API-Key": responseKey },
    body: JSON.stringify({ label, requested_by: requestedBy, expires_hours: expiresHours }),
  });
  if (!res.ok) throw new Error(await errorMessage(res, "Unable to create an enrollment code"));
  return res.json();
}

export async function fetchEnrollmentCodes(responseKey: string): Promise<{ codes: EnrollmentCode[] }> {
  const res = await fetch(`${API_BASE}/enrollment-codes`, { headers: { "X-API-Key": responseKey } });
  if (!res.ok) throw new Error(await errorMessage(res, "Unable to list enrollment codes"));
  return res.json();
}

export async function cancelEnrollmentCode(codeId: string, responseKey: string) {
  const res = await fetch(`${API_BASE}/enrollment-codes/${encodeURIComponent(codeId)}`, {
    method: "DELETE",
    headers: { "X-API-Key": responseKey },
  });
  if (!res.ok) throw new Error(await errorMessage(res, "Unable to cancel the code"));
  return res.json();
}

/** Stop one laptop's own key working. It needs a new enrollment code to report again. */
export async function revokeEndpointKey(
  endpointId: string,
  reason: string,
  requestedBy: string,
  responseKey: string,
) {
  const res = await fetch(`${API_BASE}/endpoints/${encodeURIComponent(endpointId)}/revoke-key`, {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-API-Key": responseKey },
    body: JSON.stringify({ requested_by: requestedBy, reason }),
  });
  if (!res.ok) throw new Error(await errorMessage(res, "Unable to revoke the key"));
  return res.json();
}

export async function resolveIncident(
  incidentId: string,
  resolvedBy: string,
  reason: string,
  responseKey: string,
) {
  const res = await fetch(`${API_BASE}/incidents/${encodeURIComponent(incidentId)}/resolve`, {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-API-Key": responseKey },
    body: JSON.stringify({ resolved_by: resolvedBy, reason }),
  });
  if (!res.ok) throw new Error(await errorMessage(res, "Unable to resolve incident"));
  return res.json();
}

export async function setServerLink(
  endpointId: string,
  disconnected: boolean,
  requestedBy: string,
  reason: string,
  responseKey: string,
) {
  const res = await fetch(`${API_BASE}/endpoints/${encodeURIComponent(endpointId)}/server-link`, {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-API-Key": responseKey },
    body: JSON.stringify({ disconnected, requested_by: requestedBy, reason }),
  });
  if (!res.ok) throw new Error(await errorMessage(res, "Unable to update server link"));
  return res.json();
}

export async function fetchNotifications(): Promise<{
  notifications: AppNotification[];
  unread_count: number;
}> {
  const res = await fetch(`${API_BASE}/notifications`);
  if (!res.ok) throw new Error("Failed to fetch notifications");
  return res.json();
}

export async function markAllNotificationsRead() {
  const res = await fetch(`${API_BASE}/notifications/read`, { method: "POST" });
  if (!res.ok) throw new Error("Failed to update notifications");
}

export async function clearAllNotifications() {
  const res = await fetch(`${API_BASE}/notifications`, { method: "DELETE" });
  if (!res.ok) throw new Error("Failed to clear notifications");
  return res.json() as Promise<{ ok: boolean; cleared: number }>;
}

export async function markNotificationRead(notificationId: string) {
  const res = await fetch(`${API_BASE}/notifications/${encodeURIComponent(notificationId)}/read`, {
    method: "POST",
  });
  if (!res.ok) throw new Error("Failed to update notification");
}

export type TransitionEngine = "rule_based" | "gnn";

export async function runSimulation(
  topology: string = "enterprise_20n",
  data_source: DataSource = "simulation",
  telemetry_weight: number = 0.4,
  n_episodes: number = 1000,
  mode: AppMode = "reality",
  seed: number = 42,
  transition_engine: TransitionEngine = "rule_based",
): Promise<SimulationResponse> {
  const res = await fetch(`${API_BASE}/simulate`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ topology, data_source, telemetry_weight, n_episodes, mode, seed, transition_engine }),
  });
  if (!res.ok) throw new Error(await errorMessage(res, "Failed to run simulation"));
  return res.json();
}

/** One simulated attack, as reported live while a run is in progress. */
export type LiveAttack = {
  episode: number;
  path: string[];
  /** Links the attacker crossed, in order: [from, to]. */
  hops: [string, string][];
  reached: boolean;
  detected: boolean;
  steps: number;
};

export type SimulationJob = {
  job_id: string;
  status: "running" | "done" | "failed" | "cancelled";
  topology: string;
  transition_engine: TransitionEngine;
  seed: number;
  total: number;
  done: number;
  reached: number;
  detected: number;
  ran_out: number;
  success_rate: number;
  attacks_per_second: number;
  elapsed_seconds: number;
  eta_seconds: number | null;
  /** Times each node was taken so far (entry nodes excluded). */
  node_hits: Record<string, number>;
  /** Times each link "source||target" was crossed so far. */
  edge_hits: Record<string, number>;
  recent: LiveAttack[];
  started_at: string;
  simulation_id: string | null;
  error: string | null;
};

/** Start a world-model run in the background. If one is already running, returns that one. */
export async function startSimulationJob(params: {
  topology: string;
  n_episodes: number;
  seed: number;
  transition_engine: TransitionEngine;
}): Promise<SimulationJob> {
  const res = await fetch(`${API_BASE}/simulate/jobs`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ ...params, data_source: "simulation", mode: "reality" }),
  });
  if (res.status === 409) {
    const current = await fetchCurrentSimulationJob();
    if (current) return current;
  }
  if (!res.ok) throw new Error(await errorMessage(res, "Failed to start the simulation"));
  return res.json();
}

export async function fetchSimulationJob(jobId: string): Promise<SimulationJob> {
  const res = await fetch(`${API_BASE}/simulate/jobs/${encodeURIComponent(jobId)}`);
  if (!res.ok) throw new Error(await errorMessage(res, "Lost track of the running simulation"));
  return res.json();
}

export async function fetchCurrentSimulationJob(): Promise<SimulationJob | null> {
  const res = await fetch(`${API_BASE}/simulate/jobs/current`);
  if (!res.ok) return null;
  return (await res.json()).job ?? null;
}

export async function cancelSimulationJob(jobId: string): Promise<SimulationJob> {
  const res = await fetch(`${API_BASE}/simulate/jobs/${encodeURIComponent(jobId)}/cancel`, { method: "POST" });
  if (!res.ok) throw new Error(await errorMessage(res, "Couldn't stop the simulation"));
  return res.json();
}

export async function fetchReplayLatest(
  topology: string = "enterprise_20n",
  mode: AppMode = "reality",
): Promise<{ replay: SimulationReplay | null }> {
  const params = new URLSearchParams({ topology, mode });
  const res = await fetch(`${API_BASE}/replay/latest?${params}`);
  if (!res.ok) throw new Error(await errorMessage(res, "Failed to fetch replay latest"));
  return res.json();
}

export async function fetchSavedSimulations(): Promise<{ runs: SavedSimulationRun[] }> {
  const res = await fetch(`${API_BASE}/simulations/saved`);
  if (!res.ok) throw new Error(await errorMessage(res, "Failed to load saved simulations"));
  return res.json();
}

export async function fetchSavedSimulation(simulationId: string): Promise<SavedSimulationDetail> {
  const res = await fetch(`${API_BASE}/simulations/saved/${encodeURIComponent(simulationId)}`);
  if (!res.ok) throw new Error(await errorMessage(res, "Failed to load saved simulation"));
  return res.json();
}

export async function fetchRealityExposure(): Promise<RealityExposure> {
  const res = await fetch(`${API_BASE}/reality/exposure`);
  if (!res.ok) throw new Error(await errorMessage(res, "Failed to load Reality exposure"));
  return res.json();
}

export async function fetchRealityPatchRoi(): Promise<RealityPatchRoi> {
  const res = await fetch(`${API_BASE}/reality/patch-roi`);
  if (!res.ok) throw new Error(await errorMessage(res, "Failed to load Reality Patch ROI"));
  return res.json();
}

export type PatchRow = {
  node_id: string;
  cve_id: string;
  node_type?: string;
  is_critical_asset?: boolean;
  cvss_score: number;
  cvss_severity?: string;
  /** Fraction of simulated attacks this single patch blocks (0..1). */
  simulation_impact: number;
  /** Same effect in percentage points (already x100). */
  risk_reduction_pp?: number;
  effort_hours?: number;
  roi_score?: number;
  /** Rank by simulated impact over all candidate patches (1 = best). */
  simulation_rank?: number;
  /** Rank by CVSS over all candidate patches (1 = highest CVSS). */
  cvss_rank?: number;
  cost_rank?: number;
  rationale_hint?: string;
  description?: string;
};

export type PatchResultsResponse = {
  results: PatchRow[];
  topology?: string;
  transition_engine?: TransitionEngine;
  baseline_success_rate?: number;
  data_source?: string;
  data_source_note?: string;
  confidence?: string;
};

export async function runPatchOptimize(
  topology: string = "enterprise_20n",
  transition_engine: TransitionEngine = "rule_based",
  n_baseline: number = 200,
  n_eval_per_patch: number = 50,
): Promise<PatchResultsResponse> {
  const res = await fetch(`${API_BASE}/patch-optimize`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      topology,
      data_source: "simulation",
      n_baseline,
      n_eval_per_patch,
      transition_engine,
      mode: "reality",
    }),
  });
  if (!res.ok) throw new Error(await errorMessage(res, "Failed to run patch optimization"));
  return res.json();
}

export async function fetchPatchResults(
  topology: string = "enterprise_20n",
  transition_engine: TransitionEngine = "rule_based",
): Promise<PatchResultsResponse> {
  const params = new URLSearchParams({ topology, data_source: "simulation", transition_engine });
  const res = await fetch(`${API_BASE}/patch-results?${params}`);
  if (!res.ok) throw new Error(await errorMessage(res, "Failed to fetch patch results"));
  return res.json();
}

export type WhatIfPoint = { k: number; success_rate: number };
export type PatchWhatIf = {
  topology: string;
  transition_engine: TransitionEngine;
  n_episodes: number;
  policy_engine: string;
  curves: { simulation: WhatIfPoint[]; cvss: WhatIfPoint[] };
  orders: { simulation: [string, string][]; cvss: [string, string][] };
};

/** Attack success after applying the top-k patches together (measured, overlap included). */
export async function fetchPatchWhatIf(topology: string, transition_engine: TransitionEngine = "rule_based"): Promise<PatchWhatIf> {
  const params = new URLSearchParams({ topology, transition_engine });
  const res = await fetch(`${API_BASE}/patch-whatif?${params}`);
  if (!res.ok) throw new Error(await errorMessage(res, "What-if estimate failed"));
  return res.json();
}

export type BenchmarkSummaryRow = {
  scenario: "all_patchable" | "critical_unpatchable";
  topology: string;
  method: "cvss" | "cvss_critical_first" | "rule_based" | "gnn" | "random";
  k: number;
  n_seeds: number;
  baseline_success_mean: number;
  patched_success_mean: number;
  reduction_pp_mean: number;
  reduction_pp_std: number;
};

export type BenchmarkSummary = {
  meta: {
    generated_at?: string;
    seeds?: number[];
    n_eval_episodes?: number;
    n_eval_per_patch?: number;
    detection_prob?: number;
    max_attempts?: number;
  };
  summary: BenchmarkSummaryRow[];
};

export async function fetchBenchmark(): Promise<BenchmarkSummary> {
  const res = await fetch(`${API_BASE}/benchmark`);
  if (!res.ok) throw new Error(await errorMessage(res, "Benchmark report not available"));
  return res.json();
}

export async function fetchCostModel() {
  const res = await fetch(`${API_BASE}/cost-model`);
  if (!res.ok) throw new Error("Failed to fetch cost model");
  return res.json();
}

export type CostModel = {
  node_type_effort_hours: Record<
    "server" | "workstation" | "router" | "firewall" | "database" | "cloud",
    number
  >;
  critical_asset_multiplier: number;
  severity_effort_multiplier: Record<string, number>;
};

export async function updateCostModel(
  model: Pick<CostModel, "node_type_effort_hours" | "critical_asset_multiplier">,
  responseKey: string,
): Promise<{ model: CostModel }> {
  const res = await fetch(`${API_BASE}/cost-model`, {
    method: "PUT",
    headers: { "Content-Type": "application/json", "X-API-Key": responseKey },
    body: JSON.stringify(model),
  });
  if (!res.ok) throw new Error(await errorMessage(res, "Unable to save cost model"));
  return res.json();
}

export async function runCostRanking(topology: string = "enterprise_20n", top_k: number = 12) {
  const res = await fetch(`${API_BASE}/patch-cost-ranking`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ topology, top_k }),
  });
  if (!res.ok) throw new Error("Failed to rank patches");
  return res.json();
}

export async function fetchExplainability(topology: string = "enterprise_20n", top_n: number = 5) {
  const res = await fetch(`${API_BASE}/explainability`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ topology, top_n }),
  });
  if (!res.ok) throw new Error("Failed to fetch explainability");
  return res.json();
}

export async function fetchRiskScorecard(
  topology: string = "enterprise_20n",
  top_k_patches: number = 3,
) {
  const res = await fetch(`${API_BASE}/risk-scorecard`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ topology, top_k_patches }),
  });
  if (!res.ok) throw new Error("Failed to fetch risk scorecard");
  return res.json();
}
