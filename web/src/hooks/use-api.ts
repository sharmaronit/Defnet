import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import * as api from "../lib/api";

/**
 * Data scopes
 * -----------
 * LIVE hooks read what real endpoint agents reported (backend "reality" mode).
 * SIMULATED hooks read the offline digital twin (topology files + world model).
 * There is no global Demo/Reality switch any more: each page labels which of
 * the two it shows, and nothing falls back to placeholder data.
 */
const LIVE: api.AppMode = "reality";

export function useTopologies() {
  return useQuery({
    queryKey: ["topologies"],
    queryFn: api.fetchTopologies,
    staleTime: Infinity,
  });
}

// ---------------------------------------------------------------- live data

export function useRealityOverview(topology: string = "enterprise_20n") {
  return useQuery({
    queryKey: ["reality-overview", topology],
    queryFn: () => api.fetchRealityOverview(topology),
    refetchInterval: 15000,
    refetchIntervalInBackground: false,
    staleTime: 10000,
    placeholderData: (previousData) => previousData,
    retry: false,
  });
}

export function useRealityTopology(topology: string = "enterprise_20n") {
  return useQuery({
    queryKey: ["reality-topology", topology],
    queryFn: () => api.fetchRealityTopology(topology),
    refetchInterval: 15000,
    refetchIntervalInBackground: false,
    staleTime: 10000,
    placeholderData: (previousData) => previousData,
    retry: false,
  });
}

export function useTelemetryStatus(topology: string = "enterprise_20n", enabled: boolean = true) {
  return useQuery({
    queryKey: ["telemetry-status", topology],
    queryFn: () => api.fetchTelemetryStatus(topology, LIVE),
    refetchInterval: 3000,
    refetchIntervalInBackground: false,
    placeholderData: (previousData) => previousData,
    enabled,
  });
}

export function useEndpoints(topology: string = "enterprise_20n", enabled: boolean = true) {
  return useQuery({
    queryKey: ["endpoints", topology],
    queryFn: () => api.fetchEndpoints(topology, LIVE),
    refetchInterval: 3000,
    refetchIntervalInBackground: false,
    placeholderData: (previousData) => previousData,
    enabled,
  });
}

export function useTelemetryEvents(topology: string = "enterprise_20n", enabled: boolean = true) {
  return useQuery({
    queryKey: ["telemetry-events", topology],
    queryFn: () => api.fetchTelemetryEvents(topology, 200, LIVE),
    refetchInterval: 3000,
    refetchIntervalInBackground: false,
    placeholderData: (previousData) => previousData,
    enabled,
  });
}

export function useEndpointCommand() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: (params: {
      endpointId: string;
      action: "quarantine" | "restore";
      reason: string;
      requestedBy: string;
      responseKey: string;
    }) =>
      api.sendEndpointCommand(
        params.endpointId,
        params.action,
        params.reason,
        params.requestedBy,
        params.responseKey,
        LIVE,
      ),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ["endpoints"] }),
  });
}

export function useRemoveEndpoint() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: (params: { endpointId: string; reason: string; requestedBy: string; responseKey: string }) =>
      api.removeEndpoint(params.endpointId, params.reason, params.requestedBy, params.responseKey),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["endpoints"] });
      queryClient.invalidateQueries({ queryKey: ["telemetry-events"] });
      queryClient.invalidateQueries({ queryKey: ["notifications"] });
      queryClient.invalidateQueries({ queryKey: ["reality-topology"] });
    },
  });
}

/** Codes are listed only with the response key (they show who enrolled which laptop). */
export function useEnrollmentCodes(responseKey: string) {
  return useQuery({
    queryKey: ["enrollment-codes", responseKey],
    queryFn: () => api.fetchEnrollmentCodes(responseKey),
    enabled: responseKey.length > 0,
    refetchInterval: 10000,
    refetchIntervalInBackground: false,
    retry: false,
  });
}

export function useCreateEnrollmentCode() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: (params: { label: string; requestedBy: string; expiresHours: number; responseKey: string }) =>
      api.createEnrollmentCode(params.label, params.requestedBy, params.expiresHours, params.responseKey),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ["enrollment-codes"] }),
  });
}

export function useCancelEnrollmentCode() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: (params: { codeId: string; responseKey: string }) =>
      api.cancelEnrollmentCode(params.codeId, params.responseKey),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ["enrollment-codes"] }),
  });
}

export function useRevokeEndpointKey() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: (params: { endpointId: string; reason: string; requestedBy: string; responseKey: string }) =>
      api.revokeEndpointKey(params.endpointId, params.reason, params.requestedBy, params.responseKey),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["endpoints"] });
      queryClient.invalidateQueries({ queryKey: ["notifications"] });
    },
  });
}

export function useResolveIncident() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: (params: {
      incidentId: string;
      resolvedBy: string;
      reason: string;
      responseKey: string;
    }) =>
      api.resolveIncident(params.incidentId, params.resolvedBy, params.reason, params.responseKey),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["endpoints"] });
      queryClient.invalidateQueries({ queryKey: ["notifications"] });
    },
  });
}

export function useServerLink() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: (params: {
      endpointId: string;
      disconnected: boolean;
      requestedBy: string;
      reason: string;
      responseKey: string;
    }) =>
      api.setServerLink(
        params.endpointId,
        params.disconnected,
        params.requestedBy,
        params.reason,
        params.responseKey,
      ),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["endpoints"] });
      queryClient.invalidateQueries({ queryKey: ["notifications"] });
    },
  });
}

export function useNotifications() {
  return useQuery({
    queryKey: ["notifications"],
    queryFn: api.fetchNotifications,
    refetchInterval: 10000,
    refetchIntervalInBackground: false,
    placeholderData: (previousData) => previousData,
  });
}

export function useRealityExposure() {
  return useQuery({
    queryKey: ["reality-exposure"],
    queryFn: api.fetchRealityExposure,
    refetchInterval: 15_000,
    staleTime: 10_000,
  });
}

export function useRealityPatchRoi() {
  return useQuery({
    queryKey: ["reality-patch-roi"],
    queryFn: api.fetchRealityPatchRoi,
    refetchInterval: 15_000,
    staleTime: 10_000,
  });
}

// ----------------------------------------------------------- simulated data

export function useStatus(topology: string = "enterprise_20n") {
  return useQuery({
    queryKey: ["status", topology],
    queryFn: () => api.fetchStatus(topology, LIVE),
    refetchInterval: 30000,
  });
}

export function useTopology(topology: string = "enterprise_20n") {
  return useQuery({
    queryKey: ["topology", topology],
    queryFn: () => api.fetchTopology(topology, LIVE),
  });
}

export function useReplayLatest(topology: string = "enterprise_20n") {
  return useQuery({
    queryKey: ["replay-latest", topology],
    queryFn: () => api.fetchReplayLatest(topology, LIVE),
  });
}

export function useSimulation() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: (params: {
      topology?: string;
      n_episodes?: number;
      seed?: number;
      transition_engine?: api.TransitionEngine;
    }) =>
      api.runSimulation(
        params.topology,
        "simulation",
        0.4,
        params.n_episodes,
        LIVE,
        params.seed,
        params.transition_engine,
      ),
    onSuccess: (result) => {
      queryClient.invalidateQueries({ queryKey: ["status"] });
      queryClient.invalidateQueries({ queryKey: ["saved-simulations"] });
      queryClient.setQueryData(["replay-latest", result.replay.topology], {
        replay: result.replay,
      });
    },
  });
}

/**
 * Live world-model run. Polls a few times a second while it runs; when it ends,
 * the saved runs and status are refreshed so the finished run appears.
 */
export function useSimulationJob(jobId: string | null) {
  const queryClient = useQueryClient();
  return useQuery({
    queryKey: ["simulation-job", jobId],
    queryFn: async () => {
      const job = await api.fetchSimulationJob(jobId!);
      if (job.status !== "running") {
        queryClient.invalidateQueries({ queryKey: ["saved-simulations"] });
        queryClient.invalidateQueries({ queryKey: ["status"] });
      }
      return job;
    },
    enabled: !!jobId,
    refetchInterval: (query) => (query.state.data?.status === "running" || !query.state.data ? 400 : false),
    refetchIntervalInBackground: true,
    retry: 2,
  });
}

/** A run already in progress (for example started before this page was opened). */
export function useCurrentSimulationJob() {
  return useQuery({
    queryKey: ["simulation-job-current"],
    queryFn: api.fetchCurrentSimulationJob,
    staleTime: 0,
    retry: false,
  });
}

export function useStartSimulationJob() {
  return useMutation({ mutationFn: api.startSimulationJob });
}

export function useCancelSimulationJob() {
  return useMutation({ mutationFn: (jobId: string) => api.cancelSimulationJob(jobId) });
}

export function useSavedSimulations() {
  return useQuery({
    queryKey: ["saved-simulations"],
    queryFn: api.fetchSavedSimulations,
    staleTime: 10_000,
  });
}

export function useSavedSimulation(simulationId: string | null) {
  return useQuery({
    queryKey: ["saved-simulation", simulationId],
    queryFn: () => api.fetchSavedSimulation(simulationId!),
    enabled: !!simulationId,
  });
}

/** Most recent saved world-model run for a topology (null when none exists). */
export function useLatestSavedRun(topology: string) {
  const runs = useSavedSimulations();
  const latest = (runs.data?.runs ?? []).find((run) => run.topology === topology) ?? null;
  const detail = useSavedSimulation(latest?.simulation_id ?? null);
  return {
    run: latest,
    detail: detail.data ?? null,
    isLoading: runs.isLoading || (!!latest && detail.isLoading),
    error: runs.error ?? detail.error ?? null,
  };
}

export function usePatchResults(
  topology: string = "enterprise_20n",
  engine: api.TransitionEngine = "rule_based",
) {
  return useQuery({
    queryKey: ["patch-results", topology, engine],
    queryFn: () => api.fetchPatchResults(topology, engine),
    staleTime: 60_000,
  });
}

export function usePatchOptimize() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: (params: { topology: string; engine: api.TransitionEngine }) =>
      api.runPatchOptimize(params.topology, params.engine),
    onSuccess: (result, params) => {
      queryClient.setQueryData(["patch-results", params.topology, params.engine], result);
      queryClient.invalidateQueries({ queryKey: ["cost-ranking"] });
      queryClient.invalidateQueries({ queryKey: ["explainability"] });
    },
  });
}

export function usePatchWhatIf(topology: string, engine: api.TransitionEngine = "rule_based") {
  return useQuery({
    queryKey: ["patch-whatif", topology, engine],
    queryFn: () => api.fetchPatchWhatIf(topology, engine),
    staleTime: Infinity,
    retry: false,
  });
}

export function useBenchmark() {
  return useQuery({
    queryKey: ["benchmark"],
    queryFn: api.fetchBenchmark,
    staleTime: Infinity,
    retry: false,
  });
}

export function useCostModel() {
  return useQuery({
    queryKey: ["cost-model"],
    queryFn: () => api.fetchCostModel(),
  });
}

export function useUpdateCostModel() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: (params: {
      model: Pick<api.CostModel, "node_type_effort_hours" | "critical_asset_multiplier">;
      responseKey: string;
    }) => api.updateCostModel(params.model, params.responseKey),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["cost-model"] });
      queryClient.invalidateQueries({ queryKey: ["patch-results"] });
    },
  });
}

export function useCostRanking(topology: string = "enterprise_20n", top_k: number = 12) {
  return useQuery({
    queryKey: ["cost-ranking", topology, top_k],
    queryFn: () => api.runCostRanking(topology, top_k),
  });
}

export function useExplainability() {
  return useMutation({
    mutationFn: (params: { topology?: string; top_n?: number }) =>
      api.fetchExplainability(params.topology, params.top_n),
  });
}
