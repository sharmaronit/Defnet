import { createFileRoute } from "@tanstack/react-router";
import { useEffect, useMemo, useState } from "react";
import { buttonPrimary, buttonQuiet, Facts, Headline, Locked, PageHeader, Panel, Shell, topologyLabel } from "@/components/soc/Shell";
import { AttackRoute } from "@/components/soc/Visuals";
import { MiniMap, type MapEdge, type MapNode } from "@/components/soc/MiniMap";
import { useReplayLatest, useSavedSimulation, useSavedSimulations, useSimulation, useStatus, useTopologies, useTopology } from "@/hooks/use-api";
import type { ReplayStep, TransitionEngine } from "@/lib/api";
import { can, useRole } from "@/lib/rbac";

export const Route = createFileRoute("/simulation")({
  head: () => ({
    meta: [
      { title: "Attack replay — DefendNet" },
      {
        name: "description",
        content:
          "Run the offline world model and replay the most common simulated attack path step by step.",
      },
    ],
  }),
  component: Simulation,
});

const CONFIG_KEY = "defendnet-simulation-config";

function loadSavedConfig(): { topologyKey?: string; episodes?: number; seed?: number; engine?: TransitionEngine } {
  try {
    if (typeof window === "undefined") return {};
    return JSON.parse(window.localStorage.getItem(CONFIG_KEY) ?? "{}");
  } catch {
    return {};
  }
}

function percent(value: number | undefined) {
  return `${((value ?? 0) * 100).toFixed(1)}%`;
}

function Simulation() {
  const { role } = useRole();
  const allowedToRun = can.runSimulation(role);
  const [topologyKey, setTopologyKey] = useState("enterprise_20n");
  const [episodes, setEpisodes] = useState(500);
  const [seed, setSeed] = useState(42);
  const [engine, setEngine] = useState<TransitionEngine>("rule_based");
  // Restore the last run's settings (kept per browser).
  useEffect(() => {
    const saved = loadSavedConfig();
    if (saved.topologyKey) setTopologyKey(saved.topologyKey);
    if (saved.episodes) setEpisodes(saved.episodes);
    if (typeof saved.seed === "number") setSeed(saved.seed);
    if (saved.engine === "rule_based" || saved.engine === "gnn") setEngine(saved.engine);
  }, []);
  const [step, setStep] = useState(1);
  const [playing, setPlaying] = useState(false);
  const [view, setView] = useState<"run" | "saved">("run");
  const [selectedSavedId, setSelectedSavedId] = useState<string | null>(null);
  const [mapMode, setMapMode] = useState<"path" | "topology">("topology");

  const topologies = useTopologies();
  const topology = useTopology(topologyKey);
  const replayQuery = useReplayLatest(topologyKey);
  const simMutation = useSimulation();
  const status = useStatus(topologyKey);
  const gnnAvailable = Boolean(status.data?.transition_engines?.gnn?.checkpoint_present ?? status.data?.gnn_model);
  const savedRuns = useSavedSimulations();
  const savedRun = useSavedSimulation(selectedSavedId);
  const replay = savedRun.data?.replay ?? replayQuery.data?.replay ?? null;
  const episode = useMemo<ReplayStep[]>(() => replay?.steps ?? [], [replay]);
  // The replay always visualizes the frozen world-model topology, never the
  // customer live asset map. This keeps a simulation safe and reproducible.
  const nodes: MapNode[] = topology.data?.nodes ?? [];
  const edges: MapEdge[] = topology.data?.edges ?? [];
  const frame = episode.length ? episode[Math.min(step - 1, episode.length - 1)] : null;
  const traversedNodes = useMemo(
    () => episode.slice(0, step).map((item) => item.node_id),
    [episode, step],
  );
  const pathNodeIds = useMemo(() => Array.from(new Set(episode.map((item) => item.node_id))), [episode]);
  const mapNodes = useMemo(() => {
    if (mapMode === "topology" || pathNodeIds.length === 0) return nodes;
    return pathNodeIds.map((nodeId, index) => {
      const node = nodes.find((item) => item.node_id === nodeId);
      return { ...(node ?? { node_id: nodeId }), x: pathNodeIds.length === 1 ? 50 : 10 + (80 * index) / (pathNodeIds.length - 1), y: 50 };
    });
  }, [mapMode, nodes, pathNodeIds]);
  const mapEdges = useMemo(() => mapMode === "topology" ? edges : pathNodeIds.slice(1).map((target, index): MapEdge => ({ source: pathNodeIds[index] ?? target, target, connection_type: "replay" })), [mapMode, edges, pathNodeIds]);
  const validationError = episodes < 100 || episodes > 10000 ? "Episodes must be between 100 and 10,000." : seed < 0 ? "Seed cannot be negative." : null;
  const estimatedSeconds = Math.max(2, Math.ceil(episodes / 40));

  useEffect(() => {
    setPlaying(false);
    setStep(1);
  }, [topologyKey]);

  useEffect(() => {
    if (!playing || episode.length === 0) return;
    const timer = window.setInterval(() => {
      setStep((current) => {
        if (current >= episode.length) {
          setPlaying(false);
          return current;
        }
        return current + 1;
      });
    }, 1200);
    return () => window.clearInterval(timer);
  }, [playing, episode.length]);

  const runSimulation = () => {
    if (validationError) return;
    setPlaying(false);
    try {
      window.localStorage.setItem(CONFIG_KEY, JSON.stringify({ topologyKey, episodes, seed, engine }));
    } catch {
      /* storage unavailable: settings just are not remembered */
    }
    simMutation.mutate(
      { topology: topologyKey, n_episodes: episodes, seed, transition_engine: engine },
      { onSuccess: () => { setSelectedSavedId(null); setView("run"); setStep(1); } },
    );
  };
  const loadError = topology.error || replayQuery.error || topologies.error;
  if (topology.isLoading || replayQuery.isLoading || topologies.isLoading) {
    return (
      <Shell>
        <div className="p-8">Loading simulation data…</div>
      </Shell>
    );
  }

  return (
    <Shell>
      <div className="space-y-6">
        <PageHeader
          source="simulated"
          title="Attack replay"
          description="Run thousands of offline attacks on the digital twin, then replay the most common route step by step. Nothing touches real machines."
        />
        <div className="flex gap-2 border-b border-hairline">
          <button onClick={() => setView("run")} className={`border-b-2 px-4 py-2 text-sm font-semibold transition-colors hover:text-foreground ${view === "run" ? "border-primary text-foreground" : "border-transparent text-muted-foreground"}`}>Run simulation</button>
          <button onClick={() => setView("saved")} className={`border-b-2 px-4 py-2 text-sm font-semibold transition-colors hover:text-foreground ${view === "saved" ? "border-primary text-foreground" : "border-transparent text-muted-foreground"}`}>Saved runs</button>
        </div>
        {loadError && (
          <div className="rounded-lg border border-destructive/30 bg-destructive/5 p-4 text-sm text-destructive">
            Backend data could not be loaded: {loadError.message}
          </div>
        )}
        {simMutation.error && (
          <div className="rounded-lg border border-destructive/30 bg-destructive/5 p-4 text-sm text-destructive">
            Simulation failed: {simMutation.error.message}
          </div>
        )}

        <Panel title="Run settings">
          <div className="grid items-start gap-4 p-5 md:grid-cols-[1.1fr_1.1fr_1fr_1fr_auto]">
            <label className="block text-[12px] text-muted-foreground">
              Network
              <select
                value={topologyKey}
                onChange={(event) => setTopologyKey(event.target.value)}
                className="mt-1 block w-full rounded-md border border-hairline bg-card px-3 py-2 text-[13px] text-foreground"
              >
                {Object.keys(topologies.data?.topologies ?? {}).map((key) => (
                  <option key={key} value={key}>
                    {topologyLabel(key)}
                  </option>
                ))}
              </select>
            </label>
            <label className="block text-[12px] text-muted-foreground">
              World model
              <select
                value={engine}
                onChange={(event) => setEngine(event.target.value as TransitionEngine)}
                className="mt-1 block w-full rounded-md border border-hairline bg-card px-3 py-2 text-[13px] text-foreground"
              >
                <option value="rule_based">Rule-based</option>
                <option value="gnn" disabled={!gnnAvailable}>
                  {gnnAvailable ? "Learned GNN" : "Learned GNN (not trained yet)"}
                </option>
              </select>
            </label>
            <label className="block text-[12px] text-muted-foreground">
              Simulated attacks
              <input
                type="number"
                min={100}
                max={10000}
                value={episodes}
                onChange={(event) =>
                  setEpisodes(Math.max(100, Math.min(10000, Number(event.target.value) || 100)))
                }
                className="mt-1 block w-full rounded-md border border-hairline bg-card px-3 py-2 text-[13px] text-foreground"
              />
            </label>
            <label className="block text-[12px] text-muted-foreground">
              Seed
              <input
                type="number"
                min={0}
                value={seed}
                onChange={(event) => setSeed(Math.max(0, Number(event.target.value) || 0))}
                className="mt-1 block w-full rounded-md border border-hairline bg-card px-3 py-2 text-[13px] text-foreground"
              />
            </label>
            <div className="flex h-full flex-col items-stretch justify-end gap-2 pt-5">
              <button
                disabled={!allowedToRun || simMutation.isPending || !!loadError || !!validationError}
                onClick={runSimulation}
                className={`${buttonPrimary} min-w-[170px] justify-center`}
              >
                {simMutation.isPending ? "Running…" : "Run simulation"}
              </button>
            </div>
          </div>
          <p className="flex flex-wrap items-center justify-between gap-3 border-t border-hairline px-5 py-2.5 text-[13px] text-muted-foreground">
            <span>Takes about {estimatedSeconds} seconds. Nothing is sent to real machines.</span>
            {validationError && <span className="text-attack">{validationError}</span>}
            {simMutation.isPending && <span className="text-foreground">Running the simulated attacks…</span>}
          </p>
          {!allowedToRun && (
            <div className="border-t border-hairline p-5">
              <Locked>Running simulations is available to the Security Architect and SOC Analyst roles.</Locked>
            </div>
          )}
        </Panel>

        {view === "saved" && (
          <Panel title="Saved runs">
            {savedRuns.isLoading && <p className="px-5 py-4 text-muted-foreground">Loading saved runs…</p>}
            {savedRuns.error && <p className="px-5 py-4 text-attack">Could not load saved runs: {savedRuns.error.message}</p>}
            {!savedRuns.isLoading && !savedRuns.error && savedRuns.data?.runs.length === 0 && (
              <p className="px-5 py-4 text-muted-foreground">No saved runs yet. Every simulation you run is saved here.</p>
            )}
            <ul className="divide-y divide-hairline">
              {savedRuns.data?.runs.map((run) => {
                const open = selectedSavedId === run.simulation_id;
                return (
                  <li key={run.simulation_id}>
                    <button
                      onClick={() => {
                        setSelectedSavedId(open ? null : run.simulation_id);
                        setTopologyKey(run.topology);
                        setEpisodes(run.requested_episodes);
                        setSeed(run.seed);
                        setStep(1);
                      }}
                      aria-expanded={open}
                      className={`grid w-full gap-1 px-5 py-3 text-left hover:bg-pearl md:grid-cols-[1fr_auto] ${open ? "bg-pearl" : ""}`}
                    >
                      <span>
                        <span className="block text-[15px]">{topologyLabel(run.topology)}</span>
                        <span className="block text-[13px] text-muted-foreground">
                          {run.completed_episodes.toLocaleString()} attacks, seed {run.seed}, {new Date(run.created_at).toLocaleString()}
                        </span>
                      </span>
                      <span className="text-[13px] md:text-right">
                        <span className="block text-attack">{percent(run.success_rate)} reached the target</span>
                        <span className="block text-muted-foreground">{run.unique_paths} different routes</span>
                      </span>
                    </button>
                    {open && savedRun.data && (
                      <ol className="max-h-72 list-decimal overflow-y-auto border-t border-hairline py-3 pl-10 pr-5 text-[13px]">
                        {savedRun.data.paths.map((path) => (
                          <li key={path.rank} className="py-1">
                            {Array.isArray(path.path) ? path.path.join(" → ") : path.path}
                            <span className="text-muted-foreground">
                              {" "}
                              ({path.count} attacks, {percent(path.frequency)})
                            </span>
                          </li>
                        ))}
                      </ol>
                    )}
                  </li>
                );
              })}
            </ul>
          </Panel>
        )}

        {replay && (
          <Headline>
            {percent(replay.success_rate)} of {replay.n_episodes.toLocaleString()} simulated attacks on the{" "}
            {topologyLabel(replay.topology).toLowerCase()} network reached a crown jewel.
            {episode.length > 1 ? ` Below is the route used most often, ${episode.length} steps long.` : ""}
          </Headline>
        )}

        {replay && (
          <Facts
            items={[
              {
                label: "Attack success",
                value: percent(replay.success_rate),
                note: `${replay.successful_runs.toLocaleString()} of ${replay.n_episodes.toLocaleString()} attacks`,
                tone: "attack",
              },
              { label: "Different routes", value: String(replay.total_unique_paths) },
              {
                label: "This route's share",
                value: percent(replay.selected_path_frequency),
                note: `${replay.selected_path_count} attacks took it`,
              },
              {
                label: "World model",
                value: replay.evidence?.model.transition_engine === "gnn" ? "Learned GNN" : "Rule-based",
                note: replay.evidence ? `seed ${replay.evidence.model.seed}, reproducible` : undefined,
              },
            ]}
          />
        )}

        <Panel
          title={replay?.reaches_critical_asset ? "Most common successful route" : "Most common route"}
          action={
            <div className="flex overflow-hidden rounded-md border border-border text-[13px]" role="group" aria-label="Map view">
              <button
                type="button"
                aria-pressed={mapMode === "path"}
                onClick={() => setMapMode("path")}
                className={`px-3 py-1 ${mapMode === "path" ? "bg-pearl font-medium" : "text-muted-foreground hover:text-foreground"}`}
              >
                Route
              </button>
              <button
                type="button"
                aria-pressed={mapMode === "topology"}
                onClick={() => setMapMode("topology")}
                className={`border-l border-border px-3 py-1 ${mapMode === "topology" ? "bg-pearl font-medium" : "text-muted-foreground hover:text-foreground"}`}
              >
                Whole network
              </button>
            </div>
          }
        >
          {episode.length === 0 ? (
            <p className="px-5 py-6 text-muted-foreground">Run a simulation to see the route attackers take.</p>
          ) : (
            <div className="px-6 pb-5 pt-6">
              <AttackRoute
                steps={episode}
                current={step}
                onSelect={(index) => {
                  setPlaying(false);
                  setStep(index);
                }}
              />
              <div className="mt-6 flex flex-wrap items-center gap-2">
                <button onClick={() => setPlaying((current) => !current)} className={buttonPrimary}>
                  {playing ? "Pause" : step >= episode.length ? "Play again" : "Play"}
                </button>
                <button
                  disabled={step <= 1}
                  onClick={() => {
                    setPlaying(false);
                    setStep((current) => Math.max(1, current - 1));
                  }}
                  className={buttonQuiet}
                >
                  Previous step
                </button>
                <button
                  disabled={step >= episode.length}
                  onClick={() => {
                    setPlaying(false);
                    setStep((current) => Math.min(episode.length, current + 1));
                  }}
                  className={buttonQuiet}
                >
                  Next step
                </button>
                <span className="ml-2 text-[13px] text-muted-foreground">
                  Step {Math.min(step, episode.length)} of {episode.length}
                </span>
              </div>
            </div>
          )}
          <div className="border-t border-hairline">
            <MiniMap
              nodes={mapNodes}
              edges={mapEdges}
              compromised={mapMode === "path" ? pathNodeIds.slice(0, step) : traversedNodes}
              active={frame?.node_id}
              height={mapMode === "path" ? 280 : 420}
              pathStepIds={pathNodeIds}
            />
          </div>
          {replay?.data_source_note && (
            <p className="border-t border-hairline px-5 py-2.5 text-[13px] text-muted-foreground">{replay.data_source_note}</p>
          )}
        </Panel>

        <div className="grid gap-8 xl:grid-cols-2">
          <Panel title={frame ? `Step ${frame.step}: ${frame.node_id}` : "Current step"}>
            {!frame ? (
              <p className="px-5 py-6 text-muted-foreground">Run a simulation to step through an attack.</p>
            ) : (
              <dl className="divide-y divide-hairline text-[14px]">
                <div className="flex justify-between gap-4 px-5 py-2.5">
                  <dt className="text-muted-foreground">Role</dt>
                  <dd>
                    {frame.is_critical_asset ? "Crown jewel" : frame.is_entry_point ? "Entry point" : "Internal asset"}, {frame.node_type}
                  </dd>
                </div>
                <div className="flex justify-between gap-4 px-5 py-2.5">
                  <dt className="text-muted-foreground">Software</dt>
                  <dd>
                    {frame.software} {frame.version}
                  </dd>
                </div>
                <div className="flex justify-between gap-4 px-5 py-2.5">
                  <dt className="text-muted-foreground">Tagged CVEs</dt>
                  <dd className="tabular">
                    {frame.num_vulns}, highest CVSS {frame.max_cvss.toFixed(1)}
                  </dd>
                </div>
                <div className="flex justify-between gap-4 px-5 py-2.5">
                  <dt className="text-muted-foreground">Chance of compromise</dt>
                  <dd className="tabular">{percent(frame.compromise_probability)}</dd>
                </div>
                {frame.edge && (
                  <div className="flex justify-between gap-4 px-5 py-2.5">
                    <dt className="text-muted-foreground">Reached from</dt>
                    <dd className="text-right">
                      {frame.edge.source} over {frame.edge.connection_type.toUpperCase()}, {frame.edge.permission_level} access,{" "}
                      {frame.edge.has_firewall ? "through a firewall" : "no firewall"}
                    </dd>
                  </div>
                )}
              </dl>
            )}
          </Panel>

          <Panel title="How to reproduce this run">
            {!replay?.evidence ? (
              <p className="px-5 py-6 text-muted-foreground">Run the simulation to record its inputs and settings.</p>
            ) : (
              <dl className="divide-y divide-hairline text-[14px]">
                <div className="flex justify-between gap-4 px-5 py-2.5">
                  <dt className="text-muted-foreground">Attacks run</dt>
                  <dd className="tabular">
                    {replay.evidence.execution.completed_episodes.toLocaleString()} of {replay.evidence.execution.requested_episodes.toLocaleString()}
                  </dd>
                </div>
                <div className="flex justify-between gap-4 px-5 py-2.5">
                  <dt className="text-muted-foreground">Network snapshot</dt>
                  <dd className="text-right">
                    {topologyLabel(replay.evidence.topology.key)}, {replay.evidence.topology.edges} connections
                    <span className="block font-mono text-[12px] text-muted-foreground">
                      {replay.evidence.topology.snapshot_sha256.slice(0, 16)}
                    </span>
                  </dd>
                </div>
                <div className="flex justify-between gap-4 px-5 py-2.5">
                  <dt className="text-muted-foreground">Attacker</dt>
                  <dd>{replay.evidence.model.checkpoint_present ? "Trained Red agent" : "Random attacker"}</dd>
                </div>
                <div className="flex justify-between gap-4 px-5 py-2.5">
                  <dt className="text-muted-foreground">World model and seed</dt>
                  <dd>
                    {replay.evidence.model.transition_engine === "gnn" ? "Learned GNN" : "Rule-based"}, seed {replay.evidence.model.seed}
                  </dd>
                </div>
                <div className="px-5 py-2.5 text-[13px] text-muted-foreground">{replay.evidence.reproduce}</div>
              </dl>
            )}
          </Panel>
        </div>
      </div>
    </Shell>
  );
}
