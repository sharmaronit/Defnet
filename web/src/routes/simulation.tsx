import { createFileRoute } from "@tanstack/react-router";
import { useEffect, useMemo, useState } from "react";
import { Pause, Play, SkipBack, SkipForward } from "lucide-react";
import {
  buttonPrimary,
  buttonQuiet,
  Locked,
  PageHeader,
  Shell,
  topologyLabel,
} from "@/components/soc/Shell";
import { ChartCard, Donut, TrendLine } from "@/components/soc/Charts";
import { NetworkFlow } from "@/components/soc/NetworkFlow";
import { LivePanel, LiveProgress, duration, useSampledAttack } from "@/components/soc/LiveRun";
import {
  useCancelSimulationJob,
  useCurrentSimulationJob,
  useLatestSavedRun,
  useSavedSimulation,
  useSavedSimulations,
  useSimulationJob,
  useStartSimulationJob,
  useStatus,
  useTopologies,
  useTopology,
} from "@/hooks/use-api";
import type { ReplayStep, TransitionEngine } from "@/lib/api";
import { can, useRole } from "@/lib/rbac";
import { pathNodes, percent } from "@/lib/format";

export const Route = createFileRoute("/simulation")({
  head: () => ({
    meta: [
      { title: "Attack replay — DefendNet" },
      {
        name: "description",
        content:
          "Run the offline world model and replay the most common attack route step by step.",
      },
    ],
  }),
  component: Simulation,
});

const CONFIG_KEY = "defendnet-simulation-config";

function loadSavedConfig(): {
  topologyKey?: string;
  episodes?: number;
  seed?: number;
  engine?: TransitionEngine;
} {
  try {
    return JSON.parse(window.localStorage.getItem(CONFIG_KEY) ?? "{}");
  } catch {
    return {};
  }
}

function shortTime(iso: string) {
  return new Date(iso).toLocaleString(undefined, {
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
  });
}

const inputClass =
  "mt-1 block w-full rounded-md border border-input bg-card px-3 py-2 text-[14px] text-foreground";

function Simulation() {
  const { role } = useRole();
  const allowedToRun = can.runSimulation(role);
  const [topologyKey, setTopologyKey] = useState("enterprise_20n");
  const [episodes, setEpisodes] = useState(500);
  const [seed, setSeed] = useState(42);
  const [engine, setEngine] = useState<TransitionEngine>("rule_based");
  const [selectedSavedId, setSelectedSavedId] = useState<string | null>(null);
  const [step, setStep] = useState(1);
  const [playing, setPlaying] = useState(false);

  useEffect(() => {
    const saved = loadSavedConfig();
    if (saved.topologyKey) setTopologyKey(saved.topologyKey);
    if (saved.episodes) setEpisodes(saved.episodes);
    if (typeof saved.seed === "number") setSeed(saved.seed);
    if (saved.engine === "rule_based" || saved.engine === "gnn") setEngine(saved.engine);
  }, []);

  const topologies = useTopologies();
  const twin = useTopology(topologyKey);
  const status = useStatus(topologyKey);
  const gnnAvailable = Boolean(
    status.data?.transition_engines?.gnn?.checkpoint_present ?? status.data?.gnn_model,
  );
  const savedRuns = useSavedSimulations();
  const latest = useLatestSavedRun(topologyKey);
  const chosen = useSavedSimulation(selectedSavedId);
  const startJob = useStartSimulationJob();
  const cancelJob = useCancelSimulationJob();
  const [jobId, setJobId] = useState<string | null>(null);
  const currentJob = useCurrentSimulationJob();
  const jobQuery = useSimulationJob(jobId);
  const job = jobQuery.data;
  const running = job?.status === "running" || startJob.isPending;
  const liveAttack = useSampledAttack(job);

  // Pick up a run that was already going when this page opened.
  useEffect(() => {
    const current = currentJob.data;
    if (current && !jobId) {
      setJobId(current.job_id);
      setTopologyKey(current.topology);
      setEpisodes(current.total);
      setSeed(current.seed);
      setEngine(current.transition_engine);
    }
  }, [currentJob.data, jobId]);

  // When the run finishes, show its result.
  useEffect(() => {
    if (job?.status === "done" && job.simulation_id && job.topology === topologyKey) {
      setSelectedSavedId(job.simulation_id);
    }
  }, [job?.status, job?.simulation_id, job?.topology, topologyKey]);

  const detail = chosen.data ?? latest.detail;
  const run = chosen.data ?? latest.run;
  const replay = detail?.replay ?? null;
  const steps = useMemo<ReplayStep[]>(() => replay?.steps ?? [], [replay]);
  const frame = steps.length ? steps[Math.min(step, steps.length) - 1] : null;
  const result = detail?.result;
  const runsHere = useMemo(
    () =>
      (savedRuns.data?.runs ?? [])
        .filter((r) => r.topology === topologyKey)
        .sort((a, b) => b.created_at.localeCompare(a.created_at)),
    [savedRuns.data, topologyKey],
  );

  const validationError =
    episodes < 100 || episodes > 10000
      ? "Choose between 100 and 10,000 attacks."
      : seed < 0
        ? "The seed can't be negative."
        : null;
  const estimatedSeconds = Math.max(2, Math.ceil(episodes / 40));

  useEffect(() => {
    setPlaying(false);
    setStep(1);
  }, [topologyKey, replay]);
  useEffect(() => setSelectedSavedId(null), [topologyKey]);
  useEffect(() => {
    if (!playing || steps.length === 0) return;
    const timer = window.setInterval(() => {
      setStep((s) => {
        if (s >= steps.length) {
          setPlaying(false);
          return s;
        }
        return s + 1;
      });
    }, 1100);
    return () => window.clearInterval(timer);
  }, [playing, steps.length]);

  const runSimulation = () => {
    if (validationError) return;
    try {
      window.localStorage.setItem(
        CONFIG_KEY,
        JSON.stringify({ topologyKey, episodes, seed, engine }),
      );
    } catch {
      /* settings just aren't remembered */
    }
    startJob.mutate(
      { topology: topologyKey, n_episodes: episodes, seed, transition_engine: engine },
      { onSuccess: (started) => setJobId(started.job_id) },
    );
  };

  const liveCounts = job?.status === "running" && job.topology === topologyKey ? job : null;
  const n = liveCounts ? liveCounts.done : (result?.n_episodes ?? run?.completed_episodes ?? 0);
  const reached = liveCounts ? liveCounts.reached : (result?.successful_runs ?? run?.successful_runs ?? 0);
  const detected = liveCounts ? liveCounts.detected : (result?.detected_runs ?? 0);
  const stopped = Math.max(0, n - reached - detected);
  const topRoutes = (detail?.paths ?? []).slice(0, 8);
  const maxShare = Math.max(0.0001, ...topRoutes.map((p) => p.frequency));
  const topologyOptions = Object.keys(topologies.data?.topologies ?? { [topologyKey]: true });
  const liveView = job?.status === "running" && job.topology === topologyKey;
  const liveShare = (hits: Record<string, number>) =>
    Object.fromEntries(Object.entries(hits).map(([k, v]) => [k, job && job.done ? v / job.done : 0]));
  const nodeTypes = Object.fromEntries(
    (twin.data?.nodes ?? []).map((x: { node_id: string; node_type?: string }) => [x.node_id, x.node_type]),
  );
  const runError = startJob.error?.message ?? jobQuery.error?.message ?? (job?.status === "failed" ? job.error : null);

  return (
    <Shell>
      <div className="space-y-6">
        <PageHeader
          source="simulated"
          sourceDetail="Offline world model; nothing touches real machines"
          title="Attack replay"
          description="Run thousands of simulated attacks on the digital twin, then watch the most common route play out step by step."
        />

        {/* ---------------------------------------------------- run bar */}
        <section className="panel p-4" aria-label="Run settings">
          <div className="grid items-end gap-3 md:grid-cols-[1.3fr_1fr_0.8fr_0.6fr_auto]">
            <label className="text-[12px] text-muted-foreground">
              Network
              <select
                value={topologyKey}
                onChange={(e) => setTopologyKey(e.target.value)}
                disabled={running}
                className={inputClass}
              >
                {topologyOptions.map((key) => (
                  <option key={key} value={key}>
                    {topologyLabel(key)}
                  </option>
                ))}
              </select>
            </label>
            <label className="text-[12px] text-muted-foreground">
              World model
              <select
                value={engine}
                onChange={(e) => setEngine(e.target.value as TransitionEngine)}
                className={inputClass}
              >
                <option value="rule_based">Rule-based</option>
                <option value="gnn" disabled={!gnnAvailable}>
                  {gnnAvailable ? "Learned GNN" : "Learned GNN (not trained yet)"}
                </option>
              </select>
            </label>
            <label className="text-[12px] text-muted-foreground">
              Simulated attacks
              <input
                type="number"
                min={100}
                max={10000}
                value={episodes}
                onChange={(e) =>
                  setEpisodes(Math.max(100, Math.min(10000, Number(e.target.value) || 100)))
                }
                className={inputClass}
              />
            </label>
            <label className="text-[12px] text-muted-foreground">
              Seed
              <input
                type="number"
                min={0}
                value={seed}
                onChange={(e) => setSeed(Math.max(0, Number(e.target.value) || 0))}
                className={inputClass}
              />
            </label>
            <button
              disabled={!allowedToRun || running || !!validationError}
              onClick={runSimulation}
              className={`${buttonPrimary} h-[38px] justify-center px-6`}
            >
              {running ? "Running…" : "Run simulation"}
            </button>
          </div>
          {job?.status === "running" ? (
            <LiveProgress
              job={job}
              stopping={cancelJob.isPending || cancelJob.isSuccess}
              onStop={() => cancelJob.mutate(job.job_id)}
            />
          ) : (
            <p className="mt-3 text-[12px] text-muted-foreground">
              {startJob.isPending
                ? "Starting the world model…"
                : job?.status === "done"
                  ? `Finished ${job.total.toLocaleString()} simulated attacks in ${duration(job.elapsed_seconds)}. The most common route is replayed below.`
                  : job?.status === "cancelled"
                    ? `Stopped after ${job.done.toLocaleString()} of ${job.total.toLocaleString()} attacks. Nothing was saved.`
                    : (validationError ??
                      `Takes about ${estimatedSeconds} seconds; you can watch the attacks live. The same seed always gives the same result.`)}
            </p>
          )}
          {runError && <p className="mt-2 text-[13px] text-attack">Simulation failed: {runError}</p>}
          {!allowedToRun && (
            <div className="mt-3">
              <Locked>
                Running simulations is available to the Security Architect and SOC Analyst roles.
              </Locked>
            </div>
          )}
        </section>

        {/* ------------------------------------------------------ player */}
        <div className="grid items-start gap-4 2xl:grid-cols-[minmax(0,1fr)_340px]">
          <ChartCard
            title={
              liveView
                ? "Live: the attacker at work"
                : replay?.reaches_critical_asset
                  ? "Most common successful route"
                  : "Most common route"
            }
            subtitle={
              liveView
                ? `${job.attacks_per_second > 0 ? `One simulated attacker at a time, picked from the ${job.attacks_per_second.toLocaleString()} per second being run.` : "Starting the world model…"} Links thicken and machines get a ring as more attackers use them.`
                : run
                ? `${percent(run.success_rate)} of ${n.toLocaleString()} attacks reached a crown jewel. ${
                    (result?.transition_engine ?? replay?.evidence?.model.transition_engine) ===
                    "gnn"
                      ? "Learned GNN"
                      : "Rule-based"
                  } world model, seed ${run.seed}, run ${run.simulation_id}.`
                : "Run a simulation to see the route attackers take."
            }
          >
            <NetworkFlow
              nodes={twin.data?.nodes ?? []}
              edges={twin.data?.edges ?? []}
              route={liveView ? [] : steps.map((s) => s.node_id)}
              routeProgress={step}
              edgeTraffic={liveView ? liveShare(job.edge_hits) : result?.edge_frequency}
              nodeTraffic={liveView ? liveShare(job.node_hits) : undefined}
              liveAttack={liveView && liveAttack ? { id: liveAttack.episode, hops: liveAttack.hops, reached: liveAttack.reached } : null}
              selected={liveView ? null : (frame?.node_id ?? null)}
              onSelect={(id) => {
                const index = steps.findIndex((s) => s.node_id === id);
                if (index >= 0) {
                  setPlaying(false);
                  setStep(index + 1);
                }
              }}
            />
            {!liveView && steps.length > 0 && (
              <div className="mt-4 flex flex-wrap items-center gap-3 border-t border-border pt-4">
                <button
                  onClick={() => {
                    setPlaying(false);
                    setStep((s) => Math.max(1, s - 1));
                  }}
                  disabled={step <= 1}
                  aria-label="Previous step"
                  className={`${buttonQuiet} px-2.5`}
                >
                  <SkipBack className="h-4 w-4" />
                </button>
                <button
                  onClick={() => {
                    if (step >= steps.length) setStep(1);
                    setPlaying((p) => !p);
                  }}
                  aria-label={playing ? "Pause" : "Play"}
                  className={`${buttonPrimary} px-3`}
                >
                  {playing ? <Pause className="h-4 w-4" /> : <Play className="h-4 w-4" />}
                </button>
                <button
                  onClick={() => {
                    setPlaying(false);
                    setStep((s) => Math.min(steps.length, s + 1));
                  }}
                  disabled={step >= steps.length}
                  aria-label="Next step"
                  className={`${buttonQuiet} px-2.5`}
                >
                  <SkipForward className="h-4 w-4" />
                </button>
                <input
                  type="range"
                  min={1}
                  max={steps.length}
                  value={Math.min(step, steps.length)}
                  onChange={(e) => {
                    setPlaying(false);
                    setStep(Number(e.target.value));
                  }}
                  aria-label="Replay position"
                  className="min-w-[160px] flex-1 accent-foreground"
                />
                <span className="text-[13px] tabular text-muted-foreground">
                  Step {Math.min(step, steps.length)} of {steps.length}
                </span>
              </div>
            )}
          </ChartCard>

          <aside className="panel p-5" aria-live={liveView ? "off" : "polite"} aria-label={liveView ? "Live run" : "Current step"}>
            <div key={liveView ? "live" : (frame?.node_id ?? "none")} className="dn-fade">
              {liveView ? (
                <LivePanel job={job} nodeTypes={nodeTypes} />
              ) : !frame ? (
                <p className="text-[13px] text-muted-foreground">
                  The current step of the replay is explained here.
                </p>
              ) : (
                <>
                  <p className="text-[12px] text-muted-foreground">
                    Step {frame.step} of {steps.length}
                  </p>
                  <h2 className="mt-1 text-[20px] font-semibold">{frame.node_id}</h2>
                  <p className="text-[13px] text-muted-foreground">
                    {frame.is_critical_asset
                      ? "Crown jewel"
                      : frame.is_entry_point
                        ? "Entry point"
                        : "Internal asset"}
                    , {frame.node_type}
                  </p>
                  <p className="mt-4 text-[14px] leading-relaxed">
                    {frame.edge
                      ? `The attacker moved here from ${frame.edge.source} over ${frame.edge.connection_type.toUpperCase()} with ${frame.edge.permission_level} access${frame.edge.has_firewall ? ", through a firewall" : ", with no firewall in the way"}.`
                      : "The attack starts here, on an internet-facing asset."}{" "}
                    {frame.is_critical_asset
                      ? "This is the crown jewel: the attack succeeded."
                      : null}
                  </p>
                  <dl className="mt-5 divide-y divide-hairline text-[14px]">
                    <div className="flex justify-between gap-3 py-2">
                      <dt className="text-muted-foreground">Software</dt>
                      <dd className="text-right">
                        {frame.software} {frame.version}
                      </dd>
                    </div>
                    <div className="flex justify-between gap-3 py-2">
                      <dt className="text-muted-foreground">Highest CVSS</dt>
                      <dd className="tabular">{frame.max_cvss.toFixed(1)}</dd>
                    </div>
                    <div className="flex justify-between gap-3 py-2">
                      <dt className="text-muted-foreground">Chance of compromise</dt>
                      <dd className="tabular">{percent(frame.compromise_probability)}</dd>
                    </div>
                    <div className="flex justify-between gap-3 py-2">
                      <dt className="text-muted-foreground">Tagged CVEs</dt>
                      <dd className="tabular">{frame.num_vulns}</dd>
                    </div>
                  </dl>
                  {replay?.evidence && (
                    <p className="mt-5 border-t border-border pt-4 text-[12px] text-muted-foreground">
                      {replay.evidence.model.transition_engine === "gnn"
                        ? "Learned GNN"
                        : "Rule-based"}{" "}
                      world model,{" "}
                      {replay.evidence.model.checkpoint_present
                        ? "trained Red agent"
                        : "random attacker"}
                      . {replay.evidence.reproduce}
                    </p>
                  )}
                </>
              )}
            </div>
          </aside>
        </div>

        {/* ------------------------------------------------------ charts */}
        <div className="grid gap-4 xl:grid-cols-[minmax(0,1.4fr)_minmax(0,1fr)]">
          <ChartCard
            title="Most used routes"
            subtitle={liveCounts ? "From the last finished run; updates when this run ends" : "Share of simulated attacks that took each route"}
            table={[
              ["Route", "Attacks", "Share"],
              ...topRoutes.map((p) => [
                pathNodes(p.path).join(" → "),
                String(p.count),
                percent(p.frequency),
              ]),
            ]}
          >
            {topRoutes.length === 0 ? (
              <p className="text-[13px] text-muted-foreground">Run a simulation to see routes.</p>
            ) : (
              <ol className="space-y-3">
                {topRoutes.map((p) => {
                  const nodes = pathNodes(p.path);
                  const crown = (twin.data?.nodes ?? []).some(
                    (x: any) => x.node_id === nodes[nodes.length - 1] && x.is_critical_asset,
                  );
                  return (
                    <li key={p.rank} title={nodes.join(" → ")}>
                      <div className="flex items-baseline justify-between gap-3 text-[13px]">
                        <span className="min-w-0 truncate">{nodes.join(" → ")}</span>
                        <span className="shrink-0 tabular text-muted-foreground">
                          <span className="font-medium text-foreground">
                            {percent(p.frequency)}
                          </span>{" "}
                          ({p.count})
                        </span>
                      </div>
                      <span className="mt-1.5 block h-2 rounded-r-[4px] bg-muted">
                        <span
                          className="dn-bar block h-full rounded-r-[4px]"
                          style={{
                            width: `${(p.frequency / maxShare) * 100}%`,
                            backgroundColor: crown ? "var(--chart-2)" : "var(--chart-neutral)",
                          }}
                        />
                      </span>
                    </li>
                  );
                })}
                <li className="flex gap-4 pt-1 text-[12px] text-muted-foreground">
                  <span className="flex items-center gap-1.5">
                    <i
                      className="h-2 w-3 rounded-sm"
                      style={{ backgroundColor: "var(--chart-2)" }}
                    />{" "}
                    reaches a crown jewel
                  </span>
                  <span className="flex items-center gap-1.5">
                    <i
                      className="h-2 w-3 rounded-sm"
                      style={{ backgroundColor: "var(--chart-neutral)" }}
                    />{" "}
                    stopped earlier
                  </span>
                </li>
              </ol>
            )}
          </ChartCard>
          <ChartCard
            title={liveCounts ? "How the attacks are ending, live" : "How this run's attacks ended"}
            subtitle={n ? `${n.toLocaleString()} simulated attacks${liveCounts ? " so far" : ""}` : undefined}
            table={[
              ["Outcome", "Attacks"],
              ["Reached a crown jewel", String(reached)],
              ["Detected and stopped", String(detected)],
              ["Ran out of options", String(stopped)],
            ]}
          >
            <Donut
              centerLabel="Attack outcomes"
              slices={[
                {
                  label: "Reached a crown jewel",
                  short: "reached the target",
                  value: reached,
                  color: "var(--chart-2)",
                },
                {
                  label: "Detected and stopped",
                  short: "were detected",
                  value: detected,
                  color: "var(--chart-1)",
                },
                {
                  label: "Ran out of options",
                  short: "ran out of options",
                  value: stopped,
                  color: "var(--chart-neutral)",
                },
              ]}
            />
          </ChartCard>
        </div>

        <div className="grid gap-4 xl:grid-cols-[minmax(0,1fr)_minmax(0,1fr)]">
          <ChartCard
            title="Attack success across runs"
            subtitle={`${runsHere.length} saved runs on this network`}
            table={[
              ["Run", "Attacks", "Reached a crown jewel"],
              ...runsHere.map((r) => [
                shortTime(r.created_at),
                String(r.completed_episodes),
                percent(r.success_rate),
              ]),
            ]}
          >
            <TrendLine
              points={[...runsHere]
                .reverse()
                .slice(-12)
                .map((r) => ({
                  label: new Date(r.created_at).toLocaleTimeString(undefined, {
                    hour: "2-digit",
                    minute: "2-digit",
                  }),
                  value: r.success_rate,
                  detail: `${shortTime(r.created_at)}, ${r.completed_episodes} attacks, seed ${r.seed}`,
                }))}
            />
          </ChartCard>
          <section className="panel flex flex-col">
            <header className="border-b border-border px-5 py-4">
              <h2 className="text-[15px] font-semibold">Saved runs</h2>
              <p className="text-[13px] text-muted-foreground">Select one to replay it</p>
            </header>
            <ul className="max-h-[300px] divide-y divide-hairline overflow-y-auto">
              {runsHere.length === 0 && (
                <li className="px-5 py-4 text-[13px] text-muted-foreground">No saved runs yet.</li>
              )}
              {runsHere.map((r) => {
                const active = (selectedSavedId ?? latest.run?.simulation_id) === r.simulation_id;
                return (
                  <li key={r.simulation_id}>
                    <button
                      onClick={() => setSelectedSavedId(r.simulation_id)}
                      aria-current={active ? "true" : undefined}
                      className={`flex w-full items-center justify-between gap-3 px-5 py-3 text-left ${active ? "bg-muted" : "hover:bg-pearl"}`}
                    >
                      <span>
                        <span className="block text-[14px]">{shortTime(r.created_at)}</span>
                        <span className="block text-[12px] text-muted-foreground">
                          {r.completed_episodes.toLocaleString()} attacks, seed {r.seed}
                        </span>
                      </span>
                      <span className="text-right text-[13px]">
                        <span className="block font-medium tabular">{percent(r.success_rate)}</span>
                        <span className="block text-[12px] text-muted-foreground">
                          {r.unique_paths} routes
                        </span>
                      </span>
                    </button>
                  </li>
                );
              })}
            </ul>
          </section>
        </div>
      </div>
    </Shell>
  );
}
