import { createFileRoute, Link } from "@tanstack/react-router";
import { useMemo, useState } from "react";
import {
  EmptyState,
  Headline,
  Metric,
  PageHeader,
  Panel,
  Picker,
  Shell,
  SourceBadge,
  topologyLabel,
} from "@/components/soc/Shell";
import { MiniMap } from "@/components/soc/MiniMap";
import {
  useLatestSavedRun,
  usePatchResults,
  useRealityOverview,
  useTopologies,
  useTopology,
} from "@/hooks/use-api";
import { pathNodes, percent, pp } from "@/lib/format";

export const Route = createFileRoute("/")({
  head: () => ({
    meta: [
      { title: "Overview — DefendNet" },
      {
        name: "description",
        content:
          "Live endpoint posture next to the latest offline attack simulation and the patches that block the most simulated attacks.",
      },
    ],
  }),
  component: Overview,
});

function Overview() {
  const [topology, setTopology] = useState("enterprise_20n");
  const topologies = useTopologies();
  const live = useRealityOverview();
  const twin = useTopology(topology);
  const latest = useLatestSavedRun(topology);
  const patches = usePatchResults(topology);

  const liveData = live.data;
  const enrolled = liveData?.enrolled_assets ?? 0;
  const affected = liveData?.affected_assets ?? 0;

  const topPath = useMemo(() => pathNodes(latest.detail?.paths?.[0]?.path), [latest.detail]);
  const rows = patches.data?.results ?? [];
  const bySimRank = [...rows].sort((a, b) => (a.simulation_rank ?? 999) - (b.simulation_rank ?? 999));
  const best = bySimRank[0];
  const topologyOptions = Object.keys(topologies.data?.topologies ?? { [topology]: true }).map((key) => ({
    value: key,
    label: topologyLabel(key),
  }));

  return (
    <Shell>
      <div className="space-y-8">
        <PageHeader
          source="live"
          title="Overview"
          description="What connected endpoints report right now, next to what the offline digital twin predicts and which patch to apply first."
        />

        {/* ------------------------------------------------------------ live */}
        <section className="space-y-4" aria-labelledby="live-heading">
          <div className="flex items-center gap-3">
            <h2 id="live-heading" className="font-display text-lg font-semibold">
              Endpoints right now
            </h2>
            <SourceBadge source="live" />
          </div>
          {live.error ? (
            <Headline tone="destructive">
              The backend did not answer ({live.error.message}). Start it with <code>run.ps1</code> and refresh.
            </Headline>
          ) : live.isLoading ? (
            <p className="text-sm text-muted-foreground">Loading live posture…</p>
          ) : enrolled === 0 ? (
            <Panel title="No endpoint agent connected yet">
              <EmptyState
                title="Connect a laptop to see live data here."
                action={
                  <Link to="/telemetry" className="rounded-md bg-primary px-4 py-2 text-sm font-medium text-primary-foreground">
                    Open Endpoints
                  </Link>
                }
              >
                For a demo, run <code>DefendNet-Judges-Virus-Demo.zip</code> (Windows) or{" "}
                <code>DefendNet-Mac-Judges-Demo.zip</code> (Mac) from <code>tools\endpoint_heartbeat\dist</code>. Each
                registers the laptop and sends one harmless, clearly labelled demo detection.
              </EmptyState>
            </Panel>
          ) : (
            <>
              <Headline tone={affected ? "destructive" : "success"}>
                {affected
                  ? `${affected} of ${enrolled} endpoints need attention (${liveData?.open_incidents ?? 0} open incidents).`
                  : `All ${enrolled} endpoints are healthy.`}{" "}
                <Link to="/telemetry" className="font-semibold text-primary underline-offset-2 hover:underline">
                  Review endpoints
                </Link>
              </Headline>
              <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
                <Metric label="Endpoints" value={String(enrolled)} sub={`${liveData?.active_assets ?? 0} reporting now`} />
                <Metric
                  label="Need attention"
                  value={String(affected)}
                  sub={`${liveData?.open_incidents ?? 0} open incidents`}
                  tone={affected ? "destructive" : "success"}
                />
                <Metric label="Events received" value={String(liveData?.telemetry_events ?? 0)} sub="from endpoint agents" tone="primary" />
                <Metric label="Observed connections" value={String(liveData?.relationships ?? 0)} sub="seen in telemetry" />
              </div>
            </>
          )}
        </section>

        {/* ------------------------------------------------------- simulated */}
        <section className="space-y-4" aria-labelledby="sim-heading">
          <div className="flex flex-wrap items-end justify-between gap-3">
            <div className="flex items-center gap-3">
              <h2 id="sim-heading" className="font-display text-lg font-semibold">
                Latest simulation
              </h2>
              <SourceBadge source="simulated" />
            </div>
            <div className="w-64">
              <Picker label="Network" value={topology} onChange={setTopology} options={topologyOptions} />
            </div>
          </div>

          {latest.isLoading ? (
            <p className="text-sm text-muted-foreground">Loading the latest simulation…</p>
          ) : !latest.run ? (
            <Panel title={`No simulation for ${topologyLabel(topology)} yet`}>
              <EmptyState
                title="Run the world model once to fill this section."
                action={
                  <Link to="/simulation" className="rounded-md bg-primary px-4 py-2 text-sm font-medium text-primary-foreground">
                    Run a simulation
                  </Link>
                }
              >
                The simulation runs offline on the digital twin. It sends no packets and touches no real machine.
              </EmptyState>
            </Panel>
          ) : (
            <>
              <Headline>
                In {latest.run.completed_episodes.toLocaleString()} simulated attacks on the {topologyLabel(topology).toLowerCase()} network,{" "}
                <b>{percent(latest.run.success_rate)}</b> reached a crown-jewel asset
                {topPath.length > 1 ? (
                  <>
                    . Most common route: <b>{topPath.join(" → ")}</b>.
                  </>
                ) : (
                  "."
                )}
              </Headline>
              <div className="grid items-start gap-5 xl:grid-cols-[minmax(0,1.6fr)_minmax(280px,1fr)]">
                <Panel
                  title="Most common attack route"
                  action={
                    <Link to="/simulation" className="text-[12px] font-semibold text-primary hover:underline">
                      Replay it
                    </Link>
                  }
                >
                  <div className="chart-frame">
                    <MiniMap
                      nodes={twin.data?.nodes ?? []}
                      edges={twin.data?.edges ?? []}
                      compromised={topPath}
                      pathStepIds={topPath}
                      height={320}
                    />
                  </div>
                </Panel>
                <div className="grid gap-4">
                  <Metric
                    label="Attack success"
                    value={percent(latest.run.success_rate)}
                    sub={`${latest.run.successful_runs.toLocaleString()} of ${latest.run.completed_episodes.toLocaleString()} runs`}
                    tone="destructive"
                  />
                  <Metric label="Distinct attack paths" value={String(latest.run.unique_paths)} sub="seen in this run" />
                  <p className="text-[11px] text-muted-foreground">
                    Run {latest.run.simulation_id} · seed {latest.run.seed} · {new Date(latest.run.created_at).toLocaleString()}
                  </p>
                </div>
              </div>
            </>
          )}

          <Panel
            title="Patch these first"
            action={
              <Link to="/patches" className="text-[12px] font-semibold text-primary hover:underline">
                All patch priorities
              </Link>
            }
          >
            {patches.isLoading ? (
              <p className="p-5 text-sm text-muted-foreground">
                Ranking patches on the digital twin… the first ranking for a network can take up to a minute.
              </p>
            ) : patches.error ? (
              <p className="p-5 text-sm text-destructive">Could not rank patches: {patches.error.message}</p>
            ) : bySimRank.length === 0 ? (
              <EmptyState title="No patch candidates">This network has no tagged CVEs.</EmptyState>
            ) : (
              <>
                {best && (
                  <p className="border-b border-hairline px-5 py-3 text-[13px]">
                    Patching <b className="font-mono">{best.cve_id}</b> on <b>{best.node_id}</b> alone blocks{" "}
                    <b>{pp(best)}</b> of simulated attacks. CVSS ranks it #{best.cvss_rank ?? "?"} of {rows.length}.
                  </p>
                )}
                <div className="overflow-x-auto">
                  <table className="w-full min-w-[560px] text-[13px]">
                    <thead className="bg-pearl text-left text-[12px] text-muted-foreground">
                      <tr>
                        <th className="px-5 py-2.5 font-normal">Simulation rank</th>
                        <th className="px-5 py-2.5 font-normal">Asset</th>
                        <th className="px-5 py-2.5 font-normal">CVE</th>
                        <th className="px-5 py-2.5 text-right font-normal">Blocks (alone)</th>
                        <th className="px-5 py-2.5 text-right font-normal">CVSS rank</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-hairline">
                      {bySimRank.slice(0, 3).map((p) => (
                        <tr key={`${p.node_id}-${p.cve_id}`}>
                          <td className="px-5 py-3 tabular">#{p.simulation_rank}</td>
                          <td className="px-5 py-3">{p.node_id}</td>
                          <td className="px-5 py-3 font-mono text-[12px]">{p.cve_id}</td>
                          <td className="px-5 py-3 text-right tabular">{pp(p)}</td>
                          <td className="px-5 py-3 text-right tabular">
                            #{p.cvss_rank ?? "?"} <span className="text-muted-foreground">(CVSS {p.cvss_score.toFixed(1)})</span>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </>
            )}
          </Panel>
          <p className="text-[12px] text-muted-foreground">
            Does simulation ranking actually beat CVSS? See the{" "}
            <Link to="/benchmark" className="font-semibold text-primary hover:underline">
              benchmark
            </Link>
            .
          </p>
        </section>
      </div>
    </Shell>
  );
}
