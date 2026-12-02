import { createFileRoute, Link } from "@tanstack/react-router";
import { useMemo, useState } from "react";
import { Crosshair, Laptop, ShieldCheck, Wrench } from "lucide-react";
import { buttonPrimary, EmptyState, PageHeader, Picker, Shell, SourceBadge, topologyLabel } from "@/components/soc/Shell";
import { ChartCard, Donut, HBars, StatTile, TrendLine } from "@/components/soc/Charts";
import { NetworkFlow } from "@/components/soc/NetworkFlow";
import {
  useLatestSavedRun,
  usePatchResults,
  useRealityOverview,
  useSavedSimulations,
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
        content: "Attack success, how attacks end, the most common attack route, and the patches that block the most.",
      },
    ],
  }),
  component: Overview,
});

function shortTime(iso: string) {
  const d = new Date(iso);
  return d.toLocaleString(undefined, { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" });
}

function Overview() {
  const [topology, setTopology] = useState("enterprise_20n");
  const topologies = useTopologies();
  const live = useRealityOverview();
  const twin = useTopology(topology);
  const latest = useLatestSavedRun(topology);
  const savedRuns = useSavedSimulations();
  const patches = usePatchResults(topology);

  const nodes = twin.data?.nodes ?? [];
  const edges = twin.data?.edges ?? [];
  const route = useMemo(() => pathNodes(latest.detail?.paths?.[0]?.path), [latest.detail]);
  const result = latest.detail?.result;
  const runs = useMemo(
    () =>
      (savedRuns.data?.runs ?? [])
        .filter((r) => r.topology === topology)
        .sort((a, b) => a.created_at.localeCompare(b.created_at))
        .slice(-12),
    [savedRuns.data, topology],
  );
  const patchRows = [...(patches.data?.results ?? [])].sort((a, b) => (a.simulation_rank ?? 999) - (b.simulation_rank ?? 999));
  const best = patchRows[0];

  const n = result?.n_episodes ?? latest.run?.completed_episodes ?? 0;
  const reached = result?.successful_runs ?? latest.run?.successful_runs ?? 0;
  const detected = result?.detected_runs ?? 0;
  const stopped = Math.max(0, n - reached - detected);

  const nodeInfo = new Map<string, { is_entry_point?: boolean; is_critical_asset?: boolean }>(
    nodes.map((node: any) => [node.node_id as string, node]),
  );
  const chokepoints = Object.entries(result?.node_frequency ?? {})
    .filter(([id]) => {
      const node = nodeInfo.get(id);
      return node && !node.is_entry_point && !node.is_critical_asset;
    })
    .sort((a, b) => b[1] - a[1])
    .slice(0, 6);

  const enrolled = live.data?.enrolled_assets ?? 0;
  const activeAgents = live.data?.active_assets ?? 0;
  const affected = live.data?.affected_assets ?? 0;
  const topologyOptions = Object.keys(topologies.data?.topologies ?? { [topology]: true }).map((key) => ({
    value: key,
    label: topologyLabel(key),
  }));

  return (
    <Shell>
      <div className="space-y-6">
        <PageHeader
          title="Overview"
          description="How often a simulated attacker reaches your crown jewels, the route they take, and the patches that stop the most attacks."
          actions={
            <>
              <div className="w-60">
                <Picker label="Network" value={topology} onChange={setTopology} options={topologyOptions} />
              </div>
              <Link to="/simulation" className={buttonPrimary}>
                Run a simulation
              </Link>
            </>
          }
        />

        {!latest.isLoading && !latest.run ? (
          <section className="panel">
            <EmptyState
              title={`No simulation for the ${topologyLabel(topology).toLowerCase()} network yet`}
              action={
                <Link to="/simulation" className={buttonPrimary}>
                  Run a simulation
                </Link>
              }
            >
              The dashboard fills in after one run. It runs offline on the digital twin and touches no real machine.
            </EmptyState>
          </section>
        ) : (
          <>
            {/* ------------------------------------------------ KPI tiles */}
            <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
              <StatTile
                label="Attack success"
                value={latest.run ? percent(latest.run.success_rate) : "…"}
                note={latest.run ? `${reached.toLocaleString()} of ${n.toLocaleString()} simulated attacks reached a crown jewel` : undefined}
                icon={Crosshair}
                accent="var(--chart-2)"
                trend={runs.map((r) => r.success_rate)}
                trendLabel="Attack success"
              />
              <StatTile
                label="Attacks detected"
                value={n ? percent(detected / n) : "…"}
                note={`${detected.toLocaleString()} caught on a failed exploit`}
                icon={ShieldCheck}
                accent="var(--chart-1)"
              />
              <StatTile
                label="Best single patch"
                value={best ? pp(best) : "…"}
                note={best ? `${best.node_id}, ranked ${best.cvss_rank} of ${patchRows.length} by CVSS` : "Ranking patches…"}
                icon={Wrench}
                accent="var(--chart-1)"
              />
              <StatTile
                label="Endpoints reporting"
                value={`${activeAgents} of ${enrolled}`}
                note={enrolled === 0 ? "No laptop connected yet" : affected ? `${affected} need attention` : "All healthy"}
                icon={Laptop}
                accent="var(--chart-3)"
              />
            </div>

            {/* ------------------------------------------ outcomes + trend */}
            <div className="grid gap-4 xl:grid-cols-[minmax(0,1fr)_minmax(0,1.6fr)]">
              <ChartCard
                title="How simulated attacks end"
                subtitle={latest.run ? `Latest run, ${n.toLocaleString()} attacks` : undefined}
                table={[
                  ["Outcome", "Attacks", "Share"],
                  ["Reached a crown jewel", String(reached), percent(n ? reached / n : 0)],
                  ["Detected and stopped", String(detected), percent(n ? detected / n : 0)],
                  ["Ran out of options", String(stopped), percent(n ? stopped / n : 0)],
                ]}
              >
                <Donut
                  centerLabel="Attack outcomes"
                  slices={[
                    { label: "Reached a crown jewel", short: "reached the target", value: reached, color: "var(--chart-2)", note: "the attacker won" },
                    { label: "Detected and stopped", short: "were detected", value: detected, color: "var(--chart-1)", note: "a failed exploit was noticed" },
                    { label: "Ran out of options", short: "ran out of options", value: stopped, color: "var(--chart-neutral)", note: "no reachable target left" },
                  ]}
                />
              </ChartCard>
              <ChartCard
                title="Attack success per run"
                subtitle={`Last ${runs.length} saved runs on this network`}
                table={[
                  ["Run", "Attacks", "Reached a crown jewel"],
                  ...runs.map((r) => [shortTime(r.created_at), String(r.completed_episodes), percent(r.success_rate)]),
                ]}
              >
                <TrendLine
                  points={runs.map((r) => ({
                    label: new Date(r.created_at).toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit" }),
                    value: r.success_rate,
                    detail: `${shortTime(r.created_at)}, ${r.completed_episodes} attacks, seed ${r.seed}`,
                  }))}
                />
              </ChartCard>
            </div>

            {/* ------------------------------------------------ the graph */}
            <ChartCard
              title="How attackers move through the network"
              subtitle={
                route.length > 1 ? (
                  <>
                    Most common route: {route.join(" → ")}. <SourceBadge source="simulated" detail="Simulated on the digital twin" />
                  </>
                ) : undefined
              }
              action={
                <Link to="/simulation" className="rounded-md px-2 py-1 text-[12px] font-medium text-defend hover:bg-pearl">
                  Replay step by step
                </Link>
              }
            >
              <NetworkFlow nodes={nodes} edges={edges} route={route} edgeTraffic={result?.edge_frequency} />
            </ChartCard>

            {/* ------------------------------------- patches + chokepoints */}
            <div className="grid gap-4 xl:grid-cols-2">
              <ChartCard
                title="Patches that block the most attacks"
                subtitle="Drop in attack success when each patch is applied on its own"
                action={
                  <Link to="/patches" className="rounded-md px-2 py-1 text-[12px] font-medium text-defend hover:bg-pearl">
                    All patches
                  </Link>
                }
                table={[
                  ["Patch", "Removes", "CVSS rank"],
                  ...patchRows.slice(0, 6).map((p) => [`${p.node_id} ${p.cve_id}`, pp(p), String(p.cvss_rank ?? "")]),
                ]}
              >
                {patches.isLoading ? (
                  <p className="text-[13px] text-muted-foreground">Ranking patches on the digital twin, up to a minute the first time…</p>
                ) : (
                  <HBars
                    color="var(--chart-1)"
                    bars={patchRows.slice(0, 6).map((p) => ({
                      label: p.node_id,
                      value: p.risk_reduction_pp ?? (p.simulation_impact ?? 0) * 100,
                      display: pp(p),
                      note: `(CVSS rank ${p.cvss_rank})`,
                    }))}
                  />
                )}
              </ChartCard>
              <ChartCard
                title="Chokepoints"
                subtitle="Share of all simulated attacks that passed through each asset"
                action={
                  <Link to="/exposure" className="rounded-md px-2 py-1 text-[12px] font-medium text-defend hover:bg-pearl">
                    Exposure
                  </Link>
                }
                table={[["Asset", "Attacks passing through"], ...chokepoints.map(([id, f]) => [id, percent(f)])]}
              >
                {chokepoints.length === 0 ? (
                  <p className="text-[13px] text-muted-foreground">Run a simulation to see which assets attackers pass through.</p>
                ) : (
                  <HBars
                    color="var(--chart-4)"
                    bars={chokepoints.map(([id, f]) => ({ label: id, value: f, display: percent(f) }))}
                  />
                )}
              </ChartCard>
            </div>
          </>
        )}
      </div>
    </Shell>
  );
}
