import { createFileRoute, Link } from "@tanstack/react-router";
import { useMemo, useState } from "react";
import {
  buttonPrimary,
  EmptyState,
  Facts,
  Headline,
  PageHeader,
  Panel,
  Picker,
  Shell,
  SourceBadge,
  topologyLabel,
} from "@/components/soc/Shell";
import { AttackRoute, type RouteStep } from "@/components/soc/Visuals";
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
        content: "The most common simulated attack route, the endpoints reporting now, and the patch to apply first.",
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

  const routeIds = useMemo(() => pathNodes(latest.detail?.paths?.[0]?.path), [latest.detail]);
  const steps: RouteStep[] = routeIds.map((id) => {
    const node = (twin.data?.nodes ?? []).find((n: any) => n.node_id === id);
    return {
      node_id: id,
      node_type: node?.node_type,
      max_cvss: node?.max_cvss,
      is_critical_asset: node?.is_critical_asset,
      is_entry_point: node?.is_entry_point,
    };
  });
  const target = steps[steps.length - 1]?.node_id;
  const rows = [...(patches.data?.results ?? [])].sort((a, b) => (a.simulation_rank ?? 999) - (b.simulation_rank ?? 999));
  const best = rows[0];
  const liveData = live.data;
  const enrolled = liveData?.enrolled_assets ?? 0;
  const affected = liveData?.affected_assets ?? 0;
  const topologyOptions = Object.keys(topologies.data?.topologies ?? { [topology]: true }).map((key) => ({
    value: key,
    label: topologyLabel(key),
  }));

  return (
    <Shell>
      <div className="space-y-12">
        <PageHeader
          title="Overview"
          description="Where a simulated attacker gets through, which laptops are reporting right now, and the patch that blocks the most."
          actions={<div className="w-64"><Picker label="Network" value={topology} onChange={setTopology} options={topologyOptions} /></div>}
        />

        {/* ------------------------------------------------------ the route */}
        <section className="space-y-5" aria-labelledby="route-heading">
          <div className="flex flex-wrap items-baseline justify-between gap-3">
            <h2 id="route-heading" className="text-[20px] font-semibold">
              Most common attack route
            </h2>
            <SourceBadge source="simulated" detail={`Simulated on the ${topologyLabel(topology).toLowerCase()} network`} />
          </div>
          {latest.isLoading ? (
            <p className="text-muted-foreground">Loading the latest simulation…</p>
          ) : !latest.run ? (
            <Panel title="No simulation for this network yet">
              <EmptyState
                title="Run the world model once to see the route attackers take."
                action={
                  <Link to="/simulation" className={buttonPrimary}>
                    Run a simulation
                  </Link>
                }
              >
                It runs offline on the digital twin and touches no real machine.
              </EmptyState>
            </Panel>
          ) : (
            <>
              <Headline>
                {percent(latest.run.success_rate)} of {latest.run.completed_episodes.toLocaleString()} simulated attacks reached{" "}
                {target ?? "a crown jewel"}. This is the route they used most often.
              </Headline>
              <div className="panel px-6 py-6">
                <AttackRoute steps={steps} />
              </div>
              <p className="text-[13px] text-muted-foreground">
                {latest.run.unique_paths} different routes appeared in run {latest.run.simulation_id} (seed {latest.run.seed}).{" "}
                <Link to="/simulation" className="font-medium text-defend hover:underline">
                  Replay it step by step
                </Link>{" "}
                or{" "}
                <Link to="/exposure" className="font-medium text-defend hover:underline">
                  see every route
                </Link>
                .
              </p>
            </>
          )}
        </section>

        {/* ---------------------------------------------------- patch first */}
        <section className="space-y-5" aria-labelledby="patch-heading">
          <div className="flex flex-wrap items-baseline justify-between gap-3">
            <h2 id="patch-heading" className="text-[20px] font-semibold">
              Patch this first
            </h2>
            <SourceBadge source="simulated" detail="Each patch re-tested against the simulated attacks" />
          </div>
          {patches.isLoading ? (
            <p className="text-muted-foreground">Ranking patches on the digital twin. The first ranking for a network can take up to a minute.</p>
          ) : patches.error ? (
            <p className="text-attack">Could not rank patches: {patches.error.message}</p>
          ) : !best ? (
            <p className="text-muted-foreground">This network has no tagged CVEs to patch.</p>
          ) : (
            <>
              <Headline>
                Patching <span className="font-mono text-[16px]">{best.cve_id}</span> on {best.node_id} blocks {pp(best)} of attack success
                on its own. Sorted by CVSS, it would be number {best.cvss_rank} of {rows.length}.
              </Headline>
              <div className="panel overflow-x-auto">
                <table className="w-full min-w-[560px] text-[14px]">
                  <thead className="border-b border-hairline text-left">
                    <tr>
                      <th className="px-5 py-2.5">Order</th>
                      <th className="px-5 py-2.5">Asset</th>
                      <th className="px-5 py-2.5">CVE</th>
                      <th className="px-5 py-2.5 text-right">Blocks, alone</th>
                      <th className="px-5 py-2.5 text-right">Place by CVSS</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-hairline">
                    {rows.slice(0, 3).map((p) => (
                      <tr key={`${p.node_id}-${p.cve_id}`}>
                        <td className="px-5 py-3 tabular">{p.simulation_rank}</td>
                        <td className="px-5 py-3">{p.node_id}</td>
                        <td className="px-5 py-3 font-mono text-[13px]">{p.cve_id}</td>
                        <td className="px-5 py-3 text-right tabular">{pp(p)}</td>
                        <td className="px-5 py-3 text-right tabular">
                          {p.cvss_rank} <span className="text-muted-foreground">(CVSS {p.cvss_score.toFixed(1)})</span>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
              <p className="text-[13px] text-muted-foreground">
                <Link to="/patches" className="font-medium text-defend hover:underline">
                  All patch priorities
                </Link>{" "}
                and the{" "}
                <Link to="/benchmark" className="font-medium text-defend hover:underline">
                  benchmark against CVSS
                </Link>
                .
              </p>
            </>
          )}
        </section>

        {/* ----------------------------------------------------------- live */}
        <section className="space-y-5" aria-labelledby="live-heading">
          <div className="flex flex-wrap items-baseline justify-between gap-3">
            <h2 id="live-heading" className="text-[20px] font-semibold">
              Endpoints right now
            </h2>
            <SourceBadge source="live" />
          </div>
          {live.error ? (
            <p className="text-attack">
              The DefendNet server did not answer ({live.error.message}). Start it with run.ps1, then reload this page.
            </p>
          ) : live.isLoading ? (
            <p className="text-muted-foreground">Loading…</p>
          ) : enrolled === 0 ? (
            <p className="max-w-[72ch] text-muted-foreground">
              No laptop has connected yet. For a demo, run DefendNet-Judges-Virus-Demo.zip (Windows) or DefendNet-Mac-Judges-Demo.zip
              (Mac) from tools\endpoint_heartbeat\dist; it registers the laptop and sends one harmless, clearly labelled detection.{" "}
              <Link to="/telemetry" className="font-medium text-defend hover:underline">
                Open Endpoints
              </Link>
            </p>
          ) : (
            <>
              <Headline tone={affected ? "destructive" : "primary"}>
                {affected
                  ? `${affected} of ${enrolled} laptops need attention, with ${liveData?.open_incidents ?? 0} open incidents.`
                  : `All ${enrolled} laptops are healthy.`}{" "}
                <Link to="/telemetry" className="text-[16px] font-medium text-defend hover:underline">
                  Review endpoints
                </Link>
              </Headline>
              <Facts
                items={[
                  { label: "Laptops", value: String(enrolled), note: `${liveData?.active_assets ?? 0} reporting now`, tone: "live" },
                  {
                    label: "Need attention",
                    value: String(affected),
                    note: `${liveData?.open_incidents ?? 0} open incidents`,
                    tone: affected ? "attention" : "plain",
                  },
                  { label: "Events received", value: String(liveData?.telemetry_events ?? 0) },
                  { label: "Connections seen", value: String(liveData?.relationships ?? 0) },
                ]}
              />
            </>
          )}
        </section>
      </div>
    </Shell>
  );
}
