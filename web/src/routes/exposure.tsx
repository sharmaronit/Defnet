import { createFileRoute, Link } from "@tanstack/react-router";
import { useMemo, useState } from "react";
import { Crosshair, Footprints, Route as RouteIcon, ShieldAlert } from "lucide-react";
import { buttonPrimary, EmptyState, PageHeader, Picker, Shell, SourceBadge, topologyLabel } from "@/components/soc/Shell";
import { ChartCard, HBars, StatTile } from "@/components/soc/Charts";
import { CvssBadge, NetworkFlow } from "@/components/soc/NetworkFlow";
import { useLatestSavedRun, useRealityExposure, useTopologies, useTopology } from "@/hooks/use-api";
import { pathNodes, percent } from "@/lib/format";

export const Route = createFileRoute("/exposure")({
  head: () => ({
    meta: [
      { title: "Exposure — DefendNet" },
      { name: "description", content: "Chokepoints, route lengths and entry points from the latest simulated attacks." },
    ],
  }),
  component: Exposure,
});

type PathRow = { rank: number; nodes: string[]; count: number; frequency: number; reaches: boolean };

function Exposure() {
  const [topologyKey, setTopologyKey] = useState("enterprise_20n");
  const [onlySuccessful, setOnlySuccessful] = useState(true);
  const topologies = useTopologies();
  const twin = useTopology(topologyKey);
  const latest = useLatestSavedRun(topologyKey);
  const liveExposure = useRealityExposure();

  const nodes = twin.data?.nodes ?? [];
  const edges = twin.data?.edges ?? [];
  const info = useMemo(() => new Map<string, any>(nodes.map((n: any) => [n.node_id as string, n])), [nodes]);
  const result = latest.detail?.result;
  const nodeShare = result?.node_frequency ?? {};
  const paths: PathRow[] = useMemo(
    () =>
      (latest.detail?.paths ?? []).map((p) => {
        const list = pathNodes(p.path);
        return {
          rank: p.rank,
          nodes: list,
          count: p.count,
          frequency: p.frequency,
          reaches: !!info.get(list[list.length - 1] ?? "")?.is_critical_asset,
        };
      }),
    [latest.detail, info],
  );
  const successful = paths.filter((p) => p.reaches);

  const chokepoints = Object.entries(nodeShare)
    .filter(([id]) => {
      const n = info.get(id);
      return n && !n.is_entry_point && !n.is_critical_asset;
    })
    .sort((a, b) => b[1] - a[1])
    .slice(0, 8);
  const top = chokepoints[0];

  // hops needed by successful attacks, weighted by how often each route occurred
  const hops = new Map<number, number>();
  for (const p of successful) hops.set(p.nodes.length - 1, (hops.get(p.nodes.length - 1) ?? 0) + p.count);
  const hopRows = [...hops.entries()].sort((a, b) => a[0] - b[0]);
  const hopTotal = hopRows.reduce((s, [, c]) => s + c, 0);
  let acc = 0;
  const medianHops = hopRows.find(([, c]) => (acc += c) >= hopTotal / 2)?.[0];

  // entry point funnel over the listed routes
  const entries = new Map<string, { started: number; reached: number }>();
  for (const p of paths) {
    const e = p.nodes[0];
    if (!e) continue;
    const row = entries.get(e) ?? { started: 0, reached: 0 };
    row.started += p.count;
    if (p.reaches) row.reached += p.count;
    entries.set(e, row);
  }
  const funnel = [...entries.entries()].sort((a, b) => b[1].started - a[1].started);
  const funnelMax = Math.max(1, ...funnel.map(([, r]) => r.started));

  const vulnerable = [...nodes]
    .filter((n: any) => (n.num_vulns ?? 0) > 0)
    .sort((a: any, b: any) => (b.max_cvss ?? 0) - (a.max_cvss ?? 0))
    .slice(0, 10);
  const shown = onlySuccessful ? successful : paths;
  const live = liveExposure.data;
  const topologyOptions = Object.keys(topologies.data?.topologies ?? { [topologyKey]: true }).map((key) => ({
    value: key,
    label: topologyLabel(key),
  }));

  return (
    <Shell>
      <div className="space-y-6">
        <PageHeader
          source="simulated"
          sourceDetail={`Simulated on the ${topologyLabel(topologyKey).toLowerCase()} network`}
          title="Exposure"
          description="Where simulated attacks get through: the assets they keep passing, how far they have to go, and where they start."
          actions={
            <div className="w-60">
              <Picker label="Network" value={topologyKey} onChange={setTopologyKey} options={topologyOptions} />
            </div>
          }
        />

        {!latest.isLoading && !latest.run ? (
          <section className="panel">
            <EmptyState
              title="Exposure is computed from a simulation run."
              action={
                <Link to="/simulation" className={buttonPrimary}>
                  Run a simulation
                </Link>
              }
            >
              Run the simulation for this network once and its routes and chokepoints appear here.
            </EmptyState>
          </section>
        ) : (
          <>
            <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
              <StatTile
                label="Attack success"
                value={latest.run ? percent(latest.run.success_rate) : "…"}
                note={latest.run ? `of ${latest.run.completed_episodes.toLocaleString()} simulated attacks` : undefined}
                icon={Crosshair}
              />
              <StatTile
                label="Different routes"
                value={latest.run ? String(latest.run.unique_paths) : "…"}
                note={`${successful.length} of the ${paths.length} most used reach a crown jewel`}
                icon={RouteIcon}
              />
              <StatTile
                label="Busiest chokepoint"
                value={top ? percent(top[1], 0) : "–"}
                note={top ? `of all attacks pass ${top[0]}` : "no internal hops"}
                icon={ShieldAlert}
              />
              <StatTile
                label="Hops to a crown jewel"
                value={medianHops != null ? String(medianHops) : "–"}
                note="median, successful attacks"
                icon={Footprints}
              />
            </div>

            <ChartCard
              title="Chokepoints on the network"
              subtitle="Amber rings mark the internal assets most attacks pass through; red links show attack traffic."
            >
              <NetworkFlow nodes={nodes} edges={edges} edgeTraffic={result?.edge_frequency} nodeTraffic={nodeShare} />
            </ChartCard>

            <div className="grid gap-4 xl:grid-cols-3">
              <ChartCard
                title="Chokepoint ranking"
                subtitle="Share of all simulated attacks passing through"
                table={[["Asset", "Attacks passing through"], ...chokepoints.map(([id, f]) => [id, percent(f)])]}
              >
                <HBars color="var(--chart-4)" bars={chokepoints.map(([id, f]) => ({ label: id, value: f, display: percent(f) }))} />
              </ChartCard>
              <ChartCard
                title="Hops a successful attack needs"
                subtitle="Over the most used routes that reach a crown jewel"
                table={[["Hops", "Attacks"], ...hopRows.map(([h, c]) => [String(h), String(c)])]}
              >
                {hopRows.length === 0 ? (
                  <p className="text-[13px] text-muted-foreground">No successful route in the listed routes.</p>
                ) : (
                  <HBars
                    color="var(--chart-2)"
                    bars={hopRows.map(([h, c]) => ({ label: `${h} hops`, value: c, display: String(c), note: `(${percent(c / hopTotal, 0)})` }))}
                  />
                )}
              </ChartCard>
              <ChartCard
                title="Where attacks start"
                subtitle="Attacks per entry point, and how many reached a crown jewel"
                table={[["Entry point", "Started", "Reached a crown jewel"], ...funnel.map(([e, r]) => [e, String(r.started), String(r.reached)])]}
              >
                <ul className="space-y-3.5">
                  {funnel.map(([e, r]) => (
                    <li key={e} className="text-[13px]" title={`${e}: ${r.started} started, ${r.reached} reached a crown jewel`}>
                      <div className="flex justify-between gap-3">
                        <span>{e}</span>
                        <span className="tabular text-muted-foreground">
                          <span className="font-medium text-foreground">{r.reached}</span> of {r.started}
                        </span>
                      </div>
                      <span className="dn-bar mt-1.5 block h-2.5 rounded-r-[4px] bg-muted" style={{ width: `${(r.started / funnelMax) * 100}%` }}>
                        <span
                          className="dn-bar block h-full rounded-r-[4px]"
                          style={{ width: `${r.started ? (r.reached / r.started) * 100 : 0}%`, backgroundColor: "var(--chart-2)" }}
                        />
                      </span>
                    </li>
                  ))}
                  <li className="flex gap-4 pt-1 text-[12px] text-muted-foreground">
                    <span className="flex items-center gap-1.5">
                      <i className="h-2 w-3 rounded-sm bg-muted" /> started here
                    </span>
                    <span className="flex items-center gap-1.5">
                      <i className="h-2 w-3 rounded-sm" style={{ backgroundColor: "var(--chart-2)" }} /> reached a crown jewel
                    </span>
                  </li>
                </ul>
              </ChartCard>
            </div>

            <section className="panel overflow-hidden">
              <header className="flex flex-wrap items-center justify-between gap-3 border-b border-border px-5 py-3">
                <h2 className="text-[15px] font-semibold">Routes</h2>
                <div className="flex overflow-hidden rounded-md border border-border text-[13px]" role="group" aria-label="Which routes">
                  <button
                    aria-pressed={onlySuccessful}
                    onClick={() => setOnlySuccessful(true)}
                    className={`px-3 py-1.5 ${onlySuccessful ? "bg-foreground text-background" : "hover:bg-pearl"}`}
                  >
                    Reach a crown jewel ({successful.length})
                  </button>
                  <button
                    aria-pressed={!onlySuccessful}
                    onClick={() => setOnlySuccessful(false)}
                    className={`border-l border-border px-3 py-1.5 ${!onlySuccessful ? "bg-foreground text-background" : "hover:bg-pearl"}`}
                  >
                    All listed ({paths.length})
                  </button>
                </div>
              </header>
              <div className="overflow-x-auto">
                <table className="w-full min-w-[680px] text-[14px]">
                  <thead className="border-b border-hairline text-left">
                    <tr>
                      <th className="px-5 py-2.5">Order</th>
                      <th className="px-5 py-2.5">Route</th>
                      <th className="px-5 py-2.5 text-right">Hops</th>
                      <th className="px-5 py-2.5 text-right">Attacks</th>
                      <th className="px-5 py-2.5 text-right">Share</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-hairline">
                    {shown.map((p) => (
                      <tr key={p.rank}>
                        <td className="px-5 py-2.5 tabular">{p.rank}</td>
                        <td className="px-5 py-2.5">
                          <span className="flex items-center gap-2">
                            <i
                              className="h-2 w-2 shrink-0 rounded-full"
                              style={{ backgroundColor: p.reaches ? "var(--chart-2)" : "var(--chart-neutral)" }}
                              aria-hidden="true"
                            />
                            {p.nodes.join(" → ")}
                            {!p.reaches && <span className="text-muted-foreground">(stopped here)</span>}
                          </span>
                        </td>
                        <td className="px-5 py-2.5 text-right tabular">{Math.max(0, p.nodes.length - 1)}</td>
                        <td className="px-5 py-2.5 text-right tabular">{p.count}</td>
                        <td className="px-5 py-2.5 text-right tabular">{percent(p.frequency)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </section>
          </>
        )}

        <div className="grid gap-4 xl:grid-cols-2">
          <section className="panel overflow-hidden">
            <header className="border-b border-border px-5 py-3">
              <h2 className="text-[15px] font-semibold">Most vulnerable assets</h2>
              <p className="text-[13px] text-muted-foreground">Highest CVSS first, with the share of attacks passing each one</p>
            </header>
            <table className="w-full text-[14px]">
              <thead className="border-b border-hairline text-left">
                <tr>
                  <th className="px-5 py-2.5">Asset</th>
                  <th className="px-5 py-2.5 text-right">Attack traffic</th>
                  <th className="px-5 py-2.5 text-right">Highest CVSS</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-hairline">
                {vulnerable.map((n: any) => (
                  <tr key={n.node_id}>
                    <td className="px-5 py-2.5">
                      <span className="font-medium">{n.node_id}</span>
                      <span className="ml-2 text-[13px] text-muted-foreground">
                        {n.is_critical_asset ? "crown jewel" : n.is_entry_point ? "entry point" : n.node_type}
                      </span>
                    </td>
                    <td className="px-5 py-2.5 text-right tabular">{latest.run ? percent(nodeShare[n.node_id] ?? 0) : "–"}</td>
                    <td className="px-5 py-2.5 text-right">
                      <CvssBadge cvss={n.max_cvss} />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </section>

          <section className="panel overflow-hidden">
            <header className="flex items-start justify-between gap-3 border-b border-border px-5 py-3">
              <div>
                <h2 className="text-[15px] font-semibold">From live scanner findings</h2>
                <p className="text-[13px] text-muted-foreground">Imported vulnerability findings for your real laptops</p>
              </div>
              <SourceBadge source="live" detail="Live data" />
            </header>
            {liveExposure.error ? (
              <p className="p-5 text-attack">{liveExposure.error.message}</p>
            ) : !live?.ready ? (
              <EmptyState title="No scanner findings imported yet.">
                Findings imported for live laptops ({live?.readiness.findings ?? 0} so far) and observed connections (
                {live?.readiness.relationships ?? 0}) are listed here, separate from the simulation.
              </EmptyState>
            ) : (
              <ul className="divide-y divide-hairline text-[14px]">
                {live.findings.map((f: any) => (
                  <li key={`${f.endpoint_id}-${f.finding_id}`} className="flex flex-wrap items-center justify-between gap-3 px-5 py-3">
                    <span>
                      <span className="font-mono text-[13px]">{f.cve_id || f.finding_id}</span>: {f.title}
                      <span className="block text-[13px] text-muted-foreground">
                        on {f.endpoint_id}, reported by {f.source}, {f.fix_available ? "fix available" : "no verified fix"}
                      </span>
                    </span>
                    <CvssBadge cvss={Number(f.cvss_score)} />
                  </li>
                ))}
              </ul>
            )}
          </section>
        </div>
      </div>
    </Shell>
  );
}
