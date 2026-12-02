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
import { useLatestSavedRun, useRealityExposure, useTopologies, useTopology } from "@/hooks/use-api";
import { pathNodes, percent } from "@/lib/format";

export const Route = createFileRoute("/exposure")({
  head: () => ({
    meta: [
      { title: "Exposure — DefendNet" },
      {
        name: "description",
        content: "Attack paths and chokepoints from the latest world-model run, plus live scanner findings when imported.",
      },
    ],
  }),
  component: Exposure,
});

type PathRow = { rank: number; nodes: string[]; count: number; frequency: number; reachesCrownJewel: boolean };

function Exposure() {
  const [topologyKey, setTopologyKey] = useState("enterprise_20n");
  const topologies = useTopologies();
  const twin = useTopology(topologyKey);
  const latest = useLatestSavedRun(topologyKey);
  const liveExposure = useRealityExposure();

  const crownJewels = useMemo(
    () => new Set((twin.data?.nodes ?? []).filter((n: any) => n.is_critical_asset).map((n: any) => n.node_id as string)),
    [twin.data],
  );

  const paths: PathRow[] = useMemo(
    () =>
      (latest.detail?.paths ?? []).map((p) => {
        const nodes = pathNodes(p.path);
        return {
          rank: p.rank,
          nodes,
          count: p.count,
          frequency: p.frequency,
          reachesCrownJewel: crownJewels.has(nodes[nodes.length - 1] ?? ""),
        };
      }),
    [latest.detail, crownJewels],
  );

  // Chokepoints: intermediate hops (not the entry point, not the target),
  // weighted by how often each path occurred in the run.
  const chokepoints = useMemo(() => {
    const successful = paths.filter((p) => p.reachesCrownJewel);
    const pool = successful.length ? successful : paths;
    const total = pool.reduce((sum, p) => sum + p.count, 0);
    const weight = new Map<string, number>();
    for (const p of pool) {
      for (const nodeId of new Set(p.nodes.slice(1, -1))) weight.set(nodeId, (weight.get(nodeId) ?? 0) + p.count);
    }
    return {
      basedOnSuccessful: successful.length > 0,
      rows: [...weight.entries()]
        .map(([nodeId, count]) => ({ nodeId, share: total ? count / total : 0 }))
        .sort((a, b) => b.share - a.share)
        .slice(0, 5),
    };
  }, [paths]);

  const vulnerable = [...(twin.data?.nodes ?? [])]
    .filter((n: any) => (n.num_vulns ?? 0) > 0)
    .sort((a: any, b: any) => (b.max_cvss ?? 0) - (a.max_cvss ?? 0))
    .slice(0, 8);
  const topologyOptions = Object.keys(topologies.data?.topologies ?? { [topologyKey]: true }).map((key) => ({
    value: key,
    label: topologyLabel(key),
  }));
  const top = chokepoints.rows[0];
  const live = liveExposure.data;

  return (
    <Shell>
      <div className="space-y-6">
        <PageHeader
          source="simulated"
          title="Exposure"
          sourceDetail={`Simulated on the ${topologyLabel(topologyKey).toLowerCase()} network`}
          description="The routes the simulated attacker used, and the assets those routes keep passing through."
          actions={<div className="w-64"><Picker label="Network" value={topologyKey} onChange={setTopologyKey} options={topologyOptions} /></div>}
        />

        {latest.isLoading ? (
          <p className="text-sm text-muted-foreground">Loading the latest simulation…</p>
        ) : !latest.run ? (
          <Panel title={`No simulation for ${topologyLabel(topologyKey)} yet`}>
            <EmptyState
              title="Exposure is computed from a world-model run."
              action={
                <Link to="/simulation" className={buttonPrimary}>
                  Run a simulation
                </Link>
              }
            >
              Run the simulation for this network once; its attack paths appear here.
            </EmptyState>
          </Panel>
        ) : (
          <>
            {top && (
              <Headline>
                {top.nodeId} lies on {percent(top.share, 0)} of the{" "}
                {chokepoints.basedOnSuccessful ? "successful attack routes" : "observed attack routes"} in the latest run. Hardening it
                cuts off the most routes at once.
              </Headline>
            )}
            <Facts
              items={[
                {
                  label: "Attack success",
                  value: percent(latest.run.success_rate),
                  note: `of ${latest.run.completed_episodes.toLocaleString()} simulated attacks`,
                  tone: "attack",
                },
                { label: "Different routes", value: String(latest.run.unique_paths), note: `the ${paths.length} most used are listed` },
                {
                  label: "Routes to a crown jewel",
                  value: String(paths.filter((p) => p.reachesCrownJewel).length),
                  note: `of the ${paths.length} listed`,
                },
                { label: "Busiest chokepoint", value: top ? percent(top.share, 0) : "—", note: top ? `of routes pass ${top.nodeId}` : "none" },
              ]}
            />

            <div className="grid gap-6 xl:grid-cols-3">
              <Panel title="Most used attack routes (red ones reach a crown jewel)" className="xl:col-span-2">
                <div className="overflow-x-auto">
                  <table className="w-full min-w-[640px] text-[14px]">
                    <thead className="border-b border-hairline text-left">
                      <tr>
                        <th className="px-5 py-2.5">Order</th>
                        <th className="px-5 py-2.5">Route</th>
                        <th className="px-5 py-2.5 text-right">Hops</th>
                        <th className="px-5 py-2.5 text-right">Share of attacks</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-hairline">
                      {paths.map((p) => (
                        <tr key={p.rank}>
                          <td className="px-5 py-3 tabular">{p.rank}</td>
                          <td className={`px-5 py-3 ${p.reachesCrownJewel ? "text-attack" : "text-muted-foreground"}`}>
                            {p.nodes.join(" → ")}
                            {p.reachesCrownJewel ? (
                              <span className="sr-only"> (reaches a crown jewel)</span>
                            ) : (
                              <span>, stopped here</span>
                            )}
                          </td>
                          <td className="px-5 py-3 text-right tabular">{Math.max(0, p.nodes.length - 1)}</td>
                          <td className="px-5 py-3 text-right tabular">
                            {percent(p.frequency)} <span className="text-muted-foreground">({p.count})</span>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </Panel>
              <Panel title="Chokepoints">
                {chokepoints.rows.length === 0 ? (
                  <EmptyState title="No intermediate hops">The listed paths go straight from entry point to target.</EmptyState>
                ) : (
                  <ul className="divide-y divide-hairline">
                    {chokepoints.rows.map((row) => (
                      <li key={row.nodeId} className="px-5 py-3.5">
                        <div className="flex items-baseline justify-between text-[13px]">
                          <span>{row.nodeId}</span>
                          <span className="tabular text-muted-foreground">{percent(row.share, 0)}</span>
                        </div>
                        <span className="mt-2 block h-1.5 rounded-full bg-muted">
                          <span className="block h-full rounded-full bg-attack" style={{ width: `${row.share * 100}%` }} />
                        </span>
                      </li>
                    ))}
                  </ul>
                )}
                <p className="border-t border-hairline px-5 py-2.5 text-[13px] text-muted-foreground">
                  Share of {chokepoints.basedOnSuccessful ? "successful" : "listed"} routes, weighted by how often each occurred, that
                  pass through the asset. Entry points and targets are left out.
                </p>
              </Panel>
            </div>
          </>
        )}

        <Panel title="Most vulnerable assets in the digital twin">
          <div className="overflow-x-auto">
            <table className="w-full min-w-[560px] text-[14px]">
              <thead className="border-b border-hairline text-left">
                <tr>
                  <th className="px-5 py-2.5">Asset</th>
                  <th className="px-5 py-2.5">Type</th>
                  <th className="px-5 py-2.5 text-right">CVEs</th>
                  <th className="px-5 py-2.5 text-right">Highest CVSS</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-hairline">
                {vulnerable.map((n: any) => (
                  <tr key={n.node_id}>
                    <td className="px-5 py-3">
                      {n.node_id}
                      {n.is_critical_asset && <span className="ml-2 text-[13px] text-muted-foreground">crown jewel</span>}
                      {n.is_entry_point && <span className="ml-2 text-[13px] text-muted-foreground">entry point</span>}
                    </td>
                    <td className="px-5 py-3">{n.node_type}</td>
                    <td className="px-5 py-3 text-right tabular">{n.num_vulns}</td>
                    <td className="px-5 py-3 text-right tabular">{(n.max_cvss ?? 0).toFixed(1)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Panel>

        <Panel title="From live scanner findings" action={<SourceBadge source="live" detail="Live data" />}>
          {liveExposure.error ? (
            <p className="p-5 text-sm text-destructive">{liveExposure.error.message}</p>
          ) : !live?.ready ? (
            <EmptyState title="No scanner findings imported yet.">
              When vulnerability findings are imported for live endpoints ({live?.readiness.findings ?? 0} so far) and connections
              are observed ({live?.readiness.relationships ?? 0} so far), they are listed here, separate from the simulation.
            </EmptyState>
          ) : (
            <div className="divide-y divide-hairline">
              {live.findings.map((finding: any) => (
                <div key={`${finding.endpoint_id}-${finding.finding_id}`} className="flex justify-between gap-4 p-4 text-sm">
                  <span>
                    <span className="font-mono text-[13px]">{finding.cve_id || finding.finding_id}</span>: {finding.title}
                    <span className="ml-2 text-muted-foreground">
                      on {finding.endpoint_id}, reported by {finding.source}
                    </span>
                  </span>
                  <span>
                    CVSS {Number(finding.cvss_score).toFixed(1)}, {finding.fix_available ? "fix available" : "no verified fix"}
                  </span>
                </div>
              ))}
            </div>
          )}
        </Panel>
      </div>
    </Shell>
  );
}
