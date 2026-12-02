import { createFileRoute } from "@tanstack/react-router";
import { useEffect, useState } from "react";
import { Headline, Metric, PageHeader, Panel, Picker, Shell, topologyLabel } from "@/components/soc/Shell";
import { MiniMap, type MapEdge, type MapNode } from "@/components/soc/MiniMap";
import { useTopologies, useTopology } from "@/hooks/use-api";

export const Route = createFileRoute("/topology")({
  head: () => ({
    meta: [
      { title: "Digital twin — DefendNet" },
      {
        name: "description",
        content: "The modeled network the simulation runs on: assets, connections, entry points, crown jewels and tagged CVEs.",
      },
    ],
  }),
  component: Topology,
});

function classification(node: MapNode) {
  if (node.is_critical_asset) return "Crown jewel";
  if (node.is_entry_point) return "Entry point";
  return "Internal";
}

function Topology() {
  const [topologyKey, setTopologyKey] = useState("enterprise_20n");
  const topologies = useTopologies();
  const topology = useTopology(topologyKey);
  const [selected, setSelected] = useState<string | null>(null);
  useEffect(() => setSelected(null), [topologyKey]);

  const nodes: MapNode[] = topology.data?.nodes ?? [];
  const edges: MapEdge[] = topology.data?.edges ?? [];
  const entryPoints = nodes.filter((n) => n.is_entry_point);
  const crownJewels = nodes.filter((n) => n.is_critical_asset);
  const totalCves = nodes.reduce((sum, n) => sum + (n.num_vulns ?? 0), 0);
  const worst = [...nodes].sort((a, b) => (b.max_cvss ?? 0) - (a.max_cvss ?? 0))[0];

  const activeNodeId = selected ?? crownJewels[0]?.node_id ?? nodes[0]?.node_id;
  const node: MapNode = nodes.find((n) => n.node_id === activeNodeId) ?? { node_id: activeNodeId ?? "unknown" };
  const neighbours = edges
    .filter((edge) => edge.source === activeNodeId || edge.target === activeNodeId)
    .map((edge) => (edge.source === activeNodeId ? edge.target : edge.source));
  const sortedNodes = [...nodes].sort(
    (a, b) =>
      Number(!!b.is_critical_asset) - Number(!!a.is_critical_asset) ||
      Number(!!b.is_entry_point) - Number(!!a.is_entry_point) ||
      (b.max_cvss ?? 0) - (a.max_cvss ?? 0),
  );
  const topologyOptions = Object.keys(topologies.data?.topologies ?? { [topologyKey]: true }).map((key) => ({
    value: key,
    label: topologyLabel(key),
  }));

  return (
    <Shell>
      <div className="space-y-6">
        <PageHeader
          source="simulated"
          title="Digital twin"
          description="The modeled network the world model attacks. It is a fixed topology file tagged with real CVE data, not your live machines."
          actions={<div className="w-64"><Picker label="Network" value={topologyKey} onChange={setTopologyKey} options={topologyOptions} /></div>}
        />

        {topology.error && (
          <div role="alert" className="rounded-lg border border-destructive/30 bg-destructive/5 p-4 text-sm text-destructive">
            Could not load the topology: {topology.error.message}
          </div>
        )}

        {nodes.length > 0 && (
          <Headline>
            An attacker starts from one of <b>{entryPoints.length}</b> entry points and tries to reach{" "}
            <b>{crownJewels.map((n) => n.node_id).join(", ") || "a crown jewel"}</b>.
            {worst ? (
              <>
                {" "}
                The highest-severity weakness is on <b>{worst.node_id}</b> (CVSS {(worst.max_cvss ?? 0).toFixed(1)}).
              </>
            ) : null}
          </Headline>
        )}

        <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
          <Metric label="Assets" value={String(nodes.length)} sub={`${edges.length} connections`} />
          <Metric label="Entry points" value={String(entryPoints.length)} sub="where attacks can start" tone="warning" />
          <Metric label="Crown jewels" value={String(crownJewels.length)} sub="the attacker's goal" tone="primary" />
          <Metric label="Tagged CVEs" value={String(totalCves)} sub="candidate patches" tone="destructive" />
        </div>

        <div className="grid gap-6 xl:grid-cols-3">
          <Panel title="Network map" className="xl:col-span-2">
            {topology.isLoading ? (
              <p className="p-5 text-sm text-muted-foreground">Loading the digital twin…</p>
            ) : (
              <MiniMap
                nodes={nodes}
                edges={edges}
                compromised={crownJewels.map((n) => n.node_id)}
                active={activeNodeId}
                onSelect={setSelected}
                height={480}
              />
            )}
            <p className="border-t border-hairline px-5 py-2 text-[11px] text-muted-foreground">
              Highlighted nodes are crown jewels. Click a node to inspect it.
            </p>
          </Panel>
          <Panel title="Asset detail">
            <div className="space-y-4 p-5">
              <div>
                <p className="eyebrow">
                  {node.node_type ?? "asset"} · {classification(node)}
                </p>
                <h3 className="mt-1 font-display text-[21px] font-semibold">{node.node_id}</h3>
                <p className="mt-1 font-mono text-[12px] text-muted-foreground">
                  {node.software} {node.version}
                </p>
              </div>
              <dl className="space-y-2.5 text-[13px]">
                <div className="flex justify-between border-b border-hairline pb-2">
                  <dt className="text-muted-foreground">Tagged CVEs</dt>
                  <dd>{node.num_vulns ?? 0}</dd>
                </div>
                <div className="flex justify-between border-b border-hairline pb-2">
                  <dt className="text-muted-foreground">Highest CVSS</dt>
                  <dd className="tabular">{(node.max_cvss ?? 0).toFixed(1)}</dd>
                </div>
                <div className="flex justify-between">
                  <dt className="text-muted-foreground">Connected to</dt>
                  <dd className="tabular">{neighbours.length} assets</dd>
                </div>
              </dl>
              <div className="flex flex-wrap gap-2">
                {neighbours.map((n) => (
                  <button
                    key={n}
                    onClick={() => setSelected(n)}
                    className="rounded-full bg-pearl px-3 py-1.5 text-[12px] text-secondary-foreground hover:text-primary"
                  >
                    {n}
                  </button>
                ))}
              </div>
            </div>
          </Panel>
        </div>

        <Panel title="Inventory">
          <div className="overflow-x-auto">
            <table className="w-full min-w-[720px] text-[13px]">
              <thead className="bg-pearl text-left text-[12px] text-muted-foreground">
                <tr>
                  <th className="px-5 py-2.5 font-normal">Asset</th>
                  <th className="px-5 py-2.5 font-normal">Type</th>
                  <th className="px-5 py-2.5 font-normal">Software</th>
                  <th className="px-5 py-2.5 font-normal">Role</th>
                  <th className="px-5 py-2.5 text-right font-normal">CVEs</th>
                  <th className="px-5 py-2.5 text-right font-normal">Highest CVSS</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-hairline">
                {sortedNodes.map((n) => (
                  <tr
                    key={n.node_id}
                    onClick={() => setSelected(n.node_id)}
                    className={`cursor-pointer transition-colors hover:bg-pearl ${activeNodeId === n.node_id ? "bg-pearl" : ""}`}
                  >
                    <td className="px-5 py-3">{n.node_id}</td>
                    <td className="px-5 py-3">{n.node_type}</td>
                    <td className="px-5 py-3 font-mono text-[12px] text-muted-foreground">
                      {n.software} {n.version}
                    </td>
                    <td className="px-5 py-3">{classification(n)}</td>
                    <td className="px-5 py-3 text-right tabular">{n.num_vulns ?? 0}</td>
                    <td className="px-5 py-3 text-right tabular">{(n.max_cvss ?? 0).toFixed(1)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Panel>
      </div>
    </Shell>
  );
}
