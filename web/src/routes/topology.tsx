import { createFileRoute } from "@tanstack/react-router";
import { useEffect, useState } from "react";
import { Facts, Headline, PageHeader, Panel, Picker, Shell, topologyLabel } from "@/components/soc/Shell";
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
          sourceDetail={`Simulated: the ${topologyLabel(topologyKey).toLowerCase()} model`}
          description="The modeled network the simulated attacker works through: a fixed topology tagged with real CVE data. It is not a map of your live laptops."
          actions={<div className="w-64"><Picker label="Network" value={topologyKey} onChange={setTopologyKey} options={topologyOptions} /></div>}
        />

        {topology.error && (
          <div role="alert" className="border-l-[3px] border-attack pl-4 text-attack">
            Could not load the topology: {topology.error.message}
          </div>
        )}

        {nodes.length > 0 && (
          <Headline>
            An attacker starts from one of {entryPoints.length} entry points and tries to reach{" "}
            {crownJewels.map((n) => n.node_id).join(" or ") || "a crown jewel"}.
            {worst ? ` The most severe weakness is on ${worst.node_id} (CVSS ${(worst.max_cvss ?? 0).toFixed(1)}).` : null}
          </Headline>
        )}

        <Facts
          items={[
            { label: "Assets", value: String(nodes.length), note: `${edges.length} connections` },
            { label: "Entry points", value: String(entryPoints.length), note: "where attacks start" },
            { label: "Crown jewels", value: String(crownJewels.length), note: "what the attacker wants" },
            { label: "Tagged CVEs", value: String(totalCves), note: "each one a candidate patch" },
          ]}
        />

        <div className="grid gap-6 xl:grid-cols-3">
          <Panel title="Network map" className="xl:col-span-2">
            {topology.isLoading ? (
              <p className="p-5 text-sm text-muted-foreground">Loading the digital twin…</p>
            ) : (
              <MiniMap
                nodes={nodes}
                edges={edges}
                compromised={[]}
                active={activeNodeId}
                onSelect={setSelected}
                height={480}
              />
            )}

          </Panel>
          <Panel title="Asset detail">
            <div className="space-y-4 p-5">
              <div>
                <h3 className="text-[20px] font-semibold">{node.node_id}</h3>
                <p className="mt-0.5 text-[13px] text-muted-foreground">
                  {classification(node)}, {node.node_type ?? "asset"}
                </p>
                <p className="mt-1 text-[13px] text-muted-foreground">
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
                    className="rounded-md border border-border px-2.5 py-1 text-[13px] text-secondary-foreground hover:bg-pearl hover:text-foreground"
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
            <table className="w-full min-w-[720px] text-[14px]">
              <thead className="border-b border-hairline text-left">
                <tr>
                  <th className="px-5 py-2.5">Asset</th>
                  <th className="px-5 py-2.5">Type</th>
                  <th className="px-5 py-2.5">Software</th>
                  <th className="px-5 py-2.5">Role</th>
                  <th className="px-5 py-2.5 text-right">CVEs</th>
                  <th className="px-5 py-2.5 text-right">Highest CVSS</th>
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
                    <td className="px-5 py-3 text-muted-foreground">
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
