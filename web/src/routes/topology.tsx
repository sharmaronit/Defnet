import { createFileRoute } from "@tanstack/react-router";
import { useEffect, useMemo, useState } from "react";
import { ArrowDown, ArrowUp, Search } from "lucide-react";
import { PageHeader, Picker, Shell, topologyLabel } from "@/components/soc/Shell";
import { ChartCard, HBars } from "@/components/soc/Charts";
import { NetworkFlow, SEVERITY, severityOf, type FlowNode } from "@/components/soc/NetworkFlow";
import { useLatestSavedRun, usePatchResults, useTopologies, useTopology } from "@/hooks/use-api";
import { percent, pp } from "@/lib/format";

export const Route = createFileRoute("/topology")({
  head: () => ({
    meta: [
      { title: "Digital twin — DefendNet" },
      {
        name: "description",
        content:
          "The modeled network the simulated attacker works through: assets, connections, CVEs and attack traffic.",
      },
    ],
  }),
  component: Topology,
});

type TwinNode = FlowNode & { software?: string; version?: string; num_vulns?: number };

const TYPE_GROUPS: Array<{ key: string; label: string; test: (t: string) => boolean }> = [
  { key: "all", label: "All", test: () => true },
  { key: "server", label: "Servers", test: (t) => /server|host/i.test(t) },
  { key: "database", label: "Databases", test: (t) => /data|db/i.test(t) },
  {
    key: "workstation",
    label: "Workstations",
    test: (t) => /workstation|laptop|pc|endpoint/i.test(t),
  },
  { key: "network", label: "Network gear", test: (t) => /firewall|router|gateway|switch/i.test(t) },
  { key: "cloud", label: "Cloud", test: (t) => /cloud/i.test(t) },
];

function role(n: TwinNode) {
  if (n.is_critical_asset) return "Crown jewel";
  if (n.is_entry_point) return "Entry point";
  return "Internal";
}

type SortKey = "node_id" | "node_type" | "num_vulns" | "max_cvss" | "share";

function CvssBadge({ cvss }: { cvss: number | undefined }) {
  const sev = severityOf(cvss);
  return (
    <span
      className="inline-flex min-w-[36px] justify-center rounded px-1.5 py-0.5 text-[12px] font-semibold tabular"
      style={{ backgroundColor: sev.fill, color: sev.ink }}
      title={sev.label}
    >
      {(cvss ?? 0) > 0 ? (cvss ?? 0).toFixed(1) : "–"}
    </span>
  );
}

function Topology() {
  const [topologyKey, setTopologyKey] = useState("enterprise_20n");
  const [query, setQuery] = useState("");
  const [typeKey, setTypeKey] = useState("all");
  const [selected, setSelected] = useState<string | null>(null);
  const [sort, setSort] = useState<{ key: SortKey; desc: boolean }>({
    key: "max_cvss",
    desc: true,
  });
  const topologies = useTopologies();
  const twin = useTopology(topologyKey);
  const latest = useLatestSavedRun(topologyKey);
  const patches = usePatchResults(topologyKey);
  useEffect(() => {
    setSelected(null);
    setQuery("");
    setTypeKey("all");
  }, [topologyKey]);

  const nodes: TwinNode[] = twin.data?.nodes ?? [];
  const edges: { source: string; target: string }[] = twin.data?.edges ?? [];
  const share = latest.detail?.result?.node_frequency ?? {};
  const group = TYPE_GROUPS.find((g) => g.key === typeKey)!;
  const matches = useMemo(() => {
    const q = query.trim().toLowerCase();
    return new Set(
      nodes
        .filter(
          (n) =>
            group.test(n.node_type ?? "") &&
            (!q || `${n.node_id} ${n.software ?? ""}`.toLowerCase().includes(q)),
        )
        .map((n) => n.node_id),
    );
  }, [nodes, query, group]);
  const filtering = typeKey !== "all" || query.trim() !== "";
  useEffect(() => {
    // jump to the first search hit
    if (query.trim() && matches.size > 0 && (!selected || !matches.has(selected)))
      setSelected([...matches][0]!);
  }, [query, matches, selected]);

  const crown = nodes.find((n) => n.is_critical_asset);
  const activeId = selected ?? crown?.node_id ?? nodes[0]?.node_id ?? null;
  const node = nodes.find((n) => n.node_id === activeId);
  const incoming = edges.filter((e) => e.target === activeId).map((e) => e.source);
  const outgoing = edges.filter((e) => e.source === activeId).map((e) => e.target);
  const nodeCves = (patches.data?.results ?? []).filter((r) => r.node_id === activeId);

  const byType = TYPE_GROUPS.slice(1)
    .map((g) => ({ g, n: nodes.filter((x) => g.test(x.node_type ?? "")).length }))
    .filter((x) => x.n > 0);
  const bySeverity = SEVERITY.map((sv) => ({
    sv,
    n: nodes.filter((x) => severityOf(x.max_cvss).key === sv.key).length,
  }));
  const rows = nodes
    .filter((n) => !filtering || matches.has(n.node_id))
    .sort((a, b) => {
      const va = sort.key === "share" ? (share[a.node_id] ?? 0) : ((a as any)[sort.key] ?? "");
      const vb = sort.key === "share" ? (share[b.node_id] ?? 0) : ((b as any)[sort.key] ?? "");
      const c =
        typeof va === "number" && typeof vb === "number"
          ? va - vb
          : String(va).localeCompare(String(vb));
      return sort.desc ? -c : c;
    });
  const topologyOptions = Object.keys(topologies.data?.topologies ?? { [topologyKey]: true }).map(
    (key) => ({
      value: key,
      label: topologyLabel(key),
    }),
  );
  const header = (key: SortKey, label: string, right = false) => (
    <th
      className={`px-5 py-2.5 ${right ? "text-right" : ""}`}
      aria-sort={sort.key === key ? (sort.desc ? "descending" : "ascending") : "none"}
    >
      <button
        onClick={() =>
          setSort((s) => ({
            key,
            desc: s.key === key ? !s.desc : key !== "node_id" && key !== "node_type",
          }))
        }
        className="inline-flex items-center gap-1 hover:text-foreground"
      >
        {label}
        {sort.key === key &&
          (sort.desc ? <ArrowDown className="h-3 w-3" /> : <ArrowUp className="h-3 w-3" />)}
      </button>
    </th>
  );

  return (
    <Shell>
      <div className="space-y-6">
        <PageHeader
          source="simulated"
          sourceDetail={`Simulated: the ${topologyLabel(topologyKey).toLowerCase()} model`}
          title="Digital twin"
          description="The modeled network the simulated attacker works through. It is a fixed topology tagged with real CVE data, not a map of your live laptops."
          actions={
            <div className="w-60">
              <Picker
                label="Network"
                value={topologyKey}
                onChange={setTopologyKey}
                options={topologyOptions}
              />
            </div>
          }
        />

        {twin.error && (
          <p className="text-attack">Could not load the network: {twin.error.message}</p>
        )}

        {/* --------------------------------------------------- toolbar */}
        <div className="flex flex-wrap items-center gap-3">
          <label className="relative w-full max-w-xs">
            <span className="sr-only">Find an asset</span>
            <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-muted-foreground" />
            <input
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Find an asset or software"
              className="w-full rounded-md border border-input bg-card py-2 pl-9 pr-3 text-[14px]"
            />
          </label>
          <div
            className="flex flex-wrap overflow-hidden rounded-md border border-border bg-card text-[13px]"
            role="group"
            aria-label="Filter by type"
          >
            {TYPE_GROUPS.map((g, i) => (
              <button
                key={g.key}
                aria-pressed={typeKey === g.key}
                onClick={() => setTypeKey(g.key)}
                className={`px-3 py-2 ${i > 0 ? "border-l border-border" : ""} ${typeKey === g.key ? "bg-foreground text-background" : "hover:bg-pearl"}`}
              >
                {g.label}
              </button>
            ))}
          </div>
          {filtering && (
            <span className="text-[13px] text-muted-foreground">
              {matches.size} of {nodes.length} assets match
            </span>
          )}
        </div>

        {/* -------------------------------------------- graph + inspector */}
        <div className="grid items-start gap-4 2xl:grid-cols-[minmax(0,1fr)_320px]">
          <ChartCard
            title="Network graph"
            subtitle={
              latest.run
                ? `Link width shows attack traffic in the latest run (${latest.run.completed_episodes.toLocaleString()} simulated attacks). Click a node to inspect it.`
                : "Click a node to inspect it. Run a simulation to see attack traffic."
            }
          >
            {twin.isLoading ? (
              <p className="text-[13px] text-muted-foreground">Loading the network…</p>
            ) : (
              <NetworkFlow
                nodes={nodes}
                edges={edges}
                edgeTraffic={latest.detail?.result?.edge_frequency}
                severity
                highlight={filtering ? matches : null}
                selected={activeId}
                onSelect={setSelected}
              />
            )}
          </ChartCard>

          <aside className="panel p-5 2xl:sticky 2xl:top-20" aria-label="Asset inspector">
            {!node ? (
              <p className="text-[13px] text-muted-foreground">Select an asset in the graph.</p>
            ) : (
              <div className="grid gap-x-8 gap-y-2 md:grid-cols-3 2xl:block">
                <div>
                  <div className="flex items-start justify-between gap-3">
                    <div className="min-w-0">
                      <h2 className="truncate text-[18px] font-semibold">{node.node_id}</h2>
                      <p className="text-[13px] text-muted-foreground">
                        {role(node)}, {node.node_type}
                      </p>
                    </div>
                    <CvssBadge cvss={node.max_cvss} />
                  </div>
                  <dl className="mt-5 space-y-3 text-[14px]">
                    <div className="flex justify-between gap-3">
                      <dt className="text-muted-foreground">Software</dt>
                      <dd className="text-right">
                        {node.software} {node.version}
                      </dd>
                    </div>
                    <div className="flex justify-between gap-3">
                      <dt className="text-muted-foreground">Attacks passing through</dt>
                      <dd className="tabular">
                        {latest.run ? percent(share[node.node_id] ?? 0) : "run a simulation"}
                      </dd>
                    </div>
                  </dl>
                </div>

                <div>
                  <h3 className="mt-6 text-[13px] font-semibold md:mt-0 2xl:mt-6">
                    CVEs on this asset
                  </h3>
                  <ul className="mt-2 divide-y divide-hairline text-[13px]">
                    {nodeCves.length === 0 && (
                      <li className="py-2 text-muted-foreground">
                        {patches.isLoading ? "Loading…" : "None tagged."}
                      </li>
                    )}
                    {nodeCves.map((c) => (
                      <li key={c.cve_id} className="flex items-center justify-between gap-3 py-2">
                        <span className="whitespace-nowrap font-mono text-[12.5px]">
                          {c.cve_id}
                        </span>
                        <span className="flex items-center gap-2 whitespace-nowrap text-muted-foreground">
                          patch removes {pp(c)}
                          <CvssBadge cvss={c.cvss_score} />
                        </span>
                      </li>
                    ))}
                  </ul>
                </div>

                <div>
                  {[
                    ["Reached from", incoming],
                    ["Leads to", outgoing],
                  ].map(([label, list]) => (
                    <div key={label as string} className="mt-5 first:mt-0 2xl:first:mt-5">
                      <h3 className="text-[13px] font-semibold">
                        {label as string}{" "}
                        <span className="font-normal text-muted-foreground">
                          ({(list as string[]).length})
                        </span>
                      </h3>
                      <div className="mt-2 flex flex-wrap gap-1.5">
                        {(list as string[]).length === 0 && (
                          <span className="text-[13px] text-muted-foreground">Nothing</span>
                        )}
                        {(list as string[]).map((id) => (
                          <button
                            key={id}
                            onClick={() => setSelected(id)}
                            className="rounded-md border border-border px-2 py-1 text-[12.5px] hover:bg-pearl"
                          >
                            {id}
                          </button>
                        ))}
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </aside>
        </div>

        {/* ------------------------------------------------------ charts */}
        <div className="grid gap-4 xl:grid-cols-2">
          <ChartCard
            title="Assets by type"
            subtitle={`${nodes.length} assets, ${edges.length} connections`}
            table={[["Type", "Assets"], ...byType.map((x) => [x.g.label, String(x.n)])]}
          >
            <HBars
              color="var(--chart-1)"
              bars={byType.map((x) => ({ label: x.g.label, value: x.n, display: String(x.n) }))}
            />
          </ChartCard>
          <ChartCard
            title="Assets by highest CVSS"
            subtitle="How severe the worst weakness on each asset is"
            table={[["Severity", "Assets"], ...bySeverity.map((x) => [x.sv.label, String(x.n)])]}
          >
            <HBars
              max={Math.max(1, ...bySeverity.map((x) => x.n))}
              bars={bySeverity.map((x) => ({
                label: x.sv.label,
                value: x.n,
                display: String(x.n),
                color: x.sv.fill,
              }))}
            />
          </ChartCard>
        </div>

        {/* --------------------------------------------------- inventory */}
        <section className="panel overflow-hidden">
          <header className="flex items-center justify-between border-b border-border px-5 py-3">
            <h2 className="text-[15px] font-semibold">Inventory</h2>
            <span className="text-[13px] text-muted-foreground">{rows.length} assets</span>
          </header>
          <div className="overflow-x-auto">
            <table className="w-full min-w-[760px] text-[14px]">
              <thead className="border-b border-hairline text-left">
                <tr>
                  {header("node_id", "Asset")}
                  {header("node_type", "Type")}
                  <th className="px-5 py-2.5">Software</th>
                  <th className="px-5 py-2.5">Role</th>
                  {header("num_vulns", "CVEs", true)}
                  {header("max_cvss", "Highest CVSS", true)}
                  {header("share", "Attack traffic", true)}
                </tr>
              </thead>
              <tbody className="divide-y divide-hairline">
                {rows.map((n) => (
                  <tr
                    key={n.node_id}
                    onClick={() => setSelected(n.node_id)}
                    className={`cursor-pointer ${activeId === n.node_id ? "bg-muted" : ""}`}
                  >
                    <td className="px-5 py-2.5 font-medium">{n.node_id}</td>
                    <td className="px-5 py-2.5">{n.node_type}</td>
                    <td className="px-5 py-2.5 text-muted-foreground">
                      {n.software} {n.version}
                    </td>
                    <td className="px-5 py-2.5">{role(n)}</td>
                    <td className="px-5 py-2.5 text-right tabular">{n.num_vulns ?? 0}</td>
                    <td className="px-5 py-2.5 text-right">
                      <CvssBadge cvss={n.max_cvss} />
                    </td>
                    <td className="px-5 py-2.5 text-right tabular">
                      {latest.run ? percent(share[n.node_id] ?? 0) : "–"}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      </div>
    </Shell>
  );
}
