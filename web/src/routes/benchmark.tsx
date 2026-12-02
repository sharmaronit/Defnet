import { createFileRoute } from "@tanstack/react-router";
import { useState } from "react";
import { EmptyState, Headline, PageHeader, Panel, Shell, topologyLabel } from "@/components/soc/Shell";
import { useBenchmark } from "@/hooks/use-api";
import type { BenchmarkSummaryRow } from "@/lib/api";

export const Route = createFileRoute("/benchmark")({
  head: () => ({
    meta: [
      { title: "Benchmark — DefendNet" },
      {
        name: "description",
        content: "Held-out comparison of patch rankings: CVSS, CVSS with critical assets first, and the simulation (rule-based and GNN).",
      },
    ],
  }),
  component: Benchmark,
});

const METHOD_LABELS: Record<BenchmarkSummaryRow["method"], string> = {
  cvss: "CVSS order",
  cvss_critical_first: "CVSS, crown jewels first",
  rule_based: "Simulation (rule-based)",
  gnn: "Simulation (learned GNN)",
  random: "Random order",
};
const METHOD_ORDER: BenchmarkSummaryRow["method"][] = ["cvss", "cvss_critical_first", "rule_based", "gnn", "random"];

const SCENARIOS: Record<BenchmarkSummaryRow["scenario"], { title: string; text: string }> = {
  critical_unpatchable: {
    title: "Crown jewel cannot be patched",
    text: "A legacy server with no vendor fix. The patches have to break the attack paths leading to it.",
  },
  all_patchable: {
    title: "Every CVE can be patched",
    text: "Patching the crown jewel's own CVE is the obvious first move, so a careful admin does as well as the simulation.",
  },
};

function Benchmark() {
  const benchmark = useBenchmark();
  const [scenario, setScenario] = useState<BenchmarkSummaryRow["scenario"]>("critical_unpatchable");
  const rows = benchmark.data?.summary ?? [];
  const meta = benchmark.data?.meta;
  const topologies = [...new Set(rows.map((r) => r.topology))];
  const ks = [...new Set(rows.map((r) => r.k))].sort((a, b) => a - b);
  const methods = METHOD_ORDER.filter((m) => rows.some((r) => r.method === m));
  const cell = (s: string, t: string, m: string, k: number) =>
    rows.find((r) => r.scenario === s && r.topology === t && r.method === m && r.k === k);

  const headlineK = ks.includes(3) ? 3 : ks[0];
  const wins = topologies
    .map((t) => ({
      topology: t,
      sim: cell("critical_unpatchable", t, "rule_based", headlineK ?? 3),
      cvss: cell("critical_unpatchable", t, "cvss", headlineK ?? 3),
    }))
    .filter((w) => w.sim && w.cvss && w.sim.reduction_pp_mean > w.cvss.reduction_pp_mean + 0.5);

  return (
    <Shell>
      <div className="space-y-6">
        <PageHeader
          source="simulated"
          title="Benchmark: simulation vs CVSS"
          description="Each method picks its top-k patches, the patches are applied, and attack success is measured on held-out simulated attacks that no ranking saw."
        />

        {benchmark.isLoading ? (
          <p className="text-sm text-muted-foreground">Loading the benchmark…</p>
        ) : benchmark.error ? (
          <Panel title="Benchmark not available">
            <EmptyState title={benchmark.error.message}>
              Generate it with <code>python -m src.analysis.benchmark_patch_ranking</code>; it writes{" "}
              <code>reports/benchmark_patch_ranking.json</code>.
            </EmptyState>
          </Panel>
        ) : (
          <>
            {wins.length > 0 && (
              <Headline tone="success">
                When the crown jewel cannot be patched, {headlineK} simulation-ranked patches cut attack success by{" "}
                {wins
                  .map(
                    (w) =>
                      `${w.sim!.reduction_pp_mean.toFixed(1)} pts on the ${topologyLabel(w.topology).toLowerCase()} network (CVSS order: ${w.cvss!.reduction_pp_mean.toFixed(1)})`,
                  )
                  .join(" and ")}
                .
              </Headline>
            )}

            <div className="flex flex-wrap gap-2 border-b border-hairline">
              {(Object.keys(SCENARIOS) as BenchmarkSummaryRow["scenario"][]).map((key) => (
                <button
                  key={key}
                  onClick={() => setScenario(key)}
                  className={`border-b-2 px-4 py-2 text-sm font-semibold transition-colors ${scenario === key ? "border-primary text-foreground" : "border-transparent text-muted-foreground hover:text-foreground"}`}
                >
                  {SCENARIOS[key].title}
                </button>
              ))}
            </div>
            <p className="text-sm text-muted-foreground">{SCENARIOS[scenario].text}</p>

            {topologies.map((t) => {
              const base = cell(scenario, t, methods[0] ?? "cvss", ks[0] ?? 1)?.baseline_success_mean ?? 0;
              return (
                <Panel
                  key={t}
                  title={`${topologyLabel(t)} · attack success before patching ${(base * 100).toFixed(1)}%`}
                >
                  <div className="overflow-x-auto">
                    <table className="w-full min-w-[720px] text-[13px]">
                      <thead className="bg-pearl text-left text-[12px] text-muted-foreground">
                        <tr>
                          <th className="px-4 py-2.5 font-normal">Patches applied</th>
                          {methods.map((m) => (
                            <th key={m} className="px-4 py-2.5 text-right font-normal">
                              {METHOD_LABELS[m]}
                            </th>
                          ))}
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-hairline">
                        {ks.map((k) => {
                          const values = methods.map((m) => cell(scenario, t, m, k)?.reduction_pp_mean ?? 0);
                          const best = Math.max(...values);
                          return (
                            <tr key={k}>
                              <td className="px-4 py-3">Top {k}</td>
                              {methods.map((m, i) => {
                                const c = cell(scenario, t, m, k);
                                const isBest = c && values[i] === best && best > 0;
                                return (
                                  <td key={m} className={`px-4 py-3 text-right tabular ${isBest ? "font-semibold text-success" : ""}`}>
                                    {c ? (
                                      <>
                                        −{c.reduction_pp_mean.toFixed(1)} pts
                                        <span className="ml-1 text-[11px] font-normal text-muted-foreground">
                                          ±{c.reduction_pp_std.toFixed(1)}
                                        </span>
                                      </>
                                    ) : (
                                      "—"
                                    )}
                                  </td>
                                );
                              })}
                            </tr>
                          );
                        })}
                      </tbody>
                    </table>
                  </div>
                </Panel>
              );
            })}

            <Panel title="How to read this">
              <ul className="space-y-2 p-5 text-[13px] text-muted-foreground">
                <li>
                  Numbers are the drop in simulated attack success, in percentage points, after applying each method's top-k
                  patches. Higher is better. ± is the spread across {meta?.seeds?.length ?? "several"} seeds.
                </li>
                <li>
                  {meta?.n_eval_episodes?.toLocaleString() ?? "Thousands of"} held-out attacks per measurement, with a random
                  attacker, {meta?.max_attempts ?? 2} attempts per target and a {((meta?.detection_prob ?? 0.2) * 100).toFixed(0)}%
                  chance of being detected on a failed exploit.
                </li>
                <li>
                  <b className="text-foreground">Limitation:</b> the ground truth is DefendNet's own rule-based simulator, so the
                  rule-based ranking is scored on its own model. The GNN column shows how well the learned world model's decisions
                  match it. This is not yet validated against real incidents or penetration-test findings.
                </li>
                {meta?.generated_at && <li>Generated {new Date(meta.generated_at).toLocaleString()}.</li>}
              </ul>
            </Panel>
          </>
        )}
      </div>
    </Shell>
  );
}
