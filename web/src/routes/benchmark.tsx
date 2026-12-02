import { createFileRoute } from "@tanstack/react-router";
import { useState } from "react";
import { EmptyState, PageHeader, Shell, topologyLabel } from "@/components/soc/Shell";
import { ChartCard } from "@/components/soc/Charts";
import { useBenchmark } from "@/hooks/use-api";
import type { BenchmarkSummaryRow } from "@/lib/api";

export const Route = createFileRoute("/benchmark")({
  head: () => ({
    meta: [
      { title: "Benchmark — DefendNet" },
      {
        name: "description",
        content: "Held-out comparison of patch rankings: CVSS, CVSS with crown jewels first, and the simulation (rule-based and GNN).",
      },
    ],
  }),
  component: Benchmark,
});

type Method = BenchmarkSummaryRow["method"];
type Scenario = BenchmarkSummaryRow["scenario"];

/** One colour per method, the same on every chart. */
const METHODS: Array<{ key: Method; label: string; color: string }> = [
  { key: "rule_based", label: "Simulation, rule-based", color: "var(--chart-1)" },
  { key: "gnn", label: "Simulation, learned GNN", color: "var(--chart-3)" },
  { key: "cvss_critical_first", label: "CVSS, crown jewels first", color: "var(--chart-4)" },
  { key: "cvss", label: "CVSS order", color: "var(--chart-neutral)" },
  { key: "random", label: "Random order", color: "var(--chip)" },
];

const SCENARIOS: Record<Scenario, { title: string; text: string }> = {
  critical_unpatchable: {
    title: "Crown jewel can't be patched",
    text: "A legacy server with no vendor fix. The patches have to cut the routes leading to it, which is where the simulation helps most.",
  },
  all_patchable: {
    title: "Every CVE can be patched",
    text: "Patching the crown jewel's own CVE is the obvious first move, so a careful admin who patches crown jewels first does as well as the simulation.",
  },
};

function Segmented<T extends string | number>({
  label,
  value,
  options,
  onChange,
}: {
  label: string;
  value: T;
  options: Array<{ value: T; label: string }>;
  onChange: (v: T) => void;
}) {
  return (
    <div className="flex items-center gap-2 text-[13px]">
      <span className="text-muted-foreground">{label}</span>
      <div className="flex overflow-hidden rounded-md border border-border bg-card" role="group" aria-label={label}>
        {options.map((o, i) => (
          <button
            key={String(o.value)}
            aria-pressed={value === o.value}
            onClick={() => onChange(o.value)}
            className={`px-3 py-1.5 ${i > 0 ? "border-l border-border" : ""} ${value === o.value ? "bg-foreground text-background" : "hover:bg-pearl"}`}
          >
            {o.label}
          </button>
        ))}
      </div>
    </div>
  );
}

function Benchmark() {
  const benchmark = useBenchmark();
  const [scenario, setScenario] = useState<Scenario>("critical_unpatchable");
  const [k, setK] = useState(3);
  const rows = benchmark.data?.summary ?? [];
  const meta = benchmark.data?.meta;
  const networks = [...new Set(rows.map((r) => r.topology))];
  const ks = [...new Set(rows.map((r) => r.k))].sort((a, b) => a - b);
  const methods = METHODS.filter((m) => rows.some((r) => r.method === m.key));
  const cell = (s: Scenario, t: string, m: Method, kk: number) =>
    rows.find((r) => r.scenario === s && r.topology === t && r.method === m && r.k === kk);

  // hero: the network where the simulation beats CVSS by the widest margin (top 3, crown jewel unpatchable)
  const heroK = ks.includes(3) ? 3 : (ks[0] ?? 1);
  const hero = networks
    .map((t) => ({ t, sim: cell("critical_unpatchable", t, "rule_based", heroK), cvss: cell("critical_unpatchable", t, "cvss", heroK) }))
    .filter((h) => h.sim && h.cvss)
    .sort((a, b) => b.sim!.reduction_pp_mean - b.cvss!.reduction_pp_mean - (a.sim!.reduction_pp_mean - a.cvss!.reduction_pp_mean))[0];
  const ratio = hero && hero.cvss!.reduction_pp_mean > 0.05 ? hero.sim!.reduction_pp_mean / hero.cvss!.reduction_pp_mean : null;
  const max = Math.max(1, ...rows.filter((r) => r.scenario === scenario && r.k === k).map((r) => r.reduction_pp_mean + r.reduction_pp_std));
  const fmt = (v: number) => (v >= 0.05 ? `−${v.toFixed(1)}` : "0.0");

  return (
    <Shell>
      <div className="space-y-6">
        <PageHeader
          source="simulated"
          sourceDetail="Simulated, on attacks the rankings never saw"
          title="Benchmark: simulation against CVSS"
          description="Each method picks its top patches, the patches are applied, and attack success is measured again on fresh simulated attacks."
        />

        {benchmark.isLoading ? (
          <p className="text-muted-foreground">Loading the benchmark…</p>
        ) : benchmark.error ? (
          <section className="panel">
            <EmptyState title={benchmark.error.message}>
              Generate it with python -m src.analysis.benchmark_patch_ranking. It writes reports/benchmark_patch_ranking.json.
            </EmptyState>
          </section>
        ) : (
          <>
            {hero && (
              <section className="panel grid items-center gap-6 p-6 md:grid-cols-[auto_1fr]">
                <div>
                  <p className="text-[56px] font-semibold leading-none">{ratio ? `${ratio.toFixed(1)}×` : fmt(hero.sim!.reduction_pp_mean)}</p>
                  <p className="mt-2 text-[13px] text-muted-foreground">{ratio ? "the attack reduction of CVSS order" : "points removed"}</p>
                </div>
                <p className="max-w-[64ch] text-[17px] leading-relaxed">
                  On the {topologyLabel(hero.t).toLowerCase()} network, with the crown jewel left unpatched, the simulation's top {heroK} patches cut
                  attack success by {hero.sim!.reduction_pp_mean.toFixed(1)} points. The top {heroK} by CVSS cut it by{" "}
                  {hero.cvss!.reduction_pp_mean.toFixed(1)}.
                </p>
              </section>
            )}

            <div className="flex flex-wrap items-center gap-x-6 gap-y-3">
              <Segmented<Scenario>
                label="Scenario"
                value={scenario}
                onChange={setScenario}
                options={(Object.keys(SCENARIOS) as Scenario[]).map((s) => ({ value: s, label: SCENARIOS[s].title }))}
              />
              <Segmented<number> label="Patches applied" value={k} onChange={setK} options={ks.map((x) => ({ value: x, label: `Top ${x}` }))} />
            </div>
            <p className="max-w-[80ch] text-secondary-foreground">{SCENARIOS[scenario].text}</p>

            <p className="flex flex-wrap gap-x-5 gap-y-1.5 text-[12px] text-muted-foreground">
              {methods.map((m) => (
                <span key={m.key} className="flex items-center gap-1.5">
                  <i className="h-2.5 w-2.5 rounded-sm" style={{ backgroundColor: m.color }} aria-hidden="true" />
                  {m.label}
                </span>
              ))}
              <span className="flex items-center gap-1.5">
                <i className="h-px w-4 bg-foreground" aria-hidden="true" />
                spread across seeds
              </span>
            </p>

            <div className="grid gap-4 xl:grid-cols-3">
              {networks.map((t) => {
                const base = cell(scenario, t, "cvss", k)?.baseline_success_mean ?? 0;
                return (
                  <ChartCard
                    key={t}
                    title={topologyLabel(t)}
                    subtitle={`Attack success before patching: ${(base * 100).toFixed(1)}%`}
                    table={[
                      ["Method", ...ks.map((x) => `Top ${x}`)],
                      ...methods.map((m) => [
                        m.label,
                        ...ks.map((x) => {
                          const c = cell(scenario, t, m.key, x);
                          return c ? `${fmt(c.reduction_pp_mean)} pts ±${c.reduction_pp_std.toFixed(1)}` : "–";
                        }),
                      ]),
                    ]}
                  >
                    <ul className="space-y-3">
                      {methods.map((m) => {
                        const c = cell(scenario, t, m.key, k);
                        if (!c) return null;
                        const w = (c.reduction_pp_mean / max) * 100;
                        const err = (c.reduction_pp_std / max) * 100;
                        return (
                          <li
                            key={m.key}
                            className="text-[13px]"
                            title={`${m.label}: ${fmt(c.reduction_pp_mean)} pts, spread ±${c.reduction_pp_std.toFixed(1)} across ${c.n_seeds} seeds`}
                          >
                            <div className="flex justify-between gap-3">
                              <span>{m.label}</span>
                              <span className="tabular text-muted-foreground">
                                <span className="font-medium text-foreground">{fmt(c.reduction_pp_mean)} pts</span> ±{c.reduction_pp_std.toFixed(1)}
                              </span>
                            </div>
                            <span className="relative mt-1.5 block h-3">
                              <span className="dn-bar absolute inset-y-0 left-0 rounded-r-[4px]" style={{ width: `${Math.max(0.6, w)}%`, backgroundColor: m.color }} />
                              {err > 0.3 && (
                                <span
                                  className="absolute top-1/2 h-px -translate-y-1/2 bg-foreground"
                                  style={{ left: `${Math.max(0, w - err)}%`, width: `${err * 2}%` }}
                                  aria-hidden="true"
                                />
                              )}
                            </span>
                          </li>
                        );
                      })}
                    </ul>
                  </ChartCard>
                );
              })}
            </div>

            <section className="panel p-6">
              <h2 className="text-[15px] font-semibold">How it was measured</h2>
              <ol className="mt-4 grid gap-5 md:grid-cols-3">
                {[
                  ["Rank", "Each method orders every (asset, CVE) patch: CVSS, CVSS with crown jewels first, the simulation with each world model, and random order."],
                  ["Apply", `The method's top ${k} patch${k === 1 ? " is" : "es are"} removed from the network. In the hard scenario, crown-jewel CVEs are off limits.`],
                  [
                    "Attack again",
                    `${meta?.n_eval_episodes?.toLocaleString() ?? "Thousands of"} new simulated attacks per measurement, with seeds the ranking never saw, repeated over ${meta?.seeds?.length ?? "several"} seeds.`,
                  ],
                ].map(([title, text], i) => (
                  <li key={title} className="flex gap-3">
                    <span className="flex h-7 w-7 shrink-0 items-center justify-center rounded-full bg-foreground text-[13px] font-semibold text-background">
                      {i + 1}
                    </span>
                    <span>
                      <span className="block text-[14px] font-medium">{title}</span>
                      <span className="mt-0.5 block text-[13px] text-muted-foreground">{text}</span>
                    </span>
                  </li>
                ))}
              </ol>
            </section>

            <section className="panel p-6">
              <h2 className="text-[15px] font-semibold">Limitations</h2>
              <ul className="mt-3 max-w-[85ch] list-disc space-y-1.5 pl-5 text-[14px] text-secondary-foreground">
                <li>
                  The ground truth is DefendNet's own rule-based simulator, so the rule-based ranking is scored on its own model. The GNN column shows how
                  well the learned world model's decisions match it.
                </li>
                <li>
                  Attacks use a random attacker with {meta?.max_attempts ?? 2} attempts per target and a {((meta?.detection_prob ?? 0.2) * 100).toFixed(0)}%
                  chance of detection on each failed exploit.
                </li>
                <li>Not yet validated against real incidents or penetration-test findings.</li>
                {meta?.generated_at && (
                  <li>Generated {new Date(meta.generated_at).toLocaleString()}. Re-run with python -m src.analysis.benchmark_patch_ranking.</li>
                )}
              </ul>
            </section>
          </>
        )}
      </div>
    </Shell>
  );
}
