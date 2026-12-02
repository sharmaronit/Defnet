import type { BenchmarkSummaryRow, PatchRow } from "@/lib/api";

// ----------------------------------------------------------------- route

export type RouteStep = {
  node_id: string;
  node_type?: string | undefined;
  max_cvss?: number | undefined;
  is_critical_asset?: boolean | undefined;
  is_entry_point?: boolean | undefined;
};

/**
 * The attack route as a numbered sequence: entry point on the left,
 * crown jewel on the right. Wraps to a vertical list on narrow screens.
 */
export function AttackRoute({
  steps,
  current,
  onSelect,
}: {
  steps: RouteStep[];
  current?: number | undefined;
  onSelect?: ((index: number) => void) | undefined;
}) {
  if (steps.length === 0) return null;
  return (
    <ol className="flex flex-col gap-0 md:flex-row md:items-stretch" aria-label="Attack route">
      {steps.map((step, index) => {
        const last = index === steps.length - 1;
        const reached = current == null || index < current;
        const isCurrent = current != null && index === current - 1;
        const Tag = onSelect ? "button" : "div";
        return (
          <li key={`${step.node_id}-${index}`} className="relative flex min-w-0 flex-1 md:flex-col">
            {/* connector */}
            <div className="flex items-center md:mb-3 md:flex-row">
              <span
                className={`relative z-10 flex h-7 w-7 shrink-0 items-center justify-center rounded-full text-[13px] font-semibold tabular ${
                  reached ? "bg-attack text-white" : "border-[1.5px] border-border bg-card text-muted-foreground"
                } ${isCurrent ? "outline outline-2 outline-offset-2 outline-attack" : ""}`}
              >
                {index + 1}
              </span>
              {!last && (
                <span
                  className={`hidden h-[2px] flex-1 md:block ${reached && (current == null || index + 1 < current) ? "bg-attack" : "bg-border"}`}
                  aria-hidden="true"
                />
              )}
            </div>
            <Tag
              {...(onSelect ? { type: "button" as const, onClick: () => onSelect(index + 1) } : {})}
              className={`min-w-0 pb-5 pl-4 text-left md:pb-0 md:pl-0 md:pr-4 ${onSelect ? "rounded-sm hover:bg-pearl" : ""}`}
            >
              <span className={`block truncate text-[17px] font-semibold ${reached ? "text-foreground" : "text-muted-foreground"}`}>
                {step.node_id}
              </span>
              <span className="mt-0.5 block text-[13px] text-muted-foreground">
                {step.is_entry_point ? "Entry point" : step.is_critical_asset ? "Crown jewel" : (step.node_type ?? "Asset")}
                {step.max_cvss != null ? `, CVSS ${step.max_cvss.toFixed(1)}` : ""}
              </span>
            </Tag>
          </li>
        );
      })}
    </ol>
  );
}

// ---------------------------------------------------------- patch ladder

/**
 * Left: the simulation's top picks in order. Right: every candidate patch on
 * the full CVSS scale. A line joins the same patch on both sides, so a patch
 * the simulation ranks #1 but CVSS ranks #15 is a long downward line.
 */
export function PatchLadder({ rows, top = 6 }: { rows: PatchRow[]; top?: number }) {
  const ranked = rows.filter((r) => r.simulation_rank && r.cvss_rank);
  if (ranked.length === 0) return null;
  const n = ranked.length;
  const picks = [...ranked].sort((a, b) => a.simulation_rank! - b.simulation_rank!).slice(0, top);
  const rowH = 21;
  const padTop = 34;
  const height = padTop + n * rowH + 10;
  const leftX = 300;
  const rightX = 560;
  const y = (rank: number) => padTop + (rank - 0.5) * rowH;
  const pts = (r: PatchRow) => (r.risk_reduction_pp ?? (r.simulation_impact ?? 0) * 100).toFixed(1);

  return (
    <svg
      viewBox={`0 0 860 ${height}`}
      style={{ maxWidth: 920 }}
      className="mx-auto block h-auto w-full"
      role="img"
      aria-label="Simulation order compared with CVSS order"
    >
      <text x={leftX} y={18} textAnchor="end" className="fill-muted-foreground text-[12px]">
        Simulation order, removes alone
      </text>
      <text x={rightX} y={18} className="fill-muted-foreground text-[12px]">
        CVSS order, all {n} candidates
      </text>
      {/* full CVSS scale */}
      <line x1={rightX - 8} x2={rightX - 8} y1={padTop} y2={padTop + n * rowH} className="stroke-border" strokeWidth={1} />
      {ranked
        .slice()
        .sort((a, b) => a.cvss_rank! - b.cvss_rank!)
        .map((r) => {
          const linked = picks.some((p) => p.node_id === r.node_id && p.cve_id === r.cve_id);
          return (
            <g key={`c-${r.node_id}-${r.cve_id}`}>
              <circle cx={rightX - 8} cy={y(r.cvss_rank!)} r={linked ? 4 : 2} className={linked ? "fill-chart-1" : "fill-chip"} />
              {linked ? (
                <text x={rightX + 4} y={y(r.cvss_rank!) + 4} className="fill-foreground text-[13px]">
                  #{r.cvss_rank} {r.node_id}
                  <tspan className="fill-muted-foreground"> CVSS {r.cvss_score.toFixed(1)}</tspan>
                </text>
              ) : (
                r.cvss_rank === n && (
                  <text x={rightX + 4} y={y(r.cvss_rank!) + 4} className="fill-muted-foreground text-[12px]">
                    #{n}
                  </text>
                )
              )}
            </g>
          );
        })}
      {picks.map((p) => {
        const jump = p.cvss_rank! - p.simulation_rank!;
        const strong = jump >= 5;
        return (
          <g key={`p-${p.node_id}-${p.cve_id}`}>
            <path
              d={`M ${leftX + 8} ${y(p.simulation_rank!)} C ${leftX + 130} ${y(p.simulation_rank!)}, ${rightX - 130} ${y(p.cvss_rank!)}, ${rightX - 8} ${y(p.cvss_rank!)}`}
              fill="none"
              className="stroke-chart-1"
              strokeWidth={strong ? 2.5 : 1.25}
              strokeOpacity={strong ? 1 : 0.55}
            />
            <circle cx={leftX + 8} cy={y(p.simulation_rank!)} r={4} className="fill-chart-1" />
            <text x={leftX - 4} y={y(p.simulation_rank!) + 4} textAnchor="end" className="fill-foreground text-[13px]">
              <tspan className="font-semibold">{p.simulation_rank}</tspan> {p.node_id}
              <tspan className="fill-muted-foreground"> {pts(p)} pts</tspan>
            </text>
          </g>
        );
      })}
    </svg>
  );
}

// ------------------------------------------------------- benchmark chart

const DOT_STYLE: Record<BenchmarkSummaryRow["method"], { label: string; dot: string }> = {
  cvss: { label: "CVSS order", dot: "fill-card stroke-foreground" },
  cvss_critical_first: { label: "CVSS, crown jewels first", dot: "fill-muted-foreground stroke-muted-foreground" },
  rule_based: { label: "Simulation, rule-based", dot: "fill-chart-1 stroke-chart-1" },
  gnn: { label: "Simulation, learned GNN", dot: "fill-card stroke-chart-1" },
  random: { label: "Random order", dot: "fill-chip stroke-chip" },
};

/** One row per network: where each method lands on a shared points scale. */
export function BenchmarkDots({
  rows,
  scenario,
  k,
  networkLabel,
}: {
  rows: BenchmarkSummaryRow[];
  scenario: BenchmarkSummaryRow["scenario"];
  k: number;
  networkLabel: (key: string) => string;
}) {
  const sel = rows.filter((r) => r.scenario === scenario && r.k === k);
  const networks = [...new Set(sel.map((r) => r.topology))];
  const methods = (Object.keys(DOT_STYLE) as BenchmarkSummaryRow["method"][]).filter((m) => sel.some((r) => r.method === m));
  if (networks.length === 0) return null;
  const max = Math.max(1, ...sel.map((r) => r.reduction_pp_mean)) * 1.1;
  const left = 190;
  const width = 820;
  const plotW = width - left - 30;
  const rowH = 54;
  const top = 16;
  const height = top + networks.length * rowH + 36;
  const x = (v: number) => left + (v / max) * plotW;
  const ticks = [0, Math.round(max / 2), Math.floor(max)];

  return (
    <div>
      <svg viewBox={`0 0 ${width} ${height}`} className="h-auto w-full" role="img" aria-label="Benchmark results by network">
        {ticks.map((t) => (
          <g key={t}>
            <line x1={x(t)} x2={x(t)} y1={top} y2={top + networks.length * rowH} className="stroke-hairline" />
            <text x={x(t)} y={top + networks.length * rowH + 18} textAnchor="middle" className="fill-muted-foreground text-[12px]">
              {t} pts
            </text>
          </g>
        ))}
        {networks.map((net, i) => {
          const cy = top + i * rowH + rowH / 2;
          const get = (m: string) => sel.find((r) => r.topology === net && r.method === m);
          const cvss = get("cvss");
          const sim = get("rule_based");
          return (
            <g key={net}>
              <text x={0} y={cy + 4} className="fill-foreground text-[13px]">
                {networkLabel(net)}
              </text>
              <line x1={left} x2={left + plotW} y1={cy} y2={cy} className="stroke-hairline" />
              {cvss && sim && (
                <line x1={x(cvss.reduction_pp_mean)} x2={x(sim.reduction_pp_mean)} y1={cy} y2={cy} className="stroke-chart-1" strokeWidth={3} strokeOpacity={0.35} />
              )}
              {methods.map((m) => {
                const r = get(m);
                if (!r) return null;
                return (
                  <circle
                    key={m}
                    cx={x(r.reduction_pp_mean)}
                    cy={cy}
                    r={m === "rule_based" || m === "cvss" ? 6 : 4.5}
                    strokeWidth={1.75}
                    className={DOT_STYLE[m].dot}
                  >
                    <title>{`${DOT_STYLE[m].label}: −${r.reduction_pp_mean.toFixed(1)} pts (±${r.reduction_pp_std.toFixed(1)})`}</title>
                  </circle>
                );
              })}
            </g>
          );
        })}
      </svg>
      <p className="mt-2 flex flex-wrap gap-x-5 gap-y-1 text-[12px] text-muted-foreground">
        {methods.map((m) => (
          <span key={m} className="flex items-center gap-1.5">
            <svg width="12" height="12" aria-hidden="true">
              <circle cx="6" cy="6" r="4.5" strokeWidth={1.75} className={DOT_STYLE[m].dot} />
            </svg>
            {DOT_STYLE[m].label}
          </span>
        ))}
      </p>
    </div>
  );
}
