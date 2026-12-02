import type { PatchRow } from "@/lib/api";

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
