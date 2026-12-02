import { useId, useMemo, useRef, useState, type ReactNode } from "react";
import type { LucideIcon } from "lucide-react";
import { CountUp } from "./CountUp";

/* Chart kit following the dataviz method: thin marks, 2px lines, rounded data
 * ends, recessive grid, hover tooltip on every chart, text in text tokens. */

// ---------------------------------------------------------------- card

export function ChartCard({
  title,
  subtitle,
  action,
  table,
  children,
  className = "",
}: {
  title: string;
  subtitle?: ReactNode;
  action?: ReactNode;
  /** Same data as a table: [header, ...rows]. Shown behind a toggle. */
  table?: string[][] | undefined;
  children: ReactNode;
  className?: string;
}) {
  const [asTable, setAsTable] = useState(false);
  return (
    <section className={`panel flex flex-col p-5 ${className}`}>
      <header className="mb-4 flex items-start justify-between gap-3">
        <div className="min-w-0">
          <h2 className="text-[15px] font-semibold">{title}</h2>
          {subtitle && <p className="mt-0.5 text-[13px] text-muted-foreground">{subtitle}</p>}
        </div>
        <div className="flex shrink-0 items-center gap-2">
          {action}
          {table && (
            <button
              type="button"
              onClick={() => setAsTable((v) => !v)}
              className="rounded-md px-2 py-1 text-[12px] text-muted-foreground hover:bg-pearl hover:text-foreground"
              aria-pressed={asTable}
            >
              {asTable ? "Chart" : "Table"}
            </button>
          )}
        </div>
      </header>
      {asTable && table ? (
        <div className="overflow-x-auto">
          <table className="w-full text-[13px]">
            <thead className="border-b border-hairline text-left">
              <tr>
                {table[0]!.map((h, i) => (
                  <th key={h} className={`py-2 pr-4 ${i > 0 ? "text-right" : ""}`}>
                    {h}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody className="divide-y divide-hairline">
              {table.slice(1).map((row, r) => (
                <tr key={r}>
                  {row.map((cell, i) => (
                    <td key={i} className={`py-2 pr-4 tabular ${i > 0 ? "text-right" : ""}`}>
                      {cell}
                    </td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : (
        <div className="flex-1">{children}</div>
      )}
    </section>
  );
}

// ------------------------------------------------------------ stat tile

export function StatTile({
  label,
  value,
  note,
  icon: Icon,
  accent = "var(--chart-1)",
  trend,
  trendLabel,
}: {
  label: string;
  value: string;
  note?: ReactNode;
  icon: LucideIcon;
  accent?: string;
  trend?: number[] | undefined;
  trendLabel?: string | undefined;
}) {
  return (
    <div className="panel flex flex-col gap-3 p-5">
      <div className="flex items-center justify-between">
        <p className="text-[13px] font-medium text-muted-foreground">{label}</p>
        <span className="flex h-8 w-8 items-center justify-center rounded-lg bg-muted text-foreground">
          <Icon className="h-4 w-4" strokeWidth={1.8} />
        </span>
      </div>
      <div className="flex items-end justify-between gap-3">
        <p className="text-[30px] font-semibold leading-none">
          <CountUp text={value} />
        </p>
        {trend && trend.length > 1 && (
          <Sparkline data={trend} color={accent} label={trendLabel ?? label} />
        )}
      </div>
      {note && <p className="text-[12px] text-muted-foreground">{note}</p>}
    </div>
  );
}

function Sparkline({ data, color, label }: { data: number[]; color: string; label: string }) {
  const w = 96;
  const h = 32;
  const max = Math.max(...data);
  const min = Math.min(...data);
  const span = max - min || 1;
  const pts = data.map(
    (v, i) =>
      [(i / (data.length - 1)) * (w - 6) + 3, h - 4 - ((v - min) / span) * (h - 8)] as const,
  );
  const last = pts[pts.length - 1]!;
  return (
    <svg width={w} height={h} role="img" aria-label={`${label}, last ${data.length} runs`}>
      <polyline
        points={pts.map((p) => p.join(",")).join(" ")}
        fill="none"
        stroke="var(--chart-neutral)"
        strokeWidth={2}
        strokeLinejoin="round"
        strokeLinecap="round"
      />
      <circle cx={last[0]} cy={last[1]} r={4} fill={color} stroke="var(--card)" strokeWidth={2} />
    </svg>
  );
}

// ---------------------------------------------------------------- donut

export type Slice = { label: string; short: string; value: number; color: string; note?: string };

export function Donut({ slices, centerLabel }: { slices: Slice[]; centerLabel: string }) {
  const [active, setActive] = useState<number | null>(null);
  const total = slices.reduce((s, x) => s + x.value, 0) || 1;
  const r = 62;
  const stroke = 20;
  const c = 2 * Math.PI * r;
  let offset = 0;
  const focus = active != null ? slices[active] : slices[0];
  return (
    <div className="flex flex-wrap items-center gap-6">
      <svg
        width={170}
        height={170}
        viewBox="0 0 170 170"
        role="img"
        aria-label={`${centerLabel} breakdown`}
      >
        <g transform="rotate(-90 85 85)">
          {slices.map((s, i) => {
            const len = (s.value / total) * c;
            const gap = slices.length > 1 && len > 4 ? 2 : 0;
            const el = (
              <circle
                key={s.label}
                cx={85}
                cy={85}
                r={r}
                fill="none"
                stroke={s.color}
                strokeWidth={active === i ? stroke + 4 : stroke}
                strokeDasharray={`${Math.max(0, len - gap)} ${c}`}
                strokeDashoffset={-offset}
                onMouseEnter={() => setActive(i)}
                onMouseLeave={() => setActive(null)}
                className="dn-sweep cursor-default"
                style={{ animationDelay: `${i * 120}ms` }}
              >
                <title>{`${s.label}: ${s.value.toLocaleString()} (${((s.value / total) * 100).toFixed(1)}%)`}</title>
              </circle>
            );
            offset += len;
            return el;
          })}
        </g>
        <text
          x={85}
          y={82}
          textAnchor="middle"
          className="fill-foreground text-[24px] font-semibold"
        >
          {focus ? `${((focus.value / total) * 100).toFixed(1)}%` : ""}
        </text>
        <text x={85} y={102} textAnchor="middle" className="fill-muted-foreground text-[11px]">
          {focus?.short}
        </text>
      </svg>
      <ul className="min-w-[160px] flex-1 space-y-2.5 text-[13px]">
        {slices.map((s, i) => (
          <li
            key={s.label}
            className="flex items-start gap-2.5"
            onMouseEnter={() => setActive(i)}
            onMouseLeave={() => setActive(null)}
          >
            <span
              className="mt-1 h-2.5 w-2.5 shrink-0 rounded-sm"
              style={{ backgroundColor: s.color }}
              aria-hidden="true"
            />
            <span className="flex-1">
              <span className="block text-foreground">{s.label}</span>
              {s.note && <span className="block text-[12px] text-muted-foreground">{s.note}</span>}
            </span>
            <span className="tabular text-muted-foreground">{s.value.toLocaleString()}</span>
          </li>
        ))}
      </ul>
    </div>
  );
}

// ----------------------------------------------------------- trend line

export type TrendPoint = { label: string; value: number; detail?: string };

/** One series over time, 0..1 values shown as percentages. */
export function TrendLine({
  points,
  color = "var(--chart-2)",
  height = 180,
}: {
  points: TrendPoint[];
  color?: string;
  height?: number;
}) {
  const [hover, setHover] = useState<number | null>(null);
  const ref = useRef<SVGSVGElement>(null);
  const gid = useId();
  const w = 560;
  const padL = 40;
  const padR = 36;
  const padT = 12;
  const padB = 26;
  const max = useMemo(() => {
    const m = Math.max(0.05, ...points.map((p) => p.value));
    return (Math.ceil((m * 100) / 5) * 5) / 100;
  }, [points]);
  if (points.length === 0) return null;
  const x = (i: number) =>
    padL +
    (points.length === 1 ? (w - padL - padR) / 2 : (i / (points.length - 1)) * (w - padL - padR));
  const y = (v: number) => padT + (1 - v / max) * (height - padT - padB);
  const line = points.map((p, i) => `${i === 0 ? "M" : "L"} ${x(i)} ${y(p.value)}`).join(" ");
  const area = `${line} L ${x(points.length - 1)} ${y(0)} L ${x(0)} ${y(0)} Z`;
  const ticks = [0, max / 2, max];
  const onMove = (event: React.MouseEvent<SVGSVGElement>) => {
    const box = ref.current?.getBoundingClientRect();
    if (!box) return;
    const px = ((event.clientX - box.left) / box.width) * w;
    let best = 0;
    points.forEach((_, i) => {
      if (Math.abs(x(i) - px) < Math.abs(x(best) - px)) best = i;
    });
    setHover(best);
  };
  const hp = hover != null ? points[hover] : null;
  return (
    <div className="relative">
      <svg
        ref={ref}
        viewBox={`0 0 ${w} ${height}`}
        className="h-auto w-full"
        onMouseMove={onMove}
        onMouseLeave={() => setHover(null)}
        role="img"
        aria-label="Attack success per simulation run"
      >
        <defs>
          <linearGradient id={gid} x1="0" x2="0" y1="0" y2="1">
            <stop offset="0%" stopColor={color} stopOpacity={0.14} />
            <stop offset="100%" stopColor={color} stopOpacity={0.02} />
          </linearGradient>
        </defs>
        {ticks.map((t) => (
          <g key={t}>
            <line
              x1={padL}
              x2={w - padR}
              y1={y(t)}
              y2={y(t)}
              stroke="var(--chart-grid)"
              strokeWidth={1}
            />
            <text
              x={padL - 8}
              y={y(t) + 4}
              textAnchor="end"
              className="fill-muted-foreground text-[11px] tabular"
            >
              {Math.round(t * 100)}%
            </text>
          </g>
        ))}
        <path d={area} fill={`url(#${gid})`} className="dn-fade" style={{ animationDelay: "300ms" }} />
        <path
          d={line}
          pathLength={1}
          className="dn-draw"
          fill="none"
          stroke={color}
          strokeWidth={2}
          strokeLinejoin="round"
          strokeLinecap="round"
        />
        {points.map((p, i) => (
          <text
            key={i}
            x={x(i)}
            y={height - 8}
            textAnchor="middle"
            className="fill-muted-foreground text-[11px]"
            opacity={
              i === 0 ||
              i === points.length - 1 ||
              (points.length > 2 && i === Math.floor((points.length - 1) / 2))
                ? 1
                : 0
            }
          >
            {p.label}
          </text>
        ))}
        {hover != null && (
          <line
            x1={x(hover)}
            x2={x(hover)}
            y1={padT}
            y2={height - padB}
            stroke="var(--chart-axis)"
            strokeWidth={1}
          />
        )}
        {points.map((p, i) =>
          i === points.length - 1 || i === hover ? (
            <circle
              key={i}
              cx={x(i)}
              cy={y(p.value)}
              r={4.5}
              fill={color}
              stroke="var(--card)"
              strokeWidth={2}
            />
          ) : null,
        )}
      </svg>
      {hp && hover != null && (
        <div
          className="pointer-events-none absolute -translate-x-1/2 -translate-y-full rounded-md border border-border bg-card px-2.5 py-1.5 text-[12px] shadow-md"
          style={{ left: `${(x(hover) / w) * 100}%`, top: `${(y(hp.value) / height) * 100}%` }}
        >
          <span className="block font-semibold">
            {(hp.value * 100).toFixed(1)}% reached a crown jewel
          </span>
          <span className="block text-muted-foreground">{hp.detail ?? hp.label}</span>
        </div>
      )}
    </div>
  );
}

// ------------------------------------------------------ horizontal bars

export type Bar = { label: string; value: number; display: string; note?: string; color?: string };

/** Single-series horizontal bars, value at the tip. */
export function HBars({
  bars,
  color = "var(--chart-1)",
  max,
}: {
  bars: Bar[];
  color?: string;
  max?: number;
}) {
  const top = max ?? Math.max(0.0001, ...bars.map((b) => b.value));
  return (
    <ul className="space-y-3.5">
      {bars.map((b) => (
        <li
          key={b.label}
          className="grid grid-cols-[minmax(100px,180px)_1fr] items-center gap-3 text-[13px]"
          title={`${b.label}: ${b.display}${b.note ? `, ${b.note}` : ""}`}
        >
          <span className="truncate text-foreground">{b.label}</span>
          <span className="flex items-center gap-2">
            <span
              className="dn-bar h-3.5 min-w-[3px] rounded-r-[4px]"
              style={{ width: `${(b.value / top) * 82}%`, backgroundColor: b.color ?? color }}
            />
            <span className="whitespace-nowrap tabular text-muted-foreground">
              <span className="font-medium text-foreground">{b.display}</span>
              {b.note ? ` ${b.note}` : ""}
            </span>
          </span>
        </li>
      ))}
    </ul>
  );
}

// ------------------------------------------------------------- scatter

export type ScatterPoint = {
  id: string;
  x: number;
  y: number;
  label: string;
  detail: string;
  highlight?: boolean;
};

/** Impact (y) against effort (x). Top-left quadrant = quick wins. */
export function Scatter({
  points,
  xLabel,
  yLabel,
  xUnit = "",
  yUnit = "",
  color = "var(--chart-1)",
  quadrantLabel,
  height = 280,
}: {
  points: ScatterPoint[];
  xLabel: string;
  yLabel: string;
  xUnit?: string;
  yUnit?: string;
  color?: string;
  quadrantLabel?: string;
  height?: number;
}) {
  const [hover, setHover] = useState<string | null>(null);
  const w = 500;
  const padL = 44;
  const padR = 20;
  const padT = 14;
  const padB = 40;
  const xMax = Math.max(1, ...points.map((p) => p.x)) * 1.08;
  const yMax = Math.max(1, ...points.map((p) => p.y)) * 1.1;
  const x = (v: number) => padL + (v / xMax) * (w - padL - padR);
  const y = (v: number) => padT + (1 - v / yMax) * (height - padT - padB);
  const xs = [...points.map((p) => p.x)].sort((a, b) => a - b);
  const medianX = xs.length ? xs[Math.floor(xs.length / 2)]! : 0;
  const yTicks = [0, yMax / 2, yMax].map((t) => Math.round(t));
  const xTicks = [0, xMax / 2, xMax].map((t) => Math.round(t));
  const hp = points.find((p) => p.id === hover);
  const yMid = yMax / 2;
  return (
    <div className="relative">
      <svg
        viewBox={`0 0 ${w} ${height}`}
        className="h-auto w-full"
        role="img"
        aria-label={`${yLabel} against ${xLabel}`}
      >
        {/* quick-win quadrant: low effort, high impact */}
        <rect
          x={padL}
          y={padT}
          width={x(medianX) - padL}
          height={y(yMid) - padT}
          fill="var(--chart-grid)"
          opacity={0.6}
        />
        {quadrantLabel && (
          <text
            x={padL + 8}
            y={padT + 16}
            className="fill-muted-foreground text-[11px] font-medium"
          >
            {quadrantLabel}
          </text>
        )}
        {yTicks.map((t) => (
          <g key={`y${t}`}>
            <line x1={padL} x2={w - padR} y1={y(t)} y2={y(t)} stroke="var(--chart-grid)" />
            <text
              x={padL - 8}
              y={y(t) + 4}
              textAnchor="end"
              className="fill-muted-foreground text-[11px] tabular"
            >
              {t}
              {yUnit}
            </text>
          </g>
        ))}
        {xTicks.map((t) => (
          <text
            key={`x${t}`}
            x={x(t)}
            y={height - padB + 16}
            textAnchor="middle"
            className="fill-muted-foreground text-[11px] tabular"
          >
            {t}
            {xUnit}
          </text>
        ))}
        <line x1={padL} x2={w - padR} y1={y(0)} y2={y(0)} stroke="var(--chart-axis)" />
        <text
          x={(padL + w - padR) / 2}
          y={height - 6}
          textAnchor="middle"
          className="fill-muted-foreground text-[11px]"
        >
          {xLabel}
        </text>
        <text
          transform={`translate(12 ${(padT + height - padB) / 2}) rotate(-90)`}
          textAnchor="middle"
          className="fill-muted-foreground text-[11px]"
        >
          {yLabel}
        </text>
        {points.map((p) => (
          <g key={p.id} onMouseEnter={() => setHover(p.id)} onMouseLeave={() => setHover(null)}>
            <circle cx={x(p.x)} cy={y(p.y)} r={12} fill="transparent" />
            <circle
              cx={x(p.x)}
              cy={y(p.y)}
              r={hover === p.id ? 6.5 : 5}
              className="dn-pop"
              style={{ animationDelay: `${Math.min(600, (p.x / xMax) * 600)}ms` }}
              fill={color}
              fillOpacity={p.highlight || hover === p.id ? 1 : 0.55}
              stroke="var(--card)"
              strokeWidth={2}
            />
            {p.highlight && (
              <text
                x={x(p.x) > w * 0.72 ? x(p.x) - 9 : x(p.x) + 9}
                y={y(p.y) + 4}
                textAnchor={x(p.x) > w * 0.72 ? "end" : "start"}
                className="fill-foreground text-[11px] font-medium"
              >
                {p.label}
              </text>
            )}
          </g>
        ))}
      </svg>
      {hp && (
        <div
          className="pointer-events-none absolute -translate-x-1/2 -translate-y-full rounded-md border border-border bg-card px-2.5 py-1.5 text-[12px] shadow-md"
          style={{ left: `${(x(hp.x) / w) * 100}%`, top: `${(y(hp.y) / height) * 100 - 3}%` }}
        >
          <span className="block font-semibold">{hp.label}</span>
          <span className="block text-muted-foreground">{hp.detail}</span>
        </div>
      )}
    </div>
  );
}

// -------------------------------------------------------- step curves

export type Curve = { name: string; color: string; points: { k: number; value: number }[] };

/** Two or more step curves on one 0..1 axis, e.g. attack success as patches are added. */
export function StepCurves({
  curves,
  height = 240,
  xLabel,
}: {
  curves: Curve[];
  height?: number;
  xLabel: string;
}) {
  const [hoverK, setHoverK] = useState<number | null>(null);
  const ref = useRef<SVGSVGElement>(null);
  const w = 500;
  const padL = 40;
  const padR = 96;
  const padT = 14;
  const padB = 36;
  const kMax = Math.max(1, ...curves.flatMap((c) => c.points.map((p) => p.k)));
  const vMax = Math.max(0.05, ...curves.flatMap((c) => c.points.map((p) => p.value)));
  const top = (Math.ceil((vMax * 100) / 5) * 5) / 100;
  const x = (k: number) => padL + (k / kMax) * (w - padL - padR);
  const y = (v: number) => padT + (1 - v / top) * (height - padT - padB);
  const ks = [...new Set(curves.flatMap((c) => c.points.map((p) => p.k)))].sort((a, b) => a - b);
  const onMove = (event: React.MouseEvent<SVGSVGElement>) => {
    const box = ref.current?.getBoundingClientRect();
    if (!box) return;
    const px = ((event.clientX - box.left) / box.width) * w;
    let best = ks[0] ?? 0;
    for (const k of ks) if (Math.abs(x(k) - px) < Math.abs(x(best) - px)) best = k;
    setHoverK(best);
  };
  return (
    <div className="relative">
      <svg
        ref={ref}
        viewBox={`0 0 ${w} ${height}`}
        className="h-auto w-full"
        onMouseMove={onMove}
        onMouseLeave={() => setHoverK(null)}
        role="img"
        aria-label="Attack success as patches are applied"
      >
        {[0, top / 2, top].map((t) => (
          <g key={t}>
            <line x1={padL} x2={w - padR} y1={y(t)} y2={y(t)} stroke="var(--chart-grid)" />
            <text
              x={padL - 8}
              y={y(t) + 4}
              textAnchor="end"
              className="fill-muted-foreground text-[11px] tabular"
            >
              {Math.round(t * 100)}%
            </text>
          </g>
        ))}
        {ks.map((k) => (
          <text
            key={k}
            x={x(k)}
            y={height - padB + 16}
            textAnchor="middle"
            className="fill-muted-foreground text-[11px] tabular"
          >
            {k}
          </text>
        ))}
        <text
          x={(padL + w - padR) / 2}
          y={height - 4}
          textAnchor="middle"
          className="fill-muted-foreground text-[11px]"
        >
          {xLabel}
        </text>
        {hoverK != null && (
          <line
            x1={x(hoverK)}
            x2={x(hoverK)}
            y1={padT}
            y2={height - padB}
            stroke="var(--chart-axis)"
          />
        )}
        {curves.map((c) => {
          const pts = [...c.points].sort((a, b) => a.k - b.k);
          const d = pts
            .map((p, i) => (i === 0 ? `M ${x(p.k)} ${y(p.value)}` : `H ${x(p.k)} V ${y(p.value)}`))
            .join(" ");
          const last = pts[pts.length - 1]!;
          const ends = curves.map(
            (cc) => [...cc.points].sort((a, b) => a.k - b.k).at(-1)?.value ?? 0,
          );
          const apart = Math.max(...ends) - Math.min(...ends) > top * 0.12;
          return (
            <g key={c.name}>
              <path d={d} pathLength={1} className="dn-draw" fill="none" stroke={c.color} strokeWidth={2} strokeLinejoin="round" />
              {pts.map((p) => (
                <circle
                  key={p.k}
                  cx={x(p.k)}
                  cy={y(p.value)}
                  r={hoverK === p.k ? 5 : 3.5}
                  fill={c.color}
                  stroke="var(--card)"
                  strokeWidth={2}
                />
              ))}
              {apart && (
                <text
                  x={x(last.k) + 10}
                  y={y(last.value) + 4}
                  className="fill-foreground text-[12px] font-medium"
                >
                  {c.name}
                </text>
              )}
            </g>
          );
        })}
      </svg>
      {hoverK != null && (
        <div className="pointer-events-none absolute right-2 top-2 rounded-md border border-border bg-card px-2.5 py-1.5 text-[12px] shadow-md">
          <span className="block font-semibold">
            {hoverK} patch{hoverK === 1 ? "" : "es"} applied
          </span>
          {curves.map((c) => {
            const p = c.points.find((q) => q.k === hoverK);
            return (
              <span key={c.name} className="flex items-center gap-1.5 text-muted-foreground">
                <i className="h-2 w-2 rounded-full" style={{ backgroundColor: c.color }} />
                {c.name}:{" "}
                <span className="font-medium text-foreground">
                  {p ? `${(p.value * 100).toFixed(1)}%` : "–"}
                </span>
              </span>
            );
          })}
        </div>
      )}
      <p className="mt-2 flex flex-wrap gap-4 text-[12px] text-muted-foreground">
        {curves.map((c) => (
          <span key={c.name} className="flex items-center gap-1.5">
            <i className="h-0.5 w-4" style={{ backgroundColor: c.color }} />
            {c.name}
          </span>
        ))}
      </p>
    </div>
  );
}
