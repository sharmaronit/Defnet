import { useMemo, useState } from "react";
import {
  Box,
  Cloud,
  Database,
  Laptop,
  Router,
  Server,
  Shield,
  Crosshair,
  LogIn,
} from "lucide-react";
import type { LucideIcon } from "lucide-react";

export type FlowNode = {
  node_id: string;
  node_type?: string | undefined;
  max_cvss?: number | undefined;
  is_entry_point?: boolean | undefined;
  is_critical_asset?: boolean | undefined;
  endpoint_status?: string | undefined;
  security_state?: string | undefined;
};
export type FlowEdge = { source: string; target: string };

const ICONS: Array<[RegExp, LucideIcon]> = [
  [/data|db|sql/i, Database],
  [/firewall|fw/i, Shield],
  [/router|gateway|gw/i, Router],
  [/cloud|s3|bucket/i, Cloud],
  [/laptop|workstation|endpoint|pc/i, Laptop],
  [/server|host|vpn|mail|web|app/i, Server],
];
function iconFor(node: FlowNode): LucideIcon {
  const key = `${node.node_type ?? ""} ${node.node_id}`;
  return ICONS.find(([re]) => re.test(key))?.[1] ?? Box;
}

/** CVSS severity bands on one rose ramp (validated as an ordinal scale). */
export const SEVERITY = [
  { key: "none", label: "No CVE", min: -1, fill: "var(--chart-neutral)", ink: "#ffffff" },
  { key: "low", label: "Low (under 4)", min: 0.1, fill: "#fb9aa9", ink: "#0a0a0a" },
  { key: "medium", label: "Medium (4 to 6.9)", min: 4, fill: "#f05d76", ink: "#0a0a0a" },
  { key: "high", label: "High (7 to 8.9)", min: 7, fill: "#e11d48", ink: "#ffffff" },
  { key: "critical", label: "Critical (9 and up)", min: 9, fill: "#9f1239", ink: "#ffffff" },
] as const;
/** CVSS number on its severity colour. */
export function CvssBadge({ cvss }: { cvss: number | undefined | null }) {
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

export function severityOf(cvss: number | undefined | null) {
  const v = cvss ?? 0;
  if (v <= 0) return SEVERITY[0];
  return [...SEVERITY].reverse().find((sv) => v >= sv.min) ?? SEVERITY[1];
}

/** How long the live attacker takes to cross one link. */
export const LIVE_HOP_MS = 280;

const COL_W = 210;
const CARD_W = 168;
const CARD_H = 50;
const ROW_GAP = 16;
const HEAD_H = 34;
const PAD_X = 16;

type Placed = FlowNode & { col: number; row: number; x: number; y: number };

/** Columns by hop distance from the entry points; crown jewels get the last column. */
function layout(nodes: FlowNode[], edges: FlowEdge[], rootIds?: string[]) {
  const ids = new Set(nodes.map((n) => n.node_id));
  const out = new Map<string, string[]>();
  const undirected = new Map<string, string[]>();
  for (const n of nodes) {
    out.set(n.node_id, []);
    undirected.set(n.node_id, []);
  }
  for (const e of edges) {
    if (!ids.has(e.source) || !ids.has(e.target)) continue;
    out.get(e.source)!.push(e.target);
    undirected.get(e.source)!.push(e.target);
    undirected.get(e.target)!.push(e.source);
  }
  let roots = rootIds?.length
    ? rootIds.filter((r) => ids.has(r))
    : nodes.filter((n) => n.is_entry_point).map((n) => n.node_id);
  if (roots.length === 0) {
    const incoming = new Set(edges.map((e) => e.target));
    roots = nodes.filter((n) => !incoming.has(n.node_id)).map((n) => n.node_id);
  }
  if (roots.length === 0 && nodes[0]) roots = [nodes[0].node_id];

  const depth = new Map<string, number>();
  const bfs = (graph: Map<string, string[]>) => {
    const queue = roots.filter((r) => !depth.has(r));
    for (const r of queue) depth.set(r, 0);
    while (queue.length) {
      const cur = queue.shift()!;
      for (const next of graph.get(cur) ?? []) {
        if (!depth.has(next)) {
          depth.set(next, depth.get(cur)! + 1);
          queue.push(next);
        }
      }
    }
  };
  bfs(out);
  bfs(undirected); // anything only reachable "backwards"
  for (const n of nodes) if (!depth.has(n.node_id)) depth.set(n.node_id, 1);

  const jewels = nodes.filter((n) => n.is_critical_asset);
  const nonJewelMax = Math.max(
    0,
    ...nodes.filter((n) => !n.is_critical_asset).map((n) => depth.get(n.node_id)!),
  );
  const lastCol = jewels.length ? nonJewelMax + 1 : nonJewelMax;
  const rootSet = new Set(roots);
  const colOf = (n: FlowNode) =>
    n.is_critical_asset ? lastCol : rootSet.has(n.node_id) ? 0 : Math.max(1, depth.get(n.node_id)!);

  const columns: FlowNode[][] = Array.from({ length: lastCol + 1 }, () => []);
  for (const n of nodes) columns[colOf(n)]!.push(n);

  // Barycentre ordering (two sweeps) to cut down crossings.
  const pos = new Map<string, number>();
  columns.forEach((col) =>
    col.sort((a, b) => a.node_id.localeCompare(b.node_id)).forEach((n, i) => pos.set(n.node_id, i)),
  );
  for (let sweep = 0; sweep < 2; sweep++) {
    for (let c = 1; c < columns.length; c++) {
      const col = columns[c]!;
      const score = (n: FlowNode) => {
        const nb = (undirected.get(n.node_id) ?? []).filter((m) =>
          columns[c - 1]!.some((p) => p.node_id === m),
        );
        return nb.length
          ? nb.reduce((s, m) => s + pos.get(m)!, 0) / nb.length
          : pos.get(n.node_id)!;
      };
      col.sort((a, b) => score(a) - score(b)).forEach((n, i) => pos.set(n.node_id, i));
    }
  }

  const maxRows = Math.max(1, ...columns.map((c) => c.length));
  const bodyH = maxRows * (CARD_H + ROW_GAP) - ROW_GAP;
  const placed = new Map<string, Placed>();
  columns.forEach((col, c) => {
    const colH = col.length * (CARD_H + ROW_GAP) - ROW_GAP;
    const top = HEAD_H + (bodyH - colH) / 2;
    col.forEach((n, r) => {
      placed.set(n.node_id, {
        ...n,
        col: c,
        row: r,
        x: PAD_X + c * COL_W,
        y: top + r * (CARD_H + ROW_GAP),
      });
    });
  });
  return {
    placed,
    columns: columns.length,
    width: PAD_X * 2 + (columns.length - 1) * COL_W + CARD_W + 36,
    height: HEAD_H + bodyH + 8,
    lastCol,
    hasJewels: jewels.length > 0,
  };
}

function columnTitle(c: number, last: number, hasJewels: boolean) {
  if (c === 0) return "Entry points";
  if (hasJewels && c === last) return "Crown jewels";
  return c === 1 ? "1 hop in" : `${c} hops in`;
}

/**
 * Layered attack graph. Reads left to right: where attacks start, how far in
 * each asset is, and the crown jewels on the right. The attack route is a thick
 * rose line with numbered steps; link width shows how much simulated attack
 * traffic used it.
 */
export function NetworkFlow({
  nodes,
  edges,
  route = [],
  routeProgress,
  edgeTraffic,
  selected,
  onSelect,
  showColumnTitles = true,
  rootIds,
  columnTitles,
  legend = true,
  severity = false,
  highlight,
  nodeTraffic,
  liveAttack,
}: {
  nodes: FlowNode[];
  edges: FlowEdge[];
  route?: string[] | undefined;
  routeProgress?: number | undefined;
  edgeTraffic?: Record<string, number> | undefined;
  selected?: string | null | undefined;
  onSelect?: ((id: string) => void) | undefined;
  showColumnTitles?: boolean;
  /** Nodes to place in the first column (default: entry points). */
  rootIds?: string[] | undefined;
  /** Override the column headings, left to right. */
  columnTitles?: string[] | undefined;
  legend?: boolean;
  /** Show a CVSS severity badge on each node. */
  severity?: boolean;
  /** When set, only these nodes stay at full strength (search / filters). */
  highlight?: Set<string> | null | undefined;
  /** Share of attacks passing each node; internal nodes get an amber chokepoint ring. */
  nodeTraffic?: Record<string, number> | undefined;
  /**
   * One simulated attacker, drawn move by move while a run is in progress: each
   * link it crossed is drawn in turn with a dot travelling along it, and each
   * machine lights up when taken. A new `id` restarts the animation.
   */
  liveAttack?: { id: string | number; hops: [string, string][]; reached: boolean } | null | undefined;
}) {
  const [hover, setHover] = useState<string | null>(null);
  const { placed, columns, width, height, lastCol, hasJewels } = useMemo(
    () => layout(nodes, edges, rootIds),
    [nodes, edges, rootIds],
  );
  const shownRoute = route.slice(0, routeProgress ?? route.length);
  const routePairs = new Set(shownRoute.slice(1).map((t, i) => `${shownRoute[i]}||${t}`));
  const maxTraffic = Math.max(0.0001, ...Object.values(edgeTraffic ?? {}));
  // Hover traces links; a selected node is only outlined, so the graph never looks washed out.
  const focus = hover ?? null;

  if (nodes.length === 0) return null;

  const edgePath = (a: Placed, b: Placed) => {
    const x1 = a.x + CARD_W;
    const y1 = a.y + CARD_H / 2;
    const x2 = b.x;
    const y2 = b.y + CARD_H / 2;
    if (b.col > a.col) {
      const dx = Math.max(40, (x2 - x1) / 2);
      return `M ${x1} ${y1} C ${x1 + dx} ${y1}, ${x2 - dx} ${y2}, ${x2} ${y2}`;
    }
    // same column or backwards: loop out to the right and come back in
    const bx = b.x + CARD_W;
    const loop = Math.max(x1, bx) + 26;
    return `M ${x1} ${y1} C ${loop} ${y1}, ${loop} ${y2}, ${bx} ${y2}`;
  };

  const drawn = edges
    .map((e) => ({ e, a: placed.get(e.source), b: placed.get(e.target) }))
    .filter((d): d is { e: FlowEdge; a: Placed; b: Placed } => !!d.a && !!d.b);

  // Live attacker: when (in ms from the start of its animation) each machine falls.
  const liveHops = (liveAttack?.hops ?? []).filter(([s, t]) => placed.has(s) && placed.has(t));
  const liveTaken = new Map<string, number>();
  liveHops.forEach(([s, t], i) => {
    if (!liveTaken.has(s)) liveTaken.set(s, 0);
    if (!liveTaken.has(t)) liveTaken.set(t, (i + 1) * LIVE_HOP_MS);
  });

  return (
    <div className="w-full overflow-x-auto">
      <svg
        viewBox={`0 0 ${width} ${height}`}
        style={{ minWidth: Math.min(width, columns * 175), maxWidth: width }}
        className="mx-auto block h-auto w-full"
        role="img"
        aria-label="Network graph: entry points on the left, crown jewels on the right"
      >
        <defs>
          <marker
            id="nf-arrow-route"
            viewBox="0 0 10 10"
            refX="9"
            refY="5"
            markerWidth="5"
            markerHeight="5"
            orient="auto"
          >
            <path d="M0 0 10 5 0 10z" fill="var(--chart-2)" />
          </marker>
          <marker
            id="nf-arrow"
            viewBox="0 0 10 10"
            refX="9"
            refY="5"
            markerWidth="6"
            markerHeight="6"
            orient="auto"
          >
            <path d="M0 0 10 5 0 10z" fill="var(--chart-axis)" />
          </marker>
        </defs>

        {showColumnTitles &&
          Array.from({ length: columns }, (_, c) => (
            <text
              key={c}
              x={PAD_X + c * COL_W + CARD_W / 2}
              y={16}
              textAnchor="middle"
              className="fill-muted-foreground text-[12px] font-medium"
            >
              {columnTitles?.[c] ?? columnTitle(c, lastCol, hasJewels)}
            </text>
          ))}

        {/* ordinary links first, then attack traffic, then the route on top */}
        {drawn.map(({ e, a, b }) => {
          const key = `${e.source}||${e.target}`;
          if (routePairs.has(key)) return null;
          const traffic = edgeTraffic?.[key] ?? 0;
          const touched = focus != null && (e.source === focus || e.target === focus);
          const dim =
            (focus != null && !touched) ||
            (highlight != null && !(highlight.has(e.source) && highlight.has(e.target)));
          return (
            <path
              key={key}
              d={edgePath(a, b)}
              fill="none"
              stroke={traffic > 0 ? "var(--chart-2)" : "var(--chart-axis)"}
              strokeOpacity={dim ? 0.15 : traffic > 0 ? 0.28 + 0.4 * (traffic / maxTraffic) : 0.9}
              strokeWidth={traffic > 0 ? 1.5 + 7 * (traffic / maxTraffic) : touched ? 2 : 1.25}
              markerEnd={traffic > 0 ? undefined : "url(#nf-arrow)"}
            >
              <title>
                {e.source} to {e.target}
                {traffic > 0 ? `: used by ${(traffic * 100).toFixed(1)}% of simulated attacks` : ""}
              </title>
            </path>
          );
        })}
        {drawn
          .filter(({ e }) => routePairs.has(`${e.source}||${e.target}`))
          .map(({ e, a, b }) => {
            const order = shownRoute.indexOf(e.target);
            return (
              <g key={`r-${e.source}-${e.target}`}>
                <path
                  d={edgePath(a, b)}
                  pathLength={1}
                  className="dn-draw"
                  style={{ animationDelay: `${300 + Math.max(0, order - 1) * 180}ms` }}
                  fill="none"
                  stroke="var(--chart-2)"
                  strokeWidth={3.5}
                  strokeLinecap="round"
                  markerEnd="url(#nf-arrow-route)"
                />
                {/* packets moving along the route, in the attack's direction */}
                <path
                  d={edgePath(a, b)}
                  className="dn-flow"
                  fill="none"
                  stroke="var(--card)"
                  strokeOpacity={0.75}
                  strokeWidth={1.6}
                  strokeLinecap="round"
                />
              </g>
            );
          })}

        {liveHops.length > 0 && (
          <g key={`live-${liveAttack!.id}`} aria-hidden="true">
            {liveHops.map(([s, t], i) => {
              const d = edgePath(placed.get(s)!, placed.get(t)!);
              const timing = { animationDelay: `${i * LIVE_HOP_MS}ms`, animationDuration: `${LIVE_HOP_MS}ms` };
              return (
                <g key={`${s}-${t}-${i}`}>
                  <path
                    d={d}
                    pathLength={1}
                    className="dn-draw"
                    style={timing}
                    fill="none"
                    stroke="var(--chart-2)"
                    strokeWidth={3}
                    strokeLinecap="round"
                  />
                  <circle
                    r={5}
                    className="dn-travel"
                    style={{ ...timing, offsetPath: `path("${d}")` }}
                    fill="var(--chart-2)"
                    stroke="var(--card)"
                    strokeWidth={2}
                  />
                </g>
              );
            })}
          </g>
        )}

        {[...placed.values()].map((n) => {
          const step = shownRoute.indexOf(n.node_id) + 1;
          const onRoute = step > 0;
          const Icon = iconFor(n);
          const sev = severityOf(n.max_cvss);
          const dim =
            (highlight != null && !highlight.has(n.node_id)) ||
            (focus != null &&
              focus !== n.node_id &&
              !drawn.some(
                ({ e }) =>
                  (e.source === focus && e.target === n.node_id) ||
                  (e.target === focus && e.source === n.node_id),
              ));
          const isSel = selected === n.node_id;
          const live =
            n.security_state === "compromised" || n.security_state === "affected"
              ? "var(--chart-2)"
              : n.security_state === "warning"
                ? "var(--chart-4)"
                : n.endpoint_status === "active"
                  ? "var(--chart-3)"
                  : null;
          return (
            <g
              key={n.node_id}
              transform={`translate(${n.x} ${n.y})`}
              opacity={dim ? 0.35 : 1}
              onMouseEnter={() => setHover(n.node_id)}
              onMouseLeave={() => setHover(null)}
              onClick={() => onSelect?.(n.node_id)}
              onKeyDown={(event) => {
                if (event.key === "Enter" || event.key === " ") onSelect?.(n.node_id);
              }}
              tabIndex={onSelect ? 0 : -1}
              role={onSelect ? "button" : undefined}
              aria-label={`${n.node_id}${n.is_critical_asset ? ", crown jewel" : n.is_entry_point ? ", entry point" : ""}${onRoute ? `, attack step ${step}` : ""}`}
              className={onSelect ? "cursor-pointer outline-none" : ""}
            >
              <g className="dn-rise" style={{ animationDelay: `${n.col * 90 + n.row * 20}ms` }}>
                {(() => {
                  const share = nodeTraffic?.[n.node_id] ?? 0;
                  if (!nodeTraffic || share < 0.03 || n.is_entry_point || n.is_critical_asset)
                    return null;
                  const pad = 3 + Math.min(1, share / 0.25) * 7;
                  return (
                    <rect
                      x={-pad}
                      y={-pad}
                      width={CARD_W + pad * 2}
                      height={CARD_H + pad * 2}
                      rx={9 + pad}
                      fill="none"
                      stroke="var(--chart-4)"
                      strokeOpacity={0.35 + Math.min(1, share / 0.25) * 0.5}
                      strokeWidth={pad}
                    />
                  );
                })()}
                <rect
                  width={CARD_W}
                  height={CARD_H}
                  rx={9}
                  fill="var(--card)"
                  stroke={
                    isSel
                      ? "var(--chart-1)"
                      : onRoute
                        ? "var(--chart-2)"
                        : n.is_critical_asset
                          ? "var(--foreground)"
                          : "var(--border)"
                  }
                  strokeWidth={isSel || onRoute ? 2 : n.is_critical_asset ? 1.5 : 1}
                />
                {liveTaken.has(n.node_id) && (
                  <rect
                    key={`taken-${liveAttack!.id}`}
                    className="dn-fade"
                    style={{ animationDelay: `${liveTaken.get(n.node_id)}ms`, animationDuration: "220ms" }}
                    x={-3}
                    y={-3}
                    width={CARD_W + 6}
                    height={CARD_H + 6}
                    rx={11}
                    fill="color-mix(in oklab, var(--chart-2) 10%, transparent)"
                    stroke="var(--chart-2)"
                    strokeWidth={n.is_critical_asset && liveAttack!.reached ? 3 : 2}
                  />
                )}
                {/* icon tile */}
                <rect
                  x={8}
                  y={9}
                  width={32}
                  height={32}
                  rx={7}
                  fill={
                    onRoute
                      ? "var(--chart-2)"
                      : n.is_critical_asset
                        ? "var(--foreground)"
                        : "var(--muted)"
                  }
                />
                <Icon
                  x={16}
                  y={17}
                  width={16}
                  height={16}
                  color={onRoute || n.is_critical_asset ? "var(--card)" : "var(--muted-foreground)"}
                  strokeWidth={2}
                />
                <text x={48} y={22} className="fill-foreground text-[12.5px] font-medium">
                  {n.node_id.length > 15 ? `${n.node_id.slice(0, 14)}…` : n.node_id}
                </text>
                <text x={48} y={38} className="fill-muted-foreground text-[11px]">
                  {(n.node_type ?? "asset").length > 16
                    ? `${(n.node_type ?? "").slice(0, 15)}…`
                    : (n.node_type ?? "asset")}
                  {!severity && n.max_cvss != null ? `, CVSS ${n.max_cvss.toFixed(1)}` : ""}
                </text>
                {nodeTraffic &&
                  !n.is_entry_point &&
                  !n.is_critical_asset &&
                  (nodeTraffic[n.node_id] ?? 0) >= 0.03 && (
                    <text
                      x={CARD_W - 8}
                      y={16}
                      textAnchor="end"
                      className="fill-foreground text-[11px] font-semibold"
                    >
                      {Math.round((nodeTraffic[n.node_id] ?? 0) * 100)}%
                    </text>
                  )}
                {n.is_entry_point && !onRoute && (
                  <LogIn
                    x={CARD_W - 20}
                    y={6}
                    width={13}
                    height={13}
                    color="var(--muted-foreground)"
                    strokeWidth={2}
                    aria-hidden="true"
                  />
                )}
                {n.is_critical_asset && (
                  <Crosshair
                    x={CARD_W - 20}
                    y={6}
                    width={13}
                    height={13}
                    color="var(--foreground)"
                    strokeWidth={2}
                    aria-hidden="true"
                  />
                )}
                {live && (
                  <circle
                    cx={CARD_W - 12}
                    cy={CARD_H - 12}
                    r={4.5}
                    fill={live}
                    stroke="var(--card)"
                    strokeWidth={2}
                  />
                )}
                {severity && !live && (
                  <g transform={`translate(${CARD_W - 38} ${CARD_H - 20})`}>
                    <rect width={30} height={14} rx={4} fill={sev.fill} />
                    <text
                      x={15}
                      y={10.5}
                      textAnchor="middle"
                      fill={sev.ink}
                      className="text-[10px] font-semibold"
                    >
                      {(n.max_cvss ?? 0) > 0 ? (n.max_cvss ?? 0).toFixed(1) : "–"}
                    </text>
                  </g>
                )}
                {onRoute && (
                  <g transform="translate(-8 -8)">
                    <circle
                      cx={10}
                      cy={10}
                      r={10}
                      fill="var(--chart-2)"
                      stroke="var(--card)"
                      strokeWidth={2}
                    />
                    <text
                      x={10}
                      y={14}
                      textAnchor="middle"
                      className="fill-white text-[11px] font-semibold"
                    >
                      {step}
                    </text>
                  </g>
                )}
                <title>
                  {`${n.node_id} (${n.node_type ?? "asset"})${n.max_cvss != null ? `, highest CVSS ${n.max_cvss.toFixed(1)}` : ""}${n.is_entry_point ? ", entry point" : ""}${n.is_critical_asset ? ", crown jewel" : ""}`}
                </title>
              </g>
            </g>
          );
        })}
      </svg>
      {legend && (
        <div className="flex flex-wrap items-center gap-x-5 gap-y-1.5 px-1 pt-3 text-[12px] text-muted-foreground">
          {route.length > 0 && (
            <span className="flex items-center gap-2">
              <svg width="26" height="8" aria-hidden="true">
                <line
                  x1="1"
                  y1="4"
                  x2="25"
                  y2="4"
                  stroke="var(--chart-2)"
                  strokeWidth="3.5"
                  strokeLinecap="round"
                />
              </svg>
              Most common attack route, in numbered steps
            </span>
          )}
          {edgeTraffic && (
            <span className="flex items-center gap-2">
              <svg width="26" height="10" aria-hidden="true">
                <line
                  x1="1"
                  y1="5"
                  x2="25"
                  y2="5"
                  stroke="var(--chart-2)"
                  strokeOpacity="0.45"
                  strokeWidth="6"
                />
              </svg>
              Thicker link = used by more simulated attacks
            </span>
          )}
          <span className="flex items-center gap-1.5">
            <LogIn className="h-3.5 w-3.5" /> Entry point
          </span>
          <span className="flex items-center gap-1.5">
            <Crosshair className="h-3.5 w-3.5" /> Crown jewel
          </span>
          {nodeTraffic && (
            <span className="flex items-center gap-2">
              <svg width="22" height="14" aria-hidden="true">
                <rect
                  x="2"
                  y="2"
                  width="18"
                  height="10"
                  rx="4"
                  fill="none"
                  stroke="var(--chart-4)"
                  strokeWidth="3"
                  strokeOpacity="0.7"
                />
              </svg>
              Chokepoint: thicker ring = more attacks pass through
            </span>
          )}
          {severity && (
            <span className="flex flex-wrap items-center gap-x-3 gap-y-1">
              Highest CVSS:
              {SEVERITY.slice(1).map((sv) => (
                <span key={sv.key} className="flex items-center gap-1">
                  <i
                    className="inline-block h-2.5 w-4 rounded-sm"
                    style={{ backgroundColor: sv.fill }}
                    aria-hidden="true"
                  />
                  {sv.label}
                </span>
              ))}
            </span>
          )}
          {onSelect && <span className="ml-auto">Hover to trace links, click to inspect</span>}
        </div>
      )}
    </div>
  );
}
