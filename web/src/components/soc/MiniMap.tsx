import { useMemo, useState, type PointerEvent as ReactPointerEvent } from "react";

export type MapNode = {
  node_id: string;
  node_type?: string | undefined;
  software?: string | undefined;
  version?: string | undefined;
  num_vulns?: number | undefined;
  max_cvss?: number | undefined;
  severity?: string | undefined;
  is_critical_asset?: boolean | undefined;
  is_entry_point?: boolean | undefined;
  hostname?: string | undefined;
  ip_address?: string | null | undefined;
  endpoint_status?: "active" | "offline" | "quarantined" | undefined;
  security_state?: "healthy" | "warning" | "compromised" | "critical" | "quarantined" | "affected" | undefined;
  x?: number | undefined;
  y?: number | undefined;
};

export type MapEdge = {
  source: string;
  target: string;
  connection_type?: string;
  permission_level?: string;
  has_firewall?: boolean;
};

export function MiniMap({
  nodes = [],
  edges = [],
  compromised = [],
  active,
  onSelect,
  height = 420,
  pathStepIds = [],
  layout = "auto",
}: {
  nodes?: MapNode[];
  edges?: MapEdge[];
  compromised?: string[];
  active?: string | undefined;
  onSelect?: ((id: string) => void) | undefined;
  height?: number;
  pathStepIds?: string[];
  layout?: "auto" | "circular";
}) {
  const [zoom, setZoom] = useState(1);
  const [pan, setPan] = useState({ x: 0, y: 0 });
  const [dragging, setDragging] = useState(false);
  const [dragOrigin, setDragOrigin] = useState({ x: 0, y: 0 });
  const adjustZoom = (delta: number) => {
    setZoom((value) => Math.min(1.8, Math.max(0.7, Number((value + delta).toFixed(2)))));
  };
  const layoutedNodes = useMemo(() => {
    if (nodes.length === 0) return [];

    if (layout === "circular") {
      const centerId = nodes.some((node) => node.node_id === "defendnet_control_server")
        ? "defendnet_control_server"
        : null;
      const ringNodes = centerId ? nodes.filter((node) => node.node_id !== centerId) : nodes;
      const radiusX = ringNodes.length <= 6 ? 34 : 38;
      const radiusY = ringNodes.length <= 6 ? 31 : 35;

      return nodes.map((node) => {
        if (node.node_id === centerId) return { ...node, x: 50, y: 46 };
        const index = ringNodes.findIndex((candidate) => candidate.node_id === node.node_id);
        const angle = -Math.PI / 2 + (index * Math.PI * 2) / Math.max(1, ringNodes.length);
        return {
          ...node,
          x: 50 + Math.cos(angle) * radiusX,
          y: 46 + Math.sin(angle) * radiusY,
        };
      });
    }

    const columns = Math.max(1, Math.ceil(Math.sqrt(nodes.length)));
    const rows = Math.max(1, Math.ceil(nodes.length / columns));
    const xStep = columns === 1 ? 0 : 76 / (columns - 1);
    const yStep = rows === 1 ? 0 : 70 / (rows - 1);
    return nodes.map((n, i) => ({
      ...n,
      x: n.x ?? (columns === 1 ? 50 : 12 + (i % columns) * xStep),
      y: n.y ?? (rows === 1 ? 50 : 15 + Math.floor(i / columns) * yStep),
    }));
  }, [layout, nodes]);

  const nodeById = (id: string) => layoutedNodes.find((n) => n.node_id === id);

  const beginDrag = (event: ReactPointerEvent<HTMLDivElement>) => {
    if (event.button !== 0) return;
    event.currentTarget.setPointerCapture(event.pointerId);
    setDragging(true);
    setDragOrigin({ x: event.clientX - pan.x, y: event.clientY - pan.y });
  };
  const moveDrag = (event: ReactPointerEvent<HTMLDivElement>) => {
    if (!dragging) return;
    setPan({ x: event.clientX - dragOrigin.x, y: event.clientY - dragOrigin.y });
  };
  const endDrag = (event: ReactPointerEvent<HTMLDivElement>) => {
    if (dragging) event.currentTarget.releasePointerCapture?.(event.pointerId);
    setDragging(false);
  };

  const hasEndpoints = layoutedNodes.some((n) => n.endpoint_status);
  const hasRoute = compromised.length > 0;
  const hasCritical = layoutedNodes.some((n) => n.is_critical_asset);
  const hasEntry = layoutedNodes.some((n) => n.is_entry_point);

  return (
    <div>
      <div
        className={`relative mx-auto w-full overflow-hidden overscroll-contain ${dragging ? "cursor-grabbing" : "cursor-grab"}`}
        style={{ height: `${height}px`, backgroundColor: "var(--map-canvas)" }}
        onWheel={(event) => {
          event.preventDefault();
          adjustZoom(event.deltaY > 0 ? -0.05 : 0.05);
        }}
        onPointerDown={beginDrag}
        onPointerMove={moveDrag}
        onPointerUp={endDrag}
        onPointerCancel={endDrag}
      >
        <div
          className="absolute right-3 top-3 z-10 flex overflow-hidden rounded-sm border border-hairline bg-card text-[12px]"
          onPointerDown={(event) => event.stopPropagation()}
        >
          <button type="button" onClick={() => adjustZoom(0.1)} className="px-2.5 py-1 hover:bg-pearl" aria-label="Zoom in">
            +
          </button>
          <button type="button" onClick={() => adjustZoom(-0.1)} className="border-l border-hairline px-2.5 py-1 hover:bg-pearl" aria-label="Zoom out">
            −
          </button>
          <button
            type="button"
            onClick={() => {
              setZoom(1);
              setPan({ x: 0, y: 0 });
            }}
            className="border-l border-hairline px-2 py-1 text-muted-foreground hover:bg-pearl"
          >
            Reset
          </button>
        </div>
        <div
          className="absolute inset-0"
          style={{ transform: `translate(${pan.x}px, ${pan.y}px) scale(${zoom})`, transformOrigin: "center" }}
        >
          <svg viewBox="0 0 100 100" preserveAspectRatio="xMidYMid meet" className="absolute inset-0 h-full w-full">
            <defs>
              <marker id="defnet-arrow-hot" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse" markerUnits="strokeWidth">
                <path d="M 0 0 L 10 5 L 0 10 z" fill="var(--attack)" />
              </marker>
              <marker id="defnet-arrow-neutral" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="5" markerHeight="5" orient="auto-start-reverse" markerUnits="strokeWidth">
                <path d="M 0 0 L 10 5 L 0 10 z" fill="var(--muted-foreground)" />
              </marker>
            </defs>
            {edges.map((edge, i) => {
              const a = edge.source;
              const b = edge.target;
              const na = nodeById(a);
              const nb = nodeById(b);
              if (!na || !nb) return null;
              // An edge is part of the attack only when both ends were compromised.
              const hot = compromised.includes(a) && compromised.includes(b);
              return (
                <line
                  key={`${a}-${b}-${i}`}
                  x1={na.x}
                  y1={na.y}
                  x2={nb.x}
                  y2={nb.y}
                  stroke={hot ? "var(--attack)" : "var(--muted-foreground)"}
                  strokeOpacity={hot ? 1 : 0.35}
                  strokeWidth={hot ? 1.6 : 0.6}
                  markerEnd={`url(#${hot ? "defnet-arrow-hot" : "defnet-arrow-neutral"})`}
                  vectorEffect="non-scaling-stroke"
                />
              );
            })}
          </svg>
          {layoutedNodes.map((n) => {
            const onRoute = compromised.includes(n.node_id) || n.security_state === "compromised" || n.security_state === "affected";
            const isActive = active === n.node_id;
            const endpointState = n.endpoint_status as string | undefined;
            const pathStep = pathStepIds.indexOf(n.node_id) + 1;
            // Live endpoints: green = reporting, amber = needs attention, red = affected.
            const endpointFill =
              n.security_state === "compromised" || n.security_state === "affected"
                ? "bg-attack"
                : n.security_state === "warning" || endpointState === "quarantined"
                  ? "bg-attention"
                  : endpointState === "active"
                    ? "bg-live"
                    : endpointState === "offline"
                      ? "bg-muted-foreground"
                      : null;
            const fill = endpointFill ?? (onRoute ? "bg-attack" : n.is_entry_point ? "bg-foreground" : "bg-card");
            const border = onRoute ? "border-attack" : "border-foreground";
            return (
              <button
                key={n.node_id}
                onClick={() => onSelect?.(n.node_id)}
                onPointerDown={(event) => event.stopPropagation()}
                aria-label={`Select ${n.node_id}`}
                aria-pressed={isActive}
                style={{ left: `${n.x}%`, top: `${n.y}%` }}
                className="absolute -translate-x-1/2 -translate-y-1/2 text-center"
              >
                <span className="relative mx-auto block h-3.5 w-3.5">
                  {/* crown jewels carry a target ring: the attacker's goal, not a breach */}
                  {n.is_critical_asset && (
                    <span className="absolute -inset-[5px] rounded-full border-[1.5px] border-foreground" aria-hidden="true" />
                  )}
                  <span className={`absolute inset-0 rounded-full border-[1.5px] ${border} ${fill}`} />
                  {isActive && <span className="absolute -inset-[9px] rounded-full border-2 border-defend" aria-hidden="true" />}
                </span>
                {pathStep > 0 && (
                  <span className="absolute -left-3 -top-3 text-[11px] font-semibold tabular text-attack">{pathStep}</span>
                )}
                <span
                  className={`mt-2 block max-w-[150px] whitespace-nowrap text-[12px] leading-tight [text-shadow:0_0_3px_var(--map-canvas),0_0_3px_var(--map-canvas),0_0_3px_var(--map-canvas)] ${
                    onRoute ? "font-medium text-attack" : "text-foreground"
                  }`}
                >
                  {n.node_id}
                </span>
              </button>
            );
          })}
        </div>
      </div>
      <p className="flex flex-wrap gap-x-5 gap-y-1 border-t border-hairline px-4 py-2 text-[12px] text-muted-foreground">
        {hasRoute && (
          <span className="flex items-center gap-2">
            <i className="inline-block h-0.5 w-5 bg-attack" /> attack route (numbers give the order)
          </span>
        )}
        {hasCritical && (
          <span className="flex items-center gap-2">
            <i className="inline-block h-2.5 w-2.5 rounded-full border-[1.5px] border-foreground outline outline-[1.5px] outline-offset-2 outline-foreground" /> crown jewel
          </span>
        )}
        {hasEntry && (
          <span className="flex items-center gap-2">
            <i className="inline-block h-2.5 w-2.5 rounded-full bg-foreground" /> entry point
          </span>
        )}
        {hasEndpoints && (
          <span className="flex items-center gap-2">
            <i className="inline-block h-2.5 w-2.5 rounded-full bg-live" /> agent reporting
            <i className="ml-2 inline-block h-2.5 w-2.5 rounded-full bg-attention" /> needs attention
          </span>
        )}
        <span className="ml-auto">Drag to pan, scroll to zoom</span>
      </p>
    </div>
  );
}
